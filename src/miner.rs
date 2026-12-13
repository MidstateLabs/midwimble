//! Mining coordinator.
//!
//! Midstate's `mining.rs` runs `mine_extension` (its multi-threaded, SIMD
//! grinder) on a dedicated OS thread and cancels it through an `AtomicBool`
//! whenever the tip or the template changes. Same here.

use crate::core::extension::MiningResult;
use crate::core::template::BlockTemplate;
use crate::core::types::{pow_algo_at, PowAlgo};
use crate::core::Batch;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

/// midstate's backend switch: GPU (when built with `gpu` and a device passes
/// self-test) or the SIMD CPU miner.
fn search(
    algo: PowAlgo,
    mining_hash: [u8; 32],
    target: [u8; 32],
    threads: usize,
    cancel: Arc<AtomicBool>,
    counter: Arc<AtomicU64>,
) -> Option<MiningResult> {
    #[cfg(feature = "gpu")]
    {
        crate::core::gpu_mining::mine(algo, mining_hash, target, None, threads, cancel, counter)
    }
    #[cfg(not(feature = "gpu"))]
    {
        crate::core::extension::mine_extension(algo, mining_hash, target, None, threads, cancel, counter)
    }
}

/// Represents a successfully mined block, including the job ID and the resulting batch data.
pub struct MinedBlock {
    pub job: u64,
    pub batch: Batch,
}

/// The target the built-in miner searches under: [`BlockTemplate::pow_target`],
/// the escalated target from `bond::ESCALATE_FROM` and the base ASERT target
/// before it — the same figure [`BlockTemplate::mine_blocking`] grinds.
///
/// Never `batch.target`: that is the target the header *claims*, which fork
/// choice, `depth` and headers-first sync read. From `ESCALATE_FROM` a bond
/// that owes premium must beat the harder target, so a miner that ground the
/// claimed one would hand the node a block every peer rejects — at the 8-bit
/// ceiling, 255 of every 256 such blocks.
pub(crate) fn grind_target(template: &BlockTemplate) -> [u8; 32] {
    template.pow_target
}

/// Coordinates the mining process, managing threads, job state, and result delivery.
pub struct Miner {
    threads: usize,
    cancel: Option<Arc<AtomicBool>>,
    job: u64,
    result_tx: mpsc::UnboundedSender<MinedBlock>,
    pub hashes: Arc<AtomicU64>,
}

impl Miner {
    /// `threads == 0` uses every available core.
    pub fn new(threads: usize) -> (Self, mpsc::UnboundedReceiver<MinedBlock>) {
        let (result_tx, rx) = mpsc::unbounded_channel();
        (
            Self {
                threads,
                cancel: None,
                job: 0,
                result_tx,
                hashes: Arc::new(AtomicU64::new(0)),
            },
            rx,
        )
    }

    /// Starts a new mining job using the provided block template on a dedicated OS thread.
    pub fn start(&mut self, template: BlockTemplate) {
        self.stop();
        self.job += 1;
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancel = Some(cancel.clone());
        let (job, threads, counter, tx) = (
            self.job,
            self.threads,
            self.hashes.clone(),
            self.result_tx.clone(),
        );
        std::thread::Builder::new()
            .name(format!("miner-{job}"))
            .spawn(move || {
                let target = grind_target(&template);
                let algo = pow_algo_at(template.height);
                if let Some(MiningResult::Block(ext)) =
                    search(algo, template.mining_hash, target, threads, cancel, counter)
                {
                    let _ = tx.send(MinedBlock {
                        job,
                        batch: template.seal(ext),
                    });
                }
            })
            .expect("spawning miner thread");
    }

    /// Signals the currently running mining thread to stop gracefully.
    pub fn stop(&mut self) {
        if let Some(c) = self.cancel.take() {
            c.store(true, Ordering::Relaxed);
        }
    }

    /// Checks if a mining job is currently active and running on a dedicated thread.
    pub fn is_running(&self) -> bool {
        self.cancel.is_some()
    }

    /// Returns the ID of the current mining job.
    pub fn current_job(&self) -> u64 {
        self.job
    }
}

impl Drop for Miner {
    /// Ensures that any running mining thread is gracefully stopped when the Miner object is dropped.
    fn drop(&mut self) {
        self.stop();
    }
}
