//! The full node.
//!
//! Follows midstate's `node.rs` structure and algorithms, minus the
//! subsystems that do not apply to this chain (CoinJoin, chat, pruning
//! licences, WOTS bounty hunting).
//!
//! * **Nothing expensive runs on the event loop.** Block validation, orphan
//!   proof-of-work checks, transaction proof verification, header
//!   verification, fork-state derivation, block application, anchor
//!   evidence verification, reading the anchor store, and serving headers,
//!   blocks and filters from storage all run on blocking workers and report
//!   back through an internal channel, each kind with a bound on how many
//!   run at once. Blocks are validated one at a time against the tip they
//!   were started on; a result that arrives after the tip moved is simply
//!   re-evaluated.
//! * **New blocks** (midstate `handle_new_batch`): extend the tip after full
//!   validation, or screen the proof of work of an orphan, hold it in a
//!   bounded pool, and ask the sender for its state.
//! * **Pipelined, resumable sync** (midstate `sync.rs`, `PipelinedRebuild`,
//!   `SyncStateBackup`):
//!   - Headers come from the session peer in chunks. The next chunk is
//!     requested while the current one is verified off-thread (SIMD proof of
//!     work).
//!   - Each verified chunk is persisted, so a restart resumes where
//!     verification stopped.
//!   - Block download starts as soon as the verified headers outweigh our
//!     chain from the fork point, while more headers are still arriving.
//!     Requests fan out to every peer that has the blocks; out-of-order
//!     responses are buffered under a memory cap. Size-truncated,
//!     timed-out or mismatching responses are re-requested, and a peer
//!     whose data fails is excluded (banned if it served invalid blocks).
//!   - The fork-point state is derived from undo records while the first
//!     blocks download.
//!   - A fast-forward commits as it goes. A reorg is staged until strictly
//!     heavier, then committed in one atomic write.
//! * **Dandelion++** (midstate's dynamic fluff probability). Stem
//!   transactions that time out together are aggregated before fluffing.
//! * **Mining** on a dedicated thread, restarted on every tip or pool change.

use crate::anchor::{load_records, load_records_from, AnchorRecord};
use crate::core::auxpow::verify_pow_near;
use crate::core::filter::CompactFilter;
use crate::core::lact::ledger::LactUtxoSet;
use crate::core::lact::mempool::LactMempool;
use crate::core::lact::stealth::PqAddress;
use crate::core::lact::tx::LactTx;
use crate::core::lact::LactContext;
use crate::core::mw::{Context, StealthAddress, Transaction};
use crate::core::orphan::{
    orphan_template, orphanable_run, OrphanBase, MAX_ORPHAN_DEPTH,
};
use crate::core::relay::{MidstateHeaders, RelayFeed};
use crate::core::snapshot::Snapshot;
use crate::core::state::{
    apply_batch, apply_batch_skip_pow, apply_lact_batch, apply_lact_batch_skip_pow,
    choose_best_state,
};
use crate::core::template::{select_transactions, transaction_budget};
use crate::core::types::{
    compute_header_hash, utxo_leaf, Batch, BatchHeader, LactBatch, State, DIFFICULTY_LOOKBACK,
    MAX_LACT_BLOCK_BYTES, MAX_LACT_TXS_PER_BLOCK, MEDIAN_TIME_PAST_WINDOW,
};
use crate::finality::{
    precheck, verify_evidence, CheckedLinks, FinalityConfig, FinalityTracker, RecordFault,
};
use crate::mempool::{Mempool, ReorgCache};
use crate::miner::{MinedBlock, Miner};
use crate::network::addrbook::AddressBook;
use crate::network::amino::{self, AminoHandle};
use crate::network::lact::{LactMessage, LactRate};
use crate::network::light_protocol::{
    LightNotification, LightRequest, LightResponse, LIGHT_BLOCKS_BYTE_LIMIT, MAX_LIGHT_BLOCKS,
    MAX_LIGHT_MEMPOOL_HASHES, MAX_LIGHT_MEMPOOL_TXS, MAX_LIGHT_SCAN_BLOCKS,
};
use crate::network::protocol::BATCH_RESPONSE_SOFT_LIMIT;
use crate::network::protocol::{
    ANCHORS_RESPONSE_SOFT_LIMIT, MAX_ANCHORS_PER_MESSAGE, SNAPSHOT_PART_BYTES,
};
use crate::network::{
    BannedPeer, Message, Network, NetworkEvent, MAX_GETBATCHES_COUNT, MAX_GETHEADERS_COUNT,
};
use crate::storage::FinalityInfo;
use crate::storage::Storage;
use crate::sync::{
    verify_header_chain_with, Blame, BlockSync, Chunk, HeaderSync, InFlight, SyncRecord,
    SyncSession, SyncStats, BATCH_LOOKAHEAD_BLOCKS, BATCH_REQUEST_TIMEOUT_SECS,
    HEADERS_PER_REQUEST, INITIAL_STEP_BACK, MAX_BATCH_REQUESTS_IN_FLIGHT, MAX_BUFFER_BYTES,
    MAX_QUEUED_HEADER_CHUNKS, MAX_REORG_DEPTH, SYNC_COOLDOWN_SECS, SYNC_TIMEOUT_SECS,
};
use anyhow::{anyhow, bail, Context as _, Result};
use libp2p::identity::Keypair;
use libp2p::request_response::{OutboundRequestId, ResponseChannel};
use libp2p::{Multiaddr, PeerId};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

const STATE_CACHE_SIZE: usize = 64;
const ORPHAN_LIMIT: usize = 8;
const ORPHANS_PER_PARENT: usize = 4;
const MAX_STEM_POOL: usize = 1000;
const TARGET_OUTBOUND_PEERS: usize = 8;
const TX_RATE_WINDOW_SECS: u64 = 60;
const MAX_TX_PER_PEER_PER_WINDOW: u32 = 200;
const SEEN_TX_LIMIT: usize = 20_000;
const MAX_PENDING_BLOCKS: usize = 16;
/// How long a PQ payload request may stay unanswered before its height is
/// asked for again.
const LACT_PAYLOAD_RETRY_SECS: u64 = 15;
/// Refused PQ payload answers (not the block the verified header commits to)
/// after which a sync session gives up instead of asking forever, once every PQ
/// peer has been asked.
const LACT_PAYLOAD_REFUSALS_MAX: u32 = 4;
/// Heights of a sync chunk whose PQ payload is being waited for at once.
///
/// A payload is up to 400 KB. Asked for thirty at a time, a slow link had them
/// all share it, none finished in time, and all were asked for again. A few at
/// a time each finish, and the next are asked for as they land.
const LACT_PAYLOADS_IN_FLIGHT: usize = 8;
/// Bytes of verified PQ payloads kept from a sync session that ended early, for
/// the next one to start from.
const MAX_KEPT_PAYLOAD_BYTES: u64 = 64 * 1024 * 1024;
/// PQ payload requests this node sends a peer per `LACT_WINDOW`.
///
/// A chunk needs one `GetBlock` per block, and the peer charges *everything*
/// this node sends it against [`LACT_MSGS_PER_WINDOW`] (60) — including the PQ
/// blocks this node relays, at [`LACT_BLOCK_COST`] (10) each. Asking for the
/// whole window's worth left nothing for that gossip, so a peer that was
/// relaying to us answered the excess `Pong` and the chunk never completed.
/// Half the window leaves room for a handful of blocks and the retries.
const LACT_PAYLOAD_REQUESTS_PER_WINDOW: u32 = crate::network::lact::LACT_MSGS_PER_WINDOW / 2;
/// How long before a PQ payload this node lost is asked for again, from
/// another peer.
const LACT_REPAIR_RETRY_SECS: u64 = 20;
/// Lost PQ payloads asked for on one tick.
const LACT_REPAIR_REQUESTS_PER_TICK: usize = 4;
const MAX_ORPHAN_CHECKS: usize = 4;
const MAX_TX_VALIDATIONS: usize = 64;
/// Anchor-evidence verifications at once (each can keep every core busy for
/// seconds), and batches of records waiting for one.
const MAX_ANCHOR_JOBS: usize = 2;
const MAX_QUEUED_ANCHOR_BATCHES: usize = 16;
/// Records taken from the anchor store per read; the next read waits until
/// they are verified.
const STORE_RECORDS_PER_READ: usize = 256;
/// Requests served from storage off the event loop at once, in all and per
/// peer. An honest syncing peer has at most `MAX_BATCH_REQUESTS_IN_FLIGHT`
/// block requests and one header request outstanding with us.
const MAX_SERVE_JOBS: usize = 16;
const MAX_SERVE_JOBS_PER_PEER: usize = MAX_BATCH_REQUESTS_IN_FLIGHT + 2;
/// How long a misbehaving peer is first banned for (`NodeConfig::ban_duration`;
/// each further ban doubles it, up to a day: `network::bans`).
pub const BAN_SECS: u64 = 3600;
/// How long a peer of another network (a midstate node) is not dialled or
/// let in again.
const FOREIGN_BAN: Duration = Duration::from_secs(24 * 3600);
/// A node with no peers this long says so, and again this often.
const ALONE_WARN_AFTER: Duration = Duration::from_secs(120);
const ALONE_WARN_EVERY: Duration = Duration::from_secs(600);

// ── Configuration and handle ────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct NodeConfig {
    pub data_dir: PathBuf,
    pub listen: Multiaddr,
    pub bootstrap: Vec<Multiaddr>,
    /// Connect only to the `--peer` addresses: no saved or learned addresses
    /// are loaded, dialled or saved, peer exchange is not asked for or acted
    /// on, Kademlia is not joined, and sync sessions start only from a pinned
    /// peer. For a node that must hear one seed and nothing it might point at.
    pub connect_only: bool,
    pub mine_to: Option<StealthAddress>,
    /// The `mwpq1…` address rewards pay from `H_PQ` on. `mine_to` is the
    /// legacy payout used below activation; with both set a producer keeps
    /// mining across the height with no restart.
    pub mine_to_pq: Option<PqAddress>,
    /// Mining threads; 0 means all cores.
    pub mining_threads: usize,
    /// Publish/discover through the public IPFS DHT (see `network/amino.rs`).
    pub amino: bool,
    pub public_address: Option<Multiaddr>,
    /// How often peers are asked for their tip.
    pub poll_interval: Duration,
    /// Dandelion++ embargo before a stem transaction is fluffed by us.
    pub stem_timeout: Duration,
    /// Minimum time between our tip changing and mining the next block.
    /// Zero in production; tests and demos use it to pace fast-mining chains.
    pub min_block_interval: Duration,
    /// Size cap for our `Batches` responses.
    pub batch_response_bytes: usize,
    /// Finalized checkpoints and pruning (`docs/PRUNING.md`).
    pub finality: FinalityConfig,
    /// Anchor records to read (defaults to `<data_dir>/anchors.jsonl`).
    pub anchors_file: Option<PathBuf>,
    /// Checkpoint verification: start an empty node from a snapshot at this
    /// trusted checkpoint id instead of verifying history from genesis.
    pub checkpoint: Option<[u8; 32]>,
    /// How long checkpoint bootstrap may take.
    pub bootstrap_timeout: Duration,
    /// The mining bond this node signs its templates with (`core/bond.rs`).
    /// Required to mine from `bond::BONDED_MINING_FROM`.
    pub mining_bond: Option<crate::core::bond::MinerBond>,
    /// A sync session whose peer sends nothing for this long is dropped.
    /// Time this node spends verifying and applying does not count.
    pub sync_timeout: Duration,
    /// How long a peer that did not back a claimed chain, or could not
    /// serve it, may not start another session (doubling with each strike;
    /// `sync::SyncRecord`).
    pub sync_cooldown: Duration,
    /// How long a peer that misbehaves is first banned for; each further ban
    /// of the same peer lasts twice as long, up to a day (`network::bans`).
    pub ban_duration: Duration,
    /// A midstate node's RPC (`host:port`), polled for the headers this
    /// node's blocks relay (`core/relay.rs`). Registrations need midstate's
    /// chain relayed, so every producer should set one.
    pub midstate_rpc: Option<String>,
    /// How often the midstate node is polled.
    pub relay_poll: Duration,
    /// When the tip is a run of other producers' over-cap blocks, build this
    /// node's blocks (its own miner's, and the templates its RPC hands out)
    /// on the last block before the run, so a full-weight block of ours
    /// replaces it (`core::orphan`). On unless turned off.
    pub orphan_over_cap: bool,
    /// The most blocks of such a run this node's blocks replace, at most
    /// [`MAX_ORPHAN_DEPTH`]: of a longer run, the latest this many.
    /// [`MAX_ORPHAN_DEPTH`] by default. [`COMPATIBLE_ORPHAN_DEPTH`] (12) is
    /// still accepted, for nodes from before the sync fix for heavier but
    /// shorter chains.
    pub max_orphan_depth: u64,
    /// Test builds only: extra time each synced header takes to verify,
    /// standing in for a slow machine.
    #[cfg(feature = "fast-mining")]
    pub header_verify_delay: Duration,
}

impl NodeConfig {
    pub fn new(data_dir: impl Into<PathBuf>, listen: Multiaddr) -> Self {
        Self {
            mining_bond: None,
            data_dir: data_dir.into(),
            listen,
            bootstrap: Vec::new(),
            connect_only: false,
            mine_to: None,
            mine_to_pq: None,
            mining_threads: 0,
            amino: false,
            public_address: None,
            poll_interval: Duration::from_secs(10),
            stem_timeout: Duration::from_secs(30),
            min_block_interval: Duration::ZERO,
            batch_response_bytes: BATCH_RESPONSE_SOFT_LIMIT,
            finality: FinalityConfig::default(),
            anchors_file: None,
            checkpoint: None,
            bootstrap_timeout: Duration::from_secs(600),
            sync_timeout: Duration::from_secs(SYNC_TIMEOUT_SECS),
            sync_cooldown: Duration::from_secs(SYNC_COOLDOWN_SECS),
            ban_duration: Duration::from_secs(BAN_SECS),
            midstate_rpc: None,
            relay_poll: Duration::from_secs(20),
            orphan_over_cap: true,
            max_orphan_depth: MAX_ORPHAN_DEPTH,
            #[cfg(feature = "fast-mining")]
            header_verify_delay: Duration::ZERO,
        }
    }
}

/// One connected peer, as the explorer's network map draws it.
#[derive(Clone)]
pub struct PeerDetail {
    pub id: String,
    /// This node dialled it, rather than it dialling us.
    pub outbound: bool,
    pub addr: String,
}

/// Dandelion++ as it stands this instant. The fluff probability is not a
/// constant: it is `100 / outbound peers`, clamped, so a better-connected
/// node stems further before broadcasting (`Node::route_stem`).
#[derive(Clone, Default)]
pub struct DandelionInfo {
    pub outbound_peers: usize,
    pub fluff_percent: u32,
    pub stem_timeout_secs: u64,
    pub stem_pool: usize,
    pub max_stem_pool: usize,
}

/// Read-mostly view published by the node for the RPC and tests.
#[derive(Clone)]
pub struct NodeInfo {
    pub state: State,
    pub peer_id: String,
    pub peers: Vec<String>,
    /// The same peers, with direction and address, for the network map.
    pub peer_details: Vec<PeerDetail>,
    /// What Dandelion++ would do with a transaction entered right now.
    pub dandelion: DandelionInfo,
    pub listen_addrs: Vec<String>,
    /// Addresses browser wallets dial (`Network::webrtc_addrs`).
    pub webrtc_addrs: Vec<String>,
    /// WebRTC-direct listen addresses whatever IP they bind, for local
    /// wallet linking (`Network::webrtc_listen_addrs`).
    pub webrtc_listen: Vec<String>,
    /// Downloading a heavier chain's blocks: the chain is about to change,
    /// so templates are stale. (While a session only fetches and checks a
    /// peer's headers, the node keeps taking blocks and mining.)
    pub syncing: bool,
    pub mempool_count: usize,
    pub mempool_weight: u64,
    pub mining: bool,
    pub hashes: u64,
    pub sync_stats: SyncStats,
    pub finality: FinalityInfo,
    pub anchors_known: usize,
    /// Peers banned now, soonest to be heard again first.
    pub banned: Vec<BannedPeer>,
    /// Where templates go while the tip is a run of other producers'
    /// over-cap blocks (`core::orphan`): `None` while it is not, or while
    /// orphaning is turned off. The template RPC builds there first.
    pub orphan_base: Option<Arc<OrphanBase>>,
}

pub enum Command {
    SubmitTransaction(Transaction, oneshot::Sender<Result<()>>),
    /// A solved block from a miner (template RPC, pool or merged miner).
    SubmitBlock(Batch, oneshot::Sender<Result<()>>),
    Mempool(oneshot::Sender<Vec<Transaction>>),
    /// The pool's transactions with these hashes (any that left it are
    /// left out).
    MempoolTxs(Vec<[u8; 32]>, oneshot::Sender<Vec<Transaction>>),
    SetMining(Option<StealthAddress>),
    Dial(Multiaddr),
    SubmitAnchor(AnchorRecord, oneshot::Sender<Result<()>>),
    Anchors(oneshot::Sender<Vec<AnchorRecord>>),
    Shutdown,
    /// A PQ transaction from a wallet (or a peer that asked over RPC).
    SubmitLactTx(LactTx, oneshot::Sender<Result<[u8; 32]>>),
    /// A solved block carrying PQ transactions.
    SubmitLactBlock(LactBatch, oneshot::Sender<Result<()>>),
    /// A migration's two halves: the legacy burn and the PQ mint that receives
    /// it, offered as one indivisible pair.
    SubmitMigration {
        burn: Transaction,
        mint: LactTx,
        reply: oneshot::Sender<Result<[u8; 32]>>,
    },
    /// The PQ payloads stored for a range of heights, for a wallet syncing its
    /// own coin set. `None` where the block carried no payload, or is not
    /// stored.
    LactBlocks {
        start: u64,
        count: u32,
        reply: oneshot::Sender<Result<Vec<Option<LactBatch>>>>,
    },
    /// The pool's PQ transactions with these ids (any that left it are left
    /// out), for a wallet scanning before a block confirms them.
    LactTxs(Vec<[u8; 32]>, oneshot::Sender<Vec<LactTx>>),
    /// What a PQ template should carry right now: at most this many
    /// transactions within this many bytes.
    LactSelect(usize, u64, oneshot::Sender<Vec<LactTx>>),
    /// The PQ payload a block at or after `H_PQ` must carry: the reward
    /// coinbase paying `payout`, then queued migrations and PQ transactions.
    PqPayload {
        payout: PqAddress,
        reply: oneshot::Sender<Result<Vec<LactTx>>>,
    },
    /// The same payload, and the migration burns it spends: both halves drawn
    /// in one turn so the legacy body and the PQ payload name the same bundles.
    PqPayloadWithMigrations {
        payout: PqAddress,
        reply: oneshot::Sender<Result<(Vec<crate::core::lact::migration::MigrationBundle>, Vec<LactTx>)>>,
    },
}

/// One PQ transaction a pool holds, as the RPC lists it.
///
/// Exists because a [`LactTx`] is 58-150 KB of polynomials: a listing gives the
/// id, the fee and the size, and the caller fetches the ones it wants by id.
#[derive(Clone, Copy, Debug)]
pub struct LactTxSummary {
    pub id: [u8; 32],
    pub fee: u64,
    pub bytes: u64,
    pub inputs: usize,
    pub outputs: usize,
}

/// One unspent PQ output, as the RPC gives it: the record without its
/// commitment rows, which are megabytes and prove nothing to a reader.
#[derive(Clone, Debug)]
pub struct LactUtxoView {
    pub outpoint: [u8; 32],
    pub spend_pk: Vec<u8>,
    pub value: Option<u64>,
    pub height: Option<u32>,
    /// Rows in the stored commitment, so a client can tell a record apart from
    /// an absence without downloading it.
    pub commitment_rows: usize,
}

/// What the handle answers PQ questions from.
///
/// Republished by the node whenever the set or the pool changes, so a reader
/// never holds a lock the event loop needs: the set is behind an `Arc` (cheap
/// to clone here, replaced rather than mutated there) and the pool is a
/// summary.
#[derive(Clone)]
pub struct LactView {
    /// The chain height the set describes.
    pub tip: u64,
    pub utxos: Arc<LactUtxoSet>,
    pub mempool: Vec<LactTxSummary>,
    pub mempool_bytes: u64,
    /// Connected peers that speak the PQ protocol.
    pub peers: usize,
    /// Set when the PQ set could not be kept in step with the chain (a reorg
    /// whose undo would not apply). PQ work is refused while it is set, rather
    /// than validated against a set that disagrees with the chain.
    pub error: Option<String>,
}

impl core::fmt::Debug for LactView {
    /// Summary form: the set is megabytes of rows, and the pool's entries
    /// already carry their ids and sizes.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LactView")
            .field("tip", &self.tip)
            .field("utxos", &self.utxos.len())
            .field("mempool", &self.mempool.len())
            .field("mempool_bytes", &self.mempool_bytes)
            .field("peers", &self.peers)
            .field("error", &self.error)
            .finish()
    }
}

impl Default for LactView {
    fn default() -> Self {
        LactView {
            tip: 0,
            utxos: Arc::new(LactUtxoSet::new(LactContext::network())),
            mempool: Vec::new(),
            mempool_bytes: 0,
            peers: 0,
            error: None,
        }
    }
}

/// Most PQ block payloads one [`NodeHandle::lact_blocks`] call may ask for.
///
/// Payloads are up to 400 KB each, so 32 of them is ~12.8 MB: enough for a
/// wallet to sync in reasonable steps, and small enough that one call cannot ask
/// a node to hold the whole chain's payloads at once.
pub const MAX_LACT_BLOCKS_PER_QUERY: u32 = 32;

#[derive(Clone)]
pub struct NodeHandle {
    info: Arc<RwLock<NodeInfo>>,
    storage: Storage,
    commands: mpsc::UnboundedSender<Command>,
    /// What this node's templates sign with: its bond, and its co-bonds as
    /// they stand (those `co_bonds` takes while it runs included).
    mining_bond: Arc<RwLock<Option<crate::core::bond::MinerBond>>>,
    /// Co-bonds handed in while it runs, when it mines with a bond.
    co_bonds: Option<Arc<crate::co_bonds::CoBondBook>>,
    relay_feed: Arc<RwLock<RelayFeed>>,
    /// The Midstate node this one was given (`--midstate-rpc`), for `.mds`
    /// names in the explorer.
    midstate_rpc: Option<String>,
    /// The PQ set and pool, as of the last change.
    lact: Arc<RwLock<LactView>>,
}

impl NodeHandle {
    /// The Midstate node this one was given, if any.
    pub fn midstate_rpc(&self) -> Option<String> {
        self.midstate_rpc.clone()
    }

    /// The midstate headers this node has to relay, for the template RPC.
    pub fn relay_feed(&self) -> Arc<RwLock<RelayFeed>> {
        self.relay_feed.clone()
    }

    /// The bond this node signs templates with, for the template RPC.
    pub fn mining_bond(&self) -> Option<crate::core::bond::MinerBond> {
        self.mining_bond.read().expect("mining bond lock poisoned").clone()
    }

    /// The co-bonds this node takes while it runs, if it mines with a bond.
    pub fn co_bonds(&self) -> Option<Arc<crate::co_bonds::CoBondBook>> {
        self.co_bonds.clone()
    }

    pub fn info(&self) -> NodeInfo {
        self.info.read().expect("node info lock poisoned").clone()
    }

    pub fn state(&self) -> State {
        self.info().state
    }

    // ── PQ (additive) ───────────────────────────────────────────────────

    /// The PQ set and pool as of the last change, for RPC and wallets.
    pub fn lact_view(&self) -> LactView {
        self.lact.read().expect("PQ view lock poisoned").clone()
    }

    /// The PQ state as one record: what a status endpoint reports.
    pub fn lact_status(&self) -> serde_json::Value {
        let view = self.lact_view();
        serde_json::json!({
            "height": view.tip,
            "utxos": view.utxos.len(),
            "mempool_count": view.mempool.len(),
            "mempool_bytes": view.mempool_bytes,
            "peers": view.peers,
            "error": view.error,
        })
    }

    /// Hands a PQ transaction to the node, resolving once it is queued or
    /// refused (a refusal carries the reason, so a wallet can say why).
    pub async fn submit_lact_tx(&self, tx: LactTx) -> Result<[u8; 32]> {
        let (back, rx) = oneshot::channel();
        self.commands
            .send(Command::SubmitLactTx(tx, back))
            .map_err(|_| anyhow!("node stopped"))?;
        rx.await.map_err(|_| anyhow!("node stopped"))?
    }

    /// Offers a migration as one pair.
    ///
    /// # Postconditions
    /// - Resolves `Ok(burn_commitment)` once the node has checked the pair and
    ///   queued it, and `Err` with the reason if it refused. A mint without its
    ///   burn is always refused, and so is a burn without its mint.
    /// - Queued bundles are placed into a block whole: the burn in the legacy
    ///   body, the mint in the PQ payload, or neither.
    pub async fn submit_migration(&self, burn: Transaction, mint: LactTx) -> Result<[u8; 32]> {
        let (back, rx) = oneshot::channel();
        self.commands
            .send(Command::SubmitMigration {
                burn,
                mint,
                reply: back,
            })
            .map_err(|_| anyhow!("node stopped"))?;
        rx.await.map_err(|_| anyhow!("node stopped"))?
    }

    /// The PQ payloads of a range of heights, oldest first.
    ///
    /// This is what a wallet syncs its own coins from: a PQ output says nothing
    /// about who it pays until its sealed opening is tried, so a wallet has to
    /// see the payloads themselves rather than the UTXO set.
    ///
    /// # Postconditions
    /// - `Ok(blocks)` with exactly `count` entries, `blocks[0]` for
    ///   `start`: `Some(payload)` where a stored block carried PQ transactions,
    ///   `None` where it carried none or is not stored (a height above the tip,
    ///   or one pruned from the window).
    /// - `Err` for `count == 0` or a count over
    ///   [`MAX_LACT_BLOCKS_PER_QUERY`], so one call cannot ask for the whole
    ///   chain's payloads and the memory to hold them.
    pub async fn lact_blocks(&self, start: u64, count: u32) -> Result<Vec<Option<LactBatch>>> {
        if count == 0 {
            bail!("ask for at least one block");
        }
        if count > MAX_LACT_BLOCKS_PER_QUERY {
            bail!(
                "ask for at most {MAX_LACT_BLOCKS_PER_QUERY} blocks at a time, not {count}"
            );
        }
        let (back, rx) = oneshot::channel();
        self.commands
            .send(Command::LactBlocks {
                start,
                count,
                reply: back,
            })
            .map_err(|_| anyhow!("node stopped"))?;
        rx.await.map_err(|_| anyhow!("node stopped"))?
    }

    /// Hands a solved PQ block to the node.
    ///
    /// # Postconditions
    /// - Resolves `Ok` once the block is validated and committed — both the
    ///   legacy half and the PQ payload — or `Err` with why it was refused.
    pub async fn submit_lact_block(&self, block: LactBatch) -> Result<()> {
        let (back, rx) = oneshot::channel();
        self.commands
            .send(Command::SubmitLactBlock(block, back))
            .map_err(|_| anyhow!("node stopped"))?;
        tokio::time::timeout(Duration::from_secs(120), rx)
            .await
            .map_err(|_| anyhow!("PQ block validation timed out"))?
            .map_err(|_| anyhow!("node stopped"))?
    }

    /// The pool's PQ transactions with these ids, for a wallet scanning before
    /// a block confirms them. Any that left the pool are left out.
    pub async fn lact_txs(&self, ids: Vec<[u8; 32]>) -> Result<Vec<LactTx>> {
        let (back, rx) = oneshot::channel();
        self.commands
            .send(Command::LactTxs(ids, back))
            .map_err(|_| anyhow!("node stopped"))?;
        rx.await.map_err(|_| anyhow!("node stopped"))
    }

    /// What a PQ template should carry now: at most `max_txs` transactions
    /// within `max_bytes`, highest fee first and deterministic.
    pub async fn lact_select(&self, max_txs: usize, max_bytes: u64) -> Result<Vec<LactTx>> {
        let (back, rx) = oneshot::channel();
        self.commands
            .send(Command::LactSelect(max_txs, max_bytes, back))
            .map_err(|_| anyhow!("node stopped"))?;
        rx.await.map_err(|_| anyhow!("node stopped"))
    }

    /// The PQ payload a template at or after `H_PQ` must carry: the reward
    /// coinbase paying `payout`, then the queued migration mints and PQ
    /// transactions that fit.
    ///
    /// Exists so `/mining/template`, `/lact/template` and `/merge/job` build
    /// the payload from the same node state the miner would, rather than from
    /// a mempool view that could disagree with the template's height.
    pub async fn pq_payload(&self, payout: PqAddress) -> Result<Vec<LactTx>> {
        let (back, rx) = oneshot::channel();
        self.commands
            .send(Command::PqPayload { payout, reply: back })
            .map_err(|_| anyhow!("node stopped"))?;
        rx.await.map_err(|_| anyhow!("node stopped"))?
    }

    /// The PQ payload a template at or after `H_PQ` must carry *and* the
    /// migration burns that payload spends, drawn together.
    ///
    /// Exists because the two halves are only valid as a pair: a mint names a
    /// burn the block must carry, so a body built from one selection and a
    /// payload from another could disagree — a migration admitted between the
    /// two calls would put a mint in the payload whose burn is missing from the
    /// body, and no node would accept the block.
    ///
    /// # Postconditions
    /// - `Ok((migrations, payload))` where `payload` leads with the reward
    ///   coinbase paying `payout`, then exactly `migrations`' mints, then the
    ///   queued PQ transactions.
    /// - `Err` when the PQ ledger is not in step with the chain, so a coinbase
    ///   is never built against a stale context.
    pub async fn pq_payload_with_migrations(
        &self,
        payout: PqAddress,
    ) -> Result<(Vec<crate::core::lact::migration::MigrationBundle>, Vec<LactTx>)> {
        let (back, rx) = oneshot::channel();
        self.commands
            .send(Command::PqPayloadWithMigrations { payout, reply: back })
            .map_err(|_| anyhow!("node stopped"))?;
        rx.await.map_err(|_| anyhow!("node stopped"))?
    }

    pub fn storage(&self) -> &Storage {
        &self.storage
    }

    /// Validates the transaction and sends it into Dandelion++.
    pub async fn submit_transaction(&self, tx: Transaction) -> Result<()> {
        let (tx_back, rx) = oneshot::channel();
        self.commands
            .send(Command::SubmitTransaction(tx, tx_back))
            .map_err(|_| anyhow!("node stopped"))?;
        rx.await.map_err(|_| anyhow!("node stopped"))?
    }

    /// Submits a mined block and waits for it to be accepted or rejected.
    pub async fn submit_block(&self, batch: Batch) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::SubmitBlock(batch, tx))
            .map_err(|_| anyhow!("node stopped"))?;
        tokio::time::timeout(Duration::from_secs(120), rx)
            .await
            .map_err(|_| anyhow!("block validation timed out"))?
            .map_err(|_| anyhow!("node stopped"))?
    }

    pub async fn mempool(&self) -> Result<Vec<Transaction>> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Mempool(tx))
            .map_err(|_| anyhow!("node stopped"))?;
        rx.await.map_err(|_| anyhow!("node stopped"))
    }

    /// The mempool's transactions with these hashes, for wallets looking
    /// for payments before a block confirms them. Any that left the pool
    /// (mined or dropped) are left out.
    pub async fn mempool_txs(&self, hashes: Vec<[u8; 32]>) -> Result<Vec<Transaction>> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::MempoolTxs(hashes, tx))
            .map_err(|_| anyhow!("node stopped"))?;
        rx.await.map_err(|_| anyhow!("node stopped"))
    }

    pub fn set_mining(&self, to: Option<StealthAddress>) {
        let _ = self.commands.send(Command::SetMining(to));
    }

    pub fn dial(&self, addr: Multiaddr) {
        let _ = self.commands.send(Command::Dial(addr));
    }

    /// Hands the node a verified-anchor record (it re-verifies it).
    pub async fn submit_anchor(&self, record: AnchorRecord) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::SubmitAnchor(record, tx))
            .map_err(|_| anyhow!("node stopped"))?;
        rx.await.map_err(|_| anyhow!("node stopped"))?
    }

    pub async fn anchors(&self) -> Result<Vec<AnchorRecord>> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Anchors(tx))
            .map_err(|_| anyhow!("node stopped"))?;
        rx.await.map_err(|_| anyhow!("node stopped"))
    }

    pub fn shutdown(&self) {
        let _ = self.commands.send(Command::Shutdown);
    }
}

// ── Internal plumbing ───────────────────────────────────────────────────────

enum TxReply {
    Rpc(oneshot::Sender<Result<()>>),
    Light(oneshot::Sender<LightResponse>),
}

impl TxReply {
    fn send(self, result: Result<()>) {
        match self {
            TxReply::Rpc(s) => {
                let _ = s.send(result);
            }
            TxReply::Light(s) => {
                let _ = s.send(match result {
                    Ok(()) => LightResponse::success(serde_json::json!({ "accepted": true })),
                    Err(e) => LightResponse::error(format!("{e:#}")),
                });
            }
        }
    }
}

/// Who handed the node anchor records, and so who hears about them.
enum AnchorSource {
    /// Gossip: forged evidence gets the peer banned.
    Peer(PeerId),
    /// The RPC, waiting for the verdict.
    Rpc(oneshot::Sender<Result<()>>),
    /// The node's anchor store.
    File,
}

/// Anchor records waiting for verification.
struct AnchorBatch {
    source: AnchorSource,
    records: Vec<AnchorRecord>,
    /// Digests of `records`, held in `Node::anchors_in_flight`.
    digests: Vec<[u8; 32]>,
}

/// Identifies a record with its exact evidence, so a forged copy of a
/// checkpoint's record cannot shadow the genuine one while both wait.
fn record_digest(record: &AnchorRecord) -> [u8; 32] {
    crate::core::types::hash(&bincode::serialize(record).unwrap_or_default())
}

enum TxOrigin {
    /// Fluff-phase gossip.
    Gossip(Option<PeerId>),
    /// Dandelion++ stem hop.
    Stem(PeerId),
    /// Submitted locally (RPC or light client).
    Local(TxReply),
}

enum Internal {
    BlockValidated {
        parent: [u8; 32],
        batch: Batch,
        from: Option<PeerId>,
        result: Result<State>,
    },
    OrphanChecked {
        batch: Batch,
        from: Option<PeerId>,
        pow_ok: bool,
    },
    /// A block on the block at `parent` (below the tip) applied to the state
    /// there: the state it leaves, and the timestamps up to and including
    /// it.
    ForkBlockChecked {
        parent: u64,
        batch: Batch,
        from: Option<PeerId>,
        result: std::result::Result<(State, Vec<u64>), ForkCheckError>,
    },
    /// The state after the block `parent`, derived from undo records for an
    /// orphan base, with the timestamps up to and including that block.
    OrphanBaseDerived {
        parent: [u8; 32],
        result: Result<(State, Vec<u64>)>,
    },
    TxValidated {
        tx: Transaction,
        origin: TxOrigin,
        result: Result<()>,
    },
    HeadersVerified {
        session: u64,
        chunk: Vec<BatchHeader>,
        result: Result<()>,
    },
    ForkState {
        session: u64,
        /// The state and the PQ set at the fork point, derived together: a
        /// state without its set is what a reorg must never validate against.
        /// The flag says the set was rebuilt because the tip's is wrong.
        result: Result<(State, LactUtxoSet, bool)>,
    },
    SnapshotReady {
        checkpoint_id: [u8; 32],
        result: Result<Arc<Vec<u8>>>,
    },
    BatchesApplied {
        session: u64,
        source: PeerId,
        candidate: State,
        timestamps: VecDeque<u64>,
        applied: Vec<Batch>,
        /// What each applied block changed (`State::effects`), for storage.
        effects: Vec<Arc<crate::core::types::BlockEffects>>,
        /// The PQ payload of each applied block, when it carried one.
        payloads: Vec<Option<LactBatch>>,
        /// The PQ undo each payload needs to be rolled back, captured against
        /// the set as it stood before that block.
        undos: Vec<Option<crate::storage::LactUndo>>,
        /// The PQ set after the chunk.
        lact: LactUtxoSet,
        error: Option<String>,
    },
    AnchorsChecked {
        source: AnchorSource,
        digests: Vec<[u8; 32]>,
        verified: Vec<AnchorRecord>,
        /// Records that failed, with why.
        faults: Vec<(String, RecordFault)>,
    },
    AnchorStoreRead {
        records: Vec<AnchorRecord>,
        offset: u64,
    },
    /// New midstate headers from the feeder, proof of work checked.
    RelayFed(MidstateHeaders),
    /// A request served off the event loop; `channel` is `None` for light
    /// clients, which were answered directly.
    Served {
        peer: PeerId,
        reply: Option<(ResponseChannel<Message>, Message)>,
    },
    /// A PQ block validated against the tip it was started on.
    LactBlockValidated {
        parent: [u8; 32],
        block: Box<LactBatch>,
        from: Option<PeerId>,
        result: std::result::Result<(State, LactUtxoSet), String>,
    },
    /// A PQ transaction checked against the confirmed set off the event loop.
    /// `pool` is the pool *after* the insertion when it was admitted.
    LactTxChecked {
        tx: Box<LactTx>,
        from: Option<PeerId>,
        pool: Option<Box<LactMempool>>,
        result: std::result::Result<[u8; 32], String>,
    },
    /// A PQ block checked on the state and PQ set at an earlier parent.
    LactForkChecked {
        parent: u64,
        block: Box<LactBatch>,
        from: Option<PeerId>,
        result: std::result::Result<(State, Vec<u64>, LactUtxoSet, LactUtxoSet), ForkCheckError>,
    },
    /// The PQ set rebuilt from stored blocks, for the tip it was started on.
    LactRebuilt {
        tip: [u8; 32],
        result: Result<LactUtxoSet>,
    },
}

/// Whether a block's PQ transactions must be applied with it, given the header
/// the peer sent.
///
/// A block with no payload is the legacy fold of its body: its header's
/// `post_tx_midstate` **is** what `fold_block` computes. A block carrying PQ
/// transactions commits to `lact_root` on top of that, so the two differ — and
/// that difference is the only signal a syncing node has, since the payload is
/// not in `Message::Batch`. It costs one hash per block and decides whether
/// this node has to ask for something over the PQ lane before it can apply the
/// chunk.
pub(crate) fn lact_payload_needed(batch: &Batch, header: &BatchHeader) -> bool {
    header.post_tx_midstate != crate::core::types::fold_block(&header.prev_midstate, batch)
}

/// Whether `block` is the block `header` commits to.
///
/// `LACT_BATCHES` is keyed by height, and a height is a position, not an
/// identity: a payload row left above the tip by a branch the chain left
/// belongs to that branch, not to this one. The chunk's `header` has already
/// passed the proof-of-work check, so its `post_tx_midstate` is the one
/// commitment a payload has to reproduce: a row whose block hashes to a
/// different header is not this block's payload.
pub(crate) fn lact_payload_matches(header: &BatchHeader, block: &LactBatch) -> bool {
    let Ok(Some(root)) = block.pq_root() else {
        return false;
    };
    if block.batch.prev_midstate != header.prev_midstate {
        return false;
    }
    let mut derived = block.batch.header_with_pq(Some(root));
    derived.height = header.height;
    compute_header_hash(&derived) == compute_header_hash(header)
}

/// The payload this node already holds at `header.height`, if it is the block
/// `header` commits to.
///
/// `None` for a legacy row, a missing row, and a stale row whose block hashes
/// to another header: all three mean the payload still has to be asked for
/// over the PQ lane, which overwrites the row with the answer.
pub(crate) fn stored_lact_payload(storage: &Storage, header: &BatchHeader) -> Option<LactBatch> {
    match storage.load_lact_batch(header.height) {
        Ok(Some(block)) if !block.txs.is_empty() && lact_payload_matches(header, &block) => {
            Some(block)
        }
        _ => None,
    }
}

/// The PQ payload the chain holds at `height`, if it holds one.
///
/// `LACT_BATCHES` is keyed by height, and a height is a position, not an
/// identity: a row another branch left here is not this chain's block, and
/// replaying or serving it would put coins no block on this chain created into
/// a set or a wallet. Held against the committed header, it is.
///
/// # Postconditions
/// - `Ok(Some(block))` when the row is the block `HEADERS[height]` commits to.
/// - `Ok(None)` when the height carries no PQ payload at all.
/// - `Err` when a row exists but is not that block, or when there is a row and
///   no header at all (a row above the tip belongs to another branch).
pub(crate) fn committed_lact_payload(
    storage: &Storage,
    height: u64,
) -> Result<Option<LactBatch>> {
    let Some(block) = storage.lact_payload_at(height)? else {
        return Ok(None);
    };
    let Some(header) = storage.load_header(height)? else {
        bail!(
            "PQ payload at {height} has no header: it belongs to a branch this chain does not have"
        );
    };
    if !lact_payload_matches(&header, &block) {
        bail!("PQ payload at {height} is not the block the chain holds: refusing another branch's block");
    }
    Ok(Some(block))
}

/// Who to ask for a sync chunk's PQ payload the `asks`-th time: the peer that
/// served the chunk first, then each of the `others` in turn.
///
/// A peer can hold the chain's blocks and still have lost a payload (before
/// v2.2.1 a rejected branch overwrote it), so asking only the chunk's source
/// made one bad row on one peer the end of every sync from it.
fn payload_peer(source: PeerId, others: &[PeerId], asks: usize) -> PeerId {
    match asks % (others.len() + 1) {
        0 => source,
        n => others[n - 1],
    }
}

/// Why the PQ set could not be rebuilt from stored blocks.
#[derive(Debug)]
pub(crate) enum LactRebuildError {
    /// These heights have no payload row, or hold another branch's: the set can
    /// be rebuilt once a peer has served the blocks the chain holds there.
    Missing(Vec<u64>),
    /// The stored chain cannot produce the set at all.
    Impossible(String),
}

impl std::fmt::Display for LactRebuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(heights) => write!(
                f,
                "the PQ payloads of {} block(s) have to be fetched again (first at height {})",
                heights.len(),
                heights.first().copied().unwrap_or_default()
            ),
            Self::Impossible(why) => write!(f, "the PQ set cannot be rebuilt: {why}"),
        }
    }
}

impl std::error::Error for LactRebuildError {}

/// The PQ set after `height` blocks, replayed forward from the payloads the
/// chain committed to rather than rolled back from a set this node kept.
///
/// Exists because a rollback is only as good as the set it starts from, and
/// v2.2.1 stored sets that had lost coins (every sync longer than one chunk).
/// The blocks are still right: each row is held against its committed header,
/// so this is the set every other node has, whatever this one stored.
///
/// `h_pq` is the height from which every block must carry a payload.
///
/// # Postconditions
/// - `Ok(set)` with every payload below `height` applied in order.
/// - `LactRebuildError::Missing` names *every* height whose row is absent or is
///   not the chain's block, so they can be fetched in one go.
/// - `LactRebuildError::Impossible` on a database that starts above `h_pq`
///   (nothing below the snapshot to replay) or whose blocks do not apply.
pub(crate) fn rebuild_lact_set(
    storage: &Storage,
    ctx: LactContext,
    height: u64,
    h_pq: u64,
) -> Result<LactUtxoSet> {
    use rayon::prelude::*;
    if let Some(base) = storage.base()? {
        if base.height > h_pq && height > h_pq {
            return Err(LactRebuildError::Impossible(format!(
                "the database starts at height {}, after PQ activation",
                base.height
            ))
            .into());
        }
    }
    let mut heights = storage.lact_payload_heights(height.min(h_pq))?;
    heights.extend(h_pq..height);

    let mut set = LactUtxoSet::new(ctx);
    let mut missing: Vec<u64> = Vec::new();
    // Decoding dominates, so it runs in parallel; a bounded run at a time keeps
    // a long chain's payloads from all being in memory at once.
    for run in heights.chunks(128) {
        let blocks: Vec<(u64, Option<LactBatch>)> = run
            .par_iter()
            .map(|&h| match committed_lact_payload(storage, h) {
                Ok(Some(block)) => Ok((h, Some(block))),
                Ok(None) => {
                    // No row is right only for a block that never had a payload.
                    let legacy = match (storage.load_batch(h)?, storage.load_header(h)?) {
                        (Some(batch), Some(header)) if !lact_payload_needed(&batch, &header) => {
                            Some(LactBatch::legacy(batch))
                        }
                        _ => None,
                    };
                    Ok((h, legacy))
                }
                Err(_) => Ok((h, None)),
            })
            .collect::<Result<_>>()?;
        for (h, block) in blocks {
            let Some(block) = block else {
                missing.push(h);
                continue;
            };
            if !missing.is_empty() {
                continue; // only the list of missing heights is wanted now
            }
            for tx in &block.txs {
                set.apply_committed(h, tx).map_err(|e| {
                    LactRebuildError::Impossible(format!(
                        "a PQ transaction at height {h} does not apply: {e}"
                    ))
                })?;
            }
        }
    }
    if !missing.is_empty() {
        return Err(LactRebuildError::Missing(missing).into());
    }
    Ok(set)
}

/// The PQ set after `height` blocks: rolled back from the tip's set when that
/// is `trusted` and the undo records agree with it, else rebuilt.
///
/// # Postconditions
/// - `Ok((set, rebuilt))`; `rebuilt` says the tip's set was not used, i.e. that
///   it is not to be relied on.
pub(crate) fn lact_set_at(
    storage: &Storage,
    tip_set: &LactUtxoSet,
    trusted: bool,
    tip: u64,
    height: u64,
) -> Result<(LactUtxoSet, bool)> {
    if trusted {
        match storage.lact_at(tip_set, tip, height) {
            Ok(set) => return Ok((set, false)),
            Err(e) => tracing::warn!(
                "The stored PQ set does not roll back to height {height} ({e:#}); rebuilding it from the chain's blocks"
            ),
        }
    }
    let ctx = tip_set.context().clone();
    rebuild_lact_set(storage, ctx, height, crate::core::turnstile::H_PQ).map(|set| (set, true))
}

/// Whether two PQ sets hold the same coins.
fn same_lact_set(a: &LactUtxoSet, b: &LactUtxoSet) -> bool {
    a.len() == b.len() && a.iter().all(|(outpoint, _)| b.contains(outpoint))
}

/// A PQ set that is known to disagree with the chain, and what is being done
/// about it.
#[derive(Default)]
struct LactRepair {
    /// Heights whose payload has to come from a peer first.
    missing: BTreeSet<u64>,
    /// When each missing height was last asked for.
    asked_at: HashMap<u64, Instant>,
    /// Requests in flight, and the height each is for.
    requests: HashMap<OutboundRequestId, u64>,
    /// A rebuild is running off the event loop.
    running: bool,
    /// The stored chain cannot produce the set: nothing more to try until a
    /// sync replaces it.
    stuck: bool,
}

/// Checks a PQ block on the state and PQ set at `parent`, and returns what
/// taking it would leave.
///
/// Exists as a function so the fork path can be tested without a swarm: it is
/// exactly the `state_at` + `lact_at` + `apply_lact_batch` the node runs on a
/// worker, in that order, so a bug in any of the three fails here first.
///
/// # Postconditions
/// - `Ok((state, timestamps, before, after))` for a block that applies on its
///   parent; `after` is the PQ set the block leaves.
/// - `Err(Unavailable)` if the parent's state or PQ set cannot be derived,
///   which says nothing about the block; `Err(Invalid)` if the block does not
///   apply (work first, then proofs).
fn check_lact_fork(
    storage: &Storage,
    tip: &State,
    tip_set: &LactUtxoSet,
    parent: u64,
    block: &LactBatch,
) -> std::result::Result<(State, Vec<u64>, LactUtxoSet, LactUtxoSet), ForkCheckError> {
    let (mut state, timestamps) =
        derive_state_after(storage, tip, parent).map_err(ForkCheckError::Unavailable)?;
    let mut set = storage
        .lact_at(tip_set, tip.height, parent + 1)
        .map_err(ForkCheckError::Unavailable)?;
    let before = set.clone();
    apply_lact_batch(&mut state, &mut set, block, &timestamps)
        .map_err(ForkCheckError::Invalid)?;
    Ok((state, timestamps, before, set))
}

/// Rewinds `current` to the fork point and replays the branch's payloads up to
/// `new_height`, each held against the header the chain stores at its height.
///
/// # Postconditions
/// - `Ok(set)` = `lact_at(current, old_tip, fork)` plus every payload in
///   `fork..new_height` that is the block the chain holds there.
/// - `Err` if the fork point cannot be derived, or if a row is not that block:
///   replaying another branch's payload would fold coins the chain never had
///   into the set, which is worse than refusing to rewind.
pub(crate) fn rewind_lact_to(
    storage: &Storage,
    current: &LactUtxoSet,
    fork: u64,
    old_tip: u64,
    new_height: u64,
) -> Result<LactUtxoSet> {
    let mut set = storage.lact_at(current, old_tip, fork)?;
    for h in fork..new_height {
        // `None` is a legacy block with nothing to replay; `Err` is a row that
        // belongs to another branch, which is exactly what must not be folded
        // in.
        let Some(block) = committed_lact_payload(storage, h)? else {
            continue;
        };
        for tx in &block.txs {
            set.validate_and_apply_at(h, tx)
                .map_err(|e| anyhow!("PQ transaction at height {h} no longer applies: {e}"))?;
        }
    }
    Ok(set)
}

/// The PQ set a branch leaves: `base` (the set at the fork point) with every
/// payload in `fork..new_height` applied in order.
///
/// `base` has to be taken **before** the blocks are committed. A commit
/// rewrites the undo record at each replaced height, and the PQ section of a
/// replaced block is what `lact_at` needs to undo it — so a rewind derived
/// after the commit would see the new branch's undos and silently keep the old
/// branch's coins.
///
/// # Postconditions
/// - `Ok(set)` with every block in `fork..new_height` that carried a payload
///   applied in order.
/// - `Err` if a payload no longer applies, or if a row is not the block the
///   chain holds at its height.
pub(crate) fn lact_replay_branch(
    storage: &Storage,
    base: LactUtxoSet,
    fork: u64,
    new_height: u64,
) -> Result<LactUtxoSet> {
    let mut set = base;
    for h in fork..new_height {
        let Some(block) = committed_lact_payload(storage, h)? else {
            continue;
        };
        for tx in &block.txs {
            set.validate_and_apply_at(h, tx)
                .map_err(|e| anyhow!("PQ transaction at height {h} no longer applies: {e}"))?;
        }
    }
    Ok(set)
}

struct OrphanPool {
    by_parent: HashMap<[u8; 32], Vec<Batch>>,
    order: VecDeque<[u8; 32]>,
}

impl OrphanPool {
    fn new() -> Self {
        Self {
            by_parent: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn insert(&mut self, batch: Batch) {
        let parent = batch.prev_header_hash;
        let list = self.by_parent.entry(parent).or_default();
        if list
            .iter()
            .any(|b| b.extension.final_hash == batch.extension.final_hash)
            || list.len() >= ORPHANS_PER_PARENT
        {
            return;
        }
        list.push(batch);
        if list.len() == 1 {
            self.order.push_back(parent);
        }
        if self.order.len() > ORPHAN_LIMIT {
            for _ in 0..ORPHAN_LIMIT / 2 {
                if let Some(k) = self.order.pop_front() {
                    self.by_parent.remove(&k);
                }
            }
        }
    }

    fn take_children(&mut self, parent: &[u8; 32]) -> Vec<Batch> {
        self.order.retain(|p| p != parent);
        self.by_parent.remove(parent).unwrap_or_default()
    }
}

/// Where this node builds for the tip it was worked out for: on the tip, or
/// past a run of other producers' over-cap blocks (`core::orphan`).
#[derive(Default)]
struct OrphanPlan {
    /// The tip this plan is for.
    tip: [u8; 32],
    /// The run's base, once its state is to hand. `None` while there is no
    /// run to orphan, or while the base's state is being derived.
    base: Option<Arc<OrphanBase>>,
    /// This node's own miner tried the base for this tip, and its block
    /// there would not have counted in full or outweighed the tip.
    declined: bool,
    /// Whether this node's own miner has said it is building on the base.
    announced: bool,
    /// The parent whose state is being derived from undo records, and the
    /// last state derived that way, kept until a plan uses it.
    deriving: Option<[u8; 32]>,
    derived: Option<(State, Vec<u64>)>,
}

/// Blocks on an earlier parent than the tip (`Node::check_fork_block`)
/// checked at once.
const MAX_FORK_CHECKS: usize = 4;

/// Why a block on an earlier parent was not taken.
enum ForkCheckError {
    /// It does not apply on its parent: the block is invalid.
    Invalid(anyhow::Error),
    /// Its parent's state could not be worked out (the chain was
    /// reorganised meanwhile, say): nothing is known about the block.
    Unavailable(anyhow::Error),
}

/// The state after the block at height `parent`, from undo records below
/// `current` (the tip when asked), and the timestamps up to and including
/// that block.
fn derive_state_after(
    storage: &Storage,
    current: &State,
    parent: u64,
) -> Result<(State, Vec<u64>)> {
    let state = storage.state_at(current, parent + 1)?;
    let timestamps = storage.load_timestamps(parent + 1, DIFFICULTY_LOOKBACK)?;
    Ok((state, timestamps))
}

/// What `on_headers` decided, acted on once the session is back in place.
enum HeaderStep {
    Continue,
    Ban(&'static str),
    Abort(&'static str, Blame),
    Restart { step_back: u64, allow_resume: bool },
}

pub struct Node {
    config: NodeConfig,
    state: State,
    timestamps: VecDeque<u64>,
    state_cache: BTreeMap<u64, (State, VecDeque<u64>)>,
    storage: Storage,
    network: Network,
    mempool: Mempool,
    /// The PQ UTXO set as of the tip.
    lact: Arc<LactUtxoSet>,
    /// PQ transactions waiting for a block.
    lact_pool: LactMempool,
    /// What the handle answers PQ questions from.
    lact_view: Arc<RwLock<LactView>>,
    /// Set when the PQ set could not be kept in step with the chain: PQ work
    /// is then refused rather than validated against a set that disagrees.
    lact_error: Option<String>,
    /// Set while the PQ set is known to disagree with the chain and is being
    /// rebuilt: nothing may be validated against it, and a sync starts from a
    /// set rebuilt at its own fork point.
    lact_repair: Option<LactRepair>,
    /// Wallets waiting to hear whether their PQ transaction was queued.
    lact_tx_replies: HashMap<[u8; 32], oneshot::Sender<Result<[u8; 32]>>>,
    /// The PQ payload the current mining template commits to (empty for a
    /// legacy template), kept so the mined block can be handed back with it.
    mining_lact: Vec<LactTx>,
    /// Migration pairs waiting for a block, held whole.
    migration_pool: crate::core::lact::migration::MigrationPool,
    /// Whether this producer has already said it has no `--mine-to-pq` and so
    /// stops at activation; keeps the tick from repeating the warning.
    warned_no_pq_payout: bool,
    /// PQ payloads an ended session had received and not committed. The next
    /// session starts with them, so a link too slow to bring a whole chunk
    /// within one session still gets through it. Each was checked against a
    /// verified header, and is checked again before it is used.
    kept_payloads: std::collections::BTreeMap<u64, LactBatch>,
    /// PQ payload requests in flight: by request id, the height asked for and
    /// when. A height asked for again keeps its earlier request here, whose
    /// answer is as good when it comes late. A `LactMessage::Block` reply that belongs to one is stored where
    /// the chunk will look; an answer that does not match the verified header
    /// is refused instead.
    lact_requests: HashMap<OutboundRequestId, (u64, Instant)>,
    /// Heights whose PQ payload the lane has failed to deliver this session —
    /// a missing answer, or a block that is not the one the verified header
    /// commits to — counted so the chunk cannot ask for one forever.
    lact_refusals: HashMap<u64, u32>,
    /// The payload-request budget this node keeps per peer, so one chunk
    /// cannot overrun what the peer admits per window and lose payloads to
    /// `Pong`.
    lact_ask_rates: HashMap<PeerId, LactRate>,
    reorg_cache: ReorgCache,
    stem_pool: HashMap<[u8; 32], (Transaction, Instant)>,
    seen_txs: HashSet<[u8; 32]>,
    seen_order: VecDeque<[u8; 32]>,
    validating_txs: HashSet<[u8; 32]>,
    peer_tx_counts: HashMap<PeerId, (u32, Instant)>,
    peer_tips: HashMap<PeerId, (u64, u128)>,
    orphans: OrphanPool,
    orphan_checking: HashSet<[u8; 32]>,
    recent_blocks: VecDeque<[u8; 32]>,
    block_validation: Option<[u8; 32]>,
    block_queue: VecDeque<(Batch, Option<PeerId>)>,
    /// Blocks on an earlier parent being checked (`check_fork_block`).
    fork_checking: HashSet<[u8; 32]>,
    /// Where this node builds (`core::orphan`).
    orphan: OrphanPlan,
    sync: Option<SyncSession>,
    next_session_id: u64,
    sync_stats: SyncStats,
    sync_record: SyncRecord,
    batch_sources: HashSet<PeerId>,
    miner: Miner,
    mined_rx: mpsc::UnboundedReceiver<MinedBlock>,
    addr_book: AddressBook,
    /// Since when the node has had no peers, and when it last said so.
    alone_since: Option<Instant>,
    alone_warned: Option<Instant>,
    amino: Option<(AminoHandle, mpsc::Receiver<Vec<String>>)>,
    internal_tx: mpsc::UnboundedSender<Internal>,
    internal_rx: mpsc::UnboundedReceiver<Internal>,
    commands: mpsc::UnboundedReceiver<Command>,
    info: Arc<RwLock<NodeInfo>>,
    last_tip_change: Instant,
    /// Miners waiting to hear what became of a submitted block.
    block_replies: HashMap<[u8; 32], Vec<oneshot::Sender<Result<()>>>>,
    finality: FinalityTracker,
    /// Anchor verification: running jobs, waiting batches, peers with a
    /// batch waiting or running, digests of the records in either, and the
    /// Midstate headers already verified.
    anchor_jobs: usize,
    anchor_queue: VecDeque<AnchorBatch>,
    anchor_peers: HashSet<PeerId>,
    anchors_in_flight: HashSet<[u8; 32]>,
    checked_links: CheckedLinks,
    /// How far the anchor store has been read, whether a read is running,
    /// and how many of its batches are waiting or being verified.
    anchor_store_offset: u64,
    anchor_store_reading: bool,
    anchor_store_batches: usize,
    /// Requests being served off the event loop, per peer and in all.
    serving: HashMap<PeerId, usize>,
    serving_total: usize,
    /// Midstate headers to relay, from bond files and the midstate feeder.
    relay_feed: Arc<RwLock<RelayFeed>>,
    feeder: Option<tokio::task::JoinHandle<()>>,
    /// What this node's templates sign with (shared with its handle).
    mining_bond: Arc<RwLock<Option<crate::core::bond::MinerBond>>>,
    /// Co-bonds handed in while it runs, and the task working through them.
    co_bonds: Option<Arc<crate::co_bonds::CoBondBook>>,
    co_bonder: Option<tokio::task::JoinHandle<()>>,
    snapshot_cache: Option<([u8; 32], Arc<Vec<u8>>)>,
    snapshot_building: Option<[u8; 32]>,
}

/// "45 min", "2 h", "1 day": how long a ban lasts, for the log.
fn describe_duration(d: Duration) -> String {
    let secs = d.as_secs();
    if d == Duration::MAX {
        "as long as this node runs".to_string()
    } else if secs >= 86_400 && secs % 86_400 == 0 {
        match secs / 86_400 {
            1 => "1 day".to_string(),
            n => format!("{n} days"),
        }
    } else if secs >= 3600 && secs % 3600 == 0 {
        format!("{} h", secs / 3600)
    } else if secs >= 60 {
        format!("{} min", secs / 60)
    } else {
        format!("{secs} s")
    }
}

fn load_or_create_identity(dir: &std::path::Path) -> Result<Keypair> {
    let path = dir.join("identity.key");
    if let Ok(bytes) = std::fs::read(&path) {
        return Keypair::from_protobuf_encoding(&bytes).context("corrupt identity.key");
    }
    let kp = Keypair::generate_ed25519();
    std::fs::write(&path, kp.to_protobuf_encoding()?)?;
    Ok(kp)
}

/// The PQ set a node starts with: the stored one when it was written for this
/// tip, else one rebuilt from the stored blocks.
///
/// Runs at every start and costs nothing when the set is current. The rebuild
/// is what repairs a database a multi-chunk sync under v2.2.1 (or a reorg under
/// v2.2.0) left with a set that has lost coins.
///
/// # Postconditions
/// - `(set, None, None)` when `set` is the set the stored chain leaves.
/// - Otherwise the stored set, why it is not to be used, and the repair that
///   has to finish first.
fn load_checked_lact_set(
    storage: &Storage,
    state: &State,
) -> Result<(LactUtxoSet, Option<String>, Option<LactRepair>)> {
    let stored = storage.load_lact_utxos()?;
    if storage.lact_set_tip()? == Some(state.header_hash) {
        if let Some(set) = stored {
            return Ok((set, None, None));
        }
    }
    if state.height > crate::core::turnstile::H_PQ {
        tracing::info!(
            "Checking the PQ set against the chain's blocks up to height {} (once; this can take a minute)",
            state.height
        );
    }
    let ctx = LactContext::network();
    match rebuild_lact_set(storage, ctx.clone(), state.height, crate::core::turnstile::H_PQ) {
        Ok(set) => {
            let held = stored.as_ref().map_or(0, |s| s.len());
            if stored.as_ref().map_or(!set.is_empty(), |s| !same_lact_set(s, &set)) {
                tracing::warn!(
                    "The stored PQ set did not match the chain ({held} outputs, the chain's blocks leave {}): repaired",
                    set.len()
                );
            }
            if stored.is_some() || !set.is_empty() {
                storage.save_lact_utxos(&set)?;
            }
            Ok((set, None, None))
        }
        Err(e) => {
            let mut repair = LactRepair::default();
            repair.note(&e);
            let why = format!("the PQ set could not be checked against the chain: {e:#}");
            tracing::warn!("{why}");
            let set = stored.unwrap_or_else(|| LactUtxoSet::new(ctx));
            Ok((set, Some(why), Some(repair)))
        }
    }
}

impl LactRepair {
    /// Takes in why a rebuild failed: the heights to fetch, or that there is
    /// nothing to fetch.
    fn note(&mut self, e: &anyhow::Error) {
        match e.downcast_ref::<LactRebuildError>() {
            Some(LactRebuildError::Missing(heights)) => {
                self.missing.extend(heights.iter().copied())
            }
            _ => self.stuck = true,
        }
    }
}

impl Node {
    pub async fn new(config: NodeConfig) -> Result<(Node, NodeHandle)> {
        let storage = Storage::open(&config.data_dir)?;
        let keypair = load_or_create_identity(&config.data_dir)?;
        let mut network = Network::with_data_dir_options(
            keypair.clone(),
            config.listen.clone(),
            config.bootstrap.clone(),
            HashSet::new(),
            Some(&config.data_dir),
            !config.connect_only,
        )
        .await?;
        if let Some(addr) = &config.public_address {
            network.declare_public(addr.clone());
        }
        if let (Some(trusted), None) = (config.checkpoint, storage.load_meta()?) {
            bootstrap_from_checkpoint(&mut network, &storage, trusted, &config).await?;
        }
        let state = match storage.load_state()? {
            Some(s) => s,
            None => {
                let mut s = State::genesis();
                apply_batch(&mut s, Batch::genesis(), &[])?;
                storage.commit_chain(
                    0,
                    std::slice::from_ref(Batch::genesis()),
                    std::slice::from_ref(&s.effects),
                    &s,
                )?;
                s
            }
        };
        match (storage.base()?, storage.load_header(0)?) {
            (Some(base), _) if base.checkpoint.network == crate::core::types::network_anchor() => {}
            (None, Some(g)) if g.extension.final_hash == Batch::genesis().extension.final_hash => {}
            _ => {
                return Err(anyhow!(
                    "database belongs to a different network (genesis mismatch)"
                ))
            }
        }
        let timestamps: VecDeque<u64> = storage
            .load_timestamps(state.height, DIFFICULTY_LOOKBACK)?
            .into();
        let finality = FinalityTracker::new(config.finality.clone(), &storage.finality()?);

        let amino = if config.amino {
            match amino::spawn(keypair, crate::core::types::network_anchor()) {
                Ok(pair) => Some(pair),
                Err(e) => {
                    tracing::warn!("Amino DHT discovery unavailable: {}", e);
                    None
                }
            }
        } else {
            None
        };

        let (miner, mined_rx) = Miner::new(config.mining_threads);
        let (internal_tx, internal_rx) = mpsc::unbounded_channel();
        let (cmd_tx, commands) = mpsc::unbounded_channel();
        let addr_book = AddressBook::new(
            if config.connect_only {
                Vec::new()
            } else {
                storage.load_peers()?
            },
            &config.bootstrap,
        );

        // The PQ set as stored, or an empty one on a chain that has carried no
        // PQ block yet. Its pool verifies against the same context, so a
        // snapshot from another network is refused at load rather than
        // producing commitments that never match.
        let (lact, lact_error, lact_repair) = load_checked_lact_set(&storage, &state)?;
        let lact = Arc::new(lact);
        let lact_pool = LactMempool::new(lact.context().clone());
        let lact_view = Arc::new(RwLock::new(LactView {
            tip: state.height,
            utxos: lact.clone(),
            error: lact_error.clone(),
            ..Default::default()
        }));

        let info = Arc::new(RwLock::new(NodeInfo {
            peer_details: Vec::new(),
            dandelion: DandelionInfo::default(),
            state: state.clone(),
            peer_id: network.local_peer_id().to_string(),
            peers: Vec::new(),
            listen_addrs: Vec::new(),
            webrtc_addrs: Vec::new(),
            webrtc_listen: Vec::new(),
            syncing: false,
            mempool_count: 0,
            mempool_weight: 0,
            mining: config.mine_to.is_some(),
            hashes: 0,
            sync_stats: SyncStats::default(),
            finality: storage.finality()?,
            anchors_known: 0,
            banned: Vec::new(),
            orphan_base: None,
        }));
        // Headers the producer's bond files carry, for registrations the
        // relay cannot back yet. A live midstate node's view replaces them.
        let mut feed = RelayFeed::default();
        if let Some(bond) = &config.mining_bond {
            let carried = std::iter::once(&bond.midstate)
                .chain(bond.co_bonds.iter().map(|c| &c.midstate))
                .flatten();
            for headers in carried {
                feed.add(headers, false);
            }
        }
        let relay_feed = Arc::new(RwLock::new(feed));
        let mining_bond = Arc::new(RwLock::new(config.mining_bond.clone()));
        let co_bonds = config.mining_bond.clone().map(|started| {
            Arc::new(crate::co_bonds::CoBondBook::open(
                config.data_dir.join("co-bonds.json"),
                config.midstate_rpc.clone(),
                started,
                mining_bond.clone(),
                relay_feed.clone(),
                info.clone(),
            ))
        });
        let handle = NodeHandle {
            mining_bond: mining_bond.clone(),
            co_bonds: co_bonds.clone(),
            info: info.clone(),
            storage: storage.clone(),
            commands: cmd_tx,
            relay_feed: relay_feed.clone(),
            midstate_rpc: config.midstate_rpc.clone(),
            lact: lact_view.clone(),
        };

        let mut node = Node {
            config,
            state,
            timestamps,
            state_cache: BTreeMap::new(),
            storage,
            network,
            mempool: Mempool::new(),
            lact,
            lact_pool,
            lact_view,
            lact_error,
            lact_repair,
            lact_tx_replies: HashMap::new(),
            mining_lact: Vec::new(),
            migration_pool: crate::core::lact::migration::MigrationPool::new(),
            warned_no_pq_payout: false,
            kept_payloads: std::collections::BTreeMap::new(),
            lact_requests: HashMap::new(),
            lact_refusals: HashMap::new(),
            lact_ask_rates: HashMap::new(),
            reorg_cache: ReorgCache::default(),
            stem_pool: HashMap::new(),
            seen_txs: HashSet::new(),
            seen_order: VecDeque::new(),
            validating_txs: HashSet::new(),
            peer_tx_counts: HashMap::new(),
            peer_tips: HashMap::new(),
            orphans: OrphanPool::new(),
            orphan_checking: HashSet::new(),
            recent_blocks: VecDeque::new(),
            block_validation: None,
            block_queue: VecDeque::new(),
            fork_checking: HashSet::new(),
            orphan: OrphanPlan::default(),
            sync: None,
            next_session_id: 1,
            sync_stats: SyncStats::default(),
            sync_record: SyncRecord::default(),
            batch_sources: HashSet::new(),
            miner,
            mined_rx,
            addr_book,
            alone_since: None,
            alone_warned: None,
            amino,
            internal_tx,
            internal_rx,
            commands,
            info,
            last_tip_change: Instant::now(),
            block_replies: HashMap::new(),
            finality,
            anchor_jobs: 0,
            anchor_queue: VecDeque::new(),
            anchor_peers: HashSet::new(),
            anchors_in_flight: HashSet::new(),
            checked_links: CheckedLinks::default(),
            anchor_store_offset: 0,
            anchor_store_reading: false,
            anchor_store_batches: 0,
            serving: HashMap::new(),
            serving_total: 0,
            relay_feed,
            feeder: None,
            mining_bond,
            co_bonds,
            co_bonder: None,
            snapshot_cache: None,
            snapshot_building: None,
        };
        // Stored anchor records are read and verified in the background
        // once the node runs; the floor itself was persisted.
        node.cache_state();
        Ok((node, handle))
    }

    pub async fn run(mut self) -> Result<()> {
        tracing::info!(
            "Node started at height {} (tip {})",
            self.state.height,
            hex::encode(&self.state.header_hash[..8])
        );
        let mut fast = tokio::time::interval(Duration::from_millis(100));
        let mut poll = tokio::time::interval(self.config.poll_interval);
        let mut slow = tokio::time::interval(Duration::from_secs(60));
        for t in [&mut fast, &mut poll, &mut slow] {
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        }
        self.start_feeder();
        self.start_co_bonder();
        self.refresh_mining();
        self.publish_info();

        loop {
            let amino = &mut self.amino;
            let amino_rx = async move {
                match amino.as_mut() {
                    Some((_, rx)) => rx.recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                event = self.network.next_event() => self.handle_network_event(event).await,
                Some(cmd) = self.commands.recv() => {
                    if matches!(cmd, Command::Shutdown) {
                        self.miner.stop();
                        if let Some(feeder) = self.feeder.take() {
                            feeder.abort();
                        }
                        if let Some(co_bonder) = self.co_bonder.take() {
                            co_bonder.abort();
                        }
                        tracing::info!("Node shutting down");
                        return Ok(());
                    }
                    self.handle_command(cmd);
                }
                Some(mined) = self.mined_rx.recv() => {
                    if mined.job == self.miner.current_job() {
                        self.miner.stop();
                        tracing::info!("Mined block at height {}", self.state.height);
                        if self.mining_lact.is_empty() {
                            self.handle_new_batch(mined.batch, None);
                        } else {
                            // The template committed to these transactions, so
                            // the block is meaningless without them.
                            let block = LactBatch {
                                batch: mined.batch,
                                txs: std::mem::take(&mut self.mining_lact),
                            };
                            self.on_lact_block(block, None);
                        }
                    }
                }
                Some(msg) = self.internal_rx.recv() => self.handle_internal(msg),
                Some(addrs) = amino_rx => {
                    if !self.config.connect_only {
                        for a in addrs {
                            self.network.dial_addr(&a);
                        }
                    }
                }
                _ = fast.tick() => {
                    self.flush_stem_pool();
                    self.check_sync_timeouts();
                    // A chunk held for a PQ payload is retried as soon as the
                    // payload lands; this is what picks it up when nothing else
                    // arrives to trigger it.
                    self.try_apply_next();
                    self.drive_lact_repair();
                    if (self.config.mine_to.is_some() || self.config.mine_to_pq.is_some())
                        && !self.miner.is_running()
                        && !self.chain_syncing()
                    {
                        self.refresh_mining();
                    }
                    self.publish_info();
                }
                _ = poll.tick() => {
                    self.poll_peers();
                    self.read_anchor_store();
                    self.refresh_floor();
                }
                _ = slow.tick() => self.maintenance().await,
            }
        }
    }

    // ── Bookkeeping ─────────────────────────────────────────────────────

    fn publish_info(&mut self) {
        self.sync_stats.batch_sources = self.batch_sources.len();
        // Templates the RPC builds go where this node's own would.
        self.plan_orphaning();
        let mut info = self.info.write().expect("node info lock poisoned");
        info.state = self.state.clone();
        info.orphan_base = self
            .orphan
            .base
            .clone()
            .filter(|b| b.tip == self.state.header_hash);
        info.peers = self
            .network
            .connected_peers()
            .iter()
            .map(|p| p.to_string())
            .collect();
        info.peer_details = self
            .network
            .peer_details()
            .into_iter()
            .map(|(id, outbound, addr)| PeerDetail { id, outbound, addr })
            .collect();
        // Mirrors `route_stem` exactly: the explorer must not publish a
        // probability the node would not actually use.
        let outbound = self.network.outbound_peer_count().max(1) as u32;
        info.dandelion = DandelionInfo {
            outbound_peers: self.network.outbound_peer_count(),
            fluff_percent: (100 / outbound).clamp(2, 50),
            stem_timeout_secs: self.config.stem_timeout.as_secs(),
            stem_pool: self.stem_pool.len(),
            max_stem_pool: MAX_STEM_POOL,
        };
        info.listen_addrs = self
            .network
            .listen_addrs()
            .iter()
            .map(|a| a.to_string())
            .collect();
        info.webrtc_addrs = self.network.webrtc_addrs();
        info.webrtc_listen = self.network.webrtc_listen_addrs();
        info.syncing = self.chain_syncing();
        info.mempool_count = self.mempool.len();
        info.mempool_weight = self.mempool.total_weight();
        info.mining = self.config.mine_to.is_some();
        info.hashes = self.miner.hashes.load(std::sync::atomic::Ordering::Relaxed);
        info.sync_stats = self.sync_stats.clone();
        info.finality = self.storage.finality().unwrap_or_default();
        info.anchors_known = self.finality.len();
        info.banned = self.network.banned_peers();
        // The PQ peer count is read from the published view, and a peer that
        // connects or identifies does not touch the PQ set — so without this
        // the explorer's "PQ peers" tile showed whatever the count was the last
        // time a PQ event fired, which on an idle node is zero.
        if let Ok(mut view) = self.lact_view.write() {
            view.peers = self.network.lact_peer_count();
        }
    }

    fn cache_state(&mut self) {
        self.state_cache.insert(
            self.state.height,
            (self.state.clone(), self.timestamps.clone()),
        );
        while self.state_cache.len() > STATE_CACHE_SIZE {
            let first = *self.state_cache.keys().next().expect("non-empty");
            self.state_cache.remove(&first);
        }
    }

    fn remember_block(&mut self, hash: [u8; 32]) {
        self.recent_blocks.push_back(hash);
        while self.recent_blocks.len() > 256 {
            self.recent_blocks.pop_front();
        }
    }

    fn mark_tx_seen(&mut self, hash: [u8; 32]) -> bool {
        if !self.seen_txs.insert(hash) {
            return false;
        }
        self.seen_order.push_back(hash);
        while self.seen_order.len() > SEEN_TX_LIMIT {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen_txs.remove(&old);
            }
        }
        true
    }

    /// Bans a misbehaving peer for `NodeConfig::ban_duration` (longer if it
    /// was banned before: `network::bans`) and forgets its addresses.
    fn ban_peer(&mut self, peer: PeerId, reason: &str) {
        if self.network.is_banned(&peer) {
            // Several of its messages can fail at once; one ban is enough.
            self.network.disconnect_peer(peer);
            return;
        }
        let lasts = self
            .network
            .ban_peer(peer, reason, self.config.ban_duration);
        tracing::warn!(
            "Banning peer {} for {}: {}",
            peer,
            describe_duration(lasts),
            reason
        );
        self.addr_book.forget_peer(&peer);
        // Gone before the session ends, so the next one cannot pick it.
        self.peer_tips.remove(&peer);
        if self.sync.as_ref().map_or(false, |s| s.peer == peer) {
            // Whatever it made us verify is suspect; do not resume from it.
            let _ = self.storage.clear_sync_headers();
            self.abort_sync("sync peer banned", Blame::None);
        }
    }

    /// A peer of another network (a midstate node: same transports, often
    /// the same machine) is dropped, forgotten, and not dialled or let in
    /// for a day. It did nothing wrong; it is just not ours.
    fn drop_foreign_peer(&mut self, peer: PeerId) {
        if self.network.is_banned(&peer) {
            self.network.disconnect_peer(peer);
            return;
        }
        self.network
            .ban_peer(peer, "speaks none of our protocols", FOREIGN_BAN);
        let forgotten = self.addr_book.forget_peer(&peer);
        self.peer_tips.remove(&peer);
        tracing::info!(
            "Dropped {}: it speaks none of midwimble's protocols (a midstate node?); \
             not dialling it for a day{}",
            peer,
            if forgotten > 0 {
                format!(", and its {forgotten} address(es) are forgotten")
            } else {
                String::new()
            }
        );
    }

    fn respond(&mut self, channel: Option<ResponseChannel<Message>>, msg: Message) {
        if let Some(ch) = channel {
            self.network.respond(ch, msg);
        }
    }

    fn ack(&mut self, channel: Option<ResponseChannel<Message>>) {
        self.respond(channel, Message::Pong { nonce: 0 });
    }

    fn state_info(&self) -> Message {
        Message::StateInfo {
            height: self.state.height,
            depth: self.state.depth,
            weight: self.state.weight(),
            mw_midstate: self.state.mw_midstate,
        }
    }

    fn poll_peers(&mut self) {
        let info = self.state_info();
        for peer in self.network.connected_peers() {
            self.network.send(peer, info.clone());
            self.network.send(peer, Message::GetState);
        }
        // The operator's `--peer`s are kept connected: redialled whenever
        // they are not (a seed that was restarting when this node started,
        // or that restarted since).
        for (addr, peer) in self.addr_book.pinned().to_vec() {
            if !self.network.is_connected(&peer) {
                if let Ok(a) = addr.parse() {
                    self.network.dial_trusted(a);
                }
            }
        }
        if !self.config.connect_only
            && self.network.outbound_peer_count() < TARGET_OUTBOUND_PEERS
        {
            let network = &self.network;
            let picks = self.addr_book.pick(3, |p| {
                network.is_connected(p) || network.is_dialing(p) || network.is_banned(p)
            });
            for a in picks {
                self.network.dial_addr(&a);
            }
            if let Some(peer) = self.network.random_peer() {
                self.network.send(peer, Message::GetAddr);
            }
        }
        self.check_alone();
    }

    /// Says so when the node has had no peers for a while: it is on a chain
    /// of its own, and what it mines (or hands its pool and miners to mine)
    /// is likely to be orphaned when it finds the network again.
    fn check_alone(&mut self) {
        if !self.network.connected_peers().is_empty() {
            if self.alone_warned.is_some() {
                tracing::info!("Peers again: {}", self.network.connected_peers().len());
            }
            self.alone_since = None;
            self.alone_warned = None;
            return;
        }
        let since = *self.alone_since.get_or_insert_with(Instant::now);
        let due = self
            .alone_warned
            .map_or(true, |t| t.elapsed() >= ALONE_WARN_EVERY);
        if since.elapsed() >= ALONE_WARN_AFTER && due {
            self.alone_warned = Some(Instant::now());
            let (proven, heard) = self.addr_book.counts();
            tracing::warn!(
                "No peers for {} min: this node cannot hear the network, and blocks mined on it \
                 now are likely to be orphaned when it reconnects ({} known and {} unchecked \
                 addresses, {} pinned, {} peers banned; see `banned` in /state)",
                since.elapsed().as_secs() / 60,
                proven,
                heard,
                self.addr_book.pinned().len(),
                self.network.banned_peers().len()
            );
        }
    }

    async fn maintenance(&mut self) {
        self.network.gc_stale_light_peers().await;
        self.network.maintain_relays();
        // A `--connect-only` node keeps whatever book its earlier runs left
        // untouched: it neither loads that book nor saves its empty one back.
        if !self.config.connect_only {
            if let Err(e) = self.storage.save_peers(&self.addr_book.to_save()) {
                tracing::debug!("Saving address book failed: {}", e);
            }
        }
        if let Some((handle, _)) = &self.amino {
            if self.network.nat_status() != crate::network::NatStatus::Private {
                let dialable: Vec<Multiaddr> = self
                    .network
                    .dialable_addrs()
                    .iter()
                    .filter_map(|a| a.parse().ok())
                    .collect();
                handle.announce(dialable);
            }
            if !self.config.connect_only
                && self.network.outbound_peer_count() < TARGET_OUTBOUND_PEERS
            {
                handle.discover();
            }
        }
    }

    // ── Commands ────────────────────────────────────────────────────────

    fn handle_command(&mut self, cmd: Command) {
        match cmd {
            Command::SubmitTransaction(tx, reply) => {
                self.validate_tx(tx, TxOrigin::Local(TxReply::Rpc(reply)))
            }
            Command::SubmitBlock(batch, reply) => self.submit_block(batch, reply),
            Command::Mempool(reply) => {
                let _ = reply.send(self.mempool.transactions());
            }
            Command::MempoolTxs(hashes, reply) => {
                let txs = hashes
                    .iter()
                    .filter_map(|h| self.mempool.get(h).cloned())
                    .collect();
                let _ = reply.send(txs);
            }
            Command::SetMining(to) => {
                self.config.mine_to = to;
                if self.config.mine_to.is_none() {
                    self.miner.stop();
                } else {
                    self.refresh_mining();
                }
            }
            Command::Dial(addr) => self.network.dial_trusted(addr),
            Command::SubmitAnchor(record, reply) => {
                self.queue_anchors(AnchorSource::Rpc(reply), vec![record])
            }
            Command::Anchors(reply) => {
                let _ = reply.send(self.finality.records(usize::MAX));
            }
            Command::SubmitLactTx(tx, reply) => {
                let id = match tx.id() {
                    Ok(id) => id,
                    Err(e) => {
                        let _ = reply.send(Err(anyhow!("transaction does not encode: {e}")));
                        return;
                    }
                };
                // The reply resolves when the pool decides, so a wallet hears
                // a refusal rather than a timeout.
                self.lact_tx_replies.insert(id, reply);
                self.on_lact_tx(tx, None);
            }
            Command::SubmitMigration { burn, mint, reply } => {
                let bundle = crate::core::lact::migration::MigrationBundle { burn, mint };
                let admitted = self.admit_migration(bundle, None);
                let _ = reply.send(admitted);
            }
            Command::LactBlocks {
                start,
                count,
                reply,
            } => {
                // Storage reads only: the set in memory holds the same payloads,
                // but a wallet wants them as they were *stored*, which is what
                // another node would have committed to.
                let mut out = Vec::with_capacity(count as usize);
                for height in start..start.saturating_add(count as u64) {
                    match self.storage.load_lact_batch(height) {
                        Ok(Some(block)) if !block.is_legacy() => out.push(Some(block)),
                        Ok(_) => out.push(None),
                        Err(e) => {
                            let _ = reply.send(Err(anyhow!("PQ payload at {height}: {e:#}")));
                            return;
                        }
                    }
                }
                let _ = reply.send(Ok(out));
            }
            Command::SubmitLactBlock(block, reply) => {
                let hash = block.batch.extension.final_hash;
                self.block_replies.entry(hash).or_default().push(reply);
                self.on_lact_block(block, None);
            }
            Command::LactTxs(ids, reply) => {
                let txs = ids
                    .iter()
                    .filter_map(|id| self.lact_pool.get(id).cloned())
                    .collect();
                let _ = reply.send(txs);
            }
            Command::LactSelect(max_txs, max_bytes, reply) => {
                let txs = if self.lact_ready().is_some() {
                    Vec::new()
                } else {
                    self.lact_pool.select_for_block(max_txs, max_bytes)
                };
                let _ = reply.send(txs);
            }
            Command::PqPayload { payout, reply } => {
                let mints: Vec<LactTx> = self
                    .migrations_for_block()
                    .into_iter()
                    .map(|b| b.mint)
                    .collect();
                let _ = reply.send(self.pq_payload_for(self.state.height, &payout, mints));
            }
            Command::PqPayloadWithMigrations { payout, reply } => {
                // One draw for both halves, at the height this node would build
                // on: `refresh_mining` selects the same way, so a template a
                // miner gets over RPC carries what the node's own miner would
                // have produced.
                let migrations: Vec<crate::core::lact::migration::MigrationBundle> =
                    self.migrations_for_block();
                let mints: Vec<LactTx> = migrations.iter().map(|m| m.mint.clone()).collect();
                let payload = self.pq_payload_for(self.state.height, &payout, mints);
                let _ = reply.send(payload.map(|txs| (migrations, txs)));
            }
            Command::Shutdown => {}
        }
    }

    // ── Network events ──────────────────────────────────────────────────

    async fn handle_network_event(&mut self, event: NetworkEvent) {
        match event {
            NetworkEvent::MessageReceived {
                peer,
                message,
                channel,
                request,
            } => {
                if let Some(id) = request {
                    if !self.answers_sync_request(id, &message) {
                        self.ban_peer(peer, "answered a sync request with something else");
                        return;
                    }
                }
                self.handle_message(peer, message, channel)
            }
            NetworkEvent::LactMessage {
                peer,
                message,
                channel,
                request,
            } => self.handle_lact_message(peer, message, channel, request),
            NetworkEvent::LactRequestFailed { peer, request } => {
                // Asked again at once, and of the next peer, rather than when
                // the retry window runs out.
                if let Some((height, _sent)) = self.lact_requests.remove(&request) {
                    tracing::debug!("PQ payload request for {} to {} failed", height, peer);
                    self.try_apply_next();
                }
            }
            NetworkEvent::LightRequest {
                peer,
                request,
                respond,
            } => {
                if let LightRequest::SubmitTransaction { tx_hex } = &request {
                    let decoded = hex::decode(tx_hex)
                        .map_err(anyhow::Error::from)
                        .and_then(|b| {
                            bincode::deserialize::<Transaction>(&b).map_err(anyhow::Error::from)
                        });
                    match decoded {
                        Ok(tx) => self.validate_tx(tx, TxOrigin::Local(TxReply::Light(respond))),
                        Err(e) => {
                            let _ =
                                respond.send(LightResponse::error(format!("bad transaction: {e}")));
                        }
                    }
                    return;
                }
                if request_reads_storage(&request) {
                    self.serve_light(peer, request, respond);
                    return;
                }
                let response = self.handle_light_request(peer, request);
                if response.ok {
                    self.network.observe_honest_light_peer(peer).await;
                }
                let _ = respond.send(response);
            }
            NetworkEvent::PeerConnected(peer, _) => {
                // Browser wallets (WebRTC) speak only the light protocols.
                // Asking one for its state fails as an unsupported protocol,
                // which would get it banned on the spot (midstate skips them
                // the same way).
                if self.network.is_light_peer(&peer) {
                    tracing::info!("Light client connected: {}", peer);
                    return;
                }
                // Its address is written down once it identifies as a
                // midwimble node (`PeerIdentified`), not before.
                self.network.send(peer, Message::GetState);
                if !self.config.connect_only {
                    self.network.send(peer, Message::GetAddr);
                }
                self.network.send(peer, Message::GetAnchors);
            }
            NetworkEvent::PeerDisconnected(peer) => {
                self.peer_tips.remove(&peer);
                self.peer_unavailable(peer);
            }
            NetworkEvent::RequestFailed(peer) => self.peer_unavailable(peer),
            NetworkEvent::ProtocolMismatch(peer) | NetworkEvent::ForeignPeer(peer) => {
                if !self.network.is_light_peer(&peer) {
                    self.drop_foreign_peer(peer)
                }
            }
            NetworkEvent::PeerIdentified {
                dialled, listening, ..
            } => {
                // Where this node reached a midwimble peer is proven; where
                // a peer says it listens is only heard, until dialled. A
                // `--connect-only` node keeps its pinned list and nothing else.
                if !self.config.connect_only {
                    if let Some(a) = dialled {
                        self.addr_book.proven(&a);
                    }
                    for a in listening {
                        self.addr_book.heard(&a);
                    }
                }
            }
            NetworkEvent::OutgoingConnectionFailed(addr) => self.addr_book.dial_failed(&addr),
        }
    }

    fn handle_message(
        &mut self,
        peer: PeerId,
        message: Message,
        channel: Option<ResponseChannel<Message>>,
    ) {
        match message {
            Message::GetState => {
                let info = self.state_info();
                self.respond(channel, info);
            }
            Message::StateInfo { height, weight, .. } => {
                self.ack(channel);
                self.on_state_info(peer, height, weight);
            }
            Message::GetHeaders {
                start_height,
                count,
            } => self.serve(peer, channel, move |storage| {
                let mut headers = storage
                    .load_headers(start_height, count.min(MAX_GETHEADERS_COUNT))
                    .unwrap_or_default();
                // Only a run from the height asked for: a node started from a
                // snapshot has no headers below it, and later ones alone
                // would look mislabelled.
                if headers.first().is_some_and(|h| h.height != start_height) {
                    headers.clear();
                }
                Message::Headers {
                    start_height,
                    headers,
                }
            }),
            Message::Headers {
                start_height,
                headers,
            } => {
                self.ack(channel);
                self.on_headers(peer, start_height, headers);
            }
            Message::GetBatches {
                start_height,
                count,
            } => {
                let limit = self.config.batch_response_bytes;
                self.serve(peer, channel, move |storage| Message::Batches {
                    start_height,
                    batches: storage
                        .load_batches(start_height, count.min(MAX_GETBATCHES_COUNT), limit)
                        .unwrap_or_default(),
                })
            }
            Message::Batches {
                start_height,
                batches,
            } => {
                self.ack(channel);
                self.on_batches(peer, start_height, batches);
            }
            Message::Batch(batch) => {
                self.ack(channel);
                self.handle_new_batch(batch, Some(peer));
            }
            Message::Transaction(tx) => {
                self.ack(channel);
                if !self.rate_limited(peer) {
                    self.handle_new_transaction(tx, Some(peer));
                }
            }
            Message::StemTransaction(tx) => {
                self.ack(channel);
                if !self.rate_limited(peer) {
                    self.handle_stem_transaction(tx, peer);
                }
            }
            Message::GetAddr => {
                let addrs = self.network.pex_addrs();
                self.respond(channel, Message::Addr(addrs));
            }
            Message::Addr(addrs) => {
                self.ack(channel);
                if self.config.connect_only {
                    return;
                }
                let need = self.network.outbound_peer_count() < TARGET_OUTBOUND_PEERS;
                for a in addrs.into_iter().take(crate::network::MAX_PEX_ADDRS) {
                    if let Ok(ma) = a.parse::<Multiaddr>() {
                        if crate::network::is_routable(&ma)
                            && crate::network::extract_peer_id(&ma).is_some()
                        {
                            if need {
                                self.network.dial_addr(&a);
                            }
                            self.addr_book.heard(&a);
                        }
                    }
                }
            }
            Message::GetAnchors => {
                let list = self
                    .finality
                    .records_within(MAX_ANCHORS_PER_MESSAGE, ANCHORS_RESPONSE_SOFT_LIMIT);
                self.respond(channel, Message::Anchors(list));
            }
            Message::Anchors(mut list) => {
                self.ack(channel);
                list.truncate(MAX_ANCHORS_PER_MESSAGE);
                self.queue_anchors(AnchorSource::Peer(peer), list);
            }
            Message::GetSnapshot {
                checkpoint_id,
                part,
            } => {
                let reply = self.snapshot_part(checkpoint_id, part);
                self.respond(channel, reply);
            }
            Message::SnapshotPart { .. } => self.ack(channel),
            Message::Ping { nonce } => self.respond(channel, Message::Pong { nonce }),
            Message::Pong { .. } => {}
        }
    }

    fn rate_limited(&mut self, peer: PeerId) -> bool {
        let now = Instant::now();
        let entry = self.peer_tx_counts.entry(peer).or_insert((0, now));
        if now.duration_since(entry.1).as_secs() >= TX_RATE_WINDOW_SECS {
            *entry = (0, now);
        }
        entry.0 += 1;
        entry.0 > MAX_TX_PER_PEER_PER_WINDOW
    }

    fn handle_internal(&mut self, msg: Internal) {
        match msg {
            Internal::BlockValidated {
                parent,
                batch,
                from,
                result,
            } => self.on_block_validated(parent, batch, from, result),
            Internal::OrphanChecked {
                batch,
                from,
                pow_ok,
            } => self.on_orphan_checked(batch, from, pow_ok),
            Internal::ForkBlockChecked {
                parent,
                batch,
                from,
                result,
            } => self.on_fork_block_checked(parent, batch, from, result),
            Internal::OrphanBaseDerived { parent, result } => {
                self.on_orphan_base_derived(parent, result)
            }
            Internal::TxValidated { tx, origin, result } => {
                self.on_tx_validated(tx, origin, result)
            }
            Internal::LactBlockValidated {
                parent,
                block,
                from,
                result,
            } => self.on_lact_block_validated(parent, block, from, result),
            Internal::LactTxChecked {
                tx,
                from,
                pool,
                result,
            } => self.on_lact_tx_checked(tx, from, pool, result),
            Internal::LactForkChecked {
                parent,
                block,
                from,
                result,
            } => self.on_lact_fork_checked(parent, block, from, result),
            Internal::AnchorsChecked {
                source,
                digests,
                verified,
                faults,
            } => self.on_anchors_checked(source, digests, verified, faults),
            Internal::AnchorStoreRead { records, offset } => {
                self.anchor_store_reading = false;
                self.anchor_store_offset = offset;
                if !records.is_empty() {
                    self.queue_anchors(AnchorSource::File, records);
                }
            }
            Internal::RelayFed(headers) => {
                let proposed_before = self.relay_proposal().map(|r| r.headers.len());
                {
                    let mut feed = self.relay_feed.write().expect("relay feed lock poisoned");
                    feed.add(&headers, true);
                    feed.prune(&self.state.relay);
                }
                if self.relay_proposal().map(|r| r.headers.len()) != proposed_before {
                    self.refresh_mining();
                }
            }
            Internal::Served { peer, reply } => {
                self.serving_total = self.serving_total.saturating_sub(1);
                if let Some(n) = self.serving.get_mut(&peer) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        self.serving.remove(&peer);
                    }
                }
                if let Some((channel, message)) = reply {
                    self.network.respond(channel, message);
                }
            }
            Internal::HeadersVerified {
                session,
                chunk,
                result,
            } => self.on_headers_verified(session, chunk, result),
            Internal::ForkState { session, result } => self.on_fork_state(session, result),
            Internal::LactRebuilt { tip, result } => self.on_lact_rebuilt(tip, result),
            Internal::SnapshotReady {
                checkpoint_id,
                result,
            } => {
                self.snapshot_building = None;
                match result {
                    Ok(bytes) => self.snapshot_cache = Some((checkpoint_id, bytes)),
                    Err(e) => tracing::warn!(
                        "could not build snapshot {}: {:#}",
                        hex::encode(&checkpoint_id[..8]),
                        e
                    ),
                }
            }
            Internal::BatchesApplied {
                session,
                source,
                candidate,
                timestamps,
                applied,
                effects,
                payloads,
                undos,
                lact,
                error,
            } => self.on_batches_applied(
                session, source, candidate, timestamps, applied, effects, payloads, undos, lact,
                error,
            ),
        }
    }

    // ── Blocks ──────────────────────────────────────────────────────────

    fn resolve_block(&mut self, hash: &[u8; 32], result: Result<(), String>) {
        for reply in self.block_replies.remove(hash).unwrap_or_default() {
            let _ = reply.send(result.clone().map_err(|e| anyhow!(e)));
        }
    }

    fn submit_block(&mut self, batch: Batch, reply: oneshot::Sender<Result<()>>) {
        let hash = batch.extension.final_hash;
        if hash == self.state.header_hash || self.recent_blocks.contains(&hash) {
            let _ = reply.send(Ok(()));
            return;
        }
        if self.chain_syncing() {
            let _ = reply.send(Err(anyhow!("node is syncing; template is stale")));
            return;
        }
        // A block on an earlier block than the tip (a template that orphans
        // a run of over-cap blocks, or one the tip has since passed) is
        // taken where it makes the heavier chain (`check_fork_block`).
        if batch.prev_header_hash != self.state.header_hash
            && self.fork_parent(&batch.prev_header_hash).is_none()
        {
            let _ = reply.send(Err(anyhow!("stale template: the chain tip has moved")));
            return;
        }
        self.block_replies.entry(hash).or_default().push(reply);
        self.handle_new_batch(batch, None);
    }

    fn handle_new_batch(&mut self, batch: Batch, from: Option<PeerId>) {
        // A session downloading a heavier chain owns chain changes; it
        // re-polls its peer at the end. One that is still checking a peer's
        // headers does not: until they prove a heavier chain, the node keeps
        // following the one it is on.
        if self.chain_syncing() {
            return;
        }
        let hash = batch.extension.final_hash;
        if hash == self.state.header_hash
            || self.recent_blocks.contains(&hash)
            || self.block_validation == Some(hash)
            || self.orphan_checking.contains(&hash)
            || self.fork_checking.contains(&hash)
            || self
                .block_queue
                .iter()
                .any(|(b, _)| b.extension.final_hash == hash)
        {
            return;
        }

        if batch.prev_header_hash != self.state.header_hash {
            // Orphan: screen its proof of work off-thread before holding it.
            if self.orphan_checking.len() >= MAX_ORPHAN_CHECKS {
                // A miner waiting on its block hears so.
                self.resolve_block(&hash, Err("node busy".into()));
                return;
            }
            self.orphan_checking.insert(hash);
            let tx = self.internal_tx.clone();
            // Its height is unknown (its parent is not ours): near the switch
            // to Midstate Walk it is screened under both algorithms, and
            // checked properly at its real height if it is ever applied.
            let tip_height = self.state.height;
            // A block at or past activation commits to its PQ payload, and an
            // orphan arrives here as a bare `Batch` with no payload: its header
            // cannot be rebuilt, so hashing it would screen the wrong block and
            // discard every PQ orphan — which is how two nodes on different
            // chains stop rejoining. Such a batch is held unjudged instead; the
            // real check runs with the payload in hand (`on_lact_block_validated`),
            // and a block below activation is screened as it always was.
            if tip_height.saturating_add(1) >= crate::core::turnstile::H_PQ {
                let _ = tx.send(Internal::OrphanChecked { batch, from, pow_ok: true });
                return;
            }
            tokio::task::spawn_blocking(move || {
                let mining_hash = compute_header_hash(&batch.header());
                let pow_ok = verify_pow_near(
                    tip_height,
                    mining_hash,
                    &batch.extension,
                    &batch.target,
                    batch.aux_pow.as_ref(),
                )
                .is_ok();
                let _ = tx.send(Internal::OrphanChecked {
                    batch,
                    from,
                    pow_ok,
                });
            });
            return;
        }
        // While the schedule pays a reward, a block from activation on commits
        // to a PQ payload and the bare legacy half carries none: it has no PQ
        // coinbase, and its work was ground over the payload-folded header, so
        // the legacy path can neither apply it nor verify its proof. Every
        // v2.1.2 node broadcasts a PQ block on both lanes
        // (`on_lact_block_validated`), the legacy one first, and an orphan at
        // this height is already held for the same reason. A tip-extending one
        // is held here: it is judged when its payload arrives (`on_lact_block`),
        // and its sender is not blamed for a half that cannot be judged. Once
        // the schedule has paid out its last reward a block may dispense with a
        // payload, and the legacy path stays correct for it.
        if self.state.height >= crate::core::turnstile::H_PQ
            && crate::core::types::block_reward(self.state.height) > 0
        {
            self.resolve_block(
                &hash,
                Err("a PQ block is applied from its payload; the bare block carries none".into()),
            );
            return;
        }
        if batch.target != self.state.target {
            self.resolve_block(&hash, Err("block does not use the current target".into()));
            return;
        }
        if self.block_validation.is_some() {
            if self.block_queue.len() < MAX_PENDING_BLOCKS {
                self.block_queue.push_back((batch, from));
            } else {
                self.resolve_block(&hash, Err("node busy".into()));
            }
            return;
        }

        self.block_validation = Some(hash);
        let parent = self.state.header_hash;
        let mut candidate = self.state.clone();
        let mut timestamps = self.timestamps.clone();
        let tx = self.internal_tx.clone();
        tokio::task::spawn_blocking(move || {
            let result = apply_batch(&mut candidate, &batch, timestamps.make_contiguous())
                .map(|()| candidate);
            let _ = tx.send(Internal::BlockValidated {
                parent,
                batch,
                from,
                result,
            });
        });
    }

    fn on_block_validated(
        &mut self,
        parent: [u8; 32],
        batch: Batch,
        from: Option<PeerId>,
        result: Result<State>,
    ) {
        self.block_validation = None;
        let hash = batch.extension.final_hash;
        if self.chain_syncing() {
            self.resolve_block(&hash, Err("node started syncing".into()));
        } else {
            if parent != self.state.header_hash {
                // The tip moved while this block was being checked.
                self.resolve_block(&hash, Err("the chain tip moved during validation".into()));
                self.handle_new_batch(batch, from);
            } else {
                match result {
                    Ok(candidate) => self.accept_block(candidate, batch, from),
                    Err(e) => {
                        tracing::debug!("Block rejected: {:#}", e);
                        self.resolve_block(&hash, Err(format!("block rejected: {e:#}")));
                        if let Some(peer) = from {
                            // Invalid contents behind valid proof of work are
                            // costly to make: the relayer is broken or hostile.
                            // A timestamp ahead of our clock is the exception:
                            // that block is merely early, and an honest peer
                            // with a faster clock can relay it. So is a bare
                            // block past the last reward at/after activation: it
                            // may be the legacy half of one whose work commits
                            // to a PQ payload, which no legacy check can judge.
                            if !crate::core::state::is_future_timestamp(&e)
                                && !(self.state.height >= crate::core::turnstile::H_PQ
                                    && crate::core::types::block_reward(self.state.height) == 0)
                            {
                                self.ban_peer(peer, "relayed an invalid block");
                            }
                        }
                    }
                }
            }
        }
        while self.block_validation.is_none() {
            let Some((next, next_from)) = self.block_queue.pop_front() else {
                break;
            };
            self.handle_new_batch(next, next_from);
        }
    }

    fn accept_block(&mut self, candidate: State, batch: Batch, from: Option<PeerId>) {
        let height = self.state.height;
        let hash = batch.extension.final_hash;
        if let Err(e) = self.storage.commit_chain(
            height,
            std::slice::from_ref(&batch),
            std::slice::from_ref(&candidate.effects),
            &candidate,
        ) {
            tracing::error!("Failed to persist block {}: {:#}", height, e);
            self.resolve_block(&hash, Err(format!("storage error: {e:#}")));
            return;
        }
        self.resolve_block(&hash, Ok(()));
        self.adopt_block(candidate, &batch, height);
        tracing::info!(
            "Chain extended to height {} ({})",
            self.state.height,
            hex::encode(&hash[..8])
        );
        self.network.broadcast_except(from, Message::Batch(batch));
        for child in self.orphans.take_children(&hash) {
            self.handle_new_batch(child, None);
        }
        self.refresh_mining();
    }

    fn on_orphan_checked(&mut self, batch: Batch, from: Option<PeerId>, pow_ok: bool) {
        let hash = batch.extension.final_hash;
        self.orphan_checking.remove(&hash);
        if !pow_ok {
            self.resolve_block(&hash, Err("invalid proof of work".into()));
            if let Some(peer) = from {
                self.ban_peer(peer, "block with invalid proof of work");
            }
            return;
        }
        if self.chain_syncing() {
            self.resolve_block(&hash, Err("node is syncing".into()));
            return;
        }
        if batch.prev_header_hash == self.state.header_hash {
            // Its parent arrived in the meantime.
            self.handle_new_batch(batch, from);
            return;
        }
        // A block on one of the blocks just below the tip that outweighs the
        // tip by itself: typically one that orphans a run of over-cap blocks
        // (`core::orphan`), whether this node built it or a peer did. It is
        // checked on its parent's state and, if it holds up, replaces
        // everything after its parent, without a sync session.
        let parent = self.fork_parent(&batch.prev_header_hash);
        if let Some(parent) = parent.filter(|_| batch.chain_weight > self.state.weight()) {
            self.check_fork_block(batch, from, parent);
            return;
        }
        let Some(peer) = from else {
            // This node's own (its miner's, or one the RPC took): there is
            // no peer to ask for whatever it builds on.
            self.resolve_block(
                &hash,
                Err(match parent {
                    Some(_) => "the block does not outweigh the chain's tip".into(),
                    None => "stale template: the chain tip has moved".into(),
                }),
            );
            return;
        };
        let ours = primitive_types::U256::from_big_endian(&self.state.target);
        let theirs = primitive_types::U256::from_big_endian(&batch.target);
        let (limit, overflow) = ours.overflowing_mul(primitive_types::U256::from(16u64));
        if !overflow && theirs > limit {
            return;
        }
        self.orphans.insert(batch);
        self.network.send(peer, Message::GetState);
    }

    /// The height of the block `hash` names on this node's chain, if it is
    /// one of the [`MAX_ORPHAN_DEPTH`] blocks below the tip and a block on it
    /// would be at or above the finalized floor: a parent a block may be
    /// taken on, replacing everything after it (`check_fork_block`).
    fn fork_parent(&self, hash: &[u8; 32]) -> Option<u64> {
        let tip = self.state.height.checked_sub(1)?;
        let lowest = tip
            .saturating_sub(MAX_ORPHAN_DEPTH)
            .max(self.finality.floor().saturating_sub(1));
        if lowest >= tip {
            return None;
        }
        self.storage
            .load_headers(lowest, tip - lowest)
            .ok()?
            .iter()
            .find(|h| h.extension.final_hash == *hash)
            .map(|h| h.height)
    }

    /// The state after the block `hash` at height `height`, and the
    /// timestamps up to and including it, if this node has it to hand: the
    /// orphan base, a state derived for one, or the cache of recent states.
    fn state_after(&self, height: u64, hash: &[u8; 32]) -> Option<(State, Vec<u64>)> {
        if let Some(base) = self.orphan.base.as_ref().filter(|b| b.parent() == *hash) {
            return Some((base.state.clone(), base.timestamps.clone()));
        }
        if let Some((state, ts)) = self.orphan.derived.as_ref() {
            if state.header_hash == *hash {
                return Some((state.clone(), ts.clone()));
            }
        }
        self.state_cache
            .get(&(height + 1))
            .filter(|(s, _)| s.header_hash == *hash)
            .map(|(s, ts)| (s.clone(), ts.iter().copied().collect()))
    }

    /// Checks `batch`, a block on the block at height `parent` below the tip,
    /// against the state there, off the event loop
    /// (`on_fork_block_checked`).
    fn check_fork_block(&mut self, batch: Batch, from: Option<PeerId>, parent: u64) {
        let hash = batch.extension.final_hash;
        // While the schedule pays a reward, a block at or past activation has
        // to be checked with its payload: `on_lact_fork_block` is that path. A
        // bare `Batch` has no PQ coinbase and its work commits to the payload
        // it does not carry, so applying it here can only fail — and blaming
        // the sender for the legacy half of a block v2.1.2 nodes broadcast on
        // both lanes is wrong. Past the last reward a block may dispense with a
        // payload, so the legacy check stays correct there.
        let height = parent.saturating_add(1);
        if height >= crate::core::turnstile::H_PQ
            && crate::core::types::block_reward(height) > 0
        {
            self.resolve_block(
                &hash,
                Err("a PQ block is checked from its payload; the bare block carries none".into()),
            );
            return;
        }
        if self.fork_checking.contains(&hash) {
            return;
        }
        if self.fork_checking.len() >= MAX_FORK_CHECKS {
            self.resolve_block(&hash, Err("node busy".into()));
            return;
        }
        self.fork_checking.insert(hash);
        let found = self.state_after(parent, &batch.prev_header_hash);
        let (storage, current, tx) = (
            self.storage.clone(),
            self.state.clone(),
            self.internal_tx.clone(),
        );
        tokio::task::spawn_blocking(move || {
            let result = match found {
                Some(found) => Ok(found),
                None => derive_state_after(&storage, &current, parent),
            }
            .map_err(ForkCheckError::Unavailable)
            .and_then(|(mut state, mut timestamps)| {
                apply_batch(&mut state, &batch, &timestamps).map_err(ForkCheckError::Invalid)?;
                timestamps.push(batch.timestamp);
                let excess = timestamps
                    .len()
                    .saturating_sub(DIFFICULTY_LOOKBACK as usize);
                timestamps.drain(..excess);
                Ok((state, timestamps))
            });
            let _ = tx.send(Internal::ForkBlockChecked {
                parent,
                batch,
                from,
                result,
            });
        });
    }

    fn on_fork_block_checked(
        &mut self,
        parent: u64,
        batch: Batch,
        from: Option<PeerId>,
        result: std::result::Result<(State, Vec<u64>), ForkCheckError>,
    ) {
        let hash = batch.extension.final_hash;
        self.fork_checking.remove(&hash);
        let (candidate, timestamps) = match result {
            Ok(checked) => checked,
            Err(ForkCheckError::Invalid(e)) => {
                tracing::debug!("Block on an earlier parent rejected: {:#}", e);
                self.resolve_block(&hash, Err(format!("block rejected: {e:#}")));
                if let Some(peer) = from {
                    // Past the last reward a bare block at/after activation may
                    // be the legacy half of a PQ one (see `on_block_validated`).
                    if !crate::core::state::is_future_timestamp(&e)
                        && !(parent + 1 >= crate::core::turnstile::H_PQ
                            && crate::core::types::block_reward(parent + 1) == 0)
                    {
                        self.ban_peer(peer, "relayed an invalid block");
                    }
                }
                return;
            }
            Err(ForkCheckError::Unavailable(e)) => {
                // Not the block's fault: the chain moved while its parent's
                // state was being worked out.
                tracing::debug!("Could not check a block on an earlier parent: {:#}", e);
                self.resolve_block(&hash, Err(format!("could not check the block: {e:#}")));
                return;
            }
        };
        if self.chain_syncing() {
            self.resolve_block(&hash, Err("node started syncing".into()));
            return;
        }
        // The tip may have moved meanwhile: the parent must still be on this
        // chain, and the block must still make it heavier.
        let on_chain = parent < self.state.height
            && self
                .storage
                .load_header(parent)
                .ok()
                .flatten()
                .is_some_and(|h| h.extension.final_hash == batch.prev_header_hash);
        if !on_chain || candidate.weight() <= self.state.weight() {
            self.resolve_block(
                &hash,
                Err("the block no longer outweighs the chain's tip".into()),
            );
            return;
        }
        let first = parent + 1;
        // The PQ set at the fork point has to be taken before the commit
        // replaces the undo records a rewind reads; a legacy block carries no
        // payload of its own, so this is also the set the new branch leaves.
        let lact_base = self.storage.lact_at(&self.lact, self.state.height, first);
        if let Err(e) = self.storage.commit_chain(
            first,
            std::slice::from_ref(&batch),
            std::slice::from_ref(&candidate.effects),
            &candidate,
        ) {
            tracing::error!("Failed to persist block {}: {:#}", first, e);
            self.resolve_block(&hash, Err(format!("storage error: {e:#}")));
            return;
        }
        // A block at the same height may have carried PQ transactions; those
        // rows belong to the branch this one replaces.
        if let Err(e) = self.clear_replaced_payload(first, &batch) {
            tracing::error!("PQ payload at {} did not clear: {:#}", first, e);
        }
        tracing::warn!(
            "REORG: block {} at height {} outweighs the {} block(s) it replaces{}",
            hex::encode(&hash[..8]),
            first,
            self.state.height - first,
            if from.is_none() { " (ours)" } else { "" },
        );
        let (lact_base, lost) = match lact_base {
            Ok(set) => (Some(set), None),
            // Adopted unchanged and marked wrong: once the commit has replaced
            // the undo records there is nothing left to rewind it with.
            Err(e) => (Some((*self.lact).clone()), Some(format!("{e:#}"))),
        };
        self.adopt_chain_lact(
            candidate,
            timestamps.into(),
            first,
            std::slice::from_ref(&batch),
            true,
            lact_base,
        );
        if let Some(e) = lost {
            self.distrust_lact(&e);
        }
        self.publish_info();
        self.resolve_block(&hash, Ok(()));
        self.network.broadcast_except(from, Message::Batch(batch));
        for child in self.orphans.take_children(&hash) {
            self.handle_new_batch(child, None);
        }
        self.refresh_mining();
    }

    /// Adopts `state`, the result of applying `batch` at `height`.
    fn adopt_block(&mut self, state: State, batch: &Batch, height: u64) {
        self.state = state;
        self.last_tip_change = Instant::now();
        self.timestamps.push_back(batch.timestamp);
        while self.timestamps.len() > DIFFICULTY_LOOKBACK as usize {
            self.timestamps.pop_front();
        }
        self.remember_block(batch.extension.final_hash);
        let mined = self.mempool.on_block(batch, &self.state);
        self.reorg_cache.record(height, mined);
        self.stem_pool
            .retain(|_, (tx, _)| {
                crate::core::state::apply_body(&self.state, tx, None, 0).is_ok()
            });
        // A migration whose coins this block spent can never be built again:
        // the burn it carries would spend an output the chain no longer holds,
        // and every template that selected it would fail. Re-checking here, on
        // every adoption, is what keeps a stale bundle out of the next
        // template — including a bundle queued before activation whose coin an
        // ordinary legacy block spent.
        self.migration_pool
            .retain_valid(&self.state, &crate::core::turnstile::Turnstile::default());
        self.cache_state();
        self.push_light_tip(batch);
        self.publish_info();
    }

    /// Adopts a state reached by applying `blocks` from `first`.
    ///
    /// `lact` is the PQ set the caller worked out — a sync or a fork check has
    /// it in hand, having applied the payloads itself. `None` means no caller
    /// did: the set is rewound here when blocks were replaced, which is the
    /// only remaining way it can follow the chain.
    fn adopt_chain_lact(
        &mut self,
        state: State,
        timestamps: VecDeque<u64>,
        first: u64,
        blocks: &[Batch],
        reorg: bool,
        lact: Option<LactUtxoSet>,
    ) {
        let old_height = self.state.height;
        let restored = if reorg {
            self.state_cache.retain(|h, _| *h <= first);
            self.reorg_cache.take_from(first)
        } else {
            Vec::new()
        };
        self.state = state;
        self.last_tip_change = Instant::now();
        self.timestamps = timestamps;
        for (i, b) in blocks.iter().enumerate() {
            self.remember_block(b.extension.final_hash);
            let mined = self.mempool.on_block(b, &self.state);
            self.reorg_cache.record(first + i as u64, mined);
        }
        self.mempool.revalidate(&self.state);
        // The PQ set follows the same fork: handed over by a caller that
        // applied the payloads, or rewound here when blocks were replaced.
        match lact {
            Some(set) => self.lact = Arc::new(set),
            None if reorg => {
                if let Err(e) = self.rewind_lact(first, old_height, self.state.height) {
                    tracing::error!("PQ set failed to rewind after a reorg: {e:#}");
                    self.distrust_lact(&format!("it did not rewind after a reorg: {e:#}"));
                }
            }
            None => {}
        }
        // A block that carried a migration leaves its bundle stale — its inputs
        // are spent — and a reorg can revive or kill one the same way. Either
        // answer is `retain_valid`'s, so it runs on every adoption.
        self.migration_pool
            .retain_valid(&self.state, &crate::core::turnstile::Turnstile::default());
        let mut confirmed = 0;
        for (i, _) in blocks.iter().enumerate() {
            if let Ok(Some(pq)) = self.storage.load_lact_batch(first + i as u64) {
                confirmed += pq.txs.len();
                self.lact_pool.remove_confirmed(&pq.txs);
            }
        }
        self.lact_pool.retain_valid(&self.lact);
        if confirmed > 0 || reorg {
            self.publish_lact();
        }
        for tx in restored {
            if self.mempool.add(tx.clone(), &self.state, true).is_ok() {
                // Miners of the winning branch may never have seen it: it
                // went from mempools into the block that just lost.
                self.network.broadcast(Message::Transaction(tx));
            }
        }
        self.cache_state();
        if let Some(last) = blocks.last() {
            self.push_light_tip(last);
        }
    }

    // ── PQ blocks and transactions ──────────────────────────────────────

    /// Why PQ work is refused, if the set is no longer in step with the chain.
    fn lact_ready(&self) -> Option<String> {
        self.lact_error.clone()
    }

    /// Records that the PQ set disagrees with the chain: PQ work is refused
    /// until it has been rebuilt, which [`Node::drive_lact_repair`] sees to.
    fn distrust_lact(&mut self, why: &str) {
        if self.lact_repair.is_none() {
            tracing::warn!("The PQ set does not match the chain ({why}): rebuilding it");
            self.lact_repair = Some(LactRepair::default());
        }
        self.lact_error = Some(format!(
            "the PQ set does not match the chain and is being rebuilt ({why})"
        ));
        self.publish_lact();
    }

    /// Records that `self.lact` is the set the chain leaves.
    fn trust_lact(&mut self) {
        if self.lact_repair.take().is_some() {
            self.lact_error = None;
            tracing::info!(
                "The PQ set matches the chain again ({} outputs at height {})",
                self.lact.len(),
                self.state.height
            );
            self.publish_lact();
        }
    }

    /// Moves a repair of the PQ set along: asks peers for the payloads this
    /// node lost, then rebuilds the set once it has them all.
    ///
    /// A payload only this node's own branch had may never come. A sync does not
    /// wait for it: it rebuilds at the fork point, below that branch.
    fn drive_lact_repair(&mut self) {
        let syncing = self.chain_syncing();
        let Some(r) = self.lact_repair.as_mut() else {
            return;
        };
        if r.running || r.stuck {
            return;
        }
        if r.missing.is_empty() {
            if syncing {
                return; // the sync replaces the set itself
            }
            r.running = true;
            let (storage, ctx, height, tip, tx) = (
                self.storage.clone(),
                self.lact.context().clone(),
                self.state.height,
                self.state.header_hash,
                self.internal_tx.clone(),
            );
            tokio::task::spawn_blocking(move || {
                let result =
                    rebuild_lact_set(&storage, ctx, height, crate::core::turnstile::H_PQ);
                let _ = tx.send(Internal::LactRebuilt { tip, result });
            });
            return;
        }
        let peers = self.network.lact_peers();
        if peers.is_empty() {
            return;
        }
        let now = Instant::now();
        let retry = Duration::from_secs(LACT_REPAIR_RETRY_SECS);
        let due: Vec<u64> = r
            .missing
            .iter()
            .copied()
            .filter(|h| r.asked_at.get(h).map_or(true, |t| now.duration_since(*t) >= retry))
            .take(LACT_REPAIR_REQUESTS_PER_TICK)
            .collect();
        for height in due {
            // Another peer each time: the one asked may hold another branch's
            // block there, or none.
            let peer = peers[rand::random::<usize>() % peers.len()];
            let rate = self
                .lact_ask_rates
                .entry(peer)
                .or_insert_with(|| LactRate::limited_at(LACT_PAYLOAD_REQUESTS_PER_WINDOW, now));
            let ask = LactMessage::GetBlock { height };
            if !rate.allow(LactRate::cost(&ask), now) {
                continue;
            }
            r.requests.retain(|_, h| *h != height);
            r.requests.insert(self.network.lact_request(peer, ask), height);
            r.asked_at.insert(height, now);
        }
    }

    /// Takes a peer's answer to a repair request. `block` is stored only if it
    /// is the block the committed header at `height` names.
    fn on_repair_payload(&mut self, peer: PeerId, height: u64, block: &LactBatch) {
        let ours = matches!(self.storage.load_header(height), Ok(Some(header))
            if lact_payload_matches(&header, block));
        if !ours {
            tracing::debug!("{peer} holds another block at {height}: not the payload this node lost");
            return;
        }
        if let Err(e) = self.storage.save_lact_batch(height, block) {
            tracing::error!("PQ payload at {height} did not persist: {e:#}");
            return;
        }
        if let Some(r) = self.lact_repair.as_mut() {
            r.missing.remove(&height);
            r.asked_at.remove(&height);
            tracing::info!(
                "Recovered the PQ payload of block {height} from {peer} ({} to go)",
                r.missing.len()
            );
        }
    }

    fn on_lact_rebuilt(&mut self, tip: [u8; 32], result: Result<LactUtxoSet>) {
        let Some(r) = self.lact_repair.as_mut() else {
            return; // a sync got there first
        };
        r.running = false;
        if tip != self.state.header_hash {
            return; // the chain moved: the next tick starts again
        }
        match result {
            Ok(set) => {
                if let Err(e) = self.storage.save_lact_utxos(&set) {
                    tracing::error!("The rebuilt PQ set did not persist: {e:#}");
                }
                self.lact = Arc::new(set);
                self.lact_pool.retain_valid(&self.lact);
                self.trust_lact();
                self.refresh_mining();
            }
            Err(e) => {
                r.note(&e);
                self.distrust_lact(&format!("{e:#}"));
            }
        }
    }

    /// Republishes what the handle and the RPC answer PQ questions from.
    fn publish_lact(&mut self) {
        let view = LactView {
            tip: self.state.height,
            utxos: self.lact.clone(),
            mempool: self
                .lact_pool
                .entries()
                .map(|(id, tx)| LactTxSummary {
                    id: *id,
                    fee: tx.fee,
                    bytes: tx.wire_len() as u64,
                    inputs: tx.inputs.len(),
                    outputs: tx.outputs.len(),
                })
                .collect(),
            mempool_bytes: self.lact_pool.bytes(),
            peers: self.network.lact_peer_count(),
            error: self.lact_error.clone(),
        };
        *self.lact_view.write().expect("PQ view lock poisoned") = view;
    }

    /// Takes a PQ block: validates it, both halves, against the tip.
    ///
    /// A block with no payload is handed to the legacy path unchanged, which
    /// is what keeps a node that never sees a PQ transaction doing exactly
    /// what it did before this pass.
    fn on_lact_block(&mut self, block: LactBatch, from: Option<PeerId>) {
        let hash = block.batch.extension.final_hash;
        if block.is_legacy() {
            self.handle_new_batch(block.batch, from);
            return;
        }
        // A block that is already this node's tip is a duplicate, not a fork:
        // its parent is the block *below* the tip, so the tip-extension test
        // further down fails and it would be taken to `on_lact_fork_block`.
        // There it is judged against its parent's state, which lands on the
        // same weight and midstate as the tip — and `choose_best_state` answers
        // a full tie with its second argument, so the node re-adopted and
        // re-broadcast the block it already had, once per delivery. A tip that
        // keeps re-announcing itself filled the log with "PQ fork block at
        // height N replaced 1 block(s)" while the tip never moved.
        //
        // The legacy lane has always screened this in `handle_new_batch`; the
        // PQ lane had no such test. A submitter still hears `Ok`: the block is
        // on the chain, so there is nothing to refuse.
        if hash == self.state.header_hash {
            self.resolve_block(&hash, Ok(()));
            return;
        }
        if let Some(why) = self.lact_ready() {
            self.resolve_block(&hash, Err(why));
            return;
        }
        if self.chain_syncing() {
            self.resolve_block(&hash, Err("node is syncing".into()));
            return;
        }
        if block.batch.prev_header_hash != self.state.header_hash
            || block.batch.prev_midstate != self.state.mw_midstate
        {
            self.on_lact_fork_block(block, from);
            return;
        }
        if block.batch.target != self.state.target {
            self.resolve_block(&hash, Err("block does not use the current target".into()));
            return;
        }
        if self.block_validation.is_some() {
            self.resolve_block(&hash, Err("node busy".into()));
            return;
        }

        self.block_validation = Some(hash);
        let parent = self.state.header_hash;
        let mut candidate = self.state.clone();
        let mut lact = (*self.lact).clone();
        let mut timestamps = self.timestamps.clone();
        let tx = self.internal_tx.clone();
        tokio::task::spawn_blocking(move || {
            let result = apply_lact_batch(
                &mut candidate,
                &mut lact,
                &block,
                timestamps.make_contiguous(),
            )
            .map(|()| (candidate, lact))
            .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Internal::LactBlockValidated {
                parent,
                block: Box::new(block),
                from,
                result,
            });
        });
    }

    fn on_lact_block_validated(
        &mut self,
        parent: [u8; 32],
        block: Box<LactBatch>,
        from: Option<PeerId>,
        result: std::result::Result<(State, LactUtxoSet), String>,
    ) {
        self.block_validation = None;
        let block = *block;
        let hash = block.batch.extension.final_hash;
        let (state, lact) = match result {
            Ok(pair) => pair,
            Err(e) => {
                self.resolve_block(&hash, Err(e.clone()));
                if let Some(peer) = from {
                    self.ban_peer(peer, "invalid PQ block");
                }
                return;
            }
        };
        if parent != self.state.header_hash {
            self.resolve_block(&hash, Err("chain tip moved during validation".into()));
            return;
        }
        let height = self.state.height;
        // The PQ undo, captured against the set the block spends *from*.
        let undo = match crate::storage::LactUndo::record(&self.lact, &block.txs) {
            Ok(u) => u,
            Err(e) => {
                self.resolve_block(&hash, Err(format!("PQ undo could not be recorded: {e:#}")));
                return;
            }
        };
        // The legacy half first: it is the commit every other node agrees on.
        // The PQ payload's commitment rides in the stored midstate chain too,
        // so the replay after a restart lands on the state validated here.
        if let Err(e) = self.storage.commit_chain_lact(
            height,
            std::slice::from_ref(&block),
            std::slice::from_ref(&state.effects),
            &state,
        ) {
            tracing::error!("Failed to persist PQ block {}: {:#}", height, e);
            self.resolve_block(&hash, Err(format!("storage error: {e:#}")));
            return;
        }
        // Then the PQ half: payload, set and undo. If any of it fails the
        // legacy chain has moved and the PQ set has not, so this node refuses
        // PQ work until that is repaired rather than answering from a set that
        // disagrees with the chain.
        let persisted = self
            .storage
            .save_lact_batch(height, &block)
            .and_then(|()| self.storage.save_lact_utxos(&lact))
            .and_then(|()| self.storage.attach_lact_undo(height, undo));
        if let Err(e) = persisted {
            tracing::error!("Failed to persist PQ state for block {}: {:#}", height, e);
            self.lact_error = Some(format!(
                "PQ state for block {height} did not persist: {e:#}"
            ));
            self.publish_lact();
            self.resolve_block(&hash, Err(format!("storage error: {e:#}")));
            return;
        }
        self.lact = Arc::new(lact);
        self.lact_pool.remove_confirmed(&block.txs);
        self.lact_pool.retain_valid(&self.lact);
        self.resolve_block(&hash, Ok(()));
        self.adopt_block(state, &block.batch, height);
        // A block that carried a migration leaves its bundle stale — the burn is
        // on chain and the coin it spent is gone. `adopt_block`'s re-check
        // already drops it by that spent input; removing it by burn here is the
        // precise form, so its removal does not rest on a rule that happens to
        // catch it.
        if let Ok(burns) = crate::core::lact::burn::burns_in(&block.batch) {
            let moved: Vec<[u8; 32]> = burns.iter().map(|b| b.commitment).collect();
            self.migration_pool.remove_confirmed(&moved);
        }
        // Only on the PQ lane: `Message::Batch` carries no payload, so a block
        // whose work commits to one can be neither applied nor even have its
        // proof verified from that half. Broadcasting it made every v2.1.2 peer
        // try the legacy path at activation and ban the producer of a valid
        // block (`handle_new_batch`); a legacy peer cannot follow such a block
        // anyway.
        if let Some(msg) = LactMessage::block(&block) {
            self.network.lact_broadcast_except(from, msg);
        }
        self.publish_lact();
        tracing::info!(
            "PQ block at height {} carrying {} transaction(s)",
            height,
            block.txs.len()
        );
        for child in self.orphans.take_children(&hash) {
            self.handle_new_batch(child, None);
        }
        self.refresh_mining();
    }

    /// Takes a PQ block on an earlier parent: checks it on that parent's state
    /// and PQ set, and takes it only if the branch it makes is the better one.
    ///
    /// The legacy fork path is `check_fork_block`; this is its PQ twin, and it
    /// differs in exactly one way — the PQ set has to be rewound to the parent
    /// before the block can be checked, because a PQ transaction is validated
    /// against the set as it stood there.
    fn on_lact_fork_block(&mut self, block: LactBatch, from: Option<PeerId>) {
        let hash = block.batch.extension.final_hash;
        if let Some(why) = self.lact_ready() {
            self.resolve_block(&hash, Err(why));
            return;
        }
        if self.chain_syncing() {
            self.resolve_block(&hash, Err("node is syncing".into()));
            return;
        }
        let Some(parent) = self.fork_parent(&block.batch.prev_header_hash) else {
            self.resolve_block(&hash, Err("PQ block builds on an unknown parent".into()));
            return;
        };
        if self.block_validation.is_some() {
            self.resolve_block(&hash, Err("node busy".into()));
            return;
        }
        self.block_validation = Some(hash);
        let tip = self.state.clone();
        let tip_set = self.lact.clone();
        let storage = self.storage.clone();
        let checked = block.clone();
        let tx = self.internal_tx.clone();
        tokio::task::spawn_blocking(move || {
            let result = check_lact_fork(&storage, &tip, &tip_set, parent, &checked);
            let _ = tx.send(Internal::LactForkChecked {
                parent,
                block: Box::new(checked),
                from,
                result,
            });
        });
    }

    fn on_lact_fork_checked(
        &mut self,
        parent: u64,
        block: Box<LactBatch>,
        from: Option<PeerId>,
        result: std::result::Result<(State, Vec<u64>, LactUtxoSet, LactUtxoSet), ForkCheckError>,
    ) {
        self.block_validation = None;
        let block = *block;
        let hash = block.batch.extension.final_hash;
        let (state, timestamps, before, after) = match result {
            Ok(v) => v,
            Err(ForkCheckError::Unavailable(e)) => {
                // This node could not work out the parent: no fault of the
                // block's or of the peer that sent it.
                self.resolve_block(&hash, Err(format!("could not check the block: {e:#}")));
                return;
            }
            Err(ForkCheckError::Invalid(e)) => {
                self.resolve_block(&hash, Err(format!("{e:#}")));
                if let Some(peer) = from {
                    self.ban_peer(peer, "invalid PQ block on a fork");
                }
                return;
            }
        };
        // The same fork choice the legacy path makes: only a strictly better
        // branch is taken, and `choose_best_state` is the one judge of that.
        if choose_best_state(&self.state, &state).header_hash != state.header_hash {
            self.resolve_block(&hash, Err("fork is not the better chain".into()));
            return;
        }
        let undo = match crate::storage::LactUndo::record(&before, &block.txs) {
            Ok(u) => u,
            Err(e) => {
                self.resolve_block(&hash, Err(format!("PQ undo could not be recorded: {e:#}")));
                return;
            }
        };
        let first = parent + 1;
        let old_tip = self.state.height;
        // The set at the fork point, taken before the commit replaces the undo
        // records a rewind would have to read.
        let base = match self.storage.lact_at(&self.lact, old_tip, first) {
            Ok(set) => set,
            Err(e) => {
                self.resolve_block(
                    &hash,
                    Err(format!("PQ set at the fork point is unavailable: {e:#}")),
                );
                return;
            }
        };
        if let Err(e) = self.storage.commit_chain_lact(
            first,
            std::slice::from_ref(&block),
            std::slice::from_ref(&state.effects),
            &state,
        ) {
            tracing::error!("Failed to persist a PQ fork block at {}: {:#}", first, e);
            self.resolve_block(&hash, Err(format!("storage error: {e:#}")));
            return;
        }
        // The new branch's payloads, in order: this block's own, and any the
        // branch inherits from blocks the reorg did not replace.
        let persisted = self
            .storage
            .save_lact_batch(first, &block)
            .and_then(|()| self.storage.attach_lact_undo(first, undo))
            .and_then(|()| {
                let rebuilt = lact_replay_branch(&self.storage, base, first, state.height)?;
                self.storage.save_lact_utxos(&rebuilt)?;
                Ok(rebuilt)
            });
        let rebuilt = match persisted {
            Ok(set) => set,
            Err(e) => {
                tracing::error!("Failed to persist PQ state for a fork: {:#}", e);
                self.lact_error = Some(format!("PQ state for a fork did not persist: {e:#}"));
                self.publish_lact();
                self.resolve_block(&hash, Err(format!("storage error: {e:#}")));
                return;
            }
        };
        // `after` is the set this block leaves on its parent; the rebuilt one
        // is what the whole branch leaves, and they must agree at the tip.
        if rebuilt.len() != after.len() {
            tracing::warn!(
                "PQ set after the reorg has {} outputs, the fork check said {}",
                rebuilt.len(),
                after.len()
            );
        }
        self.resolve_block(&hash, Ok(()));
        let ts: std::collections::VecDeque<u64> = timestamps.into();
        self.adopt_chain_lact(
            state,
            ts,
            first,
            std::slice::from_ref(&block.batch),
            true,
            Some(rebuilt),
        );
        // Only on the PQ lane: the bare half of this block cannot be checked at
        // its height (see `on_lact_block_validated`).
        if let Some(msg) = LactMessage::block(&block) {
            self.network.lact_broadcast_except(from, msg);
        }
        tracing::info!(
            "PQ fork block at height {} replaced {} block(s)",
            first,
            old_tip.saturating_sub(first)
        );
        self.refresh_mining();
    }

    /// Queues a migration pair and passes it on, whichever door it came through.
    ///
    /// # Postconditions
    /// - `Ok(burn)` once the pool has checked and queued the pair, and it has
    ///   been gossiped to every PQ peer except `from`.
    /// - `Err` with the reason if the pool refused it; nothing is relayed, so a
    ///   bad pair cannot be spread by this node.
    /// - A pair already queued is not an error worth relaying again: the pool
    ///   refuses it by name and no second message goes out.
    fn admit_migration(
        &mut self,
        bundle: crate::core::lact::migration::MigrationBundle,
        from: Option<PeerId>,
    ) -> Result<[u8; 32]> {
        // Encode before the pool takes ownership, so the relayed bytes are the
        // bytes that were admitted.
        let payload = bundle
            .to_bytes()
            .map_err(|e| anyhow!("the migration pair does not encode: {e:#}"))?;
        let burn = self.migration_pool.insert(
            bundle,
            &self.state,
            &crate::core::turnstile::Turnstile::default(),
        )?;
        tracing::info!("queued migration (burn {})", hex::encode(&burn[..8]));
        // No peers is a no-op, so there is nothing to check first.
        self.network
            .lact_broadcast_except(from, LactMessage::Migration(payload));
        Ok(burn)
    }

    /// Takes a PQ transaction: validates it against the confirmed set off the
    /// event loop, then queues it and gossips it to peers that speak PQ.
    fn on_lact_tx(&mut self, tx: LactTx, from: Option<PeerId>) {
        let id = match tx.id() {
            Ok(id) => id,
            Err(e) => {
                if let Some(reply) = self.take_lact_reply(&[0u8; 32]) {
                    let _ = reply.send(Err(anyhow!("transaction does not encode: {e}")));
                }
                return;
            }
        };
        if let Some(why) = self.lact_ready() {
            if let Some(reply) = self.take_lact_reply(&id) {
                let _ = reply.send(Err(anyhow!(why)));
            }
            return;
        }
        if self.lact_pool.contains(&id) {
            if let Some(reply) = self.take_lact_reply(&id) {
                let _ = reply.send(Ok(id));
            }
            return;
        }
        let mut pool = self.lact_pool.clone();
        let set = self.lact.clone();
        let internal = self.internal_tx.clone();
        let checked = tx.clone();
        tokio::task::spawn_blocking(move || {
            let result = pool
                .insert(&checked, &set)
                .map_err(|e| e.to_string());
            let admitted = result.as_ref().ok().map(|_| Box::new(pool));
            let _ = internal.send(Internal::LactTxChecked {
                tx: Box::new(checked),
                from,
                pool: admitted,
                result,
            });
        });
    }

    fn on_lact_tx_checked(
        &mut self,
        tx: Box<LactTx>,
        from: Option<PeerId>,
        pool: Option<Box<LactMempool>>,
        result: std::result::Result<[u8; 32], String>,
    ) {
        let tx = *tx;
        match (result, pool) {
            (Ok(id), Some(pool)) => {
                self.lact_pool = *pool;
                if let Some(msg) = LactMessage::tx(&tx) {
                    self.network.lact_broadcast_except(from, msg);
                }
                self.publish_lact();
                if let Some(reply) = self.take_lact_reply(&id) {
                    let _ = reply.send(Ok(id));
                }
            }
            (Err(e), _) => {
                if let Ok(id) = tx.id() {
                    if let Some(reply) = self.take_lact_reply(&id) {
                        let _ = reply.send(Err(anyhow!(e.clone())));
                    }
                }
                if let Some(peer) = from {
                    tracing::debug!("refused a PQ transaction from {}: {}", peer, e);
                }
            }
            _ => {}
        }
    }

    /// Stages a payload a sync session asked for on that session, never on
    /// disk: the row at a height belongs to the block the chain holds there.
    ///
    /// `false` when there is no session to stage it on — the request it answers
    /// is then stale, and the next chunk asks again.
    fn stage_sync_payload(&mut self, height: u64, block: LactBatch) -> bool {
        let Some(s) = self.sync.as_mut() else {
            return false;
        };
        let Some(b) = s.blocks.as_mut() else {
            return false;
        };
        b.received_payloads.insert(height, block);
        // A payload is the peer working for this session: refresh the idle
        // clock, or a chunk whose payloads stream in for longer than the
        // session timeout aborts as if the peer had gone quiet while serving.
        s.last_progress = Instant::now();
        true
    }

    /// Whether `block` is the payload of the verified header at `height`.
    ///
    /// The header is the one header sync verified and stored for this session
    /// ([`Storage::load_sync_headers`]), or the committed header once the block
    /// was applied. A height with no header at all cannot be checked here and
    /// is refused: `stored_lact_payload` refuses it in `try_apply_next` anyway.
    fn payload_matches_verified(&self, height: u64, block: &LactBatch) -> bool {
        let expected = self
            .storage
            .load_sync_headers(height, 1)
            .ok()
            .and_then(|headers| headers.into_iter().next())
            .or_else(|| self.storage.load_header(height).ok().flatten());
        expected.is_some_and(|header| lact_payload_matches(&header, block))
    }

    /// Counts a PQ payload the lane could not deliver for `height`, and ends
    /// the session once a few answers have been refused and every PQ peer has
    /// had its turn ([`payload_peer`]).
    ///
    /// Without the limit a peer that cannot serve the payload — or serves one
    /// from another branch — is asked for it again on every reply and on every
    /// tick, and the chunk never applies or moves on.
    fn refuse_lact_payload(&mut self, peer: PeerId, height: u64) {
        // Asked of two peers, a height can be answered well by one and badly by
        // the other: once it is held, the bad answer costs nothing.
        let held = self
            .sync
            .as_ref()
            .and_then(|s| s.blocks.as_ref())
            .and_then(|b| b.received_payloads.get(&height))
            .is_some_and(|block| self.payload_matches_verified(height, block));
        if held {
            return;
        }
        let limit = LACT_PAYLOAD_REFUSALS_MAX.max(self.network.lact_peer_count() as u32 + 1);
        let refusals = self.lact_refusals.entry(height).or_insert(0);
        *refusals += 1;
        if *refusals < limit {
            tracing::debug!(
                "PQ payload for {} from {} is not the verified block ({} of {})",
                height,
                peer,
                *refusals,
                limit
            );
            return;
        }
        self.lact_refusals.clear();
        self.lact_requests.clear();
        self.abort_sync(
            &format!("PQ payload for block {height} was never the verified block"),
            Blame::Pause,
        );
    }

    /// Answers one message on the PQ lane.
    ///
    /// Requests are served from this node's own state and storage; a block or
    /// a transaction is handed to the same lanes a local one takes. Serving is
    /// bounded by what a PQ block may carry ([`MAX_LACT_TXS_PER_BLOCK`] and
    /// [`MAX_LACT_BLOCK_BYTES`]), which the codec already enforced.
    fn handle_lact_message(
        &mut self,
        peer: PeerId,
        message: LactMessage,
        channel: Option<ResponseChannel<LactMessage>>,
        request: Option<OutboundRequestId>,
    ) {
        match message {
            LactMessage::Migration(bytes) => match crate::core::lact::migration::MigrationBundle::from_bytes(&bytes) {
                Ok(bundle) => {
                    if let Err(e) = self.admit_migration(bundle, Some(peer)) {
                        tracing::debug!("migration from {peer} refused: {e:#}");
                    }
                }
                Err(e) => tracing::debug!("migration from {peer} does not decode: {e:#}"),
            },
            LactMessage::Tx(bytes) => match LactTx::from_bytes(&bytes) {
                Ok(tx) => self.on_lact_tx(tx, Some(peer)),
                Err(e) => tracing::debug!("PQ transaction from {} does not decode: {e}", peer),
            },
            LactMessage::Block(bytes) => match LactBatch::from_bytes(&bytes) {
                Ok(block) => {
                    let repair = self.lact_repair.as_mut();
                    if let Some(height) =
                        repair.zip(request).and_then(|(r, id)| r.requests.remove(&id))
                    {
                        self.on_repair_payload(peer, height, &block);
                        return;
                    }
                    match request.and_then(|id| self.lact_requests.remove(&id)) {
                    // A payload this node asked for to go with a sync chunk.
                    // It has to be the block the verified header commits to:
                    // storing one that is not would fail the chunk's integrity
                    // check, and asking again in response to the same answer
                    // would never end.
                    Some((height, _sent)) => {
                        if self.payload_matches_verified(height, &block) {
                            self.lact_refusals.remove(&height);
                            if self.stage_sync_payload(height, block) {
                                self.try_apply_next();
                            } else {
                                // No session to stage it on: the request it
                                // answers is stale, and the next chunk asks
                                // again. Nothing is written.
                                tracing::debug!(
                                    "PQ payload for {height} arrived with no sync session; dropped"
                                );
                            }
                        } else {
                            self.refuse_lact_payload(peer, height);
                        }
                    }
                    None => self.on_lact_block(block, Some(peer)),
                    }
                }
                Err(e) => tracing::debug!("PQ block from {} does not decode: {e}", peer),
            },
            LactMessage::GetState => {
                let reply = LactMessage::StateInfo {
                    height: self.state.height,
                    lact_utxos: self.lact.len() as u64,
                    mempool: self.lact_pool.len() as u64,
                };
                if let Some(channel) = channel {
                    self.network.lact_respond(channel, reply);
                }
            }
            LactMessage::GetBlock { height } => {
                // Only the block this chain holds there: a row another branch
                // left would be refused by whoever asked.
                let held = committed_lact_payload(&self.storage, height).and_then(|row| match row {
                    Some(block) => Ok(Some(block)),
                    None => self.storage.load_lact_batch(height),
                });
                let reply = match held {
                    Ok(Some(block)) => LactMessage::block(&block).unwrap_or(LactMessage::Pong),
                    Ok(None) => LactMessage::Pong,
                    Err(e) => {
                        tracing::debug!("PQ block {} unreadable: {:#}", height, e);
                        LactMessage::Pong
                    }
                };
                if let Some(channel) = channel {
                    self.network.lact_respond(channel, reply);
                }
            }
            LactMessage::GetBlocks {
                start_height,
                count,
            } => {
                let want = count.min(crate::network::lact::MAX_LACT_BLOCKS_PER_MESSAGE);
                let mut blocks = Vec::new();
                for h in start_height..start_height.saturating_add(want) {
                    match self.storage.load_lact_batch(h) {
                        Ok(Some(block)) => match block.to_bytes() {
                            Ok(bytes) => blocks.push(bytes),
                            Err(e) => {
                                tracing::debug!("PQ block {} does not encode: {}", h, e);
                                break;
                            }
                        },
                        _ => break,
                    }
                }
                if let Some(channel) = channel {
                    self.network.lact_respond(
                        channel,
                        LactMessage::Blocks {
                            start_height,
                            blocks,
                        },
                    );
                }
            }
            LactMessage::Pong => {
                // An answer to a `GetBlock`. It means one of two things and
                // the wire does not say which: the peer does not hold the
                // payload, or it was over its PQ budget and answered with the
                // cheapest message it has. Ending the session on it turned a
                // busy peer into a failed sync — a chunk needs one payload per
                // block, and the budget is shared with the gossip this node
                // sends the same peer — so a `Pong` is treated as backpressure:
                // the height stays missing and the retry window asks again.
                if let Some((height, _sent)) = request.and_then(|id| self.lact_requests.remove(&id))
                {
                    tracing::debug!("PQ payload for {} was not served by {}", height, peer);
                    // The slot it held goes to the next height; the budgets
                    // kept per peer bound how fast this can go round.
                    self.try_apply_next();
                }
            }
            LactMessage::StateInfo { .. } | LactMessage::Blocks { .. } => {}
        }
    }

    /// Takes the wallet waiting on a PQ transaction's id, if any.
    fn take_lact_reply(&mut self, id: &[u8; 32]) -> Option<oneshot::Sender<Result<[u8; 32]>>> {
        self.lact_tx_replies.remove(id)
    }

    /// Rewinds the PQ set to `fork` and replays the surviving branch's
    /// payloads, after a reorg.
    ///
    /// Undo records carry the records each block removed and the outpoints it
    /// created, so a rewind is exact; the surviving blocks' payloads then
    /// re-apply forward from storage.
    fn rewind_lact(&mut self, fork: u64, old_tip: u64, new_height: u64) -> Result<()> {
        let set = rewind_lact_to(&self.storage, &self.lact, fork, old_tip, new_height)?;
        self.lact = Arc::new(set);
        Ok(())
    }

    /// The PQ transactions a template of this node's should carry.
    fn lact_template_payload(&self) -> Vec<LactTx> {
        if self.lact_ready().is_some() {
            return Vec::new();
        }
        self.lact_pool
            .select_for_block(MAX_LACT_TXS_PER_BLOCK, MAX_LACT_BLOCK_BYTES)
    }

    /// The migrations this node may put in a block at its tip.
    ///
    /// Empty while a block here may carry a bond registration: a registration
    /// is ~8.7 KB of UTXO proof that no migration budget reserves, and a block
    /// with both it and a full-size migration would exceed the envelope —
    /// `with_lact` refuses the block and the producer stops. The registration
    /// rides first; the migration waits a block (`template::may_register`).
    fn migrations_for_block(
        &self,
    ) -> Vec<crate::core::lact::migration::MigrationBundle> {
        let bond = self
            .mining_bond
            .read()
            .expect("mining bond lock poisoned")
            .clone();
        if crate::core::template::may_register(&self.state, bond.as_ref()) {
            return Vec::new();
        }
        let turns = crate::core::turnstile::Turnstile::default();
        self.migration_pool
            .select_for_block(
                turns.burn_budget(self.state.height),
                self.state.legacy_pool_remaining,
            )
            .into_iter()
            .cloned()
            .collect()
    }

    /// The PQ payload a template at `height` must carry from activation: the
    /// reward coinbase paying `payout`, then `rest` (the migration mints this
    /// body carries) and the queued PQ transactions, within the block budget.
    ///
    /// # Postconditions
    /// - `Err` when the PQ ledger is not in step with the chain: a coinbase
    ///   built against a stale context would never verify, so the producer
    ///   refuses the block instead.
    fn pq_payload_for(
        &self,
        height: u64,
        payout: &PqAddress,
        rest: Vec<LactTx>,
    ) -> Result<Vec<LactTx>> {
        if let Some(why) = self.lact_ready() {
            bail!("the PQ ledger is not ready: {why}");
        }
        let mut rest = rest;
        rest.extend(
            self.lact_pool
                .select_for_block(MAX_LACT_TXS_PER_BLOCK, MAX_LACT_BLOCK_BYTES),
        );
        let ctx = self.lact.context().clone();
        let mut rng = crate::core::lact::wallet::SystemRng;
        crate::core::template::pq_payload(&ctx, height, payout, rest, &mut rng)
    }

    fn push_light_tip(&mut self, batch: &Batch) {
        if !self.network.has_light_peers() {
            return;
        }
        let filter = CompactFilter::build(batch);
        let n = CompactFilter::items_in(batch).len() as u64;
        self.network
            .broadcast_light_push(&LightNotification::NewBlockTip {
                height: self.state.height - 1,
                target: hex::encode(self.state.target),
                filter_hex: hex::encode(filter.data),
                block_hash: hex::encode(batch.extension.final_hash),
                element_count: n,
            });
    }

    // ── Transactions and Dandelion++ ────────────────────────────────────

    /// Verifies range proofs and signatures on a worker thread.
    fn validate_tx(&mut self, tx: Transaction, origin: TxOrigin) {
        let hash = tx.hash();
        if self.validating_txs.contains(&hash) {
            if let TxOrigin::Local(reply) = origin {
                reply.send(Err(anyhow!("transaction is already being validated")));
            }
            return;
        }
        if self.validating_txs.len() >= MAX_TX_VALIDATIONS {
            if let TxOrigin::Local(reply) = origin {
                reply.send(Err(anyhow!("node busy, try again")));
            }
            return;
        }
        self.validating_txs.insert(hash);
        let internal = self.internal_tx.clone();
        tokio::task::spawn_blocking(move || {
            let result = tx.validate(Context::Relay);
            let _ = internal.send(Internal::TxValidated { tx, origin, result });
        });
    }

    fn on_tx_validated(&mut self, tx: Transaction, origin: TxOrigin, result: Result<()>) {
        self.validating_txs.remove(&tx.hash());
        match origin {
            TxOrigin::Gossip(from) => {
                match result.and_then(|()| self.mempool.add(tx.clone(), &self.state, true)) {
                    Ok(()) => {
                        self.network
                            .broadcast_except(from, Message::Transaction(tx));
                        self.refresh_mining();
                    }
                    Err(e) => tracing::debug!("Transaction rejected: {:#}", e),
                }
            }
            TxOrigin::Stem(from) => match result {
                Ok(()) => self.route_stem(tx, from),
                Err(e) => tracing::debug!("Stem transaction rejected: {:#}", e),
            },
            TxOrigin::Local(reply) => {
                let outcome = result.and_then(|()| self.submit_validated_local(tx));
                reply.send(outcome);
            }
        }
    }

    fn submit_validated_local(&mut self, tx: Transaction) -> Result<()> {
        self.mempool.check(&tx, &self.state, true)?;
        let hash = tx.hash();
        self.mark_tx_seen(hash);
        match self.network.random_peer() {
            Some(peer) => {
                // Dandelion++: we are the first stem hop. Keep it in our stem
                // pool so the embargo timer fluffs it if the stem dies.
                self.stem_pool.insert(hash, (tx.clone(), Instant::now()));
                self.network.send(peer, Message::StemTransaction(tx));
            }
            None => {
                // No peers (solo devnet): straight into our own pool.
                self.mempool.add(tx, &self.state, true)?;
                self.refresh_mining();
            }
        }
        Ok(())
    }

    fn handle_new_transaction(&mut self, tx: Transaction, from: Option<PeerId>) {
        let hash = tx.hash();
        if !self.mark_tx_seen(hash) || self.mempool.contains(&hash) {
            return;
        }
        self.stem_pool.remove(&hash);
        self.validate_tx(tx, TxOrigin::Gossip(from));
    }

    fn handle_stem_transaction(&mut self, tx: Transaction, from: PeerId) {
        let hash = tx.hash();
        if self.stem_pool.contains_key(&hash)
            || self.mempool.contains(&hash)
            || self.stem_pool.len() >= MAX_STEM_POOL
        {
            return;
        }
        self.validate_tx(tx, TxOrigin::Stem(from));
    }

    fn route_stem(&mut self, tx: Transaction, from: PeerId) {
        let hash = tx.hash();
        if self.stem_pool.contains_key(&hash) || self.mempool.contains(&hash) {
            return;
        }
        if let Err(e) = self.mempool.check(&tx, &self.state, true) {
            tracing::debug!("Stem transaction rejected: {:#}", e);
            return;
        }
        let outbound = self.network.outbound_peer_count().max(1) as u32;
        let fluff_percent = (100 / outbound).clamp(2, 50);
        let next = self.network.random_peer_except(from);
        if rand::random::<u32>() % 100 < fluff_percent || next.is_none() {
            self.fluff(tx);
        } else if let Some(next) = next {
            self.stem_pool.insert(hash, (tx.clone(), Instant::now()));
            self.network.send(next, Message::StemTransaction(tx));
        }
    }

    fn fluff(&mut self, tx: Transaction) {
        let hash = tx.hash();
        self.mark_tx_seen(hash);
        match self.mempool.add(tx.clone(), &self.state, true) {
            Ok(()) => {
                self.network.broadcast(Message::Transaction(tx));
                self.refresh_mining();
            }
            Err(e) => tracing::debug!("Fluff failed: {:#}", e),
        }
    }

    /// Fluffs stem transactions whose embargo expired; those expiring
    /// together are merged into one transaction first when possible.
    fn flush_stem_pool(&mut self) {
        let timeout = self.config.stem_timeout;
        let expired: Vec<[u8; 32]> = self
            .stem_pool
            .iter()
            .filter(|(_, (_, t))| t.elapsed() >= timeout)
            .map(|(h, _)| *h)
            .collect();
        if expired.is_empty() {
            return;
        }
        let mut ready = Vec::new();
        for h in expired {
            if let Some((tx, _)) = self.stem_pool.remove(&h) {
                if !self.mempool.contains(&h) && self.mempool.check(&tx, &self.state, true).is_ok()
                {
                    ready.push(tx);
                }
            }
        }
        if ready.len() > 1 {
            if let Ok(agg) = Transaction::aggregate(&ready) {
                if agg.validate_structure(Context::Relay).is_ok()
                    && self.mempool.check(&agg, &self.state, true).is_ok()
                {
                    tracing::debug!(
                        "Dandelion++: fluffing {} stem transactions as one aggregate",
                        ready.len()
                    );
                    self.fluff(agg);
                    return;
                }
            }
        }
        for tx in ready {
            self.fluff(tx);
        }
    }

    // ── Sync: sessions ──────────────────────────────────────────────────

    /// A peer's tip. Its chain is worth syncing only if fork choice would
    /// prefer it: compared by weight, not raw work, which a chain capped by
    /// the per-bond rule can have more of while weighing less.
    fn on_state_info(&mut self, peer: PeerId, height: u64, weight: u128) {
        self.peer_tips.insert(peer, (height, weight));
        if let Some(s) = self.sync.as_mut() {
            if s.peer == peer {
                s.peer_height = s.peer_height.max(height);
            }
            // Anyone can connect to us and claim a heavier chain; a peer we
            // dialed is likelier to be honest. Until a session with an
            // inbound peer has verified a heavier chain, an outbound peer's
            // claim takes its place.
            let preempt = s.peer != peer
                && s.blocks.is_none()
                && weight > self.state.weight()
                && self.network.is_outbound(&peer)
                && !self.network.is_outbound(&s.peer)
                && !self.sync_record.barred(&peer);
            if preempt {
                self.abort_sync("an outbound peer claims a heavier chain", Blame::Pause);
                return;
            }
            // A newly known peer may be able to serve blocks.
            self.schedule_batch_requests();
            return;
        }
        self.sync_from_best_peer();
    }

    /// Whether a session is downloading a heavier chain's blocks, the only
    /// time sync keeps the node from taking blocks and mining.
    fn chain_syncing(&self) -> bool {
        self.sync.as_ref().is_some_and(|s| s.blocks.is_some())
    }

    /// Starts a session with the best peer to sync from, if any claims a
    /// heavier chain than ours: peers we dialed first, then the heaviest
    /// claim, skipping peers barred by their sync record.
    fn sync_from_best_peer(&mut self) {
        if self.sync.is_some() {
            return;
        }
        let ours = self.state.weight();
        let connected: HashSet<PeerId> = self.network.connected_peers().into_iter().collect();
        let best = self
            .peer_tips
            .iter()
            .filter(|(p, (_, w))| {
                *w > ours
                    && connected.contains(*p)
                    && !self.sync_record.barred(p)
                    && (!self.config.connect_only || self.addr_book.is_pinned(p))
            })
            .max_by_key(|(p, (_, w))| (self.network.is_outbound(p), *w))
            .map(|(p, (h, w))| (*p, *h, *w));
        if let Some((peer, height, weight)) = best {
            self.start_sync(peer, height, weight, INITIAL_STEP_BACK, true);
        }
    }

    /// Whether `message`, the response to request `id`, is the kind that
    /// request asks for if it is one of this session's. Honest nodes answer
    /// a header request with headers and a block request with blocks, from
    /// the height asked, or not at all; anything else is a lie told to keep
    /// a session open.
    fn answers_sync_request(&self, id: OutboundRequestId, message: &Message) -> bool {
        let Some(s) = self.sync.as_ref() else {
            return true;
        };
        if s.headers.request == Some(id) {
            return matches!(message, Message::Headers { start_height, .. }
                if *start_height == s.headers.next_fetch);
        }
        let asked = s.blocks.as_ref().and_then(|b| {
            b.in_flight
                .iter()
                .find(|(_, f)| f.request == Some(id))
                .map(|(start, _)| *start)
        });
        match asked {
            Some(start) => matches!(message, Message::Batches { start_height, .. }
                if *start_height == start),
            None => true,
        }
    }

    /// Verified headers on disk that extend our tip: (last header, MTP
    /// window after it, work window after it, count).
    fn resume_point(&self) -> Option<(BatchHeader, VecDeque<u64>, im::Vector<(u64, u128)>, u64)> {
        let mut window: VecDeque<u64> = self
            .storage
            .load_timestamps(self.state.height, MEDIAN_TIME_PAST_WINDOW as u64)
            .ok()?
            .into();
        let mut work_floor = self.storage.work_floor_before(self.state.height).ok()?;
        let mut from = self.state.height;
        let mut last: Option<BatchHeader> = None;
        let mut count = 0u64;
        loop {
            let chunk = self
                .storage
                .load_sync_headers(from, MAX_GETHEADERS_COUNT)
                .ok()?;
            let Some(first) = chunk.first() else { break };
            let links = match &last {
                Some(l) => first.prev_header_hash == l.extension.final_hash,
                None => {
                    first.prev_header_hash == self.state.header_hash
                        && first.prev_midstate == self.state.mw_midstate
                }
            };
            if !links {
                break;
            }
            count += chunk.len() as u64;
            for h in &chunk {
                window.push_back(h.timestamp);
                while window.len() > MEDIAN_TIME_PAST_WINDOW {
                    window.pop_front();
                }
                let work = crate::core::state::calculate_work(&h.target);
                crate::core::bond::cap_work(&mut work_floor, h.height, work);
            }
            let full = chunk.len() as u64 == MAX_GETHEADERS_COUNT;
            last = chunk.into_iter().last();
            from = last.as_ref().map_or(from, |l| l.height + 1);
            if !full {
                break;
            }
        }
        last.map(|l| (l, window, work_floor, count))
    }

    fn start_sync(
        &mut self,
        peer: PeerId,
        height: u64,
        weight: u128,
        step_back: u64,
        allow_resume: bool,
    ) {
        let id = self.next_session_id;
        self.next_session_id += 1;
        let our_height = self.state.height;
        let resume = if allow_resume {
            self.resume_point()
        } else {
            None
        };
        let headers = match resume {
            Some((last, window, work_floor, count)) => {
                tracing::info!(
                    "Resuming sync from {}: {} verified headers on disk (to height {})",
                    peer,
                    count,
                    last.height
                );
                self.sync_stats.resumed += 1;
                HeaderSync {
                    start: our_height,
                    fork: Some(our_height),
                    window,
                    verified_to: last.height + 1,
                    verified_weight: last.chain_weight,
                    work_floor,
                    queue: VecDeque::new(),
                    verifying: false,
                    next_fetch: last.height,
                    fetch_in_flight: false,
                    fetch_deferred: false,
                    done: false,
                    expect_overlap: Some(last.extension.final_hash),
                    resumed: true,
                    tip: Some(last),
                    request: None,
                }
            }
            None => {
                let _ = self.storage.clear_sync_headers();
                // Below the shorter of the two tips: a heavier chain can be
                // the shorter one (a block that outweighs a run of over-cap
                // blocks replaces the whole run, `core::orphan`), and asking
                // from below our own tip would ask for headers past its tip.
                // The peer would rightly answer with none.
                let start = our_height.min(height).saturating_sub(step_back);
                // Below `start` the peer's chain is ours, and so is the work
                // window its first claims are checked against.
                let work_floor = match self.storage.work_floor_before(start) {
                    Ok(floor) => floor,
                    Err(e) => {
                        tracing::error!("Cannot sync: no work window below {}: {:#}", start, e);
                        return;
                    }
                };
                let window = self
                    .storage
                    .load_timestamps(start, MEDIAN_TIME_PAST_WINDOW as u64)
                    .unwrap_or_default()
                    .into();
                HeaderSync {
                    start,
                    fork: None,
                    tip: None,
                    window,
                    verified_to: start,
                    // Set from our header below `start` once the first chunk
                    // is found to link to it.
                    verified_weight: 0,
                    work_floor,
                    queue: VecDeque::new(),
                    verifying: false,
                    next_fetch: start,
                    fetch_in_flight: false,
                    fetch_deferred: false,
                    done: false,
                    expect_overlap: None,
                    resumed: false,
                    request: None,
                }
            }
        };
        tracing::info!(
            "Syncing from {} (height {}, ours {})",
            peer,
            height,
            our_height
        );
        self.sync_stats.sessions += 1;
        self.lact_ask_rates.clear();
        self.sync = Some(SyncSession {
            id,
            peer,
            peer_height: height,
            peer_weight: weight,
            step_back,
            last_progress: Instant::now(),
            headers,
            blocks: None,
            backed: false,
            cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        });
        self.request_headers();
        self.maybe_start_blocks();
        self.schedule_batch_requests();
        self.publish_info();
    }

    /// Ends the session, holds its peer to `blame` (`sync::SyncRecord`),
    /// and starts one with the next best peer.
    fn abort_sync(&mut self, reason: &str, blame: Blame) {
        // Requests, refusals and the pacing budget belong to the session that
        // made them: the next session starts with its own chunk and must not
        // inherit any of them.
        self.lact_requests.clear();
        self.lact_refusals.clear();
        self.lact_ask_rates.clear();
        if let Some(mut s) = self.sync.take() {
            let peer = s.peer;
            if let Some(b) = s.blocks.as_mut() {
                self.kept_payloads
                    .append(&mut std::mem::take(&mut b.received_payloads));
                // Lowest heights first: they are the ones applied next.
                let mut bytes = 0u64;
                self.kept_payloads.retain(|_, block| {
                    bytes = bytes.saturating_add(
                        block.to_bytes().map_or(u64::MAX, |encoded| encoded.len() as u64),
                    );
                    bytes <= MAX_KEPT_PAYLOAD_BYTES
                });
            }
            drop(s);
            tracing::info!("Sync with {} ended: {}", peer, reason);
            if self
                .sync_record
                .record(peer, blame, self.config.sync_cooldown)
            {
                self.ban_peer(
                    peer,
                    &format!("{reason}, again: it does not back its claims"),
                );
            } else if blame == Blame::Strike {
                tracing::info!(
                    "Peer {} did not back its claimed chain (strike {})",
                    peer,
                    self.sync_record.strikes(&peer)
                );
            }
        }
        self.refresh_mining();
        self.publish_info();
        self.sync_from_best_peer();
    }

    fn peer_unavailable(&mut self, peer: PeerId) {
        let Some(s) = self.sync.as_mut() else { return };
        if s.peer == peer {
            // Keep verified headers: another session can resume from them.
            self.abort_sync("sync peer unavailable", Blame::Pause);
            return;
        }
        if let Some(b) = s.blocks.as_mut() {
            let lost: Vec<u64> = b
                .in_flight
                .iter()
                .filter(|(_, f)| f.peer == peer)
                .map(|(k, _)| *k)
                .collect();
            for k in lost {
                if let Some(f) = b.in_flight.remove(&k) {
                    b.retry.push_back((k, f.count));
                }
            }
            b.excluded.insert(peer);
        }
        self.schedule_batch_requests();
    }

    fn check_sync_timeouts(&mut self) {
        let Some(s) = self.sync.as_mut() else { return };
        if s.timed_out(self.config.sync_timeout) {
            // The peer went quiet while we waited on it, not on ourselves.
            // Before its headers weigh what it claimed, that is how a peer
            // that cannot back its claim stalls us: a strike, and three are a
            // ban. After, it has backed its claim, and quiet is a slow link
            // or a busy peer (a one-core seed serving many): it is paused,
            // not struck, so an honest seed is not banned for being slow.
            let blame = if s.backed {
                Blame::Pause
            } else {
                Blame::Strike
            };
            self.abort_sync("timed out", blame);
            return;
        }
        let session_peer = s.peer;
        if let Some(b) = s.blocks.as_mut() {
            let expired: Vec<u64> = b
                .in_flight
                .iter()
                .filter(|(_, f)| f.sent.elapsed().as_secs() >= BATCH_REQUEST_TIMEOUT_SECS)
                .map(|(k, _)| *k)
                .collect();
            for k in expired {
                if let Some(f) = b.in_flight.remove(&k) {
                    b.retry.push_back((k, f.count));
                    if f.peer != session_peer {
                        b.excluded.insert(f.peer);
                    }
                }
            }
        }
        self.schedule_batch_requests();
    }

    fn maybe_finish_sync(&mut self) {
        enum Verdict {
            Wait,
            Abort(&'static str, Blame),
            Done(PeerId),
        }
        let verdict = match self.sync.as_ref() {
            None => return,
            Some(s) => {
                let h = &s.headers;
                if !(h.done && h.queue.is_empty() && !h.verifying && !h.fetch_in_flight) {
                    Verdict::Wait
                } else {
                    // The peer has shown all it has. An honest peer's chain
                    // only gets heavier, so its headers reach at least what
                    // it claimed when the session started; if ours outgrew
                    // them meanwhile, that is no fault of the peer's.
                    let lied = h.verified_weight < s.peer_weight;
                    let blame = |otherwise| if lied { Blame::Strike } else { otherwise };
                    match &s.blocks {
                        None if h.fork.is_none() => {
                            Verdict::Abort("peer has nothing new", blame(Blame::None))
                        }
                        None => Verdict::Abort("peer chain is not heavier", blame(Blame::None)),
                        Some(b) if b.applying || b.rebuilding || b.cursor < h.verified_to => {
                            Verdict::Wait
                        }
                        Some(b) if !b.committed => Verdict::Abort(
                            "downloaded chain did not end up heavier",
                            blame(Blame::Pause),
                        ),
                        Some(_) => Verdict::Done(s.peer),
                    }
                }
            }
        };
        match verdict {
            Verdict::Wait => {}
            Verdict::Abort(reason, blame) => {
                let _ = self.storage.clear_sync_headers();
                self.abort_sync(reason, blame);
            }
            Verdict::Done(peer) => {
                tracing::info!(
                    "Sync with {} complete at height {}",
                    peer,
                    self.state.height
                );
                self.sync = None;
                self.kept_payloads.clear();
                self.lact_requests.clear();
                self.lact_refusals.clear();
                self.lact_ask_rates.clear();
                self.sync_record.succeeded(&peer);
                self.network.send(peer, Message::GetState);
                self.refresh_mining();
                self.publish_info();
                self.sync_from_best_peer();
            }
        }
    }

    // ── Sync: headers ───────────────────────────────────────────────────

    fn request_headers(&mut self) {
        let Some(s) = self.sync.as_mut() else { return };
        let h = &mut s.headers;
        if h.fetch_in_flight || h.done {
            return;
        }
        if h.queue.len() >= MAX_QUEUED_HEADER_CHUNKS {
            h.fetch_deferred = true;
            return;
        }
        h.fetch_deferred = false;
        h.fetch_in_flight = true;
        let (peer, start) = (s.peer, h.next_fetch);
        let id = self.network.request(
            peer,
            Message::GetHeaders {
                start_height: start,
                count: HEADERS_PER_REQUEST,
            },
        );
        h.request = Some(id);
    }

    fn on_headers(&mut self, peer: PeerId, start_height: u64, chunk: Vec<BatchHeader>) {
        let Some(mut s) = self.sync.take() else {
            return;
        };
        if s.peer != peer || !s.headers.fetch_in_flight || start_height != s.headers.next_fetch {
            self.sync = Some(s);
            return;
        }
        s.headers.fetch_in_flight = false;
        s.headers.request = None;
        s.last_progress = Instant::now();
        let step = self.examine_headers(&mut s, chunk);
        // Resuming, the peer has just shown it still has the stored headers.
        if matches!(step, HeaderStep::Continue) {
            s.note_backing();
        }
        let (height, weight) = (s.peer_height, s.peer_weight);
        self.sync = Some(s);
        match step {
            HeaderStep::Continue => {
                self.request_headers();
                self.verify_next_header_chunk();
                // A resumed session starts its blocks here, once the peer has
                // shown it has the stored headers.
                self.maybe_start_blocks();
                self.schedule_batch_requests();
                self.maybe_finish_sync();
            }
            HeaderStep::Ban(reason) => self.ban_peer(peer, reason),
            HeaderStep::Abort(reason, blame) => self.abort_sync(reason, blame),
            HeaderStep::Restart {
                step_back: new_step,
                allow_resume,
            } => {
                self.sync = None;
                self.start_sync(peer, height, weight, new_step, allow_resume);
            }
        }
    }

    /// Checks a header chunk's labels and linkage and queues it for
    /// verification.
    fn examine_headers(&mut self, s: &mut SyncSession, mut chunk: Vec<BatchHeader>) -> HeaderStep {
        let full = chunk.len() as u64 == HEADERS_PER_REQUEST;
        let h = &mut s.headers;
        if let Some(expected) = h.expect_overlap.take() {
            // Resuming: the peer must still have the last header we verified.
            if chunk.first().map(|x| x.extension.final_hash) != Some(expected) {
                tracing::info!(
                    "Stored sync progress does not match {}; starting over",
                    s.peer
                );
                let _ = self.storage.clear_sync_headers();
                return HeaderStep::Restart {
                    step_back: INITIAL_STEP_BACK,
                    allow_resume: false,
                };
            }
            chunk.remove(0);
            h.next_fetch += 1;
        }
        if chunk.is_empty() {
            if h.tip.is_none() {
                // It claimed a heavier chain than ours and has no headers
                // where its chain should have them. Asked past the tip it
                // claimed, though, an empty answer is the honest one, so not
                // a strike: the chain may have shortened since (a block that
                // outweighs a run of over-cap blocks replaces the run).
                let blame = if h.next_fetch < s.peer_height {
                    Blame::Strike
                } else {
                    Blame::Pause
                };
                return HeaderStep::Abort("peer returned no headers", blame);
            }
            if !full {
                h.done = true;
            }
            return HeaderStep::Continue;
        }
        if chunk
            .iter()
            .enumerate()
            .any(|(i, x)| x.height != h.next_fetch + i as u64)
        {
            return HeaderStep::Ban("mislabelled headers");
        }
        match &h.tip {
            Some(tip) => {
                if chunk[0].prev_header_hash != tip.extension.final_hash
                    || chunk[0].prev_midstate != tip.post_tx_midstate
                {
                    // A reorganisation on the peer's side between two
                    // requests looks the same, so a strike, not a ban.
                    return HeaderStep::Abort("header chunks do not link", Blame::Strike);
                }
            }
            None => {
                let links = if h.start == 0 {
                    h.verified_weight = 0;
                    chunk[0].extension.final_hash == Batch::genesis().extension.final_hash
                } else {
                    match self.storage.load_header(h.start - 1).ok().flatten() {
                        Some(ours) => {
                            h.verified_weight = ours.chain_weight;
                            ours.extension.final_hash == chunk[0].prev_header_hash
                                && ours.post_tx_midstate == chunk[0].prev_midstate
                        }
                        None => false,
                    }
                };
                if !links {
                    if h.start == 0 {
                        return HeaderStep::Ban("different genesis");
                    }
                    // The fork is deeper than we looked: step further back.
                    let step_back = s.step_back.saturating_mul(8);
                    if step_back > MAX_REORG_DEPTH.saturating_mul(8) {
                        return HeaderStep::Abort("fork deeper than the reorg limit", Blame::Pause);
                    }
                    return HeaderStep::Restart {
                        step_back,
                        allow_resume: false,
                    };
                }
            }
        }
        h.next_fetch += chunk.len() as u64;
        h.tip = chunk.last().cloned();
        h.queue.push_back(chunk);
        if !(full && h.next_fetch < s.peer_height) {
            h.done = true;
        }
        HeaderStep::Continue
    }

    fn verify_next_header_chunk(&mut self) {
        let Some(s) = self.sync.as_mut() else { return };
        if s.headers.verifying {
            return;
        }
        let Some(chunk) = s.headers.queue.pop_front() else {
            return;
        };
        s.headers.verifying = true;
        let prior: Vec<u64> = s.headers.window.iter().copied().collect();
        let parent_weight = s.headers.verified_weight;
        let work_floor = s.headers.work_floor.clone();
        let deferred = s.headers.fetch_deferred;
        let (id, tx, cancel) = (s.id, self.internal_tx.clone(), s.cancel.clone());
        #[cfg(feature = "fast-mining")]
        let delay = self.config.header_verify_delay;
        tokio::task::spawn_blocking(move || {
            let result = verify_header_chain_with(
                &chunk,
                &prior,
                parent_weight,
                &work_floor,
                true,
                |_headers| {
                    #[cfg(feature = "fast-mining")]
                    std::thread::sleep(delay * _headers as u32);
                    !cancel.load(std::sync::atomic::Ordering::Relaxed)
                },
            );
            let _ = tx.send(Internal::HeadersVerified {
                session: id,
                chunk,
                result,
            });
        });
        if deferred {
            self.request_headers();
        }
    }

    fn on_headers_verified(&mut self, id: u64, chunk: Vec<BatchHeader>, result: Result<()>) {
        let Some(mut s) = self.sync.take() else {
            return;
        };
        if s.id != id {
            self.sync = Some(s);
            return;
        }
        s.headers.verifying = false;
        let peer = s.peer;
        if let Err(e) = result {
            self.sync = Some(s);
            if crate::core::state::is_future_timestamp(&e) {
                // Ahead of our clock, not invalid: try again later.
                self.abort_sync(
                    &format!("peer's headers are ahead of our clock: {e:#}"),
                    Blame::Pause,
                );
            } else {
                self.ban_peer(peer, &format!("invalid header chain: {e:#}"));
            }
            return;
        }
        self.sync_stats.header_chunks_verified += 1;
        s.last_progress = Instant::now();
        for x in &chunk {
            s.headers.window.push_back(x.timestamp);
            while s.headers.window.len() > MEDIAN_TIME_PAST_WINDOW {
                s.headers.window.pop_front();
            }
        }
        let last_height = chunk.last().map_or(s.headers.verified_to, |x| x.height + 1);
        if let Some(last) = chunk.last() {
            s.headers.verified_weight = last.chain_weight;
        }
        s.note_backing();
        for x in &chunk {
            let work = crate::core::state::calculate_work(&x.target);
            crate::core::bond::cap_work(&mut s.headers.work_floor, x.height, work);
        }
        let our_len = self.state.height;

        let new_headers: Vec<BatchHeader> = if s.headers.fork.is_some() {
            chunk
        } else {
            // Fork point: the first height where the peer's chain leaves ours.
            let mut fork = None;
            for x in &chunk {
                let ours = if x.height < our_len {
                    self.storage
                        .load_header(x.height)
                        .ok()
                        .flatten()
                        .map(|o| o.extension.final_hash)
                } else {
                    None
                };
                if ours != Some(x.extension.final_hash) {
                    fork = Some(x.height);
                    break;
                }
            }
            match fork {
                None => {
                    // This whole chunk is already ours; keep reading.
                    s.headers.verified_to = last_height;
                    if last_height >= our_len {
                        s.headers.fork = Some(our_len);
                    }
                    Vec::new()
                }
                Some(fork) => {
                    if our_len - fork > MAX_REORG_DEPTH || fork < self.finality.floor() {
                        self.sync = Some(s);
                        let _ = self.storage.clear_sync_headers();
                        self.abort_sync(
                            "reorg below the finalized checkpoint or deeper than the limit",
                            Blame::Pause,
                        );
                        return;
                    }
                    if fork < our_len {
                        tracing::warn!(
                            "Fork found at height {} ({} of our blocks at stake)",
                            fork,
                            our_len - fork
                        );
                    }
                    s.headers.fork = Some(fork);
                    chunk.into_iter().filter(|x| x.height >= fork).collect()
                }
            }
        };
        if !new_headers.is_empty() {
            if let Err(e) = self.storage.save_sync_headers(&new_headers) {
                tracing::warn!("Could not persist verified headers: {:#}", e);
            }
        }
        s.headers.verified_to = last_height;
        self.sync = Some(s);

        self.maybe_start_blocks();
        self.schedule_batch_requests();
        self.request_headers();
        self.verify_next_header_chunk();
        self.maybe_finish_sync();
    }

    // ── Sync: blocks ────────────────────────────────────────────────────

    /// Starts block download once the verified headers outweigh our chain,
    /// by the weight fork choice uses (each header's claim was checked to be
    /// one its block could make; applying the blocks settles the rest).
    fn maybe_start_blocks(&mut self) {
        let our_weight = self.state.weight();
        let Some(s) = self.sync.as_mut() else { return };
        if s.blocks.is_some() {
            return;
        }
        let Some(fork) = s.headers.fork else { return };
        if s.headers.expect_overlap.is_some() {
            // Resumed from headers another peer may have served: this one has
            // not shown yet that it is on that chain. Asked for its blocks now,
            // an honest peer on a heavier branch was banned for not having them.
            return;
        }
        if s.headers.verified_weight <= our_weight || s.headers.verified_to <= fork {
            return;
        }
        if let Some(r) = &self.lact_repair {
            if r.missing.iter().any(|h| *h < fork) {
                // The set at the fork point cannot be rebuilt yet; the repair is
                // asking for what it lacks (`drive_lact_repair`).
                self.abort_sync("waiting for PQ payloads this node lost", Blame::Pause);
                return;
            }
        }
        let our_len = self.state.height;
        let timestamps: VecDeque<u64> = self
            .storage
            .load_timestamps(fork, DIFFICULTY_LOOKBACK)
            .unwrap_or_default()
            .into();
        let mut blocks = BlockSync::new(fork, timestamps, fork == our_len);
        blocks.received_payloads = std::mem::take(&mut self.kept_payloads);
        blocks.received_payloads.retain(|h, _| *h >= fork);
        // The PQ set the first chunk applies to. A fast-forward starts from the
        // tip's own set; a reorg starts from the set at the fork point, which
        // has to be derived exactly as the state is. Validating a competing
        // block against the tip's set rejects every coin both branches spend —
        // the tip set has already spent it — and reports it as a proof failure.
        //
        // A set that is known to be wrong is no start for either: it is rebuilt
        // at the fork point instead, off the event loop.
        let trusted = self.lact_repair.is_none();
        let cached = self.state_cache.get(&fork).filter(|_| trusted).and_then(|(state, _)| {
            let set = self.storage.lact_at(&self.lact, our_len, fork).ok()?;
            Some((state.clone(), set))
        });
        if fork == our_len && trusted {
            blocks.candidate = Some(self.state.clone());
            blocks.base_lact = Some((*self.lact).clone());
        } else if let Some((state, set)) = cached {
            blocks.candidate = Some(state);
            blocks.base_lact = Some(set);
        } else {
            // Pipelined: derive the fork state and its PQ set while blocks
            // download. Both or neither — the state alone is what the reorg
            // path used to run on.
            tracing::info!(
                "Deriving the state at fork height {} from undo records",
                fork
            );
            blocks.rebuilding = true;
            let (storage, current, tip_set, id, tx) = (
                self.storage.clone(),
                self.state.clone(),
                self.lact.clone(),
                s.id,
                self.internal_tx.clone(),
            );
            tokio::task::spawn_blocking(move || {
                let result = storage.state_at(&current, fork).and_then(|state| {
                    let (set, rebuilt) =
                        lact_set_at(&storage, &tip_set, trusted, current.height, fork)?;
                    Ok((state, set, rebuilt))
                });
                let _ = tx.send(Internal::ForkState {
                    session: id,
                    result,
                });
            });
        }
        s.blocks = Some(blocks);
        // From here the chain is about to change: blocks and templates built
        // on it are stale.
        self.miner.stop();
        self.publish_info();
    }

    fn on_fork_state(&mut self, id: u64, result: Result<(State, LactUtxoSet, bool)>) {
        let Some(s) = self.sync.as_mut() else { return };
        if s.id != id {
            return;
        }
        match result {
            Ok((state, lact, rebuilt)) => {
                s.last_progress = Instant::now();
                if let Some(b) = s.blocks.as_mut() {
                    b.rebuilding = false;
                    b.candidate = Some(state);
                    b.base_lact = Some(lact);
                }
                if rebuilt {
                    // This session has a good set, the tip still does not: if
                    // the session fails, the tip's has to be repaired too.
                    self.distrust_lact("it does not agree with the chain's undo records");
                }
                self.try_apply_next();
            }
            Err(e) => {
                tracing::error!("Could not derive the fork state: {:#}", e);
                // Neither the undo records nor the stored blocks give the set
                // at the fork point. Say so on `/lact/state`, and fetch what is
                // missing: a later session then gets through.
                if e.downcast_ref::<LactRebuildError>().is_some() {
                    self.distrust_lact(&format!("{e:#}"));
                    if let Some(r) = self.lact_repair.as_mut() {
                        r.note(&e);
                    }
                }
                self.abort_sync("fork state unavailable", Blame::Pause);
            }
        }
    }

    fn schedule_batch_requests(&mut self) {
        let connected: HashSet<PeerId> = self.network.connected_peers().into_iter().collect();
        let Some(s) = self.sync.as_mut() else { return };
        let end = s.headers.verified_to;
        let session_peer = s.peer;
        let Some(b) = s.blocks.as_mut() else { return };
        let mut sends = Vec::new();
        while b.in_flight.len() < MAX_BATCH_REQUESTS_IN_FLIGHT
            && b.buffered_bytes < MAX_BUFFER_BYTES
        {
            let (start, count) = match b.retry.pop_front() {
                Some(r) => r,
                None => {
                    if b.next_request >= end
                        || b.next_request >= b.cursor.saturating_add(BATCH_LOOKAHEAD_BLOCKS)
                    {
                        break;
                    }
                    let count = (end - b.next_request).min(MAX_GETBATCHES_COUNT);
                    let r = (b.next_request, count);
                    b.next_request += count;
                    r
                }
            };
            // Any connected peer that reported having these blocks; the
            // session peer is always a fallback.
            let mut candidates: Vec<PeerId> = self
                .peer_tips
                .iter()
                .filter(|(p, (h, _))| {
                    *h >= start + count
                        && connected.contains(*p)
                        && !b.excluded.contains(*p)
                        && (!self.config.connect_only || self.addr_book.is_pinned(p))
                })
                .map(|(p, _)| *p)
                .collect();
            if !candidates.contains(&session_peer) {
                candidates.push(session_peer);
            }
            let load = |p: &PeerId| b.in_flight.values().filter(|f| f.peer == *p).count();
            let peer = candidates
                .into_iter()
                .min_by_key(|p| (load(p), *p != session_peer))
                .expect("session peer is always a candidate");
            b.in_flight.insert(
                start,
                InFlight {
                    peer,
                    count,
                    sent: Instant::now(),
                    request: None,
                },
            );
            sends.push((peer, start, count));
        }
        for (peer, start, count) in sends {
            let id = self.network.request(
                peer,
                Message::GetBatches {
                    start_height: start,
                    count,
                },
            );
            let in_flight = self
                .sync
                .as_mut()
                .and_then(|s| s.blocks.as_mut())
                .and_then(|b| b.in_flight.get_mut(&start));
            if let Some(f) = in_flight {
                f.request = Some(id);
            }
        }
    }

    fn on_batches(&mut self, peer: PeerId, start_height: u64, mut batches: Vec<Batch>) {
        enum Verdict {
            Ok,
            Ban(&'static str),
            Abort(&'static str),
        }
        let Some(s) = self.sync.as_mut() else { return };
        let session_peer = s.peer;
        let Some(b) = s.blocks.as_mut() else { return };
        match b.in_flight.get(&start_height) {
            Some(f) if f.peer == peer => {}
            _ => return,
        }
        let req = b.in_flight.remove(&start_height).expect("checked above");
        s.last_progress = Instant::now();
        batches.truncate(req.count as usize);

        let verdict = if batches.is_empty() {
            b.retry.push_back((start_height, req.count));
            if peer == session_peer {
                Verdict::Abort("sync peer returned no blocks")
            } else {
                b.excluded.insert(peer);
                Verdict::Ok
            }
        } else {
            let expected = self
                .storage
                .load_sync_headers(start_height, batches.len() as u64)
                .unwrap_or_default();
            let ours_missing = expected.len() < batches.len();
            let matches = !ours_missing
                && batches
                    .iter()
                    .zip(&expected)
                    .all(|(x, h)| x.extension == h.extension && x.aux_pow == h.aux_pow);
            if ours_missing {
                // The headers to judge these blocks by are gone from this
                // node's own store, which says nothing about the peer.
                Verdict::Abort("this node no longer holds the verified headers of these blocks")
            } else if !matches {
                b.retry.push_back((start_height, req.count));
                if peer == session_peer {
                    Verdict::Ban("blocks do not match the verified headers")
                } else {
                    // Probably on another chain; just stop asking it.
                    b.excluded.insert(peer);
                    Verdict::Ok
                }
            } else {
                let got = batches.len() as u64;
                if got < req.count {
                    // Size-limited response: fetch the rest next.
                    b.retry.push_front((start_height + got, req.count - got));
                }
                let bytes: usize = batches
                    .iter()
                    .map(|x| bincode::serialized_size(x).unwrap_or(0) as usize)
                    .sum();
                b.buffered_bytes += bytes;
                b.buffer.insert(
                    start_height,
                    Chunk {
                        source: peer,
                        batches,
                        headers: expected,
                        bytes,
                    },
                );
                Verdict::Ok
            }
        };
        match verdict {
            Verdict::Ok => {
                self.try_apply_next();
                self.schedule_batch_requests();
            }
            Verdict::Ban(reason) => self.ban_peer(peer, reason),
            // Lying about blocks costs real headers first; an honest peer
            // that has pruned them is merely no use to us.
            Verdict::Abort(reason) => self.abort_sync(reason, Blame::Pause),
        }
    }

    fn try_apply_next(&mut self) {
        // The PQ set the chunk applies to, chosen before the mutable borrow: a
        // session with neither a staged set nor a fork-point set must not fall
        // back to the tip's. That fallback is what made a reorg validate a
        // competing block against a set that had already spent its inputs.
        let base = {
            let Some(s) = self.sync.as_ref() else { return };
            let Some(b) = s.blocks.as_ref() else { return };
            if b.applying || b.candidate.is_none() {
                return;
            }
            match (&b.staged_lact, &b.base_lact) {
                (Some(staged), _) => Some(staged.clone()),
                (None, Some(base)) => Some(base.clone()),
                (None, None) => None,
            }
        };
        let Some(mut lact) = base else {
            self.abort_sync(
                "the PQ set at the sync's fork point is unavailable",
                Blame::Pause,
            );
            return;
        };
        let Some(s) = self.sync.as_mut() else { return };
        let (id, cancel) = (s.id, s.cancel.clone());
        let Some(b) = s.blocks.as_mut() else { return };
        if b.applying || b.candidate.is_none() {
            return;
        }
        // Drop chunks entirely behind the cursor (overlapping retries).
        while let Some((&k, c)) = b.buffer.first_key_value() {
            if k + c.batches.len() as u64 > b.cursor {
                break;
            }
            if let Some(c) = b.buffer.remove(&k) {
                b.buffered_bytes -= c.bytes;
            }
        }
        let Some((&k, _)) = b.buffer.first_key_value() else {
            return;
        };
        if k > b.cursor {
            return; // waiting for the chunk at the cursor
        }
        let mut chunk = b.buffer.remove(&k).expect("key exists");
        b.buffered_bytes -= chunk.bytes;
        let skip = (b.cursor - k) as usize;
        chunk.batches.drain(..skip);
        chunk.headers.drain(..skip);

        let source = chunk.source;
        // PQ payloads this chunk needs. A block whose header midstate is not
        // the legacy fold of its body carried PQ transactions, and they have to
        // be applied with it. When this node does not hold one — or holds a
        // row from another branch at that height, which hashes to a different
        // header — the chunk is kept and the payload is fetched over the PQ
        // lane: a legacy peer can serve the block and a PQ peer the payload,
        // and the chunk goes through once both are here.
        let mut payloads: Vec<Option<LactBatch>> = Vec::with_capacity(chunk.batches.len());
        let mut missing: Vec<u64> = Vec::new();
        for (batch, header) in chunk.batches.iter().zip(chunk.headers.iter()) {
            if lact_payload_needed(batch, header) {
                // This session's own received payload first: it is the block
                // the chunk's header commits to and it is not on disk. A row
                // already at this height is only used when it is this header's
                // block — a row another branch left there is not.
                let received = b
                    .received_payloads
                    .get(&header.height)
                    .filter(|block| lact_payload_matches(header, block))
                    .cloned();
                match received.or_else(|| stored_lact_payload(&self.storage, header)) {
                    Some(block) => payloads.push(Some(block)),
                    None => {
                        payloads.push(None);
                        missing.push(header.height);
                    }
                }
            } else {
                payloads.push(None);
            }
        }
        if !missing.is_empty() {
            // A height whose request is still in flight is not asked for
            // again: the chunk is retried on every payload that lands and on
            // every tick, and a run of stale rows would otherwise multiply
            // one chunk's requests into a flood the peer rate-limits.
            let now = Instant::now();
            let retry_after = Duration::from_secs(LACT_PAYLOAD_RETRY_SECS);
            let mut asked = 0usize;
            let others: Vec<PeerId> = self
                .network
                .lact_peers()
                .into_iter()
                .filter(|p| *p != source)
                .collect();
            let mut waiting: HashSet<u64> = self
                .lact_requests
                .values()
                .filter(|(_, sent)| sent.elapsed() < retry_after)
                .map(|(h, _)| *h)
                .collect();
            for height in missing {
                if waiting.contains(&height) {
                    continue;
                }
                if waiting.len() >= LACT_PAYLOADS_IN_FLIGHT {
                    break;
                }
                let asks = b.payload_asks.get(&height).copied().unwrap_or(0);
                let target = payload_peer(source, &others, asks);
                // The peer charges inbound requests against its own budget, so
                // a 64-payload chunk asked for at once overruns it and the
                // excess is answered `Pong` (the payload never arrives). Ask
                // only what this window admits; the tick asks the rest when the
                // window rolls over.
                let rate = self
                    .lact_ask_rates
                    .entry(target)
                    .or_insert_with(|| LactRate::limited_at(LACT_PAYLOAD_REQUESTS_PER_WINDOW, now));
                if !rate.allow(LactRate::cost(&LactMessage::GetBlock { height }), now) {
                    continue;
                }
                // An earlier request for the height stays: its answer may only
                // be slow. The network layer reports the ones that get none.
                let id = self.network.lact_request(target, LactMessage::GetBlock { height });
                self.lact_requests.insert(id, (height, now));
                waiting.insert(height);
                b.payload_asks.insert(height, asks + 1);
                asked += 1;
            }
            if asked > 0 {
                tracing::info!(
                    "{asked} PQ payload(s) missing for the chunk at {k} from {source}: asked the PQ lane, chunk kept"
                );
            }
            b.applying = false;
            b.buffered_bytes += chunk.bytes;
            b.buffer.insert(k, chunk);
            return;
        }

        let mut state = b.candidate.take().expect("checked above");
        let mut ts = b.timestamps.clone();
        b.applying = true;
        let tx = self.internal_tx.clone();
        tokio::task::spawn_blocking(move || {
            let mut applied = Vec::new();
            let mut effects = Vec::new();
            let mut applied_payloads: Vec<Option<LactBatch>> = Vec::new();
            let mut undos: Vec<Option<crate::storage::LactUndo>> = Vec::new();
            let mut error = None;
            for ((batch, header), payload) in
                chunk.batches.into_iter().zip(chunk.headers).zip(payloads)
            {
                if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                    error = Some("sync session ended".into());
                    break;
                }
                // The header's proof of work was checked under the algorithm
                // its height selects; the block must apply at that height.
                if header.height != state.height {
                    error = Some(format!(
                        "header {} would apply at height {}",
                        header.height, state.height
                    ));
                    break;
                }
                // What the block removes from the set, captured before it is
                // applied so a reorg can put it back.
                let undo = match &payload {
                    Some(block) => match crate::storage::LactUndo::record(&lact, &block.txs) {
                        Ok(u) => Some(u),
                        Err(e) => {
                            error = Some(format!(
                                "PQ undo for block {} cannot be recorded: {e:#}",
                                header.height
                            ));
                            break;
                        }
                    },
                    None => None,
                };
                let hash = compute_header_hash(&header);
                let result = match &payload {
                    Some(block) => apply_lact_batch_skip_pow(
                        &mut state,
                        &mut lact,
                        block,
                        ts.make_contiguous(),
                        hash,
                    ),
                    None => apply_batch_skip_pow(&mut state, &batch, ts.make_contiguous(), hash),
                };
                if let Err(e) = result {
                    error = Some(format!("block {} invalid: {e:#}", header.height));
                    break;
                }
                ts.push_back(batch.timestamp);
                while ts.len() > DIFFICULTY_LOOKBACK as usize {
                    ts.pop_front();
                }
                applied.push(batch);
                effects.push(state.effects.clone());
                applied_payloads.push(payload);
                undos.push(undo);
            }
            let _ = tx.send(Internal::BatchesApplied {
                session: id,
                source,
                candidate: state,
                timestamps: ts,
                applied,
                effects,
                payloads: applied_payloads,
                undos,
                lact,
                error,
            });
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn on_batches_applied(
        &mut self,
        id: u64,
        source: PeerId,
        new_state: State,
        new_ts: VecDeque<u64>,
        applied: Vec<Batch>,
        effects: Vec<Arc<crate::core::types::BlockEffects>>,
        payloads: Vec<Option<LactBatch>>,
        undos: Vec<Option<crate::storage::LactUndo>>,
        lact: LactUtxoSet,
        error: Option<String>,
    ) {
        let Some(mut s) = self.sync.take() else {
            return;
        };
        if s.id != id || s.blocks.is_none() {
            self.sync = Some(s);
            return;
        }
        let session_peer = s.peer;
        let verified_to = s.headers.verified_to;
        let our_height = self.state.height;
        let mut fatal: Option<(bool, String)> = None;
        let mut ban_other = None;
        {
            let b = s.blocks.as_mut().expect("checked above");
            b.applying = false;
            let first = b.cursor;
            b.cursor += applied.len() as u64;
            b.timestamps = new_ts.clone();
            s.last_progress = Instant::now();
            if !applied.is_empty() {
                self.sync_stats.batch_chunks_applied += 1;
                self.batch_sources.insert(source);
            }
            if b.committed {
                if !applied.is_empty() {
                    if our_height != first {
                        fatal = Some((false, "chain tip moved during sync".into()));
                    } else {
                        let blocks = Self::lact_blocks(&applied, &payloads);
                        if let Err(e) = self
                            .storage
                            .commit_chain_lact(first, &blocks, &effects, &new_state)
                        {
                            fatal =
                                Some((false, format!("persisting synced blocks failed: {e:#}")));
                        } else if let Err(e) =
                            self.persist_lact_run(first, &blocks, &undos, &lact)
                        {
                            fatal = Some((false, e));
                        } else {
                            // Committed heights are the chain's now: their
                            // payloads are on disk and the staged copies go.
                            b.received_payloads.retain(|h, _| *h >= new_state.height);
                            // The next chunk applies on top of this one. Left
                            // at the session's starting set, every chunk threw
                            // away the coins of the chunk before it.
                            b.staged_lact = Some(lact.clone());
                            self.adopt_chain_lact(
                                new_state.clone(),
                                new_ts.clone(),
                                first,
                                &applied,
                                false,
                                Some(lact),
                            );
                            self.trust_lact();
                        }
                    }
                }
            } else {
                b.staged.extend(applied);
                b.staged_effects.extend(effects);
                b.staged_payloads.extend(payloads);
                b.staged_undos.extend(undos);
                b.staged_lact = Some(lact);
                let heavier = new_state.weight() > self.state.weight()
                    && choose_best_state(&self.state, &new_state).mw_midstate
                        == new_state.mw_midstate;
                if heavier {
                    let blocks = std::mem::take(&mut b.staged);
                    let staged_effects = std::mem::take(&mut b.staged_effects);
                    let staged_payloads = std::mem::take(&mut b.staged_payloads);
                    let staged_undos = std::mem::take(&mut b.staged_undos);
                    // The set this branch leaves: staged with the chunk that
                    // applied. The tip's set is not a fallback — validating and
                    // adopting against it is the reorg bug this path exists to
                    // avoid.
                    //
                    // Copied, not taken: the next chunk starts from it.
                    let staged_lact = b.staged_lact.clone();
                    if let Some(staged_lact) = staged_lact {
                        let with_pq = Self::lact_blocks(&blocks, &staged_payloads);
                        match self.storage.commit_chain_lact(
                            b.fork,
                            &with_pq,
                            &staged_effects,
                            &new_state,
                        ) {
                            Ok(()) => {
                                match self.persist_lact_run(
                                    b.fork,
                                    &with_pq,
                                    &staged_undos,
                                    &staged_lact,
                                ) {
                                    Err(e) => fatal = Some((false, e)),
                                    Ok(()) => {
                                        // Committed heights are the chain's
                                        // now: their payloads are on disk and
                                        // the staged copies go.
                                        b.received_payloads
                                            .retain(|h, _| *h >= new_state.height);
                                        tracing::warn!(
                                            "REORG: replaced {} block(s) from height {}; new height {}",
                                            self.state.height - b.fork,
                                            b.fork,
                                            new_state.height
                                        );
                                        self.adopt_chain_lact(
                                            new_state.clone(),
                                            new_ts.clone(),
                                            b.fork,
                                            &blocks,
                                            true,
                                            Some(staged_lact),
                                        );
                                        self.trust_lact();
                                        b.committed = true;
                                    }
                                }
                            }
                            Err(e) => {
                                fatal = Some((false, format!("persisting reorg failed: {e:#}")))
                            }
                        }
                    } else {
                        fatal = Some((
                            false,
                            "the PQ set this branch leaves is unavailable".into(),
                        ));
                    }
                }
            }
            b.candidate = Some(new_state);

            if let Some(e) = error {
                if source == session_peer {
                    fatal = Some((true, e));
                } else {
                    // Only that peer's data was bad: drop it, refetch elsewhere.
                    b.excluded.insert(source);
                    let theirs: Vec<u64> = b
                        .buffer
                        .iter()
                        .filter(|(_, c)| c.source == source)
                        .map(|(k, _)| *k)
                        .collect();
                    for k in theirs {
                        if let Some(c) = b.buffer.remove(&k) {
                            b.buffered_bytes -= c.bytes;
                            b.retry.push_back((k, c.batches.len() as u64));
                        }
                    }
                    let next_key = b.buffer.keys().next().copied().unwrap_or(u64::MAX);
                    let count = next_key
                        .min(verified_to)
                        .saturating_sub(b.cursor)
                        .min(MAX_GETBATCHES_COUNT);
                    if count > 0 {
                        b.retry.push_front((b.cursor, count));
                    }
                    ban_other = Some((source, e));
                }
            }
        }
        self.sync = Some(s);
        if let Some((peer, e)) = ban_other {
            self.ban_peer(peer, &format!("served an invalid block ({e})"));
        }
        match fatal {
            Some((true, e)) => {
                self.ban_peer(session_peer, &e);
                return;
            }
            Some((false, e)) => {
                self.abort_sync(&e, Blame::Pause);
                return;
            }
            None => {}
        }
        self.try_apply_next();
        self.schedule_batch_requests();
        self.maybe_finish_sync();
        self.publish_info();
    }

    /// The `LactBatch` list a commit needs: each applied block with the payload
    /// it carried, or as a legacy block when it had none.
    fn lact_blocks(applied: &[Batch], payloads: &[Option<LactBatch>]) -> Vec<LactBatch> {
        applied
            .iter()
            .enumerate()
            .map(|(i, batch)| match payloads.get(i).and_then(|p| p.clone()) {
                Some(block) => block,
                None => LactBatch::legacy(batch.clone()),
            })
            .collect()
    }

    /// Forgets the PQ payload a replaced block left at `height`: the row is
    /// rewritten as the legacy block and its undo cleared.
    ///
    /// Without this a reorg that puts a legacy block where a PQ one was would
    /// leave the old transactions in the table, and the next replay of that
    /// branch would resurrect coins the winning branch never had.
    fn clear_replaced_payload(&self, height: u64, block: &Batch) -> Result<()> {
        let held = self.storage.load_lact_batch(height)?;
        if held.map(|b| !b.txs.is_empty()).unwrap_or(false) {
            self.storage
                .save_lact_batch(height, &LactBatch::legacy(block.clone()))?;
            if self
                .storage
                .lact_undo(height)?
                .is_some_and(|u| !u.spent.is_empty() || !u.created.is_empty())
            {
                self.storage
                    .attach_lact_undo(height, crate::storage::LactUndo::default())?;
            }
        }
        Ok(())
    }

    /// Persists a committed run of PQ state: each block's payload (or the empty
    /// payload that replaces one), what each PQ block removed from the set, and
    /// the set the run leaves.
    fn persist_lact_run(
        &mut self,
        first: u64,
        blocks: &[LactBatch],
        undos: &[Option<crate::storage::LactUndo>],
        set: &LactUtxoSet,
    ) -> std::result::Result<(), String> {
        for (i, block) in blocks.iter().enumerate() {
            let height = first + i as u64;
            if block.is_legacy() {
                self.clear_replaced_payload(height, &block.batch)
                    .map_err(|e| format!("PQ payload at {height} did not clear: {e:#}"))?;
                continue;
            }
            self.storage
                .save_lact_batch(height, block)
                .map_err(|e| format!("PQ payload at {height} did not persist: {e:#}"))?;
            match undos.get(i).and_then(|u| u.clone()) {
                Some(undo) => self
                    .storage
                    .attach_lact_undo(height, undo)
                    .map_err(|e| format!("PQ undo at {height} did not persist: {e:#}"))?,
                // A payload with no undo could never be rolled back; refusing
                // here is what keeps a later reorg from being half-applied.
                None => {
                    return Err(format!(
                        "PQ payload at {height} has no undo record to roll it back with"
                    ))
                }
            }
        }
        self.storage
            .save_lact_utxos(set)
            .map_err(|e| format!("PQ set did not persist: {e:#}"))
    }

    // ── Finality and snapshots ──────────────────────────────────────────

    fn anchors_path(&self) -> PathBuf {
        self.config
            .anchors_file
            .clone()
            .unwrap_or_else(|| self.config.data_dir.join("anchors.jsonl"))
    }

    // Anchor records are checked in two steps. The cheap checks (the
    // record's id, its network, and that its evidence is as deep and as
    // heavy as this node requires) run here. Records that pass are verified
    // on a blocking worker, at most `MAX_ANCHOR_JOBS` batches at a time:
    // each costs an extension per Midstate header not verified before.
    // Evidence that is weaker than we ask for may be another node's policy
    // and is just ignored; evidence that is forged gets its sender banned.

    /// Takes anchor records from `source`: drops those already known or
    /// waiting, checks the rest cheaply, and queues them for verification.
    fn queue_anchors(&mut self, source: AnchorSource, list: Vec<AnchorRecord>) {
        let mut records = Vec::new();
        let mut digests = Vec::new();
        let mut weak: Option<anyhow::Error> = None;
        for mut record in list {
            if self.finality.knows(&record.checkpoint.id()) {
                continue;
            }
            match precheck(&mut record, &self.finality.cfg) {
                Ok(()) => {}
                Err(RecordFault::Policy(e)) => {
                    tracing::debug!("ignoring anchor {}: {:#}", record.checkpoint_id, e);
                    weak = Some(e);
                    continue;
                }
                Err(fault @ RecordFault::Invalid(_)) => {
                    let faults = vec![(record.checkpoint_id.clone(), fault)];
                    if matches!(source, AnchorSource::File) {
                        self.report_anchor_faults(AnchorSource::File, faults);
                        continue;
                    }
                    return self.report_anchor_faults(source, faults);
                }
            }
            let digest = record_digest(&record);
            if self.anchors_in_flight.contains(&digest) || digests.contains(&digest) {
                continue;
            }
            records.push(record);
            digests.push(digest);
        }
        if records.is_empty() {
            if let AnchorSource::Rpc(reply) = source {
                let _ = reply.send(weak.map_or(Ok(()), Err));
            }
            return;
        }
        match &source {
            AnchorSource::Peer(peer) => {
                if self.anchor_queue.len() >= MAX_QUEUED_ANCHOR_BATCHES
                    || !self.anchor_peers.insert(*peer)
                {
                    tracing::debug!("anchor verification busy; dropping records from {}", peer);
                    return;
                }
            }
            AnchorSource::Rpc(_) if self.anchor_queue.len() >= MAX_QUEUED_ANCHOR_BATCHES => {
                if let AnchorSource::Rpc(reply) = source {
                    let _ = reply.send(Err(anyhow!("anchor verification is busy; try again")));
                }
                return;
            }
            _ => {}
        }
        self.anchors_in_flight.extend(digests.iter().copied());
        if matches!(source, AnchorSource::File) {
            // Batches the size of a message, so peers' batches interleave.
            while records.len() > MAX_ANCHORS_PER_MESSAGE {
                let rest = records.split_off(MAX_ANCHORS_PER_MESSAGE);
                let rest_digests = digests.split_off(MAX_ANCHORS_PER_MESSAGE);
                self.anchor_store_batches += 1;
                self.anchor_queue.push_back(AnchorBatch {
                    source: AnchorSource::File,
                    records: std::mem::replace(&mut records, rest),
                    digests: std::mem::replace(&mut digests, rest_digests),
                });
            }
            self.anchor_store_batches += 1;
        }
        self.anchor_queue.push_back(AnchorBatch {
            source,
            records,
            digests,
        });
        self.start_anchor_jobs();
    }

    fn start_anchor_jobs(&mut self) {
        while self.anchor_jobs < MAX_ANCHOR_JOBS {
            let Some(batch) = self.anchor_queue.pop_front() else {
                return;
            };
            // Another batch may have brought the same checkpoints meanwhile.
            let records: Vec<AnchorRecord> = batch
                .records
                .into_iter()
                .filter(|r| !self.finality.knows(&r.checkpoint.id()))
                .collect();
            self.anchor_jobs += 1;
            let source = batch.source;
            let digests = batch.digests;
            let (cfg, checked, tx) = (
                self.finality.cfg.clone(),
                self.checked_links.clone(),
                self.internal_tx.clone(),
            );
            // Every record is checked even after a forgery is found: a copy
            // of a genuine record in a forger's batch kept identical copies
            // from other peers out of the queue. Each forged record costs
            // one extension, its first header's.
            tokio::task::spawn_blocking(move || {
                let mut verified = Vec::new();
                let mut faults = Vec::new();
                for record in records {
                    match verify_evidence(&record, &cfg, &checked) {
                        Ok(()) => verified.push(record),
                        Err(fault) => faults.push((record.checkpoint_id.clone(), fault)),
                    }
                }
                let _ = tx.send(Internal::AnchorsChecked {
                    source,
                    digests,
                    verified,
                    faults,
                });
            });
        }
    }

    fn on_anchors_checked(
        &mut self,
        source: AnchorSource,
        digests: Vec<[u8; 32]>,
        verified: Vec<AnchorRecord>,
        faults: Vec<(String, RecordFault)>,
    ) {
        self.anchor_jobs = self.anchor_jobs.saturating_sub(1);
        for d in &digests {
            self.anchors_in_flight.remove(d);
        }
        match &source {
            AnchorSource::Peer(peer) => {
                self.anchor_peers.remove(peer);
            }
            AnchorSource::File => {
                self.anchor_store_batches = self.anchor_store_batches.saturating_sub(1)
            }
            AnchorSource::Rpc(_) => {}
        }
        let mut added = false;
        for record in verified {
            added |= self.finality.insert_verified(record);
        }
        if added {
            self.refresh_floor();
        }
        self.report_anchor_faults(source, faults);
        self.start_anchor_jobs();
    }

    /// Tells `source` what became of its records: bans a peer that sent
    /// forged evidence, answers the RPC, logs for the store.
    fn report_anchor_faults(&mut self, source: AnchorSource, faults: Vec<(String, RecordFault)>) {
        match source {
            AnchorSource::Peer(peer) => {
                if let Some((id, fault)) = faults.into_iter().next() {
                    self.ban_peer(peer, &format!("forged anchor {id}: {fault}"));
                }
            }
            AnchorSource::Rpc(reply) => {
                let _ = reply.send(match faults.into_iter().next() {
                    Some((_, fault)) => Err(anyhow!("{fault}")),
                    None => Ok(()),
                });
            }
            AnchorSource::File => {
                for (id, fault) in faults {
                    tracing::warn!("ignoring stored anchor {id}: {fault}");
                }
            }
        }
    }

    /// Reads records appended to the anchor store since the last read, on a
    /// blocking worker, once the previous read's records are verified.
    /// Records at or below the floor are skipped (except the floor's own,
    /// which snapshots are served at): they can no longer finalize anything.
    fn read_anchor_store(&mut self) {
        if self.anchor_store_reading || self.anchor_store_batches > 0 {
            return;
        }
        let path = self.anchors_path();
        let len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if len == self.anchor_store_offset {
            return;
        }
        self.anchor_store_reading = true;
        let (offset, tx) = (self.anchor_store_offset, self.internal_tx.clone());
        let floor = self.finality.floor();
        let floor_id = self.storage.finality().ok().and_then(|f| f.checkpoint_id);
        let wanted = move |r: &AnchorRecord| {
            r.checkpoint.mw_height > floor || Some(r.checkpoint.id()) == floor_id
        };
        tokio::task::spawn_blocking(move || {
            let read = load_records_from(&path, offset, STORE_RECORDS_PER_READ, wanted);
            let (records, offset) = match read {
                Ok(read) => read,
                Err(e) => {
                    tracing::warn!("reading {}: {:#}", path.display(), e);
                    (Vec::new(), offset)
                }
            };
            let _ = tx.send(Internal::AnchorStoreRead { records, offset });
        });
    }

    /// Raises the finalized floor if a known checkpoint now qualifies.
    /// Cheap: a few storage reads per known record.
    fn refresh_floor(&mut self) {
        match self.finality.refresh(&self.storage, &self.state) {
            Ok(Some(info)) => {
                if let Err(e) = self.storage.set_finality(&info) {
                    tracing::error!("recording finality failed: {:#}", e);
                    return;
                }
                tracing::info!("checkpoint at height {} finalized", info.floor);
                self.state_cache.retain(|h, _| *h >= info.floor);
                if self.config.finality.prune {
                    let (storage, floor) = (self.storage.clone(), info.floor);
                    tokio::task::spawn_blocking(move || match storage.prune_bodies_below(floor) {
                        Ok(n) if n > 0 => {
                            tracing::info!("pruned {} block bodies below height {}", n, floor)
                        }
                        Ok(_) => {}
                        Err(e) => tracing::warn!("pruning failed: {:#}", e),
                    });
                }
                self.publish_info();
            }
            Ok(None) => {}
            Err(e) => tracing::warn!("finality refresh failed: {:#}", e),
        }
    }

    // ── Serving requests off the event loop ─────────────────────────────

    /// Counts a request about to be served off the event loop, unless the
    /// peer or the node is at its limit.
    fn start_serving(&mut self, peer: PeerId) -> bool {
        let mine = self.serving.get(&peer).copied().unwrap_or(0);
        if self.serving_total >= MAX_SERVE_JOBS || mine >= MAX_SERVE_JOBS_PER_PEER {
            return false;
        }
        *self.serving.entry(peer).or_insert(0) += 1;
        self.serving_total += 1;
        true
    }

    /// Answers a peer's request from storage on a blocking worker. Past the
    /// limits the request is dropped, which the peer sees as a failed
    /// request (as it would a slow or departed peer's).
    fn serve(
        &mut self,
        peer: PeerId,
        channel: Option<ResponseChannel<Message>>,
        build: impl FnOnce(&Storage) -> Message + Send + 'static,
    ) {
        let Some(channel) = channel else { return };
        if !self.start_serving(peer) {
            tracing::debug!("busy: dropping a request from {}", peer);
            return;
        }
        let (storage, tx) = (self.storage.clone(), self.internal_tx.clone());
        tokio::task::spawn_blocking(move || {
            let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build(&storage)));
            let reply = built.ok().map(|message| (channel, message));
            let _ = tx.send(Internal::Served { peer, reply });
        });
    }

    /// A light client's request that reads storage, served like [`Node::serve`].
    fn serve_light(
        &mut self,
        peer: PeerId,
        request: LightRequest,
        respond: oneshot::Sender<LightResponse>,
    ) {
        if !self.start_serving(peer) {
            let _ = respond.send(LightResponse::error("busy; try again"));
            return;
        }
        let (storage, tip, tx) = (
            self.storage.clone(),
            self.state.height,
            self.internal_tx.clone(),
        );
        let honest = self.network.observe_honest_light_peer(peer);
        tokio::spawn(async move {
            let response = tokio::task::spawn_blocking(move || {
                match light_from_storage(&storage, tip, request) {
                    Ok(v) => LightResponse::success(v),
                    Err(e) => LightResponse::error(format!("{e:#}")),
                }
            })
            .await
            .unwrap_or_else(|_| LightResponse::error("internal error"));
            if response.ok {
                honest.await;
            }
            let _ = respond.send(response);
            let _ = tx.send(Internal::Served { peer, reply: None });
        });
    }

    /// One part of a snapshot, building it in the background on first use.
    /// `total == 0` means "not ready yet, ask again".
    fn snapshot_part(&mut self, checkpoint_id: [u8; 32], part: u32) -> Message {
        let not_ready = Message::SnapshotPart {
            checkpoint_id,
            part,
            total: 0,
            data: Vec::new(),
        };
        if let Some((id, bytes)) = &self.snapshot_cache {
            if *id == checkpoint_id {
                let total = bytes.len().div_ceil(SNAPSHOT_PART_BYTES).max(1) as u32;
                let start = part as usize * SNAPSHOT_PART_BYTES;
                if part >= total {
                    return not_ready;
                }
                let data = bytes[start..(start + SNAPSHOT_PART_BYTES).min(bytes.len())].to_vec();
                return Message::SnapshotPart {
                    checkpoint_id,
                    part,
                    total,
                    data,
                };
            }
        }
        let Some(record) = self.finality.get(&checkpoint_id).cloned() else {
            return not_ready;
        };
        if self.snapshot_building.is_none() {
            self.snapshot_building = Some(checkpoint_id);
            let (storage, state, tx) = (
                self.storage.clone(),
                self.state.clone(),
                self.internal_tx.clone(),
            );
            tokio::task::spawn_blocking(move || {
                let result = storage
                    .export_snapshot(&state, &record.checkpoint)
                    .and_then(|s| Ok(Arc::new(bincode::serialize(&s)?)));
                let _ = tx.send(Internal::SnapshotReady {
                    checkpoint_id,
                    result,
                });
            });
        }
        not_ready
    }

    // ── Mining ──────────────────────────────────────────────────────────

    fn refresh_mining(&mut self) {
        let turns = crate::core::turnstile::Turnstile::default();
        let exits_only = turns.exits_only(self.state.height);
        if self.config.mine_to.is_none() && self.config.mine_to_pq.is_none() {
            self.miner.stop();
            return;
        }
        if !exits_only && self.config.mine_to.is_none() {
            // Below activation the reward is a legacy coinbase, so a PQ
            // address alone has nothing to pay.
            self.miner.stop();
            return;
        }
        if exits_only && self.config.mine_to_pq.is_none() {
            if !self.warned_no_pq_payout {
                self.warned_no_pq_payout = true;
                tracing::warn!(
                    "mining stopped at block {}: from {} rewards are paid in PQ only, and no \
                     --mine-to-pq is configured",
                    self.state.height,
                    turns.h_pq
                );
            }
            self.miner.stop();
            return;
        }
        if self.chain_syncing()
            || self.state.height == 0
            || self.last_tip_change.elapsed() < self.config.min_block_interval
        {
            // The fast tick retries once the pacing interval has passed.
            self.miner.stop();
            return;
        }
        self.plan_orphaning();
        // Signed as this node's bond, whose registration rides in its blocks
        // (taking room from transactions) until the chain has it, as do the
        // midstate headers the relay lacks.
        let bond = self.mining_bond.read().expect("mining bond lock poisoned").clone();
        // The legacy payout is irrelevant from activation (no legacy coinbase
        // is built), so an empty list is what the PQ-only block passes.
        let payouts: Vec<(StealthAddress, u64)> =
            self.config.mine_to.map(|a| vec![(a, 1u64)]).unwrap_or_default();
        let pool = self.mempool.candidates();
        let feed = self.relay_feed.read().expect("relay feed lock poisoned");
        // Past a run of other producers' over-cap blocks, on the block before
        // it, while a block of ours there would count in full and outweigh
        // the tip (`core::orphan`). Whether it would is the same for every
        // template on this tip, so a refusal holds until the tip moves.
        let base = self.orphan.base.clone().filter(|_| !self.orphan.declined).filter(|b| {
            // A PQ-only producer has no legacy payout, so it cannot build the
            // pre-activation block an orphan replacement below `H_PQ` needs.
            self.config.mine_to.is_some() || turns.exits_only(b.height())
        });
        let orphaning = base.as_ref().and_then(|b| {
            orphan_template(b, &pool, &payouts, [0u8; 32], bond.as_ref(), Some(&feed))
        });
        let (template, migrations) = match orphaning {
            Some((t, _)) => (Ok(t), Vec::new()),
            None => {
                if base.is_some() {
                    self.orphan.declined = true;
                }
                // Selected before the state and timestamp borrows below: the
                // draw reads the whole node (bond, migration pool, tip).
                let mut migrations: Vec<crate::core::lact::migration::MigrationBundle> =
                    self.migrations_for_block();
                let state = &self.state;
                let timestamps: &[u64] = self.timestamps.make_contiguous();
                let budget = transaction_budget(state, payouts.len(), bond.as_ref(), Some(&feed));
                // From activation the legacy pool is exit-only: anything but a
                // turnstile burn is invalid, so nothing from the legacy
                // mempool is selected and only the migrations (which burn)
                // ride along.
                let mut txs = if exits_only {
                    Vec::new()
                } else {
                    select_transactions(&pool, state.height, budget)
                };
                // A migration rides whole or not at all: its burn goes into this
                // body only because its mint goes into the payload below.
                txs.extend(migrations.iter().map(|m| m.burn.clone()));
                let build = |txs: &[crate::core::mw::Transaction]| {
                    crate::core::template::build_template_relayed(
                        state,
                        timestamps,
                        txs,
                        &payouts,
                        [0u8; 32],
                        None,
                        bond.as_ref(),
                        Some(&feed),
                    )
                    .map(|(t, _)| t)
                };
                let built = match build(&txs) {
                    Ok(t) => Ok(t),
                    Err(e) => {
                        tracing::warn!(
                            "Template with {} transactions failed ({:#}); mining an empty block",
                            txs.len(),
                            e
                        );
                        // The fallback body carries none of the migrations'
                        // burns, so their mints must not ride in the payload:
                        // `with_lact` refuses a mint whose burn the body does
                        // not hold, and keeping the selection here left the
                        // miner stopped on every tick instead of mining.
                        migrations.clear();
                        build(&[])
                    }
                };
                (built, migrations)
            }
        };
        drop(feed);
        match template {
            Ok(t) => {
                // From activation a block must lead its PQ payload with the
                // reward coinbase, so the payload is built for the template's
                // own height (an orphaned template can build below it) and the
                // migrations chosen for this body follow it. Before activation
                // the payload is the queued PQ transactions, unchanged.
                let height = t.height;
                let template_exits_only = turns.exits_only(height);
                let lact_txs = if template_exits_only {
                    let Some(payout_pq) = self.config.mine_to_pq.clone() else {
                        self.miner.stop();
                        return;
                    };
                    let mints: Vec<LactTx> = migrations.iter().map(|m| m.mint.clone()).collect();
                    match self.pq_payload_for(height, &payout_pq, mints) {
                        Ok(txs) => txs,
                        Err(e) => {
                            tracing::error!("Cannot build this block's PQ coinbase: {e:#}");
                            self.mining_lact.clear();
                            return;
                        }
                    }
                } else {
                    let mut txs = self.lact_template_payload();
                    // The other half of each selected migration. `with_lact`
                    // checks every mint against the burns the body now
                    // carries, so a pair that no longer matches fails here
                    // rather than in a block.
                    txs.extend(migrations.into_iter().map(|m| m.mint));
                    txs
                };
                let t = if lact_txs.is_empty() {
                    self.mining_lact.clear();
                    t
                } else {
                    match t.with_lact(lact_txs) {
                        Ok(t) => {
                            self.mining_lact = t.lact_txs.clone();
                            t
                        }
                        Err(e) => {
                            // A body and payload that disagree, or one over the
                            // block's PQ budget: refuse this template rather
                            // than mine a hash no node accepts. The next tick
                            // builds a fresh selection.
                            tracing::warn!("PQ payload refused for this template: {e:#}");
                            self.mining_lact.clear();
                            return;
                        }
                    }
                };
                // Without a PQ payload the block is a legacy one, and a legacy
                // block may not carry a burn: the apply path refuses it
                // (`allow_burns`), so mining it would spend the work and leave
                // the same body to fail again. The mempool no longer admits a
                // burn, which is what keeps this unreachable; refusing here is
                // the belt to that brace.
                if t.lact_txs.is_empty() {
                    if let Some(burn) = crate::core::lact::burn::first_in_batch(&t.batch) {
                        tracing::error!(
                            "Refusing to mine a legacy template carrying turnstile burn {}: a \
                             burn is only valid in a block whose PQ payload mints it",
                            hex::encode(burn)
                        );
                        self.mining_lact.clear();
                        return;
                    }
                }
                if let Some(b) = base.filter(|b| b.height() == t.height) {
                    if !self.orphan.announced {
                        self.orphan.announced = true;
                        tracing::info!(
                            "Mining on block {} past {} over-cap block(s) by other producers: \
                             a block there outweighs them",
                            b.height() - 1,
                            b.replaces()
                        );
                    }
                }
                self.miner.start(t)
            }
            Err(e) => tracing::error!("Cannot build a block template: {:#}", e),
        }
    }

    /// Works out where this node builds for the current tip
    /// (`core::orphan`): past a run of other producers' over-cap blocks, on
    /// the last block before it, if the tip ends one. The base's state comes
    /// from the plan before (a run one block longer keeps its base), from the
    /// cache of recent states, or else from undo records off the event loop,
    /// the plan being made again once it arrives.
    fn plan_orphaning(&mut self) {
        let tip = self.state.header_hash;
        // While a session downloads a heavier chain the tip is about to
        // move; the plan is made once it has.
        if self.orphan.tip == tip || self.chain_syncing() {
            return;
        }
        let previous = self.orphan.base.take();
        self.orphan.tip = tip;
        self.orphan.declined = false;
        self.orphan.announced = false;
        let Some((parent, parent_hash, run_signers)) = self.orphan_run() else {
            return;
        };
        let found = match previous.filter(|b| b.parent() == parent_hash) {
            Some(b) => Some((b.state.clone(), b.timestamps.clone())),
            None => self.state_after(parent, &parent_hash),
        };
        match found {
            Some((state, timestamps)) => {
                self.orphan.derived = None;
                self.orphan.base = Some(Arc::new(OrphanBase {
                    state,
                    timestamps,
                    tip,
                    tip_weight: self.state.weight(),
                    run_signers,
                    carried: self.reorg_cache.since(parent + 1),
                }));
            }
            // One derivation at a time; the plan is made again when it ends.
            None if self.orphan.deriving.is_some() => {}
            None => {
                self.orphan.deriving = Some(parent_hash);
                let (storage, current, tx) = (
                    self.storage.clone(),
                    self.state.clone(),
                    self.internal_tx.clone(),
                );
                tokio::task::spawn_blocking(move || {
                    let result = derive_state_after(&storage, &current, parent);
                    let _ = tx.send(Internal::OrphanBaseDerived {
                        parent: parent_hash,
                        result,
                    });
                });
            }
        }
    }

    /// The run of other producers' over-cap blocks ending at the tip that
    /// this node builds past: the height and hash of the block before it,
    /// and who signed each of its blocks, oldest first. `None` when there is
    /// no such run, or orphaning is turned off. The run is at most
    /// `max_orphan_depth` blocks (the latest, of a longer one), and stops
    /// short of the finalized floor, which no block may replace.
    fn orphan_run(&self) -> Option<(u64, [u8; 32], Vec<Option<[u8; 32]>>)> {
        if !self.config.orphan_over_cap {
            return None;
        }
        let depth = self.config.max_orphan_depth.min(MAX_ORPHAN_DEPTH);
        let tip = self.state.height.checked_sub(1)?;
        let lowest = tip
            .saturating_sub(depth)
            .max(self.finality.floor().saturating_sub(1));
        let headers = self.storage.load_headers(lowest, tip + 1 - lowest).ok()?;
        if headers.last().map(|h| h.extension.final_hash) != Some(self.state.header_hash) {
            return None;
        }
        let bond = self.mining_bond.read().expect("mining bond lock poisoned").clone();
        let bond = bond.as_ref();
        let ours = |id: &[u8; 32]| {
            bond.is_some_and(|b| b.bond_id == *id || b.co_bonds.iter().any(|c| c.bond_id == *id))
        };
        let run = orphanable_run(&headers, ours, depth) as usize;
        if run == 0 || run >= headers.len() {
            return None;
        }
        let base = &headers[headers.len() - 1 - run];
        let signers = headers[headers.len() - run..]
            .iter()
            .map(|h| h.signer)
            .collect();
        Some((base.height, base.extension.final_hash, signers))
    }

    fn on_orphan_base_derived(&mut self, parent: [u8; 32], result: Result<(State, Vec<u64>)>) {
        if self.orphan.deriving == Some(parent) {
            self.orphan.deriving = None;
        }
        match result {
            Ok(derived) => {
                self.orphan.derived = Some(derived);
                // Plan again, with it to hand.
                self.orphan.tip = [0; 32];
                self.plan_orphaning();
                self.publish_info();
                self.refresh_mining();
            }
            // Planned again when the tip next moves.
            Err(e) => tracing::debug!("Could not derive an orphan base: {:#}", e),
        }
    }

    // ── The midstate relay ──────────────────────────────────────────────

    /// What the next block would relay from the feed.
    fn relay_proposal(&self) -> Option<crate::core::relay::RelayHeaders> {
        self.relay_feed
            .read()
            .expect("relay feed lock poisoned")
            .next_for(&self.state.relay)
    }

    /// Works through the co-bonds handed in while this node runs
    /// (`co_bonds`), a step at a time, off the event loop.
    fn start_co_bonder(&mut self) {
        let Some(book) = self.co_bonds.clone() else {
            return;
        };
        self.co_bonder = Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(crate::co_bonds::TICK_SECS));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let book = book.clone();
                if tokio::task::spawn_blocking(move || book.tick()).await.is_err() {
                    tracing::warn!("a co-bond step stopped unexpectedly; the next look retries");
                }
            }
        }));
    }

    /// Polls the configured midstate node for headers past the relay's tip,
    /// checking their proof of work off the event loop.
    fn start_feeder(&mut self) {
        let Some(addr) = self.config.midstate_rpc.clone() else {
            return;
        };
        let (info, tx, every) = (
            self.info.clone(),
            self.internal_tx.clone(),
            self.config.relay_poll,
        );
        tracing::info!("Relaying midstate headers from {}", addr);
        self.feeder = Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let relay = info
                    .read()
                    .expect("node info lock poisoned")
                    .state
                    .relay
                    .clone();
                let addr = addr.clone();
                match tokio::task::spawn_blocking(move || fetch_midstate_headers(&addr, &relay))
                    .await
                {
                    Ok(Ok(Some(headers))) => {
                        if tx.send(Internal::RelayFed(headers)).is_err() {
                            return;
                        }
                    }
                    Ok(Ok(None)) => {}
                    Ok(Err(e)) => tracing::warn!("midstate feeder: {:#}", e),
                    Err(e) => tracing::warn!("midstate feeder stopped a round: {}", e),
                }
            }
        }));
    }

    // ── Light clients ───────────────────────────────────────────────────

    fn handle_light_request(&mut self, peer: PeerId, request: LightRequest) -> LightResponse {
        match self.light_request_inner(peer, request) {
            Ok(v) => LightResponse::success(v),
            Err(e) => LightResponse::error(format!("{e:#}")),
        }
    }

    fn light_request_inner(
        &mut self,
        peer: PeerId,
        request: LightRequest,
    ) -> Result<serde_json::Value> {
        use serde_json::json;
        Ok(match request {
            LightRequest::GetState => json!({
                "height": self.state.height,
                "depth": self.state.depth.to_string(),
                "weight": self.state.weight().to_string(),
                "tip": hex::encode(self.state.header_hash),
                "target": hex::encode(self.state.target),
                "timestamp": self.state.timestamp,
                "state_root": hex::encode(self.state.state_root()),
                "supply": self.state.supply,
                "utxos": self.state.utxos.len(),
                "syncing": self.chain_syncing(),
                // Blocks below this have been pruned: a wallet that would
                // scan them reads the unspent outputs (`get_utxos`) instead.
                "pruned_below": self.storage.finality().map(|f| f.pruned_below).unwrap_or(0),
                // Where else a browser can reach this node.
                "webrtc_addrs": self.network.webrtc_addrs(),
                // Light-client load, so a wallet can spread off a busy node
                // rather than every wallet piling onto the seed.
                "light_connections": self.network.light_load().0,
                "max_light_connections": self.network.light_load().1,
            }),
            LightRequest::GetHeaders { .. }
            | LightRequest::GetBlock { .. }
            | LightRequest::GetBlocks { .. }
            | LightRequest::GetScanData { .. }
            | LightRequest::GetUtxos { .. }
            | LightRequest::GetFilters { .. } => {
                return light_from_storage(&self.storage, self.state.height, request)
            }
            LightRequest::GetNodes => json!({ "nodes": self.network.webrtc_nodes(&peer) }),
            LightRequest::GetMempool => {
                let hashes = self.mempool.hashes();
                json!({
                    "count": self.mempool.len(),
                    "weight": self.mempool.total_weight(),
                    "hashes": hashes
                        .iter()
                        .take(MAX_LIGHT_MEMPOOL_HASHES)
                        .map(hex::encode)
                        .collect::<Vec<_>>(),
                    "truncated": hashes.len() > MAX_LIGHT_MEMPOOL_HASHES,
                })
            }
            LightRequest::GetMempoolTxs { hashes } => {
                if hashes.len() > MAX_LIGHT_MEMPOOL_TXS {
                    bail!("at most {MAX_LIGHT_MEMPOOL_TXS} transactions per request");
                }
                let mut txs = Vec::new();
                let mut sent = Vec::new();
                let mut bytes = 0usize;
                for h in &hashes {
                    let hash: [u8; 32] = hex::decode(h)
                        .ok()
                        .and_then(|b| b.try_into().ok())
                        .ok_or_else(|| anyhow!("not a transaction hash: {h}"))?;
                    let Some(tx) = self.mempool.get(&hash) else {
                        continue; // mined or dropped since the client looked
                    };
                    let size = bincode::serialized_size(tx)? as usize;
                    if !txs.is_empty() && bytes + size > LIGHT_BLOCKS_BYTE_LIMIT {
                        break;
                    }
                    bytes += size;
                    txs.push(tx);
                    sent.push(h.as_str());
                }
                json!({
                    // The hashes of the transactions sent, in order: any
                    // missing were mined or dropped, or did not fit.
                    "hashes": sent,
                    "txs_hex": hex::encode(bincode::serialize(&txs)?),
                })
            }
            LightRequest::SubmitTransaction { .. } => {
                return Err(anyhow!("submissions are handled asynchronously"));
            }
            LightRequest::GetUtxoProof { commitment } => {
                let bytes: [u8; 32] = hex::decode(commitment)?
                    .try_into()
                    .map_err(|_| anyhow!("commitment must be 32 bytes"))?;
                let entry = self
                    .state
                    .utxos
                    .get(&bytes)
                    .ok_or_else(|| anyhow!("not in the UTXO set"))?;
                let proof = self.state.utxo_set.prove(&utxo_leaf(&bytes, entry), true)?;
                json!({
                    "height": entry.height,
                    "coinbase": entry.coinbase,
                    "owner_key": hex::encode(entry.owner_key),
                    "state_root": hex::encode(self.state.state_root()),
                    "proof": proof,
                })
            }
        })
    }
}

/// Headers a feeder asks for at once.
const FEED_BATCH: u64 = 2_000;
/// Headers below the relay's tip a feeder fetches again, to notice a
/// midstate reorganisation.
const FEED_OVERLAP: u64 = 6;

/// The midstate headers from a little below `relay`'s tip to midstate's own
/// tip (at most `FEED_BATCH`), with their links and proofs of work checked.
fn fetch_midstate_headers(
    addr: &str,
    relay: &crate::core::relay::Relay,
) -> Result<Option<MidstateHeaders>> {
    let client = crate::rpc::RpcClient::new(addr);
    // Midstate's `/state` height counts blocks: its tip is one below.
    let blocks = client.get("/state")?["height"]
        .as_u64()
        .ok_or_else(|| anyhow!("midstate /state has no height"))?;
    let from = relay
        .tip()
        .height
        .saturating_sub(FEED_OVERLAP)
        .max(relay.base().height + 1);
    if from >= blocks {
        return Ok(None);
    }
    let count = (blocks - from).min(FEED_BATCH);
    let v = client.get(&format!("/headers/{from}/{count}"))?;
    let listed = v["headers"].as_array().cloned().unwrap_or_default();
    let mut run: Option<MidstateHeaders> = None;
    for h in &listed {
        let (link, prev) = crate::core::bond::header_link_from_json(h)?;
        match run.as_mut() {
            None => {
                run = Some(MidstateHeaders {
                    start: from,
                    prev,
                    headers: vec![link],
                })
            }
            Some(r) => {
                if r.headers.last().map(|l| l.final_hash) != Some(prev) {
                    bail!("midstate's headers from {from} do not link");
                }
                r.headers.push(link);
            }
        }
    }
    let Some(run) = run else { return Ok(None) };
    run.verify()?;
    Ok(Some(run))
}

/// Light requests answered from storage alone, which may take a while.
fn request_reads_storage(request: &LightRequest) -> bool {
    matches!(
        request,
        LightRequest::GetHeaders { .. }
            | LightRequest::GetBlock { .. }
            | LightRequest::GetBlocks { .. }
            | LightRequest::GetScanData { .. }
            | LightRequest::GetUtxos { .. }
            | LightRequest::GetFilters { .. }
    )
}

/// Answers a light request that [`request_reads_storage`], against a chain
/// of `tip` blocks.
pub(crate) fn light_from_storage(
    storage: &Storage,
    tip: u64,
    request: LightRequest,
) -> Result<serde_json::Value> {
    use serde_json::json;
    Ok(match request {
        LightRequest::GetHeaders {
            start_height,
            count,
        } => {
            let headers = storage.load_headers(start_height, count.min(MAX_GETHEADERS_COUNT))?;
            json!({ "headers_hex": hex::encode(bincode::serialize(&headers)?) })
        }
        LightRequest::GetBlock { height } => {
            let batch = storage
                .load_batch(height)?
                .ok_or_else(|| anyhow!("no block at {height}"))?;
            json!({ "height": height, "block_hex": hex::encode(bincode::serialize(&batch)?) })
        }
        LightRequest::GetBlocks {
            start_height,
            count,
        } => {
            let count = count
                .min(MAX_LIGHT_BLOCKS)
                .min(tip.saturating_sub(start_height));
            let batches = storage.load_batches(start_height, count, LIGHT_BLOCKS_BYTE_LIMIT)?;
            json!({
                "start_height": start_height,
                "count": batches.len(),
                "blocks_hex": hex::encode(bincode::serialize(&batches)?),
            })
        }
        LightRequest::GetScanData {
            start_height,
            count,
        } => {
            let count = count
                .min(MAX_LIGHT_SCAN_BLOCKS)
                .min(tip.saturating_sub(start_height));
            let run = storage.load_scan_run(start_height, count, LIGHT_BLOCKS_BYTE_LIMIT)?;
            json!({
                "start_height": start_height,
                "count": run.as_ref().map_or(0, |r| r.blocks.len()),
                "scan_hex": run.map(|r| hex::encode(r.encode())).unwrap_or_default(),
            })
        }
        LightRequest::GetUtxos { after, limit } => {
            let after = after
                .as_deref()
                .map(crate::wallet::parse_point)
                .transpose()?;
            let limit = limit.unwrap_or(256).min(1000) as usize;
            let page = storage.unspent_outputs(after, limit)?;
            let outputs = page
                .iter()
                .map(|(o, e)| {
                    Ok(json!({
                        "output_hex": hex::encode(bincode::serialize(o)?),
                        "height": e.height,
                        "coinbase": e.coinbase,
                    }))
                })
                .collect::<Result<Vec<_>>>()?;
            let next = page.last().map(|(o, _)| hex::encode(o.commitment));
            json!({ "outputs": outputs, "next": next, "height": tip })
        }
        LightRequest::GetFilters {
            start_height,
            end_height,
        } => {
            let end = end_height.min(start_height.saturating_add(1000)).min(tip);
            let mut filters = Vec::new();
            for h in start_height..end {
                if let Some(b) = storage.load_batch(h)? {
                    filters.push(json!({
                        "height": h,
                        "block_hash": hex::encode(b.extension.final_hash),
                        "filter_hex": hex::encode(CompactFilter::build(&b).data),
                        "element_count": CompactFilter::items_in(&b).len(),
                    }));
                }
            }
            json!({ "filters": filters })
        }
        _ => return Err(anyhow!("not a storage request")),
    })
}

/// Checkpoint verification: fetches the trusted checkpoint's anchor record
/// and snapshot from peers, verifies both, and imports the snapshot into the
/// (empty) database (`docs/PRUNING.md` §5).
async fn bootstrap_from_checkpoint(
    network: &mut Network,
    storage: &Storage,
    trusted: [u8; 32],
    config: &NodeConfig,
) -> Result<()> {
    tracing::info!(
        "checkpoint sync: looking for checkpoint {}",
        hex::encode(trusted)
    );
    let deadline = Instant::now() + config.bootstrap_timeout;
    let fin = &config.finality;
    // A locally supplied record is used if present.
    let mut record: Option<AnchorRecord> = load_records(
        &config
            .anchors_file
            .clone()
            .unwrap_or_else(|| config.data_dir.join("anchors.jsonl")),
    )
    .unwrap_or_default()
    .into_iter()
    .find(|r| r.checkpoint.id() == trusted);
    if let Some(r) = record.as_mut() {
        precheck(r, fin).map_err(|e| anyhow!("{e}"))?;
        verify_evidence(r, fin, &CheckedLinks::default()).map_err(|e| anyhow!("{e}"))?;
    }
    let mut source: Option<PeerId> = None;
    let mut parts: Vec<Option<Vec<u8>>> = Vec::new();
    let mut asked: HashSet<PeerId> = HashSet::new();
    let mut retry = tokio::time::interval(Duration::from_millis(500));
    loop {
        if Instant::now() > deadline {
            anyhow::bail!("checkpoint sync timed out");
        }
        tokio::select! {
            _ = retry.tick() => {
                for peer in network.connected_peers() {
                    if record.is_none() && asked.insert(peer) {
                        network.send(peer, Message::GetAnchors);
                    }
                }
                if let (Some(_), None) = (&record, source) {
                    source = network.random_peer();
                }
                if let (Some(_), Some(peer)) = (&record, source) {
                    let next = parts.iter().position(Option::is_none).unwrap_or(parts.len()) as u32;
                    network.send(peer, Message::GetSnapshot { checkpoint_id: trusted, part: next });
                }
            }
            event = network.next_event() => {
                let NetworkEvent::MessageReceived { peer, message, channel, .. } = event else { continue };
                if let Some(ch) = channel {
                    network.respond(ch, Message::Pong { nonce: 0 });
                }
                match message {
                    Message::Anchors(list) if record.is_none() => {
                        if let Some(mut r) = list.into_iter().find(|r| r.checkpoint.id() == trusted) {
                            let fin = fin.clone();
                            let checked = tokio::task::spawn_blocking(move || {
                                precheck(&mut r, &fin)?;
                                verify_evidence(&r, &fin, &CheckedLinks::default())?;
                                Ok::<_, RecordFault>(r)
                            })
                            .await
                            .map_err(|e| anyhow!("verification task failed: {e}"))?;
                            match checked {
                                Ok(r) => {
                                    tracing::info!("checkpoint sync: anchor evidence verified (from {})", peer);
                                    record = Some(r);
                                    source = Some(peer);
                                }
                                Err(RecordFault::Policy(e)) => {
                                    tracing::warn!("checkpoint sync: anchor from {} too weak: {:#}", peer, e)
                                }
                                Err(fault) => {
                                    tracing::warn!("checkpoint sync: forged anchor from {}: {}", peer, fault);
                                    network.ban_peer(peer, "forged anchor", config.ban_duration);
                                }
                            }
                        }
                    }
                    Message::SnapshotPart { checkpoint_id, part, total, data } if checkpoint_id == trusted && Some(peer) == source => {
                        if total == 0 {
                            continue; // not ready: the retry tick asks again
                        }
                        if parts.len() != total as usize {
                            parts = vec![None; total as usize];
                        }
                        if let Some(slot) = parts.get_mut(part as usize) {
                            *slot = Some(data);
                        }
                        if let Some(next) = parts.iter().position(Option::is_none) {
                            network.send(peer, Message::GetSnapshot { checkpoint_id: trusted, part: next as u32 });
                            continue;
                        }
                        let bytes: Vec<u8> = parts.drain(..).flatten().flatten().collect();
                        let snapshot: Snapshot = bincode::deserialize(&bytes)?;
                        let state = tokio::task::spawn_blocking(move || snapshot.verify(&trusted).map(|s| (snapshot, s)))
                            .await
                            .map_err(|e| anyhow!("verification task failed: {e}"))?;
                        match state {
                            Ok((snapshot, state)) => {
                                storage.import_snapshot(&snapshot, &state)?;
                                if let Some(r) = &record {
                                    let path = config.anchors_file.clone().unwrap_or_else(|| config.data_dir.join("anchors.jsonl"));
                                    let _ = crate::anchor::append_record(&path, r);
                                }
                                tracing::info!("checkpoint sync: imported state at height {}", state.height);
                                return Ok(());
                            }
                            Err(e) => {
                                tracing::warn!("checkpoint sync: snapshot from {} rejected: {:#}", peer, e);
                                network.ban_peer(peer, "served an invalid snapshot", config.ban_duration);
                                source = None;
                                parts.clear();
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Liveness regressions around the migration pool and the templates it feeds:
/// a producer must never be left holding a mint whose burn its body lacks.
#[cfg(test)]
mod liveness_tests {
    use super::*;
    use crate::core::lact::burn::BurnNote;
    use crate::core::lact::coin::Coin;
    use crate::core::lact::migration::MigrationBundle;
    use crate::core::lact::stealth::MasterSeed;
    use crate::core::lact::tx::{LactKind, MintTicket, PayRef};
    use crate::core::lact::RngCore;
    use crate::core::mw::builder::{build_transaction_with_burn, Spendable};
    use crate::core::mw::crypto::{commit, compress, random_scalar};
    use crate::core::mw::stealth::PAYLOAD_LEN;
    use crate::core::mw::{Output, WalletKeys};
    use crate::core::turnstile::H_PQ;
    use crate::core::types::{
        issued_before, utxo_leaf, UtxoEntry, GENESIS_TARGET, GENESIS_TIMESTAMP, TARGET_BLOCK_TIME,
    };
    use curve25519_dalek::ristretto::RistrettoPoint;
    use std::time::Duration;

    /// SplitMix64, for reproducible PQ proofs.
    struct TestRng {
        state: u64,
    }

    impl RngCore for TestRng {
        fn fill_bytes(&mut self, dst: &mut [u8]) {
            for chunk in dst.chunks_mut(8) {
                self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                let b = z.to_le_bytes();
                chunk.copy_from_slice(&b[..chunk.len()]);
            }
        }
    }

    fn pq_address(tag: u8) -> PqAddress {
        MasterSeed::from_bytes([tag; 32]).address()
    }

    /// A legacy coin as the chain holds it: the opening a burn spends, and the
    /// output an entry in the UTXO set is built from.
    fn coin(value: u64) -> (Spendable, Output) {
        let blinding = random_scalar();
        let owner_secret = random_scalar();
        let commitment = compress(&commit(value, &blinding));
        let owner_key = compress(&RistrettoPoint::mul_base(&owner_secret));
        let output = Output {
            commitment,
            owner_key,
            ephemeral_key: owner_key,
            view_tag: 0,
            payload: vec![0u8; PAYLOAD_LEN],
            recovery_commitment: [0u8; 32],
        };
        (
            Spendable {
                commitment,
                value,
                blinding,
                owner_secret,
            },
            output,
        )
    }

    /// The pair a wallet hands to `/lact/migrate`: the whole coin burned, and
    /// the PQ mint that receives it.
    fn bundle(spend: &Spendable, to: &PqAddress, rng: &mut TestRng) -> MigrationBundle {
        let ctx = LactContext::network();
        let note = BurnNote {
            value: spend.value,
            mask: random_scalar().to_bytes(),
            recipient: BurnNote::recipient_of(to),
        };
        let burn = build_transaction_with_burn(
            std::slice::from_ref(spend),
            &[],
            Some(&note),
            &WalletKeys::random().address(),
            0,
            0,
        )
        .expect("burn transaction")
        .tx;
        let burn_commitment = note.output().expect("burn output").commitment;
        let (pay, opening) = Coin::create(&ctx, spend.value, rng).expect("coin");
        let mint = LactTx::mint(
            &ctx,
            MintTicket {
                burn: burn_commitment,
                recipient: note.recipient,
            },
            to,
            &PayRef {
                coin: &pay,
                opening: &opening,
                to,
            },
            rng,
        )
        .expect("mint");
        MigrationBundle { burn, mint }
    }

    /// A node whose chain claims to be at `height`, holding `output` live. The
    /// storage behind it is genesis only: nothing here needs history, and every
    /// template these tests build reads what it needs from the state.
    async fn node_at(dir: &std::path::Path, height: u64, output: &Output) -> (Node, NodeHandle) {
        let mut config = NodeConfig::new(dir.join("node"), "/ip4/127.0.0.1/tcp/0".parse().unwrap());
        config.poll_interval = Duration::from_secs(60);
        config.mining_threads = 1;
        let (mut node, handle) = Node::new(config).await.expect("node");
        let mut state = State::genesis();
        state.height = height;
        state.timestamp = GENESIS_TIMESTAMP + (height - 1) * TARGET_BLOCK_TIME;
        state.target = GENESIS_TARGET;
        state.supply = issued_before(height);
        let entry = UtxoEntry {
            output_hash: output.metadata_hash(),
            owner_key: output.owner_key,
            recovery_commitment: output.recovery_commitment,
            height: 1,
            coinbase: false,
        };
        state
            .utxo_set
            .insert(utxo_leaf(&output.commitment, &entry), true);
        state.utxos.insert(output.commitment, entry);
        node.state = state;
        node.timestamps = vec![node.state.timestamp].into();
        (node, handle)
    }

    /// A valid PQ reward-coinbase block at this node's tip, and the header a
    /// sync chunk would carry for it. The synthetic chain's target is set as
    /// easy as a target can be, so the proof is one grind; nothing here needs
    /// the launch difficulty.
    fn pq_block_at(node: &mut Node) -> (LactBatch, BatchHeader) {
        node.state.target = [0xffu8; 32];
        let ctx = LactContext::network();
        let mut rng = TestRng { state: 0xBEEF };
        let to = pq_address(1);
        let total = crate::core::types::block_reward(node.state.height);
        let (coin, opening) = Coin::create(&ctx, total, &mut rng).expect("coin");
        let coinbase = LactTx::coinbase(
            &ctx,
            total,
            &PayRef {
                coin: &coin,
                opening: &opening,
                to: &to,
            },
            &mut rng,
        )
        .expect("coinbase");
        let (template, _) = crate::core::template::build_template_relayed_with_lact(
            &node.state,
            &[node.state.timestamp],
            &[],
            &[],
            [0u8; 32],
            None,
            None,
            None,
            vec![coinbase],
        )
        .expect("template");
        let block = template.mine_blocking_lact();
        let mut header = block.header().expect("header");
        header.height = node.state.height;
        (block, header)
    }

    /// A PQ block's bare legacy half is not judged at activation: every
    /// v2.1.2 node broadcasts both halves (legacy first), and judging the one
    /// without the payload can only fail — which used to blame the sender of
    /// a valid block. The block itself is taken from the PQ lane.
    #[tokio::test]
    async fn a_bare_pq_block_does_not_ban_its_sender() {
        let dir = tempfile::tempdir().unwrap();
        let (_spend, output) = coin(1_000_000);
        let (mut node, _handle) = node_at(dir.path(), H_PQ, &output).await;
        let (block, _header) = pq_block_at(&mut node);
        let peer = PeerId::random();

        node.handle_new_batch(block.batch.clone(), Some(peer));
        // Let a legacy check finish if one was started at all (the unfixed
        // path starts one, and its failure is what banned the sender).
        if let Ok(Some(msg)) = tokio::time::timeout(
            Duration::from_millis(750),
            node.internal_rx.recv(),
        )
        .await
        {
            node.handle_internal(msg);
        }
        assert!(
            !node.network.is_banned(&peer),
            "the sender of a bare PQ block must not be banned"
        );
        assert!(
            node.block_validation.is_none(),
            "no legacy validation was started for a block that has a payload"
        );

        // The block arrives with its payload on the PQ lane, and is judged
        // there.
        node.on_lact_block(block.clone(), Some(peer));
        let msg = tokio::time::timeout(Duration::from_secs(20), node.internal_rx.recv())
            .await
            .expect("the PQ lane answered")
            .expect("a validation result");
        let judged = match &msg {
            Internal::LactBlockValidated { result, .. } => result.is_ok(),
            _ => false,
        };
        assert!(judged, "the PQ lane validates the block");
        node.handle_internal(msg);
        assert!(
            !node.network.is_banned(&peer),
            "a PQ block accepted on its lane does not blame its sender"
        );
    }

    /// A PQ block that is already this node's tip is a duplicate, not a fork.
    ///
    /// Its parent is the block below the tip, so the tip-extension test fails
    /// and the block used to be taken to `on_lact_fork_block`. There it is
    /// judged against its parent's state, which lands on the tip's own weight
    /// and midstate — and `choose_best_state` answers a full tie with its
    /// second argument, so the node adopted the block it already had and
    /// broadcast it again, once per delivery. A tip that re-announced itself
    /// logged "PQ fork block at height N replaced 1 block(s)" indefinitely
    /// while the tip never moved.
    #[tokio::test]
    async fn a_pq_block_that_is_already_the_tip_is_not_taken_as_a_fork() {
        let dir = tempfile::tempdir().unwrap();
        let (_spend, output) = coin(1_000_000);
        let (mut node, _handle) = node_at(dir.path(), H_PQ, &output).await;
        let (block, _header) = pq_block_at(&mut node);
        let peer = PeerId::random();

        // The tip is this block. The fixture's storage is genesis only — see
        // `node_at` — so a block at this height cannot be committed, and the
        // tip is left as adoption would leave it: the block's own hash and
        // the height its parent was at.
        node.state.header_hash = block.batch.extension.final_hash;
        node.state.height = H_PQ + 1;

        // It arrives again: gossip hands every relay back to its origin, and
        // a pool re-submits what it already sent.
        let (reply, answer) = tokio::sync::oneshot::channel();
        node.block_replies
            .entry(block.batch.extension.final_hash)
            .or_default()
            .push(reply);
        node.on_lact_block(block.clone(), Some(peer));
        assert!(
            node.block_validation.is_none(),
            "a block that is already the tip never enters the fork path"
        );
        assert_eq!(
            node.state.header_hash, block.batch.extension.final_hash,
            "the tip did not move"
        );
        answer
            .await
            .expect("the submitter was answered")
            .expect("a block already on the chain is accepted");
        assert!(!node.network.is_banned(&peer));
    }

    /// A bare PQ block on an earlier parent is not run through the legacy fork
    /// check, which can only fail at activation and used to blame the sender;
    /// `on_lact_fork_block` is its path.
    #[tokio::test]
    async fn a_bare_pq_fork_block_is_not_judged_by_the_legacy_fork_check() {
        let dir = tempfile::tempdir().unwrap();
        let (_spend, output) = coin(1_000_000);
        let (mut node, _handle) = node_at(dir.path(), H_PQ + 1, &output).await;
        let (block, _header) = pq_block_at(&mut node);
        let peer = PeerId::random();

        // The parent's state, which `check_fork_block` would check against.
        let mut parent = node.state.clone();
        parent.height = H_PQ;
        node.state_cache
            .insert(H_PQ + 1, (parent, VecDeque::from([node.state.timestamp])));

        node.check_fork_block(block.batch.clone(), Some(peer), H_PQ);
        if let Ok(Some(msg)) = tokio::time::timeout(
            Duration::from_millis(750),
            node.internal_rx.recv(),
        )
        .await
        {
            node.handle_internal(msg);
        }
        assert!(
            !node.network.is_banned(&peer),
            "the sender of a PQ fork block's bare half must not be banned"
        );
        assert!(
            node.fork_checking.is_empty(),
            "no legacy fork check was started for a block that has a payload"
        );
    }

    /// One buffered chunk at `node`'s cursor, in a session with `peer`, as
    /// `on_batches` leaves it.
    fn session_with_chunk(node: &mut Node, peer: PeerId, chunk: Chunk, last_progress: Instant) {
        let height = node.state.height;
        let tip = height + chunk.batches.len() as u64;
        let mut blocks = BlockSync::new(height, VecDeque::from([node.state.timestamp]), true);
        blocks.candidate = Some(node.state.clone());
        blocks.base_lact = Some((*node.lact).clone());
        blocks.buffer.insert(height, chunk);
        node.sync = Some(SyncSession {
            id: 1,
            peer,
            peer_height: tip,
            peer_weight: 0,
            step_back: 0,
            last_progress,
            headers: HeaderSync {
                start: height,
                fork: None,
                tip: None,
                window: VecDeque::new(),
                verified_to: height,
                verified_weight: 0,
                work_floor: im::Vector::new(),
                queue: VecDeque::new(),
                verifying: false,
                next_fetch: height,
                fetch_in_flight: false,
                fetch_deferred: false,
                done: false,
                expect_overlap: None,
                resumed: false,
                request: None,
            },
            blocks: Some(blocks),
            backed: false,
            cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        });
    }

    /// A 64-block chunk asks a peer for only as many payloads as its inbound
    /// window admits: asking for all 64 at once overruns that budget, the
    /// excess is answered `Pong`, and the chunk stalls on the ones that never
    /// arrive.
    #[tokio::test]
    async fn a_chunk_paces_its_payload_requests_to_the_peers_budget() {
        let dir = tempfile::tempdir().unwrap();
        let (_spend, output) = coin(1_000_000);
        let (mut node, _handle) = node_at(dir.path(), H_PQ, &output).await;
        let height = node.state.height;
        let peer = PeerId::random();

        // 64 blocks that all need a payload: the header's midstate is not the
        // legacy fold of the block. Their bodies need not be real; only the
        // request phase runs here.
        let batch = Batch::genesis().clone();
        let mut batches = Vec::new();
        let mut headers = Vec::new();
        for i in 0..64 {
            let mut header = batch.header();
            header.height = height + i as u64;
            header.post_tx_midstate = [0x77; 32];
            batches.push(batch.clone());
            headers.push(header);
        }
        session_with_chunk(
            &mut node,
            peer,
            Chunk {
                source: peer,
                batches,
                headers,
                bytes: 0,
            },
            Instant::now(),
        );

        node.try_apply_next();
        assert_eq!(
            node.lact_requests.len(),
            LACT_PAYLOADS_IN_FLIGHT,
            "the chunk asks for a few payloads, not all 64 at once"
        );
        node.try_apply_next();
        assert_eq!(
            node.lact_requests.len(),
            LACT_PAYLOADS_IN_FLIGHT,
            "the rest wait for one of those to be settled"
        );

        // Each request that fails gives its slot up at once, until the peer's
        // window is spent.
        let mut asked = LACT_PAYLOADS_IN_FLIGHT;
        while let Some(&request) = node.lact_requests.keys().next() {
            let before = node.lact_requests.len();
            node.handle_network_event(NetworkEvent::LactRequestFailed { peer, request })
                .await;
            asked += node.lact_requests.len() + 1 - before;
        }
        assert_eq!(
            asked, LACT_PAYLOAD_REQUESTS_PER_WINDOW as usize,
            "the peer is sent what one window admits"
        );
    }

    /// A payload that takes longer than the retry window still counts when it
    /// lands: the height was asked for again, and the first answer is as good.
    /// Kept when the session then ends, it is there for the next one.
    #[tokio::test]
    async fn a_slow_payload_is_taken_and_outlives_its_session() {
        let dir = tempfile::tempdir().unwrap();
        let (_spend, output) = coin(1_000_000);
        let (mut node, _handle) = node_at(dir.path(), H_PQ, &output).await;
        let (block, header) = pq_block_at(&mut node);
        let height = node.state.height;
        let peer = PeerId::random();
        node.storage
            .save_sync_headers(std::slice::from_ref(&header))
            .expect("the verified header is stored");
        // The payload of the second block never comes, so the chunk waits.
        let mut second = header.clone();
        second.height = height + 1;
        session_with_chunk(
            &mut node,
            peer,
            Chunk {
                source: peer,
                batches: vec![block.batch.clone(), block.batch.clone()],
                headers: vec![header.clone(), second],
                bytes: 0,
            },
            Instant::now(),
        );
        node.try_apply_next();
        let first = *node
            .lact_requests
            .iter()
            .find(|(_, (h, _))| *h == height)
            .expect("asked for")
            .0;
        for (_, sent) in node.lact_requests.values_mut() {
            *sent -= Duration::from_secs(LACT_PAYLOAD_RETRY_SECS + 1);
        }
        node.try_apply_next();
        assert_eq!(node.lact_requests.len(), 4, "both heights were asked for again");

        let answer = LactMessage::block(&block).expect("payload message");
        node.handle_lact_message(peer, answer, None, Some(first));
        let held = |b: &BlockSync| b.received_payloads.contains_key(&height);
        let blocks = node.sync.as_ref().and_then(|s| s.blocks.as_ref());
        assert!(blocks.is_some_and(held), "the late answer was taken");

        node.abort_sync("timed out", Blame::Pause);
        assert!(
            node.kept_payloads
                .get(&height)
                .is_some_and(|kept| lact_payload_matches(&header, kept)),
            "the next session starts with it"
        );
    }

    /// Blocks this node can no longer judge, its own copy of their headers
    /// being gone, end the session without a ban: the peer did nothing wrong.
    #[tokio::test]
    async fn a_peer_is_not_banned_for_headers_this_node_lost() {
        let dir = tempfile::tempdir().unwrap();
        let (_spend, output) = coin(1_000_000);
        let (mut node, _handle) = node_at(dir.path(), H_PQ, &output).await;
        let (block, header) = pq_block_at(&mut node);
        let height = node.state.height;
        let peer = PeerId::random();
        for (stored, banned) in [(false, false), (true, true)] {
            session_with_chunk(
                &mut node,
                peer,
                Chunk {
                    source: peer,
                    batches: vec![block.batch.clone()],
                    headers: vec![header.clone()],
                    bytes: 0,
                },
                Instant::now(),
            );
            let blocks = node.sync.as_mut().and_then(|s| s.blocks.as_mut()).unwrap();
            blocks.buffer.clear();
            blocks.in_flight.insert(
                height,
                InFlight {
                    peer,
                    count: 1,
                    sent: Instant::now(),
                    request: None,
                },
            );
            let mut served = block.batch.clone();
            if stored {
                // The header is held and the block is not its block.
                node.storage
                    .save_sync_headers(std::slice::from_ref(&header))
                    .unwrap();
                served.extension.final_hash = [0x5a; 32];
            }
            node.on_batches(peer, height, vec![served]);
            assert!(node.sync.is_none(), "the session ended");
            assert_eq!(node.network.is_banned(&peer), banned);
        }
    }

    /// A payload that lands for a sync session is the peer working for it: the
    /// idle clock is refreshed, so payloads streaming in slowly do not make
    /// the session look quiet and end it as `timed out`.
    #[tokio::test]
    async fn a_streaming_payload_refreshes_the_sync_session() {
        let dir = tempfile::tempdir().unwrap();
        let (_spend, output) = coin(1_000_000);
        let (mut node, _handle) = node_at(dir.path(), H_PQ, &output).await;
        let (block, header) = pq_block_at(&mut node);
        let height = node.state.height;
        let peer = PeerId::random();
        node.storage
            .save_sync_headers(std::slice::from_ref(&header))
            .expect("the verified header is stored");

        // A session that has already been idle for longer than the sync
        // timeout would be dropped before any payload arrives.
        session_with_chunk(
            &mut node,
            peer,
            Chunk {
                source: peer,
                batches: vec![block.batch.clone()],
                headers: vec![header.clone()],
                bytes: 0,
            },
            Instant::now() - Duration::from_secs(SYNC_TIMEOUT_SECS + 5),
        );

        let id = node.network.lact_request(peer, LactMessage::GetBlock { height });
        node.lact_requests.insert(id, (height, Instant::now()));
        let answer = LactMessage::block(&block).expect("payload message");
        node.handle_lact_message(peer, answer, None, Some(id));

        let session = node.sync.as_ref().expect("the session is still open");
        assert!(
            session.last_progress.elapsed() < Duration::from_secs(1),
            "the payload refreshed the session's idle clock"
        );
        node.check_sync_timeouts();
        assert!(
            node.sync.is_some(),
            "a peer serving payloads is not a peer gone quiet"
        );
    }

    /// `--connect-only` keeps to the `--peer` addresses: saved peers are not
    /// loaded, peer exchange is neither asked for nor acted on, and the
    /// picker `poll_peers` dials from hands out nothing else.
    #[tokio::test]
    async fn a_connect_only_node_keeps_to_its_pinned_peers() {
        let dir = tempfile::tempdir().unwrap();
        let pinned = PeerId::random();
        let stale = PeerId::random();
        let pinned_addr = format!("/ip4/127.0.0.1/tcp/9433/p2p/{pinned}");
        let stale_addr = format!("/ip4/127.0.0.1/tcp/9434/p2p/{stale}");
        // A previous run saved a peer; connect-only must not load it.
        {
            let data = dir.path().join("node");
            std::fs::create_dir_all(&data).unwrap();
            let storage = Storage::open(&data).unwrap();
            storage
                .save_peers(std::slice::from_ref(&stale_addr))
                .unwrap();
        }
        let mut config = NodeConfig::new(
            dir.path().join("node"),
            "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        );
        config.poll_interval = Duration::from_secs(60);
        config.connect_only = true;
        config.bootstrap = vec![pinned_addr.parse().unwrap()];
        let (mut node, _handle) = Node::new(config).await.expect("node");
        assert_eq!(
            node.addr_book.counts(),
            (0, 0),
            "saved peers are not loaded"
        );
        assert_eq!(node.addr_book.pinned().len(), 1);
        assert!(node.addr_book.is_pinned(&pinned));
        assert!(!node.addr_book.is_pinned(&stale));

        // Peer exchange says nothing is added (or dialled) either.
        node.handle_message(
            PeerId::random(),
            Message::Addr(vec![stale_addr.clone()]),
            None,
        );
        assert_eq!(
            node.addr_book.counts(),
            (0, 0),
            "peer exchange is ignored"
        );
        assert!(
            node.addr_book.pick(3, |_: &PeerId| false).is_empty(),
            "nothing but the pinned peer can be dialled"
        );
    }

    /// A sync chunk does not take a payload row from another branch for its
    /// own block: the row at that height is not the block the pre-verified
    /// header commits to, so the chunk is kept and the payload asked for over
    /// the PQ lane.
    ///
    /// Taking the row was the old behaviour: `apply_lact_batch_skip_pow`
    /// computed its header hash from the stale block, failed `Batch integrity`
    /// against the chunk's own header, and banned the peer that served it.
    #[tokio::test]
    async fn a_chunk_does_not_apply_a_stale_payload_row() {
        let dir = tempfile::tempdir().unwrap();
        let (spend, output) = coin(1_000_000);
        let (mut node, _handle) = node_at(dir.path(), H_PQ, &output).await;
        let height = node.state.height;

        // The chunk's block and the header the session pre-verified for it: a
        // PQ block, whose post-tx midstate is not the legacy fold of its body.
        let (template, _) = crate::core::template::build_template_relayed(
            &node.state,
            &[node.state.timestamp],
            &[],
            &[],
            [0u8; 32],
            None,
            None,
            None,
        )
        .expect("template");
        let batch = template.batch.clone();
        let mut header = batch.header();
        header.height = height;
        header.post_tx_midstate = [0x77; 32];
        assert!(
            lact_payload_needed(&batch, &header),
            "the chunk needs a payload"
        );

        // A payload row left at that height by some other branch: a real PQ
        // transaction, but not the block this header commits to.
        let mut rng = TestRng { state: 0x57A1E };
        let stale = LactBatch {
            batch: batch.clone(),
            txs: vec![bundle(&spend, &pq_address(1), &mut rng).mint],
        };
        node.storage
            .save_lact_batch(height, &stale)
            .expect("stale row saved");

        // One buffered chunk at the cursor, as `on_batches` leaves it.
        let peer = PeerId::random();
        let mut blocks = BlockSync::new(height, VecDeque::from([node.state.timestamp]), true);
        blocks.candidate = Some(node.state.clone());
        blocks.base_lact = Some((*node.lact).clone());
        blocks.buffer.insert(
            height,
            Chunk {
                source: peer,
                batches: vec![batch],
                headers: vec![header],
                bytes: 0,
            },
        );
        node.sync = Some(SyncSession {
            id: 1,
            peer,
            peer_height: height + 1,
            peer_weight: 0,
            step_back: 0,
            last_progress: Instant::now(),
            headers: HeaderSync {
                start: height,
                fork: None,
                tip: None,
                window: VecDeque::new(),
                verified_to: height,
                verified_weight: 0,
                work_floor: im::Vector::new(),
                queue: VecDeque::new(),
                verifying: false,
                next_fetch: height,
                fetch_in_flight: false,
                fetch_deferred: false,
                done: false,
                expect_overlap: None,
                resumed: false,
                request: None,
            },
            blocks: Some(blocks),
            backed: false,
            cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        });

        node.try_apply_next();

        let blocks = node
            .sync
            .as_ref()
            .expect("session")
            .blocks
            .as_ref()
            .expect("blocks");
        assert!(!blocks.applying, "the stale row did not start an apply");
        assert!(blocks.candidate.is_some(), "the candidate state stays staged");
        assert!(blocks.buffer.contains_key(&height), "the chunk is kept");
        assert_eq!(
            node.lact_requests
                .values()
                .map(|(h, _)| *h)
                .collect::<Vec<_>>(),
            vec![height],
            "the chunk's payload is asked for over the PQ lane"
        );
        // The chunk is retried on the tick and on every payload that lands;
        // while the request is in flight none of those ask again.
        node.try_apply_next();
        assert_eq!(
            node.lact_requests.len(),
            1,
            "a height in flight is not asked for twice"
        );
    }

    /// A peer that answers a payload request with a block that is not the
    /// verified one is refused without storing it, and a height it never
    /// serves ends the session rather than being asked for forever.
    #[tokio::test]
    async fn a_refused_pq_payload_ends_the_session() {
        let dir = tempfile::tempdir().unwrap();
        let (spend, output) = coin(1_000_000);
        let (mut node, _handle) = node_at(dir.path(), H_PQ, &output).await;
        let height = node.state.height;

        // The chunk's block, and the header header sync verified for it. The
        // header's midstate is not the legacy fold of the body, so the chunk
        // asks for the payload.
        let (template, _) = crate::core::template::build_template_relayed(
            &node.state,
            &[node.state.timestamp],
            &[],
            &[],
            [0u8; 32],
            None,
            None,
            None,
        )
        .expect("template");
        let batch = template.batch.clone();
        let mut header = batch.header();
        header.height = height;
        header.post_tx_midstate = [0x77; 32];
        node.storage
            .save_sync_headers(std::slice::from_ref(&header))
            .expect("verified header saved");

        // A well-formed payload, but not this header's block.
        let mut rng = TestRng { state: 0x57A1F };
        let stale = LactBatch {
            batch: batch.clone(),
            txs: vec![bundle(&spend, &pq_address(1), &mut rng).mint],
        };

        // One buffered chunk at the cursor, as `on_batches` leaves it.
        let peer = PeerId::random();
        let mut blocks = BlockSync::new(height, VecDeque::from([node.state.timestamp]), true);
        blocks.candidate = Some(node.state.clone());
        blocks.base_lact = Some((*node.lact).clone());
        blocks.buffer.insert(
            height,
            Chunk {
                source: peer,
                batches: vec![batch],
                headers: vec![header],
                bytes: 0,
            },
        );
        node.sync = Some(SyncSession {
            id: 1,
            peer,
            peer_height: height + 1,
            peer_weight: 0,
            step_back: 0,
            last_progress: Instant::now(),
            headers: HeaderSync {
                start: height,
                fork: None,
                tip: None,
                window: VecDeque::new(),
                verified_to: height,
                verified_weight: 0,
                work_floor: im::Vector::new(),
                queue: VecDeque::new(),
                verifying: false,
                next_fetch: height,
                fetch_in_flight: false,
                fetch_deferred: false,
                done: false,
                expect_overlap: None,
                resumed: false,
                request: None,
            },
            blocks: Some(blocks),
            backed: false,
            cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        });

        // A refused answer is not stored, and each one only leads to one new
        // request; the session ends at the limit instead of looping.
        for attempt in 1..=LACT_PAYLOAD_REFUSALS_MAX {
            node.try_apply_next();
            let id = *node
                .lact_requests
                .keys()
                .next()
                .expect("a payload request in flight");
            let answer = LactMessage::block(&stale).expect("payload message");
            node.handle_lact_message(peer, answer, None, Some(id));
            assert!(
                node.storage.lact_payload_at(height).expect("read").is_none(),
                "a refused payload is not stored"
            );
            if attempt < LACT_PAYLOAD_REFUSALS_MAX {
                assert!(node.sync.is_some(), "the session is still open");
                node.try_apply_next();
                assert_eq!(
                    node.lact_requests.len(),
                    1,
                    "one request per answer, not a flood"
                );
            }
        }
        assert!(node.sync.is_none(), "the session ends instead of asking forever");
        assert!(node.lact_requests.is_empty());
    }

    /// A bundle whose coin an ordinary legacy block spent must not stop the
    /// miner. `refresh_mining` drops the selection when it has to fall back to
    /// an empty body, so the payload it mines is the coinbase alone; keeping
    /// the selection left `with_lact` refusing the template on every tick, and
    /// the producer never started the miner again.
    #[tokio::test]
    async fn a_stale_migration_does_not_stop_the_miner() {
        let dir = tempfile::tempdir().unwrap();
        let (spend, output) = coin(1_000_000);
        let (mut node, _handle) = node_at(dir.path(), H_PQ, &output).await;
        node.config.mine_to_pq = Some(pq_address(1));
        let mut rng = TestRng { state: 0x5EED };
        let queued = bundle(&spend, &pq_address(1), &mut rng);
        node.admit_migration(queued, None)
            .expect("the bundle is queued while its coin is live");
        assert_eq!(node.migration_pool.len(), 1);

        // A legacy block spends the coin the bundle burns. `adopt_block` would
        // have re-checked the pool and dropped it; removing it here keeps the
        // stale bundle queued, which is the state a node that never revalidated
        // would be in.
        node.state.utxos.remove(&spend.commitment);

        node.refresh_mining();

        assert!(
            node.miner.is_running(),
            "a stale bundle must not leave the miner stopped"
        );
        assert_eq!(
            node.mining_lact.len(),
            1,
            "the fallback payload is the coinbase alone, got {:?}",
            node.mining_lact.iter().map(|t| t.kind).collect::<Vec<_>>()
        );
        assert_eq!(node.mining_lact[0].kind, LactKind::Coinbase);
        node.miner.stop();
    }

    /// An orphan replacement's body is the mempool's, so the payload attached to
    /// it must not carry the mints the draw produced: that mismatch used to turn
    /// `/mining/template`, `/lact/template` and `/merge/job` into a 500 whenever
    /// the node planned an orphan replacement with a migration queued.
    ///
    /// Fast-mining only: the orphan base needs a block that counts in full, and
    /// an unsigned block is credited in full only in a test build.
    #[cfg(feature = "fast-mining")]
    #[tokio::test]
    async fn an_orphan_template_drops_the_migration_it_cannot_carry() {
        let dir = tempfile::tempdir().unwrap();
        let (spend, output) = coin(1_000_000);
        let (mut node, handle) = node_at(dir.path(), H_PQ, &output).await;
        // A bond is what makes `orphan_template` consider the base at all; it
        // needs no registration to build an unsigned block. The RPC reads the
        // shared slot, not the config it was built from.
        *node.mining_bond.write().expect("mining bond lock poisoned") =
            Some(crate::core::bond::MinerBond {
                secret: curve25519_dalek::scalar::Scalar::from(9u64),
                bond_id: [0x19; 32],
                registration: None,
                midstate: None,
                co_bonds: Vec::new(),
            });
        let mut rng = TestRng { state: 0xC0DE };
        node.admit_migration(bundle(&spend, &pq_address(2), &mut rng), None)
            .expect("the migration is queued");

        // The tip ends a run of one unsigned block: the node would build past
        // it, and reports one replacement to the caller. `info` is what the RPC
        // reads, so the fabricated tip goes there too.
        {
            let mut info = node.info.write().expect("node info lock poisoned");
            info.state = node.state.clone();
            info.orphan_base = Some(std::sync::Arc::new(crate::core::orphan::OrphanBase {
                state: node.state.clone(),
                timestamps: node.timestamps.iter().copied().collect(),
                tip: node.state.header_hash,
                tip_weight: node.state.weight(),
                run_signers: vec![None],
                carried: Vec::new(),
            }));
        }

        let body = crate::rpc::TemplateBody {
            payouts: Vec::new(),
            extra: None,
            payout_pq: Some(pq_address(3).encode()),
            orphan_over_cap: Some(true),
        };
        // The node's event loop is not running: drive its command channel here,
        // so the call sees the same node state a running node would and nothing
        // republishes `info` underneath it.
        let mut call = Box::pin(crate::rpc::build_mining_template(&handle, body));
        let (template, _receipts, orphans) = loop {
            tokio::select! {
                cmd = node.commands.recv() => {
                    node.handle_command(cmd.expect("the handle outlives the call"));
                }
                result = &mut call => {
                    break result.expect("an orphan template with a queued migration must build")
                }
            }
        };

        assert_eq!(orphans, 1, "the orphan base won");
        assert!(
            template.batch.body.body.kernels.is_empty(),
            "the orphan body is the mempool's and carries no migration"
        );
        assert!(
            template.lact_txs.iter().all(|t| t.kind != LactKind::Mint),
            "the payload may not carry a mint its body cannot claim: {:?}",
            template.lact_txs.iter().map(|t| t.kind).collect::<Vec<_>>()
        );
        assert_eq!(
            template
                .lact_txs
                .iter()
                .filter(|t| t.kind == LactKind::Coinbase)
                .count(),
            1,
            "the PQ coinbase still rides"
        );
    }

    /// A PQ block at `state.height` carrying `extra` beside the reward coinbase.
    fn pq_payload_block(
        state: &State,
        ts: &[u64],
        extra: Vec<LactTx>,
        rng: &mut TestRng,
    ) -> LactBatch {
        let ctx = LactContext::network();
        let to = pq_address(1);
        let total = crate::core::types::block_reward(state.height);
        let (coin, opening) = Coin::create(&ctx, total, rng).expect("coin");
        let coinbase = LactTx::coinbase(
            &ctx,
            total,
            &PayRef {
                coin: &coin,
                opening: &opening,
                to: &to,
            },
            rng,
        )
        .expect("coinbase");
        let mut txs = vec![coinbase];
        txs.extend(extra);
        let (template, _) = crate::core::template::build_template_relayed_with_lact(
            state,
            ts,
            &[],
            &[],
            [0u8; 32],
            None,
            None,
            None,
            txs,
        )
        .expect("template");
        template.mine_blocking_lact()
    }

    /// A one-input, one-output PQ transfer signed by `owner`.
    fn pq_spend(
        outpoint: [u8; 32],
        coin: &Coin,
        opening: &crate::core::lact::coin::Opening,
        owner: &crate::core::lact::stealth::SpendKey,
        to: &PqAddress,
        rng: &mut TestRng,
    ) -> LactTx {
        let ctx = LactContext::network();
        let (pay, pay_opening) = Coin::create(&ctx, opening.value, rng).expect("coin");
        let mut tx = LactTx::transfer(
            &ctx,
            &[crate::core::lact::tx::SpendRef {
                outpoint,
                u: &coin.u,
                value: opening.value,
                mask: &opening.mask,
                spend_pk: &owner.verifying_key(),
            }],
            &[PayRef {
                coin: &pay,
                opening: &pay_opening,
                to,
            }],
            0,
            rng,
        )
        .expect("transfer");
        tx.sign(owner).expect("sign");
        tx
    }

    /// A sync that has found a fork starts its block chunk on the PQ set at the
    /// fork point, not on the tip's.
    ///
    /// Both branches spend the same PQ coin — what a relayed transaction looks
    /// like when two producers include it. The tip's set has already spent it,
    /// so a competing block checked against that set names an outpoint it does
    /// not hold: the block was refused, the refusal rendered as "proof does not
    /// verify", and the peer that served it was banned.
    #[tokio::test]
    async fn a_reorg_that_spends_the_same_pq_coin_is_not_a_proof_failure() {
        let dir = tempfile::tempdir().unwrap();
        let (_spend, output) = coin(1_000_000);
        let fork = H_PQ + 1;
        let (mut node, _handle) = node_at(dir.path(), fork, &output).await;
        node.state.target = [0xffu8; 32];
        let peer = PeerId::random();
        let mut rng = TestRng { state: 0x9E11 };
        let ctx = LactContext::network();

        // The fork point: the node's state, with one PQ coin (X) in the set.
        let mut fork_set = (*node.lact).clone();
        let seed = MasterSeed::from_bytes([7u8; 32]);
        let owner = seed.spend_key();
        let (x, xo) = Coin::create(&ctx, 500_000, &mut rng).expect("coin");
        let mut x_out = [0u8; 32];
        rng.fill_bytes(&mut x_out);
        fork_set
            .credit(x_out, &x, seed.address().spend_pk().to_vec())
            .expect("credit");
        let fork_state = node.state.clone();
        let fork_ts = node.timestamps.clone();
        let ts: Vec<u64> = fork_ts.iter().copied().collect();

        // Our block at the fork spends X; the node then stands on it.
        let ours = pq_payload_block(
            &fork_state,
            &ts,
            vec![pq_spend(x_out, &x, &xo, &owner, &pq_address(2), &mut rng)],
            &mut rng,
        );
        let mut our_state = fork_state.clone();
        let mut our_set = fork_set.clone();
        let mut our_ts = fork_ts.clone();
        let hash = compute_header_hash(&ours.header().expect("header"));
        apply_lact_batch_skip_pow(
            &mut our_state,
            &mut our_set,
            &ours,
            our_ts.make_contiguous(),
            hash,
        )
        .expect("our block applies");
        node.state = our_state;
        node.lact = Arc::new(our_set);
        node.timestamps.push_back(ours.batch.timestamp);
        node.storage.save_lact_batch(fork, &ours).expect("payload");

        // The competing block at the same height spends the same coin.
        let theirs = pq_payload_block(
            &fork_state,
            &ts,
            vec![pq_spend(x_out, &x, &xo, &owner, &pq_address(3), &mut rng)],
            &mut rng,
        );
        let mut their_header = theirs.header().expect("header");
        their_header.height = fork;
        node.storage
            .save_lact_batch(fork, &theirs)
            .expect("their payload");

        // The chunk a reorg session runs: the fork point's state and set, with
        // the competing block buffered at the cursor. `base_lact` is the field
        // `maybe_start_blocks` fills from `lact_at`.
        let mut blocks = BlockSync::new(fork, fork_ts.clone(), false);
        blocks.candidate = Some(fork_state.clone());
        blocks.base_lact = Some(fork_set.clone());
        blocks.buffer.insert(
            fork,
            Chunk {
                source: peer,
                batches: vec![theirs.batch.clone()],
                headers: vec![their_header],
                bytes: 0,
            },
        );
        node.sync = Some(SyncSession {
            id: 7,
            peer,
            peer_height: fork + 1,
            peer_weight: u128::MAX,
            step_back: 0,
            last_progress: Instant::now(),
            headers: HeaderSync {
                start: fork,
                fork: Some(fork),
                tip: None,
                window: VecDeque::new(),
                verified_to: fork + 1,
                verified_weight: u128::MAX,
                work_floor: im::Vector::new(),
                queue: VecDeque::new(),
                verifying: false,
                next_fetch: fork + 1,
                fetch_in_flight: false,
                fetch_deferred: false,
                done: false,
                expect_overlap: None,
                resumed: false,
                request: None,
            },
            blocks: Some(blocks),
            backed: true,
            cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        });
        node.try_apply_next();
        let msg = tokio::time::timeout(Duration::from_secs(60), node.internal_rx.recv())
            .await
            .expect("the worker answers")
            .expect("a message");
        let error = match &msg {
            Internal::BatchesApplied { error, .. } => error.clone(),
            _ => panic!("the worker answered with something else"),
        };
        node.handle_internal(msg);

        assert!(
            error.is_none(),
            "the competing block applies against the fork point's set: {error:?}"
        );
        assert!(
            !node.network.is_banned(&peer),
            "the peer that served the heavier branch is not banned"
        );
    }

    /// A sync payload is staged on the session, never written to disk: the row
    /// at a height belongs to the block the chain holds there.
    ///
    /// A competing chunk that is then rejected used to leave its block in
    /// `LACT_BATCHES`, where the next rewind and every `/lact/block` reader
    /// took it for this chain's block. That is the corruption that made a live
    /// node reject 90451 with the fork-point fix already in place.
    #[tokio::test]
    async fn a_sync_payload_is_staged_on_the_session_not_written_to_disk() {
        let dir = tempfile::tempdir().unwrap();
        let (_spend, output) = coin(1_000_000);
        let fork = H_PQ + 1;
        let (mut node, _handle) = node_at(dir.path(), fork, &output).await;
        node.state.target = [0xffu8; 32];
        let peer = PeerId::random();
        let mut rng = TestRng { state: 0x5A1D };
        let ctx = LactContext::network();

        let mut fork_set = (*node.lact).clone();
        let seed = MasterSeed::from_bytes([9u8; 32]);
        let owner = seed.spend_key();
        let (x, xo) = Coin::create(&ctx, 500_000, &mut rng).expect("coin");
        let mut x_out = [0u8; 32];
        rng.fill_bytes(&mut x_out);
        fork_set
            .credit(x_out, &x, seed.address().spend_pk().to_vec())
            .expect("credit");
        let fork_state = node.state.clone();
        let fork_ts = node.timestamps.clone();
        let ts: Vec<u64> = fork_ts.iter().copied().collect();

        // Our block at the fork, committed: its payload is the row on disk.
        let ours = pq_payload_block(
            &fork_state,
            &ts,
            vec![pq_spend(x_out, &x, &xo, &owner, &pq_address(2), &mut rng)],
            &mut rng,
        );
        node.storage.save_lact_batch(fork, &ours).expect("our payload");
        let ours_bytes = ours.to_bytes().expect("bytes");

        // The peer's block at the same height, spending the same coin.
        let theirs = pq_payload_block(
            &fork_state,
            &ts,
            vec![pq_spend(x_out, &x, &xo, &owner, &pq_address(3), &mut rng)],
            &mut rng,
        );
        let mut their_header = theirs.header().expect("header");
        their_header.height = fork;

        // A session with the fork point's state and set, and nothing buffered.
        let mut blocks = BlockSync::new(fork, fork_ts.clone(), false);
        blocks.candidate = Some(fork_state.clone());
        blocks.base_lact = Some(fork_set.clone());
        node.sync = Some(SyncSession {
            id: 11,
            peer,
            peer_height: fork + 1,
            peer_weight: u128::MAX,
            step_back: 0,
            last_progress: Instant::now(),
            headers: HeaderSync {
                start: fork,
                fork: Some(fork),
                tip: None,
                window: VecDeque::new(),
                verified_to: fork + 1,
                verified_weight: u128::MAX,
                work_floor: im::Vector::new(),
                queue: VecDeque::new(),
                verifying: false,
                next_fetch: fork + 1,
                fetch_in_flight: false,
                fetch_deferred: false,
                done: false,
                expect_overlap: None,
                resumed: false,
                request: None,
            },
            blocks: Some(blocks),
            backed: true,
            cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        });

        // The payload arrives on the PQ lane.
        assert!(
            node.stage_sync_payload(fork, theirs.clone()),
            "a payload with a session is staged on it"
        );
        assert_eq!(
            node.storage
                .lact_payload_at(fork)
                .expect("row")
                .expect("a row")
                .to_bytes()
                .expect("bytes"),
            ours_bytes,
            "receiving another branch's payload does not touch the row"
        );

        // The chunk applies from the staged copy, then the commit is refused
        // (this fixture's storage has no parent block) and the session ends.
        let blocks = node.sync.as_mut().expect("session").blocks.as_mut().expect("blocks");
        blocks.buffer.insert(
            fork,
            Chunk {
                source: peer,
                batches: vec![theirs.batch.clone()],
                headers: vec![their_header],
                bytes: 0,
            },
        );
        node.try_apply_next();
        let msg = tokio::time::timeout(Duration::from_secs(60), node.internal_rx.recv())
            .await
            .expect("the worker answers")
            .expect("a message");
        let error = match &msg {
            Internal::BatchesApplied { error, .. } => error.clone(),
            _ => panic!("the worker answered with something else"),
        };
        assert!(
            error.is_none(),
            "the staged payload is the block the header commits to: {error:?}"
        );
        node.handle_internal(msg);
        assert!(node.sync.is_none(), "the refused commit ended the session");
        assert_eq!(
            node.storage
                .lact_payload_at(fork)
                .expect("row")
                .expect("a row")
                .to_bytes()
                .expect("bytes"),
            ours_bytes,
            "an aborted chunk leaves the committed block's payload in place"
        );
    }

    /// Runs `blocks` through one sync session in the given chunks, from `fork`,
    /// and returns once the last has been taken.
    async fn sync_in_chunks(
        node: &mut Node,
        fork: u64,
        base: (State, VecDeque<u64>, LactUtxoSet),
        blocks: &[LactBatch],
        sizes: &[usize],
    ) {
        let peer = PeerId::random();
        let end = fork + blocks.len() as u64;
        let (state, timestamps, set) = base;
        let mut b = BlockSync::new(fork, timestamps, fork == node.state.height);
        b.candidate = Some(state);
        b.base_lact = Some(set);
        b.next_request = end;
        let mut at = 0;
        for size in sizes {
            let run = &blocks[at..at + size];
            let headers = run
                .iter()
                .enumerate()
                .map(|(i, block)| {
                    let mut header = block.header().expect("header");
                    header.height = fork + (at + i) as u64;
                    b.received_payloads.insert(header.height, block.clone());
                    header
                })
                .collect();
            b.buffer.insert(
                fork + at as u64,
                Chunk {
                    source: peer,
                    batches: run.iter().map(|block| block.batch.clone()).collect(),
                    headers,
                    bytes: 0,
                },
            );
            at += size;
        }
        node.sync = Some(SyncSession {
            id: 21,
            peer,
            peer_height: end,
            peer_weight: u128::MAX,
            step_back: 0,
            last_progress: Instant::now(),
            headers: HeaderSync {
                start: fork,
                fork: Some(fork),
                tip: None,
                window: VecDeque::new(),
                verified_to: end,
                verified_weight: u128::MAX,
                work_floor: im::Vector::new(),
                queue: VecDeque::new(),
                verifying: false,
                next_fetch: end,
                fetch_in_flight: false,
                fetch_deferred: false,
                done: false,
                expect_overlap: None,
                resumed: false,
                request: None,
            },
            blocks: Some(b),
            backed: true,
            cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        });
        node.try_apply_next();
        for _ in sizes {
            let msg = next_internal(node).await;
            match &msg {
                Internal::BatchesApplied { error, .. } => assert_eq!(*error, None),
                _ => panic!("the worker answered with something else"),
            }
            node.handle_internal(msg);
            assert!(node.sync.is_some(), "the session goes on after the chunk");
        }
        assert_eq!(node.state.height, end, "every chunk was taken");
    }

    async fn next_internal(node: &mut Node) -> Internal {
        tokio::time::timeout(Duration::from_secs(120), node.internal_rx.recv())
            .await
            .expect("the worker answers")
            .expect("a message")
    }

    async fn plain_node(dir: &std::path::Path) -> Node {
        let mut config = NodeConfig::new(dir.to_path_buf(), "/ip4/127.0.0.1/tcp/0".parse().unwrap());
        config.poll_interval = Duration::from_secs(60);
        config.mining_threads = 1;
        Node::new(config).await.expect("node").0
    }

    fn assert_set(node: &Node, want: &LactUtxoSet) {
        use crate::core::lact_tests::coins_of;
        assert!(coins_of(&node.lact) == coins_of(want), "the node's PQ set, coin for coin");
        let stored = node.storage.load_lact_utxos().expect("load").expect("a set");
        assert!(coins_of(&stored) == coins_of(want), "and the one on disk");
        assert_eq!(
            node.storage.lact_set_tip().expect("tag"),
            Some(node.state.header_hash),
            "stored as this tip's"
        );
    }

    /// Every chunk of a sync applies on top of the one before it.
    ///
    /// v2.2.1 started each from the set the *session* began with, so a chunk
    /// threw away the coins of the last: a node that synced more than one chunk
    /// was left with a set that had lost most of the chain's outputs, and could
    /// not roll it back to follow a reorg.
    #[tokio::test]
    async fn every_chunk_of_a_sync_keeps_the_coins_of_the_one_before() {
        let dir = tempfile::tempdir().unwrap();
        let mut node = plain_node(dir.path()).await;
        let (start, ts) = (node.state.clone(), node.timestamps.clone());
        let (before, blocks, after) =
            crate::core::lact_tests::three_pq_spends(&start, &Vec::from(ts.clone()));
        node.lact = Arc::new(before.clone());

        sync_in_chunks(&mut node, 1, (start, ts, before.clone()), &blocks, &[1, 1, 1]).await;

        assert_set(&node, &after);
        let back = node.storage.lact_at(&node.lact, 4, 1).expect("the set rolls back");
        assert!(same_lact_set(&back, &before), "to where the sync started");
    }

    /// The same for a reorg, whose first chunks are staged and committed
    /// together and whose later ones are not.
    #[tokio::test]
    async fn a_reorg_longer_than_a_chunk_keeps_every_chunks_coins() {
        let dir = tempfile::tempdir().unwrap();
        let mut node = plain_node(dir.path()).await;
        let (start, ts) = (node.state.clone(), node.timestamps.clone());
        let (before, blocks, after) =
            crate::core::lact_tests::three_pq_spends(&start, &Vec::from(ts.clone()));
        node.lact = Arc::new(before.clone());
        // This node's own chain is one block, the first of theirs but for its
        // payload: lighter than two.
        let ours = blocks[0].batch.clone();
        let mut state = start.clone();
        let mut header = ours.header();
        header.height = 1;
        apply_batch_skip_pow(
            &mut state,
            &ours,
            ts.clone().make_contiguous(),
            compute_header_hash(&header),
        )
        .expect("our block applies");
        node.storage
            .commit_chain(1, std::slice::from_ref(&ours), std::slice::from_ref(&state.effects), &state)
            .expect("our block commits");
        node.state = state;

        sync_in_chunks(&mut node, 1, (start, ts, before.clone()), &blocks, &[2, 1]).await;

        assert_set(&node, &after);
        let back = node.storage.lact_at(&node.lact, 4, 1).expect("the set rolls back");
        assert!(same_lact_set(&back, &before), "to the fork point");
    }

    /// Makes the database at `dir` one v2.2.1 left behind: the right blocks,
    /// and a set with only the last block's coins, which names no tip.
    fn damage_set(dir: &std::path::Path) -> (Vec<LactBatch>, Vec<LactUtxoSet>) {
        let storage = Storage::open(dir).expect("storage");
        let (blocks, sets) = crate::core::lact_tests::minted_chain(&storage);
        let mut damaged = sets[5].clone();
        let lost: Vec<[u8; 32]> =
            sets[4].iter().map(|(o, _)| *o).filter(|o| damaged.contains(o)).collect();
        assert!(!lost.is_empty());
        for outpoint in &lost {
            damaged.remove(outpoint);
        }
        storage.save_lact_utxos(&damaged).expect("save");
        storage.forget_lact_set_tip_for_test().expect("as v2.2.1 wrote it");
        (blocks, sets)
    }

    /// Starting on a database whose stored set has lost coins repairs it from
    /// the chain's own blocks, with no resync.
    #[tokio::test]
    async fn a_damaged_pq_set_is_repaired_at_startup() {
        let dir = tempfile::tempdir().unwrap();
        let (_, sets) = damage_set(dir.path());
        let node = plain_node(dir.path()).await;
        assert_eq!(node.state.height, 5);
        assert_eq!(node.lact_error, None);
        assert!(node.lact_repair.is_none());
        assert_set(&node, &sets[5]);
    }

    /// When one of the blocks' payloads was overwritten too, PQ work stays
    /// refused until a peer has served it; only the chain's own block is taken,
    /// and the set is then rebuilt.
    #[tokio::test]
    async fn a_lost_payload_is_fetched_before_the_set_is_rebuilt() {
        let dir = tempfile::tempdir().unwrap();
        let (blocks, sets) = damage_set(dir.path());
        {
            let storage = Storage::open(dir.path()).expect("storage");
            storage.save_lact_batch(2, &blocks[2]).expect("another block's row");
        }
        let mut node = plain_node(dir.path()).await;
        assert!(node.lact_ready().is_some(), "PQ work is refused meanwhile");
        assert!(node.lact_view.read().expect("view").error.is_some(), "and the RPC says so from the start");
        let missing = |node: &Node| node.lact_repair.as_ref().expect("a repair").missing.clone();
        assert_eq!(missing(&node), BTreeSet::from([2]));

        let peer = PeerId::random();
        node.on_repair_payload(peer, 2, &blocks[3]);
        assert_eq!(missing(&node), BTreeSet::from([2]), "not the block the chain holds");
        node.on_repair_payload(peer, 2, &blocks[1]);
        assert!(missing(&node).is_empty());

        node.drive_lact_repair();
        let msg = next_internal(&mut node).await;
        node.handle_internal(msg);
        assert_eq!(node.lact_ready(), None);
        assert!(node.lact_repair.is_none());
        assert_set(&node, &sets[5]);
    }

    /// A fork block this node could not check, because its own PQ set would not
    /// roll back, does not blame the peer that sent it.
    #[tokio::test]
    async fn an_uncheckable_pq_fork_block_does_not_ban_its_sender() {
        let dir = tempfile::tempdir().unwrap();
        let (blocks, sets) = damage_set(dir.path());
        let mut node = plain_node(dir.path()).await;
        let mut damaged = sets[5].clone();
        let newest = crate::core::lact::ledger::outpoints_of(&blocks[3].txs[0]).expect("outpoints")[0];
        damaged.remove(&newest).expect("held");

        let result = check_lact_fork(&node.storage, &node.state, &damaged, 2, &blocks[2]);
        assert!(matches!(result, Err(ForkCheckError::Unavailable(_))));
        let peer = PeerId::random();
        node.on_lact_fork_checked(2, Box::new(blocks[2].clone()), Some(peer), result);
        assert!(!node.network.is_banned(&peer));
    }

    /// A session that resumed from three stored headers of `blocks`' chain, as
    /// `start_sync` leaves it: the request for the last of them is out.
    fn resumed_session(node: &mut Node, peer: PeerId, blocks: &[LactBatch]) -> Vec<BatchHeader> {
        let headers: Vec<BatchHeader> = blocks
            .iter()
            .enumerate()
            .map(|(i, block)| {
                let mut header = block.header().expect("header");
                header.height = 1 + i as u64;
                header
            })
            .collect();
        node.storage.save_sync_headers(&headers).expect("headers saved");
        node.start_sync(peer, 4, u128::MAX, INITIAL_STEP_BACK, true);
        let s = node.sync.as_ref().expect("a session");
        assert!(s.headers.resumed, "the stored headers were picked up");
        assert!(
            s.blocks.is_none(),
            "no block is asked for before the peer has shown it has the headers"
        );
        headers
    }

    /// Headers on disk may be another branch's. A peer on a heavier one is not
    /// asked for blocks it never claimed to have, which got it banned ("blocks
    /// do not match the verified headers"): the session starts over with it.
    #[tokio::test]
    async fn resuming_with_a_peer_on_another_branch_starts_over_without_a_ban() {
        let dir = tempfile::tempdir().unwrap();
        let mut node = plain_node(dir.path()).await;
        let (start, ts) = (node.state.clone(), Vec::from(node.timestamps.clone()));
        let (before, blocks, _) = crate::core::lact_tests::three_pq_spends(&start, &ts);
        node.lact = Arc::new(before);
        let peer = PeerId::random();
        let headers = resumed_session(&mut node, peer, &blocks);

        let mut other = headers[2].clone();
        other.extension.final_hash = [0xEE; 32];
        node.on_headers(peer, 3, vec![other]);
        assert!(!node.network.is_banned(&peer));
        let s = node.sync.as_ref().expect("the session goes on with the same peer");
        assert_eq!(s.peer, peer);
        assert!(!s.headers.resumed, "from our own chain, not the stored headers");
    }

    /// A peer that does have the stored headers is resumed from.
    #[tokio::test]
    async fn a_confirmed_resume_starts_its_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let mut node = plain_node(dir.path()).await;
        let (start, ts) = (node.state.clone(), Vec::from(node.timestamps.clone()));
        let (before, blocks, _) = crate::core::lact_tests::three_pq_spends(&start, &ts);
        node.lact = Arc::new(before);
        let peer = PeerId::random();
        let headers = resumed_session(&mut node, peer, &blocks);

        node.on_headers(peer, 3, vec![headers[2].clone()]);
        let s = node.sync.as_ref().expect("the session goes on");
        assert!(s.headers.resumed);
        assert!(s.blocks.is_some(), "its blocks are downloaded now");
    }

    /// The chunk's source is asked for a payload first, then every other peer.
    #[test]
    fn a_payload_is_asked_of_every_peer_in_turn() {
        let peers: Vec<PeerId> = (0..3).map(|_| PeerId::random()).collect();
        let asked: Vec<PeerId> = (0..4).map(|n| payload_peer(peers[0], &peers[1..], n)).collect();
        assert_eq!(asked, [peers[0], peers[1], peers[2], peers[0]]);
        assert_eq!(payload_peer(peers[0], &[], 5), peers[0], "with nobody else to ask");
    }
}
