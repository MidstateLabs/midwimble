//! Consensus core: pure functions over chain state, no I/O.

pub mod anchor;
pub mod auxpow;
pub mod bond;
pub mod extension;
pub mod filter;
pub mod finality;
#[cfg(feature = "gpu")]
pub mod cuda_walk;
#[cfg(feature = "gpu")]
pub mod gpu_mining;
pub mod lact;
pub mod mmr;
pub mod mss;
pub mod mw;
pub mod orphan;
pub mod recovery;
pub mod relay;
pub mod scan;
pub mod simd_mining;
pub mod snapshot;
pub mod state;
pub mod template;
pub mod turnstile;
pub mod types;
pub mod walk;
pub mod wots;
pub mod wots_simd;

pub use state::{
    apply_batch, apply_batch_skip_pow, apply_batch_trusted, apply_lact_batch,
    apply_lact_batch_skip_pow, choose_best_state, validate_lact_contents,
};
pub use types::{Batch, BatchHeader, Extension, LactBatch, State};

#[cfg(all(test, not(feature = "fast-mining")))]
mod bonded_tests;
#[cfg(all(test, feature = "fast-mining"))]
mod chain_tests;
#[cfg(test)]
mod golden;
#[cfg(test)]
pub(crate) mod lact_tests;
