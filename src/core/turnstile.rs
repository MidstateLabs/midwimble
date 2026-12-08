//! The turnstile's height gates: when the legacy pool becomes exit-only, how
//! fast value may leave it, and when it is sealed for good.
//!
//! # Phases
//!
//! - **Before [`H_PQ`]** nothing here applies: legacy blocks are what they always
//!   were, and a burn is a nonconcensus curiosity. Every golden vector and every
//!   stored block is from this phase, so nothing in it may move.
//! - **From [`H_PQ`] to [`H_SUNSET`]** the legacy pool is *exit-only*. Value may
//!   still leave it — that is the one-way migration — but nothing may move
//!   *within* it: no legacy payments, no legacy change, no legacy coinbase. The
//!   only legal legacy output is a turnstile burn, and it must be a whole UTXO
//!   paid out in one piece, because change would be a legacy output and there is
//!   no other kind left. Rewards are PQ-only from this height, so the pool can
//!   only shrink.
//! - **From [`H_SUNSET`]** it is sealed: no legacy spends at all, burns included.
//!   Whatever is left is unspendable by construction, and the PQ chain carries
//!   the supply from there.
//!
//! # The two caps
//!
//! [`H_PQ`] makes the pool exit-only, which is not the same as safe. Someone who
//! breaks Curve25519 can forge a legacy spend — the ownership check is a curve
//! signature — and a forgeable spend is a forgeable burn, which mints PQ coins
//! against value that never existed. Two bounds make that expensive instead of
//! instantaneous:
//!
//! - a **per-block velocity cap** ([`MAX_TURNSTILE_BURN_PER_BLOCK`]), so one
//!   block cannot take the whole pool;
//! - a **hard pool cap**: the total burned over the chain's life may never exceed
//!   what the legacy schedule ever issued (`legacy_pool_at`), which is carried in
//!   chain state and audited per block.
//!
//! Together they bound a break to the pool's size and stretch it over thousands
//! of blocks, which is time to notice and to act — not immunity. The honest
//! summary is that a curve break after [`H_PQ`] costs an attacker the time the
//! velocity cap buys, and after [`H_SUNSET`] nothing at all.

use anyhow::{bail, Result};

use super::types::{block_reward, issued_before, Batch, COIN};

/// The height at which the legacy pool becomes exit-only and rewards are PQ-only.
///
/// Announced ahead of time so every operator can upgrade before it: the pool
/// becomes exit-only here, rewards are PQ-only from here, and a node still
/// running the old rules stops following the chain at this height.
pub const H_PQ: u64 = 87_000;

/// How long the exit stays open after [`H_PQ`], in blocks: 30 days of 60-second
/// blocks. Long enough for a wallet that exists to move a balance, short enough
/// that the legacy half stops being a standing target for a curve break: the
/// window is the attack surface, so it is measured in days rather than seasons.
pub const PQ_SUNSET_BLOCKS: u64 = 43_200;

/// The height at which the legacy pool is sealed.
pub const H_SUNSET: u64 = H_PQ + PQ_SUNSET_BLOCKS;

/// The most value one block may burn.
///
/// 100 coins against a pool that holds at most about 15,650 coins when it
/// becomes exit-only (`issued_before(H_PQ)`; the per-bond taper withheld some
/// of the schedule, so the real figure is lower): a break of the legacy curve
/// drains at most this much per block, so a full drain takes at least ~156
/// blocks — about 2.6 hours — and is visible on chain the whole way. That is
/// time to see a break, not a comfortable margin to organise a response in; the
/// hard pool cap is what bounds the loss. A legitimate migration is nothing
/// like this large.
pub const MAX_TURNSTILE_BURN_PER_BLOCK: u64 = 100 * COIN;

/// The gates a block is judged by, and the cap it is held to.
///
/// A value rather than a set of constants read directly, so a test can run the
/// whole schedule in a handful of blocks. Consensus code always uses
/// [`Turnstile::default`], which is the constants above.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turnstile {
    pub h_pq: u64,
    pub h_sunset: u64,
    pub max_burn_per_block: u64,
}

impl Default for Turnstile {
    fn default() -> Self {
        Turnstile {
            h_pq: H_PQ,
            h_sunset: H_SUNSET,
            max_burn_per_block: MAX_TURNSTILE_BURN_PER_BLOCK,
        }
    }
}

impl Turnstile {
    /// Whether the legacy pool is exit-only at `height`.
    pub fn exits_only(&self, height: u64) -> bool {
        height >= self.h_pq
    }

    /// Whether the legacy pool is sealed at `height`.
    pub fn sealed(&self, height: u64) -> bool {
        height >= self.h_sunset
    }

    /// The pool's opening balance: everything the legacy schedule ever issued
    /// before activation.
    ///
    /// # Postconditions
    /// - Returns `issued_before(self.h_pq)`, which depends only on the emission
    ///   schedule, so every node derives the same number without trusting a peer
    ///   and without a snapshot.
    /// - That is an upper bound on what was actually minted there (the per-bond
    ///   taper withholds some), which is the right direction for a cap.
    pub fn pool_at_activation(&self) -> u64 {
        u64::try_from(issued_before(self.h_pq)).unwrap_or(u64::MAX)
    }

    /// The per-block burn budget at `height`: what the velocity cap allows.
    pub fn burn_budget(&self, height: u64) -> u64 {
        if self.sealed(height) {
            0
        } else {
            self.max_burn_per_block
        }
    }

    /// Checks a block's legacy body against the phase it is in.
    ///
    /// # Postconditions
    /// - Before [`Turnstile::h_pq`]: `Ok(())` for anything, because that phase is
    ///   the chain as it stands.
    /// - Exit-only: `Ok(())` only for a body whose every output is a turnstile
    ///   burn and whose every kernel charges no fee, and only when the block has
    ///   no legacy coinbase. A payment, a change output or a legacy reward is
    ///   refused by name.
    /// - Sealed: `Ok(())` only for an empty legacy body.
    pub fn check_legacy_body(&self, batch: &Batch, height: u64) -> Result<()> {
        if self.sealed(height) {
            let body = &batch.body.body;
            if !body.inputs.is_empty() || !body.kernels.is_empty() {
                bail!(
                    "the legacy pool is sealed at height {height} (since {}): no legacy spends",
                    self.h_sunset
                );
            }
            if let Some(burn) = batch
                .body
                .outputs()
                .find(|o| crate::core::lact::burn::is_burn_marked(o))
            {
                bail!(
                    "the legacy pool is sealed at height {height}: burn {} cannot be made",
                    hex::encode(burn.commitment)
                );
            }
            if batch.body.outputs().next().is_some() {
                bail!("the legacy pool is sealed at height {height}: no legacy outputs");
            }
            return Ok(());
        }
        if !self.exits_only(height) {
            return Ok(());
        }
        // Exit-only: rewards are PQ-only, so a legacy coinbase is a legacy reward
        // and cannot be claimed.
        if batch.coinbase.is_some() {
            bail!(
                "block {height} pays a legacy coinbase; from {} rewards are PQ-only",
                self.h_pq
            );
        }
        for (index, output) in batch.body.outputs().enumerate() {
            if !crate::core::lact::burn::is_burn_marked(output) {
                bail!(
                    "block {height} carries a legacy output {index} that is not a turnstile burn: \
                     from {} the legacy pool is exit-only",
                    self.h_pq
                );
            }
        }
        // A fee would have to be claimed by the coinbase, and the coinbase is the
        // PQ one now — so a legacy fee is value no one can take, which is a burn
        // dressed as a fee.
        for kernel in &batch.body.body.kernels {
            if kernel.fee != 0 {
                bail!(
                    "block {height} charges a legacy fee of {}; from {} legacy fees cannot be claimed",
                    kernel.fee,
                    self.h_pq
                );
            }
        }
        // The turnstile is one-way but not free-standing: a spend at activation
        // has to be a whole UTXO, and a body with inputs and no burn would be a
        // spend to nowhere.
        if !batch.body.body.inputs.is_empty() && batch.body.outputs().next().is_none() {
            bail!("block {height} spends legacy coins without a turnstile burn to receive them");
        }
        Ok(())
    }

    /// Checks the value a block burns against both caps.
    ///
    /// # Postconditions
    /// - `Ok(())` for a block that burns nothing.
    /// - `Err` for a burn at or after [`Turnstile::h_sunset`], over the
    ///   per-block velocity cap, or over what the pool has left.
    pub fn check_burn_limits(
        &self,
        height: u64,
        burned: u64,
        pool_remaining: u64,
    ) -> Result<()> {
        if burned == 0 {
            return Ok(());
        }
        if self.sealed(height) {
            bail!(
                "block {height} burns {burned} after the turnstile sealed at {}",
                self.h_sunset
            );
        }
        let budget = self.burn_budget(height);
        if burned > budget {
            bail!(
                "block {height} burns {burned}, over the per-block cap of {budget}"
            );
        }
        if burned > pool_remaining {
            bail!(
                "block {height} burns {burned}, but only {pool_remaining} remains in the legacy pool"
            );
        }
        Ok(())
    }
}

/// The largest reward any legacy block could ever pay at `height`, for callers
/// that need the schedule without a [`Turnstile`].
pub fn legacy_reward(height: u64) -> u64 {
    block_reward(height)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Turnstile {
        Turnstile {
            h_pq: 10,
            h_sunset: 20,
            max_burn_per_block: 1_000,
        }
    }

    /// The phases follow the heights, and the pool is the schedule's total.
    #[test]
    fn the_phases_follow_their_heights() {
        let t = policy();
        assert!(!t.exits_only(9));
        assert!(t.exits_only(10));
        assert!(!t.sealed(19));
        assert!(t.sealed(20));
        assert_eq!(t.burn_budget(10), 1_000);
        assert_eq!(t.burn_budget(20), 0, "a sealed pool has no budget");
        assert_eq!(t.pool_at_activation(), issued_before(10));
        assert!(t.pool_at_activation() > 0, "the schedule issued something");
    }

    /// The exit window is 30 days of 60-second blocks, and the sunset sits
    /// exactly there. Pinned as a test because the window is the size of the
    /// attack surface, not a scheduling preference.
    #[test]
    fn the_exit_window_is_thirty_days() {
        assert_eq!(PQ_SUNSET_BLOCKS, 43_200);
        assert_eq!(H_SUNSET, H_PQ + PQ_SUNSET_BLOCKS);
        assert_eq!((H_SUNSET - H_PQ) / 1_440, 30, "1,440 blocks a day");
        assert!(H_PQ > 0, "activation is a height, not genesis");
    }

    /// The velocity cap and the pool cap are each enforced, and the pool cap
    /// speaks last so an empty pool cannot be drained.
    #[test]
    fn both_caps_are_enforced() {
        let t = policy();
        assert!(t.check_burn_limits(11, 0, 0).is_ok(), "zero burns are free");
        assert!(t.check_burn_limits(11, 1_000, 5_000).is_ok(), "at the cap");
        assert!(t
            .check_burn_limits(11, 1_001, 5_000)
            .unwrap_err()
            .to_string()
            .contains("per-block cap"));
        assert!(t
            .check_burn_limits(11, 400, 399)
            .unwrap_err()
            .to_string()
            .contains("legacy pool"));
        assert!(t
            .check_burn_limits(20, 1, 5_000)
            .unwrap_err()
            .to_string()
            .contains("sealed"));
    }
}
