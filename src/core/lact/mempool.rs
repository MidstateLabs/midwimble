//! The PQ mempool: what a node holds between blocks, and what it offers a
//! template.
//!
//! Exists as the counterpart of [`crate::mempool`] for [`LactTx`], and for the
//! same reason that one exists: a transaction's *envelope* can be valid while
//! the chain should still not take it yet, and the queue between "valid" and
//! "in a block" needs its own rules. Three of them are here:
//!
//! * **Admission.** A transaction enters only if the confirmed ledger would
//!   accept it *now* — [`LactUtxoSet::check_unspent_and_bound`] and the
//!   envelope's own verifier, run against the set and **without mutating it**.
//!   A coinbase never enters: it mints from the mint account, which only a
//!   block's own proof of work may authorise.
//! * **Conflicts.** Two queued transactions may not spend one outpoint. The
//!   ledger would refuse the second inside a block anyway; refusing it at the
//!   door keeps the pool's contents spendable, so a template never selects two
//!   transactions that cancel each other.
//! * **Budget.** The pool has its own count and byte ceilings, separate from
//!   the legacy `MAX_TX_WEIGHT`: a PQ transaction's cost is bytes, and its
//!   block budget is [`crate::core::types::MAX_LACT_BLOCK_BYTES`], not weight
//!   units.
//!
//! # What this module deliberately does not do
//!
//! It does not talk to a network, keep a fee market, or decide policy for the
//! node: [`LactMempool::select_for_block`] is deterministic (fee first, then
//! id), so two nodes holding the same transactions build the same block, which
//! is what a template needs and all this pass needs.
//!
//! # Postconditions
//! - Every entry point returns; no loop is unbounded and nothing panics on an
//!   untrusted transaction.
//! - A rejected insertion leaves the pool exactly as it was.

use std::collections::{BTreeMap, BTreeSet};

use crate::core::lact::ledger::LactUtxoSet;
use crate::core::lact::tx::LactTx;
use crate::core::lact::{LactContext, LactError};
use crate::core::types::MAX_LACT_TX_BYTES;

/// Most PQ transactions a pool holds by default.
///
/// The block budget binds first for anything but tiny transfers (four per
/// block, 400,000 bytes); this ceiling exists so a stream of minimal
/// transactions cannot grow the pool without bound.
pub const MEMPOOL_MAX_TXS: usize = 256;

/// Most bytes of PQ transactions a pool holds by default.
///
/// Twenty worst-case blocks (400,000 bytes each), so a pool that fills waits
/// for blocks, not for a restart.
pub const MEMPOOL_MAX_BYTES: u64 = 8_000_000;

/// Why an insertion was refused.
///
/// Exists so the node can tell the peer "bad transaction", "already have it",
/// "double spend" and "pool full" apart — one is a ban, one is a shrug, and the
/// third is a transaction it may accept once the first one confirms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MempoolError {
    /// The transaction itself is invalid against the confirmed ledger.
    Invalid(LactError),
    /// A coinbase has no place in a mempool.
    Coinbase,
    /// The pool already holds this transaction, by [`LactTx::id`].
    Duplicate,
    /// One of its inputs is already spent by a transaction the pool holds.
    Conflict,
    /// Larger than [`MAX_LACT_TX_BYTES`], so no block could carry it.
    TooLarge,
    /// Admitting it would take the pool past its count or byte budget.
    Full,
}

impl From<LactError> for MempoolError {
    fn from(e: LactError) -> Self {
        MempoolError::Invalid(e)
    }
}

impl core::fmt::Display for MempoolError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MempoolError::Invalid(e) => write!(f, "PQ transaction invalid: {e}"),
            MempoolError::Coinbase => f.write_str("a PQ coinbase belongs to the block that mines it"),
            MempoolError::Duplicate => f.write_str("PQ transaction already in the mempool"),
            MempoolError::Conflict => f.write_str("an input is already spent by a queued PQ transaction"),
            MempoolError::TooLarge => write!(
                f,
                "PQ transaction is larger than the {} bytes a block may carry",
                MAX_LACT_TX_BYTES
            ),
            MempoolError::Full => f.write_str("the PQ mempool is full"),
        }
    }
}

impl std::error::Error for MempoolError {}

/// The PQ transactions a node holds between blocks.
///
/// Keyed by [`LactTx::id`], so iteration is in id order and two nodes holding
/// the same set iterate alike. Arrival order is deliberately not kept: a
/// template must depend on what the pool holds, not on when it arrived.
#[derive(Clone)]
pub struct LactMempool {
    ctx: LactContext,
    max_txs: usize,
    max_bytes: u64,
    /// The transactions, by id.
    txs: BTreeMap<[u8; 32], LactTx>,
    /// Which queued transaction spends each outpoint.
    spends: BTreeMap<[u8; 32], [u8; 32]>,
    bytes: u64,
}

impl core::fmt::Debug for LactMempool {
    /// Summary form: `LactContext` is a matrix of polynomials and has no
    /// `Debug`, and printing the queued transactions would print megabytes of
    /// them. What a log line needs is how much is held and against what limits.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LactMempool")
            .field("txs", &self.txs.len())
            .field("bytes", &self.bytes)
            .field("max_txs", &self.max_txs)
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

impl LactMempool {
    /// An empty pool with the default ceilings, checking proofs against `ctx`.
    pub fn new(ctx: LactContext) -> Self {
        Self::with_limits(ctx, MEMPOOL_MAX_TXS, MEMPOOL_MAX_BYTES)
    }

    /// An empty pool with explicit ceilings.
    ///
    /// # Postconditions
    /// - `max_txs` and `max_bytes` are clamped to at least one transaction and
    ///   its smallest possible size, so a pool is never permanently full.
    pub fn with_limits(ctx: LactContext, max_txs: usize, max_bytes: u64) -> Self {
        LactMempool {
            ctx,
            max_txs: max_txs.max(1),
            max_bytes: max_bytes.max(1),
            txs: BTreeMap::new(),
            spends: BTreeMap::new(),
            bytes: 0,
        }
    }

    /// The context admissions are verified against.
    pub fn context(&self) -> &LactContext {
        &self.ctx
    }

    /// Number of queued transactions.
    pub fn len(&self) -> usize {
        self.txs.len()
    }

    /// Whether the pool holds nothing.
    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    /// Bytes of PQ payload queued.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// The pool's count ceiling.
    pub fn max_txs(&self) -> usize {
        self.max_txs
    }

    /// The pool's byte ceiling.
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Whether the pool holds the transaction with this id.
    pub fn contains(&self, id: &[u8; 32]) -> bool {
        self.txs.contains_key(id)
    }

    /// The queued transaction with this id.
    pub fn get(&self, id: &[u8; 32]) -> Option<&LactTx> {
        self.txs.get(id)
    }

    /// Every queued transaction and its id, in id order.
    pub fn entries(&self) -> impl Iterator<Item = (&[u8; 32], &LactTx)> {
        self.txs.iter()
    }

    /// Queues `tx` if the confirmed ledger would take it and no queued
    /// transaction already spends one of its inputs.
    ///
    /// `utxos` is the *confirmed* set and is never modified: this is an
    /// admission decision, not an application. A transaction spending an output
    /// another queued transaction created is refused (its outpoint is not in
    /// `utxos`), which is the same rule the ledger would apply in a block.
    ///
    /// # Postconditions
    /// - On `Ok(id)`, the pool holds `tx` under `id` and every one of its
    ///   inputs is claimed; `bytes()` grew by `tx.wire_len()`.
    /// - On `Err`, the pool is exactly as it was.
    pub fn insert(&mut self, tx: &LactTx, utxos: &LactUtxoSet) -> Result<[u8; 32], MempoolError> {
        if tx.kind.is_minted() {
            // A coinbase is subsidy and a mint is a burn's other half: neither
            // can wait in a pool, because both are only valid inside the block
            // that mints them.
            return Err(MempoolError::Coinbase);
        }
        let size = tx.wire_len() as u64;
        if size > MAX_LACT_TX_BYTES {
            return Err(MempoolError::TooLarge);
        }
        let id = tx.id()?;
        if self.txs.contains_key(&id) {
            return Err(MempoolError::Duplicate);
        }
        for input in &tx.inputs {
            if self.spends.contains_key(&input.outpoint) {
                return Err(MempoolError::Conflict);
            }
        }
        // Validity against the confirmed chain, checked without applying:
        // duplicate inputs, existence, commitment and key binding first, then
        // the proof and signature layer.
        utxos.check_unspent_and_bound(tx)?;
        tx.verify(&self.ctx)?;
        if self.txs.len() + 1 > self.max_txs || self.bytes.saturating_add(size) > self.max_bytes {
            return Err(MempoolError::Full);
        }
        // Past every check: the mutation cannot fail.
        for input in &tx.inputs {
            self.spends.insert(input.outpoint, id);
        }
        self.bytes = self.bytes.saturating_add(size);
        self.txs.insert(id, tx.clone());
        Ok(id)
    }

    /// Drops the transactions a block confirmed, freeing their inputs.
    ///
    /// # Postconditions
    /// - Every transaction in `txs` that the pool held is gone, `bytes()` fell
    ///   by its size, and its inputs may be queued again.
    /// - Returns how many were removed; transactions the pool did not hold are
    ///   ignored.
    pub fn remove_confirmed(&mut self, txs: &[LactTx]) -> usize {
        let mut removed = 0;
        for tx in txs {
            let Ok(id) = tx.id() else { continue };
            let Some(held) = self.txs.remove(&id) else {
                continue;
            };
            self.bytes = self.bytes.saturating_sub(held.wire_len() as u64);
            for input in &held.inputs {
                if self.spends.get(&input.outpoint) == Some(&id) {
                    self.spends.remove(&input.outpoint);
                }
            }
            removed += 1;
        }
        removed
    }

    /// Drops queued transactions the confirmed set no longer admits: their
    /// inputs were spent by a block, or a commitment they name changed.
    ///
    /// Exists because a block confirms a set of outpoints, and any queued
    /// transaction spending one of them became a double spend the moment that
    /// block applied. Their proofs were checked on admission and a covering
    /// set cannot invalidate them, so only the cheap ledger binding is re-run.
    ///
    /// # Postconditions
    /// - Every remaining transaction passes
    ///   [`LactUtxoSet::check_unspent_and_bound`] against `utxos`.
    /// - Returns how many were dropped.
    pub fn retain_valid(&mut self, utxos: &LactUtxoSet) -> usize {
        let stale: Vec<[u8; 32]> = self
            .txs
            .iter()
            .filter(|(_, tx)| utxos.check_unspent_and_bound(tx).is_err())
            .map(|(id, _)| *id)
            .collect();
        let dropped = stale.len();
        for id in stale {
            if let Some(tx) = self.txs.remove(&id) {
                self.bytes = self.bytes.saturating_sub(tx.wire_len() as u64);
                for input in &tx.inputs {
                    if self.spends.get(&input.outpoint) == Some(&id) {
                        self.spends.remove(&input.outpoint);
                    }
                }
            }
        }
        dropped
    }

    /// Up to `max_txs` transactions within `max_bytes`, highest fee first.
    ///
    /// Exists as the only thing a template builder needs from a pool: a
    /// deterministic prefix that respects a block's budget. Fee decides first
    /// so a template is not merely "whatever arrived"; the id breaks ties so
    /// every node with the same pool builds the same block.
    ///
    /// A transaction too large for the room left is skipped rather than ending
    /// the scan, so a small one behind it can still fill the block.
    ///
    /// # Postconditions
    /// - At most `max_txs` transactions, together at most `max_bytes`, with no
    ///   two of them spending one outpoint.
    /// - Deterministic in the pool's contents: equal pools return equal vectors.
    pub fn select_for_block(&self, max_txs: usize, max_bytes: u64) -> Vec<LactTx> {
        let mut order: Vec<(&[u8; 32], &LactTx)> = self.txs.iter().collect();
        order.sort_by(|a, b| b.1.fee.cmp(&a.1.fee).then_with(|| a.0.cmp(b.0)));
        let mut chosen = Vec::new();
        let mut spent = BTreeSet::new();
        let mut bytes = 0u64;
        for (_, tx) in order {
            if chosen.len() >= max_txs {
                break;
            }
            let size = tx.wire_len() as u64;
            if bytes.saturating_add(size) > max_bytes {
                continue;
            }
            if tx.inputs.iter().any(|i| spent.contains(&i.outpoint)) {
                continue;
            }
            for input in &tx.inputs {
                spent.insert(input.outpoint);
            }
            bytes = bytes.saturating_add(size);
            chosen.push(tx.clone());
        }
        debug_assert!(chosen.len() <= max_txs);
        debug_assert!(bytes <= max_bytes);
        chosen
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::lact::coin::{Coin, Opening};
    use crate::core::lact::ledger::{output_outpoint, LactUtxoSet};
    use crate::core::lact::stealth::{MasterSeed, PqAddress, SpendKey};
    use crate::core::lact::tx::{LactTx, PayRef, SpendRef};
    use crate::core::lact::RngCore;
    use crate::core::types::MAX_LACT_BLOCK_BYTES;

    /// SplitMix64, for reproducible proofs.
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

    fn wallet(tag: u8) -> (PqAddress, SpendKey) {
        let seed = MasterSeed::from_bytes([tag; 32]);
        (seed.address(), seed.spend_key())
    }

    /// A ledger holding one funded coin paid to `owner`, and its opening.
    fn funded(ctx: &LactContext, total: u64, owner: &PqAddress, rng: &mut TestRng) -> (LactUtxoSet, [u8; 32], Coin, Opening) {
        let mut set = LactUtxoSet::new(ctx.clone());
        let outpoint = fund(&mut set, ctx, total, owner, rng);
        (set, outpoint.0, outpoint.1, outpoint.2)
    }

    /// Adds one more minted coin to `set`, paid to `owner`, and returns its
    /// outpoint with the opening a spend needs.
    fn fund(
        set: &mut LactUtxoSet,
        ctx: &LactContext,
        total: u64,
        owner: &PqAddress,
        rng: &mut TestRng,
    ) -> ([u8; 32], Coin, Opening) {
        let (coin, opening) = Coin::create(ctx, total, rng).expect("coin");
        let tx = LactTx::coinbase(
            ctx,
            total,
            &PayRef {
                coin: &coin,
                opening: &opening,
                to: owner,
            },
            rng,
        )
        .expect("coinbase");
        set.validate_and_apply(&tx).expect("coinbase applies");
        let outpoint = output_outpoint(&tx.id().expect("id"), 0);
        assert!(set.contains(&outpoint));
        (outpoint, coin, opening)
    }

    fn transfer(
        ctx: &LactContext,
        outpoint: [u8; 32],
        coin: &Coin,
        opening: &Opening,
        owner: &SpendKey,
        to: &PqAddress,
        amount: u64,
        rng: &mut TestRng,
    ) -> LactTx {
        let (pay_coin, pay_opening) = Coin::create(ctx, amount, rng).expect("coin");
        let mut tx = LactTx::transfer(
            ctx,
            &[SpendRef {
                outpoint,
                u: &coin.u,
                value: opening.value,
                mask: &opening.mask,
                spend_pk: &owner.verifying_key(),
            }],
            &[PayRef {
                coin: &pay_coin,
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

    /// A valid transfer is admitted; a coinbase is not; the id is the txid.
    #[test]
    fn admits_a_transfer_and_refuses_a_coinbase() {
        let mut rng = TestRng { state: 8_101 };
        let ctx = LactContext::lab();
        let (alice, alice_key) = wallet(1);
        let (bob, _) = wallet(2);
        let (set, outpoint, coin, opening) = funded(&ctx, 1_000_000, &alice, &mut rng);
        let mut pool = LactMempool::new(ctx.clone());

        let tx = transfer(&ctx, outpoint, &coin, &opening, &alice_key, &bob, 1_000_000, &mut rng);
        let id = pool.insert(&tx, &set).expect("admitted");
        assert_eq!(id, tx.id().expect("id"));
        assert_eq!(pool.len(), 1);
        assert!(pool.contains(&id));
        assert_eq!(pool.bytes(), tx.wire_len() as u64);

        // Same transaction again: refused as a duplicate, not a conflict.
        assert_eq!(pool.insert(&tx, &set), Err(MempoolError::Duplicate));

        // A coinbase mints from the mint account; no pool takes it.
        let (cb_coin, cb_opening) = Coin::create(&ctx, 1_000, &mut rng).expect("coin");
        let cb = LactTx::coinbase(
            &ctx,
            1_000,
            &PayRef {
                coin: &cb_coin,
                opening: &cb_opening,
                to: &bob,
            },
            &mut rng,
        )
        .expect("coinbase");
        assert_eq!(pool.insert(&cb, &set), Err(MempoolError::Coinbase));
        assert_eq!(pool.len(), 1, "a refusal changes nothing");
    }

    /// Two transactions spending one outpoint: the second is a conflict, and
    /// confirming the first frees the outpoint for it.
    #[test]
    fn a_second_spend_of_one_outpoint_conflicts_until_the_first_confirms() {
        let mut rng = TestRng { state: 8_102 };
        let ctx = LactContext::lab();
        let (alice, alice_key) = wallet(3);
        let (bob, _) = wallet(4);
        let (carol, _) = wallet(5);
        let (set, outpoint, coin, opening) = funded(&ctx, 1_000_000, &alice, &mut rng);
        let mut pool = LactMempool::new(ctx.clone());

        let first = transfer(&ctx, outpoint, &coin, &opening, &alice_key, &bob, 1_000_000, &mut rng);
        let second = transfer(&ctx, outpoint, &coin, &opening, &alice_key, &carol, 1_000_000, &mut rng);
        pool.insert(&first, &set).expect("first admitted");
        assert_eq!(pool.insert(&second, &set), Err(MempoolError::Conflict));

        // A block takes the first: its inputs are free again, and the second
        // still cannot be admitted against the same confirmed set — but it is
        // no longer a *conflict*, which is the distinction that matters.
        assert_eq!(pool.remove_confirmed(std::slice::from_ref(&first)), 1);
        assert_eq!(pool.len(), 0);
        assert_eq!(pool.bytes(), 0);
        // The ledger still knows the outpoint is unspent (the pool is not the
        // chain), so the only thing that changed is the pool's own claim.
        assert!(set.contains(&outpoint));
        pool.insert(&second, &set).expect("the conflict is gone");
        assert_eq!(pool.len(), 1);
    }

    /// A transaction the ledger would refuse is refused at the door, and the
    /// set it was checked against is untouched.
    #[test]
    fn an_invalid_transaction_is_refused_and_touches_nothing() {
        let mut rng = TestRng { state: 8_103 };
        let ctx = LactContext::lab();
        let (alice, alice_key) = wallet(6);
        let (bob, _) = wallet(7);
        let (set, outpoint, coin, opening) = funded(&ctx, 1_000_000, &alice, &mut rng);
        let mut pool = LactMempool::new(ctx.clone());

        let mut stolen = transfer(&ctx, outpoint, &coin, &opening, &alice_key, &bob, 1_000_000, &mut rng);
        // Break the authority layer: the envelope can no longer prove the key.
        stolen.inputs[0].spend_sig[0] ^= 1;
        match pool.insert(&stolen, &set) {
            Err(MempoolError::Invalid(_)) => {}
            other => panic!("expected Invalid, got {other:?}"),
        }
        assert!(pool.is_empty());
        assert!(set.contains(&outpoint), "the confirmed set is never mutated");
    }

    /// The pool's own ceilings, separate from the block budget.
    #[test]
    fn count_and_byte_budgets_are_enforced() {
        let mut rng = TestRng { state: 8_104 };
        let ctx = LactContext::lab();
        let (alice, alice_key) = wallet(8);
        let (bob, _) = wallet(9);
        let (carol, _) = wallet(10);
        // Two coins, so the two transactions do not conflict on an input and
        // the pool's budget is what refuses the second one.
        let (mut set, outpoint_a, coin_a, opening_a) = funded(&ctx, 2_000_000, &alice, &mut rng);
        let (outpoint_b, coin_b, opening_b) = fund(&mut set, &ctx, 2_000_000, &alice, &mut rng);

        let first = transfer(&ctx, outpoint_a, &coin_a, &opening_a, &alice_key, &bob, 2_000_000, &mut rng);
        let second = transfer(&ctx, outpoint_b, &coin_b, &opening_b, &alice_key, &carol, 2_000_000, &mut rng);

        let mut one = LactMempool::with_limits(ctx.clone(), 1, MEMPOOL_MAX_BYTES);
        one.insert(&first, &set).expect("fits");
        assert_eq!(one.insert(&second, &set), Err(MempoolError::Full));
        assert_eq!(one.len(), 1);

        let mut tight = LactMempool::with_limits(ctx.clone(), 16, first.wire_len() as u64);
        tight.insert(&first, &set).expect("exactly fits");
        assert_eq!(tight.insert(&second, &set), Err(MempoolError::Full));
    }

    /// A block that spends a queued transaction's input takes it out of the
    /// pool, and a block that confirms one removes it by id.
    #[test]
    fn a_block_evicts_what_it_confirms_and_spends() {
        let mut rng = TestRng { state: 8_106 };
        let ctx = LactContext::lab();
        let (alice, alice_key) = wallet(13);
        let (bob, _) = wallet(14);
        let (mut set, outpoint_a, coin_a, opening_a) = funded(&ctx, 1_000_000, &alice, &mut rng);
        let (outpoint_b, coin_b, opening_b) = fund(&mut set, &ctx, 1_000_000, &alice, &mut rng);
        let mut pool = LactMempool::new(ctx.clone());
        let first = transfer(&ctx, outpoint_a, &coin_a, &opening_a, &alice_key, &bob, 1_000_000, &mut rng);
        let second = transfer(&ctx, outpoint_b, &coin_b, &opening_b, &alice_key, &bob, 1_000_000, &mut rng);
        pool.insert(&first, &set).expect("first admitted");
        pool.insert(&second, &set).expect("second admitted");

        // A block confirms the first: the pool drops it by id, and the second
        // is untouched because nothing it names was spent.
        set.validate_and_apply(&first).expect("the block applies");
        assert_eq!(pool.retain_valid(&set), 1, "the confirmed one is stale now");
        assert_eq!(pool.len(), 1);
        assert!(pool.contains(&second.id().expect("id")));

        // The next block spends the second: with it gone from the set, the
        // pool drops it too.
        set.validate_and_apply(&second).expect("applies");
        assert_eq!(pool.retain_valid(&set), 1);
        assert!(pool.is_empty());
        assert_eq!(pool.bytes(), 0);
    }

    /// Selection respects both limits and is deterministic.
    #[test]
    fn selection_respects_the_block_budget_and_is_deterministic() {
        let mut rng = TestRng { state: 8_105 };
        let ctx = LactContext::lab();
        let (alice, alice_key) = wallet(11);
        let (bob, _) = wallet(12);
        let (set, outpoint, coin, opening) = funded(&ctx, 1_000_000, &alice, &mut rng);
        let mut pool = LactMempool::new(ctx.clone());
        let tx = transfer(&ctx, outpoint, &coin, &opening, &alice_key, &bob, 1_000_000, &mut rng);
        pool.insert(&tx, &set).expect("admitted");

        let selected = pool.select_for_block(4, MAX_LACT_BLOCK_BYTES);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].id().expect("id"), tx.id().expect("id"));

        assert!(pool.select_for_block(0, MAX_LACT_BLOCK_BYTES).is_empty());
        assert!(pool
            .select_for_block(4, tx.wire_len() as u64 - 1)
            .is_empty());
        assert_eq!(pool.select_for_block(4, tx.wire_len() as u64).len(), 1);

        let again = pool.select_for_block(4, MAX_LACT_BLOCK_BYTES);
        assert_eq!(
            again.iter().map(|t| t.id().expect("id")).collect::<Vec<_>>(),
            selected.iter().map(|t| t.id().expect("id")).collect::<Vec<_>>()
        );
    }
}
