//! Transaction pool.
//!
//! Plays the role of midstate's `mempool.rs` (fee floor, per-block pruning,
//! reorg restoration, bounded size) for MimbleWimble transactions.
//!
//! One MimbleWimble-specific wrinkle: a block body is an *aggregate*, so the
//! transactions it contained cannot be recovered from it once the kernel
//! offsets are summed. Midstate restores abandoned transactions after a reorg
//! by reading them back out of the orphaned blocks; that is impossible here.
//! Instead, as Grin does, transactions that leave the pool because they were
//! mined are kept in a small [`ReorgCache`] keyed by block height and offered
//! back to the pool if their block is reorganised away.

use crate::core::mw::{Context, Point32, Transaction};
use crate::core::state::apply_body;
use crate::core::types::{MAX_BLOCK_WEIGHT, MIN_FEE_PER_WEIGHT};
use crate::core::{Batch, State};
use anyhow::{bail, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

/// Roughly 25 full blocks.
pub const MAX_POOL_WEIGHT: u64 = 25 * MAX_BLOCK_WEIGHT;
const REORG_CACHE_BLOCKS: usize = 128;

struct Entry {
    tx: Transaction,
    fee: u64,
    weight: u64,
    #[allow(dead_code)]
    received: Instant,
}

impl Entry {
    /// Fee per weight unit scaled by 2^16, for ordering without floats.
    fn rate(&self) -> u128 {
        ((self.fee as u128) << 16) / self.weight.max(1) as u128
    }
}

/// Whether `tx` is a turnstile burn and nothing else: exactly one output, and it
/// is a burn that carries its note (`core::lact::burn`).
///
/// From `H_PQ` the block rules allow a legacy body nothing but these, so this is
/// the shape the exit-only check below names. It is not a shape admission ever
/// accepts: a burn is only valid in a block whose PQ payload mints it, and a
/// transaction in this pool has no payload, so `Mempool::check` refuses one at
/// every height and `purge_non_burns` therefore empties the pool at the
/// crossing. The test stays because the purge has to keep exactly what the block
/// rules allow, whatever an operator's node happened to be holding.
fn is_turnstile_burn(tx: &Transaction) -> bool {
    let mut outputs = tx.body.outputs.iter().flat_map(|g| &g.outputs);
    match (outputs.next(), outputs.next()) {
        (Some(output), None) => crate::core::lact::burn::is_burn_output(output),
        _ => false,
    }
}

/// Whether the legacy pool only accepts burns at `state`'s height.
fn legacy_exit_only(state: &State) -> bool {
    crate::core::turnstile::Turnstile::default().exits_only(state.height)
}

#[derive(Default)]
pub struct Mempool {
    entries: HashMap<[u8; 32], Entry>,
    spends: HashMap<Point32, [u8; 32]>,
    creates: HashMap<Point32, [u8; 32]>,
    kernels: HashMap<[u8; 32], [u8; 32]>,
    total_weight: u64,
}

impl Mempool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_weight(&self) -> u64 {
        self.total_weight
    }

    pub fn contains(&self, tx_hash: &[u8; 32]) -> bool {
        self.entries.contains_key(tx_hash)
    }

    pub fn transactions(&self) -> Vec<Transaction> {
        self.entries.values().map(|e| e.tx.clone()).collect()
    }

    /// The hashes of every transaction in the pool, in hash order.
    pub fn hashes(&self) -> Vec<[u8; 32]> {
        let mut hashes: Vec<[u8; 32]> = self.entries.keys().copied().collect();
        hashes.sort_unstable();
        hashes
    }

    /// The pool's transaction with this hash.
    pub fn get(&self, tx_hash: &[u8; 32]) -> Option<&Transaction> {
        self.entries.get(tx_hash).map(|e| &e.tx)
    }

    /// Everything the pool would do except insertion: relay policy, full
    /// stateless validation, stateful validation against `state`, and
    /// conflicts with pool contents.
    ///
    /// `already_validated` skips the expensive stateless checks (proofs and
    /// signatures) for transactions the caller verified off-thread.
    pub fn check(&self, tx: &Transaction, state: &State, already_validated: bool) -> Result<()> {
        if self.entries.contains_key(&tx.hash()) {
            bail!("transaction already in pool");
        }
        // The shape rules come first: they are a few comparisons, while the
        // proof layer below is the expensive part. Neither depends on anything
        // a peer can change by making the node look at state, so a transaction
        // the height alone refuses costs one hash and a scan of its outputs.
        //
        // From activation nothing but a turnstile burn can be mined, so a legacy
        // payment or change output is refused here rather than filling the pool
        // with transactions no producer may put in a block.
        if legacy_exit_only(state) && !is_turnstile_burn(tx) {
            bail!(
                "block {} is at or past activation ({}): the legacy pool is exit-only, so the \
                 only legacy transaction a block may carry is a turnstile burn with its note",
                state.height,
                crate::core::turnstile::H_PQ
            );
        }
        // A burn is never relayed, at any height: it is only valid in a block
        // whose PQ payload mints it, and a transaction waiting in this pool has
        // no payload to carry. A miner that selected one would build a legacy
        // body the apply path refuses (`allow_burns`), so the work would be
        // wasted and the same transaction would fail every later template.
        // Migrations enter through `/lact/migrate`, which takes the burn and
        // its mint as one pair.
        if let Some(burn) = crate::core::lact::burn::first_in_tx(tx) {
            bail!(
                "transaction carries turnstile burn {}: a burn is only valid in a block whose \
                 PQ payload mints it, so a migration is submitted with `/lact/migrate`",
                hex::encode(burn)
            );
        }
        if already_validated {
            tx.validate_structure(Context::Relay)?;
            tx.verify_sums()?;
        } else {
            tx.validate(Context::Relay)?;
        }
        let fee = tx.fee()?;
        let min_fee = tx.weight().saturating_mul(MIN_FEE_PER_WEIGHT);
        if fee < min_fee {
            bail!(
                "fee {} below relay minimum {} for weight {}",
                fee,
                min_fee,
                tx.weight()
            );
        }
        if tx.lock_height() > state.height {
            bail!(
                "transaction is time-locked until height {}",
                tx.lock_height()
            );
        }
        for c in tx.input_commitments() {
            if self.spends.contains_key(c) {
                bail!("input already spent by a pool transaction");
            }
            if self.creates.contains_key(c) {
                bail!("spending unconfirmed outputs is not supported");
            }
        }
        for c in tx.output_commitments() {
            if self.creates.contains_key(c) {
                bail!("output commitment already created by a pool transaction");
            }
        }
        for k in tx.kernel_ids() {
            if self.kernels.contains_key(&k) {
                bail!("kernel already in pool");
            }
        }
        // Inputs exist with matching owner keys and maturity, outputs are new,
        // kernels have never been mined: exactly the consensus rules. No
        // coinbase rides along, so this application mints nothing.
        apply_body(state, tx, None, 0)?;
        Ok(())
    }

    /// Validates and inserts. Evicts lower-fee-rate transactions if full.
    pub fn add(&mut self, tx: Transaction, state: &State, already_validated: bool) -> Result<()> {
        self.check(&tx, state, already_validated)?;
        let entry = Entry {
            fee: tx.fee()?,
            weight: tx.weight(),
            tx,
            received: Instant::now(),
        };

        while self.total_weight + entry.weight > MAX_POOL_WEIGHT {
            let worst = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.rate())
                .map(|(h, e)| (*h, e.rate()));
            match worst {
                Some((hash, rate)) if rate < entry.rate() => {
                    self.remove(&hash);
                }
                _ => bail!("mempool full"),
            }
        }
        self.insert(entry);
        Ok(())
    }

    fn insert(&mut self, entry: Entry) {
        let hash = entry.tx.hash();
        for c in entry.tx.input_commitments() {
            self.spends.insert(*c, hash);
        }
        for c in entry.tx.output_commitments() {
            self.creates.insert(*c, hash);
        }
        for k in entry.tx.kernel_ids() {
            self.kernels.insert(k, hash);
        }
        self.total_weight += entry.weight;
        self.entries.insert(hash, entry);
    }

    fn remove(&mut self, hash: &[u8; 32]) -> Option<Transaction> {
        let entry = self.entries.remove(hash)?;
        for c in entry.tx.input_commitments() {
            self.spends.remove(c);
        }
        for c in entry.tx.output_commitments() {
            self.creates.remove(c);
        }
        for k in entry.tx.kernel_ids() {
            self.kernels.remove(&k);
        }
        self.total_weight -= entry.weight;
        Some(entry.tx)
    }

    /// Updates the pool after `batch` was applied, producing `state`.
    ///
    /// Returns the transactions that were mined (for the reorg cache). Any
    /// remaining transaction that no longer applies (its input was spent by a
    /// different transaction, a kernel collided, ...) is dropped.
    pub fn on_block(&mut self, batch: &Batch, state: &State) -> Vec<Transaction> {
        let mined_kernels: HashSet<[u8; 32]> = batch.body.kernel_ids().into_iter().collect();
        let spent: HashSet<&Point32> = batch.body.input_commitments().collect();

        let mut mined = Vec::new();
        let mut doomed = HashSet::new();
        for (hash, entry) in &self.entries {
            let ids = entry.tx.kernel_ids();
            if !ids.is_empty() && ids.iter().all(|k| mined_kernels.contains(k)) {
                mined.push(*hash);
            } else if ids.iter().any(|k| mined_kernels.contains(k))
                || entry.tx.input_commitments().any(|c| spent.contains(c))
            {
                doomed.insert(*hash);
            }
        }
        let mined_txs: Vec<Transaction> = mined.iter().filter_map(|h| self.remove(h)).collect();
        for h in doomed {
            self.remove(&h);
        }
        self.revalidate(state);
        mined_txs
    }

    /// Drops every transaction that no longer applies on `state`.
    pub fn revalidate(&mut self, state: &State) {
        let invalid: Vec<[u8; 32]> = self
            .entries
            .iter()
            .filter(|(_, e)| {
                e.tx.lock_height() > state.height || apply_body(state, &e.tx, None, 0).is_err()
            })
            .map(|(h, _)| *h)
            .collect();
        for h in invalid {
            self.remove(&h);
        }
        // Crossing `H_PQ` makes every payment waiting here unmineable, so they
        // go as the tip does rather than lingering until an eviction.
        self.purge_non_burns(state);
    }

    /// Drops every legacy transaction that is not a turnstile burn once the
    /// chain is exit-only, and returns how many went.
    ///
    /// # Postconditions
    /// - At `state.height < H_PQ` nothing is touched: every shape is legal
    ///   there, and this runs on every block.
    /// - At or past `H_PQ` only burns carrying their note are left, which is
    ///   what a block may still carry (`Turnstile::check_legacy_body`).
    pub fn purge_non_burns(&mut self, state: &State) -> usize {
        if !legacy_exit_only(state) {
            return 0;
        }
        let doomed: Vec<[u8; 32]> = self
            .entries
            .iter()
            .filter(|(_, e)| !is_turnstile_burn(&e.tx))
            .map(|(h, _)| *h)
            .collect();
        let gone = doomed.len();
        for h in doomed {
            self.remove(&h);
        }
        gone
    }

    /// Candidates for a block template, best fee rate first.
    pub fn candidates(&self) -> Vec<Transaction> {
        let mut entries: Vec<&Entry> = self.entries.values().collect();
        entries.sort_by(|a, b| b.rate().cmp(&a.rate()));
        entries.into_iter().map(|e| e.tx.clone()).collect()
    }
}

/// Recently mined transactions, kept so a reorg can put them back.
#[derive(Default)]
pub struct ReorgCache {
    blocks: VecDeque<(u64, Vec<Transaction>)>,
}

impl ReorgCache {
    pub fn record(&mut self, height: u64, txs: Vec<Transaction>) {
        if txs.is_empty() {
            return;
        }
        self.blocks.push_back((height, txs));
        while self.blocks.len() > REORG_CACHE_BLOCKS {
            self.blocks.pop_front();
        }
    }

    /// Every cached transaction mined at `height` or above, left in place:
    /// what a block replacing those blocks can carry again
    /// (`core::orphan::OrphanBase::carried`).
    pub fn since(&self, height: u64) -> Vec<Transaction> {
        self.blocks
            .iter()
            .filter(|(h, _)| *h >= height)
            .flat_map(|(_, txs)| txs.iter().cloned())
            .collect()
    }

    /// Removes and returns every cached transaction mined at `height` or above.
    pub fn take_from(&mut self, height: u64) -> Vec<Transaction> {
        let mut out = Vec::new();
        while let Some((h, _)) = self.blocks.back() {
            if *h < height {
                break;
            }
            if let Some((_, txs)) = self.blocks.pop_back() {
                out.extend(txs);
            }
        }
        out
    }
}

#[cfg(all(test, feature = "fast-mining"))]
mod tests {
    use super::*;
    use crate::core::mw::{build_transaction, scan_output, Payment, Spendable, WalletKeys};
    use crate::core::state::apply_batch;
    use crate::core::template::build_template;
    use crate::core::types::COINBASE_MATURITY;

    struct Setup {
        state: State,
        ts: Vec<u64>,
        coin: Spendable,
        keys: WalletKeys,
    }

    fn setup() -> Setup {
        let keys = WalletKeys::random();
        let mut state = State::genesis();
        apply_batch(&mut state, Batch::genesis(), &[]).unwrap();
        let mut ts = vec![Batch::genesis().timestamp];
        let mut coin = None;
        for i in 0..=COINBASE_MATURITY {
            let b = build_template(&state, &ts, &[], &keys.address(), None)
                .unwrap()
                .mine_blocking();
            if i == 0 {
                let out = &b.coinbase.as_ref().unwrap().outputs.outputs[0];
                let owned = scan_output(&keys, out).unwrap();
                coin = Some(Spendable {
                    commitment: out.commitment,
                    value: owned.value,
                    blinding: owned.blinding,
                    owner_secret: owned.owner_secret,
                });
            }
            apply_batch(&mut state, &b, &ts).unwrap();
            ts.push(b.timestamp);
        }
        Setup {
            state,
            ts,
            coin: coin.unwrap(),
            keys,
        }
    }

    fn pay(s: &Setup, value: u64, fee: u64) -> Transaction {
        build_transaction(
            &[s.coin.clone()],
            &[Payment {
                to: WalletKeys::random().address(),
                value,
            }],
            &s.keys.address(),
            fee,
            s.state.height,
        )
        .unwrap()
        .tx
    }

    #[test]
    fn admission_rules() {
        let s = setup();
        let mut pool = Mempool::new();
        let low = pay(&s, 10, 1);
        assert!(pool
            .add(low, &s.state, false)
            .unwrap_err()
            .to_string()
            .contains("below relay minimum"));
        let good = pay(&s, 10, 100_000);
        pool.add(good.clone(), &s.state, false).unwrap();
        assert!(pool.add(good, &s.state, false).is_err());
        let conflict = pay(&s, 11, 200_000);
        assert!(pool
            .add(conflict, &s.state, false)
            .unwrap_err()
            .to_string()
            .contains("already spent"));
        assert_eq!(pool.len(), 1);
    }

    /// A burn-marked output is refused at admission, at any height: a burn is
    /// only valid in a block whose PQ payload mints it, and a transaction
    /// waiting in this pool has no payload to carry. Before this rule a burn
    /// sat in the pool, every template that selected it built a body the apply
    /// path refuses (`allow_burns`), and the miner stalled on it.
    #[test]
    fn a_legacy_burn_is_refused_at_admission() {
        use crate::core::lact::burn::BurnNote;
        use crate::core::lact::stealth::MasterSeed;
        use crate::core::mw::builder::build_transaction_with_burn;
        use crate::core::mw::crypto::random_scalar;
        use crate::core::turnstile::H_PQ;

        let s = setup();
        assert!(s.state.height < H_PQ, "the chain is below activation");
        let fee = 100_000;
        let note = BurnNote {
            value: s.coin.value - fee,
            mask: random_scalar().to_bytes(),
            recipient: BurnNote::recipient_of(&MasterSeed::from_bytes([0x5a; 32]).address()),
        };
        let burn = build_transaction_with_burn(
            std::slice::from_ref(&s.coin),
            &[],
            Some(&note),
            &s.keys.address(),
            fee,
            0,
        )
        .expect("burn transaction")
        .tx;
        // The shape the exit-only pool would have accepted with open arms: one
        // output, a burn that carries its note, and a fee over the relay floor.
        assert_eq!(
            burn.body.outputs.iter().map(|g| g.outputs.len()).sum::<usize>(),
            1
        );
        let mut pool = Mempool::new();
        let err = pool
            .add(burn.clone(), &s.state, false)
            .expect_err("a legacy burn must not be admitted")
            .to_string();
        assert!(err.contains("turnstile burn"), "{err}");
        assert!(err.contains("/lact/migrate"), "{err}");
        assert!(pool.is_empty(), "nothing was admitted");

        // And the same transaction cannot slip in through the pre-validated
        // door the node uses for transactions it verified off-thread.
        assert!(pool.add(burn, &s.state, true).is_err());
        assert!(pool.is_empty());
    }

    /// From activation the pool takes burns only, and crossing into it drops
    /// what it held: a payment waiting there could never be mined again.
    #[test]
    fn the_pool_is_exit_only_from_activation() {
        let s = setup();
        let mut pool = Mempool::new();
        let tx = pay(&s, 10, 100_000);
        pool.add(tx.clone(), &s.state, false).unwrap();
        assert_eq!(pool.len(), 1);

        // The chain crosses into activation: the payment goes with it, as the
        // node does on every adopted block.
        let mut after = s.state.clone();
        after.height = crate::core::turnstile::H_PQ;
        pool.revalidate(&after);
        assert!(pool.is_empty(), "a payment cannot survive the crossing");

        // And it cannot come back: admission refuses it by name.
        let refused = pool.add(tx, &after, false).unwrap_err().to_string();
        assert!(refused.contains("exit-only"), "{refused}");
        assert!(refused.contains("turnstile burn"), "{refused}");
        assert!(pool.is_empty());
    }

    #[test]
    fn mined_transactions_leave_and_can_be_restored() {
        let s = setup();
        let mut pool = Mempool::new();
        let tx = pay(&s, 10, 100_000);
        pool.add(tx.clone(), &s.state, false).unwrap();

        let mut state = s.state.clone();
        let payout = WalletKeys::random().address();
        let block = build_template(&state, &s.ts, &pool.candidates(), &payout, None)
            .unwrap()
            .mine_blocking();
        apply_batch(&mut state, &block, &s.ts).unwrap();

        let mined = pool.on_block(&block, &state);
        assert_eq!(mined.len(), 1);
        assert!(pool.is_empty());

        let mut cache = ReorgCache::default();
        cache.record(s.state.height, mined);
        let restored = cache.take_from(s.state.height);
        assert_eq!(restored.len(), 1);
        // On the pre-block state (the reorg target) it is valid again.
        pool.add(restored[0].clone(), &s.state, true).unwrap();
        // On the post-block state it is not (inputs spent, kernel mined).
        assert!(Mempool::new()
            .add(restored[0].clone(), &state, true)
            .is_err());
    }
}
