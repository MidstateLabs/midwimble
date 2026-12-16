//! The wallet: scan outputs, hold openings, build and sign transfers.
//!
//! Exists because a payment is only complete when the recipient can find it. The
//! envelope delivers an opening in a 1,088-byte ciphertext and 196-byte payload,
//! and the ledger checks that a spend is authorised — but somebody has to try
//! every output against every key, decide what is spendable, and assemble the
//! next transaction. That is this module.
//!
//! # What the wallet holds, and what it can rebuild
//!
//! Nothing but the 32-byte [`MasterSeed`]. Every subaddress, its ML-KEM scan key
//! and its ML-DSA spend key derive from that seed on demand
//! ([`MasterSeed::derive_subaddress`]), so a restore reproduces the whole wallet:
//! the same addresses, the same keys, and — because the scan key can open every
//! payload ever addressed to it — the same coins, once the chain is replayed.
//! There is no address book to back up and no key file to lose.
//!
//! # Scanning
//!
//! [`LactWallet::scan_tx`] tries the tracked subaddresses' scan keys against
//! every output that carries delivery slots, and accepts a hit only if the
//! decrypted opening *reproduces the coin's commitment* — the AEAD tag proves
//! the payload is ours, and [`Coin::open`] proves the opening is that coin's.
//! A payload that authenticates but does not open the commitment is ignored
//! rather than recorded: it is either an output built wrongly by its payer or an
//! attempt to hand the wallet an unusable coin.
//!
//! Inputs are matched against owned outpoints and marked spent, so a wallet that
//! sees its own transaction does not count the input and the change as separate
//! money.
//!
//! # The two-output limit
//!
//! `MAX_TX_OUTPUTS` is 2, and a fee is itself a public output (Pass 2A). So a
//! payment has exactly two shapes:
//!
//! - **Exact spend** — inputs sum to `amount + fee`. Outputs are the payment and,
//!   when `fee > 0`, the fee coin. Two slots at most.
//! - **With change** — inputs sum to more than `amount + fee`; outputs are the
//!   payment and the change coin. Two slots, which leaves no room for a fee, so
//!   `fee` must be zero.
//!
//! A fee *and* change needs three outputs and is refused with
//! [`LactError::Count`] rather than silently dropping the fee or the change.
//! [`LactWallet::build_transfer`] therefore looks for an exact match whenever a
//! fee is requested, and reports `Err(Count)` if the coins cannot make one — the
//! caller can then choose another amount, spend a different coin, or pay no fee.
//!
//! # Randomness
//!
//! Coin creation needs unpredictable masks, and the engine's [`RngCore`] trait
//! exists so the caller supplies them. [`LactWallet::build_transfer`] uses
//! [`SystemRng`], the operating system's generator (rand's `OsRng`, drawn
//! through `getrandom`); [`LactWallet::build_transfer_with_rng`] takes any
//! generator, for a test or a hardware signer. The wallet never derives masks
//! from the master seed: doing so would make a restored wallet rebuild the same
//! commitments for the same amounts, and equal commitments across two payments
//! would reveal that the amounts are equal.

use std::collections::{BTreeMap, BTreeSet};

use crate::core::lact::coin::{Coin, LactContext, Opening};
use crate::core::lact::ledger::output_outpoint;
use crate::core::lact::stealth::{MasterSeed, PqAddress, ScanKey, SpendKey};
use crate::core::lact::tx::{LactTx, PayRef, SpendRef};
use crate::core::lact::RngCore;
use crate::core::lact::LactError;

/// A subaddress the wallet can scan and spend.
struct Subaddress {
    index: u32,
    scan: ScanKey,
    spend: SpendKey,
    address: PqAddress,
}

/// One coin the wallet owns, with the opening that makes it spendable.
pub struct OwnedUtxo {
    /// The output's identifier in the ledger.
    pub outpoint: [u8; 32],
    /// The coin as it sits in the UTXO set.
    pub coin: Coin,
    /// Its value, decrypted from the delivery payload and checked against `coin`.
    pub value: u64,
    /// The opening; secret, zeroed on drop by [`Opening`].
    pub opening: Opening,
    /// The spend key the output carries — this wallet's, for this subaddress.
    pub spend_pk: Vec<u8>,
    /// Which subaddress received it, so the matching key signs for it.
    pub subaddress: u32,
}

/// What one [`LactWallet::scan_tx`] found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// Outputs newly recorded as owned.
    pub received: usize,
    /// Owned outpoints this transaction spent.
    pub spent: usize,
}

/// Operating-system entropy, for [`LactWallet::build_transfer`].
///
/// Exists so the wallet can create coins without `core::lact` taking a
/// dependency on an RNG crate: the module's contract is that a caller supplies
/// randomness through [`RngCore`], and this is the caller.
///
/// # Postconditions
/// - Every byte of `dst` comes from the operating system's generator, drawn
///   through `getrandom` (rand's `OsRng`): no file is opened, so a process at
///   its descriptor limit cannot fail here with `EMFILE`.
/// - Panics only when the operating system has no usable entropy source at all
///   (a kernel without `getrandom` and without `/dev/urandom`), which is not a
///   resource error any caller could recover from — and never because a
///   descriptor could not be spared for `/dev/urandom`, which is what killed a
///   v2.1.3 node (`TooManyOpenFiles` in this function).
pub struct SystemRng;

impl RngCore for SystemRng {
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, dst);
    }
}

/// A watch-and-spend wallet over the LACT+ ledger.
pub struct LactWallet {
    ctx: LactContext,
    seed: MasterSeed,
    keys: Vec<Subaddress>,
    utxos: BTreeMap<[u8; 32], OwnedUtxo>,
    spent: BTreeSet<[u8; 32]>,
}

impl LactWallet {
    /// A wallet over the laboratory context.
    ///
    /// # Preconditions
    /// - `subaddress_gap` is how many indices to watch: `0` is treated as `1`,
    ///   so the primary address always exists. Scanning cost is linear in it.
    ///
    /// # Postconditions
    /// - The wallet watches indices `0..max(gap, 1)`; the rest of the hierarchy
    ///   is still derivable on demand, because it is a pure function of the seed.
    pub fn from_seed(seed: [u8; 32], subaddress_gap: u32) -> LactWallet {
        Self::from_seed_with_context(LactContext::lab(), seed, subaddress_gap)
    }

    /// A wallet over an explicit context, for a network that is not the lab.
    ///
    /// # Postconditions
    /// - As [`LactWallet::from_seed`].
    pub fn from_seed_with_context(
        ctx: LactContext,
        seed: [u8; 32],
        subaddress_gap: u32,
    ) -> LactWallet {
        let master = MasterSeed::from_bytes(seed);
        let gap = subaddress_gap.max(1);
        let mut keys = Vec::with_capacity(gap as usize);
        for index in 0..gap {
            let (scan, spend, address) = master.derive_subaddress(index);
            keys.push(Subaddress {
                index,
                scan,
                spend,
                address,
            });
        }
        LactWallet {
            ctx,
            seed: master,
            keys,
            utxos: BTreeMap::new(),
            spent: BTreeSet::new(),
        }
    }

    /// The context this wallet builds and checks proofs under.
    pub fn context(&self) -> &LactContext {
        &self.ctx
    }

    /// How many subaddresses are watched.
    pub fn gap(&self) -> u32 {
        self.keys.len() as u32
    }

    /// The address for `index`, whether or not it is inside the gap.
    ///
    /// # Postconditions
    /// - Deterministic in `(seed, index)`; costs one ML-KEM and one ML-DSA key
    ///   generation for indices outside the gap.
    pub fn address(&self, index: u32) -> PqAddress {
        match self.keys.get(index as usize) {
            Some(k) if k.index == index => PqAddress::from_parts(k.address.ek(), k.address.spend_pk())
                .expect("a derived address has the right lengths"),
            _ => self.seed.address_at(index),
        }
    }

    /// The `mwpq1…` text form of an address.
    pub fn address_text(&self, index: u32) -> String {
        self.address(index).encode()
    }

    /// The spend key for `index`, for signing a spend the caller assembles by
    /// hand.
    pub fn spend_key(&self, index: u32) -> SpendKey {
        self.seed.spend_key_at(index)
    }

    /// Whether an index is inside the watched gap.
    pub fn watches(&self, index: u32) -> bool {
        (index as usize) < self.keys.len()
    }

    /// Owned coins that have not been spent, in outpoint order.
    pub fn unspent(&self) -> impl Iterator<Item = &OwnedUtxo> {
        self.utxos
            .values()
            .filter(move |u| !self.spent.contains(&u.outpoint))
    }

    /// Every owned coin, spent or not.
    pub fn owned(&self) -> impl Iterator<Item = &OwnedUtxo> {
        self.utxos.values()
    }

    /// Outpoints this wallet has seen spent.
    pub fn spent(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.spent.iter()
    }

    /// Total spendable value.
    pub fn balance(&self) -> u64 {
        self.unspent().map(|u| u.value).sum()
    }

    /// Whether the wallet has recorded the outpoint.
    pub fn holds(&self, outpoint: &[u8; 32]) -> bool {
        self.utxos.contains_key(outpoint)
    }

    /// Scans a transaction for outputs addressed to this wallet, and marks the
    /// inputs it owns as spent.
    ///
    /// # Preconditions
    /// - `tx` is the transaction as it will be mined (or was). A signature does
    ///   not affect scanning, but an output's outpoint is derived from the
    ///   transaction id, which covers the signatures, so recording a modified
    ///   transaction would record outpoints the chain does not have.
    ///
    /// # Postconditions
    /// - Every output whose payload authenticates under a watched scan key *and*
    ///   whose opening reproduces the coin's commitment is recorded once, with
    ///   the subaddress that received it. A re-scan is idempotent.
    /// - Every input whose outpoint this wallet holds is marked spent, so
    ///   [`LactWallet::balance`] drops it.
    /// - `Err` only if the transaction cannot be identified (it would be
    ///   rejected by the decoder anyway); nothing is mutated in that case.
    pub fn scan_tx(&mut self, tx: &LactTx) -> Result<ScanReport, LactError> {
        let txid = tx.id()?;
        let mut report = ScanReport::default();
        let mut hits: Vec<([u8; 32], u32, u64, Opening, Coin, Vec<u8>)> = Vec::new();

        for (index, out) in tx.outputs.iter().enumerate() {
            if out.kem_ct.is_empty() {
                continue; // a public output carries no delivery slots
            }
            let outpoint = output_outpoint(&txid, index);
            if self.utxos.contains_key(&outpoint) {
                continue; // already recorded; scanning is idempotent
            }
            for sub in &self.keys {
                let Ok((value, opening)) = sub.scan.open(&out.kem_ct, &out.payload, &out.spend_pk)
                else {
                    continue;
                };
                // The tag proves the payload is ours; this proves the opening is
                // this coin's. Without it a payer could hand us a payload that
                // authenticates and opens nothing.
                if out.coin.open(&self.ctx, value, &opening.mask).is_err() {
                    continue;
                }
                hits.push((
                    outpoint,
                    sub.index,
                    value,
                    opening,
                    out.coin.clone(),
                    out.spend_pk.clone(),
                ));
                break;
            }
        }

        for (outpoint, subaddress, value, opening, coin, spend_pk) in hits {
            self.utxos.insert(
                outpoint,
                OwnedUtxo {
                    outpoint,
                    coin,
                    value,
                    opening,
                    spend_pk,
                    subaddress,
                },
            );
            report.received += 1;
        }

        for input in &tx.inputs {
            if self.utxos.contains_key(&input.outpoint) && self.spent.insert(input.outpoint) {
                report.spent += 1;
            }
        }
        Ok(report)
    }

    /// Builds, signs and self-verifies a transfer, drawing randomness from the
    /// operating system.
    ///
    /// # Postconditions
    /// - On `Ok`, the transaction verifies against [`LactWallet::context`] and
    ///   spends only coins this wallet holds and has not spent.
    /// - `Err(Range)` if the unspent coins cannot cover `amount + fee`.
    /// - `Err(Count)` if the shape is impossible: a fee together with change
    ///   (three output slots), or more than two inputs needed.
    /// - `Err` from the proof engine if coin creation exhausts its rejection
    ///   loop, which is a property of the parameters, not of the wallet.
    pub fn build_transfer(
        &self,
        to: &PqAddress,
        amount: u64,
        fee: u64,
        change_index: u32,
    ) -> Result<LactTx, LactError> {
        self.build_transfer_with_rng(to, amount, fee, change_index, &mut SystemRng)
    }

    /// Builds, signs and self-verifies a transfer with a caller-supplied
    /// generator.
    ///
    /// # Preconditions
    /// - `rng` is cryptographically secure in production.
    ///
    /// # Postconditions
    /// - As [`LactWallet::build_transfer`].
    pub fn build_transfer_with_rng(
        &self,
        to: &PqAddress,
        amount: u64,
        fee: u64,
        change_index: u32,
        rng: &mut impl RngCore,
    ) -> Result<LactTx, LactError> {
        let need = amount.checked_add(fee).ok_or(LactError::Range)?;
        let available: u64 = self.unspent().map(|u| u.value).sum();
        if available < need {
            return Err(LactError::Range);
        }

        let chosen = self.select(need, fee)?;
        let sum: u64 = chosen.iter().map(|u| u.value).sum();
        let change = sum - need;

        if change > 0 && fee > 0 {
            // Three outputs: payment, change and the fee coin. The construction
            // has two slots, so this is refused instead of dropping one.
            return Err(LactError::Count);
        }

        // Payment coin, then the change coin when the spend is not exact.
        let (pay_coin, pay_opening) = Coin::create(&self.ctx, amount, rng)?;
        let pay = PayRef {
            coin: &pay_coin,
            opening: &pay_opening,
            to,
        };
        let mut change_pair = None;
        if change > 0 {
            let (c, o) = Coin::create(&self.ctx, change, rng)?;
            change_pair = Some((c, o, self.address(change_index)));
        }

        let spends: Vec<SpendRef<'_>> = chosen
            .iter()
            .map(|u| SpendRef {
                outpoint: u.outpoint,
                u: &u.coin.u,
                value: u.value,
                mask: &u.opening.mask,
                spend_pk: &u.spend_pk,
            })
            .collect();

        let mut pays = vec![pay];
        if let Some((c, o, addr)) = &change_pair {
            pays.push(PayRef {
                coin: c,
                opening: o,
                to: addr,
            });
        }

        let mut tx = LactTx::transfer(&self.ctx, &spends, &pays, fee, rng)?;

        // One key per input: a spend may draw on two subaddresses, and each
        // signs only for its own outputs. Watched subaddresses keep their key
        // cached; one outside the gap is derived once, here.
        for (index, utxo) in chosen.iter().enumerate() {
            match self.keys.iter().find(|k| k.index == utxo.subaddress) {
                Some(k) => tx.sign_input(index, &k.spend)?,
                None => {
                    let key = self.seed.spend_key_at(utxo.subaddress);
                    tx.sign_input(index, &key)?;
                }
            }
        }
        tx.verify(&self.ctx)?;
        Ok(tx)
    }

    /// Chooses coins for `need`.
    ///
    /// With no fee, the smallest sufficient coin is used, or else the cheapest
    /// pair that covers the amount — leaving change. With a fee, only an exact
    /// match fits the output limit, so that is what is searched for.
    fn select(&self, need: u64, fee: u64) -> Result<Vec<&OwnedUtxo>, LactError> {
        let mut cands: Vec<&OwnedUtxo> = self.unspent().collect();
        cands.sort_by_key(|u| (u.value, u.outpoint));

        if fee == 0 {
            if let Some(u) = cands.iter().find(|u| u.value >= need) {
                return Ok(vec![*u]);
            }
            let mut best: Option<(u64, usize, usize)> = None;
            for i in 0..cands.len() {
                for j in (i + 1)..cands.len() {
                    let Some(sum) = cands[i].value.checked_add(cands[j].value) else {
                        continue;
                    };
                    if sum >= need && best.is_none_or(|(b, _, _)| sum < b) {
                        best = Some((sum, i, j));
                    }
                }
            }
            return match best {
                Some((_, i, j)) => Ok(vec![cands[i], cands[j]]),
                None => Err(LactError::Range),
            };
        }

        // A fee needs an exact spend: payment and fee coin fill both slots.
        if let Some(u) = cands.iter().find(|u| u.value == need) {
            return Ok(vec![*u]);
        }
        for i in 0..cands.len() {
            for j in (i + 1)..cands.len() {
                if cands[i].value.checked_add(cands[j].value) == Some(need) {
                    return Ok(vec![cands[i], cands[j]]);
                }
            }
        }
        Err(LactError::Count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::lact::ledger::LactUtxoSet;
    use crate::core::lact::tx::LactKind;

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

    /// A ledger, a miner wallet, and a block: the coinbase that starts a chain.
    fn genesis(gap: u32, rng: &mut TestRng) -> (LactUtxoSet, LactWallet, LactTx) {
        let mut set = LactUtxoSet::lab();
        let ctx = set.context().clone();
        let alice = LactWallet::from_seed_with_context(ctx.clone(), [21u8; 32], gap);
        let (c, o) = Coin::create(&ctx, 500_000, rng).expect("coin");
        let tx = LactTx::coinbase(
            &ctx,
            1_000_000,
            &PayRef {
                coin: &c,
                opening: &o,
                to: &alice.address(0),
            },
            rng,
        )
        .expect("coinbase");
        set.validate_and_apply(&tx).expect("coinbase applies");
        (set, alice, tx)
    }

    /// The whole non-interactive lifecycle: mine, scan, send with change, scan
    /// again, and spend the change.
    #[test]
    fn lifecycle_mine_scan_send_and_spend() {
        let mut rng = TestRng { state: 9_001 };
        let (mut set, mut alice, coinbase) = genesis(4, &mut rng);

        // Alice mines and finds her coin without anybody telling her about it.
        let report = alice.scan_tx(&coinbase).expect("scan coinbase");
        assert_eq!(report.received, 1, "one confidential payment");
        assert_eq!(report.spent, 0);
        assert_eq!(alice.balance(), 500_000);

        // Bob is a second wallet; he has published subaddress 0.
        let ctx = set.context().clone();
        let mut bob = LactWallet::from_seed_with_context(ctx.clone(), [22u8; 32], 2);
        let bob_address = bob.address(0);
        assert!(bob_address.encode().starts_with("mwpq1"));

        // Alice pays Bob 200,000 from her 500,000 coin, taking change at 1.
        let payment = alice
            .build_transfer_with_rng(&bob_address, 200_000, 0, 1, &mut rng)
            .expect("payment");
        assert_eq!(payment.kind, LactKind::Transfer);
        assert_eq!(payment.inputs.len(), 1);
        assert_eq!(payment.outputs.len(), 2, "payment plus change");

        set.validate_and_apply(&payment).expect("ledger accepts the payment");

        // Alice rescans her own transaction: the input is now spent and the
        // change is hers.
        let report = alice.scan_tx(&payment).expect("alice rescans");
        assert_eq!(report.received, 1, "the change output");
        assert_eq!(report.spent, 1, "her own input");
        assert_eq!(alice.balance(), 300_000);

        // Bob scans the same transaction and finds his payment.
        let report = bob.scan_tx(&payment).expect("bob scans");
        assert_eq!(report.received, 1);
        assert_eq!(bob.balance(), 200_000);
        assert_eq!(bob.unspent().next().expect("his coin").subaddress, 0);

        // Bob spends it onward to Carol, whose address is encoded and decoded
        // through the text form first — the path a real user takes.
        let mut carol = LactWallet::from_seed_with_context(ctx.clone(), [23u8; 32], 1);
        let carol_text = carol.address_text(0);
        let carol_address = PqAddress::decode(&carol_text).expect("checksummed address");

        let onward = bob
            .build_transfer_with_rng(&carol_address, 200_000, 0, 0, &mut rng)
            .expect("bob spends");
        assert_eq!(onward.outputs.len(), 1, "exact spend, no change");
        set.validate_and_apply(&onward).expect("ledger accepts the spend");

        let report = carol.scan_tx(&onward).expect("carol scans");
        assert_eq!(report.received, 1);
        assert_eq!(carol.balance(), 200_000);

        // Bob's own coin is gone.
        bob.scan_tx(&onward).expect("bob rescans");
        assert_eq!(bob.balance(), 0);
        assert_eq!(alice.balance(), 300_000);
    }

    /// A fee is a public output, so it needs an exact spend; a fee with change is
    /// refused rather than silently dropped.
    #[test]
    fn fee_needs_an_exact_spend() {
        let mut rng = TestRng { state: 9_002 };
        let (mut set, mut alice, coinbase) = genesis(2, &mut rng);
        alice.scan_tx(&coinbase).expect("scan");

        let ctx = set.context().clone();
        let bob = LactWallet::from_seed_with_context(ctx, [24u8; 32], 1);

        // 500,000 == 200,000 payment + 300,000 fee: two slots, allowed.
        let exact = alice
            .build_transfer_with_rng(&bob.address(0), 200_000, 300_000, 1, &mut rng)
            .expect("exact spend with a fee");
        assert_eq!(exact.outputs.len(), 2, "payment plus the fee coin");
        assert_eq!(exact.fee, 300_000);
        set.validate_and_apply(&exact).expect("ledger accepts it");

        // The fee coin is public; the payment is not.
        let fee_record = set
            .get(&crate::core::lact::ledger::outpoints_of(&exact).expect("outpoints")[1])
            .expect("fee coin");
        assert!(fee_record.spend_pk.is_empty(), "a fee coin has no owner key");
        assert_eq!(fee_record.value, Some(300_000));
    }

    /// A fee plus change is three outputs and is refused.
    #[test]
    fn fee_with_change_is_refused() {
        let mut rng = TestRng { state: 9_003 };
        let (_, mut alice, coinbase) = genesis(2, &mut rng);
        alice.scan_tx(&coinbase).expect("scan");
        let bob = LactWallet::from_seed([25u8; 32], 1);

        assert_eq!(
            alice
                .build_transfer_with_rng(&bob.address(0), 200_000, 1_000, 1, &mut rng)
                .err(),
            Some(LactError::Count),
            "payment + change + fee would be three slots"
        );
    }

    /// Not enough money is a range error, not a shape error.
    #[test]
    fn insufficient_funds_is_rejected() {
        let mut rng = TestRng { state: 9_004 };
        let (_, mut alice, coinbase) = genesis(2, &mut rng);
        alice.scan_tx(&coinbase).expect("scan");
        let bob = LactWallet::from_seed([26u8; 32], 1);

        assert_eq!(
            alice
                .build_transfer_with_rng(&bob.address(0), 500_001, 0, 1, &mut rng)
                .err(),
            Some(LactError::Range)
        );
    }

    /// A subaddress inside the gap is scanned and spent with its own key.
    #[test]
    fn subaddresses_are_scanned_and_spent_by_index() {
        let mut rng = TestRng { state: 9_005 };
        let mut set = LactUtxoSet::lab();
        let ctx = set.context().clone();
        let alice = LactWallet::from_seed_with_context(ctx.clone(), [27u8; 32], 5);
        let bob = LactWallet::from_seed_with_context(ctx.clone(), [28u8; 32], 1);

        // Pay index 3, which is inside Alice's gap, from a coinbase to index 3.
        let (c, o) = Coin::create(&ctx, 300_000, &mut rng).expect("coin");
        let coinbase = LactTx::coinbase(
            &ctx,
            1_000_000,
            &PayRef {
                coin: &c,
                opening: &o,
                to: &alice.address(3),
            },
            &mut rng,
        )
        .expect("coinbase");
        set.validate_and_apply(&coinbase).expect("applies");

        let mut alice = alice;
        assert_eq!(alice.scan_tx(&coinbase).expect("scan").received, 1);
        assert_eq!(alice.balance(), 300_000);
        let coin = alice.unspent().next().expect("coin");
        assert_eq!(coin.subaddress, 3);

        // Spend it to Bob: the signature must be index 3's key, not index 0's.
        let spend = alice
            .build_transfer_with_rng(&bob.address(0), 300_000, 0, 0, &mut rng)
            .expect("spend from a subaddress");
        set.validate_and_apply(&spend).expect("ledger accepts the subaddress spend");
        alice.scan_tx(&spend).expect("rescan");
        assert_eq!(alice.balance(), 0);
    }

    /// Two coins are used when neither covers the amount alone, and both are
    /// signed with their own subaddress key.
    #[test]
    fn two_inputs_from_two_subaddresses_are_signed_separately() {
        let mut rng = TestRng { state: 9_006 };
        let mut set = LactUtxoSet::lab();
        let ctx = set.context().clone();
        let mut alice = LactWallet::from_seed_with_context(ctx.clone(), [29u8; 32], 4);
        let bob = LactWallet::from_seed_with_context(ctx.clone(), [30u8; 32], 1);

        for (value, index, total) in [(300_000u64, 0u32, 600_000u64), (200_000, 1, 400_000)] {
            let (c, o) = Coin::create(&ctx, value, &mut rng).expect("coin");
            let tx = LactTx::coinbase(
                &ctx,
                total,
                &PayRef {
                    coin: &c,
                    opening: &o,
                    to: &alice.address(index),
                },
                &mut rng,
            )
            .expect("coinbase");
            set.validate_and_apply(&tx).expect("applies");
            alice.scan_tx(&tx).expect("scan");
        }
        assert_eq!(alice.balance(), 500_000);

        // 450,000 needs both coins; no fee, so change is allowed.
        let tx = alice
            .build_transfer_with_rng(&bob.address(0), 450_000, 0, 2, &mut rng)
            .expect("two-input spend");
        assert_eq!(tx.inputs.len(), 2);
        assert_eq!(tx.outputs.len(), 2, "payment and change");
        set.validate_and_apply(&tx).expect("ledger accepts the two-input spend");
        alice.scan_tx(&tx).expect("rescan");
        assert_eq!(alice.balance(), 50_000, "change at index 2");
        let change = alice.unspent().next().expect("change");
        assert_eq!(change.subaddress, 2);
        assert_eq!(change.value, 50_000);
    }

    /// A wallet ignores outputs addressed to somebody else.
    #[test]
    fn scanning_ignores_foreign_outputs() {
        let mut rng = TestRng { state: 9_007 };
        let mut set = LactUtxoSet::lab();
        let ctx = set.context().clone();
        let alice = LactWallet::from_seed_with_context(ctx.clone(), [31u8; 32], 2);
        let bob = LactWallet::from_seed_with_context(ctx.clone(), [32u8; 32], 2);

        let (c, o) = Coin::create(&ctx, 250_000, &mut rng).expect("coin");
        let coinbase = LactTx::coinbase(
            &ctx,
            1_000_000,
            &PayRef {
                coin: &c,
                opening: &o,
                to: &bob.address(0),
            },
            &mut rng,
        )
        .expect("coinbase");
        set.validate_and_apply(&coinbase).expect("applies");

        let mut alice = alice;
        assert_eq!(alice.scan_tx(&coinbase).expect("scan").received, 0);
        assert_eq!(alice.balance(), 0);
    }

    /// Re-scanning is idempotent: the balance does not double.
    #[test]
    fn scanning_twice_is_idempotent() {
        let mut rng = TestRng { state: 9_008 };
        let (_, mut alice, coinbase) = genesis(2, &mut rng);
        alice.scan_tx(&coinbase).expect("first scan");
        let again = alice.scan_tx(&coinbase).expect("second scan");
        assert_eq!(again.received, 0);
        assert_eq!(alice.balance(), 500_000);
    }
}
