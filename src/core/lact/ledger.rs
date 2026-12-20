//! The UTXO ledger: what `LactTx::verify` deliberately cannot check.
//!
//! [`LactTx::verify`](crate::core::lact::tx::LactTx::verify) is self-contained by
//! design. It proves that the coins it *carries* balance, that every output's
//! range proof holds, and that each input's signature was made by the key that
//! input names — but an envelope cannot know what the chain holds, so it cannot
//! know that an input is unspent, that its commitment is the one on record, or
//! that the key it names is the key the output was paid to. Those three
//! questions are this module's whole purpose, and leaving them out of `verify`
//! was the Pass 2B caveat: an attacker who substitutes their own spend key can
//! produce a perfectly verifying envelope over somebody else's coin.
//!
//! # What a record holds
//!
//! A [`LactUtxo`] is what the consensus state must retain per output: the
//! commitment rows (`u`), the ML-DSA-65 key that may spend it, and whatever
//! metadata the node wants to keep — the value when the coin is public, and a
//! height. It is *not* the 31,568-byte [`Coin`]: the range proof was checked when
//! the output was created and never needs re-checking to spend it, which is the
//! same reason [`SpendRef`](crate::core::lact::tx::SpendRef) carries rows rather
//! than a whole coin. That keeps the set at 5,760 + 1,952 + 8 bytes per output
//! instead of 31,576.
//!
//! # Outpoints
//!
//! An output's outpoint is derived, not stored: `SHAKE256(domain ‖ txid ‖
//! index_le_u32)`, with the txid being [`LactTx::id`] — SHAKE256 over the
//! canonical bytes. Deriving it means the ledger cannot be handed a
//! self-consistent but wrong outpoint by a peer, and a wallet can recompute the
//! same identifier from a transaction alone.
//!
//! # Atomicity
//!
//! [`LactUtxoSet::validate_and_apply`] performs every check before the first
//! mutation, so a rejected transaction leaves the set bit-identical. That is
//! stated as a postcondition and pinned by `a_rejected_transaction_leaves_the_set_alone`,
//! because "we return Err" and "we did not half-apply" are different promises.
//!
//! # The coinbase case
//!
//! A coinbase input spends the *mint account*, whose commitment is
//! `H(binary(total))` — derivable from the header, therefore never stored. So its
//! outpoint is the all-zero [`COINBASE_ACCOUNT_OUTPOINT`]
//! and the existence check is skipped for exactly that one input; the header's
//! minted path proves the account instead. Any other outpoint in a coinbase is
//! refused, so a coinbase cannot be dressed up as a spend of real value.

use std::collections::{BTreeMap, BTreeSet};

use crate::core::lact::coin::{Coin, LactContext};
use crate::core::lact::ntt::Poly;
use crate::core::lact::params::{RANK, N};
use crate::core::lact::shake::shake256;
use crate::core::lact::stealth::MLDSA65_PK_BYTES;
use crate::core::lact::tx::{LactTx, COINBASE_ACCOUNT_OUTPOINT};
use crate::core::lact::LactError;

/// Domain tag for output outpoints.
const OUTPOINT_DOMAIN: &[u8] = b"midwimble.lact.outpoint.v1";

/// A spend the chain keeps although no block on it created the coin.
///
/// Consensus. Matched on the height *and* the transaction id, which is a hash of
/// every byte of the transaction, so the same bytes are refused at any other
/// height and no other transaction gains anything by naming the coin.
struct UnbackedSpend {
    /// The only height the transaction is valid at.
    height: u64,
    /// [`LactTx::id`] of the transaction.
    txid: [u8; 32],
    /// The one input that need not be in the set.
    outpoint: [u8; 32],
}

/// Block 91,495 (`dde3b195ae615107…`), transaction 1.
///
/// v2.2.1 nodes whose PQ set a sync had damaged accepted it and the chain was
/// built on. A correct set does not hold the coin, so without this a repaired
/// node would stop there. See `docs/releases/v2.2.2.md`.
const UNBACKED_SPEND: UnbackedSpend = UnbackedSpend {
    height: 91_495,
    // 5266e12050fbb452e07faf04e00a4370e5db821d215962ba680161124121e834
    txid: [
        0x52, 0x66, 0xe1, 0x20, 0x50, 0xfb, 0xb4, 0x52, 0xe0, 0x7f, 0xaf, 0x04, 0xe0, 0x0a, 0x43,
        0x70, 0xe5, 0xdb, 0x82, 0x1d, 0x21, 0x59, 0x62, 0xba, 0x68, 0x01, 0x61, 0x12, 0x41, 0x21,
        0xe8, 0x34,
    ],
    // 5af7f244eb94a94131d0b95f0dca08f1cbc2a8f21ad4becbefc3d490ec69ff24
    outpoint: [
        0x5a, 0xf7, 0xf2, 0x44, 0xeb, 0x94, 0xa9, 0x41, 0x31, 0xd0, 0xb9, 0x5f, 0x0d, 0xca, 0x08,
        0xf1, 0xcb, 0xc2, 0xa8, 0xf2, 0x1a, 0xd4, 0xbe, 0xcb, 0xef, 0xc3, 0xd4, 0x90, 0xec, 0x69,
        0xff, 0x24,
    ],
};

/// The input of `tx` that may be missing from the set in a block at `height`:
/// `None` for every transaction but [`UNBACKED_SPEND`] at its own height.
fn unbacked_input(height: u64, tx: &LactTx) -> Result<Option<[u8; 32]>, LactError> {
    if height != UNBACKED_SPEND.height || tx.id()? != UNBACKED_SPEND.txid {
        return Ok(None);
    }
    Ok(Some(UNBACKED_SPEND.outpoint))
}

/// One unspent output, as consensus state keeps it.
///
/// Exists because the two facts a spend must be checked against — the
/// commitment and the authorised key — are not in the spending transaction and
/// must survive between blocks.
#[derive(Clone, Debug)]
pub struct LactUtxo {
    /// Commitment rows (`RANK` polynomials), the coin's `u`.
    pub commitment: Vec<Poly>,
    /// The ML-DSA-65 verifying key the output was paid to. Empty for the public
    /// coins the design creates (the fee coin and a coinbase's change), which
    /// have no owner key yet.
    pub spend_pk: Vec<u8>,
    /// The amount, when the coin is public. `None` for confidential outputs,
    /// whose value nobody but the recipient can learn.
    pub value: Option<u64>,
    /// Height the output was created at, when the caller tracks it.
    pub height: Option<u32>,
}

impl LactUtxo {
    /// Builds a record from its commitment and key, with no metadata.
    ///
    /// # Postconditions
    /// - `Err(Length)` if `spend_pk` is neither empty nor an ML-DSA-65 key.
    pub fn new(commitment: Vec<Poly>, spend_pk: Vec<u8>) -> Result<LactUtxo, LactError> {
        if !spend_pk.is_empty() && spend_pk.len() != MLDSA65_PK_BYTES {
            return Err(LactError::Length);
        }
        Ok(LactUtxo {
            commitment,
            spend_pk,
            value: None,
            height: None,
        })
    }

    /// Builds a record from a coin, taking its commitment and public value.
    ///
    /// # Postconditions
    /// - `Err(Length)` as [`LactUtxo::new`].
    pub fn from_coin(coin: &Coin, spend_pk: Vec<u8>) -> Result<LactUtxo, LactError> {
        let mut utxo = LactUtxo::new(coin.u.clone(), spend_pk)?;
        utxo.value = coin.value();
        Ok(utxo)
    }

    /// The record's canonical bytes, for storage and for an undo record.
    ///
    /// Exists so a node can persist the PQ UTXO set without `core::lact`
    /// depending on a serialisation crate: the layout is fixed here and only
    /// here — the row count, each row's `N` little-endian `i64` coefficients,
    /// the key's length and bytes, then the two optional metadata fields as a
    /// tag byte plus value.
    ///
    /// # Postconditions
    /// - Deterministic and lossless: [`LactUtxo::from_bytes`] returns a record
    ///   equal to this one, coefficients included.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.commitment.len() * N * 8 + self.spend_pk.len());
        out.extend_from_slice(&(self.commitment.len() as u32).to_le_bytes());
        for row in &self.commitment {
            for coefficient in row {
                out.extend_from_slice(&coefficient.to_le_bytes());
            }
        }
        out.extend_from_slice(&(self.spend_pk.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.spend_pk);
        match self.value {
            Some(v) => {
                out.push(1);
                out.extend_from_slice(&v.to_le_bytes());
            }
            None => out.push(0),
        }
        match self.height {
            Some(h) => {
                out.push(1);
                out.extend_from_slice(&h.to_le_bytes());
            }
            None => out.push(0),
        }
        out
    }

    /// Reads what [`LactUtxo::to_bytes`] wrote.
    ///
    /// # Postconditions
    /// - `Err(Length)` for a truncated buffer, a row count above [`RANK`] or a
    ///   key length above an ML-DSA-65 key.
    /// - The coefficients are taken exactly as written; they are not
    ///   range-checked, because the record's authority is equality with what a
    ///   spend carries, not any interpretation of its own.
    pub fn from_bytes(bytes: &[u8]) -> Result<LactUtxo, LactError> {
        let mut at = 0usize;
        let rows = read_u32(bytes, &mut at)? as usize;
        if rows > RANK {
            return Err(LactError::Range);
        }
        let mut commitment = Vec::with_capacity(rows);
        for _ in 0..rows {
            let mut row = [0i64; N];
            for coefficient in row.iter_mut() {
                let raw = slice_at(bytes, &mut at, 8)?;
                let mut word = [0u8; 8];
                word.copy_from_slice(raw);
                *coefficient = i64::from_le_bytes(word);
            }
            commitment.push(row);
        }
        let key_len = read_u32(bytes, &mut at)? as usize;
        if key_len > MLDSA65_PK_BYTES {
            return Err(LactError::Range);
        }
        let spend_pk = slice_at(bytes, &mut at, key_len)?.to_vec();
        let value = match read_u8(bytes, &mut at)? {
            0 => None,
            1 => Some(u64::from_le_bytes(
                slice_at(bytes, &mut at, 8)?.try_into().expect("8 bytes"),
            )),
            _ => return Err(LactError::Range),
        };
        let height = match read_u8(bytes, &mut at)? {
            0 => None,
            1 => Some(u32::from_le_bytes(
                slice_at(bytes, &mut at, 4)?.try_into().expect("4 bytes"),
            )),
            _ => return Err(LactError::Range),
        };
        let mut utxo = LactUtxo::new(commitment, spend_pk)?;
        utxo.value = value;
        utxo.height = height;
        Ok(utxo)
    }
}

/// Reads a little-endian `u32` at `*at`, advancing it.
fn read_u32(bytes: &[u8], at: &mut usize) -> Result<u32, LactError> {
    Ok(u32::from_le_bytes(
        slice_at(bytes, at, 4)?.try_into().expect("4 bytes"),
    ))
}

/// Reads one byte at `*at`, advancing it.
fn read_u8(bytes: &[u8], at: &mut usize) -> Result<u8, LactError> {
    Ok(slice_at(bytes, at, 1)?[0])
}

/// Slices `n` bytes at `*at`, advancing it.
///
/// # Postconditions
/// - `Err(Length)` rather than a panic when the slice would run past the end.
fn slice_at<'a>(bytes: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8], LactError> {
    let end = at.checked_add(n).ok_or(LactError::Length)?;
    if end > bytes.len() {
        return Err(LactError::Length);
    }
    let slice = &bytes[*at..end];
    *at = end;
    Ok(slice)
}

/// The outpoint naming a transaction's output `index`.
///
/// # Postconditions
/// - Returns `SHAKE256(domain ‖ txid ‖ index_le_u32)`, 32 bytes; deterministic
///   and distinct for distinct `(txid, index)`.
pub fn output_outpoint(txid: &[u8; 32], index: usize) -> [u8; 32] {
    let idx = (index as u32).to_le_bytes();
    let digest = shake256(&[OUTPOINT_DOMAIN, txid, &idx].concat(), 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Every outpoint a transaction creates, in output order.
///
/// # Postconditions
/// - `Err` only when the transaction cannot be encoded, i.e. when it would be
///   refused by the decoder anyway.
pub fn outpoints_of(tx: &LactTx) -> Result<Vec<[u8; 32]>, LactError> {
    let txid = tx.id()?;
    Ok((0..tx.outputs.len())
        .map(|i| output_outpoint(&txid, i))
        .collect())
}

/// The ledger's view of the LACT+ UTXO set.
///
/// Exists so that "is this transaction valid" and "should the chain accept it"
/// have one answer each, from one place, without the envelope growing a
/// dependency on state it was written to be independent of.
///
/// `Clone` is how a block applies its PQ transactions atomically: the block
/// transition runs against a clone and commits it only if every transaction
/// (and the legacy body) succeeded.
#[derive(Clone)]
pub struct LactUtxoSet {
    ctx: LactContext,
    utxos: BTreeMap<[u8; 32], LactUtxo>,
}

impl LactUtxoSet {
    /// An empty set over `ctx`.
    pub fn new(ctx: LactContext) -> Self {
        LactUtxoSet {
            ctx,
            utxos: BTreeMap::new(),
        }
    }

    /// An empty set over the laboratory context.
    pub fn lab() -> Self {
        Self::new(LactContext::lab())
    }

    /// The context every proof in this set is checked against.
    pub fn context(&self) -> &LactContext {
        &self.ctx
    }

    /// Number of unspent outputs held.
    pub fn len(&self) -> usize {
        self.utxos.len()
    }

    /// Whether the set holds nothing.
    pub fn is_empty(&self) -> bool {
        self.utxos.is_empty()
    }

    /// Whether an outpoint is unspent.
    pub fn contains(&self, outpoint: &[u8; 32]) -> bool {
        self.utxos.contains_key(outpoint)
    }

    /// The record for an outpoint, if unspent.
    pub fn get(&self, outpoint: &[u8; 32]) -> Option<&LactUtxo> {
        self.utxos.get(outpoint)
    }

    /// Takes an outpoint out of the set, returning its record.
    ///
    /// Exists for rollback: a reorg has to put back exactly the records a
    /// block removed, and take back exactly the ones it created.
    pub fn remove(&mut self, outpoint: &[u8; 32]) -> Option<LactUtxo> {
        self.utxos.remove(outpoint)
    }

    /// Every unspent outpoint and its record, in outpoint order.
    ///
    /// Exists for persistence and for a state root over the PQ set: the order
    /// is the map's, so two sets with the same contents iterate alike.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8; 32], &LactUtxo)> {
        self.utxos.iter()
    }

    /// Inserts or replaces a record. Used for genesis and by tests; consensus
    /// creation goes through [`LactUtxoSet::validate_and_apply`].
    pub fn insert(&mut self, outpoint: [u8; 32], utxo: LactUtxo) {
        self.utxos.insert(outpoint, utxo);
    }

    /// Credits an output directly, taking the commitment from the coin.
    ///
    /// # Postconditions
    /// - `Err(Length)` if `spend_pk` is malformed; the set is then unchanged.
    pub fn credit(
        &mut self,
        outpoint: [u8; 32],
        coin: &Coin,
        spend_pk: Vec<u8>,
    ) -> Result<(), LactError> {
        let utxo = LactUtxo::from_coin(coin, spend_pk)?;
        self.utxos.insert(outpoint, utxo);
        Ok(())
    }

    /// Checks that no input is repeated, that each names an unspent output, and
    /// that its commitment and spend key are the ones on record.
    ///
    /// This is the check that closes the Pass 2B caveat. `LactTx::verify` proves
    /// a signature by the key an input *names*; without the second comparison an
    /// attacker substitutes their own key, signs over the new digest, and
    /// verifies — which is exactly what
    /// `substituted_spend_key_is_rejected` in `tx` asserts is possible from the
    /// envelope alone.
    ///
    /// # Postconditions
    /// - `Ok(())` for a coinbase whose single input is the mint account, or for
    ///   a transfer whose every input is distinct, present, and bound to the
    ///   stored commitment and key.
    /// - `Err(UnknownInput)` for an input the set does not hold — a spent coin,
    ///   a branch this node is not on, or a set that was not rewound to the
    ///   fork point.
    /// - `Err(InputMismatch)` for a repeated outpoint, a minted transaction
    ///   whose input is not the mint account, or a commitment/key that is not
    ///   the one on record. Nothing is mutated.
    pub fn check_unspent_and_bound(&self, tx: &LactTx) -> Result<(), LactError> {
        self.check_inputs(tx, None)
    }

    /// [`LactUtxoSet::check_unspent_and_bound`], with one input allowed to be
    /// missing. If the set does hold it, it is checked like any other.
    fn check_inputs(&self, tx: &LactTx, unbacked: Option<[u8; 32]>) -> Result<(), LactError> {
        let mut seen = BTreeSet::new();
        for input in &tx.inputs {
            if !seen.insert(input.outpoint) {
                // Two references to one outpoint is a double spend dressed as
                // one transaction; the proof layer cannot see it.
                return Err(LactError::InputMismatch);
            }
        }

        if tx.kind.is_minted() {
            // Both a coinbase and a mint draw on the mint account: one public
            // input, no spend key, no signature.
            return if tx.inputs.len() == 1
                && tx.inputs[0].outpoint == COINBASE_ACCOUNT_OUTPOINT
                && tx.inputs[0].spend_pk.is_empty()
            {
                Ok(())
            } else {
                Err(LactError::InputMismatch)
            };
        }

        for input in &tx.inputs {
            let Some(record) = self.utxos.get(&input.outpoint) else {
                if unbacked == Some(input.outpoint) {
                    continue;
                }
                return Err(LactError::UnknownInput);
            };
            if record.commitment != input.u {
                return Err(LactError::InputMismatch);
            }
            if record.spend_pk != input.spend_pk {
                return Err(LactError::InputMismatch);
            }
        }
        Ok(())
    }

    /// Validates a transaction against the set and, on success, applies it.
    ///
    /// For a transaction in a block, use [`LactUtxoSet::validate_and_apply_at`].
    ///
    /// # Postconditions
    /// - On `Ok(txid)` the spent outpoints are gone, every output is present
    ///   under [`output_outpoint`], and the returned id is [`LactTx::id`].
    /// - On `Err`, the set is exactly as it was: every check — duplicate inputs,
    ///   existence, commitment and key binding, and the full proof and signature
    ///   layer — runs before the first mutation.
    pub fn validate_and_apply(&mut self, tx: &LactTx) -> Result<[u8; 32], LactError> {
        self.check_unspent_and_bound(tx)?;
        tx.verify(&self.ctx)?;
        self.apply_checked(tx)
    }

    /// Validates and applies a transaction in the block at `height`.
    ///
    /// # Postconditions
    /// - As [`LactUtxoSet::validate_and_apply`], except that the one spend in
    ///   [`UNBACKED_SPEND`] is accepted at its height without its coin. Its
    ///   proofs, its signature and its other inputs are still checked.
    pub fn validate_and_apply_at(&mut self, height: u64, tx: &LactTx) -> Result<[u8; 32], LactError> {
        self.check_inputs(tx, unbacked_input(height, tx)?)?;
        tx.verify(&self.ctx)?;
        self.apply_checked(tx)
    }

    /// Applies a transaction out of a block this chain has already accepted,
    /// without verifying its proofs and signatures again.
    ///
    /// Exists for rebuilding the set from stored blocks: each was fully
    /// validated before it was committed, and the caller holds each against the
    /// committed header, so only the ledger's own rules are left to check. They
    /// are what notices a replay that has lost a block.
    ///
    /// # Postconditions
    /// - As [`LactUtxoSet::validate_and_apply_at`], except that the proof and
    ///   signature layer is not run. Never use it on a block from a peer.
    pub fn apply_committed(&mut self, height: u64, tx: &LactTx) -> Result<[u8; 32], LactError> {
        self.check_inputs(tx, unbacked_input(height, tx)?)?;
        self.apply_checked(tx)
    }

    /// The mutation behind both, for a transaction that has passed every check.
    fn apply_checked(&mut self, tx: &LactTx) -> Result<[u8; 32], LactError> {
        // Past this point every check has passed, so the mutation cannot fail
        // and there is no partial state to roll back.
        let txid = tx.id()?;
        let mut created = Vec::with_capacity(tx.outputs.len());
        for (index, out) in tx.outputs.iter().enumerate() {
            created.push((
                output_outpoint(&txid, index),
                LactUtxo::from_coin(&out.coin, out.spend_pk.clone())?,
            ));
        }

        for input in &tx.inputs {
            if input.outpoint != COINBASE_ACCOUNT_OUTPOINT {
                self.utxos.remove(&input.outpoint);
            }
        }
        for (outpoint, utxo) in created {
            self.utxos.insert(outpoint, utxo);
        }
        Ok(txid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::lact::coin::Opening;
    use crate::core::lact::stealth::{MasterSeed, PqAddress, SpendKey};
    use crate::core::lact::tx::{LactTx, PayRef, SpendRef};
    use crate::core::lact::RngCore;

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

    /// A wallet's address and spend key, from one seed.
    fn wallet(tag: u8) -> (PqAddress, SpendKey) {
        let seed = MasterSeed::from_bytes([tag; 32]);
        (seed.address(), seed.spend_key())
    }

    /// A coin and its opening.
    fn coin(ctx: &LactContext, value: u64, rng: &mut TestRng) -> (Coin, Opening) {
        Coin::create(ctx, value, rng).expect("coin")
    }

    /// A coinbase over `pays` and the set it applies to.
    fn mine(
        set: &mut LactUtxoSet,
        pay: &PqAddress,
        total: u64,
        rng: &mut TestRng,
    ) -> (LactTx, [u8; 32]) {
        let ctx = set.context().clone();
        let (c, o) = coin(&ctx, total / 2, rng);
        let tx = LactTx::coinbase(&ctx, total, &PayRef { coin: &c, opening: &o, to: pay }, rng)
            .expect("coinbase");
        let id = set.validate_and_apply(&tx).expect("coinbase applies");
        (tx, id)
    }

    /// A transfer spending `from`'s utxo and paying `to`.
    fn pay_from(
        set: &LactUtxoSet,
        outpoint: [u8; 32],
        held: &Coin,
        opening: &Opening,
        owner: &SpendKey,
        to: &PqAddress,
        amount: u64,
        rng: &mut TestRng,
    ) -> LactTx {
        let ctx = set.context().clone();
        let (c, o) = coin(&ctx, amount, rng);
        let mut tx = LactTx::transfer(
            &ctx,
            &[SpendRef {
                outpoint,
                u: &held.u,
                value: opening.value,
                mask: &opening.mask,
                spend_pk: &owner.verifying_key(),
            }],
            &[PayRef { coin: &c, opening: &o, to }],
            0,
            rng,
        )
        .expect("transfer");
        tx.sign(owner).expect("sign");
        tx
    }

    /// A coinbase creates two outputs, spends the derived mint account, and the
    /// set then knows the confidential payment and the public change.
    #[test]
    fn coinbase_applies_and_creates_two_records() {
        let mut set = LactUtxoSet::lab();
        let mut rng = TestRng { state: 501 };
        let (miner, _) = wallet(1);
        let (tx, txid) = mine(&mut set, &miner, 1_000_000, &mut rng);

        assert_eq!(set.len(), 2);
        let o0 = output_outpoint(&txid, 0);
        let o1 = output_outpoint(&txid, 1);
        assert_eq!(&tx.inputs[0].outpoint, &COINBASE_ACCOUNT_OUTPOINT);
        assert!(set.contains(&o0) && set.contains(&o1));

        let confidential = set.get(&o0).expect("payment");
        assert_eq!(confidential.spend_pk, miner.spend_pk());
        assert_eq!(confidential.value, None, "a confidential coin hides its value");

        let change = set.get(&o1).expect("public change");
        assert!(change.spend_pk.is_empty(), "public coins carry no owner key");
        assert_eq!(change.value, Some(500_000));

        assert_eq!(outpoints_of(&tx).expect("outpoints"), vec![o0, o1]);
    }

    /// A coinbase cannot name a real outpoint as its input.
    #[test]
    fn coinbase_cannot_spend_a_utxo() {
        let mut set = LactUtxoSet::lab();
        let mut rng = TestRng { state: 502 };
        let (miner, _) = wallet(1);
        let ctx = set.context().clone();
        let (c, o) = coin(&ctx, 250_000, &mut rng);
        let mut tx = LactTx::coinbase(
            &ctx,
            1_000_000,
            &PayRef { coin: &c, opening: &o, to: &miner },
            &mut rng,
        )
        .expect("coinbase");
        tx.inputs[0].outpoint = [7u8; 32];
        assert_eq!(
            set.validate_and_apply(&tx).err(),
            Some(LactError::InputMismatch)
        );
        assert!(set.is_empty());
    }

    /// Two inputs naming one outpoint are refused before any proof work.
    #[test]
    fn duplicate_input_in_one_transaction_is_rejected() {
        let mut set = LactUtxoSet::lab();
        let mut rng = TestRng { state: 503 };
        let (_, alice_key) = wallet(2);
        let (bob, _) = wallet(3);
        let ctx = set.context().clone();
        let (c, o) = coin(&ctx, 400_000, &mut rng);
        let outpoint = output_outpoint(&[9u8; 32], 0);
        set.credit(outpoint, &c, alice_key.verifying_key().to_vec())
            .expect("credit");

        let mut tx = pay_from(&set, outpoint, &c, &o, &alice_key, &bob, 400_000, &mut rng);
        assert!(set.check_unspent_and_bound(&tx).is_ok(), "baseline is well formed");

        // Duplicate the input in place. The proof layer is sound over a doubled
        // commitment — that is the Pass 2A finding — so only the ledger's
        // outpoint check can refuse this.
        let duplicate = crate::core::lact::tx::LactInput {
            outpoint,
            u: tx.inputs[0].u.clone(),
            spend_pk: tx.inputs[0].spend_pk.clone(),
            spend_sig: Vec::new(),
        };
        tx.inputs.push(duplicate);
        assert_eq!(
            set.check_unspent_and_bound(&tx).err(),
            Some(LactError::InputMismatch),
            "two inputs on one outpoint must not reach the proof layer"
        );
        assert_eq!(set.validate_and_apply(&tx).err(), Some(LactError::InputMismatch));
        assert!(set.contains(&outpoint), "the coin is still unspent");
    }

    /// A key that is not the one the output was paid to is refused, even when
    /// its signature over the transaction is valid.
    #[test]
    fn substituted_spend_key_is_rejected_by_the_ledger() {
        let mut set = LactUtxoSet::lab();
        let mut rng = TestRng { state: 504 };
        let (alice, _) = wallet(4);
        let (_, mallory_key) = wallet(5);
        let (bob, _) = wallet(6);
        let (_, txid) = mine(&mut set, &alice, 1_000_000, &mut rng);

        // Mallory knows the commitment (it is public) and builds a transfer that
        // spends Alice's coin with her own key, signing over the new digest.
        let ctx = set.context().clone();
        let (c, o) = coin(&ctx, 400_000, &mut rng);
        let mut tx = LactTx::transfer(
            &ctx,
            &[SpendRef {
                outpoint: output_outpoint(&txid, 0),
                u: &c.u,
                value: 400_000,
                mask: &o.mask,
                spend_pk: &mallory_key.verifying_key(),
            }],
            &[PayRef { coin: &c, opening: &o, to: &bob }],
            0,
            &mut rng,
        )
        .expect("transfer over a stolen commitment");
        tx.sign(&mallory_key).expect("mallory signs");

        // The envelope cannot tell: that is the point of the ledger check.
        tx.verify(&ctx).expect("envelope alone accepts the substitution");
        assert_eq!(
            set.check_unspent_and_bound(&tx).err(),
            Some(LactError::InputMismatch)
        );
        assert_eq!(set.validate_and_apply(&tx).err(), Some(LactError::InputMismatch));
    }

    /// A commitment that is not the one on record is refused.
    #[test]
    fn substituted_commitment_is_rejected_by_the_ledger() {
        let mut set = LactUtxoSet::lab();
        let mut rng = TestRng { state: 505 };
        let (alice, alice_key) = wallet(7);
        let (bob, _) = wallet(8);
        let (_, txid) = mine(&mut set, &alice, 1_000_000, &mut rng);

        let ctx = set.context().clone();
        let (real, ro) = coin(&ctx, 400_000, &mut rng);
        let (fake, fo) = coin(&ctx, 400_000, &mut rng);
        let mut tx = LactTx::transfer(
            &ctx,
            &[SpendRef {
                outpoint: output_outpoint(&txid, 0),
                u: &fake.u,
                value: fo.value,
                mask: &fo.mask,
                spend_pk: &alice_key.verifying_key(),
            }],
            &[PayRef { coin: &real, opening: &ro, to: &bob }],
            0,
            &mut rng,
        )
        .expect("transfer");
        tx.sign(&alice_key).expect("sign");

        assert_eq!(
            set.check_unspent_and_bound(&tx).err(),
            Some(LactError::InputMismatch)
        );
        assert_eq!(set.validate_and_apply(&tx).err(), Some(LactError::InputMismatch));
    }

    /// Transaction 1 of block 91,495, byte for byte.
    fn unbacked_tx() -> LactTx {
        LactTx::from_bytes(include_bytes!("testdata/block_91495_tx1.bin")).expect("decodes")
    }

    /// A set holding every coin the transaction spends but the unbacked one.
    fn set_without_the_coin(tx: &LactTx) -> LactUtxoSet {
        let mut set = LactUtxoSet::new(LactContext::network());
        for input in tx.inputs.iter().filter(|i| i.outpoint != UNBACKED_SPEND.outpoint) {
            let record = LactUtxo::new(input.u.clone(), input.spend_pk.clone()).expect("record");
            set.insert(input.outpoint, record);
        }
        set
    }

    /// The real transaction applies at 91,495, proofs and all, and a rebuild
    /// from stored blocks agrees.
    #[test]
    fn the_unbacked_spend_applies_at_its_height() {
        let tx = unbacked_tx();
        assert_eq!(tx.id().expect("id"), UNBACKED_SPEND.txid);
        assert!(tx.inputs.iter().any(|i| i.outpoint == UNBACKED_SPEND.outpoint));

        let mut validated = set_without_the_coin(&tx);
        let mut rebuilt = validated.clone();
        validated.validate_and_apply_at(91_495, &tx).expect("validates");
        rebuilt.apply_committed(91_495, &tx).expect("replays");
        for set in [&validated, &rebuilt] {
            let held: Vec<_> = set.iter().map(|(o, _)| *o).collect();
            let mut made = outpoints_of(&tx).expect("outpoints");
            made.sort();
            assert_eq!(held, made, "its inputs are gone and its outputs are there");
        }

        // A set that still has the coin ends up the same.
        let mut damaged = set_without_the_coin(&tx);
        let input = tx.inputs.iter().find(|i| i.outpoint == UNBACKED_SPEND.outpoint).expect("input");
        damaged.insert(
            input.outpoint,
            LactUtxo::new(input.u.clone(), input.spend_pk.clone()).expect("record"),
        );
        damaged.validate_and_apply_at(91_495, &tx).expect("validates");
        assert!(damaged.iter().map(|(o, _)| o).eq(validated.iter().map(|(o, _)| o)));
    }

    /// The same bytes are refused at every other height and outside a block, so
    /// the coin cannot be spent a second time.
    #[test]
    fn the_unbacked_spend_is_refused_anywhere_else() {
        let tx = unbacked_tx();
        let mut set = set_without_the_coin(&tx);
        let before = set.len();
        for height in [0, 91_494, 91_496, u64::MAX] {
            assert_eq!(set.validate_and_apply_at(height, &tx).err(), Some(LactError::UnknownInput));
            assert_eq!(set.apply_committed(height, &tx).err(), Some(LactError::UnknownInput));
        }
        assert_eq!(set.validate_and_apply(&tx).err(), Some(LactError::UnknownInput));
        assert_eq!(set.check_unspent_and_bound(&tx).err(), Some(LactError::UnknownInput));
        assert_eq!(set.len(), before);
    }

    /// Nothing but that transaction gains: not a changed copy of it at the same
    /// height, not its other inputs, and not a coin on record that differs.
    #[test]
    fn the_exception_covers_one_transaction_and_one_input() {
        let tx = unbacked_tx();
        let base = set_without_the_coin(&tx);

        let mut changed = tx.clone();
        changed.fee += 1;
        assert_eq!(
            base.clone().validate_and_apply_at(91_495, &changed).err(),
            Some(LactError::UnknownInput)
        );

        for input in tx.inputs.iter().filter(|i| i.outpoint != UNBACKED_SPEND.outpoint) {
            let mut set = base.clone();
            set.remove(&input.outpoint);
            assert_eq!(
                set.validate_and_apply_at(91_495, &tx).err(),
                Some(LactError::UnknownInput)
            );
        }

        let mut set = base.clone();
        let input = tx.inputs.iter().find(|i| i.outpoint == UNBACKED_SPEND.outpoint).expect("input");
        set.insert(input.outpoint, LactUtxo::new(input.u.clone(), Vec::new()).expect("record"));
        assert_eq!(
            set.validate_and_apply_at(91_495, &tx).err(),
            Some(LactError::InputMismatch)
        );
    }

    /// Undoing the block does not bring back a coin the set never held.
    #[cfg(feature = "node")]
    #[test]
    fn undoing_the_unbacked_spend_restores_the_set_before_it() {
        let tx = unbacked_tx();
        let before = set_without_the_coin(&tx);
        let undo = crate::storage::LactUndo::record(&before, std::slice::from_ref(&tx)).expect("undo");
        let mut set = before.clone();
        set.validate_and_apply_at(91_495, &tx).expect("applies");
        undo.rollback(&mut set).expect("rolls back");
        assert!(set.iter().map(|(o, _)| o).eq(before.iter().map(|(o, _)| o)));
        assert!(!set.contains(&UNBACKED_SPEND.outpoint));
    }

    /// An unknown outpoint is refused.
    #[test]
    fn unknown_outpoint_is_rejected() {
        let mut set = LactUtxoSet::lab();
        let mut rng = TestRng { state: 506 };
        let (_, alice_key) = wallet(9);
        let (bob, _) = wallet(10);
        let ctx = set.context().clone();
        let (c, o) = coin(&ctx, 400_000, &mut rng);
        let mut tx = LactTx::transfer(
            &ctx,
            &[SpendRef {
                outpoint: [42u8; 32],
                u: &c.u,
                value: 400_000,
                mask: &o.mask,
                spend_pk: &alice_key.verifying_key(),
            }],
            &[PayRef { coin: &c, opening: &o, to: &bob }],
            0,
            &mut rng,
        )
        .expect("transfer");
        tx.sign(&alice_key).expect("sign");
        assert_eq!(set.validate_and_apply(&tx).err(), Some(LactError::UnknownInput));
    }

    /// A coin can be spent once and only once.
    #[test]
    fn double_spend_is_rejected() {
        let mut set = LactUtxoSet::lab();
        let mut rng = TestRng { state: 507 };
        let (alice, alice_key) = wallet(11);
        let (bob, _) = wallet(12);
        let (carol, _) = wallet(13);
        let (_, txid) = mine(&mut set, &alice, 1_000_000, &mut rng);
        let outpoint = output_outpoint(&txid, 0);
        let ctx = set.context().clone();

        // Alice's coin exists in the set but her wallet does not know its
        // opening here; reuse a self-created coin's rows would break the header,
        // so the test spends a coin the set can actually validate.
        let (c, o) = coin(&ctx, 400_000, &mut rng);
        set.credit(outpoint, &c, alice_key.verifying_key().to_vec())
            .expect("credit");

        let first = pay_from(&set, outpoint, &c, &o, &alice_key, &bob, 400_000, &mut rng);
        set.validate_and_apply(&first).expect("first spend applies");
        assert!(!set.contains(&outpoint));

        // The same coin, a second time, from a different transaction.
        let second = pay_from(&set, outpoint, &c, &o, &alice_key, &carol, 400_000, &mut rng);
        assert_eq!(
            set.validate_and_apply(&second).err(),
            Some(LactError::UnknownInput),
            "the outpoint is gone"
        );
    }

    /// A rejection does not leave the set half-applied.
    #[test]
    fn a_rejected_transaction_leaves_the_set_alone() {
        let mut set = LactUtxoSet::lab();
        let mut rng = TestRng { state: 508 };
        let (alice, alice_key) = wallet(14);
        let (bob, _) = wallet(15);
        let ctx = set.context().clone();
        let (c, o) = coin(&ctx, 400_000, &mut rng);
        let outpoint = output_outpoint(&[3u8; 32], 0);
        set.credit(outpoint, &c, alice_key.verifying_key().to_vec())
            .expect("credit");
        let (_, txid) = mine(&mut set, &alice, 1_000_000, &mut rng);

        let before_len = set.len();
        let before: Vec<([u8; 32], Vec<Poly>)> = (0..2)
            .map(|i| {
                let o = output_outpoint(&txid, i);
                (o, set.get(&o).expect("record").commitment.clone())
            })
            .collect();

        // Every binding check passes here; the transaction fails only at the
        // signature layer, which is the latest possible failure point.
        let tx = {
            let (pay, po) = coin(&ctx, 400_000, &mut rng);
            LactTx::transfer(
                &ctx,
                &[SpendRef {
                    outpoint,
                    u: &c.u,
                    value: 400_000,
                    mask: &o.mask,
                    spend_pk: &alice_key.verifying_key(),
                }],
                &[PayRef {
                    coin: &pay,
                    opening: &po,
                    to: &bob,
                }],
                0,
                &mut rng,
            )
            .expect("transfer")
        };
        set.check_unspent_and_bound(&tx).expect("bindings are fine");
        assert_eq!(set.validate_and_apply(&tx).err(), Some(LactError::InvalidProof));

        assert_eq!(set.len(), before_len, "no output was created");
        assert!(set.contains(&outpoint), "no input was removed");
        for (o, commitment) in before {
            assert!(set.contains(&o));
            assert_eq!(set.get(&o).expect("record").commitment, commitment);
        }
    }
}
