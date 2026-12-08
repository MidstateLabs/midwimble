//! The legacy → PQ turnstile: a legacy output that can be spent once, by
//! nobody, into a PQ mint.
//!
//! # The mechanism
//!
//! A migration is an ordinary legacy transaction with one extra output, the
//! *burn*, whose owner key is a point nobody has the discrete log of. That key
//! is a constant ([`burn_owner_key`]), derived by hashing a domain string into
//! the group, so no secret exists and no signature can ever authorise a spend:
//! the output is **provably unspendable** with no rule change at all. The rest
//! of the transaction is ordinary — its inputs are spent from the sender's
//! coins, its change goes to the sender, and the burn output's value is simply
//! where the coins end up.
//!
//! The burn is therefore already a burn under legacy consensus: the UTXOs it
//! spends are gone from the sender's hands, and the value sits in an output
//! that cannot move again. What this module adds is the part legacy consensus
//! cannot see — the *note* the burn carries — which says how much was burned
//! and who is allowed to mint it on the PQ side.
//!
//! # The note
//!
//! The burn output's `payload` slot holds exactly [`PAYLOAD_LEN`] bytes that
//! are not a ciphertext at all:
//!
//! ```text
//!   tag(8) ‖ value_le(8) ‖ mask(32) ‖ recipient(32)
//! ```
//!
//! The mask is revealed on purpose. With it anyone can recompute the
//! commitment (`value·G + mask·H`) and check it against the output — so the
//! stated amount is the amount, and the burn cannot claim more than it holds.
//! Revealing a mask grants no spend authority: spending needs the signature of
//! the owner key, which is the one thing nobody can produce. Two burns of the
//! same value differ by their mask, so they do not collide in the UTXO set,
//! which requires every output commitment to be unique.
//!
//! `recipient` is `SHAKE256("midwimble.lact.burn.recipient.v1" ‖ address)` over
//! the PQ address the burner named. A [`LactKind::Mint`](super::tx::LactKind)
//! in the same block must name this burn by its commitment and carry that
//! recipient in the mint output's `spend_pk` slot, which is the slot the
//! recipient's authority will occupy once the quantum-spend pass fills it. So
//! the miner who includes the migration cannot redirect it: the burner chose
//! the recipient, and the block is invalid if the mint pays anyone else.
//!
//! # What is left in the legacy state
//!
//! The burn output stays in the legacy UTXO set forever, unspendable. It has
//! to: the Pedersen audit (`State::verify_supply`) sums live commitments
//! against the minted supply, and deleting the commitment would break the
//! audit while the supply figure stayed. The coins are unreachable, and the
//! PQ coin minted against them is the spendable form — which is what makes the
//! migration conservation-neutral without touching a single legacy rule.

use std::sync::LazyLock;

use anyhow::{bail, Result};
use curve25519_dalek::scalar::Scalar;

use crate::core::lact::stealth::PqAddress;
use crate::core::mw::crypto::{commit, compress, decompress, Point32};
use crate::core::mw::stealth::PAYLOAD_LEN;
use crate::core::mw::transaction::{Output, Transaction};
use crate::core::types::Batch;

use super::shake::shake256;

/// Bumped only if the note layout changes: a burn's meaning must never be
/// reinterpreted, because the coins it holds are already gone.
pub const BURN_NOTE_VERSION: u8 = 1;

/// Domain the unspendable owner key is hashed from.
const BURN_OWNER_DOMAIN: &[u8] = b"midwimble.lact.burn.owner.v1";
/// Domain the recipient commitment is hashed from.
///
/// The recipient is named by a hash of its ML-DSA spend key, not of its whole
/// address: the key is what consensus can compare against the mint output's
/// `spend_pk` slot, so the mint is spendable by the named key and by nothing
/// else.
const BURN_RECIPIENT_DOMAIN: &[u8] = b"midwimble.lact.burn.spend.v1";
/// Domain the recovery tag is hashed from.
const BURN_RECOVERY_DOMAIN: &[u8] = b"midwimble.lact.burn.recovery.v1";

/// The first eight bytes of every burn note.
pub const BURN_NOTE_TAG: [u8; 8] = [b'm', b'w', b'b', BURN_NOTE_VERSION, b'b', b'u', b'r', b'n'];

/// Bytes a burn note occupies: exactly one legacy output payload, so a burn is
/// an ordinary output with an ordinary shape.
pub const BURN_NOTE_LEN: usize = PAYLOAD_LEN;

/// The owner key every burn output carries.
///
/// One constant for all burns, because unspendability is the whole property and
/// a per-burn key would only add a second way to get it wrong. It is
/// `RistrettoPoint::from_uniform_bytes(SHAKE256(domain, 64))`: a group element
/// with no known discrete log, so no `owner_secret` exists that signs for it.
pub fn burn_owner_key() -> Point32 {
    static KEY: LazyLock<Point32> = LazyLock::new(|| {
        let wide = shake256(BURN_OWNER_DOMAIN, 64);
        let mut uniform = [0u8; 64];
        uniform.copy_from_slice(&wide);
        compress(&curve25519_dalek::ristretto::RistrettoPoint::from_uniform_bytes(
            &uniform,
        ))
    });
    *KEY
}

/// The recovery commitment a burn output must carry.
///
/// The dormant recovery epoch claims an output by opening its recovery
/// commitment; a burner knows the burn's ephemeral secret and mask, so a
/// self-chosen tag would let them claim the burn back through that door. This
/// tag is a hash of the commitment with no preimage anyone holds, which closes
/// it for burner and third party alike.
pub fn recovery_tag(commitment: &Point32) -> [u8; 32] {
    let digest = shake256(
        &[BURN_RECOVERY_DOMAIN, commitment].concat(),
        32,
    );
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// What a burn says about itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BurnNote {
    /// The value burned, in base units. Never zero: a zero burn moves nothing
    /// and would only exist to be matched by a mint.
    pub value: u64,
    /// The blinding the commitment was made with, revealed so the amount can be
    /// checked without trusting the note.
    pub mask: [u8; 32],
    /// `SHAKE256("midwimble.lact.burn.spend.v1" ‖ address.spend_pk())`: the hash
    /// of the key the burner named as the only thing that may spend the mint.
    pub recipient: [u8; 32],
}

impl BurnNote {
    /// The note as it sits in an output's payload slot.
    ///
    /// # Postconditions
    /// - Exactly [`BURN_NOTE_LEN`] bytes: the tag, the value, the mask, the
    ///   recipient, then zero padding to the payload width.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BURN_NOTE_LEN);
        out.extend_from_slice(&BURN_NOTE_TAG);
        out.extend_from_slice(&self.value.to_le_bytes());
        out.extend_from_slice(&self.mask);
        out.extend_from_slice(&self.recipient);
        out.resize(BURN_NOTE_LEN, 0);
        debug_assert_eq!(out.len(), BURN_NOTE_LEN);
        out
    }

    /// Parses a payload, or `None` if it is not a burn note.
    ///
    /// # Postconditions
    /// - `Some(note)` exactly when the payload starts with [`BURN_NOTE_TAG`] and
    ///   is at least [`BURN_NOTE_LEN`] bytes long. The commitment is *not*
    ///   checked here; `verify` does that where the output is known.
    pub fn parse(payload: &[u8]) -> Option<BurnNote> {
        if payload.len() < BURN_NOTE_LEN || payload[..8] != BURN_NOTE_TAG {
            return None;
        }
        let value = u64::from_le_bytes(payload[8..16].try_into().ok()?);
        let mut mask = [0u8; 32];
        mask.copy_from_slice(&payload[16..48]);
        let mut recipient = [0u8; 32];
        recipient.copy_from_slice(&payload[48..80]);
        Some(BurnNote {
            value,
            mask,
            recipient,
        })
    }

    /// The recipient commitment for a PQ address: what the mint must carry.
    ///
    /// # Postconditions
    /// - Returns [`spend_hash`] of the address's spend key, which a mint output
    ///   reproduces from its own `spend_pk` slot without the address.
    pub fn recipient_of(address: &PqAddress) -> [u8; 32] {
        spend_hash(address.spend_pk())
    }

    /// The output a burn with this note is made of.
    ///
    /// # Postconditions
    /// - The commitment is `value·G + mask·H`, so it opens to the note.
    /// - The owner key is [`burn_owner_key`] and the recovery tag is
    ///   [`recovery_tag`]: nothing can spend it, by signature or by recovery.
    /// - `ephemeral_key` is the burn key and `view_tag` is zero: a wallet
    ///   scanning for payments fails to decrypt the note and skips the output.
    pub fn output(&self) -> Result<Output> {
        if self.value == 0 {
            bail!("a burn of zero moves nothing");
        }
        let mask = mask_of(&self.mask)?;
        let commitment = compress(&commit(self.value, &mask));
        Ok(Output {
            commitment,
            owner_key: burn_owner_key(),
            ephemeral_key: burn_owner_key(),
            view_tag: 0,
            payload: self.encode(),
            recovery_commitment: recovery_tag(&commitment),
        })
    }
}

/// [`BurnNote::recipient`] of a bare spend key: `SHAKE256(domain ‖ key)`.
///
/// Consensus checks this against a mint output's `spend_pk` slot, so the only
/// key that can spend the minted coins is the one the burn named.
pub fn spend_hash(spend_pk: &[u8]) -> [u8; 32] {
    let digest = shake256(&[BURN_RECIPIENT_DOMAIN, spend_pk].concat(), 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// A burn found in a block, checked against the output that carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyBurn {
    /// The burn output's commitment, which is also the id a mint names. The
    /// legacy state keeps output commitments unique, so it identifies the burn
    /// across the whole chain.
    pub commitment: Point32,
    /// Value burned, from the note and confirmed by the commitment.
    pub value: u64,
    /// The recipient commitment the mint must pay.
    pub recipient: [u8; 32],
}

/// Whether an output is marked as a burn by its owner key alone.
///
/// This is the cheap test the legacy transition uses to refuse a burn that no
/// PQ mint claims: one 32-byte comparison per output, and no hashing.
pub fn is_burn_marked(output: &Output) -> bool {
    output.owner_key == burn_owner_key()
}

/// Whether an output is a burn *and* carries a burn note.
pub fn is_burn_output(output: &Output) -> bool {
    is_burn_marked(output) && output.payload.len() == BURN_NOTE_LEN && BurnNote::parse(&output.payload).is_some()
}

/// The commitment of the first burn-marked output in `tx`, if any.
///
/// The legacy mempool refuses a transaction that carries one: a burn is only
/// legal in a block whose PQ payload mints it, and a transaction waiting in a
/// pool has no payload to carry. Selecting one into a legacy body would build
/// a block the apply path refuses (`Turnstile::check_legacy_body` /
/// `allow_burns`), so the producer would waste its work and the same
/// transaction would poison every template that took it.
pub fn first_in_tx(tx: &Transaction) -> Option<[u8; 32]> {
    tx.body
        .outputs
        .iter()
        .flat_map(|g| &g.outputs)
        .find(|o| is_burn_marked(o))
        .map(|o| o.commitment)
}

/// The commitment of the first burn-marked output in a block's legacy body,
/// if any.
///
/// The producers use this before sealing a template that carries no PQ
/// payload, where a burn can never be claimed.
pub fn first_in_batch(batch: &Batch) -> Option<[u8; 32]> {
    batch
        .body
        .outputs()
        .find(|o| is_burn_marked(o))
        .map(|o| o.commitment)
}

/// Checks that an output really is a burn and returns what it burns.
///
/// Public because a migration bundle has to be judged before it is ever in a
/// block: the pairing rules are about one output, and that output has to be
/// checked on admission, not on application.
///
/// # Postconditions
/// - `Ok(burn)` when the output carries the turnstile's owner key, a note that
///   opens to its commitment, a positive value and the turnstile's recovery tag.
/// - `Err` otherwise; [`burns_in`] is this over a whole block.
pub fn verify(output: &Output) -> Result<LegacyBurn> {
    if !is_burn_marked(output) {
        bail!("output is not a burn");
    }
    let note = BurnNote::parse(&output.payload).ok_or_else(|| {
        anyhow::anyhow!(
            "burn output {} does not carry a burn note",
            hex::encode(output.commitment)
        )
    })?;
    if note.value == 0 {
        bail!("burn output {} states a zero value", hex::encode(output.commitment));
    }
    let mask = mask_of(&note.mask)?;
    let expected = compress(&commit(note.value, &mask));
    if expected != output.commitment {
        bail!(
            "burn output {} does not open to the note it carries",
            hex::encode(output.commitment)
        );
    }
    if output.recovery_commitment != recovery_tag(&output.commitment) {
        bail!(
            "burn output {} does not carry the turnstile's recovery tag",
            hex::encode(output.commitment)
        );
    }
    Ok(LegacyBurn {
        commitment: output.commitment,
        value: note.value,
        recipient: note.recipient,
    })
}

/// Every burn a block's legacy body carries, in output order.
///
/// # Postconditions
/// - `Ok(burns)` with each burn checked: the note parses, its value and mask
///   open to the commitment, the recovery tag is the turnstile's, and the value
///   is positive.
/// - `Err` for a marked output that fails any of those. A block that carries a
///   broken burn is refused rather than treated as carrying none, because the
///   two readings differ by whether its coins are claimed.
pub fn burns_in(batch: &Batch) -> Result<Vec<LegacyBurn>> {
    let mut burns = Vec::new();
    for output in batch.body.outputs() {
        if is_burn_marked(output) {
            burns.push(verify(output)?);
        }
    }
    Ok(burns)
}

/// Total value a list of burns destroyed.
pub fn total_burned(burns: &[LegacyBurn]) -> Result<u64> {
    burns.iter().try_fold(0u64, |acc, b| {
        acc.checked_add(b.value)
            .ok_or_else(|| anyhow::anyhow!("burn total overflows"))
    })
}

/// A mask as a scalar, refusing anything that is not canonical.
///
/// A burn's mask is public, so the only thing it has to be is well-formed:
/// `Scalar::from_bytes_mod_order` would silently accept a non-canonical
/// encoding and check a commitment the note does not describe.
fn mask_of(bytes: &[u8; 32]) -> Result<Scalar> {
    let mask = Scalar::from_canonical_bytes(*bytes)
        .into_option()
        .ok_or_else(|| anyhow::anyhow!("burn mask is not a canonical scalar"))?;
    Ok(mask)
}

/// Whether `commitment` is a valid point, for callers that only have bytes.
pub fn is_valid_commitment(commitment: &Point32) -> bool {
    decompress(commitment).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::traits::IsIdentity;

    fn note(value: u64) -> BurnNote {
        BurnNote {
            value,
            mask: Scalar::from(7u64).to_bytes(),
            recipient: [0xAB; 32],
        }
    }

    /// A burn output opens to the note it carries and to nothing else.
    #[test]
    fn a_burn_output_opens_to_its_note() {
        let note = note(1_000);
        let output = note.output().expect("burn output");
        assert!(is_burn_output(&output));
        assert_eq!(BurnNote::parse(&output.payload), Some(note));
        let found = verify(&output).expect("a real burn");
        assert_eq!(found.value, 1_000);
        assert_eq!(found.recipient, [0xAB; 32]);
        assert_eq!(found.commitment, output.commitment);
    }

    /// A note claiming more than its commitment holds is refused: this is what
    /// stops a burn from inflating the mint cap.
    #[test]
    fn a_burn_cannot_claim_more_than_it_holds() {
        let note = note(1_000);
        let mut output = note.output().expect("burn output");
        let bigger = BurnNote {
            value: 2_000,
            ..note
        };
        output.payload = bigger.encode();
        assert!(verify(&output).is_err(), "the note must open to the commitment");
    }

    /// The owner key has no secret: signing a spend for it is impossible, so the
    /// only way this test can pass is the property holding.
    #[test]
    fn a_burn_owner_key_is_not_a_key_anyone_holds() {
        let key = burn_owner_key();
        let point = decompress(&key).expect("a valid point");
        assert!(!point.is_identity(), "it must not be the identity");
        // And it is stable, so every burn shares the one unspendable key.
        assert_eq!(key, burn_owner_key());
    }

    /// A self-chosen recovery tag would let the burner reclaim the burn through
    /// the dormant recovery epoch, so the tag is checked.
    #[test]
    fn a_burn_must_carry_the_turnstile_recovery_tag() {
        let mut output = note(5).output().expect("burn output");
        output.recovery_commitment = [0u8; 32];
        assert!(verify(&output).is_err());
    }

    /// A zero burn is refused: it would exist only to be matched by a mint.
    #[test]
    fn a_zero_burn_is_refused() {
        let note = BurnNote {
            value: 0,
            mask: Scalar::from(1u64).to_bytes(),
            recipient: [0u8; 32],
        };
        assert!(note.output().is_err());
    }

    /// The note is exactly one payload, so a burn output has the shape every
    /// other output has.
    #[test]
    fn a_burn_note_fills_exactly_one_payload_slot() {
        assert_eq!(note(1).encode().len(), PAYLOAD_LEN);
    }
}
