//! Migration bundles: a legacy burn and the PQ mint that receives it, held and
//! selected as one indivisible thing.
//!
//! # Why a bundle rather than two transactions
//!
//! The turnstile's two halves are only valid together. A burn alone destroys
//! value; a mint alone is refused by [`validate_lact_contents_with_burns`], because
//! it names a burn the block does not carry. So between "a wallet built the pair"
//! and "a block carries the pair" there has to be something that cannot lose one
//! half — and a pool keyed by one transaction would lose it the first time a
//! miner selected the mint without the burn, or a reorg kept one and dropped the
//! other.
//!
//! [`MigrationBundle`] is that thing: the legacy transaction and the PQ mint,
//! judged together on admission and selected together for a block. Nothing in
//! this module applies either half; the block does that, through
//! [`apply_lact_batch`](super::super::state::apply_lact_batch), where the same
//! pairing rules are enforced again from the block itself.
//!
//! # What admission checks
//!
//! Cheap, stateless, or state-that-cannot-change-under-us:
//!
//! - the mint is a [`LactKind::Mint`](super::tx::LactKind) with a ticket;
//! - the burn transaction has exactly one output, and it is a burn whose note
//!   opens to its own commitment;
//! - the ticket names that commitment, that recipient and that value, and the
//!   mint's output carries the key the recipient commitment hashes;
//! - the phase allows it, the velocity cap allows it, and the legacy pool has
//!   that much left;
//! - every input is a live, spendable legacy output owned by the key the input
//!   carries.
//!
//! Everything expensive — proofs, signatures, the legacy transition — is left to
//! the block, where it happens once.
//!
//! [`validate_lact_contents_with_burns`]: super::super::state::validate_lact_contents_with_burns

use std::collections::BTreeMap;

use anyhow::{anyhow, bail, Result};

use super::burn::{self, BurnNote};
use super::tx::{LactKind, LactTx};
use crate::core::mw::transaction::{Output, Transaction};
use crate::core::turnstile::Turnstile;
use crate::core::types::{State, COINBASE_MATURITY};

/// Most bundles a pool will hold.
///
/// A migration is a wallet action, not a traffic pattern: a pool this size is
/// hundreds of users migrating, and the bound is what keeps one peer from filling
/// memory with bundles that are individually valid and collectively useless.
pub const MAX_MIGRATIONS: usize = 256;

/// The most migrations one block may carry.
///
/// One. Every burn output carries the turnstile's single unspendable owner key
/// ([`burn::burn_owner_key`]), and a transaction body may not hold two outputs
/// with the same owner key (`Transaction::check_structure`), so a body with two
/// burns is refused by the legacy body rules themselves. Selecting in burn
/// order keeps two nodes choosing the same one from the same pool.
pub const MAX_MIGRATIONS_PER_BLOCK: usize = 1;

/// A burn and its mint, as one object.
///
/// Both halves are kept exactly as the wallet built them: the burn is a legacy
/// transaction whose only output is the burn, and the mint is the PQ transaction
/// that names it. Neither is modified here.
#[derive(Clone, Debug)]
pub struct MigrationBundle {
    pub burn: Transaction,
    pub mint: LactTx,
}

impl MigrationBundle {
    /// The burn output, if the transaction has exactly one.
    fn burn_output(&self) -> Result<&Output> {
        let mut outputs = self.burn.body.outputs.iter().flat_map(|g| &g.outputs);
        let (Some(first), None) = (outputs.next(), outputs.next()) else {
            bail!("a migration burns exactly one output");
        };
        Ok(first)
    }

    /// The commitment of the burn this bundle moves, which names it everywhere.
    pub fn burn_commitment(&self) -> Result<[u8; 32]> {
        Ok(self.burn_output()?.commitment)
    }

    /// The value being migrated.
    pub fn value(&self) -> Result<u64> {
        Ok(burn::verify(self.burn_output()?)?.value)
    }

    /// The PQ transaction's id, which is what a wallet tracks as pending.
    pub fn mint_id(&self) -> Result<[u8; 32]> {
        self.mint.id().map_err(|e| anyhow!("mint id: {e}"))
    }

    /// The pair as one message body: `u32 len ‖ bincode(burn) ‖ mint bytes`.
    ///
    /// The legacy half uses the encoding `Batch` already uses for a body, and the
    /// PQ half its own canonical form, so a bundle on the wire is the two things
    /// a block will hold, byte for byte — nothing is re-derived on the way.
    ///
    /// # Postconditions
    /// - `Ok(bytes)` that [`MigrationBundle::from_bytes`] reads back to the same
    ///   pair.
    /// - `Err` if the mint cannot be encoded (it could not be applied either).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let burn = bincode::serialize(&self.burn).map_err(|e| anyhow!("burn: {e}"))?;
        let mint = self.mint.to_bytes().map_err(|e| anyhow!("mint: {e}"))?;
        let mut out = Vec::with_capacity(4 + burn.len() + mint.len());
        out.extend_from_slice(&(burn.len() as u32).to_le_bytes());
        out.extend_from_slice(&burn);
        out.extend_from_slice(&mint);
        Ok(out)
    }

    /// Parses [`MigrationBundle::to_bytes`].
    ///
    /// # Postconditions
    /// - `Ok(bundle)` from the exact bytes `to_bytes` wrote; nothing else is
    ///   accepted, and a truncated or padded body is an error rather than a
    ///   half-read pair.
    pub fn from_bytes(bytes: &[u8]) -> Result<MigrationBundle> {
        if bytes.len() < 4 {
            bail!("a migration bundle needs at least its length prefix");
        }
        let len = u32::from_le_bytes(bytes[..4].try_into().expect("checked")) as usize;
        if bytes.len() < 4 + len || len == 0 {
            bail!("a migration bundle's burn length does not fit its body");
        }
        let burn: Transaction =
            bincode::deserialize(&bytes[4..4 + len]).map_err(|e| anyhow!("burn: {e}"))?;
        let mint = LactTx::from_bytes(&bytes[4 + len..]).map_err(|e| anyhow!("mint: {e}"))?;
        Ok(MigrationBundle { burn, mint })
    }
}

/// Checks a bundle against the chain it wants to land on.
///
/// # Postconditions
/// - `Ok(())` only for a pair whose halves genuinely name each other, whose phase
///   and caps allow it at `state.height`, and whose legacy inputs are live and
///   spendable by the keys they carry.
/// - `Err` otherwise, with the reason. Nothing is mutated.
pub fn check_bundle(bundle: &MigrationBundle, state: &State, turns: &Turnstile) -> Result<()> {
    let height = state.height;
    if bundle.mint.kind != LactKind::Mint {
        bail!("a migration bundle's PQ half must be a mint, not a {:?}", bundle.mint.kind);
    }
    let ticket = bundle
        .mint
        .mint_ticket()
        .ok_or_else(|| anyhow!("a migration's mint must name its burn"))?;

    // The legacy half: one output, and it is a burn that opens to its note.
    let output = bundle.burn_output()?;
    if !burn::is_burn_marked(output) {
        bail!("a migration's legacy half must burn: its only output is not a burn output");
    }
    let checked = burn::verify(output)?;
    if checked.commitment != ticket.burn {
        bail!(
            "the mint names burn {}, but the transaction burns {}",
            hex::encode(ticket.burn),
            hex::encode(checked.commitment)
        );
    }
    if ticket.recipient != checked.recipient {
        bail!(
            "the mint pays {}, but the burn it names pays {}",
            hex::encode(ticket.recipient),
            hex::encode(checked.recipient)
        );
    }

    // The value: the mint must be exactly what the burn is worth, with nothing
    // kept back, and the key it pays must be the one the burn named.
    if bundle.mint.header.v_in != checked.value || bundle.mint.header.v_out != checked.value {
        bail!(
            "the mint moves {} of a burn worth {}",
            bundle.mint.header.v_in,
            checked.value
        );
    }
    let spend_pk = bundle
        .mint
        .outputs
        .first()
        .map(|o| o.spend_pk.as_slice())
        .unwrap_or_default();
    if burn::spend_hash(spend_pk) != checked.recipient {
        bail!(
            "the mint's output carries a key that is not the recipient of burn {}",
            hex::encode(checked.commitment)
        );
    }

    // The phase and the two caps.
    turns.check_burn_limits(height, checked.value, state.legacy_pool_remaining)?;
    if turns.exits_only(height) {
        // Exit-only means no change can come back as a legacy output, so the burn
        // takes the whole input total — and a fee would be value nobody can claim,
        // since the coinbase is the PQ one from `H_PQ` on.
        for kernel in &bundle.burn.body.kernels {
            if kernel.fee != 0 {
                bail!(
                    "a migration at {height} charges a legacy fee of {}; it cannot be claimed",
                    kernel.fee
                );
            }
        }
    }

    // The legacy coins it spends: live, owned by the key the input carries, and
    // mature where they were a reward.
    if bundle.burn.body.inputs.is_empty() {
        bail!("a migration spends no legacy coins");
    }
    for input in &bundle.burn.body.inputs {
        let entry = state.utxos.get(&input.commitment).ok_or_else(|| {
            anyhow!(
                "migration input {} is not a live legacy output",
                hex::encode(input.commitment)
            )
        })?;
        if entry.owner_key != input.owner_key {
            bail!(
                "migration input {} carries the wrong owner key",
                hex::encode(input.commitment)
            );
        }
        if entry.coinbase && height < entry.height.saturating_add(COINBASE_MATURITY) {
            bail!(
                "migration input {} is a reward from height {}, immature at {height}",
                hex::encode(input.commitment),
                entry.height
            );
        }
    }
    Ok(())
}

/// Bundles waiting for a block, keyed by the burn they carry.
///
/// Keyed by burn rather than by mint id so that "is this burn already queued?"
/// is one lookup: a wallet that submits the same migration twice gets the same
/// answer, and two wallets cannot queue two mints against one burn.
#[derive(Debug, Default)]
pub struct MigrationPool {
    bundles: BTreeMap<[u8; 32], MigrationBundle>,
    max: usize,
}

impl MigrationPool {
    pub fn new() -> Self {
        MigrationPool {
            bundles: BTreeMap::new(),
            max: MAX_MIGRATIONS,
        }
    }

    pub fn with_limits(max: usize) -> Self {
        MigrationPool {
            bundles: BTreeMap::new(),
            max,
        }
    }

    pub fn len(&self) -> usize {
        self.bundles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bundles.is_empty()
    }

    /// Total value waiting to be migrated.
    pub fn value(&self) -> u64 {
        self.bundles
            .values()
            .filter_map(|b| b.value().ok())
            .fold(0u64, |a, v| a.saturating_add(v))
    }

    pub fn iterate(&self) -> impl Iterator<Item = &MigrationBundle> {
        self.bundles.values()
    }

    /// Queues `bundle` after checking it, and returns the burn it moves.
    ///
    /// # Postconditions
    /// - On `Ok(burn)` the pool holds the bundle under that burn.
    /// - On `Err` the pool is exactly as it was: the check runs first, and a full
    ///   pool refuses rather than evicting someone else's migration.
    pub fn insert(&mut self, bundle: MigrationBundle, state: &State, turns: &Turnstile) -> Result<[u8; 32]> {
        check_bundle(&bundle, state, turns)?;
        let burn = bundle.burn_commitment()?;
        if self.bundles.contains_key(&burn) {
            bail!("burn {} is already queued", hex::encode(burn));
        }
        if self.bundles.len() >= self.max {
            bail!("the migration pool is full ({} bundles)", self.bundles.len());
        }
        self.bundles.insert(burn, bundle);
        Ok(burn)
    }

    /// Drops the bundles whose burns a block has now carried, and returns how
    /// many went.
    ///
    /// # Postconditions
    /// - Bundles whose burn is in `burns` are gone; the rest are untouched.
    pub fn remove_confirmed(&mut self, burns: &[[u8; 32]]) -> usize {
        let before = self.bundles.len();
        for burn in burns {
            self.bundles.remove(burn);
        }
        before - self.bundles.len()
    }

    /// Drops bundles that no longer pass their checks — a coin they spend was
    /// spent elsewhere, or the pool moved past them — and returns how many went.
    ///
    /// # Postconditions
    /// - Every bundle left in the pool passes [`check_bundle`] at `state`.
    pub fn retain_valid(&mut self, state: &State, turns: &Turnstile) -> usize {
        let before = self.bundles.len();
        let stale: Vec<[u8; 32]> = self
            .bundles
            .iter()
            .filter(|(_, b)| check_bundle(b, state, turns).is_err())
            .map(|(burn, _)| *burn)
            .collect();
        for burn in stale {
            self.bundles.remove(&burn);
        }
        before - self.bundles.len()
    }

    /// The bundles a block may carry, in the order they will be placed.
    ///
    /// # Postconditions
    /// - Returns bundles whose total value is at most `budget` (the velocity cap)
    ///   and at most `pool_remaining`, in burn order so two nodes select the same
    ///   set from the same pool.
    /// - Never returns half a bundle, and never more than
    ///   [`MAX_MIGRATIONS_PER_BLOCK`]: two burns in one body share the turnstile's
    ///   owner key and would be refused.
    pub fn select_for_block(&self, budget: u64, pool_remaining: u64) -> Vec<&MigrationBundle> {
        let cap = budget.min(pool_remaining);
        let mut total = 0u64;
        let mut out = Vec::new();
        for bundle in self.bundles.values() {
            if out.len() >= MAX_MIGRATIONS_PER_BLOCK {
                break;
            }
            let Ok(value) = bundle.value() else { continue };
            let next = total.saturating_add(value);
            if next > cap {
                continue;
            }
            total = next;
            out.push(bundle);
        }
        out
    }
}

/// The note a bundle's burn carries, for callers that want it without an output.
pub fn note_of(bundle: &MigrationBundle) -> Result<BurnNote> {
    let output = bundle.burn_output()?;
    BurnNote::parse(&output.payload).ok_or_else(|| anyhow!("the burn output carries no note"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::lact::burn::BurnNote;
    use crate::core::lact::coin::{Coin, LactContext};
    use crate::core::lact::stealth::{MasterSeed, PqAddress};
    use crate::core::lact::tx::{MintTicket, PayRef};
    use crate::core::lact::RngCore;
    use crate::core::mw::builder::{build_transaction_with_burn, Spendable};
    use crate::core::mw::crypto::{commit, compress, random_scalar};
    use crate::core::mw::stealth::PAYLOAD_LEN;
    use crate::core::mw::transaction::Output;
    use crate::core::turnstile::Turnstile;
    use crate::core::types::{utxo_leaf, UtxoEntry};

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

    fn alt() -> PqAddress {
        MasterSeed::from_bytes([9u8; 32]).address()
    }

    /// A funded state with one legacy coin, and the opening that spends it.
    fn fixture(value: u64) -> (State, Spendable, PqAddress) {
        let mut state = State::genesis();
        let blinding = random_scalar();
        let owner_secret = random_scalar();
        let commitment = compress(&commit(value, &blinding));
        let owner_key = compress(&curve25519_dalek::ristretto::RistrettoPoint::mul_base(
            &owner_secret,
        ));
        let output = Output {
            commitment,
            owner_key,
            ephemeral_key: owner_key,
            view_tag: 0,
            payload: vec![0u8; PAYLOAD_LEN],
            recovery_commitment: [0u8; 32],
        };
        let entry = UtxoEntry {
            output_hash: output.metadata_hash(),
            owner_key,
            recovery_commitment: [0u8; 32],
            height: 1,
            coinbase: false,
        };
        state.utxo_set.insert(utxo_leaf(&commitment, &entry), true);
        state.utxos.insert(commitment, entry);
        (
            state,
            Spendable {
                commitment,
                value,
                blinding,
                owner_secret,
            },
            alt(),
        )
    }

    fn bundle(coin: &Spendable, to: &PqAddress, rng: &mut TestRng) -> MigrationBundle {
        let ctx = LactContext::init(&[3u8; 48]);
        let note = BurnNote {
            value: coin.value,
            mask: random_scalar().to_bytes(),
            recipient: BurnNote::recipient_of(to),
        };
        let burn = build_transaction_with_burn(
            std::slice::from_ref(coin),
            &[],
            Some(&note),
            &crate::core::mw::WalletKeys::random().address(),
            0,
            0,
        )
        .expect("burn transaction")
        .tx;
        let burn_commitment = note.output().expect("burn output").commitment;
        let (pay, opening) = Coin::create(&ctx, coin.value, rng).expect("coin");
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

    /// A bundle survives its own wire form, and a body that is not one is
    /// refused rather than half-read.
    #[test]
    fn a_bundle_round_trips_through_its_wire_form() {
        let (_, coin, to) = fixture(120_000);
        let mut rng = TestRng { state: 10 };
        let pair = bundle(&coin, &to, &mut rng);
        let bytes = pair.to_bytes().expect("encode");
        let back = MigrationBundle::from_bytes(&bytes).expect("decode");
        assert_eq!(
            back.burn_commitment().expect("burn"),
            pair.burn_commitment().expect("burn"),
            "the same burn"
        );
        assert_eq!(back.mint_id().expect("id"), pair.mint_id().expect("id"));
        assert_eq!(back.value().expect("value"), 120_000);
        // Truncated, padded and empty bodies are all refused.
        assert!(MigrationBundle::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut padded = bytes.clone();
        padded.push(0);
        assert!(MigrationBundle::from_bytes(&padded).is_err());
        assert!(MigrationBundle::from_bytes(&[]).is_err());
    }

    /// A well-formed pair is admitted, named by its burn, and selected.
    #[test]
    fn a_matching_pair_is_admitted_and_selected() {
        let (mut state, coin, to) = fixture(400_000);
        // The gates a chain before activation runs with allow burns freely.
        let turns = Turnstile {
            h_pq: 10,
            h_sunset: 20,
            max_burn_per_block: 1_000_000,
            // No step-up: these tests pin one cap, not the schedule's raise.
            h_burn_cap_raise: u64::MAX,
            max_burn_per_block_v2: 1_000_000,
        };
        state.height = 1;
        let mut rng = TestRng { state: 11 };
        let pair = bundle(&coin, &to, &mut rng);
        let burn = pair.burn_commitment().expect("commitment");
        let mut pool = MigrationPool::with_limits(4);
        assert_eq!(pool.insert(pair, &state, &turns).expect("admitted"), burn);
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.value(), 400_000);

        let picked = pool.select_for_block(1_000_000, 1_000_000);
        assert_eq!(picked.len(), 1, "the bundle is what a block would carry");
        assert_eq!(picked[0].burn_commitment().expect("burn"), burn);

        // And it goes once its burn is in a block.
        assert_eq!(pool.remove_confirmed(&[burn]), 1);
        assert!(pool.is_empty());
    }

    /// The halves must name each other: a ticket pointing at another burn, a
    /// mint of a different value, and a mint paying another key are each refused.
    #[test]
    fn a_pair_that_does_not_name_itself_is_refused() {
        let (state, coin, to) = fixture(250_000);
        let turns = Turnstile {
            h_pq: 10,
            h_sunset: 20,
            max_burn_per_block: 1_000_000,
            // No step-up: these tests pin one cap, not the schedule's raise.
            h_burn_cap_raise: u64::MAX,
            max_burn_per_block_v2: 1_000_000,
        };
        let mut rng = TestRng { state: 12 };
        let mut pool = MigrationPool::with_limits(4);

        // A ticket naming a burn the transaction does not carry.
        let mut wrong_burn = bundle(&coin, &to, &mut rng);
        if let Some(ticket) = wrong_burn.mint.burn {
            wrong_burn.mint.burn = Some(MintTicket {
                burn: [0x11; 32],
                ..ticket
            });
        }
        assert!(
            pool.insert(wrong_burn, &state, &turns)
                .unwrap_err()
                .to_string()
                .contains("but the transaction burns"),
            "a mint must name the burn it is paired with"
        );

        // A mint worth more than its burn.
        let mut wrong_value = bundle(&coin, &to, &mut rng);
        wrong_value.mint.header.v_in = coin.value + 1;
        assert!(
            pool.insert(wrong_value, &state, &turns).is_err(),
            "an inflated mint cannot pass"
        );

        // A mint whose output key is not the recipient the burn named.
        let mut wrong_key = bundle(&coin, &to, &mut rng);
        let other = MasterSeed::from_bytes([4u8; 32]).address();
        wrong_key.mint.outputs[0].spend_pk = other.spend_pk().to_vec();
        assert!(
            pool.insert(wrong_key, &state, &turns)
                .unwrap_err()
                .to_string()
                .contains("not the recipient"),
            "the minted key must be the one the burn named"
        );
        assert!(pool.is_empty(), "nothing was admitted");
    }

    /// Only one migration is selected per block: every burn carries the
    /// turnstile's single owner key, and a body with two of them is refused by
    /// `Transaction::check_structure` before any proof runs.
    #[test]
    fn only_one_migration_is_selected_for_a_block() {
        let (mut state, coin, to) = fixture(400_000);
        let turns = Turnstile {
            h_pq: 10,
            h_sunset: 20,
            max_burn_per_block: 1_000_000,
            // No step-up: these tests pin one cap, not the schedule's raise.
            h_burn_cap_raise: u64::MAX,
            max_burn_per_block_v2: 1_000_000,
        };
        state.height = 10;
        let mut rng = TestRng { state: 14 };
        let mut pool = MigrationPool::with_limits(4);
        pool.insert(bundle(&coin, &to, &mut rng), &state, &turns)
            .expect("first bundle");
        pool.insert(bundle(&coin, &to, &mut rng), &state, &turns)
            .expect("second bundle");
        assert_eq!(pool.len(), 2, "both are queued");
        let picked = pool.select_for_block(1_000_000, 10_000_000);
        assert_eq!(picked.len(), MAX_MIGRATIONS_PER_BLOCK);
        assert_eq!(MAX_MIGRATIONS_PER_BLOCK, 1);
    }

    /// A bundle is refused when the pool has less than it burns, and selection
    /// never exceeds the velocity cap.
    #[test]
    fn the_caps_bound_re_admission_and_selection() {
        let (mut state, coin, to) = fixture(400_000);
        let turns = Turnstile {
            h_pq: 10,
            h_sunset: 20,
            max_burn_per_block: 400_000,
            h_burn_cap_raise: u64::MAX,
            max_burn_per_block_v2: 400_000,
        };
        state.height = 1;
        let mut rng = TestRng { state: 13 };

        // The pool is short: nothing may be admitted.
        state.legacy_pool_remaining = 399_999;
        let mut pool = MigrationPool::with_limits(4);
        assert!(
            pool.insert(bundle(&coin, &to, &mut rng), &state, &turns)
                .unwrap_err()
                .to_string()
                .contains("legacy pool")
        );

        // With room, one bundle fits the velocity cap exactly; selection with a
        // smaller budget picks nothing rather than half of it.
        state.legacy_pool_remaining = 10_000_000;
        pool.insert(bundle(&coin, &to, &mut rng), &state, &turns)
            .expect("admitted");
        assert_eq!(pool.select_for_block(400_000, 10_000_000).len(), 1);
        assert_eq!(
            pool.select_for_block(399_999, 10_000_000).len(),
            0,
            "never half a migration"
        );
        assert_eq!(
            pool.select_for_block(1_000_000, 399_999).len(),
            0,
            "and never more than the pool holds"
        );
    }
}
