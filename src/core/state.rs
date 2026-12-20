//! Consensus state transitions.
//!
//! # Provenance
//!
//! Ported from midstate `src/core/state.rs`: ASERT difficulty
//! ([`calculate_target`]), median-time-past rules ([`validate_timestamp`]),
//! [`calculate_work`], the three `apply_batch` entry points and
//! [`choose_best_state`]. `apply_batch_internal` keeps midstate's order of
//! checks (linkage → structure → timestamp → parallel signature checks →
//! state transition → state root → proof of work → finalize) with
//! MimbleWimble validation in place of commit/reveal.
//!
//! Differences from midstate worth knowing:
//!
//! * The transition runs on an O(1) clone and is committed only on success,
//!   so a rejected block can never leave `state` half-updated. Midstate
//!   mutated in place and relied on callers passing a scratch copy.
//! * The next target is computed inside `apply_batch`. Midstate left that to
//!   every caller (`state.target = adjust_difficulty(&state)`), which is easy
//!   to forget; the call is still harmless because it is idempotent.
//! * Genesis is recognised by equality with [`Batch::genesis`] and does not
//!   need to meet the target.

use super::auxpow::verify_pow;
use super::lact::ledger::LactUtxoSet;
use super::lact::tx::{LactKind, LactTx};
use super::mw::crypto::{compress, decompress, scalar_from_bytes};
use super::mw::{Coinbase, Context, Output, Transaction};
use super::turnstile::Turnstile;
use super::types::*;
use anyhow::{anyhow, bail, Result};
use primitive_types::U256;
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

// ── Difficulty (midstate, unchanged apart from constants) ───────────────────

/// ASERT (BCH aserti3-2d) anchored at genesis, integer-only.
///
/// `height` and `timestamp` are the *parent's*: the result is the target for
/// block `height`.
///
/// From [`WALK_ACTIVATION_HEIGHT`] the schedule moves by
/// [`WALK_TARGET_SHIFT`] half-lives, the difficulty reset of the switch to
/// Midstate Walk.
pub fn calculate_target(height: u64, timestamp: u64) -> [u8; 32] {
    let shift = match pow_algo_at(height) {
        PowAlgo::Walk => WALK_TARGET_SHIFT,
        PowAlgo::Blake3Chain => 0,
    };
    asert_target(&GENESIS_TARGET, GENESIS_TIMESTAMP, height, timestamp, shift)
}

/// [`calculate_target`] for a chain whose genesis (height 0) had
/// `genesis_target` and `genesis_timestamp`: midstate's own rule, which the
/// midstate relay holds relayed headers to (`relay::midstate_target`).
///
/// `shift` whole half-lives are added to the drift's, as midstate does from
/// its own switch to Midstate Walk; it must be added here, before the
/// clamps, for the result to be midstate's bit for bit.
pub fn asert_target(
    genesis_target: &[u8; 32],
    genesis_timestamp: u64,
    height: u64,
    timestamp: u64,
    shift: i64,
) -> [u8; 32] {
    if height == 0 {
        return *genesis_target;
    }
    let ideal_time = (height.min(i64::MAX as u64) as i64).saturating_mul(TARGET_BLOCK_TIME as i64);
    let actual_time =
        (timestamp.min(i64::MAX as u64) as i64).saturating_sub(genesis_timestamp as i64);
    let drift = actual_time.saturating_sub(ideal_time);

    let exponent = drift.saturating_mul(65536) / ASERT_HALF_LIFE;
    let shifts = (exponent >> 16).saturating_add(shift);
    let frac = exponent & 0xFFFF;

    let mut factor = 65536i64;
    factor += (frac * 45426) >> 16;
    factor += (frac * frac * 15746) >> 32;
    factor += (frac * frac * frac * 3643) >> 48;

    let mut target = U256::from_big_endian(genesis_target);
    let f = U256::from(factor as u64);
    let base = U256::from(65536u64);
    target = target / base * f + (target % base) * f / base;

    let ceiling = U256::from_big_endian(&[0xff; 32]);
    if shifts > 0 {
        let s = (shifts as usize).min(255);
        let headroom = ceiling >> s;
        target = if target > headroom {
            ceiling
        } else {
            target << s
        };
    } else if shifts < 0 {
        let s = ((-shifts) as usize).min(255);
        target >>= s;
    }
    if target > ceiling {
        target = ceiling;
    } else if target.is_zero() {
        target = U256::one();
    }
    target.to_big_endian()
}

pub fn adjust_difficulty(state: &State) -> [u8; 32] {
    calculate_target(state.height, state.timestamp)
}

pub fn current_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Why a block's timestamp was refused, as a typed error inside the
/// `anyhow::Error` that validation returns, so callers can tell the two apart
/// without reading message text.
///
/// [`TimestampError::TooFarInFuture`] is relative to the validating node's
/// own clock: the same block becomes valid a few minutes later, and an honest
/// peer whose clock runs ahead can relay it. [`TimestampError::NotAfterMedian`]
/// is a property of the block and its chain alone, so no honest node relays
/// one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TimestampError {
    TooFarInFuture { timestamp: u64, now: u64 },
    NotAfterMedian { timestamp: u64, floor: u64 },
}

impl std::fmt::Display for TimestampError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TimestampError::TooFarInFuture { timestamp, now } => write!(
                f,
                "Block timestamp too far in future: {} > {} (max future: {}s)",
                timestamp, now, MAX_FUTURE_BLOCK_TIME
            ),
            TimestampError::NotAfterMedian { timestamp, floor } => write!(
                f,
                "Block timestamp {} must be greater than {}",
                timestamp, floor
            ),
        }
    }
}

impl std::error::Error for TimestampError {}

/// Whether `e` refused a block only because its timestamp is ahead of this
/// node's clock (the one refusal that is not the block's fault).
pub fn is_future_timestamp(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<TimestampError>(),
            Some(TimestampError::TooFarInFuture { .. })
        )
    })
}

/// Midstate's timestamp rule with its timewarp fix always active:
/// no more than 15 minutes in the future, and strictly above the median of
/// the last 11 blocks (or above the last block while fewer exist).
pub fn validate_timestamp(
    new_timestamp: u64,
    previous_timestamps: &[u64],
    current_time: u64,
) -> Result<()> {
    if new_timestamp > current_time.saturating_add(MAX_FUTURE_BLOCK_TIME) {
        return Err(TimestampError::TooFarInFuture {
            timestamp: new_timestamp,
            now: current_time,
        }
        .into());
    }
    let floor = median_time_floor(previous_timestamps);
    if let Some(floor) = floor {
        if new_timestamp <= floor {
            return Err(TimestampError::NotAfterMedian {
                timestamp: new_timestamp,
                floor,
            }
            .into());
        }
    }
    Ok(())
}

/// The value a new timestamp must exceed, if any.
pub(crate) fn median_time_floor(previous_timestamps: &[u64]) -> Option<u64> {
    if previous_timestamps.len() >= MEDIAN_TIME_PAST_WINDOW {
        let mut recent: Vec<u64> = previous_timestamps
            .iter()
            .rev()
            .take(MEDIAN_TIME_PAST_WINDOW)
            .copied()
            .collect();
        recent.sort_unstable();
        Some(recent[MEDIAN_TIME_PAST_WINDOW / 2])
    } else {
        previous_timestamps.last().copied()
    }
}

/// Smallest timestamp the next block may use.
pub fn min_next_timestamp(previous_timestamps: &[u64]) -> u64 {
    median_time_floor(previous_timestamps).map_or(0, |f| f + 1)
}

/// Work represented by a target, saturating at `u128::MAX` (midstate).
pub fn calculate_work(target: &[u8; 32]) -> u128 {
    let t = U256::from_big_endian(target);
    if t.is_zero() {
        return 0;
    }
    let w = U256::MAX / t;
    if w > U256::from(u128::MAX) {
        u128::MAX
    } else {
        let lo = w.low_u64() as u128;
        let hi = (w >> 64).low_u64() as u128;
        (hi << 64) | lo
    }
}

// ── Block application ───────────────────────────────────────────────────────

/// Full validation, proof of work included.
pub fn apply_batch(state: &mut State, batch: &Batch, previous_timestamps: &[u64]) -> Result<()> {
    apply_batch_internal(
        state,
        batch,
        previous_timestamps,
        None,
        false,
        None,
        false,
        &Turnstile::default(),
    )
}

/// Skips recomputing the proof of work.
///
/// # Safety
/// `verified_mining_hash` must be the exact header hash already checked with
/// `verify_extension` (e.g. by the parallel header verifier). The function
/// still confirms that this batch reduces to that hash.
pub fn apply_batch_skip_pow(
    state: &mut State,
    batch: &Batch,
    previous_timestamps: &[u64],
    verified_mining_hash: [u8; 32],
) -> Result<()> {
    apply_batch_internal(
        state,
        batch,
        previous_timestamps,
        Some(verified_mining_hash),
        false,
        None,
        false,
        &Turnstile::default(),
    )
}

/// Skips proof of work, range proofs and signatures.
///
/// # Safety
/// Only for replaying blocks this node already validated and stored on its
/// own disk. Balance equations and every stateful rule are still enforced.
pub fn apply_batch_trusted(
    state: &mut State,
    batch: &Batch,
    previous_timestamps: &[u64],
    verified_mining_hash: [u8; 32],
) -> Result<()> {
    apply_batch_internal(
        state,
        batch,
        previous_timestamps,
        Some(verified_mining_hash),
        true,
        None,
        false,
        &Turnstile::default(),
    )
}

// ── Post-quantum blocks ─────────────────────────────────────────────────────

/// Stateless rules for the PQ transactions of a block at `height`.
///
/// These are the rules a peer can check before touching any state, and the ones
/// that bound what an attacker can make a verifier do: count, per-transaction
/// size, total size, and the one rule about minting that the PQ set cannot
/// enforce by itself.
///
/// # Postconditions
/// - `Ok(())` for at most [`MAX_LACT_TXS_PER_BLOCK`] transactions, each within
///   [`MAX_LACT_TX_BYTES`], together within [`MAX_LACT_BLOCK_BYTES`], with no
///   repeated transaction, and with at most one PQ coinbase, first in the list,
///   minting no more than [`block_reward`] for this height.
/// - `Err` for any PQ transaction at height 0: genesis is a fixed byte string
///   every node starts from, and a PQ payload there would fork the chain from
///   the network without a byte of proof of work to show for it.
/// - `Err` otherwise, before any PQ proof is checked.
pub fn validate_lact_contents(txs: &[LactTx], height: u64) -> Result<()> {
    validate_lact_contents_with_burns(txs, height, &[], &Turnstile::default())
}

/// [`validate_lact_contents`] for a block that carries legacy burns.
///
/// # Postconditions
/// - Everything [`validate_lact_contents`] checks.
/// - Every [`LactKind::Mint`] names a burn in `burns` (each burn claimed at most
///   once), carries that burn's recipient, and mints exactly its value.
/// - Every burn in `burns` is claimed: a burn nothing mints is value destroyed
///   for no reason, and the block that would do it is refused.
/// - The block's total PQ mint is at most `block_reward(height) + Σ burns`,
///   which is the conservation rule the whole turnstile exists for: a minted PQ
///   coin is always either new subsidy or an already-minted legacy value that a
///   burn removed from circulation.
/// - `Err` for a mint whose `spend_pk` does not hash to the recipient it claims,
///   so a burn cannot be paid to a key its burner did not name.
pub fn validate_lact_contents_with_burns(
    txs: &[LactTx],
    height: u64,
    burns: &[super::lact::burn::LegacyBurn],
    turns: &Turnstile,
) -> Result<()> {
    if !txs.is_empty() && height == 0 {
        bail!("genesis carries no PQ transactions");
    }
    if txs.len() > MAX_LACT_TXS_PER_BLOCK {
        bail!(
            "block carries {} PQ transactions; at most {MAX_LACT_TXS_PER_BLOCK} are allowed",
            txs.len()
        );
    }
    let reward_cap = block_reward(height);
    let burned = super::lact::burn::total_burned(burns)?;
    if burned > 0 && txs.is_empty() {
        bail!("this block burns {burned} with no PQ mint to receive it");
    }
    let mut total = 0u64;
    let mut ids = HashSet::new();
    let mut coinbases = 0usize;
    let mut minted = 0u64;
    let mut unclaimed: Vec<&super::lact::burn::LegacyBurn> = burns.iter().collect();
    for (index, tx) in txs.iter().enumerate() {
        let bytes = tx.wire_len() as u64;
        if bytes > MAX_LACT_TX_BYTES {
            bail!("PQ transaction {index} is {bytes} bytes, over {MAX_LACT_TX_BYTES}");
        }
        total = total.saturating_add(bytes);
        if total > MAX_LACT_BLOCK_BYTES {
            bail!("block carries {total} bytes of PQ transactions, over {MAX_LACT_BLOCK_BYTES}");
        }
        if !ids.insert(tx.id()?) {
            bail!("PQ transaction {index} is repeated in one block");
        }
        match tx.kind {
            LactKind::Coinbase => {
                // Before activation the reward is the legacy coinbase, and the
                // PQ set has no way to account for a subsidy of its own: a PQ
                // coinbase there would mint value beside the scheduled reward.
                if !turns.exits_only(height) {
                    bail!(
                        "block {height} carries a PQ coinbase, but until {} the reward is the \
                         legacy coinbase",
                        turns.h_pq
                    );
                }
                coinbases += 1;
                if index != 0 {
                    bail!("a block's PQ coinbase must be its first PQ transaction");
                }
                if tx.header.v_in > reward_cap {
                    bail!(
                        "PQ coinbase mints {}, but block {height} pays at most {reward_cap}",
                        tx.header.v_in
                    );
                }
                minted = minted
                    .checked_add(tx.header.v_in)
                    .ok_or_else(|| anyhow!("PQ supply overflows"))?;
            }
            LactKind::Mint => {
                let ticket = tx
                    .mint_ticket()
                    .ok_or_else(|| anyhow!("PQ mint {index} names no burn"))?;
                let at = unclaimed
                    .iter()
                    .position(|b| b.commitment == ticket.burn)
                    .ok_or_else(|| {
                        anyhow!(
                            "PQ mint {index} names burn {}, which this block does not carry",
                            hex::encode(ticket.burn)
                        )
                    })?;
                let burn = unclaimed.remove(at);
                if ticket.recipient != burn.recipient {
                    bail!(
                        "PQ mint {index} pays {}, but the burn it names pays {}",
                        hex::encode(ticket.recipient),
                        hex::encode(burn.recipient)
                    );
                }
                if tx.header.v_in != burn.value || tx.header.v_out != burn.value {
                    bail!(
                        "PQ mint {index} mints {} of a burn worth {}",
                        tx.header.v_in,
                        burn.value
                    );
                }
                // The output has to be spendable by the key the burn named, and
                // the only place that key can be seen is the output itself.
                let spend_pk = tx
                    .outputs
                    .first()
                    .map(|o| o.spend_pk.as_slice())
                    .unwrap_or_default();
                let named = super::lact::burn::spend_hash(spend_pk);
                if named != burn.recipient {
                    bail!(
                        "PQ mint {index} carries a spend key that is not the recipient of burn {}",
                        hex::encode(burn.commitment)
                    );
                }
                minted = minted
                    .checked_add(tx.header.v_in)
                    .ok_or_else(|| anyhow!("PQ supply overflows"))?;
            }
            LactKind::Transfer => {}
        }
    }
    if coinbases > 1 {
        bail!("a block carries at most one PQ coinbase, this one carries {coinbases}");
    }
    if !unclaimed.is_empty() {
        bail!(
            "this block carries {} burn(s) that no PQ mint receives",
            unclaimed.len()
        );
    }
    let cap = reward_cap.saturating_add(burned);
    if minted > cap {
        bail!("block {height} mints {minted} PQ coins, over the {cap} it may mint");
    }
    // From activation the reward is PQ-only, and it is claimed here rather than
    // by a legacy coinbase: exactly the schedule's figure, so a miner cannot
    // withhold it (the supply would silently fall behind) or take more.
    if turns.exits_only(height) && reward_cap > 0 {
        match txs.first().filter(|tx| tx.kind == LactKind::Coinbase) {
            Some(tx) if tx.header.v_in == reward_cap => {}
            Some(tx) => bail!(
                "block {height} pays a PQ coinbase of {}, but the schedule pays {reward_cap}",
                tx.header.v_in
            ),
            None => bail!(
                "block {height} pays no PQ coinbase; from {} the reward is PQ-only",
                turns.h_pq
            ),
        }
    }
    Ok(())
}

/// Applies a block that may carry PQ transactions, mutating both the legacy
/// state and the PQ UTXO set only if the whole block is valid.
///
/// # Postconditions
/// - A block with no PQ transactions takes exactly the [`apply_batch`] path and
///   produces an identical `State` and midstate.
/// - On `Ok(())`, every PQ transaction has been applied to `lact`, and `state`
///   reflects the legacy body, with the block's PQ commitment folded into the
///   mined midstate.
/// - On `Err`, neither `state` nor `lact` is modified: the PQ transactions are
///   applied to a clone that is committed only after the legacy transition
///   succeeds, and the legacy transition itself commits only on success.
pub fn apply_lact_batch(
    state: &mut State,
    lact: &mut LactUtxoSet,
    block: &LactBatch,
    previous_timestamps: &[u64],
) -> Result<()> {
    apply_lact_batch_with(
        state,
        lact,
        block,
        previous_timestamps,
        &Turnstile::default(),
    )
}

/// [`apply_lact_batch`] against an explicit turnstile schedule.
///
/// Exists so a test can run the whole phase diagram — exit-only, velocity cap,
/// sunset — inside a handful of blocks. Consensus callers pass
/// [`Turnstile::default`].
pub fn apply_lact_batch_with(
    state: &mut State,
    lact: &mut LactUtxoSet,
    block: &LactBatch,
    previous_timestamps: &[u64],
    turns: &Turnstile,
) -> Result<()> {
    apply_lact_batch_internal(state, lact, block, previous_timestamps, None, turns)
}

/// [`apply_lact_batch`] without recomputing the proof of work.
///
/// # Safety
/// `verified_mining_hash` must be the exact hash of [`LactBatch::header`] for
/// this block at this height, already checked by the caller.
pub fn apply_lact_batch_skip_pow(
    state: &mut State,
    lact: &mut LactUtxoSet,
    block: &LactBatch,
    previous_timestamps: &[u64],
    verified_mining_hash: [u8; 32],
) -> Result<()> {
    apply_lact_batch_skip_pow_with(
        state,
        lact,
        block,
        previous_timestamps,
        verified_mining_hash,
        &Turnstile::default(),
    )
}

/// [`apply_lact_batch_skip_pow`] against an explicit turnstile schedule.
pub fn apply_lact_batch_skip_pow_with(
    state: &mut State,
    lact: &mut LactUtxoSet,
    block: &LactBatch,
    previous_timestamps: &[u64],
    verified_mining_hash: [u8; 32],
    turns: &Turnstile,
) -> Result<()> {
    apply_lact_batch_internal(
        state,
        lact,
        block,
        previous_timestamps,
        Some(verified_mining_hash),
        turns,
    )
}

fn apply_lact_batch_internal(
    state: &mut State,
    lact: &mut LactUtxoSet,
    block: &LactBatch,
    previous_timestamps: &[u64],
    preverified_hash: Option<[u8; 32]>,
    turns: &Turnstile,
) -> Result<()> {
    if block.is_legacy() {
        // No PQ payload: byte-for-byte the legacy path, including the midstate.
        // A burn in this body has no mint to claim it, and the legacy
        // transition refuses it.
        return apply_batch_internal(
            state,
            &block.batch,
            previous_timestamps,
            preverified_hash,
            false,
            None,
            false,
            turns,
        );
    }

    // 1. Stateless content rules: count, per-transaction and total bytes,
    //    repeated ids, coinbase placement, the mint cap, and — for a turnstile
    //    block — that every legacy burn is claimed and every mint is paid from
    //    one. The burns come out of the legacy body, which is already in hand,
    //    and each is checked to open to the note it carries before any of this
    //    is believed.
    let burns = crate::core::lact::burn::burns_in(&block.batch)?;
    validate_lact_contents_with_burns(&block.txs, state.height, &burns, turns)?;
    // 1b. The phase gates and the two caps. A block that burns more than the
    //     velocity cap, more than the pool holds, or anything at all after the
    //     sunset is refused here — before its work is hashed, because none of
    //     these depend on it.
    let burned = crate::core::lact::burn::total_burned(&burns)?;
    turns.check_burn_limits(state.height, burned, state.legacy_pool_remaining)?;
    let root = block
        .pq_root()?
        .expect("a non-empty PQ payload has a root");

    // 2. Work, before a single PQ proof. The mining hash folds `root`, so the
    //    hash and its target comparison are what decide whether this block is
    //    worth the ~9 ms each PQ proof costs; run them first and bogus work
    //    costs one header hash instead of four proofs. `apply_batch_internal`
    //    makes the same comparison below, against the hash computed here, so
    //    the work is hashed once and verified once.
    let mining_hash =
        compute_header_hash(&block_header(state, &block.batch, Some(root)));
    match preverified_hash {
        None => verify_pow(
            state.height,
            mining_hash,
            &block.batch.extension,
            &block.batch.target,
            block.batch.aux_pow.as_ref(),
        )?,
        Some(expected) => {
            if mining_hash != expected {
                bail!(
                    "CRITICAL: Batch integrity failure! Computed header hash {} does not match pre-verified PoW hash {}",
                    hex::encode(mining_hash),
                    hex::encode(expected)
                );
            }
        }
    }

    // 3. The proofs, against a clone: the ledger's `validate_and_apply_at` is
    //    atomic per transaction, and the clone is what makes the *block* atomic
    //    across them.
    let mut next = lact.clone();
    for (index, tx) in block.txs.iter().enumerate() {
        next.validate_and_apply_at(state.height, tx)
            .map_err(|e| anyhow!("PQ transaction {index} rejected: {e}"))?;
    }

    // 4. The legacy transition, then the clone, which cannot fail from here.
    apply_batch_internal(
        state,
        &block.batch,
        previous_timestamps,
        Some(mining_hash),
        false,
        Some(root),
        !burns.is_empty(),
        turns,
    )?;

    // 5. The pool the burns came out of. It can only fall, and only by value that
    //    the legacy half actually spent, so `sum(burns) <= legacy_pool_remaining`
    //    holds for every block that is ever accepted.
    if burned > 0 {
        state.legacy_pool_remaining = state
            .legacy_pool_remaining
            .checked_sub(burned)
            .ok_or_else(|| anyhow!("the legacy pool cannot go negative"))?;
    }
    *lact = next;
    Ok(())
}

/// The midstate height of the first midstate header `batch` relays, on the
/// relay of `state` (the block's parent state): one above the entry the run
/// builds on. `None` if it relays nothing or builds on no entry.
pub fn relay_start(state: &State, batch: &Batch) -> Option<u64> {
    let relayed = batch.relay.as_ref()?;
    state.relay.by_hash(&relayed.prev).map(|e| e.height + 1)
}

/// Stateless rules for a block's contents: structure, weight, cross-checks
/// between body and coinbase, both balance equations and (unless skipped)
/// every proof and signature.
///
/// `relay_from` ([`relay_start`]) is the midstate height of the first
/// midstate header the block relays (one above the relay entry the run
/// builds on), which decides each relayed header's proof of work; `None` if
/// the run does not build on the relay, which `Relay::extend` refuses anyway.
pub fn validate_block_contents(
    batch: &Batch,
    height: u64,
    skip_crypto: bool,
    subsidy: u64,
    relay_from: Option<u64>,
) -> Result<()> {
    let is_genesis = height == 0;
    let body = &batch.body;
    body.validate_structure(Context::Block)?;

    // Bond registrations: at most one a block. Each is checked against the
    // midstate relay when the block is applied (`apply_batch`).
    if batch.registrations.len() > super::bond::MAX_REGISTRATIONS_PER_BLOCK {
        bail!(
            "block carries {} bond registrations; at most {} are allowed",
            batch.registrations.len(),
            super::bond::MAX_REGISTRATIONS_PER_BLOCK
        );
    }
    // Relayed midstate headers: their linkage and claimed work are checked
    // against the relay when the block is applied; here, every proof of work.
    if let Some(relayed) = &batch.relay {
        if relayed.headers.is_empty()
            || relayed.headers.len() > super::relay::MAX_RELAY_HEADERS_PER_BLOCK
        {
            bail!(
                "a block relays 1..={} midstate headers, not {}",
                super::relay::MAX_RELAY_HEADERS_PER_BLOCK,
                relayed.headers.len()
            );
        }
        if !skip_crypto {
            let from = relay_from
                .ok_or_else(|| anyhow!("relayed midstate headers do not build on the relay"))?;
            relayed.verify_pow(from)?;
        }
    }

    // What this block is allowed to pay out. Once issuance has reached
    // MAX_SUPPLY (about 95 years in) a block with no fees has nothing to
    // claim, and a coinbase would have to invent a zero-valued output to
    // exist at all — so at that point it is dropped instead. Fees must still
    // always be claimed: an unclaimed fee would leave the chain's Pedersen
    // audit (`State::verify_supply`) unbalanced forever.
    let fees = body.fee()?;
    let amount = subsidy
        .checked_add(fees)
        .ok_or_else(|| anyhow!("reward overflow"))?;

    let coinbase = match (&batch.coinbase, is_genesis) {
        (Some(cb), false) => {
            if amount == 0 {
                bail!("block {} carries a coinbase with nothing to claim", height);
            }
            cb
        }
        (None, true) => {
            if !body.is_empty() {
                bail!("genesis must be empty");
            }
            return Ok(());
        }
        (None, false) => {
            if amount != 0 {
                bail!(
                    "block {} has no coinbase but {} to claim",
                    height,
                    format_amount(amount)
                );
            }
            if batch.weight() > MAX_BLOCK_WEIGHT {
                bail!(
                    "block weight {} exceeds {}",
                    batch.weight(),
                    MAX_BLOCK_WEIGHT
                );
            }
            body.verify_sums()?;
            if !skip_crypto {
                body.verify_crypto()?;
            }
            return Ok(());
        }
        (Some(_), true) => bail!("genesis must not carry a coinbase"),
    };
    coinbase.validate_structure()?;
    if batch.weight() > MAX_BLOCK_WEIGHT {
        bail!(
            "block weight {} exceeds {}",
            batch.weight(),
            MAX_BLOCK_WEIGHT
        );
    }

    // Uniqueness across body and coinbase.
    let body_commitments: HashSet<&[u8; 32]> = body.output_commitments().collect();
    let body_owner_keys: HashSet<&[u8; 32]> = body.outputs().map(|o| &o.owner_key).collect();
    let spent: HashSet<&[u8; 32]> = body.input_commitments().collect();
    for o in &coinbase.outputs.outputs {
        if body_commitments.contains(&o.commitment) || body_owner_keys.contains(&o.owner_key) {
            bail!("coinbase output duplicates a body output");
        }
        if spent.contains(&o.commitment) {
            bail!("block spends its own coinbase");
        }
    }
    let cb_id = coinbase.kernel.id();
    if body.body.kernels.iter().any(|k| k.id() == cb_id) {
        bail!("coinbase kernel duplicates a body kernel");
    }

    // Balance: the body balances on its own, and the coinbase claims exactly
    // reward + declared fees.
    body.verify_sums()?;
    coinbase.verify_sum(amount)?;

    if !skip_crypto {
        let (a, b) = rayon::join(|| body.verify_crypto(), || coinbase.verify_crypto());
        a?;
        b?;
    }
    Ok(())
}

/// Stateful rules and the UTXO/kernel transition for a block at
/// `state.height`. Returns the updated copy; `state` is untouched.
///
/// Does not touch the chain-linkage fields (`midstate`, `header_hash`,
/// `chain_mmr`, `depth`, `height`, `timestamp`, `target`), so the result's
/// [`State::state_root`] is exactly what the block must commit to.
pub fn apply_body(
    state: &State,
    body: &Transaction,
    coinbase: Option<&Coinbase>,
    subsidy: u64,
) -> Result<State> {
    let height = state.height;
    let mut next = state.clone();

    for kernel in &body.body.kernels {
        if kernel.min_height > height {
            bail!(
                "kernel is time-locked until height {} (block is {})",
                kernel.min_height,
                height
            );
        }
    }

    for input in &body.body.inputs {
        let entry = *next.utxos.get(&input.commitment).ok_or_else(|| {
            anyhow!(
                "input {} not found or already spent",
                hex::encode(input.commitment)
            )
        })?;
        // The ownership check. Without it anyone who knows an output's
        // blinding factor (its sender, in pluribit's scheme) could spend it by
        // signing with a key of their own choosing.
        if entry.owner_key != input.owner_key {
            bail!("input owner key does not match the output being spent");
        }
        if entry.coinbase && height < entry.height.saturating_add(COINBASE_MATURITY) {
            bail!(
                "coinbase output from height {} is immature at height {} (needs {})",
                entry.height,
                height,
                COINBASE_MATURITY
            );
        }
        next.utxo_set
            .remove(&utxo_leaf(&input.commitment, &entry), true);
        next.utxos.remove(&input.commitment);
    }

    let add_output = |next: &mut State, output: &Output, is_coinbase: bool| -> Result<()> {
        if next.utxos.contains_key(&output.commitment) {
            bail!(
                "output commitment {} already exists",
                hex::encode(output.commitment)
            );
        }
        let entry = UtxoEntry {
            output_hash: output.metadata_hash(),
            owner_key: output.owner_key,
            recovery_commitment: output.recovery_commitment,
            height,
            coinbase: is_coinbase,
        };
        next.utxo_set
            .insert(utxo_leaf(&output.commitment, &entry), true);
        next.utxos.insert(output.commitment, entry);
        Ok(())
    };
    for output in body.outputs() {
        add_output(&mut next, output, false)?;
    }
    if let Some(cb) = coinbase {
        for output in &cb.outputs.outputs {
            add_output(&mut next, output, true)?;
        }
    }

    let mut excess_sum =
        decompress(&next.kernel_excess_sum).ok_or_else(|| anyhow!("corrupt kernel excess sum"))?;
    for kernel in body.body.kernels.iter().chain(coinbase.map(|c| &c.kernel)) {
        // Kernel uniqueness is the replay defence: an old transaction whose
        // inputs reappear cannot be mined a second time.
        if !next.kernels.insert(kernel.id(), true) {
            bail!("kernel {} is already on chain", hex::encode(kernel.id()));
        }
        excess_sum += decompress(&kernel.excess).ok_or_else(|| anyhow!("invalid kernel excess"))?;
    }
    next.kernel_excess_sum = compress(&excess_sum);

    let total = scalar_from_bytes(&next.total_kernel_offset)
        .ok_or_else(|| anyhow!("corrupt total offset"))?;
    let offset =
        scalar_from_bytes(&body.kernel_offset).ok_or_else(|| anyhow!("invalid kernel offset"))?;
    next.total_kernel_offset = (total + offset).to_bytes();

    // The schedule is a ceiling, not an amount. A block mints `subsidy`: the
    // whole scheduled reward, until the per-bond cap tapers it
    // (`bond::capped_subsidy`). What the taper withholds is never minted, so
    // supply stays at or below the schedule and parts from it for good — the
    // chain's final supply is under MAX_SUPPLY by every block's withholding.
    // `State::verify_supply` audits the Pedersen sums against this tracked
    // supply rather than the schedule, so a burn leaves the audit balanced.
    next.supply = next
        .supply
        .checked_add(subsidy)
        .ok_or_else(|| anyhow!("supply overflow"))?;
    if next.supply > issued_before(height + 1) {
        bail!(
            "supply {} exceeds the emission schedule at height {}",
            next.supply,
            height
        );
    }
    Ok(next)
}

/// The header `batch` must hash to when applied on `state`, with `pq_root`
/// folded into its post-transaction midstate.
///
/// Exists so that the work a block claims is hashed from one definition: the
/// PQ entry point checks it before spending a proof on the payload, and the
/// transition re-derives it to compare against the hash it was handed.
fn block_header(state: &State, batch: &Batch, pq_root: Option<[u8; 32]>) -> BatchHeader {
    BatchHeader {
        height: state.height,
        prev_header_hash: state.header_hash,
        prev_midstate: state.mw_midstate,
        post_tx_midstate: super::types::fold_block_pq(&state.mw_midstate, batch, pq_root),
        extension: batch.extension.clone(),
        timestamp: batch.timestamp,
        target: batch.target,
        state_root: batch.state_root,
        signer: batch.miner.as_ref().map(|auth| auth.bond_id),
        chain_weight: batch.chain_weight,
        aux_pow: None,
    }
}

fn apply_batch_internal(
    state: &mut State,
    batch: &Batch,
    previous_timestamps: &[u64],
    preverified_hash: Option<[u8; 32]>,
    skip_crypto: bool,
    pq_root: Option<[u8; 32]>,
    allow_burns: bool,
    turns: &Turnstile,
) -> Result<()> {
    let height = state.height;
    let is_genesis = height == 0;

    // 0. The turnstile's phase gates. Before activation this is a no-op, which
    //    is what keeps every historical block judged by exactly the rules it
    //    was mined under.
    turns.check_legacy_body(batch, height)?;

    // 0b. From activation the reward is minted by the PQ coinbase the payload
    //     carries (`validate_lact_contents_with_burns`), and `pq_root` is
    //     `None` exactly for a block with no PQ payload. Accepting one here
    //     would let a producer mine empty blocks that claim nothing, freezing
    //     issuance while every other rule still passes.
    if turns.exits_only(height) && pq_root.is_none() && block_reward(height) > 0 {
        bail!(
            "block {height} pays no PQ coinbase; from {} the reward is PQ-only",
            turns.h_pq
        );
    }

    // 1. Parent linkage.
    if batch.prev_midstate != state.mw_midstate {
        bail!(
            "Block parent mismatch: expected {}, got {}",
            hex::encode(state.mw_midstate),
            hex::encode(batch.prev_midstate)
        );
    }
    if batch.prev_header_hash != state.header_hash {
        bail!(
            "Block header hash mismatch: expected {}, got {}",
            hex::encode(state.header_hash),
            hex::encode(batch.prev_header_hash)
        );
    }
    if batch.target != state.target {
        bail!(
            "Batch target mismatch: expected {}, got {}",
            hex::encode(state.target),
            hex::encode(batch.target)
        );
    }

    // 2. Genesis identity / timestamp.
    if is_genesis {
        if batch != Batch::genesis() {
            bail!("genesis block does not match this network's genesis");
        }
    } else {
        validate_timestamp(batch.timestamp, previous_timestamps, current_timestamp())?;
    }

    // 3. Proof of work, before anything expensive. The mining hash commits to
    //    every byte of the block (body, registrations and signature are folded
    //    into the midstate), so a block costs its sender real work before it
    //    can cost this node any.
    let candidate_header = block_header(state, batch, pq_root);
    let mining_hash = compute_header_hash(&candidate_header);
    if !is_genesis {
        match preverified_hash {
            None => verify_pow(
                height,
                mining_hash,
                &batch.extension,
                &batch.target,
                batch.aux_pow.as_ref(),
            )?,
            Some(expected) => {
                if mining_hash != expected {
                    bail!(
                        "CRITICAL: Batch integrity failure! Computed header hash {} does not match pre-verified PoW hash {}",
                        hex::encode(mining_hash),
                        hex::encode(expected)
                    );
                }
            }
        }
    }

    // 3b. The per-bond escalator, from the parent alone: its MTP-11, the
    //     eligible bonds in use (before this block's registrations), the
    //     premium its signer's cadence has built up, and so the target the
    //     proof of work must actually beat. Computed here — before the relay
    //     is extended and before registrations join — so a producer building a
    //     template and a validator judging it cannot disagree about `N`.
    //     From ESCALATE_FROM only: below it `pow_target` is the base target
    //     and nothing changes.
    let escalation = super::bond::escalation_inputs(
        &state.bonds,
        &state.recent_signers,
        previous_timestamps,
        height,
    );
    let pow_target = if height >= super::bond::ESCALATE_FROM {
        // Fail closed. The fold is only as good as the window it reads, and a
        // window that is short — a state rewound past the fork, a reload that
        // lost headers, a producer that never recorded them — would quietly
        // forgive a bond that owes premium. Exactly one entry per block of the
        // window exists at this height, and no more than the window holds.
        //
        // Mainnet can demand that exactly. A fast-mining build cannot:
        // `SNAPSHOT_HEADERS` (64) is smaller than `ESCALATE_WINDOW` (8,640), so
        // a devnet node booted from a snapshot at `H_PQ` folds only the 64
        // headers its snapshot carried and could never hold more. There the
        // check is the direction that is still always wrong: a window longer
        // than the chain.
        let expected = height
            .saturating_sub(super::bond::ESCALATE_FROM)
            .min(super::bond::ESCALATE_WINDOW as u64) as usize;
        let held = state.escalation_window.len();
        #[cfg(not(feature = "fast-mining"))]
        let over_held = held != expected;
        #[cfg(feature = "fast-mining")]
        let over_held = held > expected;
        if over_held {
            bail!(
                "the escalator's window holds {} entries at height {}, but {} blocks of it \
                 exist: the state was not rebuilt from this chain's headers",
                held,
                height,
                expected
            );
        }
        let premium = super::bond::escalated_premium(
            &state.escalation_window,
            batch.miner.as_ref().map(|a| a.bond_id),
            &escalation,
            previous_timestamps,
            batch.timestamp,
        );
        super::bond::escalated_target(&batch.target, premium)
    } else {
        batch.target
    };

    // 4. Bonds that can no longer sign leave the set before anything reads
    //    it: no timestamp this block or a later one may carry would make them
    //    eligible again.
    let mut base = state.clone();
    let mut removed = base
        .bonds
        .prune_expired(min_next_timestamp(previous_timestamps));

    // 4a. Relayed midstate headers, cheap checks first (their proofs of work
    //     are checked with the block's other proofs below). A heavier branch
    //     revokes every bond proven against a header it replaced.
    let mut relay_change = super::relay::RelayChange::default();
    // Where the relayed run starts, read before extending (which may prune
    // the entry it builds on out of the window).
    let relay_from = relay_start(&base, batch);
    if let Some(relayed) = &batch.relay {
        relay_change = base.relay.extend(relayed, batch.timestamp)?;
        if let Some(fork) = relay_change.fork_from {
            removed.extend(base.bonds.revoke_above(fork));
        }
    }

    // 4b. Registrations, against the relay as this block leaves it.
    super::bond::precheck_registrations(
        &base.bonds,
        &batch.registrations,
        &batch.target,
        batch.timestamp,
    )?;
    let registered: Vec<([u8; 32], super::bond::BondEntry)> = batch
        .registrations
        .iter()
        .map(|r| Ok((r.bond_id(), r.verify(&base.relay, &batch.target)?)))
        .collect::<Result<_>>()?;
    let mut bonds = base.bonds.clone();
    for (id, entry) in &registered {
        if bonds.insert(*id, *entry).is_some() {
            bail!("bond {} is already registered", hex::encode(id));
        }
    }

    // 5. Bonded mining. An authorisation is checked in full whenever a block
    //     carries one. From BONDED_MINING_FROM a block must carry one whenever
    //     a registered bond (one this block registers included) could sign
    //     it; while none can, it may be unsigned, and counts for a sliver.
    if !is_genesis {
        if batch.miner.is_some() {
            super::bond::check_miner_authorization(&bonds, &state.mw_midstate, batch)?;
        } else if height >= super::bond::BONDED_MINING_FROM
            && super::bond::any_can_sign(&bonds, batch.timestamp)
        {
            bail!("block {height} is unsigned, but a registered bond could sign it");
        }
    }

    // 5a. The chain weight the header claims, which headers-first sync went
    //     by, must be what fork choice gives the chain with this block: its
    //     work as far as the work cap allows, less what the per-bond cap
    //     withholds from its signer (or, unsigned, all but the sliver).
    let signer = batch.miner.as_ref().map(|auth| auth.bond_id);
    let work = calculate_work(&batch.target);
    let mut floor = base.work_floor.clone();
    let creditable = super::bond::cap_work(&mut floor, height, work);
    let (mut recent, mut times, mut counts) = (
        base.recent_signers.clone(),
        base.recent_times.clone(),
        base.signer_counts.clone(),
    );
    let credited = super::bond::credit_in_window(
        &mut recent,
        &mut times,
        &mut counts,
        &bonds,
        height,
        signer,
        creditable,
        batch.timestamp,
    );
    let window = super::bond::SignerWindow {
        signers: &recent,
        times: &times,
        counts: &counts,
    };

    // 5a-i. What the block's proof of work had to beat, checked before the
    //     claimed weight so a bad block is reported as what it is. From
    //     OVER_CAP_INVALID_FROM below ESCALATE_FROM the per-bond cap is a
    //     validity rule: a signed block whose bond has now signed more than
    //     its cap of its window (`bond::signed_in_window`: the last
    //     CAP_WINDOW blocks, this one included, less any stamped
    //     CAP_WINDOW_SECS or more before it) is invalid, not tapered, so no
    //     run of over-cap blocks can be on the chain. From ESCALATE_FROM the
    //     escalator replaces it: the cap is gone, and the block must instead
    //     beat its producer's escalated target — the base target divided by
    //     `2^premium` — which is what makes a bond's extra blocks cost real
    //     work rather than nothing. The check runs for the legacy and the
    //     LACT+ path alike, and whether or not a mining hash was pre-verified:
    //     it is about the header's own hash, not the body.
    if height >= super::bond::ESCALATE_FROM {
        let final_hash = batch
            .aux_pow
            .as_ref()
            .map_or(batch.extension.final_hash, |a| a.final_hash);
        if final_hash >= pow_target {
            let premium = super::bond::escalated_premium(
                &state.escalation_window,
                signer,
                &escalation,
                previous_timestamps,
                batch.timestamp,
            );
            bail!(
                "block {height} does not meet its bond's escalated proof-of-work target: \
                 its premium is {:.4} bits, so it must beat 2^{:.4} times the difficulty of \
                 the base target it claims (hash {}, target {})",
                premium as f64 / 65536.0,
                premium as f64 / 65536.0,
                hex::encode(final_hash),
                hex::encode(pow_target)
            );
        }
    } else {
        super::bond::check_signer_cap(signer, window, &bonds, height, batch.timestamp)?;
    }

    let weight = base.weight().saturating_add(credited);
    if batch.chain_weight != weight {
        bail!(
            "block claims chain weight {}, but the chain weighs {} with it",
            batch.chain_weight,
            weight
        );
    }

    // 5a-ii. What this block may mint. `credit_in_window` has just counted
    //     this block, so `signed_in_window` is `n`: the blocks of its window
    //     its bond signed, this one included. Over its cap the subsidy tapers
    //     as `reward × cap / n`, on the same test that just dropped an
    //     over-cap block's work to a sliver, and what is withheld is burned
    //     rather than paid to anyone. Unsigned blocks, and every block stamped
    //     before the mainnet switch, mint the full scheduled reward. From
    //     OVER_CAP_INVALID_FROM no valid block is over its cap (5a-i), so the
    //     taper withholds nothing there and this is always the full reward.
    let subsidy = if turns.exits_only(height) {
        // From activation the reward is minted into the PQ set, by the PQ
        // coinbase the payload requires. This half mints nothing: legacy supply
        // freezes at `H_PQ`, which is also what keeps the Pedersen audit balanced
        // with no legacy output being created.
        0
    } else {
        super::bond::subsidy_for(signer, window, &bonds, height, batch.timestamp)
    };

    // 5b. Contents: structure, balances, proofs and signatures.
    validate_block_contents(batch, height, skip_crypto, subsidy, relay_from)?;

    // 6. State transition and root.
    let mut next = apply_body(&base, &batch.body, batch.coinbase.as_ref(), subsidy)?;
    // A burn is value its owner gave up, and it is only legal where a PQ mint in
    // the same block receives it. `apply_body` cannot know that — it sees one
    // transaction, not a payload — so the rule lives here, where both halves are
    // in hand. A coinbase cannot burn either: its coins are new subsidy, and no
    // mint may be funded by them.
    if !allow_burns {
        if let Some(burn) = crate::core::lact::burn::first_in_batch(batch) {
            bail!(
                "this block carries legacy burn {} with no PQ mint to receive it",
                hex::encode(burn)
            );
        }
        if let Some(burn) = batch
            .coinbase
            .iter()
            .flat_map(|c| c.outputs.outputs.iter())
            .find(|o| crate::core::lact::burn::is_burn_marked(o))
        {
            bail!(
                "this block's coinbase burns {} : a burn must be legacy value, not new subsidy",
                hex::encode(burn.commitment)
            );
        }
    }
    next.bonds = bonds;
    next.effects = std::sync::Arc::new(BlockEffects {
        bonds_added: registered,
        bonds_removed: removed,
        relay_added: relay_change.added,
        relay_removed: relay_change.removed,
    });
    let expected_root = next.state_root();
    if batch.state_root != expected_root {
        bail!(
            "State root mismatch: expected {}, got {}",
            hex::encode(expected_root),
            hex::encode(batch.state_root)
        );
    }

    // 7. Finalize.
    next.mw_midstate = candidate_header.post_tx_midstate;
    next.header_hash = batch.extension.final_hash;
    next.chain_mmr.append(&batch.extension.final_hash, true);
    next.recent_signers = recent;
    next.recent_times = times;
    next.signer_counts = counts;
    // The escalator's window: this block's signer and the MTP-11 it was judged
    // against. Ours, not the batch's: `cand_mtp` is what the *parent* fixed,
    // which is exactly what `rebuild_escalation_window` recomputes from the
    // headers on load, so a restored node folds over the same numbers. Gated:
    // before the fork the window is empty, so a burst cannot carry debt across
    // it, and the length check above stays `height - ESCALATE_FROM`.
    if height >= super::bond::ESCALATE_FROM {
        next.escalation_window.push_back((signer, escalation.cand_mtp));
        if next.escalation_window.len() > super::bond::ESCALATE_WINDOW {
            next.escalation_window.pop_front();
        }
    }
    next.work_floor = floor;
    next.depth = next.depth.saturating_add(work);
    next.capped = next.capped.saturating_add(work - credited);
    debug_assert_eq!(next.weight(), weight);
    next.height = height + 1;
    next.timestamp = batch.timestamp;
    next.target = calculate_target(next.height, next.timestamp);
    *state = next;
    Ok(())
}

/// Fork choice: most cumulative work, then the lower midstate (midstate).
pub fn choose_best_state<'a>(a: &'a State, b: &'a State) -> &'a State {
    match a.weight().cmp(&b.weight()) {
        std::cmp::Ordering::Greater => a,
        std::cmp::Ordering::Less => b,
        std::cmp::Ordering::Equal => {
            if a.mw_midstate < b.mw_midstate {
                a
            } else {
                b
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_at_schedule_is_genesis_target() {
        let t = calculate_target(10, GENESIS_TIMESTAMP + 10 * TARGET_BLOCK_TIME);
        assert_eq!(t, GENESIS_TARGET);
    }

    #[test]
    fn asert_halves_and_doubles_per_half_life() {
        let at = |h: u64, extra: i64| {
            let ts = (GENESIS_TIMESTAMP as i64 + (h * TARGET_BLOCK_TIME) as i64 + extra) as u64;
            U256::from_big_endian(&calculate_target(h, ts))
        };
        let base = at(1000, 0);
        // One half-life slow: target doubles (easier), unless already at the ceiling.
        let slower = at(1000, ASERT_HALF_LIFE);
        let faster = at(1000, -ASERT_HALF_LIFE);
        let ceiling = U256::from_big_endian(&[0xff; 32]);
        assert!(slower == base * 2 || slower == ceiling);
        assert_eq!(faster, base / 2);
    }

    #[test]
    fn walk_activation_moves_the_target_by_the_shift() {
        let on_schedule = |h: u64| GENESIS_TIMESTAMP + h * TARGET_BLOCK_TIME;
        let last_chain = WALK_ACTIVATION_HEIGHT - 1;
        let before = calculate_target(last_chain, on_schedule(last_chain));
        let after = calculate_target(WALK_ACTIVATION_HEIGHT, on_schedule(WALK_ACTIVATION_HEIGHT));
        assert_eq!(before, GENESIS_TARGET);
        assert_eq!(
            U256::from_big_endian(&after),
            U256::from_big_endian(&GENESIS_TARGET) << (WALK_TARGET_SHIFT as usize)
        );
    }

    #[test]
    fn target_is_clamped() {
        assert_eq!(calculate_target(1, u64::MAX / 2), [0xff; 32]);
        assert_ne!(
            calculate_target(u64::MAX / 1_000, GENESIS_TIMESTAMP),
            [0u8; 32]
        );
    }

    #[test]
    fn timestamp_rules() {
        let now = 1_000_000;
        assert!(validate_timestamp(now + MAX_FUTURE_BLOCK_TIME, &[], now).is_ok());
        assert!(validate_timestamp(now + MAX_FUTURE_BLOCK_TIME + 1, &[], now).is_err());
        assert!(validate_timestamp(10, &[10], now).is_err());
        assert!(validate_timestamp(11, &[10], now).is_ok());
        let window: Vec<u64> = (100..111).collect();
        assert_eq!(min_next_timestamp(&window), 106);
        assert!(validate_timestamp(105, &window, now).is_err());
        assert!(validate_timestamp(106, &window, now).is_ok());
        assert!(validate_timestamp(u64::MAX, &[], u64::MAX - 1).is_ok());
    }

    /// Only a clock-relative refusal is excused, and the type survives being
    /// wrapped in context by callers.
    #[test]
    fn future_timestamps_are_told_apart_by_type() {
        let now = 1_000_000;
        let ahead = validate_timestamp(now + MAX_FUTURE_BLOCK_TIME + 1, &[], now).unwrap_err();
        assert!(is_future_timestamp(&ahead));
        assert!(is_future_timestamp(&ahead.context("header 7")));
        let stale = validate_timestamp(10, &[10], now).unwrap_err();
        assert!(!is_future_timestamp(&stale));
        assert!(!is_future_timestamp(&anyhow!(
            "timestamp mentioned in some other error"
        )));
    }

    #[test]
    fn work_is_monotone_in_difficulty() {
        let easy = [0xff; 32];
        let mut hard = [0xff; 32];
        hard[0] = 0x0f;
        assert!(calculate_work(&hard) > calculate_work(&easy));
        assert_eq!(calculate_work(&[0u8; 32]), 0);
    }

    #[test]
    fn fork_choice_prefers_depth_then_lower_midstate() {
        let mut a = State::genesis();
        let mut b = State::genesis();
        a.depth = 10;
        b.depth = 9;
        assert_eq!(choose_best_state(&a, &b).depth, 10);
        b.depth = 10;
        a.mw_midstate = [2; 32];
        b.mw_midstate = [1; 32];
        assert_eq!(choose_best_state(&a, &b).mw_midstate, [1; 32]);
    }

    #[test]
    fn genesis_applies() {
        let mut state = State::genesis();
        apply_batch(&mut state, Batch::genesis(), &[]).unwrap();
        assert_eq!(state.height, 1);
        assert_eq!(state.header_hash, Batch::genesis().extension.final_hash);
        assert_eq!(state.target, calculate_target(1, GENESIS_TIMESTAMP));
        state.verify_supply().unwrap();

        // A tampered genesis is refused.
        let mut fake = Batch::genesis().clone();
        fake.timestamp += 1;
        assert!(apply_batch(&mut State::genesis(), &fake, &[]).is_err());
    }
}

/// Adds a block's verified bond registrations
/// (`bond::BondRegistration::verify`) to the bond set. A bond is in the set
/// at most once; it leaves when it can no longer sign, or when the midstate
/// header it was proven against is replaced.
pub fn apply_registrations(
    next: &mut State,
    registered: &[([u8; 32], super::bond::BondEntry)],
) -> Result<()> {
    for (id, entry) in registered {
        if next.bonds.contains_key(id) {
            bail!("bond {} is already registered", hex::encode(id));
        }
        next.bonds.insert(*id, *entry);
    }
    Ok(())
}
