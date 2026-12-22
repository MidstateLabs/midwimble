//! Block templates: aggregate the chosen transactions, pay the coinbase,
//! commit to the resulting state, and hand the miner a header hash to grind.
//!
//! Mirrors midstate's `build_template_prefix` / `finish_template` split in
//! `node.rs`, reduced to the MimbleWimble case. The state root comes from
//! [`apply_body`], the same function consensus uses, so a template can never
//! disagree with validation about it.

use super::bond::{
    authorization_message, check_miner_authorization, BondRegistration, MinerAuth, MinerBond,
    BONDED_MINING_FROM,
};
use super::extension::create_extension_at;
use super::lact::coin::Coin;
use super::lact::stealth::PqAddress;
use super::lact::tx::{LactKind, LactTx, PayRef};
use super::lact::{LactContext, RngCore};
use super::mw::{build_coinbase_with, PayoutReceipt, StealthAddress, Transaction};
use super::relay::{
    MidstateHeaders, Relay, RelayFeed, RelayHeaders, RELAY_MAX_FUTURE, RELAY_WEIGHT_PER_HEADER,
};
use super::state::{
    apply_body, current_timestamp, min_next_timestamp, validate_block_contents,
    validate_lact_contents_with_burns,
};
use super::types::*;
use anyhow::{anyhow, bail, Result};

#[derive(Clone, Debug)]
pub struct BlockTemplate {
    /// The batch with a zeroed extension.
    pub batch: Batch,
    /// What `extension.final_hash` must be derived from.
    pub mining_hash: [u8; 32],
    pub height: u64,
    pub fees: u64,
    /// What this block's coinbase may mint: the scheduled reward, less
    /// whatever the per-bond cap tapered away (`bond::capped_subsidy`). A
    /// pool proportions its payouts against this, not against the schedule,
    /// or it pays out more than the block actually mints.
    pub subsidy: u64,
    /// Post-quantum transactions this block carries, in order.
    ///
    /// Empty for every template built before this pass, and for every template
    /// whose producer has no PQ transactions to mine: an empty vector folds
    /// nothing into `mining_hash`, so such a template is byte-identical to the
    /// legacy one. Non-empty only through [`BlockTemplate::with_lact`], which
    /// is what keeps `mining_hash` consistent with the payload.
    pub lact_txs: Vec<LactTx>,
    /// The target the block's proof of work must beat.
    ///
    /// The base ASERT target (`batch.target`) unless the producer's bond owes
    /// an escalator premium (`bond::escalated_target`), in which case it is
    /// that target divided by `2^premium`. `batch.target` is always the base
    /// target: the header claims it, and the block's work — fork choice,
    /// `depth`, `cap_work` — is the base work, whatever this says.
    pub pow_target: [u8; 32],
    /// What this block's PQ coinbase mints, when the reward is PQ-only
    /// (`turnstile::Turnstile::exits_only`). `None` before activation, where
    /// the legacy coinbase mints `subsidy` instead. Pools report it as the
    /// block's reward, which before this was `0 + fees`.
    pub pq_reward: Option<u64>,
}

impl BlockTemplate {
    /// Attaches a solved extension.
    pub fn seal(&self, extension: Extension) -> Batch {
        let mut batch = self.batch.clone();
        batch.extension = extension;
        batch
    }

    /// Attaches a merged-mining proof (the block's work is in a midstate block).
    pub fn seal_aux(&self, aux: crate::core::auxpow::AuxPow) -> Batch {
        let mut batch = self.batch.clone();
        batch.extension = Extension {
            nonce: 0,
            final_hash: aux.block_id(&self.mining_hash),
        };
        batch.aux_pow = Some(aux);
        batch
    }

    /// Single-threaded grind for tests and tiny devnets, under the proof of
    /// work this template's height asks for: its escalated target from
    /// `bond::ESCALATE_FROM`, the base target before.
    pub fn mine_blocking(&self) -> Batch {
        let target = self.pow_target;
        let mut nonce = 0u64;
        loop {
            let ext = create_extension_at(self.height, self.mining_hash, nonce);
            if ext.final_hash < target {
                return self.seal(ext);
            }
            nonce = nonce.wrapping_add(1);
        }
    }

    /// The PQ commitment this template's payload makes, or `None` when it
    /// carries none.
    ///
    /// # Postconditions
    /// - `Ok(None)` for a template with no PQ transactions, so a miner that
    ///   asks before building a header learns it is a legacy block.
    pub fn pq_root(&self) -> Result<Option<[u8; 32]>> {
        lact_root(&self.lact_txs)
    }

    /// Attaches PQ transactions, re-deriving `mining_hash` over them.
    ///
    /// Exists as the one place a template gains a PQ payload, because the
    /// payload changes what the proof of work must commit to: `mining_hash`
    /// covers the legacy body *and* the PQ commitment, so a template whose
    /// payload was set without this would hand a miner a hash no node accepts.
    ///
    /// # Postconditions
    /// - For `txs.is_empty()`, the template is returned unchanged: the same
    ///   `mining_hash`, the same `batch`, the same bytes as before this pass.
    /// - Otherwise `mining_hash` folds [`lact_root`] into the post-transaction
    ///   midstate exactly as [`fold_block_pq`] does at validation, and the
    ///   payload is held for [`BlockTemplate::seal_lact`].
    /// - The payload is trimmed (see [`fit_payload`]) so that the serialized
    ///   block is within [`MAX_LACT_SUBMIT_BYTES`]: a template that fills the PQ
    ///   byte budget beside a large legacy half would otherwise be a block no
    ///   node accepts.
    /// - `Err` if the payload breaks `validate_lact_contents_with_burns` for this
    ///   height, if not even a coinbase fits under the cap, or if a transaction
    ///   cannot be encoded; the template is consumed either way.
    pub fn with_lact(mut self, txs: Vec<LactTx>) -> Result<BlockTemplate> {
        if txs.is_empty() {
            self.lact_txs = Vec::new();
            return Ok(self);
        }
        let txs = fit_payload(&self.batch, txs)?;
        // The template's own legacy body may carry a burn the payload mints
        // against, so the cap is checked with the burns this body holds.
        let burns = crate::core::lact::burn::burns_in(&self.batch)?;
        // The velocity cap is consensus (`Turnstile::check_burn_limits`, at the
        // block's height). A template over it is a block no node accepts, so it
        // is refused here rather than handed to a miner to grind.
        let burned = crate::core::lact::burn::total_burned(&burns)?;
        // Ask the same policy the validator asks (`Turnstile::check_burn_limits`
        // reads `burn_budget`), so a template and the apply path cannot read two
        // different caps: one schedule, one answer, and no second formula here.
        let turns = crate::core::turnstile::Turnstile::default();
        let cap = turns.burn_budget(self.height);
        if burned > cap {
            bail!(
                "this template burns {burned}, over the {cap} a block at {} may burn",
                self.height
            );
        }
        validate_lact_contents_with_burns(&txs, self.height, &burns, &turns)?;
        let root = lact_root(&txs)?.expect("a non-empty payload has a root");
        let mut header = self.batch.header();
        header.height = self.height;
        header.post_tx_midstate =
            fold_block_pq(&self.batch.prev_midstate, &self.batch, Some(root));
        self.mining_hash = compute_header_hash(&header);
        self.lact_txs = txs;
        Ok(self)
    }

    /// Attaches a solved extension, keeping the PQ payload.
    ///
    /// # Postconditions
    /// - The returned block's header, midstate and mining hash are those this
    ///   template promised, so its proof of work commits to `lact_txs`.
    pub fn seal_lact(&self, extension: Extension) -> LactBatch {
        LactBatch {
            batch: self.seal(extension),
            txs: self.lact_txs.clone(),
        }
    }

    /// [`BlockTemplate::mine_blocking`] for a template with a PQ payload.
    pub fn mine_blocking_lact(&self) -> LactBatch {
        LactBatch {
            batch: self.mine_blocking(),
            txs: self.lact_txs.clone(),
        }
    }
}

/// `txs`, less whatever the block's serialized envelope cannot hold.
///
/// A PQ block is submitted, relayed and stored as one [`LactBatch::to_bytes`]
/// envelope, and every path that takes one bounds it by
/// [`MAX_LACT_SUBMIT_BYTES`] (`/lact/submit` decodes nothing larger). The PQ
/// budget [`MAX_LACT_BLOCK_BYTES`] counts only the transactions, so it is not a
/// bound on the block: a legacy half that serializes larger than
/// [`MAX_BLOCK_WEIGHT`] bytes — a relayed midstate header is 144 bytes for its
/// 4 units of weight — leaves less room than the PQ budget assumes.
///
/// # Postconditions
/// - `Ok(txs)` unchanged when the envelope already fits.
/// - Otherwise [`LactKind::Transfer`]s are dropped from the back, one at a
///   time, until it does. The coinbase and every [`LactKind::Mint`] stay: a
///   burn in the body is only valid in a block whose payload mints it, and the
///   coinbase is what makes the block PQ. Dropped transfers are not consumed
///   anywhere — the pool keeps them — so they wait for a later block instead of
///   making this template invalid.
/// - `Err` when even the coinbase and mints do not fit: no payload can make
///   this block acceptable.
fn fit_payload(batch: &Batch, mut txs: Vec<LactTx>) -> Result<Vec<LactTx>> {
    loop {
        let len = LactBatch::serialized_len(batch, &txs)?;
        if len <= MAX_LACT_SUBMIT_BYTES {
            return Ok(txs);
        }
        let Some(pos) = txs.iter().rposition(|tx| tx.kind == LactKind::Transfer) else {
            bail!(
                "no PQ block can be built on this body: its legacy half plus the coinbase and \
                 mints serialize to {len} bytes, over the {MAX_LACT_SUBMIT_BYTES} a block may be"
            );
        };
        txs.remove(pos);
    }
}

/// A copy of `template` with `extra` in its coinbase, signed again under the
/// same bond, and its mining hash. Pools give each miner such a copy, binding
/// its work to the miner: a nonce found for one copy is worthless for any
/// other. Only the coinbase's `extra` and the signature change; outputs,
/// state root and everything else stay as they were.
///
/// A template with no legacy coinbase (from activation the reward is the PQ
/// one, which has no `extra` to bind) has nothing to bind, but it may still
/// need its bond signature: every registered bond's block must be signed, so
/// the copy is re-signed even when there is no coinbase to patch.
pub fn rebind(
    template: &BlockTemplate,
    extra: [u8; 32],
    bond: Option<&MinerBond>,
) -> Result<BlockTemplate> {
    let mut batch = template.batch.clone();
    if let Some(coinbase) = batch.coinbase.as_mut() {
        coinbase.extra = extra;
    } else if template.batch.miner.is_none() && template.lact_txs.is_empty() {
        // Nothing to bind and nothing to sign: the template is its own copy.
        return Ok(template.clone());
    }
    if let Some(auth) = &template.batch.miner {
        let bond =
            bond.ok_or_else(|| anyhow!("the template is signed but no mining bond is configured"))?;
        let message = authorization_message(&batch.prev_midstate, &batch);
        batch.miner = Some(MinerAuth {
            bond_id: auth.bond_id,
            signature: bond.sign(&message),
        });
    }
    let mut header = batch.header();
    header.height = template.height;
    // A template that carries a PQ payload commits to it as well, and the new
    // coinbase moves the legacy half of that fold: recompute it, or the pool
    // would hand its miners a hash no node accepts.
    if !template.lact_txs.is_empty() {
        let root = lact_root(&template.lact_txs)?.expect("a non-empty payload has a root");
        header.post_tx_midstate = fold_block_pq(&batch.prev_midstate, &batch, Some(root));
    }
    Ok(BlockTemplate {
        mining_hash: compute_header_hash(&header),
        batch,
        height: template.height,
        fees: template.fees,
        subsidy: template.subsidy,
        lact_txs: template.lact_txs.clone(),
        // Neither depends on the coinbase: the escalated target is fixed by
        // the bond's window and the parent, and the PQ mint is the schedule's
        // figure. Carried unchanged so a pool's copy is judged like its own.
        pow_target: template.pow_target,
        pq_reward: template.pq_reward,
    })
}

/// Block weight kept free for a registration when choosing what to relay.
const REGISTRATION_ROOM: u64 = 256;

/// What a producer hears when its own bond's registration fails against
/// `relay` with `e`: a proof gone stale needs taking afresh (and `e`, which
/// may say to relay the header, is beside the point), while one the relay has
/// not yet buried needs headers relayed above it.
fn registration_not_ready(
    registration: &BondRegistration,
    relay: &Relay,
    e: anyhow::Error,
) -> anyhow::Error {
    if registration.proof_is_stale(relay) {
        anyhow!(
            "the mining bond's registration can no longer verify: its proof is against midstate \
             height {}, and the relay (midstate heights {}..={}) no longer holds that header. The \
             bond coin is still locked, so a fresh proof registers it: re-run `midwimble bond \
             register`, which takes a new proof when the old one has gone stale, then restart the \
             node with the updated bond file",
            registration.proof.midstate_height,
            relay.base().height,
            relay.tip().height
        )
    } else {
        anyhow!(
            "the mining bond's registration does not verify yet ({e:#}): the relay must hold its \
             midstate header under a day of midwimble's work. Run the node with --midstate-rpc, \
             or re-run `midwimble bond register` so the bond file carries the headers, then \
             restart the node"
        )
    }
}

/// The midstate headers a block on `state` timestamped `timestamp` should
/// relay, in at most `room` headers: what the producer's feed, or else its
/// bonds' own headers, have that extends the chain's relay and the relay
/// would accept. A run stops before any header timestamped too far past the
/// block ([`RELAY_MAX_FUTURE`]); a later block relays it.
fn choose_relay(
    state: &State,
    feed: Option<&RelayFeed>,
    bond: Option<&MinerBond>,
    room: usize,
    timestamp: u64,
) -> Option<RelayHeaders> {
    let accepts = |run: &RelayHeaders| state.relay.clone().extend(run, timestamp).is_ok();
    let latest = timestamp.saturating_add(RELAY_MAX_FUTURE);
    let trimmed = |mut run: RelayHeaders| {
        let fits = run
            .headers
            .iter()
            .take(room)
            .take_while(|h| h.timestamp <= latest)
            .count();
        run.headers.truncate(fits);
        (!run.headers.is_empty()).then_some(run)
    };
    if let Some(run) = feed
        .and_then(|f| f.next_for(&state.relay))
        .and_then(trimmed)
    {
        if accepts(&run) {
            return Some(run);
        }
    }
    // The bonds' own headers, for registrations the relay cannot back yet.
    let carried: Vec<&MidstateHeaders> = bond
        .into_iter()
        .flat_map(|b| {
            std::iter::once((b.bond_id, b.midstate.as_ref()))
                .chain(b.co_bonds.iter().map(|c| (c.bond_id, c.midstate.as_ref())))
        })
        .filter(|(id, _)| !state.bonds.contains_key(id))
        .filter_map(|(_, headers)| headers)
        .collect();
    for headers in carried {
        let mut own = RelayFeed::default();
        own.add(headers, true);
        if let Some(run) = own.next_for(&state.relay).and_then(trimmed) {
            if accepts(&run) {
                return Some(run);
            }
        }
    }
    None
}

/// Whether a block this producer builds may carry a bond registration.
///
/// The producer's own bond, then its co-bonds', ride in its blocks until the
/// chain has them, one a block. A registration is a UTXO proof of 256
/// siblings — about 8.7 KB — and no migration budget reserves it, so a block
/// that carries one cannot also carry a full-size migration: the envelope
/// would exceed [`MAX_LACT_SUBMIT_BYTES`](crate::core::types::MAX_LACT_SUBMIT_BYTES)
/// and `BlockTemplate::with_lact` would refuse the block, stopping the
/// producer. Selection asks this first and lets the registration ride; the
/// migration waits a block.
///
/// A registration past its eligibility never registers
/// ([`Bond::eligible_at`](crate::core::bond::Bond::eligible_at) runs down with
/// time), so it does not hold migrations back.
pub fn may_register(state: &State, bond: Option<&MinerBond>) -> bool {
    let now = crate::core::state::current_timestamp();
    bond.into_iter()
        .flat_map(|b| {
            std::iter::once((b.bond_id, b.registration.as_ref())).chain(
                b.co_bonds
                    .iter()
                    .map(|c| (c.bond_id, c.registration.as_ref())),
            )
        })
        .filter(|(id, _)| !state.bonds.contains_key(id))
        .filter_map(|(_, r)| r)
        .any(|r| r.eligible_at(now))
}

/// The block weight a block on `state` paying `payouts` coinbase outputs has
/// left for transactions: what its coinbase kernel, the next registration
/// the producer's bonds carry (its own, then its co-bonds', one a block until
/// the chain has them) and the midstate headers `feed` would relay leave
/// over.
pub fn transaction_budget(
    state: &State,
    payouts: usize,
    bond: Option<&MinerBond>,
    feed: Option<&RelayFeed>,
) -> u64 {
    let registration = bond
        .into_iter()
        .flat_map(|b| {
            std::iter::once((b.bond_id, b.registration.as_ref())).chain(
                b.co_bonds
                    .iter()
                    .map(|c| (c.bond_id, c.registration.as_ref())),
            )
        })
        .filter(|(id, _)| !state.bonds.contains_key(id))
        .find_map(|(_, r)| r)
        .map_or(0, |r| r.weight());
    let relay = feed
        .and_then(|f| f.next_for(&state.relay))
        .map_or(0, |r| r.weight());
    MAX_BLOCK_WEIGHT
        .saturating_sub((payouts as u64).saturating_mul(OUTPUT_WEIGHT))
        .saturating_sub(KERNEL_WEIGHT)
        .saturating_sub(registration)
        .saturating_sub(relay)
}

/// Picks transactions greedily by fee per weight until the block is full,
/// skipping any that conflict with one already chosen or that are not yet
/// valid at `height`.
pub fn select_transactions(
    candidates: &[Transaction],
    height: u64,
    weight_budget: u64,
) -> Vec<Transaction> {
    let mut order: Vec<&Transaction> = candidates.iter().collect();
    order.sort_by(|a, b| {
        let ra = a.fee().unwrap_or(0) as u128 * b.weight().max(1) as u128;
        let rb = b.fee().unwrap_or(0) as u128 * a.weight().max(1) as u128;
        rb.cmp(&ra)
    });
    let mut chosen = Vec::new();
    let mut used = 0u64;
    let mut spent = std::collections::HashSet::new();
    let mut created = std::collections::HashSet::new();
    let mut kernels = std::collections::HashSet::new();
    for tx in order {
        if tx.lock_height() > height || used + tx.weight() > weight_budget {
            continue;
        }
        let conflicts = tx
            .input_commitments()
            .any(|c| spent.contains(c) || created.contains(c))
            || tx
                .output_commitments()
                .any(|c| created.contains(c) || spent.contains(c))
            || tx.kernel_ids().iter().any(|k| kernels.contains(k));
        if conflicts {
            continue;
        }
        spent.extend(tx.input_commitments().copied());
        created.extend(tx.output_commitments().copied());
        kernels.extend(tx.kernel_ids());
        used += tx.weight();
        chosen.push(tx.clone());
    }
    chosen
}

/// Builds a template on top of `state` paying everything to `payout`.
///
/// `txs` must already be individually valid; the caller (mempool) is
/// responsible for that. Transactions that turn out to conflict with chain
/// state make the whole template fail, so callers should pre-filter.
pub fn build_template(
    state: &State,
    previous_timestamps: &[u64],
    txs: &[Transaction],
    payout: &StealthAddress,
    timestamp: Option<u64>,
) -> Result<BlockTemplate> {
    Ok(build_template_with(
        state,
        previous_timestamps,
        txs,
        &[(*payout, 1)],
        [0u8; 32],
        timestamp,
    )?
    .0)
}

/// Splits `total` in proportion to weight, without per-address minimums.
/// Floors each exact entitlement, then assigns the remaining base units to
/// the largest fractional entitlements. Ties follow the input order.
/// Zero-valued outputs are omitted. Payees can be addresses or anything
/// standing for them (the pool's audit splits by hashed owner id).
pub fn split_by_weight<K: Copy>(total: u64, weights: &[(K, u64)]) -> Result<Vec<(K, u64)>> {
    let sum: u128 = weights.iter().map(|(_, w)| *w as u128).sum();
    if sum == 0 {
        bail!("payout weights sum to zero");
    }
    let mut out = Vec::with_capacity(weights.len());
    let mut remainders = Vec::with_capacity(weights.len());
    let mut paid = 0u64;
    for (address, weight) in weights {
        // The product of two u64 values fits in u128, even at their maxima.
        let numerator = total as u128 * *weight as u128;
        let whole = (numerator / sum) as u64;
        out.push((*address, whole));
        remainders.push(numerator % sum);
        paid += whole;
    }
    // Sum of floors <= total; at most weights.len() - 1 units remain.
    let mut order: Vec<usize> = (0..weights.len()).collect();
    order.sort_by(|&a, &b| remainders[b].cmp(&remainders[a]).then_with(|| a.cmp(&b)));
    for index in order.into_iter().take((total - paid) as usize) {
        out[index].1 += 1;
    }
    out.retain(|(_, value)| *value > 0);
    Ok(out)
}

/// [`build_template`] with the reward split across weighted payouts and
/// miner data in the coinbase `extra` field. Also returns one receipt per
/// surviving payout, in coinbase output order.
pub fn build_template_with(
    state: &State,
    previous_timestamps: &[u64],
    txs: &[Transaction],
    payouts: &[(StealthAddress, u64)],
    extra: [u8; 32],
    timestamp: Option<u64>,
) -> Result<(BlockTemplate, Vec<(StealthAddress, PayoutReceipt)>)> {
    build_template_bonded(
        state,
        previous_timestamps,
        txs,
        payouts,
        extra,
        timestamp,
        None,
    )
}

/// [`build_template_with`], mined under `bond`: the block carries the bond's
/// registration until the chain has it, and is signed by its mining key.
pub fn build_template_bonded(
    state: &State,
    previous_timestamps: &[u64],
    txs: &[Transaction],
    payouts: &[(StealthAddress, u64)],
    extra: [u8; 32],
    timestamp: Option<u64>,
    bond: Option<&MinerBond>,
) -> Result<(BlockTemplate, Vec<(StealthAddress, PayoutReceipt)>)> {
    build_template_relayed(
        state,
        previous_timestamps,
        txs,
        payouts,
        extra,
        timestamp,
        bond,
        None,
    )
}

/// [`build_template_bonded`] that also relays midstate headers from `feed`
/// (a producer's midstate node) where the chain's relay lacks them. Headers
/// the bond and its co-bonds carry for their own registrations are relayed
/// too when needed.
#[allow(clippy::too_many_arguments)]
pub fn build_template_relayed(
    state: &State,
    previous_timestamps: &[u64],
    txs: &[Transaction],
    payouts: &[(StealthAddress, u64)],
    extra: [u8; 32],
    timestamp: Option<u64>,
    bond: Option<&MinerBond>,
    feed: Option<&RelayFeed>,
) -> Result<(BlockTemplate, Vec<(StealthAddress, PayoutReceipt)>)> {
    let height = state.height;
    if height == 0 {
        bail!("genesis is not mined");
    }
    // From activation the reward is minted by the PQ coinbase the payload
    // carries, and a legacy coinbase is invalid (`Turnstile::check_legacy_body`),
    // so no legacy payout is built — the caller's addresses are irrelevant.
    let legacy_reward = !crate::core::turnstile::Turnstile::default().exits_only(height);
    if legacy_reward
        && (payouts.is_empty() || payouts.len() > crate::core::mw::crypto::MAX_GROUP_OUTPUTS)
    {
        bail!(
            "a coinbase pays 1..={} addresses",
            crate::core::mw::crypto::MAX_GROUP_OUTPUTS
        );
    }
    let timestamp = timestamp
        .unwrap_or_else(|| current_timestamp().max(min_next_timestamp(previous_timestamps)));
    // Bonds that can no longer sign leave the set before the block is built,
    // exactly as `apply_batch` removes them.
    let mut pruned = state.clone();
    pruned
        .bonds
        .prune_expired(min_next_timestamp(previous_timestamps));
    let state = &pruned;

    // The escalator's parent-fixed inputs, from the parent alone: its MTP-11,
    // the eligible bonds in use *before* this block's registrations (so a block
    // cannot register a bond and dilute its own premium), and whether the
    // escalator is active here. `state::apply_batch` computes the same three
    // the same way, which is what keeps a template and its validation in step.
    let escalation = crate::core::bond::escalation_inputs(
        &state.bonds,
        &state.recent_signers,
        previous_timestamps,
        height,
    );

    let body = Transaction::aggregate(txs)?;
    let fees = body.fee()?;
    let amount = if legacy_reward {
        block_reward(height)
            .checked_add(fees)
            .ok_or_else(|| anyhow!("reward overflow"))?
    } else {
        // The PQ coinbase mints the reward, and it must be exactly the
        // schedule's figure: a legacy fee or reward here would have no one to
        // claim it.
        0
    };
    // After the last coin is issued, a block with no fees pays nobody and
    // carries no coinbase at all (`state::validate_block_contents`).
    let (coinbase, receipts) = if amount == 0 {
        (None, Vec::new())
    } else {
        let split = split_by_weight(amount, payouts)?;
        let (cb, receipts) = build_coinbase_with(&split, extra)?;
        let receipts: Vec<(StealthAddress, PayoutReceipt)> =
            split.iter().map(|(a, _)| *a).zip(receipts).collect();
        (Some(cb), receipts)
    };

    // Midstate headers to relay: whatever the producer's feed and its bonds'
    // own headers have that extends the chain's relay, in the room the block
    // has left (a registration may still need some).
    let used = body.weight()
        + coinbase
            .as_ref()
            .map_or(0, crate::core::mw::Coinbase::weight)
        + REGISTRATION_ROOM;
    let room = (MAX_BLOCK_WEIGHT.saturating_sub(used) / RELAY_WEIGHT_PER_HEADER) as usize;
    let relay = choose_relay(state, feed, bond, room, timestamp);
    let mut relayed = state.clone();
    if let Some(r) = &relay {
        let change = relayed
            .relay
            .extend(r, timestamp)
            .expect("choose_relay only proposes runs the relay accepts");
        if let Some(fork) = change.fork_from {
            relayed.bonds.revoke_above(fork);
        }
    }
    let state_after_relay = &relayed;

    // The producer's own registration, until the chain has it: it must verify
    // against the relay as this block leaves it. Until it does, the block
    // can only be mined unsigned, which the chain allows while no registered
    // bond could sign it (checked below).
    let mut registrations: Vec<BondRegistration> = Vec::new();
    let mut not_ready: Option<anyhow::Error> = None;
    // The producer's own bond can no longer sign at all: smaller than the
    // network now asks (its early phase over), or its lock run down. It is
    // not waiting for anything, so it does not hold up its co-bonds.
    let mut retired = false;
    if let Some(b) = bond.filter(|b| !state_after_relay.bonds.contains_key(&b.bond_id)) {
        match &b.registration {
            // Eligibility only runs down with time (`Bond::eligible_at`): a
            // bond that cannot sign now never can again.
            Some(registration) if !registration.eligible_at(timestamp) => retired = true,
            Some(registration) => {
                let relay = &state_after_relay.relay;
                let ready = crate::core::bond::precheck_registrations(
                    &state_after_relay.bonds,
                    std::slice::from_ref(registration),
                    &state.target,
                    timestamp,
                )
                .map_err(|e| anyhow!("the mining bond cannot be registered now: {e:#}"))
                .and_then(|()| {
                    registration
                        .verify(relay, &state.target)
                        .map(|_| ())
                        .map_err(|e| registration_not_ready(registration, relay, e))
                });
                match ready {
                    Ok(()) => registrations.push(registration.clone()),
                    Err(e) => not_ready = Some(e),
                }
            }
            None => {
                not_ready = Some(anyhow!(
                "the mining bond is not registered on this chain and no registration is configured"
            ))
            }
        }
    }
    // Co-bonds' registrations ride along too, one a block, once the
    // producer's own bond is on chain (or can never be). One the chain would
    // refuse is skipped rather than allowed to stop this producer mining.
    if registrations.is_empty() && not_ready.is_none() {
        if let Some(b) = bond {
            let pending = b
                .co_bonds
                .iter()
                .filter(|c| !state_after_relay.bonds.contains_key(&c.bond_id))
                .filter_map(|c| c.registration.as_ref())
                .find(|r| {
                    crate::core::bond::precheck_registrations(
                        &state_after_relay.bonds,
                        std::slice::from_ref(*r),
                        &state.target,
                        timestamp,
                    )
                    .is_ok()
                        && r.verify(&state_after_relay.relay, &state.target).is_ok()
                });
            if let Some(r) = pending {
                registrations.push(r.clone());
            }
        }
    }
    let registered: Vec<([u8; 32], crate::core::bond::BondEntry)> = registrations
        .iter()
        .map(|r| {
            Ok((
                r.bond_id(),
                r.verify(&state_after_relay.relay, &state.target)?,
            ))
        })
        .collect::<Result<_>>()?;

    // The bond set this block leaves behind. Both the signer and the cap its
    // pay is judged against have to be settled before the coinbase is built,
    // so the registrations this block carries are folded in here rather than
    // waiting for `apply_registrations` below (which repeats the duplicate
    // check and is where a clash is reported).
    let mut bonds_after = state_after_relay.bonds.clone();
    for (id, entry) in &registered {
        bonds_after.insert(*id, *entry);
    }

    // The signer: whichever of the producer's bonds can sign, or none. From
    // BONDED_MINING_FROM a block must be signed whenever any registered bond
    // could sign it (`state::apply_batch`), so a producer none of whose bonds
    // can sign mines only while no other bond can either. A producer with a
    // bond holds to that before then too, rather than mine unsigned blocks
    // its bond was configured to sign.
    // Each bond's share of the window this block will be judged by, before
    // it joins: from OVER_CAP_INVALID_FROM, signatures a day older than this
    // block's timestamp have left it (`bond::quota_used`).
    let used = crate::core::bond::quota_used(
        &state.recent_signers,
        &state.recent_times,
        height,
        timestamp,
    );
    let signer = bond.and_then(|b| {
        b.signer_for(
            &bonds_after,
            &used,
            timestamp,
            Some((&state.escalation_window, &escalation)),
        )
    });
    if signer.is_none()
        && (bond.is_some() || height >= BONDED_MINING_FROM)
        && crate::core::bond::any_can_sign(&bonds_after, timestamp)
    {
        return Err(not_ready.unwrap_or_else(|| match bond {
            Some(_) if retired => anyhow!(
                "this producer's mining bond is not eligible at this block's time and never will \
                 be again (smaller than the network now requires, or its lock ends too soon); \
                 none of its co-bonds can sign, and other registered bonds can: lock and \
                 register a new bond"
            ),
            Some(_) => anyhow!(
                "none of this producer's bonds can sign at this time, and other registered bonds can"
            ),
            None => anyhow!(
                "bonded mining is required from height {BONDED_MINING_FROM}: configure a mining bond"
            ),
        }));
    }
    // The chain weight the header claims: the block's work as far as the
    // work cap allows, less what the per-bond cap withholds from its signer
    // (or, unsigned, all but the sliver).
    let mut floor = state.work_floor.clone();
    let work = crate::core::state::calculate_work(&state.target);
    let creditable = crate::core::bond::cap_work(&mut floor, height, work);
    let (mut recent, mut times, mut counts) = (
        state.recent_signers.clone(),
        state.recent_times.clone(),
        state.signer_counts.clone(),
    );
    let credited = crate::core::bond::credit_in_window(
        &mut recent,
        &mut times,
        &mut counts,
        &bonds_after,
        height,
        signer,
        creditable,
        timestamp,
    );
    let window = crate::core::bond::SignerWindow {
        signers: &recent,
        times: &times,
        counts: &counts,
    };

    // From OVER_CAP_INVALID_FROM a block over its bond's cap is invalid
    // (`bond::check_signer_cap`, the same check `state::apply_batch` makes),
    // so a producer refuses to build one rather than spend work on a block
    // every upgraded node rejects. The signer is whichever of the producer's
    // bonds has used least of the window (`MinerBond::signer_for`), and the
    // cap is the same whichever signs (`bond::next_signer_cap`), so if it is
    // over its cap every one of them is: the producer can mine again once
    // its oldest signatures in the window are a day old, or once other
    // blocks have moved the window past them, or with more bonds registered.
    //
    // From ESCALATE_FROM the cap is no longer a validity rule: the escalator
    // is, and it is paid in proof of work rather than refused
    // (`bond::escalated_target`), so there is nothing to refuse here.
    if height < crate::core::bond::ESCALATE_FROM {
        crate::core::bond::check_signer_cap(signer, window, &bonds_after, height, timestamp)
            .map_err(|e| {
                anyhow!(
                    "{e:#}. Every bond this producer can sign with is at its cap: it can mine again \
                     once its oldest signatures in the window are {} seconds old or other \
                     producers' blocks have moved the window past them, or with more bonds \
                     registered",
                    crate::core::bond::CAP_WINDOW_SECS
                )
            })?;
    }

    // What this block may mint, by the rule `state::apply_batch` will judge
    // it against: `credit_in_window` has just counted this block, so
    // `signed_in_window` is `n`. Past the cap the subsidy tapers and the
    // remainder is burned, so the coinbase paid above -- which claimed the
    // whole scheduled reward -- has to be paid again at the lower figure, or
    // the chain rejects this producer's own block.
    let subsidy = if legacy_reward {
        crate::core::bond::subsidy_for(signer, window, &bonds_after, height, timestamp)
    } else {
        // Rewards are PQ-only from activation; the legacy half mints nothing
        // (`state::apply_batch` computes the same zero).
        0
    };
    // Re-pay the coinbase at the tapered figure. It can only ever shrink (a
    // smaller total drops payouts, never adds them), so the block cannot
    // outgrow the room the relay was chosen for: a lighter coinbase leaves
    // headers unrelayed, never a block over weight.
    let (coinbase, receipts) = if !legacy_reward || subsidy == block_reward(height) {
        (coinbase, receipts)
    } else {
        let amount = subsidy
            .checked_add(fees)
            .ok_or_else(|| anyhow!("reward overflow"))?;
        if amount == 0 {
            (None, Vec::new())
        } else {
            let split = split_by_weight(amount, payouts)?;
            let (cb, cb_receipts) = build_coinbase_with(&split, extra)?;
            let cb_receipts: Vec<(StealthAddress, PayoutReceipt)> =
                split.iter().map(|(a, _)| *a).zip(cb_receipts).collect();
            (Some(cb), cb_receipts)
        }
    };

    // The proof of work this block must carry: the base target, divided by
    // `2^premium` from ESCALATE_FROM. `batch.target` stays the base target —
    // the header claims it and fork choice weighs the base work — and this is
    // what a miner grinds (`BlockTemplate::pow_target`).
    let premium = crate::core::bond::escalated_premium(
        &state.escalation_window,
        signer,
        &escalation,
        previous_timestamps,
        timestamp,
    );
    let pow_target = crate::core::bond::escalated_target(&state.target, premium);
    // The reward the PQ coinbase mints, when the reward is PQ-only: the
    // schedule's figure, which `lact` validation checks `v_in` against exactly.
    let pq_reward = (!legacy_reward).then(|| block_reward(height));

    let mut next = apply_body(state_after_relay, &body, coinbase.as_ref(), subsidy)?;
    super::state::apply_registrations(&mut next, &registered)?;
    let state_root = next.state_root();
    let mut batch = Batch {
        prev_midstate: state.mw_midstate,
        prev_header_hash: state.header_hash,
        body,
        coinbase,
        registrations,
        miner: None,
        relay,
        chain_weight: state.weight().saturating_add(credited),
        extension: Extension {
            nonce: 0,
            final_hash: [0u8; 32],
        },
        timestamp,
        target: state.target,
        state_root,
        aux_pow: None,
    };
    // Structural self-check (skip proofs: they were verified on admission and
    // the coinbase was just built here).
    validate_block_contents(
        &batch,
        height,
        true,
        subsidy,
        super::state::relay_start(state, &batch),
    )?;
    if let (Some(bond), Some(signer)) = (bond, signer) {
        let message = authorization_message(&state.mw_midstate, &batch);
        batch.miner = Some(MinerAuth {
            bond_id: signer,
            signature: bond.sign(&message),
        });
        check_miner_authorization(&next.bonds, &state.mw_midstate, &batch)?;
    }

    let mut header = batch.header();
    header.height = height;
    let mining_hash = compute_header_hash(&header);
    batch.extension.final_hash = [0u8; 32];
    Ok((
        BlockTemplate {
            batch,
            mining_hash,
            height,
            fees,
            subsidy,
            lact_txs: Vec::new(),
            pow_target,
            pq_reward,
        },
        receipts,
    ))
}

/// [`build_template_relayed`] with a PQ payload attached.
///
/// Exists so a producer that holds PQ transactions builds *one* template from
/// one definition of the legacy half: the block body, coinbase, relay and
/// registrations are chosen exactly as before, and only the commitment the
/// proof of work must also cover changes. A node with nothing queued calls the
/// legacy builder and gets a byte-identical template.
///
/// # Postconditions
/// - For `lact_txs.is_empty()`, the returned template is the one
///   [`build_template_relayed`] returns, `mining_hash` included.
/// - Otherwise [`BlockTemplate::with_lact`]'s: `mining_hash` folds the PQ
///   commitment, and [`BlockTemplate::seal_lact`] builds the block that
///   validation will accept.
#[allow(clippy::too_many_arguments)]
pub fn build_template_relayed_with_lact(
    state: &State,
    previous_timestamps: &[u64],
    txs: &[Transaction],
    payouts: &[(StealthAddress, u64)],
    extra: [u8; 32],
    timestamp: Option<u64>,
    bond: Option<&MinerBond>,
    feed: Option<&RelayFeed>,
    lact_txs: Vec<LactTx>,
) -> Result<(BlockTemplate, Vec<(StealthAddress, PayoutReceipt)>)> {
    let (template, receipts) =
        build_template_relayed(state, previous_timestamps, txs, payouts, extra, timestamp, bond, feed)?;
    Ok((template.with_lact(lact_txs)?, receipts))
}

/// The PQ reward coinbase a block at `height` must carry, paying `to` exactly
/// the scheduled reward.
///
/// # Postconditions
/// - `Ok(Some(cb))` with `cb.kind == LactKind::Coinbase` and
///   `cb.header.v_in == block_reward(height)`, built under `ctx`.
/// - `Ok(None)` once issuance has ended (`block_reward == 0`), where
///   validation asks for no coinbase either.
/// - `Err` if the coin cannot be created or the transaction built.
pub fn pq_coinbase(
    ctx: &LactContext,
    height: u64,
    to: &PqAddress,
    rng: &mut impl RngCore,
) -> Result<Option<LactTx>> {
    let total = block_reward(height);
    if total == 0 {
        return Ok(None);
    }
    let (coin, opening) =
        Coin::create(ctx, total, rng).map_err(|e| anyhow!("PQ coinbase coin: {e}"))?;
    let tx = LactTx::coinbase(
        ctx,
        total,
        &PayRef {
            coin: &coin,
            opening: &opening,
            to,
        },
        rng,
    )
    .map_err(|e| anyhow!("PQ coinbase: {e}"))?;
    Ok(Some(tx))
}

/// The PQ payload a block at or after `H_PQ` carries: the reward coinbase
/// first, then as many of `rest` as the per-block budget holds.
///
/// # Preconditions
/// - `height >= H_PQ` (the block is judged by the exit-only turnstile).
///
/// # Postconditions
/// - The returned payload is non-empty whenever `block_reward(height) > 0`, and
///   its first transaction is the coinbase validation demands.
/// - At most [`MAX_LACT_TXS_PER_BLOCK`] transactions and
///   [`MAX_LACT_BLOCK_BYTES`] bytes; `rest` keeps its order.
pub fn pq_payload(
    ctx: &LactContext,
    height: u64,
    to: &PqAddress,
    rest: Vec<LactTx>,
    rng: &mut impl RngCore,
) -> Result<Vec<LactTx>> {
    let mut txs = Vec::new();
    let mut bytes = 0u64;
    if let Some(cb) = pq_coinbase(ctx, height, to, rng)? {
        bytes = cb.wire_len() as u64;
        txs.push(cb);
    }
    for tx in rest {
        if txs.len() >= MAX_LACT_TXS_PER_BLOCK {
            break;
        }
        let len = tx.wire_len() as u64;
        if bytes.saturating_add(len) > MAX_LACT_BLOCK_BYTES {
            continue;
        }
        bytes = bytes.saturating_add(len);
        txs.push(tx);
    }
    Ok(txs)
}

#[cfg(test)]
mod lact_template_tests {
    use super::*;
    use crate::core::lact::coin::{Coin, LactContext};
    use crate::core::lact::stealth::{MasterSeed, PqAddress};
    use crate::core::lact::tx::{LactTx, PayRef, SpendRef};
    use crate::core::lact::RngCore;

    /// SplitMix64, for a reproducible payload.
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

    fn address(tag: u8) -> PqAddress {
        MasterSeed::from_bytes([tag; 32]).address()
    }

    fn pq_coinbase(ctx: &LactContext, total: u64, rng: &mut TestRng) -> LactTx {
        let (coin, opening) = Coin::create(ctx, total, rng).expect("coin");
        LactTx::coinbase(
            ctx,
            total,
            &PayRef {
                coin: &coin,
                opening: &opening,
                to: &address(1),
            },
            rng,
        )
        .expect("coinbase")
    }

    /// A template with no legacy work behind it: these tests pin the PQ half of
    /// the hash, not the chain rules that choose the body. Its target accepts
    /// any work, so `mine_blocking_lact` returns on its first nonce.
    fn template() -> BlockTemplate {
        let mut batch = Batch::genesis().clone();
        batch.target = [0xffu8; 32];
        BlockTemplate {
            pow_target: batch.target,
            batch,
            mining_hash: [0x11; 32],
            height: crate::core::turnstile::H_PQ,
            fees: 0,
            subsidy: 0,
            lact_txs: Vec::new(),
            pq_reward: None,
        }
    }

    fn extension() -> Extension {
        Extension {
            nonce: 0,
            final_hash: [0u8; 32],
        }
    }

    /// Nothing queued: the template is the legacy one, byte for byte.
    #[test]
    fn an_empty_payload_leaves_the_template_untouched() {
        let legacy = template();
        let after = legacy.clone().with_lact(Vec::new()).expect("no payload");
        assert_eq!(after.mining_hash, legacy.mining_hash);
        assert_eq!(after.batch, legacy.batch);
        assert_eq!(after.height, legacy.height);
        assert!(after.lact_txs.is_empty());
        assert_eq!(after.pq_root().expect("root"), None);
        // And sealing it is the legacy seal.
        assert_eq!(after.seal_lact(extension()).batch, after.seal(extension()));
        assert!(after.seal_lact(extension()).txs.is_empty());
    }

    /// A payload moves the mining hash to exactly what validation computes.
    #[test]
    fn a_payload_folds_into_the_mining_hash_and_seals_as_a_lact_batch() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 9_001 };
        let tx = pq_coinbase(&ctx, block_reward(crate::core::turnstile::H_PQ), &mut rng);

        let legacy = template();
        let with = legacy
            .clone()
            .with_lact(vec![tx.clone()])
            .expect("payload accepted");
        assert_ne!(
            with.mining_hash, legacy.mining_hash,
            "a PQ payload must move what the miner grinds on"
        );
        let root = with.pq_root().expect("root").expect("a root");
        assert_eq!(
            root,
            crate::core::types::lact_root(&[tx.clone()]).expect("root").expect("a root")
        );

        // The hash is the one `apply_lact_batch` will check: the legacy fold
        // with the PQ root folded in, over the header at this height.
        let mut header = with.batch.header();
        header.height = with.height;
        header.post_tx_midstate =
            fold_block_pq(&with.batch.prev_midstate, &with.batch, Some(root));
        assert_eq!(with.mining_hash, compute_header_hash(&header));

        // The sealed block carries the payload and hashes to the same figure.
        let block = with.seal_lact(extension());
        assert_eq!(block.txs.len(), 1);
        assert_eq!(block.txs[0].id().expect("id"), tx.id().expect("id"));
        assert_eq!(block.pq_root().expect("root"), Some(root));
        let mut sealed_header = block.header().expect("header");
        sealed_header.height = with.height;
        assert_eq!(compute_header_hash(&sealed_header), with.mining_hash);

        // And mining it keeps the payload: the extension is what changed.
        let mined = with.mine_blocking_lact();
        assert_eq!(mined.txs.len(), 1);
    }

    /// A payload the stateless rules refuse never reaches a miner.
    #[test]
    fn an_over_budget_payload_is_refused() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 9_002 };
        let t = template();
        let cap = block_reward(t.height);
        let over = pq_coinbase(&ctx, cap + 1, &mut rng);
        let err = t
            .with_lact(vec![over])
            .expect_err("over the coinbase cap");
        assert!(format!("{err}").contains("PQ coinbase mints"), "{err}");

        // A genesis-height payload is refused outright: genesis is a fixed
        // byte string and carries none.
        let mut at_zero = template();
        at_zero.height = 0;
        let tx = pq_coinbase(&ctx, 1_000, &mut rng);
        let err = at_zero.with_lact(vec![tx]).expect_err("no PQ at genesis");
        assert!(format!("{err}").contains("genesis carries no PQ"), "{err}");
    }

    /// A 2-in/2-out transfer: the largest transaction shape the envelope can
    /// express (150,611 bytes).
    fn big_transfer(ctx: &LactContext, rng: &mut TestRng) -> LactTx {
        let key = MasterSeed::from_bytes([2u8; 32]).spend_key();
        let pk = key.verifying_key();
        let (a, oa) = Coin::create(ctx, 300_000, rng).expect("coin");
        let (b, ob) = Coin::create(ctx, 200_000, rng).expect("coin");
        let (c, oc) = Coin::create(ctx, 300_000, rng).expect("coin");
        let (d, od) = Coin::create(ctx, 200_000, rng).expect("coin");
        let mut tx = LactTx::transfer(
            ctx,
            &[
                SpendRef {
                    outpoint: [1u8; 32],
                    u: &a.u,
                    value: oa.value,
                    mask: &oa.mask,
                    spend_pk: &pk,
                },
                SpendRef {
                    outpoint: [2u8; 32],
                    u: &b.u,
                    value: ob.value,
                    mask: &ob.mask,
                    spend_pk: &pk,
                },
            ],
            &[
                PayRef {
                    coin: &c,
                    opening: &oc,
                    to: &address(3),
                },
                PayRef {
                    coin: &d,
                    opening: &od,
                    to: &address(4),
                },
            ],
            0,
            rng,
        )
        .expect("2-in/2-out transfer");
        tx.sign(&key).expect("sign");
        tx
    }

    /// The midstate headers a block relays: 144 bytes each against 4 units of
    /// weight, so a full run writes far more bytes than its weight suggests.
    fn relay_of(headers: usize) -> RelayHeaders {
        use crate::core::anchor::HeaderLink;
        RelayHeaders {
            prev: [0x42; 32],
            headers: (0..headers)
                .map(|i| HeaderLink {
                    post_tx_midstate: [i as u8; 32],
                    state_root: [0xa1; 32],
                    timestamp: 1_792_000_000 + i as u64,
                    target: [0xff; 32],
                    nonce: i as u64,
                    final_hash: [i as u8 ^ 0x5a; 32],
                })
                .collect(),
        }
    }

    /// A PQ block is submitted as one serialized envelope, and `/lact/submit`
    /// takes none over [`MAX_LACT_SUBMIT_BYTES`]. The PQ budget counts only the
    /// transactions, so a payload that fits it beside a full relay run used to
    /// serialize to ~470,000 bytes — the class of block a v2.1.3 merge-mine
    /// template fell into when it was `486215 bytes, over 440000` and rejected
    /// by its own node.
    #[test]
    fn a_fat_legacy_half_is_trimmed_to_the_submit_cap() {
        use crate::core::relay::MAX_RELAY_HEADERS_PER_BLOCK;
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 9_003 };
        let mut fat = template();
        let reward = block_reward(fat.height);
        // The coinbase a PQ block must carry, and the largest transfer the
        // pool's budget will let ride beside it.
        let mut payload = vec![pq_coinbase(&ctx, reward, &mut rng)];
        payload.push(big_transfer(&ctx, &mut rng));
        let pq_bytes: u64 = payload
            .iter()
            .map(|t| t.to_bytes().expect("bytes").len() as u64)
            .sum();
        assert!(
            pq_bytes <= MAX_LACT_BLOCK_BYTES,
            "the payload itself is within the PQ budget: {pq_bytes}"
        );

        // The legacy half at its limit: every header a block may relay.
        fat.batch.relay = Some(relay_of(MAX_RELAY_HEADERS_PER_BLOCK));
        assert!(fat.batch.weight() <= MAX_BLOCK_WEIGHT, "the body is within weight");
        let untrimmed = LactBatch::serialized_len(&fat.batch, &payload).expect("len");
        assert!(
            untrimmed > MAX_LACT_SUBMIT_BYTES,
            "this is the bug: the payload as chosen serializes to {untrimmed}"
        );

        let t = fat.with_lact(payload.clone()).expect("a trimmed payload is accepted");
        assert_eq!(t.lact_txs[0].kind, LactKind::Coinbase, "the coinbase stays first");
        let block = t.seal_lact(extension());
        let bytes = block.to_bytes().expect("bytes");
        assert!(
            bytes.len() as u64 <= MAX_LACT_SUBMIT_BYTES,
            "the block the miner submits is {} bytes, over {MAX_LACT_SUBMIT_BYTES}",
            bytes.len()
        );
        assert_eq!(t.lact_txs.len(), payload.len() - 1, "one transfer waits for the next block");
        // The measurement the producer trimmed against is the one the submit
        // handler and the relay apply: `serde`-free, byte for byte.
        assert_eq!(
            LactBatch::serialized_len(&t.batch, &t.lact_txs).expect("len"),
            bytes.len() as u64
        );
        // And what `/lact/submit` would decode is a block the stateless rules
        // accept, so the rejection is not merely deferred to the apply path.
        let decoded = LactBatch::from_bytes(&bytes).expect("decodes");
        validate_lact_contents_with_burns(
            &decoded.txs,
            t.height,
            &[],
            &crate::core::turnstile::Turnstile::default(),
        )
        .expect("the stateless PQ rules accept the trimmed block");
    }

    /// The solo miner and the merge-mine/RPC templates share this path: the
    /// payload `pq_payload` draws (coinbase first, then what fits) and the
    /// template it is attached to, serialized the way `/lact/submit` measures.
    #[test]
    fn the_solo_payload_is_assembled_under_the_submit_cap() {
        use crate::core::relay::MAX_RELAY_HEADERS_PER_BLOCK;
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 9_004 };
        let mut fat = template();
        fat.batch.relay = Some(relay_of(MAX_RELAY_HEADERS_PER_BLOCK));

        // What the node's own miner and `/lact/template` hand to `with_lact`:
        // the coinbase the block must carry, then the pool's best.
        let rest = vec![
            big_transfer(&ctx, &mut rng),
            big_transfer(&ctx, &mut rng),
            big_transfer(&ctx, &mut rng),
        ];
        let payload = pq_payload(&ctx, fat.height, &address(9), rest, &mut rng)
            .expect("a payload");
        assert_eq!(payload[0].kind, LactKind::Coinbase);
        assert!(payload.len() <= MAX_LACT_TXS_PER_BLOCK);
        let pq_bytes: u64 = payload
            .iter()
            .map(|t| t.to_bytes().expect("bytes").len() as u64)
            .sum();
        assert!(pq_bytes <= MAX_LACT_BLOCK_BYTES, "{pq_bytes}");

        let t = fat.with_lact(payload).expect("accepted");
        let block = t.seal_lact(extension());
        let bytes = block.to_bytes().expect("bytes");
        assert!(
            bytes.len() as u64 <= MAX_LACT_SUBMIT_BYTES,
            "{} bytes, over {MAX_LACT_SUBMIT_BYTES}",
            bytes.len()
        );
        assert!(t.lact_txs.len() <= MAX_LACT_TXS_PER_BLOCK);
        assert_eq!(t.lact_txs[0].kind, LactKind::Coinbase);
        validate_lact_contents_with_burns(
            &t.lact_txs,
            t.height,
            &[],
            &crate::core::turnstile::Turnstile::default(),
        )
        .expect("the stateless PQ rules accept it");
    }
}

/// [`rebind`] gives a pool miner its own copy of a template: the copy must
/// keep the escalated target and the PQ reward, or the miner grinds the wrong
/// target and the pool reports the wrong pay.
#[cfg(test)]
mod rebind_tests {
    use super::*;

    #[test]
    fn a_rebound_template_keeps_its_pow_target_and_pq_reward() {
        let mut batch = Batch::genesis().clone();
        batch.target = [0x0fu8; 32];
        let template = BlockTemplate {
            batch,
            mining_hash: [0x11; 32],
            height: crate::core::turnstile::H_PQ,
            fees: 7,
            subsidy: 0,
            lact_txs: Vec::new(),
            pow_target: [0x03u8; 32],
            pq_reward: Some(50 * crate::core::types::COIN),
        };
        let copy = rebind(&template, [0x22u8; 32], None).expect("rebind");
        assert_eq!(copy.pow_target, template.pow_target);
        assert_eq!(copy.pq_reward, template.pq_reward);
        assert_eq!(copy.batch.target, template.batch.target);
        assert_eq!(copy.height, template.height);
    }
}
