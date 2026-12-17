//! Read-only JSON for the block explorer served at `/` (`GET /explorer/...`).
//!
//! The chain state answers questions about the present: which outputs are
//! unspent, which bonds are registered. The explorer also asks about the past:
//! where a spent output was created and where it was spent, which block holds
//! a kernel, which block has a given hash, and which blocks a bond signed. An
//! in-memory index answers those. It is built from the stored blocks on first
//! use, extended as the chain grows, and unwound when a reorg replaces blocks.
//!
//! Midwimble aggregates each block's transactions into one body, so an output
//! can be traced from the block that created it to the block that spent it,
//! but not to particular outputs inside a block: that link is exactly what
//! aggregation removes.

pub mod burn;
pub mod turnstile;

use crate::core::bond::{next_bonds_in_use, next_signer_cap, CAP_WINDOW};
use crate::core::lact::ledger::output_outpoint;
use crate::core::lact::tx::{LactKind, LactTx};
use crate::core::mw::transaction::{Kernel, Output};
use crate::core::orphan::full_weight;
use crate::core::state::calculate_work;
use crate::core::turnstile::{
    max_turnstile_burn_per_block, H_BURN_CAP_RAISE, H_PQ, H_SUNSET,
    MAX_TURNSTILE_BURN_PER_BLOCK,
};
use crate::core::types::{block_reward, Batch, LactBatch, State, COINBASE_MATURITY};
use crate::node::NodeHandle;
use crate::sync::MAX_REORG_DEPTH;
use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

type ApiError = (StatusCode, Json<Value>);
type ApiResult = Result<Json<Value>, ApiError>;

/// Blocks of history kept for unwinding a reorg; anything deeper rebuilds.
const REORG_LOG: usize = 2048;

/// The index, shared by every explorer request on one node.
pub type SharedIndex = Arc<Mutex<ExplorerIndex>>;

/// What one block added to the index, kept so a reorg can take it out again.
struct BlockLog {
    height: u64,
    hash: [u8; 32],
    created: Vec<[u8; 32]>,
    spent: Vec<[u8; 32]>,
    kernels: Vec<[u8; 32]>,
    registered: Vec<[u8; 32]>,
    signer: Option<[u8; 32]>,
    /// PQ outpoints the block created and spent, and the ids of its PQ
    /// transactions. Separate from the legacy rows above because a PQ payload
    /// lives beside the aggregated body, not inside it (`core::types::LactBatch`).
    pq_created: Vec<[u8; 32]>,
    pq_spent: Vec<[u8; 32]>,
    pq_txs: Vec<[u8; 32]>,
}

#[derive(Default)]
pub struct ExplorerIndex {
    /// Blocks `0..next` are indexed.
    next: u64,
    hashes: HashMap<[u8; 32], u64>,
    /// Output commitment to the height of the block that created it.
    created: HashMap<[u8; 32], u64>,
    /// Output commitment to the height of the block that spent it.
    spent: HashMap<[u8; 32], u64>,
    /// Kernel excess to the height of its block.
    kernels: HashMap<[u8; 32], u64>,
    /// Bond id to the height of the block that registered it.
    registered: HashMap<[u8; 32], u64>,
    /// Bond id to the heights of the blocks it signed, ascending.
    signed: HashMap<[u8; 32], Vec<u64>>,
    /// PQ outpoint to the height of the block that created it, and to the
    /// block that spent it. A PQ output has no Pedersen commitment on the
    /// legacy side; its chain-wide id is `ledger::output_outpoint`.
    pq_created: HashMap<[u8; 32], u64>,
    pq_spent: HashMap<[u8; 32], u64>,
    /// PQ transaction id to the height of the block that carried it.
    pq_txs: HashMap<[u8; 32], u64>,
    log: VecDeque<BlockLog>,
    /// The burn tracker's rows and report (`explorer::burn`). It keeps
    /// itself level with the chain from block records alone, so it shares
    /// this index's lock but none of its bookkeeping.
    burn: burn::BurnIndex,
    /// The turnstile tracker's rows and report (`explorer::turnstile`).
    turnstile: turnstile::TurnstileIndex,
}

fn body_outputs(b: &Batch) -> impl Iterator<Item = &Output> {
    b.body.body.outputs.iter().flat_map(|g| g.outputs.iter())
}

fn coinbase_outputs(b: &Batch) -> impl Iterator<Item = &Output> {
    b.coinbase.iter().flat_map(|c| c.outputs.outputs.iter())
}

fn all_kernels(b: &Batch) -> impl Iterator<Item = &Kernel> {
    b.body
        .body
        .kernels
        .iter()
        .chain(b.coinbase.iter().map(|c| &c.kernel))
}

impl ExplorerIndex {
    #[cfg(test)]
    fn add(&mut self, height: u64, b: &Batch) {
        self.add_with_pq(height, b, &[]);
    }

    /// Indexes a block and, when it carries one, its PQ payload.
    ///
    /// The legacy half is indexed exactly as before: one aggregated body, so
    /// `created`/`spent`/`kernels` answer questions about legacy coins only.
    /// A PQ payload is a list of whole transactions beside that body, so its
    /// outpoints and ids go into maps of their own; folding them into the
    /// legacy maps would claim a link aggregation does not preserve.
    fn add_with_pq(&mut self, height: u64, b: &Batch, pq: &[LactTx]) {
        let mut log = BlockLog {
            height,
            hash: b.extension.final_hash,
            created: Vec::new(),
            spent: Vec::new(),
            kernels: Vec::new(),
            registered: Vec::new(),
            signer: None,
            pq_created: Vec::new(),
            pq_spent: Vec::new(),
            pq_txs: Vec::new(),
        };
        for input in &b.body.body.inputs {
            self.spent.insert(input.commitment, height);
            log.spent.push(input.commitment);
        }
        for output in body_outputs(b).chain(coinbase_outputs(b)) {
            self.created.insert(output.commitment, height);
            log.created.push(output.commitment);
        }
        for kernel in all_kernels(b) {
            self.kernels.insert(kernel.excess, height);
            log.kernels.push(kernel.excess);
        }
        for registration in &b.registrations {
            let id = registration.bond_id();
            self.registered.insert(id, height);
            log.registered.push(id);
        }
        if let Some(auth) = &b.miner {
            self.signed.entry(auth.bond_id).or_default().push(height);
            log.signer = Some(auth.bond_id);
        }
        for tx in pq {
            // A stored transaction encodes, so `id` is total in practice; a
            // payload that somehow does not is left out rather than aborting
            // the whole index build.
            let Ok(id) = tx.id() else { continue };
            self.pq_txs.insert(id, height);
            log.pq_txs.push(id);
            for input in &tx.inputs {
                self.pq_spent.insert(input.outpoint, height);
                log.pq_spent.push(input.outpoint);
            }
            for index in 0..tx.outputs.len() {
                let outpoint = output_outpoint(&id, index);
                self.pq_created.insert(outpoint, height);
                log.pq_created.push(outpoint);
            }
        }
        self.hashes.insert(log.hash, height);
        self.log.push_back(log);
        if self.log.len() > REORG_LOG {
            self.log.pop_front();
        }
        self.next = height + 1;
    }

    /// Takes the newest block back out. False once there is no history left.
    fn unwind(&mut self) -> bool {
        let Some(log) = self.log.pop_back() else {
            return false;
        };
        let h = log.height;
        let forget = |map: &mut HashMap<[u8; 32], u64>, keys: Vec<[u8; 32]>| {
            for k in keys {
                if map.get(&k) == Some(&h) {
                    map.remove(&k);
                }
            }
        };
        forget(&mut self.spent, log.spent);
        forget(&mut self.created, log.created);
        forget(&mut self.kernels, log.kernels);
        forget(&mut self.registered, log.registered);
        forget(&mut self.hashes, vec![log.hash]);
        forget(&mut self.pq_created, log.pq_created);
        forget(&mut self.pq_spent, log.pq_spent);
        forget(&mut self.pq_txs, log.pq_txs);
        if let Some(signer) = log.signer {
            if let Some(heights) = self.signed.get_mut(&signer) {
                if heights.last() == Some(&h) {
                    heights.pop();
                }
            }
        }
        self.next = h;
        true
    }

    /// Brings the index level with the node's chain: unwinds blocks a reorg
    /// replaced, then indexes the new ones.
    fn sync(&mut self, node: &NodeHandle) -> anyhow::Result<()> {
        let storage = node.storage();
        while self.next > 0 {
            let stored = storage
                .load_batch(self.next - 1)?
                .map(|b| b.extension.final_hash);
            if stored.is_some() && stored == self.log.back().map(|l| l.hash) {
                break;
            }
            if !self.unwind() {
                *self = Self::default();
                break;
            }
        }
        let tip = node.state().height;
        while self.next < tip {
            let batches = storage.load_batches(self.next, 256, 64 << 20)?;
            if batches.is_empty() {
                break; // pruned history: the index starts where the blocks do
            }
            for b in &batches {
                let height = self.next;
                // A payload lives in its own table, so this is a second lookup
                // only on the heights that have one; the legacy fallback in
                // `load_lact_batch` would re-read every block.
                let pq = storage.lact_payload_at(height)?;
                self.add_with_pq(height, b, pq.as_ref().map_or(&[], |p| p.txs.as_slice()));
            }
        }
        Ok(())
    }
}

fn not_found(what: &str) -> ApiError {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": format!("no such {what}") })),
    )
}

fn not_found_msg(msg: &str) -> ApiError {
    (StatusCode::NOT_FOUND, Json(json!({ "error": msg })))
}

fn bad(e: impl std::fmt::Display) -> ApiError {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": e.to_string() })),
    )
}

fn internal(e: impl std::fmt::Display) -> ApiError {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": e.to_string() })),
    )
}

fn hex32(s: &str) -> Result<[u8; 32], ApiError> {
    hex::decode(s.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| bad("expected 32 bytes of hex"))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Syncs the index, then answers from it, off the async runtime: the first
/// call reads every stored block.
async fn with_index<F>(node: NodeHandle, index: SharedIndex, answer: F) -> ApiResult
where
    F: FnOnce(&ExplorerIndex, &NodeHandle) -> ApiResult + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let mut idx = index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        idx.sync(&node).map_err(internal)?;
        answer(&idx, &node)
    })
    .await
    .map_err(internal)?
}

/// log2 of the expected attempts per block: 256 minus log2(target).
fn difficulty_bits(target: &[u8; 32]) -> f64 {
    let value = target.iter().fold(0f64, |acc, &b| acc * 256.0 + b as f64);
    if value <= 0.0 {
        256.0
    } else {
        256.0 - value.log2()
    }
}

fn fees(b: &Batch) -> u64 {
    b.body
        .body
        .kernels
        .iter()
        .fold(0u64, |acc, k| acc.saturating_add(k.fee))
}

/// `minted` is what the block's coinbase actually paid out of the schedule,
/// as this node recorded it when it applied the block.
///
/// `None` means this node never applied it: it has no record below a snapshot
/// it checkpoint-synced from. For a block stamped before the mainnet switch
/// that still settles the figure -- nothing could taper it, so it minted the
/// whole scheduled reward -- but from the switch on it is genuinely unknown,
/// and reporting the schedule there would show a tapered block as full pay.
/// Unknown is published as `null`, not guessed.
///
/// `weight_before` is the chain's weight before the block, which says what
/// the block added to it: all its work (as far as the work cap allows), or,
/// over its signer's cap, a sliver (`core::orphan::full_weight`). `None`
/// leaves that unsaid.
fn summary(
    height: u64,
    b: &Batch,
    prev_timestamp: Option<u64>,
    minted: Option<u64>,
    weight_before: Option<u128>,
    pq: Option<&LactBatch>,
) -> Value {
    let scheduled = block_reward(height);
    // What the block minted. Before activation this is the legacy coinbase's
    // figure, as this node recorded it when it applied the block. From `H_PQ`
    // the legacy half mints nothing -- supply freezes -- and the PQ coinbase
    // mints the whole reward, so the legacy record cannot answer it: take the
    // figure from the payload. `None` payload means this node kept no record
    // of the block's PQ half, which is unknown, not zero.
    let minted = if height >= H_PQ {
        pq.map(|p| {
            p.txs
                .first()
                .filter(|t| t.kind == LactKind::Coinbase)
                .map_or(0, |t| t.header.v_out)
        })
    } else {
        minted.or_else(|| (b.timestamp < crate::core::bond::EARLY_BONDS_UNTIL).then_some(scheduled))
    };
    let credited = weight_before.map(|w| b.chain_weight.saturating_sub(w));
    json!({
        "height": height,
        "hash": hex::encode(b.extension.final_hash),
        "timestamp": b.timestamp,
        "interval": prev_timestamp.map(|p| b.timestamp as i64 - p as i64),
        "difficulty_bits": difficulty_bits(&b.target),
        "inputs": b.body.body.inputs.len(),
        "outputs": body_outputs(b).count() + coinbase_outputs(b).count(),
        "kernels": b.body.body.kernels.len(),
        // Privacy structure, per block. A kernel is one transaction that
        // balanced here, and an output group is one transaction's outputs
        // (`mw::transaction::OutputGroup`). `linked_outputs` counts the
        // outputs that share their group with a sibling: those are the only
        // outputs on this chain whose common origin is public, so the pair
        // is the one linkage aggregation does not erase.
        "groups": b.body.body.outputs.len(),
        "linked_outputs": b
            .body
            .body
            .outputs
            .iter()
            .filter(|g| g.outputs.len() > 1)
            .map(|g| g.outputs.len())
            .sum::<usize>(),
        "body_outputs": body_outputs(b).count(),
        "fees": fees(b),
        "reward": scheduled,
        "minted": minted,
        "withheld": minted.map(|m| scheduled.saturating_sub(m)),
        "size": bincode::serialized_size(b).unwrap_or(0),
        "miner": b.miner.as_ref().map(|m| hex::encode(m.bond_id)),
        "merged": b.aux_pow.is_some(),
        "registrations": b.registrations.len(),
        // What the block added to fork choice, and whether that was all its
        // work: an over-cap block adds a sliver, and one full-weight block
        // on the block below it would orphan it (`core::orphan`).
        "credited": credited.map(|c| c.to_string()),
        "full_weight": credited.map(|c| full_weight(c, calculate_work(&b.target))),
        // The PQ half, which lives beside the aggregated body rather than in
        // it. Counts are zero for every block below `H_PQ`, so a reader that
        // ignores these fields sees the document it always saw.
        "pq_active": height >= H_PQ,
        "pq_txs": pq.map_or(0, |p| p.txs.len()),
        "pq_bytes": pq.map_or(0, |p| p.pq_bytes()),
        "pq_inputs": pq.map_or(0, |p| p.txs.iter().map(|t| t.inputs.len()).sum::<usize>()),
        "pq_outputs": pq.map_or(0, |p| p.txs.iter().map(|t| t.outputs.len()).sum::<usize>()),
        "pq_coinbase": pq.is_some_and(|p| p.txs.first().is_some_and(|t| t.kind == LactKind::Coinbase)),
        "pq_mints": pq.map_or(0, |p| p.txs.iter().filter(|t| t.kind == LactKind::Mint).count()),
    })
}

/// How deep the block at `height` lies under the tip of a chain `tip`
/// blocks long: its confirmations, how many of those counted in full (each
/// one more full-weight block, so more bonds, that replacing it would take),
/// and whether it is final, below the finalized checkpoint. Full-weight
/// confirmations are counted down to `MAX_REORG_DEPTH`, past which this node
/// does not reorganise; deeper, they are `null`.
fn burial(storage: &crate::storage::Storage, height: u64, tip: u64) -> Value {
    let floor = storage.finality().map(|f| f.floor).unwrap_or(0);
    json!({
        "confirmations": tip.saturating_sub(height),
        "full_weight_confirmations": storage
            .full_weight_confirmations(height, tip, MAX_REORG_DEPTH)
            .ok()
            .flatten(),
        "finalized": height < floor,
    })
}

/// Copies `burial`'s fields into `v`.
fn bury(v: &mut Value, burial: Value) {
    if let (Some(v), Value::Object(fields)) = (v.as_object_mut(), burial) {
        v.extend(fields);
    }
}

fn output_json(o: &Output, idx: &ExplorerIndex, state: &State) -> Value {
    json!({
        "commitment": hex::encode(o.commitment),
        "owner_key": hex::encode(o.owner_key),
        "ephemeral_key": hex::encode(o.ephemeral_key),
        "view_tag": o.view_tag,
        "payload_bytes": o.payload.len(),
        "recovery_commitment": hex::encode(o.recovery_commitment),
        "unspent": state.utxos.contains_key(&o.commitment),
        "spent_height": idx.spent.get(&o.commitment),
    })
}

fn kernel_json(k: &Kernel) -> Value {
    json!({
        "excess": hex::encode(k.excess),
        "owner_excess": hex::encode(k.owner_excess),
        "fee": k.fee,
        "min_height": k.min_height,
        "features": serde_json::to_value(k.features).unwrap_or(Value::Null),
    })
}

/// The name the explorer gives a PQ transaction's kind.
fn pq_kind(kind: LactKind) -> &'static str {
    match kind {
        LactKind::Transfer => "transfer",
        LactKind::Coinbase => "coinbase",
        LactKind::Mint => "mint",
    }
}

/// One block's PQ payload, summarised for the explorer.
///
/// A [`LactTx`] is megabytes of polynomials, so the document carries what a
/// reader can act on -- kind, fee, size, the outpoints it creates and spends,
/// and the public totals a minted header puts in the clear -- never the
/// commitment rows. The output outpoints are the same ids `output_outpoint`
/// derives on chain, which is what makes `#/output/<outpoint>` work.
///
/// `None` (a legacy block, or one whose payload this node did not store) is
/// published as JSON `null`, not as an empty payload: the two mean different
/// things and a reader must be able to tell them apart.
fn pq_json(pq: Option<&LactBatch>) -> Value {
    let Some(pq) = pq else {
        return Value::Null;
    };
    let transactions: Vec<Value> = pq
        .txs
        .iter()
        .filter_map(|tx| {
            let id = tx.id().ok()?;
            let outpoints: Vec<String> = (0..tx.outputs.len())
                .map(|i| hex::encode(output_outpoint(&id, i)))
                .collect();
            Some(json!({
                "id": hex::encode(id),
                "kind": pq_kind(tx.kind),
                "fee": tx.fee,
                "bytes": tx.wire_len(),
                "inputs": tx.inputs.len(),
                "outputs": tx.outputs.len(),
                // Public totals: both are zero for a transfer, whose amounts
                // stay in the commitments.
                "v_in": tx.header.v_in,
                "v_out": tx.header.v_out,
                "burn": tx.burn.map(|b| json!({
                    "commitment": hex::encode(b.burn),
                    "recipient": hex::encode(b.recipient),
                })),
                "spends": tx.inputs.iter().map(|i| hex::encode(i.outpoint)).collect::<Vec<_>>(),
                "outpoints": outpoints,
                "outputs_detail": tx
                    .outputs
                    .iter()
                    .zip(outpoints.iter())
                    .map(|(o, outpoint)| json!({
                        "outpoint": outpoint,
                        // `Some` only for a public coin (fee, minted change);
                        // a confidential output's amount is in its opening.
                        "value": o.coin.value(),
                        "commitment_rows": o.coin.u.len(),
                        "spend_pk_bytes": o.spend_pk.len(),
                        "kem_ct_bytes": o.kem_ct.len(),
                        "payload_bytes": o.payload.len(),
                    }))
                    .collect::<Vec<_>>(),
            }))
        })
        .collect();
    json!({
        "count": pq.txs.len(),
        "bytes": pq.pq_bytes(),
        "coinbase": pq.txs.first().is_some_and(|t| t.kind == LactKind::Coinbase),
        "mints": pq.txs.iter().filter(|t| t.kind == LactKind::Mint).count(),
        "transactions": transactions,
    })
}

/// The coinbase's 32 spare bytes as text, when a miner put text there.
fn printable(extra: &[u8; 32]) -> Option<String> {
    let text: String = extra
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| b as char)
        .collect();
    let clean = !text.is_empty() && text.chars().all(|c| c.is_ascii_graphic() || c == ' ');
    clean.then_some(text)
}

// ── SSE helpers ──────────────────────────────────────────────────────────────

/// Wraps a tokio unbounded mpsc receiver as a `futures::Stream`.
struct ReceiverStream<T> {
    rx: tokio::sync::mpsc::UnboundedReceiver<T>,
}

impl<T> futures::Stream for ReceiverStream<T> {
    type Item = T;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

#[derive(Deserialize)]
pub struct BlocksQuery {
    before: Option<u64>,
    count: Option<u64>,
}

/// Block summaries, newest first, ending just below `before` (default: tip).
pub async fn blocks(
    AxState(node): AxState<NodeHandle>,
    Extension(index): Extension<SharedIndex>,
    Query(q): Query<BlocksQuery>,
) -> ApiResult {
    with_index(node, index, move |_, node| {
        let tip = node.state().height;
        let before = q.before.unwrap_or(tip).min(tip);
        let count = q.count.unwrap_or(25).clamp(1, 200);
        let start = before.saturating_sub(count);
        let from = start.saturating_sub(1); // one more, for the first interval
        let batches = node
            .storage()
            .load_batches(from, before - from, 64 << 20)
            .map_err(internal)?;
        let mut out: Vec<Value> = Vec::new();
        for (i, b) in batches.iter().enumerate() {
            let h = from + i as u64;
            if h < start {
                continue;
            }
            let prev = i.checked_sub(1).map(|p| &batches[p]);
            // The PQ half lives in its own table; `lact_payload_at` answers
            // without re-reading the legacy block.
            let pq = node.storage().lact_payload_at(h).map_err(internal)?;
            out.push(summary(
                h,
                b,
                prev.map(|p| p.timestamp),
                node.storage().subsidy_at(h).ok().flatten(),
                prev.map(|p| p.chain_weight),
                pq.as_ref(),
            ));
        }
        out.reverse();
        Ok(Json(json!({ "tip": tip, "blocks": out })))
    })
    .await
}

fn resolve_block(idx: &ExplorerIndex, id: &str, tip: u64) -> Result<u64, ApiError> {
    let height = match id.parse::<u64>() {
        Ok(h) => h,
        Err(_) => *idx
            .hashes
            .get(&hex32(id)?)
            .ok_or_else(|| not_found("block"))?,
    };
    if height >= tip {
        return Err(not_found("block"));
    }
    Ok(height)
}

/// One block in full, by height or hash.
pub async fn block(
    AxState(node): AxState<NodeHandle>,
    Extension(index): Extension<SharedIndex>,
    Path(id): Path<String>,
) -> ApiResult {
    with_index(node, index, move |idx, node| {
        let state = node.state();
        let tip = state.height;
        let height = resolve_block(idx, &id, tip)?;
        let storage = node.storage();
        let load = |h: u64| storage.load_batch(h).map_err(internal);
        let b = load(height)?.ok_or_else(|| not_found("block"))?;
        let prev = if height > 0 { load(height - 1)? } else { None };
        let next = if height + 1 < tip { load(height + 1)? } else { None };
        let pq = storage.lact_payload_at(height).map_err(internal)?;
        let mut v = summary(
            height,
            &b,
            prev.as_ref().map(|p| p.timestamp),
            storage.subsidy_at(height).ok().flatten(),
            prev.as_ref().map(|p| p.chain_weight),
            pq.as_ref(),
        );

        let body = &b.body.body;
        v["prev_hash"] = json!(hex::encode(b.prev_header_hash));
        v["next_hash"] = json!(next.map(|n| hex::encode(n.extension.final_hash)));
        bury(&mut v, burial(storage, height, tip));
        v["target"] = json!(hex::encode(b.target));
        v["work"] = json!(calculate_work(&b.target).to_string());
        v["nonce"] = json!(b.extension.nonce);
        v["state_root"] = json!(hex::encode(b.state_root));
        v["prev_midstate"] = json!(hex::encode(b.prev_midstate));
        v["kernel_offset"] = json!(hex::encode(b.body.kernel_offset));
        v["owner_offset"] = json!(hex::encode(b.body.owner_offset));
        v["inputs"] = json!(body
            .inputs
            .iter()
            .map(|i| json!({
                "commitment": hex::encode(i.commitment),
                "owner_key": hex::encode(i.owner_key),
                "created_height": idx.created.get(&i.commitment),
            }))
            .collect::<Vec<_>>());
        v["outputs"] = json!(body_outputs(&b).map(|o| output_json(o, idx, &state)).collect::<Vec<_>>());
        v["output_groups"] = json!(body
            .outputs
            .iter()
            .map(|g| json!({
                "outputs": g.outputs.len(),
                "range_proof_bytes": g.range_proof.len(),
                // One group is one transaction's outputs: the group survives
                // aggregation intact, so this membership is public even
                // though nothing links it to the inputs that funded it
                // (`mw::transaction::OutputGroup`).
                "commitments": g.outputs.iter().map(|o| hex::encode(o.commitment)).collect::<Vec<_>>(),
            }))
            .collect::<Vec<_>>());
        v["kernels"] = json!(body.kernels.iter().map(kernel_json).collect::<Vec<_>>());
        v["coinbase"] = json!(b.coinbase.as_ref().map(|c| json!({
            "outputs": c.outputs.outputs.iter().map(|o| output_json(o, idx, &state)).collect::<Vec<_>>(),
            "range_proof_bytes": c.outputs.range_proof.len(),
            "kernel": kernel_json(&c.kernel),
            "extra": hex::encode(c.extra),
            "extra_text": printable(&c.extra),
        })));
        v["miner"] = json!(b.miner.as_ref().map(|m| json!({ "bond_id": hex::encode(m.bond_id) })));
        v["merged"] = json!(b.aux_pow.as_ref().map(|a| json!({
            "midstate_block": hex::encode(a.final_hash),
            "midstate_prev": hex::encode(a.prev_header_hash),
            "midstate_timestamp": a.timestamp,
            "midstate_target": hex::encode(a.target),
            "commit_address": hex::encode(a.commit_address),
            "commit_value": a.commit_value,
        })));
        v["registrations"] = json!(b
            .registrations
            .iter()
            .map(|r| json!({
                "bond_id": hex::encode(r.bond_id()),
                "mining_key": hex::encode(r.proof.coin.script.mining_key),
                "value": r.proof.coin.value,
                "bonded_until": r.proof.coin.script.bonded_until,
                "midstate_height": r.proof.midstate_height,
            }))
            .collect::<Vec<_>>());
        // The PQ payload, whole transactions beside the aggregated body. Null
        // for every block below `H_PQ` and for one whose payload this node did
        // not store, so a legacy reader sees the document it always saw.
        v["pq"] = pq_json(pq.as_ref());
        v["pq_active"] = json!(height >= H_PQ);
        v["relayed"] = json!(b.relay.as_ref().map(|r| json!({
            "prev": hex::encode(r.prev),
            "headers": r.headers.len(),
            "last": r.headers.last().map(|h| hex::encode(h.final_hash)),
        })));
        Ok(Json(v))
    })
    .await
}

/// An output's life when the id names a PQ outpoint rather than a legacy
/// commitment.
///
/// The two are different ids on purpose: a legacy output is named by its
/// Pedersen commitment, a PQ output by `ledger::output_outpoint`. Both are 32
/// bytes and both resolve at `/explorer/output/{id}`, so a reader follows
/// whichever the block page linked without having to know which half of the
/// chain it is on. Fields a legacy output always carries keep their names and
/// types; the PQ-only ones (`pq`, `outpoint`, `tx`, `kind`, `value`, ...) are
/// additive.
fn pq_output(idx: &ExplorerIndex, node: &NodeHandle, key: [u8; 32]) -> ApiResult {
    let created = *idx
        .pq_created
        .get(&key)
        .ok_or_else(|| not_found("output"))?;
    let storage = node.storage();
    let block = storage
        .load_batch(created)
        .map_err(internal)?
        .ok_or_else(|| not_found("output"))?;
    let payload = storage
        .lact_payload_at(created)
        .map_err(internal)?
        .ok_or_else(|| not_found("output"))?;
    let (tx, o) = payload
        .txs
        .iter()
        .find_map(|tx| {
            let id = tx.id().ok()?;
            tx.outputs
                .iter()
                .enumerate()
                .find(|(i, _)| output_outpoint(&id, *i) == key)
                .map(|(_, o)| (tx, o))
        })
        .ok_or_else(|| not_found("output"))?;
    let spent = idx.pq_spent.get(&key).copied().filter(|&s| s >= created);
    let spent_hash = match spent {
        Some(s) => storage
            .load_batch(s)
            .map_err(internal)?
            .map(|sb| hex::encode(sb.extension.final_hash)),
        None => None,
    };
    let state = node.state();
    let unspent = node.lact_view().utxos.contains(&key);
    Ok(Json(json!({
        "commitment": hex::encode(key),
        // The ML-DSA-65 spend key, hex. Empty for a public coin (a fee or a
        // minted change), which has no owner key yet.
        "owner_key": hex::encode(&o.spend_pk),
        "ephemeral_key": "",
        "view_tag": 0,
        "payload_bytes": o.payload.len(),
        "recovery_commitment": "",
        "unspent": unspent,
        "spent_height": spent,
        "pq": true,
        "outpoint": hex::encode(key),
        "tx": tx.id().map(hex::encode).unwrap_or_default(),
        "kind": pq_kind(tx.kind),
        "created_height": created,
        "created_hash": hex::encode(block.extension.final_hash),
        "coinbase": false,
        "matures_at": Value::Null,
        "spent_hash": spent_hash,
        "tip": state.height,
        // `Some` only for a public coin; a confidential output's amount is in
        // its sealed opening, which this page cannot read.
        "value": o.coin.value(),
        "commitment_rows": o.coin.u.len(),
        "spend_pk_bytes": o.spend_pk.len(),
        "kem_ct_bytes": o.kem_ct.len(),
        "created_burial": burial(storage, created, state.height),
    })))
}

/// An output's life: the block that created it and the one that spent it.
pub async fn output(
    AxState(node): AxState<NodeHandle>,
    Extension(index): Extension<SharedIndex>,
    Path(commitment): Path<String>,
) -> ApiResult {
    let key = hex32(&commitment)?;
    with_index(node, index, move |idx, node| {
        let Some(&created) = idx.created.get(&key) else {
            // Not a legacy commitment: it may be a PQ outpoint, whose life the
            // payload answers instead.
            return pq_output(idx, node, key);
        };
        let storage = node.storage();
        let b = storage
            .load_batch(created)
            .map_err(internal)?
            .ok_or_else(|| not_found("output"))?;
        let in_coinbase = coinbase_outputs(&b).find(|o| o.commitment == key);
        let o = in_coinbase
            .or_else(|| body_outputs(&b).find(|o| o.commitment == key))
            .ok_or_else(|| not_found("output"))?;
        let state = node.state();
        let spent = idx.spent.get(&key).copied().filter(|&s| s >= created);
        let spent_hash = match spent {
            Some(s) => storage
                .load_batch(s)
                .map_err(internal)?
                .map(|sb| hex::encode(sb.extension.final_hash)),
            None => None,
        };
        let mut v = output_json(o, idx, &state);
        v["created_height"] = json!(created);
        v["created_hash"] = json!(hex::encode(b.extension.final_hash));
        v["coinbase"] = json!(in_coinbase.is_some());
        v["matures_at"] = json!(in_coinbase.map(|_| created + COINBASE_MATURITY));
        v["spent_height"] = json!(spent);
        v["spent_hash"] = json!(spent_hash);
        v["tip"] = json!(state.height);
        v["created_burial"] = burial(storage, created, state.height);
        Ok(Json(v))
    })
    .await
}

/// A kernel and the block that carries it.
pub async fn kernel(
    AxState(node): AxState<NodeHandle>,
    Extension(index): Extension<SharedIndex>,
    Path(excess): Path<String>,
) -> ApiResult {
    let key = hex32(&excess)?;
    with_index(node, index, move |idx, node| {
        let height = *idx.kernels.get(&key).ok_or_else(|| not_found("kernel"))?;
        let b = node
            .storage()
            .load_batch(height)
            .map_err(internal)?
            .ok_or_else(|| not_found("kernel"))?;
        let coinbase = b.coinbase.as_ref().is_some_and(|c| c.kernel.excess == key);
        let k = all_kernels(&b)
            .find(|k| k.excess == key)
            .ok_or_else(|| not_found("kernel"))?;
        let mut v = kernel_json(k);
        v["height"] = json!(height);
        v["hash"] = json!(hex::encode(b.extension.final_hash));
        v["coinbase"] = json!(coinbase);
        v["block_kernels"] = json!(b.body.body.kernels.len());
        // How settled the transaction is: its block's burial.
        bury(&mut v, burial(node.storage(), height, node.state().height));
        Ok(Json(v))
    })
    .await
}

/// What each bond has used of the window the next block, stamped `now`, would
/// be judged by (`bond::quota_used`): what its cap is measured against.
fn window_used(state: &State, now: u64) -> im::HashMap<[u8; 32], u32> {
    crate::core::bond::quota_used(
        &state.recent_signers,
        &state.recent_times,
        state.height,
        now,
    )
}

fn bond_json(
    id: &[u8; 32],
    idx: &ExplorerIndex,
    state: &State,
    used: &im::HashMap<[u8; 32], u32>,
    now: u64,
) -> Value {
    let entry = state.bonds.get(id);
    let signed = idx.signed.get(id);
    json!({
        "bond_id": hex::encode(id),
        "mining_key": entry.map(|e| hex::encode(e.mining_key)),
        "value": entry.map(|e| e.value),
        "bonded_until": entry.map(|e| e.bonded_until),
        "eligible_now": entry.map(|e| e.eligible_at(now)),
        "registered_height": idx.registered.get(id),
        "blocks_signed": signed.map_or(0, |v| v.len()),
        "last_signed": signed.and_then(|v| v.last()),
        // What the bond has used of the next block's window: the blocks it
        // signed of the last CAP_WINDOW but the one that block pushes out,
        // less, from OVER_CAP_INVALID_FROM, those stamped CAP_WINDOW_SECS or
        // more before now. It can sign the next block while this is under
        // the cap.
        "window_signed": used.get(id).copied().unwrap_or(0),
        // The heights this bond signed inside the fork-choice window, so the
        // explorer can draw when it signed rather than only how often. Sparse
        // by construction: across every bond these sum to at most one entry
        // per block in the window.
        "window_blocks": signed
            .map(|v| {
                let from = state.height.saturating_sub(CAP_WINDOW as u64 - 1);
                let mut in_window: Vec<u64> =
                    v.iter().rev().take_while(|h| **h >= from).copied().collect();
                in_window.reverse();
                in_window
            })
            .unwrap_or_default(),
    })
}

fn window_json(state: &State, now: u64) -> Value {
    json!({
        "size": CAP_WINDOW,
        "filled": state.recent_signers.len(),
        // The window is the `size` blocks ending at the tip; the heatmap
        // needs its position to place a signed height on the strip.
        "tip": state.height,
        "from": state.height.saturating_sub(CAP_WINDOW as u64 - 1),
        // The cap the next block, stamped `now`, is judged against: an equal
        // share of the window among the bonds named by `cap_among` -- every
        // eligible bond below OVER_CAP_INVALID_FROM, from it only the bonds
        // in use, those that signed any of the window's other blocks
        // (`bond::next_signer_cap`).
        "cap": next_signer_cap(&state.recent_signers, &state.bonds, state.height, now),
        "cap_among": if crate::core::bond::over_cap_invalid_at(state.height) {
            "in_use"
        } else {
            "eligible"
        },
        "eligible": state.bonds.values().filter(|e| e.eligible_at(now)).count(),
        "in_use": next_bonds_in_use(&state.recent_signers, &state.bonds, now),
        // From `aging_from` a signature also leaves the window once its block
        // is `age_secs` older than the block being judged
        // (`bond::signed_in_window`); `aging` says whether the next block is
        // past that height.
        "aging_from": crate::core::bond::OVER_CAP_INVALID_FROM,
        "aging": crate::core::bond::over_cap_invalid_at(state.height),
        "age_secs": crate::core::bond::CAP_WINDOW_SECS,
        // From the mainnet switch a bond past its cap mints `cap / n` of the
        // reward and the rest is burned (`bond::capped_subsidy`). Before it,
        // an over-cap block still pays in full, so the explorer must not
        // show a taper that is not being applied yet.
        "tapering": now >= crate::core::bond::EARLY_BONDS_UNTIL,
        // What a *new* bond must lock at this chain's difficulty, and the
        // launch minimum every bond already in the set is still judged by
        // (`bond::registration_min_bond`). The two differ only once the
        // retarget is in force and midwimble's work has moved.
        "min_bond": crate::core::bond::registration_min_bond(&state.target, now),
        "min_bond_floor": crate::core::bond::min_mining_bond(now),
        "min_bond_ceiling": crate::core::bond::MAX_MINING_BOND,
        "retargeting": now >= crate::core::bond::BOND_RETARGET_FROM,
        "retarget_from": crate::core::bond::BOND_RETARGET_FROM,
    })
}

/// Every registered bond, with its share of the fork-choice window.
pub async fn bonds(
    AxState(node): AxState<NodeHandle>,
    Extension(index): Extension<SharedIndex>,
) -> ApiResult {
    with_index(node, index, move |idx, node| {
        let state = node.state();
        let now = unix_now();
        let used = window_used(&state, now);
        let mut list: Vec<Value> = state
            .bonds
            .keys()
            .map(|id| bond_json(id, idx, &state, &used, now))
            .collect();
        list.sort_by_key(|b| std::cmp::Reverse(b["window_signed"].as_u64().unwrap_or(0)));
        Ok(Json(
            json!({ "bonds": list, "window": window_json(&state, now) }),
        ))
    })
    .await
}

/// One bond: its terms, its quota, the blocks it signed, and what the
/// over-cap taper has withheld from them (`explorer::burn`).
pub async fn bond(
    AxState(node): AxState<NodeHandle>,
    Extension(index): Extension<SharedIndex>,
    Path(id): Path<String>,
) -> ApiResult {
    let id = hex32(&id)?;
    let (burn_node, burn_index) = (node.clone(), index.clone());
    let Json(mut v) = with_index(node, index, move |idx, node| {
        let state = node.state();
        if !state.bonds.contains_key(&id) && !idx.registered.contains_key(&id) {
            return Err(not_found("bond"));
        }
        let now = unix_now();
        let used = window_used(&state, now);
        let mut v = bond_json(&id, idx, &state, &used, now);
        v["window"] = window_json(&state, now);
        v["recent_blocks"] = json!(idx
            .signed
            .get(&id)
            .map(|h| h.iter().rev().take(60).copied().collect::<Vec<_>>())
            .unwrap_or_default());
        Ok(Json(v))
    })
    .await?;
    // The burn figures are extra: a page that cannot have them still shows
    // the bond.
    v["burn"] = burn::for_bond(burn_node, burn_index, id)
        .await
        .unwrap_or(Value::Null);
    Ok(Json(v))
}

/// Most mempool transactions the explorer lists.
const MAX_MEMPOOL_LISTED: usize = 200;

/// The mempool, transaction by transaction.
///
/// This is the only place on this chain where a transaction exists as a
/// separate object. The block that takes it will aggregate it with every
/// other transaction it carries -- inputs and kernels flattened and sorted,
/// the boundaries gone -- so what is listed here is strictly more than any
/// later observer can recover. The output commitments come with it: the
/// same links keep working once the transaction confirms, which is how a
/// reader follows one *through* aggregation and watches it stop being
/// distinguishable.
pub async fn mempool(AxState(node): AxState<NodeHandle>) -> ApiResult {
    let txs = node.mempool().await.map_err(internal)?;
    let (count, weight) = (txs.len(), txs.iter().map(|t| t.weight()).sum::<u64>());
    let fees: u64 = txs.iter().map(|t| t.fee().unwrap_or(0)).sum();
    let mut list: Vec<Value> = txs
        .iter()
        .map(|t| {
            let outputs: Vec<&crate::core::mw::transaction::OutputGroup> =
                t.body.outputs.iter().collect();
            let fee = t.fee().unwrap_or(0);
            let weight = t.weight().max(1);
            json!({
                "hash": hex::encode(t.hash()),
                "fee": fee,
                "weight": weight,
                "fee_rate": fee as f64 / weight as f64,
                "inputs": t.body.inputs.len(),
                "outputs": outputs.iter().map(|g| g.outputs.len()).sum::<usize>(),
                "kernels": t.body.kernels.len(),
                "groups": outputs
                    .iter()
                    .map(|g| json!({
                        "range_proof_bytes": g.range_proof.len(),
                        "commitments": g.outputs.iter().map(|o| hex::encode(o.commitment)).collect::<Vec<_>>(),
                    }))
                    .collect::<Vec<_>>(),
                "spends": t
                    .body
                    .inputs
                    .iter()
                    .map(|i| hex::encode(i.commitment))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    // Highest fee rate first: the order a miner would take them in.
    list.sort_by(|a, b| {
        b["fee_rate"]
            .as_f64()
            .unwrap_or(0.0)
            .total_cmp(&a["fee_rate"].as_f64().unwrap_or(0.0))
    });
    list.truncate(MAX_MEMPOOL_LISTED);
    // The PQ pool is separate state (`core::lact::mempool::LactMempool`): its
    // transactions are whole envelopes with their own ids, so they are listed
    // under `pq` rather than merged into a list priced in legacy weight.
    let pq = node.lact_view();
    let pq_list: Vec<Value> = pq
        .mempool
        .iter()
        .map(|s| {
            json!({
                "id": hex::encode(s.id),
                "fee": s.fee,
                "bytes": s.bytes,
                "inputs": s.inputs,
                "outputs": s.outputs,
            })
        })
        .collect();
    Ok(Json(json!({
        "count": count,
        "weight": weight,
        "fees": fees,
        "listed": list.len(),
        "transactions": list,
        "pq": {
            "count": pq.mempool.len(),
            "bytes": pq.mempool_bytes,
            "ready": pq.error.is_none(),
            "error": pq.error,
            "transactions": pq_list,
        },
    })))
}

/// The transport a multiaddr runs over, and the same address with its host
/// removed.
///
/// The explorer may be served to anyone, and a peer id paired with an IP is
/// exactly what an attacker needs to eclipse a node or to sit next to one
/// and watch its stem traffic. The shape of the address is useful and the
/// host is not, so the host goes.
fn redact_addr(addr: &str) -> (String, String) {
    let transport = if addr.contains("/webrtc-direct") {
        "webrtc"
    } else if addr.contains("/quic") {
        "quic"
    } else if addr.contains("/tcp") {
        "tcp"
    } else {
        "other"
    };
    let mut out = String::new();
    let mut hide = false;
    for part in addr.split('/').skip(1) {
        out.push('/');
        if hide {
            out.push('\u{2026}');
            hide = false;
        } else {
            out.push_str(part);
            hide = matches!(part, "ip4" | "ip6" | "dns" | "dns4" | "dns6" | "dnsaddr");
        }
    }
    (transport.to_string(), out)
}

/// This node's view of the network: who it is connected to, and what
/// Dandelion++ would do with a transaction entered right now.
pub async fn network(AxState(node): AxState<NodeHandle>) -> Json<Value> {
    let info = node.info();
    let state = node.state();
    let pq = node.lact_view();
    let finality = node.storage().finality().ok();
    // The legacy pool the tile shows is the real one: what the schedule
    // minted through the fork, less what burned through the turnstile. The
    // consensus ceiling (`state.legacy_pool_remaining`) stays published beside
    // it as the burn budget, labelled as a cap.
    let opening_cap = crate::core::turnstile::Turnstile::default().pool_at_activation();
    let legacy_burned = opening_cap.saturating_sub(state.legacy_pool_remaining);
    let legacy_pool = state.supply.saturating_sub(legacy_burned);
    let d = &info.dandelion;
    let peers: Vec<Value> = info
        .peer_details
        .iter()
        .map(|p| {
            let (transport, addr) = redact_addr(&p.addr);
            json!({ "id": p.id, "outbound": p.outbound, "transport": transport, "addr": addr })
        })
        .collect();
    Json(json!({
        "peer_id": info.peer_id,
        "peers": peers,
        "inbound": peers.iter().filter(|p| p["outbound"] == json!(false)).count(),
        "outbound": d.outbound_peers,
        "banned": info.banned.len(),
        "mempool_count": info.mempool_count,
        "listening": info.listen_addrs.len(),
        "version": env!("CARGO_PKG_VERSION"),
        // The turnstile's timetable, from the constants consensus reads. The
        // explorer renders the activation strip from these, so a release that
        // moves `H_PQ` moves the page with it.
        "h_pq": H_PQ,
        "h_sunset": H_SUNSET,
        "pq_active": state.height >= H_PQ,
        "pq_sealed": state.height >= H_SUNSET,
        // Both pools, because one word for two numbers is what made this tile
        // read 15,246 MDW beside a 12,704 MDW supply:
        // - `legacy_pool_remaining` is the consensus burn ceiling left
        //   (`issued_before(H_PQ)` less burned). It is NOT coins in wallets.
        // - `legacy_pool` is what is actually left in legacy outputs: the
        //   supply the schedule minted (frozen at H_PQ) less what burned.
        "legacy_pool_remaining": state.legacy_pool_remaining,
        "legacy_pool": legacy_pool,
        "legacy_pool_opening": state.supply,
        "legacy_pool_burned": legacy_burned,
        "legacy_pool_cap_opening": opening_cap,
        "supply": state.supply,
        // The velocity cap: the era-1 constant, what the next block may
        // actually burn (`burn_cap`), and what the block after it may burn
        // (`burn_cap_next`, where the step-up shows up before it lands). Both
        // are the schedule's answer for their own height, so neither can drift
        // from the rule the validator applies: `burn_cap_next` was the raised
        // cap at every height, which read as "1,000 MDW" on a sealed pool.
        "max_burn_per_block": MAX_TURNSTILE_BURN_PER_BLOCK,
        "burn_cap": max_turnstile_burn_per_block(state.height),
        "burn_cap_next": max_turnstile_burn_per_block(state.height.saturating_add(1)),
        "h_burn_cap_raise": H_BURN_CAP_RAISE,
        // The PQ set as this node holds it: what a reader needs to tell an
        // activated chain with no PQ traffic from one that has some.
        "pq": {
            "height": pq.tip,
            "utxos": pq.utxos.len(),
            "mempool_count": pq.mempool.len(),
            "mempool_bytes": pq.mempool_bytes,
            "peers": pq.peers,
            "ready": pq.error.is_none(),
            "error": pq.error,
        },
        "finality": {
            "floor": finality.as_ref().map(|f| f.floor),
            "checkpoint_id": finality.as_ref().and_then(|f| f.checkpoint_id).map(hex::encode),
        },
        // Dandelion++ exactly as `Node::route_stem` would apply it now.
        "dandelion": {
            "fluff_percent": d.fluff_percent,
            "expected_hops": if d.fluff_percent > 0 { 100.0 / d.fluff_percent as f64 } else { 0.0 },
            "stem_timeout_secs": d.stem_timeout_secs,
            "stem_pool": d.stem_pool,
            "max_stem_pool": d.max_stem_pool,
        },
    }))
}

/// What a search term names: a height, or a block hash, output commitment,
/// kernel excess or bond id.
/// `GET /explorer/name/{name}`: the MDW address a `.mds` name gives, checked
/// against Midstate's name registry root (`crate::names`), through the
/// Midstate node this node was given (`--midstate-rpc`).
pub async fn name(AxState(node): AxState<NodeHandle>, Path(q): Path<String>) -> ApiResult {
    let Some(rpc) = node.midstate_rpc() else {
        return Err(not_found_msg("this node was started without --midstate-rpc, so it cannot look up .mds names"));
    };
    // This node's own relay vouches for (or not) the state the coin is proven in.
    let relay: std::collections::HashMap<u64, [u8; 32]> =
        node.state().relay.entries().filter(|e| !e.is_root()).map(|e| (e.height, e.state_root)).collect();
    let relay_tip = node.state().relay.tip().height;
    let (r, proven) = tokio::task::spawn_blocking(move || {
        let client = crate::rpc::RpcClient::new(rpc);
        let r = crate::names::resolve(&client, &q)?;
        let v = client.get(&format!("/utxo_proof/{}", hex::encode(r.coin)))?;
        let proven = crate::names::check_coin(&r.coin, &v, |h| relay.get(&h).copied(), relay_tip);
        anyhow::Ok((r, proven))
    })
    .await
    .map_err(internal)?
    .map_err(|e| not_found_msg(&format!("{e:#}")))?;
    let (proven_text, relayed) = match &proven {
        // The relay contradicts the node: show no address on its word.
        Ok(p @ crate::names::Proven::OtherChain { .. }) => return Err(not_found_msg(&format!("{}.mds: {}", r.name, p.describe()))),
        Ok(p) => (p.describe(), matches!(p, crate::names::Proven::Relayed { .. })),
        Err(e) => (format!("{e:#}"), false),
    };
    Ok(Json(json!({
        "name": format!("{}{}", r.name, crate::names::SUFFIX),
        "address": r.address,
        "midstate_height": r.height,
        "registry_root": hex::encode(r.root),
        "registry_coin": hex::encode(r.coin),
        // Proven against this node's relay of midstate headers, or why not.
        "coin_relayed": relayed,
        "coin_proof": proven_text,
        "checked": "the records match the registry root by their Merkle proof, and the root is the commitment of the registry coin named; that coin being the registry's own thread is the Midstate node's word",
    })))
}

pub async fn search(
    AxState(node): AxState<NodeHandle>,
    Extension(index): Extension<SharedIndex>,
    Path(q): Path<String>,
) -> ApiResult {
    if crate::names::is_name(&q) {
        let name = crate::names::normalize(&q).map_err(|e| not_found_msg(&e.to_string()))?;
        return Ok(Json(json!({ "kind": "name", "id": name })));
    }
    with_index(node, index, move |idx, node| {
        let q = q.trim().to_ascii_lowercase();
        let found = |kind: &str, id: String| Ok(Json(json!({ "kind": kind, "id": id })));
        if !q.is_empty() && q.len() <= 20 && q.bytes().all(|c| c.is_ascii_digit()) {
            let h: u64 = q.parse().map_err(bad)?;
            return if h < node.state().height {
                found("block", h.to_string())
            } else {
                Err(not_found("block"))
            };
        }
        let key = hex32(&q).map_err(|_| not_found("height, hash, commitment, kernel or bond"))?;
        if let Some(h) = idx.hashes.get(&key) {
            return found("block", h.to_string());
        }
        if idx.created.contains_key(&key) {
            return found("output", q);
        }
        // A PQ outpoint is an output id too; a PQ transaction id names the
        // block that carried it, which is the page that shows the payload.
        if idx.pq_created.contains_key(&key) {
            return found("output", q);
        }
        if let Some(h) = idx.pq_txs.get(&key) {
            return found("block", h.to_string());
        }
        if idx.kernels.contains_key(&key) {
            return found("kernel", q);
        }
        if node.state().bonds.contains_key(&key) || idx.registered.contains_key(&key) {
            return found("bond", q);
        }
        Err(not_found("height, hash, commitment, kernel or bond"))
    })
    .await
}

// ── SSE Events ───────────────────────────────────────────────────────────────

/// Streams block summaries as Server-Sent Events when new blocks are applied.
/// Polls `state.height` every two seconds; pushes a "block" event with the
/// same JSON as `/explorer/blocks` returns for each new block.
pub async fn events(
    AxState(node): AxState<NodeHandle>,
) -> Sse<impl futures::Stream<Item = Result<Event, Infallible>>> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();

    tokio::spawn(async move {
        let mut last_height = node.state().height;
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let state = node.state();
            while last_height < state.height {
                let height = last_height;
                last_height += 1;
                if let Ok(Some(batch)) = node.storage().load_batch(height) {
                    let prev = if height > 0 {
                        node.storage().load_batch(height - 1).ok().flatten()
                    } else {
                        None
                    };
                    let pq = node.storage().lact_payload_at(height).ok().flatten();
                    let s = summary(
                        height,
                        &batch,
                        prev.as_ref().map(|p| p.timestamp),
                        node.storage().subsidy_at(height).ok().flatten(),
                        prev.as_ref().map(|p| p.chain_weight),
                        pq.as_ref(),
                    );
                    let data = serde_json::to_string(&s).unwrap_or_default();
                    if tx
                        .send(Ok(Event::default().event("block").data(data)))
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
    });

    Sse::new(ReceiverStream { rx }).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}

// ── Charts ───────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub(crate) struct ChartCount {
    #[serde(default = "default_chart_count")]
    count: u64,
}

fn default_chart_count() -> u64 {
    200
}

/// Difficulty data points for chart rendering: the last `count` (default 200,
/// max 1000) blocks' heights, timestamps and difficulty bits.
pub(crate) async fn chart_difficulty(
    AxState(node): AxState<NodeHandle>,
    Query(q): Query<ChartCount>,
) -> ApiResult {
    let count = q.count.min(1000);
    let tip = node.state().height;
    let start = tip.saturating_sub(count);
    let headers = node
        .storage()
        .load_headers(start, count)
        .map_err(internal)?;
    let points: Vec<Value> = headers
        .iter()
        .map(|h| {
            json!({
                "height": h.height,
                "timestamp": h.timestamp,
                "difficulty_bits": difficulty_bits(&h.target),
            })
        })
        .collect();
    Ok(Json(json!({ "tip": tip, "points": points })))
}

/// Emission data points: the burn tracker's time series, which gives
/// scheduled, minted and withheld per day since the mainnet switch.
pub async fn chart_emission(
    AxState(node): AxState<NodeHandle>,
    Extension(index): Extension<SharedIndex>,
) -> ApiResult {
    burn::emission_series(node, index).await
}

// ── Anchors ──────────────────────────────────────────────────────────────────

/// Recent anchored checkpoints with their Midstate posting status, plus
/// the current finality info.
pub async fn anchors(AxState(node): AxState<NodeHandle>) -> ApiResult {
    let records = node.anchors().await.map_err(internal)?;
    let finality = node.storage().finality().map_err(internal)?;
    let checkpoints: Vec<Value> = records
        .iter()
        .map(|r| {
            json!({
                "height": r.checkpoint.mw_height,
                "anchor_tx": r.checkpoint_id,
                "depth": r.posted_at_midstate_height,
                "confirmed": r.evidence.is_some(),
            })
        })
        .collect();
    Ok(Json(json!({
        "checkpoints": checkpoints,
        "finality": {
            "floor": finality.floor,
            "checkpoint_id": finality.checkpoint_id.map(hex::encode),
        }
    })))
}

// ── Relay ────────────────────────────────────────────────────────────────────

/// The midstate relay window: how many headers have been relayed, where
/// the tip and root sit, and the window size.
pub async fn explorer_relay(AxState(node): AxState<NodeHandle>) -> Json<Value> {
    let state = node.state();
    let relay = &state.relay;
    let tip = relay.tip();
    let root = relay.base();
    Json(json!({
        "tip_height": tip.height,
        "tip_hash": hex::encode(tip.hash),
        "window_size": relay.len(),
        "entries_count": relay.len(),
        "root_height": root.height,
    }))
}

// ── API ──────────────────────────────────────────────────────────────────────

/// A static JSON document listing every explorer endpoint and its purpose.
pub async fn api() -> Json<Value> {
    Json(json!({
        "endpoints": {
            "GET /explorer/blocks": "Block summaries, newest first (?before=N&count=N)",
            "GET /explorer/block/{id}": "One block in full, by height or hash",
            "GET /explorer/output/{commitment}": "An output's life: creation and spend blocks",
            "GET /explorer/kernel/{excess}": "A kernel and the block that carries it",
            "GET /explorer/bonds": "Every registered bond with its fork-choice window share",
            "GET /explorer/bond/{id}": "One bond: terms, quota, blocks signed, burn figures",
            "GET /explorer/burn": "Burn tracker: over-cap taper totals over time and per bond",
            "GET /explorer/turnstile": "Turnstile: legacy pool drain, per-block burn pressure and recent migrations, cached per tip",
            "GET /explorer/mempool": "Mempool transactions, highest fee rate first",
            "GET /explorer/network": "This node's view of the network",
            "GET /explorer/search/{q}": "What a search term names: height, hash, commitment, kernel or bond",
            "GET /explorer/name/{name}": "The MDW address a .mds name resolves to, checked against Midstate's name registry root",
            "GET /explorer/events": "Server-Sent Events: stream block summaries as new blocks arrive",
            "GET /explorer/chart/difficulty": "Difficulty data points for chart rendering (?count=N, default 200, max 1000)",
            "GET /explorer/chart/emission": "Emission time series: scheduled vs minted vs withheld per day",
            "GET /explorer/anchors": "Recent anchored checkpoints with finality status",
            "GET /explorer/relay": "Midstate relay window state",
            "GET /explorer/api": "This document"
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::bond::MinerAuth;
    use crate::core::mw::crypto::{KernelSig, SchnorrSig};
    use crate::core::mw::transaction::{Input, KernelFeatures, OutputGroup};

    /// A block whose kernel excess and hash are both `[tag; 32]`.
    fn block(
        tag: u8,
        spends: &[[u8; 32]],
        creates: &[[u8; 32]],
        signer: Option<[u8; 32]>,
    ) -> Batch {
        let sig = SchnorrSig {
            e: [0; 32],
            s: [0; 32],
        };
        let mut b = Batch::genesis().clone();
        b.extension.final_hash = [tag; 32];
        b.coinbase = None;
        b.body.body.inputs = spends
            .iter()
            .map(|c| Input {
                commitment: *c,
                owner_key: [0; 32],
                signature: sig.clone(),
            })
            .collect();
        b.body.body.outputs = vec![OutputGroup {
            outputs: creates
                .iter()
                .map(|c| Output {
                    commitment: *c,
                    owner_key: [0; 32],
                    ephemeral_key: [0; 32],
                    view_tag: 0,
                    payload: Vec::new(),
                    recovery_commitment: [0; 32],
                })
                .collect(),
            range_proof: Vec::new(),
        }];
        b.body.body.kernels = vec![Kernel {
            features: KernelFeatures::Plain,
            fee: 0,
            min_height: 0,
            excess: [tag; 32],
            owner_excess: [0; 32],
            signature: KernelSig {
                c: [0; 32],
                s1: [0; 32],
                s2: [0; 32],
            },
        }];
        b.miner = signer.map(|bond_id| MinerAuth {
            bond_id,
            signature: sig,
        });
        b
    }

    #[test]
    fn a_reorg_unwinds_exactly_what_its_blocks_added() {
        let (a, b, c, bond) = ([0xa; 32], [0xb; 32], [0xc; 32], [0x77; 32]);
        let mut idx = ExplorerIndex::default();
        idx.add(0, &block(1, &[], &[a], None));
        idx.add(1, &block(2, &[a], &[b], Some(bond)));
        assert_eq!(idx.spent.get(&a), Some(&1));
        assert_eq!(idx.created.get(&b), Some(&1));
        assert_eq!(idx.signed[&bond], vec![1]);
        assert_eq!(idx.hashes.get(&[2; 32]), Some(&1));

        // A reorg replaces block 1: a is unspent again and b never existed.
        assert!(idx.unwind());
        assert_eq!(idx.next, 1);
        assert!(!idx.spent.contains_key(&a));
        assert!(!idx.created.contains_key(&b));
        assert!(!idx.kernels.contains_key(&[2; 32]));
        assert!(!idx.hashes.contains_key(&[2; 32]));
        assert!(idx.signed[&bond].is_empty());
        assert_eq!(
            idx.created.get(&a),
            Some(&0),
            "earlier blocks are untouched"
        );

        // The replacement spends a into c instead.
        idx.add(1, &block(3, &[a], &[c], None));
        assert_eq!(idx.spent.get(&a), Some(&1));
        assert_eq!(idx.created.get(&c), Some(&1));
        assert_eq!(idx.hashes.get(&[3; 32]), Some(&1));

        // Unwinding everything leaves nothing behind.
        assert!(idx.unwind());
        assert!(idx.unwind());
        assert!(!idx.unwind(), "no history left to unwind");
        assert!(idx.created.is_empty() && idx.spent.is_empty());
        assert!(idx.kernels.is_empty() && idx.hashes.is_empty());
    }

    #[test]
    fn the_reorg_log_is_bounded() {
        let mut idx = ExplorerIndex::default();
        for h in 0..(REORG_LOG as u64 + 5) {
            idx.add(h, &block((h % 251) as u8, &[], &[], None));
        }
        assert_eq!(idx.log.len(), REORG_LOG);
        assert_eq!(idx.next, REORG_LOG as u64 + 5);
    }

    #[test]
    fn difficulty_bits_counts_expected_attempts() {
        let mut t = [0u8; 32];
        t[1] = 0x01; // 2^(256 - 16)
        assert!((difficulty_bits(&t) - 16.0).abs() < 1e-9);
        assert_eq!(difficulty_bits(&[0xff; 32]).round(), 0.0);
    }

    /// From activation the legacy coinbase record cannot say what a block
    /// minted: the legacy half mints nothing and the PQ coinbase pays the
    /// reward. The figure comes from the payload, and a block with no payload
    /// record is unknown rather than the legacy schedule.
    #[test]
    fn a_pq_block_takes_its_minted_figure_from_the_payload() {
        let b = block(1, &[], &[], None);
        let legacy = summary(1, &b, None, Some(7), None, None);
        assert_eq!(legacy["minted"], json!(7));
        let unknown = summary(H_PQ, &b, None, Some(7), None, None);
        assert_eq!(unknown["minted"], Value::Null);
        assert_eq!(unknown["pq_active"], json!(true));
        let empty = LactBatch {
            batch: b.clone(),
            txs: Vec::new(),
        };
        let zero = summary(H_PQ, &b, None, Some(7), None, Some(&empty));
        assert_eq!(zero["minted"], json!(0), "an empty payload mints nothing");
        assert_eq!(zero["pq_txs"], json!(0));
    }

    #[test]
    fn coinbase_text_is_shown_only_when_printable() {
        let mut extra = [0u8; 32];
        extra[..5].copy_from_slice(b"hello");
        assert_eq!(printable(&extra).as_deref(), Some("hello"));
        extra[0] = 0xff;
        assert_eq!(printable(&extra), None);
        assert_eq!(printable(&[0u8; 32]), None);
    }
}
