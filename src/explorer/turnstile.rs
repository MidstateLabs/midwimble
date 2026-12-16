//! The turnstile tracker (`GET /explorer/turnstile`): the legacy pool draining
//! into the post-quantum set from `H_PQ` to `H_SUNSET`, as a cached report.
//!
//! # What each number is, and is not
//!
//! Two pools share the word "legacy", and confusing them is what made the
//! Network page show 15,246 MDW beside a 12,704 MDW supply:
//!
//! - The **legacy supply** is what the emission schedule actually minted
//!   before the fork (`State::supply`). It freezes at `H_PQ`, because from
//!   there the legacy coinbase is gone.
//! - The **burn cap** is `Turnstile::pool_at_activation()` =
//!   `issued_before(H_PQ)`, the schedule's ceiling. The per-bond taper withheld
//!   part of the schedule, so the ceiling is a few thousand MDW above what was
//!   ever minted. `State::legacy_pool_remaining` counts the ceiling down as
//!   value burns, so it is the *remaining burn budget*, not coins in anyone's
//!   wallet.
//!
//! The honest legacy balance is `supply - burned`, and the report carries both:
//! `pool.remaining` is the value still in legacy outputs (exact, since every
//! legacy coin is either unspent or burned), while `pool.remaining_cap` is the
//! consensus ceiling.
//!
//! # Reading
//!
//! One row per block from `H_PQ` on, read from headers, the PQ payload table and
//! the pruning floor. Mints in a valid post-fork block name burns of the same
//! value and every burn must be claimed, so a block's burned total is its mint
//! total without re-reading the legacy body. The rows are extended as the tip
//! moves, unwound on a reorg by hash, and the JSON report is rebuilt only when
//! the tip or the row end changes.

use super::{internal, unix_now, ApiError, SharedIndex};
use crate::core::lact::tx::LactKind;
use crate::core::turnstile::{
    max_turnstile_burn_per_block, Turnstile, H_BURN_CAP_RAISE, H_PQ, H_SUNSET,
    MAX_TURNSTILE_BURN_PER_BLOCK_V2,
};
use crate::core::types::State;
use crate::node::NodeHandle;
use crate::storage::Storage;
use axum::body::Bytes;
use axum::extract::State as AxState;
use axum::response::{IntoResponse, Response};
use axum::Extension;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::Arc;

/// Blocks read from storage per transaction while catching up.
const READ_CHUNK: u64 = 4096;

/// Hashes kept of the newest rows, to spot a reorg by (the explorer's own
/// unwind depth).
const REORG_HASHES: usize = 2048;

/// The most series points returned. A chart cannot draw 43,200 points sensibly,
/// and the payload must stay small as the chain runs to `H_SUNSET`; rows are
/// folded into equal-height buckets until at most this many remain.
const MAX_POINTS: usize = 240;

/// Blocks with burns listed in `recent`, newest first.
const RECENT: usize = 40;

const DAY: u64 = 24 * 60 * 60;
const BLOCK_SECS: u64 = 60;

/// One block's turnstile contribution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Row {
    height: u64,
    timestamp: u64,
    hash: [u8; 32],
    /// Value burned in this block, in base units. Equals the sum of its mints.
    burned: u64,
    /// PQ coinbase reward minted in this block.
    reward: u64,
    /// Mint transactions in the payload: one per migration bundle.
    mints: u32,
    /// False when this node no longer holds the block's payload (pruned).
    known: bool,
}

impl Default for Row {
    fn default() -> Self {
        Row {
            height: 0,
            timestamp: 0,
            hash: [0u8; 32],
            burned: 0,
            reward: 0,
            mints: 0,
            known: false,
        }
    }
}

/// The chain values the report anchors on, read once per build.
struct Anchor {
    height: u64,
    timestamp: u64,
    supply: u64,
    legacy_pool_remaining: u64,
}

/// The node's PQ view, as the report publishes it.
struct PqInfo {
    state: &'static str,
    ready: bool,
    error: Option<String>,
    utxos: usize,
    mempool_count: usize,
    mempool_bytes: u64,
    peers: usize,
    finality_floor: Option<u64>,
}

/// The tracker's rows and its one cached report.
#[derive(Default)]
pub struct TurnstileIndex {
    /// The height of `rows[0]`; rows are consecutive from it.
    start: u64,
    rows: Vec<Row>,
    /// Hashes of the newest rows, oldest first, for reorg detection.
    hashes: VecDeque<[u8; 32]>,
    cached: Option<((u64, [u8; 32], u64, u64), Arc<Report>)>,
}

/// A built report: its JSON and bytes once, served as is until the tip moves.
pub struct Report {
    json: Value,
    body: Bytes,
}

impl TurnstileIndex {
    fn end(&self) -> u64 {
        self.start + self.rows.len() as u64
    }

    /// Brings the rows level with the stored blocks below `tip`.
    fn sync(&mut self, storage: &Storage, tip: u64, pruned_below: u64) -> anyhow::Result<()> {
        // Drop rows the chain no longer has, by hash, as the burn tracker does.
        while !self.rows.is_empty() {
            let Some(last) = self.rows.last() else { break };
            let last_height = last.height;
            let last_hash = last.hash;
            let still = last_height < tip
                && storage
                    .load_header(last_height)?
                    .is_some_and(|h| h.extension.final_hash == last_hash);
            if still {
                break;
            }
            self.rows.pop();
            self.hashes.pop_back();
        }
        if self.rows.is_empty() {
            // Start at the fork, or at the pruning floor if bodies below it are
            // gone: a row for a block whose payload was pruned would count as
            // zero burned and understate the drain.
            self.start = H_PQ.max(pruned_below);
            self.hashes.clear();
        }
        while self.end() < tip {
            let next = self.end();
            let records = storage.block_records(next, (tip - next).min(READ_CHUNK))?;
            let Some(first) = records.first() else {
                if !self.rows.is_empty() {
                    break; // not committed yet
                }
                self.start = next.saturating_add(READ_CHUNK);
                continue;
            };
            if first.height != next {
                if !self.rows.is_empty() {
                    break; // a gap above the rows: wait for storage
                }
                self.start = first.height;
            }
            for r in records {
                let (burned, reward, mints) = match storage.lact_payload_at(r.height)? {
                    None => (0u64, 0u64, 0u32),
                    Some(payload) => {
                        let mut burned = 0u64;
                        let mut reward = 0u64;
                        let mut mints = 0u32;
                        for tx in &payload.txs {
                            match tx.kind {
                                LactKind::Coinbase => reward = tx.header.v_out,
                                LactKind::Mint => {
                                    burned = burned.saturating_add(tx.header.v_out);
                                    mints += 1;
                                }
                                LactKind::Transfer => {}
                            }
                        }
                        (burned, reward, mints)
                    }
                };
                let known = r.height >= pruned_below;
                self.rows.push(Row {
                    height: r.height,
                    timestamp: r.timestamp,
                    hash: r.hash,
                    burned,
                    reward,
                    mints,
                    known,
                });
                self.hashes.push_back(r.hash);
                if self.hashes.len() > REORG_HASHES {
                    self.hashes.pop_front();
                }
            }
        }
        Ok(())
    }

    /// The report for the chain at `state`, built at most once per tip.
    fn report(
        &mut self,
        storage: &Storage,
        state: &State,
        pq: &PqInfo,
        now: u64,
    ) -> anyhow::Result<Arc<Report>> {
        let pruned_below = storage
            .finality()
            .map(|f| f.pruned_below)
            .unwrap_or(0);
        self.sync(storage, state.height, pruned_below)?;
        let key = (
            state.height,
            state.header_hash,
            self.end(),
            state.legacy_pool_remaining,
        );
        if let Some((k, report)) = &self.cached {
            if *k == key {
                return Ok(report.clone());
            }
        }
        let anchor = Anchor {
            height: state.height,
            timestamp: state.timestamp,
            supply: state.supply,
            legacy_pool_remaining: state.legacy_pool_remaining,
        };
        let json = build_report(&self.rows, self.start, &anchor, pq, pruned_below, now);
        let body = Bytes::from(serde_json::to_vec(&json).expect("a JSON value serialises"));
        let report = Arc::new(Report { json, body });
        self.cached = Some((key, report.clone()));
        Ok(report)
    }
}

/// Sums `rows` into the turnstile report.
///
/// `rows` are consecutive blocks from `start` to `anchor.height`. The series is
/// anchored at `anchor.legacy_pool_remaining` so a partial index (a pruned node)
/// still ends on the exact consensus figure rather than a drifted sum.
fn build_report(
    rows: &[Row],
    start: u64,
    anchor: &Anchor,
    pq: &PqInfo,
    pruned_below: u64,
    now: u64,
) -> Value {
    let turns = Turnstile::default();
    let opening_cap = turns.pool_at_activation();
    let total_burned: u64 = rows.iter().map(|r| r.burned).sum();
    let complete = start == H_PQ
        && rows.last().map(|r| r.height + 1) == Some(anchor.height)
        && rows.iter().all(|r| r.known);
    let indexed_from = if rows.is_empty() { start } else { rows[0].height };

    // The cap pool before the first indexed block: what is left now plus what
    // the indexed rows burned. With every row indexed this equals the ceiling.
    let cap_before_start = anchor.legacy_pool_remaining.saturating_add(total_burned);
    let migrated_before_start = opening_cap.saturating_sub(cap_before_start);
    // The legacy supply froze at H_PQ, so it is the same figure at any height.
    let opening_legacy = anchor.supply;
    let migrated_total = opening_cap.saturating_sub(anchor.legacy_pool_remaining);
    let remaining_legacy = opening_legacy.saturating_sub(migrated_total);
    let pq_minted: u64 = rows.iter().map(|r| r.reward).sum();
    let pq_supply = pq_minted.saturating_add(migrated_total);
    let total_supply = opening_legacy.saturating_add(pq_minted);

    // Walk the rows once, building the per-height points the series and the
    // recent table are derived from.
    #[derive(Clone, Copy)]
    struct Point {
        height: u64,
        timestamp: u64,
        hash: [u8; 32],
        remaining: u64,
        migrated: u64,
        pq_supply: u64,
        burned: u64,
        mints: u32,
    }
    let mut remaining = opening_legacy.saturating_sub(migrated_before_start);
    let mut migrated = migrated_before_start;
    let mut pq_at = migrated_before_start; // pre-index PQ supply is unknown; see partial note
    let mut points: Vec<Point> = Vec::with_capacity(rows.len());
    for r in rows {
        remaining = remaining.saturating_sub(r.burned);
        migrated = migrated.saturating_add(r.burned);
        pq_at = pq_at.saturating_add(r.burned).saturating_add(r.reward);
        points.push(Point {
            height: r.height,
            timestamp: r.timestamp,
            hash: r.hash,
            remaining,
            migrated,
            pq_supply: pq_at,
            burned: r.burned,
            mints: r.mints,
        });
    }

    // Fold into at most MAX_POINTS buckets of equal block count.
    let bucket = ((points.len() as f64) / MAX_POINTS as f64).ceil().max(1.0) as usize;
    let mut series: Vec<Value> = Vec::with_capacity(points.len().div_ceil(bucket).max(1));
    for chunk in points.chunks(bucket) {
        let Some(last) = chunk.last() else { continue };
        let first = &chunk[0];
        let burned: u64 = chunk.iter().map(|p| p.burned).sum();
        let max_burned = chunk.iter().map(|p| p.burned).max().unwrap_or(0);
        series.push(json!({
            "height": first.height,
            "height_end": last.height,
            "timestamp": last.timestamp,
            "legacy_pool_remaining": last.remaining,
            "cumulative_migrated": last.migrated,
            "pq_supply": last.pq_supply,
            // What the bucket burned in all, and the busiest single block in it:
            // the frontend divides by `blocks` for the average pressure and uses
            // `max_block_burned` for saturation.
            "block_burned": burned,
            "max_block_burned": max_burned,
            "blocks": chunk.len(),
            // The cap in force at the bucket's last block, so the chart's cap
            // reference steps at `H_BURN_CAP_RAISE` instead of drawing one flat
            // line at today's figure across the whole window.
            "burn_cap": max_turnstile_burn_per_block(last.height),
        }));
    }

    // Recent blocks that actually burned, newest first.
    let recent: Vec<Value> = points
        .iter()
        .rev()
        .filter(|p| p.burned > 0)
        .take(RECENT)
        .map(|p| {
            // Utilisation against the cap that governed that block, not the one
            // in force now: a 100 MDW burn before the raise was a full block and
            // must not read as a tenth of one afterwards.
            let cap = max_turnstile_burn_per_block(p.height).max(1);
            json!({
                "height": p.height,
                "timestamp": p.timestamp,
                "hash": hex::encode(p.hash),
                "burned": p.burned,
                "tx_count": p.mints,
                "cap_pct": ((p.burned as f64) * 100.0 / cap as f64 * 10.0).round() / 10.0,
                "burn_cap": max_turnstile_burn_per_block(p.height),
            })
        })
        .collect();

    // 24-hour window, from the tip's timestamp.
    let tip_ts = anchor.timestamp;
    let since = tip_ts.saturating_sub(DAY);
    let window: Vec<&Row> = rows.iter().filter(|r| r.timestamp >= since && r.timestamp <= tip_ts).collect();
    let burn_24h: u64 = window.iter().map(|r| r.burned).sum();
    let blocks_24h = window.len() as u64;
    let burn_per_day = burn_24h;
    let days_to_drain = if burn_per_day > 0 {
        Some(remaining_legacy as f64 / burn_per_day as f64)
    } else {
        None
    };
    let blocks_to_sunset = H_SUNSET.saturating_sub(anchor.height);
    let nominal_secs = blocks_to_sunset.saturating_mul(BLOCK_SECS);
    let blocks_per_day = if blocks_24h > 0 {
        blocks_24h as f64
    } else {
        DAY as f64 / BLOCK_SECS as f64
    };
    let days_to_sunset = blocks_to_sunset as f64 / blocks_per_day;

    let pct = |part: u64, whole: u64| -> f64 {
        if whole == 0 {
            0.0
        } else {
            ((part as f64) * 10_000.0 / whole as f64).round() / 100.0
        }
    };

    json!({
        "h_pq": H_PQ,
        "h_sunset": H_SUNSET,
        "height": anchor.height,
        "timestamp": anchor.timestamp,
        "now": now,
        "active": anchor.height >= H_PQ,
        "sealed": anchor.height >= H_SUNSET,
        "blocks_to_sunset": blocks_to_sunset,
        "sunset_eta_secs": nominal_secs,
        "estimated_sunset_at": tip_ts.saturating_add(nominal_secs),
        // The velocity cap as the chain stands: 100 MDW/blk before
        // `h_burn_cap_raise`, 1,000 MDW/blk from it until the seal. The old
        // name is kept and now carries the active figure (identical to the
        // constant until the raise), and the timetable is published beside it.
        "burn_cap_per_block": max_turnstile_burn_per_block(anchor.height),
        "h_burn_cap_raise": H_BURN_CAP_RAISE,
        "burn_cap_active": max_turnstile_burn_per_block(anchor.height),
        "burn_cap_after": MAX_TURNSTILE_BURN_PER_BLOCK_V2,
        "burn_cap_raised": anchor.height >= H_BURN_CAP_RAISE,
        "pq_state": pq.state,
        "pq_ready": pq.ready,
        "pq_error": pq.error,
        "pq_utxos": pq.utxos,
        "pq_mempool_count": pq.mempool_count,
        "pq_mempool_bytes": pq.mempool_bytes,
        "pq_peers": pq.peers,
        "finality_floor": pq.finality_floor,
        "pool": {
            // What was actually minted before the fork: the real legacy pool.
            "opening": opening_legacy,
            // The schedule's ceiling, which the consensus cap counts down.
            "opening_cap": opening_cap,
            "migrated": migrated_total,
            "remaining": remaining_legacy,
            "remaining_cap": anchor.legacy_pool_remaining,
            "drained_pct": pct(migrated_total, opening_legacy),
            "cap_drained_pct": pct(migrated_total, opening_cap),
            "pq_coinbase_minted": pq_minted,
            "pq_supply": pq_supply,
            "total_supply": total_supply,
            "burn_24h": burn_24h,
            "blocks_24h": blocks_24h,
            "burn_rate_per_day": burn_per_day,
            "days_to_drain": days_to_drain,
            "days_to_sunset": days_to_sunset,
            "sunset_pace_blocks_per_day": blocks_per_day,
        },
        "index": {
            "from": indexed_from,
            "to": anchor.height,
            "complete": complete,
            "pruned_below": pruned_below,
            "rows": rows.len(),
            "bucket_blocks": bucket,
            "pq_supply_partial": !complete,
        },
        "series": series,
        "recent": recent,
    })
}

/// Syncs the tracker and returns its report for the chain `node` is on.
fn current(index: &SharedIndex, node: &NodeHandle) -> anyhow::Result<Arc<Report>> {
    let mut idx = index
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let state = node.state();
    let view = node.lact_view();
    let pq = PqInfo {
        state: if state.height >= H_SUNSET {
            "sealed"
        } else if state.height >= H_PQ {
            "active"
        } else {
            "scheduled"
        },
        ready: view.error.is_none(),
        error: view.error.clone(),
        utxos: view.utxos.len(),
        mempool_count: view.mempool.len(),
        mempool_bytes: view.mempool_bytes,
        peers: view.peers,
        finality_floor: node.storage().finality().ok().map(|f| f.floor),
    };
    let storage = node.storage();
    idx.turnstile
        .report(&storage, &state, &pq, unix_now())
}

/// `GET /explorer/turnstile`: the turnstile report.
pub async fn turnstile(
    AxState(node): AxState<NodeHandle>,
    Extension(index): Extension<SharedIndex>,
) -> Result<Response, ApiError> {
    let report = tokio::task::spawn_blocking(move || current(&index, &node))
        .await
        .map_err(internal)?
        .map_err(internal)?;
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        report.body.clone(),
    )
        .into_response())
}

/// The compact turnstile summary, if a caller wants it without the series.
#[allow(dead_code)]
pub(super) async fn summary(node: NodeHandle, index: SharedIndex) -> Result<Value, ApiError> {
    let report = tokio::task::spawn_blocking(move || current(&index, &node))
        .await
        .map_err(internal)?
        .map_err(internal)?;
    let j = &report.json;
    Ok(json!({
        "h_pq": j["h_pq"],
        "h_sunset": j["h_sunset"],
        "active": j["active"],
        "pool": j["pool"],
        "blocks_to_sunset": j["blocks_to_sunset"],
        "url": "/explorer/turnstile",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::types::COIN;

    fn row(height: u64, ts: u64, burned: u64, reward: u64) -> Row {
        Row {
            height,
            timestamp: ts,
            hash: [height as u8; 32],
            burned,
            reward,
            mints: if burned > 0 { 1 } else { 0 },
            known: true,
        }
    }

    fn pq() -> PqInfo {
        PqInfo {
            state: "active",
            ready: true,
            error: None,
            utxos: 3,
            mempool_count: 1,
            mempool_bytes: 100,
            peers: 2,
            finality_floor: Some(86_500),
        }
    }

    /// The pool arithmetic splits the ceiling from the real supply: the report
    /// shows the legacy pool as `supply - burned`, and the cap separately.
    #[test]
    fn the_legacy_pool_is_the_supply_less_what_burned_not_the_cap() {
        let turns = Turnstile::default();
        let opening_cap = turns.pool_at_activation();
        // A schedule ceiling 1,000 above what was actually minted, and 400
        // burned in two blocks.
        let supply = opening_cap - 1_000;
        let rows = vec![
            row(H_PQ, 1_000, 250, 10),
            row(H_PQ + 1, 1_060, 150, 10),
        ];
        let anchor = Anchor {
            height: H_PQ + 2,
            timestamp: 1_120,
            supply,
            legacy_pool_remaining: opening_cap - 400,
        };
        let j = build_report(&rows, H_PQ, &anchor, &pq(), 0, 2_000);
        assert_eq!(j["pool"]["opening"], supply);
        assert_eq!(j["pool"]["opening_cap"], opening_cap);
        assert_eq!(j["pool"]["migrated"], 400);
        assert_eq!(j["pool"]["remaining"], supply - 400);
        assert_eq!(j["pool"]["remaining_cap"], opening_cap - 400);
        assert!(
            j["pool"]["remaining"].as_u64().unwrap() < j["pool"]["remaining_cap"].as_u64().unwrap(),
            "the old Network tile showed the cap and called it the pool"
        );
        assert_eq!(j["pool"]["pq_coinbase_minted"], 20);
        assert_eq!(j["pool"]["pq_supply"], 420);
        assert_eq!(j["pool"]["total_supply"], supply + 20);
        assert_eq!(j["index"]["complete"], true);
        // The series ends on the same figures the totals state.
        let last = j["series"].as_array().unwrap().last().unwrap();
        assert_eq!(last["legacy_pool_remaining"], supply - 400);
        assert_eq!(last["cumulative_migrated"], 400);
        assert_eq!(last["block_burned"], 150, "one block per bucket here");
        let total: u64 = j["series"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["block_burned"].as_u64().unwrap())
            .sum();
        assert_eq!(total, 400, "the buckets add up to what burned");
    }

    /// The series is capped at MAX_POINTS buckets however long the chain runs,
    /// and each bucket carries the last height's pool and the sum of its burns.
    #[test]
    fn the_series_buckets_instead_of_growing_with_the_chain() {
        let n = 4_320u64;
        let turns = Turnstile::default();
        let opening_cap = turns.pool_at_activation();
        let rows: Vec<Row> = (0..n)
            .map(|i| row(H_PQ + i, 1_000 + i * 60, COIN, 10))
            .collect();
        let anchor = Anchor {
            height: H_PQ + n,
            timestamp: 1_000 + n * 60,
            supply: opening_cap,
            legacy_pool_remaining: opening_cap - n * COIN,
        };
        let j = build_report(&rows, H_PQ, &anchor, &pq(), 0, 9_999_999);
        let series = j["series"].as_array().unwrap();
        assert!(series.len() <= MAX_POINTS, "{} points", series.len());
        assert_eq!(series.len(), MAX_POINTS);
        let bucket = j["index"]["bucket_blocks"].as_u64().unwrap();
        assert_eq!(bucket, 18, "4,320 / 240");
        for s in series {
            assert_eq!(s["blocks"], bucket);
            assert_eq!(s["block_burned"].as_u64().unwrap(), bucket * COIN);
        }
        let last = series.last().unwrap();
        assert_eq!(last["height_end"], H_PQ + n - 1);
        assert_eq!(last["legacy_pool_remaining"], anchor.legacy_pool_remaining);
        assert_eq!(last["cumulative_migrated"], n * COIN);
    }

    /// A cap-saturated block is reported at 100% and a half block at 50%; a
    /// block with no burns is not in the recent list.
    #[test]
    fn recent_lists_burns_with_their_cap_utilisation() {
        let cap = max_turnstile_burn_per_block(H_PQ);
        let rows = vec![
            row(H_PQ, 1_000, 0, 10),
            row(H_PQ + 1, 1_060, cap, 10),
            row(H_PQ + 2, 1_120, cap / 2, 10),
        ];
        let anchor = Anchor {
            height: H_PQ + 3,
            timestamp: 1_200,
            supply: Turnstile::default().pool_at_activation(),
            legacy_pool_remaining: Turnstile::default().pool_at_activation() - cap - cap / 2,
        };
        let j = build_report(&rows, H_PQ, &anchor, &pq(), 0, 1_300);
        let recent = j["recent"].as_array().unwrap();
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0]["height"], H_PQ + 2, "newest first");
        assert_eq!(recent[0]["cap_pct"], 50.0);
        assert_eq!(recent[1]["cap_pct"], 100.0);
        assert_eq!(recent[1]["tx_count"], 1);
    }

    /// A pruned prefix still ends the series on the consensus figures, and the
    /// report says it is partial instead of claiming completeness.
    #[test]
    fn a_pruned_prefix_is_marked_partial_and_anchored_at_the_tip() {
        let turns = Turnstile::default();
        let opening_cap = turns.pool_at_activation();
        // Only the last two blocks are indexed; 100 MDW burned before them.
        let rows = vec![
            row(H_PQ + 10, 2_000, 250, 10),
            row(H_PQ + 11, 2_060, 150, 10),
        ];
        let anchor = Anchor {
            height: H_PQ + 12,
            timestamp: 2_120,
            supply: opening_cap,
            legacy_pool_remaining: opening_cap - 500,
        };
        let j = build_report(&rows, H_PQ + 10, &anchor, &pq(), H_PQ + 10, 2_200);
        assert_eq!(j["index"]["complete"], false);
        assert_eq!(j["pool"]["migrated"], 500);
        let last = j["series"].as_array().unwrap().last().unwrap();
        assert_eq!(last["cumulative_migrated"], 500);
        assert_eq!(last["legacy_pool_remaining"], opening_cap - 500);
    }

    /// The 24-hour burn rate and sunset pace come from the tip window, not the
    /// whole chain.
    #[test]
    fn the_24h_rate_uses_only_the_last_day() {
        let cap = max_turnstile_burn_per_block(H_PQ);
        let tip_ts = 10 * DAY;
        let rows = vec![
            row(H_PQ, DAY, 10 * COIN, 0),
            row(H_PQ + 1, tip_ts - 3600, 2 * COIN, 0),
            row(H_PQ + 2, tip_ts - 60, 1 * COIN, 0),
        ];
        let turns = Turnstile::default();
        let opening = turns.pool_at_activation();
        let anchor = Anchor {
            height: H_PQ + 3,
            timestamp: tip_ts,
            supply: opening,
            legacy_pool_remaining: opening - 13 * COIN,
        };
        let j = build_report(&rows, H_PQ, &anchor, &pq(), 0, tip_ts);
        assert_eq!(j["pool"]["burn_24h"], 3 * COIN);
        assert_eq!(j["pool"]["blocks_24h"], 2);
        assert_eq!(j["blocks_to_sunset"], H_SUNSET - (H_PQ + 3));
        let days = j["pool"]["days_to_drain"].as_f64().unwrap();
        let expect = (opening - 13 * COIN) as f64 / (3 * COIN) as f64;
        assert!((days - expect).abs() < 1e-9, "{days} vs {expect}");
        assert!(cap > 0);
    }

    /// Utilisation is measured against the cap in force at the row's own
    /// height: a 100 MDW burn filled a block before the raise and is a tenth of
    /// one after it, and the series carries each bucket's cap so the chart's
    /// reference can step there instead of drawing one flat line.
    #[test]
    fn cap_utilisation_follows_the_cap_at_each_rows_height() {
        let before = max_turnstile_burn_per_block(H_BURN_CAP_RAISE - 1);
        let after = max_turnstile_burn_per_block(H_BURN_CAP_RAISE);
        assert_eq!(before, 100 * COIN);
        assert_eq!(after, 1_000 * COIN);

        let rows = vec![
            row(H_BURN_CAP_RAISE - 1, 1_000, before, 10),
            row(H_BURN_CAP_RAISE, 1_060, before, 10),
            row(H_BURN_CAP_RAISE + 1, 1_120, after, 10),
        ];
        let anchor = Anchor {
            height: H_BURN_CAP_RAISE + 2,
            timestamp: 1_200,
            supply: Turnstile::default().pool_at_activation(),
            legacy_pool_remaining: Turnstile::default().pool_at_activation()
                - before
                - before
                - after,
        };
        let j = build_report(&rows, H_BURN_CAP_RAISE - 1, &anchor, &pq(), 0, 1_300);
        let recent = j["recent"].as_array().unwrap();
        assert_eq!(recent.len(), 3);
        assert_eq!(recent[0]["height"], H_BURN_CAP_RAISE + 1, "newest first");
        assert_eq!(recent[0]["cap_pct"], 100.0);
        assert_eq!(
            recent[1]["cap_pct"], 10.0,
            "the same 100 MDW burn is a tenth of the raised cap"
        );
        assert_eq!(
            recent[2]["cap_pct"], 100.0,
            "a 100 MDW block was full before the raise"
        );

        // The series states each bucket's cap, so the reference steps.
        let series = j["series"].as_array().unwrap();
        assert_eq!(series.len(), 3, "one block per bucket");
        assert_eq!(series[0]["burn_cap"], before);
        assert_eq!(series[1]["burn_cap"], after);
        assert_eq!(series[2]["burn_cap"], after);

        // And the report publishes the timetable beside the active figure.
        assert_eq!(j["h_pq"], H_PQ);
        assert_eq!(j["h_burn_cap_raise"], H_BURN_CAP_RAISE);
        assert_eq!(j["burn_cap_active"], after);
        assert_eq!(j["burn_cap_after"], after);
        assert_eq!(j["burn_cap_per_block"], after);
        assert_eq!(j["burn_cap_raised"], true);

        // Below the raise the active figure is still the old cap.
        let low = Anchor {
            height: H_BURN_CAP_RAISE - 1,
            timestamp: 1_000,
            supply: anchor.supply,
            legacy_pool_remaining: anchor.legacy_pool_remaining,
        };
        let j = build_report(&rows[..1], H_BURN_CAP_RAISE - 1, &low, &pq(), 0, 1_100);
        assert_eq!(j["burn_cap_active"], before);
        assert_eq!(j["burn_cap_per_block"], before);
        assert_eq!(j["burn_cap_raised"], false);
        assert_eq!(j["burn_cap_after"], after, "the timetable is still published");
    }
}
