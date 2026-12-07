//! Post-quantum blocks on the production consensus path (Pass 3A).
//!
//! These run without `fast-mining`: blocks come from the template builder and
//! their proof of work is taken as checked, exactly as `bonded_tests` does. What
//! they pin is everything *around* the proof of work — that a block with no PQ
//! transactions folds and hashes exactly as before, that a block with them
//! commits to them through the midstate, and that every rejection leaves both
//! the legacy state and the PQ UTXO set untouched.

use super::lact::coin::{Coin, LactContext, Opening};
use super::lact::ledger::{output_outpoint, LactUtxoSet};
use super::lact::stealth::{MasterSeed, PqAddress, SpendKey};
use super::lact::tx::{LactTx, PayRef, SpendRef};
use super::lact::RngCore;
use super::mw::WalletKeys;
use super::state::{
    apply_batch, apply_lact_batch, apply_lact_batch_skip_pow, validate_lact_contents,
};
use super::template::build_template_relayed;
use super::types::*;
use anyhow::Result;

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

/// A wallet: subaddress 0's address and spend key, from one seed.
fn wallet(tag: u8) -> (PqAddress, SpendKey) {
    let seed = MasterSeed::from_bytes([tag; 32]);
    (seed.address(), seed.spend_key())
}

/// A chain just past genesis, with its timestamps.
fn chain() -> (State, Vec<u64>) {
    let mut state = State::genesis();
    apply_batch(&mut state, Batch::genesis(), &[]).expect("genesis applies");
    let ts = vec![Batch::genesis().timestamp];
    (state, ts)
}

/// The next block, built from a template and carrying no PQ transactions yet.
fn next_block(state: &State, ts: &[u64]) -> LactBatch {
    let payout = WalletKeys::random().address();
    let stamp = ts.last().expect("timestamps") + 60;
    let (template, _) = build_template_relayed(
        state,
        ts,
        &[],
        &[(payout, 1)],
        [0u8; 32],
        Some(stamp),
        None,
        None,
    )
    .expect("template");
    LactBatch::legacy(template.batch)
}

/// Applies a block with its proof of work taken as checked.
fn apply(state: &mut State, lact: &mut LactUtxoSet, block: &LactBatch, ts: &mut Vec<u64>) -> Result<()> {
    let mut header = block.header()?;
    header.height = state.height;
    let hash = compute_header_hash(&header);
    apply_lact_batch_skip_pow(state, lact, block, ts, hash)?;
    ts.push(block.batch.timestamp);
    Ok(())
}

/// A PQ coinbase paying `to`, and the coin/opening it creates.
fn pq_coinbase(
    ctx: &LactContext,
    total: u64,
    to: &PqAddress,
    rng: &mut TestRng,
) -> (LactTx, Coin, Opening) {
    let (coin, opening) = Coin::create(ctx, total, rng).expect("coin");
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
    .expect("coinbase");
    (tx, coin, opening)
}

/// A PQ transfer spending one outpoint and paying `to`, signed by `owner`.
fn pq_transfer(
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

/// A block that carries no PQ transactions is folded, hashed and encoded
/// exactly as it was before this pass.
#[test]
fn legacy_blocks_carry_no_pq_overhead() {
    let genesis = Batch::genesis();
    let prev = [0x11u8; 32];
    let wrapped = LactBatch::legacy(genesis.clone());

    assert!(wrapped.is_legacy());
    assert_eq!(wrapped.pq_bytes(), 0);
    assert_eq!(wrapped.pq_root().expect("root"), None);

    // The fold is the legacy fold, byte for byte.
    assert_eq!(
        fold_block_pq(&prev, genesis, None),
        fold_block(&prev, genesis)
    );
    assert_eq!(
        wrapped.post_tx_midstate(&prev).expect("fold"),
        fold_block(&prev, genesis)
    );
    // And so is the header a miner grinds on.
    assert_eq!(
        wrapped.header().expect("header").post_tx_midstate,
        genesis.header().post_tx_midstate
    );
    assert_eq!(
        compute_header_hash(&wrapped.header().expect("header")),
        compute_header_hash(&genesis.header())
    );

    // The wire form is the legacy encoding plus an explicit zero count: four
    // bytes, and no PQ payload.
    let legacy = bincode::serialize(genesis).expect("legacy encoding");
    let bytes = wrapped.to_bytes().expect("wire");
    assert_eq!(bytes.len(), legacy.len() + 4);
    assert_eq!(&bytes[..legacy.len()], &legacy[..]);
    assert_eq!(&bytes[legacy.len()..], &[0u8; 4]);

    let back = LactBatch::from_bytes(&bytes).expect("decode");
    assert_eq!(&back.batch, genesis);
    assert!(back.txs.is_empty());
}

/// A PQ coinbase in one block, then a PQ transfer in the next: the ledger
/// records the mint, then the spend.
#[test]
fn pq_coinbase_then_transfer_update_the_ledger() {
    let mut rng = TestRng { state: 7_701 };
    let ctx = LactContext::lab();
    let mut lact = LactUtxoSet::new(ctx.clone());
    let (mut state, mut ts) = chain();
    let (alice, alice_key) = wallet(1);
    let (bob, _) = wallet(2);

    // Block 1: mint into the PQ set.
    let height = state.height;
    let total = block_reward(height).min(1_000_000);
    let (coinbase, coin, opening) = pq_coinbase(&ctx, total, &alice, &mut rng);
    let mut block = next_block(&state, &ts);
    block.txs = vec![coinbase];
    let before = state.height;
    let prev_midstate = state.mw_midstate;
    let expected_midstate = block.post_tx_midstate(&prev_midstate).expect("fold");
    assert_ne!(
        expected_midstate,
        fold_block(&prev_midstate, &block.batch),
        "a PQ block commits to more than the legacy fold"
    );
    apply(&mut state, &mut lact, &block, &mut ts).expect("PQ coinbase block applies");
    assert_eq!(state.height, before + 1);
    assert_eq!(lact.len(), 2, "one payment and one public change coin");
    assert_eq!(state.mw_midstate, expected_midstate, "the midstate covers the PQ commitment");

    // The coin the ledger holds is the one the coinbase paid.
    let minted = block.txs[0].id().expect("id");
    let outpoint = output_outpoint(&minted, 0);
    assert!(lact.contains(&outpoint));
    assert_eq!(lact.get(&outpoint).expect("record").spend_pk, alice.spend_pk());

    // Block 2: spend it.
    let transfer = pq_transfer(&ctx, outpoint, &coin, &opening, &alice_key, &bob, total, &mut rng);
    let mut block2 = next_block(&state, &ts);
    block2.txs = vec![transfer];
    apply(&mut state, &mut lact, &block2, &mut ts).expect("PQ transfer block applies");
    assert!(!lact.contains(&outpoint), "the input is spent");
    assert_eq!(state.height, before + 2);
}

/// The same coin twice, in two different transactions: the second is refused
/// and nothing is mutated.
#[test]
fn pq_double_spend_is_rejected_atomically() {
    let mut rng = TestRng { state: 7_702 };
    let ctx = LactContext::lab();
    let mut lact = LactUtxoSet::new(ctx.clone());
    let (mut state, mut ts) = chain();
    let (alice, alice_key) = wallet(3);
    let (bob, _) = wallet(4);
    let (carol, _) = wallet(5);

    let total = block_reward(state.height).min(1_000_000);
    let (coinbase, coin, opening) = pq_coinbase(&ctx, total, &alice, &mut rng);
    let mut block = next_block(&state, &ts);
    block.txs = vec![coinbase.clone()];
    apply(&mut state, &mut lact, &block, &mut ts).expect("coinbase block");
    let outpoint = output_outpoint(&coinbase.id().expect("id"), 0);

    let first = pq_transfer(&ctx, outpoint, &coin, &opening, &alice_key, &bob, total, &mut rng);
    let mut block2 = next_block(&state, &ts);
    block2.txs = vec![first];
    apply(&mut state, &mut lact, &block2, &mut ts).expect("first spend");

    let height = state.height;
    let len = lact.len();
    let second = pq_transfer(&ctx, outpoint, &coin, &opening, &alice_key, &carol, total, &mut rng);
    let mut block3 = next_block(&state, &ts);
    block3.txs = vec![second];
    assert!(apply(&mut state, &mut lact, &block3, &mut ts).is_err());
    assert_eq!(state.height, height, "no block was applied");
    assert_eq!(lact.len(), len, "the PQ set is untouched");
}

/// A valid signature under a key that is not the one the output carries: the
/// envelope accepts it, the ledger does not.
#[test]
fn pq_substituted_spend_key_is_rejected_atomically() {
    let mut rng = TestRng { state: 7_703 };
    let ctx = LactContext::lab();
    let mut lact = LactUtxoSet::new(ctx.clone());
    let (mut state, mut ts) = chain();
    let (alice, _) = wallet(6);
    let (_, mallory_key) = wallet(7);
    let (bob, _) = wallet(8);

    let total = block_reward(state.height).min(1_000_000);
    let (coinbase, coin, opening) = pq_coinbase(&ctx, total, &alice, &mut rng);
    let mut block = next_block(&state, &ts);
    block.txs = vec![coinbase.clone()];
    apply(&mut state, &mut lact, &block, &mut ts).expect("coinbase block");
    let outpoint = output_outpoint(&coinbase.id().expect("id"), 0);

    // Mallory signs her own key over a spend of Alice's coin.
    let theft = pq_transfer(&ctx, outpoint, &coin, &opening, &mallory_key, &bob, total, &mut rng);
    theft.verify(&ctx).expect("the envelope cannot tell");

    let height = state.height;
    let len = lact.len();
    let mut block2 = next_block(&state, &ts);
    block2.txs = vec![theft];
    let err = apply(&mut state, &mut lact, &block2, &mut ts).expect_err("must be refused");
    assert!(format!("{err}").contains("PQ transaction"), "{err}");
    assert_eq!(state.height, height);
    assert_eq!(lact.len(), len);
    assert!(lact.contains(&outpoint), "the coin is still unspent");
}

/// Too much PQ payload for one block is refused before any proof is checked.
#[test]
fn oversized_pq_payload_is_rejected() {
    let mut rng = TestRng { state: 7_704 };
    let ctx = LactContext::lab();
    let (mut state, mut ts) = chain();
    let mut lact = LactUtxoSet::new(ctx.clone());
    let (alice, alice_key) = wallet(9);
    let (bob, _) = wallet(10);

    // Three 2-in/2-out transfers are 3 x 150,610 bytes: over the 400,000-byte
    // block budget, and under the four-transaction count limit.
    let mut txs = Vec::new();
    for _ in 0..3 {
        let (a, oa) = Coin::create(&ctx, 300_000, &mut rng).expect("coin");
        let (c, oc) = Coin::create(&ctx, 200_000, &mut rng).expect("coin");
        let (d, od) = Coin::create(&ctx, 300_000, &mut rng).expect("coin");
        let (e, oe) = Coin::create(&ctx, 200_000, &mut rng).expect("coin");
        let mut tx = LactTx::transfer(
            &ctx,
            &[
                SpendRef {
                    outpoint: [1u8; 32],
                    u: &a.u,
                    value: oa.value,
                    mask: &oa.mask,
                    spend_pk: &alice_key.verifying_key(),
                },
                SpendRef {
                    outpoint: [2u8; 32],
                    u: &c.u,
                    value: oc.value,
                    mask: &oc.mask,
                    spend_pk: &alice_key.verifying_key(),
                },
            ],
            &[
                PayRef {
                    coin: &d,
                    opening: &od,
                    to: &bob,
                },
                PayRef {
                    coin: &e,
                    opening: &oe,
                    to: &alice,
                },
            ],
            0,
            &mut rng,
        )
        .expect("2-in/2-out transfer");
        tx.sign(&alice_key).expect("sign");
        txs.push(tx);
    }
    let bytes: u64 = txs.iter().map(|t| t.wire_len() as u64).sum();
    assert!(bytes > MAX_LACT_BLOCK_BYTES, "{bytes}");

    let err = validate_lact_contents(&txs, state.height).expect_err("over budget");
    assert!(format!("{err}").contains("PQ transactions"), "{err}");

    // And the block entry point refuses them before touching any state.
    let height = state.height;
    let mut block = next_block(&state, &ts);
    block.txs = txs;
    assert!(apply(&mut state, &mut lact, &block, &mut ts).is_err());
    assert_eq!(state.height, height);
    assert!(lact.is_empty());
}

/// A PQ coinbase may not mint more than the block's scheduled reward.
#[test]
fn pq_coinbase_over_the_reward_is_rejected() {
    let mut rng = TestRng { state: 7_705 };
    let ctx = LactContext::lab();
    let (state, _) = chain();
    let (alice, _) = wallet(11);
    let cap = block_reward(state.height);
    let (tx, _, _) = pq_coinbase(&ctx, cap + 1, &alice, &mut rng);
    assert_eq!(tx.header.v_in, cap + 1);
    let err = validate_lact_contents(&[tx], state.height).expect_err("over the reward");
    assert!(format!("{err}").contains("PQ coinbase mints"), "{err}");
}

/// Work is checked before PQ proofs: a block with an invalid payload *and*
/// unsolved work is refused for its work, so a peer cannot make this node
/// spend a proof on work it never did.
#[test]
fn bogus_work_is_rejected_before_pq_proofs() {
    let mut rng = TestRng { state: 7_706 };
    let ctx = LactContext::lab();
    let mut lact = LactUtxoSet::new(ctx.clone());
    let (mut state, ts) = chain();
    let (alice, _) = wallet(12);

    // A coinbase whose proof layer is broken: `x2` no longer hashes its own
    // commitment, which the range-proof verifier checks and the canonical
    // encoding does not (so the payload still encodes and still has an id).
    let total = block_reward(state.height).min(1_000_000);
    let (mut coinbase, _, _) = pq_coinbase(&ctx, total, &alice, &mut rng);
    coinbase.outputs[0].coin.x2[0] ^= 1;
    coinbase
        .verify(&ctx)
        .expect_err("the payload must not verify");

    let mut block = next_block(&state, &ts);
    block.txs = vec![coinbase];
    let height = state.height;
    let len = lact.len();

    // With the work taken as checked, the payload is what is refused — which
    // proves the corruption is detectable, so the assertion below is about
    // ordering and not about a payload the verifier would have accepted.
    let mut header = block.header().expect("header");
    header.height = height;
    let hash = compute_header_hash(&header);
    let err = apply_lact_batch_skip_pow(&mut state, &mut lact, &block, &ts, hash)
        .expect_err("the payload is invalid");
    assert!(format!("{err}").contains("PQ transaction"), "{err}");

    // With the work checked — the template's extension was never solved — the
    // work is what is refused, and no proof was run: the error says nothing
    // about a PQ transaction.
    let err = apply_lact_batch(&mut state, &mut lact, &block, &ts)
        .expect_err("the work does not verify");
    let text = format!("{err}");
    assert!(
        text.contains("Proof-of-work") || text.contains("difficulty target"),
        "{text}"
    );
    assert!(
        !text.contains("PQ transaction"),
        "the proof layer ran before the work: {text}"
    );
    assert_eq!(state.height, height, "no block was applied");
    assert_eq!(lact.len(), len, "the PQ set is untouched");
}

/// The node's commit sequence, end to end: apply both halves, persist the
/// block, the set and the undo record, then rewind the set with that record.
///
/// This is `Node::on_lact_block_validated` without the swarm: the same calls in
/// the same order, so a change to any of them — the payload table, the set
/// snapshot, the undo attachment — fails here rather than in a running node.
#[test]
fn the_node_commit_sequence_persists_and_rewinds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = crate::storage::Storage::open(dir.path()).expect("open storage");

    let (mut state, ts) = chain();
    // Genesis, committed the way the node does it at startup.
    storage
        .commit_chain(
            0,
            std::slice::from_ref(&Batch::genesis().clone()),
            std::slice::from_ref(&state.effects),
            &state,
        )
        .expect("genesis commits");

    let mut lact = LactUtxoSet::lab();
    let before = lact.len();

    let ctx = LactContext::lab();
    let mut rng = TestRng { state: 7_901 };
    let (alice, _) = wallet(20);
    let total = block_reward(state.height).min(1_000_000);
    let (coinbase, _, _) = pq_coinbase(&ctx, total, &alice, &mut rng);
    let mut block = next_block(&state, &ts);
    block.txs = vec![coinbase];
    let height = state.height;

    // The node's order: record the undo against the set the block spends from,
    // apply both halves, then commit legacy, payload, set and undo. The work is
    // taken as checked, as the node's own template path does.
    let undo = crate::storage::LactUndo::record(&lact, &block.txs).expect("undo records");
    let mut header = block.header().expect("header");
    header.height = height;
    let hash = compute_header_hash(&header);
    apply_lact_batch_skip_pow(&mut state, &mut lact, &block, &ts, hash)
        .expect("the block applies");
    assert!(lact.len() > before, "the payload credited outputs");
    storage
        .commit_chain_lact(
            height,
            std::slice::from_ref(&block),
            std::slice::from_ref(&state.effects),
            &state,
        )
        .expect("the legacy half commits");
    storage.save_lact_batch(height, &block).expect("payload stored");
    storage.save_lact_utxos(&lact).expect("set stored");
    storage.attach_lact_undo(height, undo).expect("undo attached");

    // What a reader gets back is the block with its payload and the set at the
    // tip, not a legacy block with the payload dropped.
    let stored = storage
        .load_lact_batch(height)
        .expect("load")
        .expect("a block");
    assert_eq!(stored.txs.len(), 1);
    assert_eq!(
        stored.to_bytes().expect("bytes"),
        block.to_bytes().expect("bytes")
    );
    let snapshot = storage.load_lact_utxos().expect("load").expect("a set");
    assert_eq!(snapshot.len(), lact.len());

    // And the undo record rewinds the set to what it was before the block.
    let rewound = storage.lact_at(&lact, height + 1, height).expect("rewind");
    assert_eq!(
        rewound.len(),
        before,
        "the rewind removes exactly what the block made"
    );
}

// ── Pass 3B-3: forks, sync chunks and the built-in miner ─────────────────

/// A PQ block replaced by a legacy block at the same height: the set comes back
/// to where the fork left it, and the replaced payload is no longer the one the
/// chain holds.
#[cfg(feature = "node")]
#[test]
fn a_pq_block_on_a_fork_is_rewound_to_the_fork_point() {
    use crate::storage::{LactUndo, Storage};

    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Storage::open(dir.path()).expect("storage");
    let mut rng = TestRng { state: 6_001 };
    let ctx = LactContext::lab();
    let mut lact = LactUtxoSet::new(ctx.clone());
    let (mut state, mut ts) = chain();
    // Genesis, committed the way the node does it at startup.
    storage
        .commit_chain(
            0,
            std::slice::from_ref(&Batch::genesis().clone()),
            std::slice::from_ref(&state.effects),
            &state,
        )
        .expect("genesis commits");
    let (alice, _) = wallet(1);

    // Height 1: a legacy block, committed.
    let first = state.height;
    let b1 = next_block(&state, &ts);
    apply(&mut state, &mut lact, &b1, &mut ts).expect("b1");
    storage
        .commit_chain_lact(
            first,
            std::slice::from_ref(&b1),
            &[state.effects.clone()],
            &state,
        )
        .expect("commit b1");
    let set_after_1 = lact.clone();
    let state_after_1 = state.clone();
    let ts_after_1 = ts.clone();

    // Height 2: a PQ coinbase, committed with its payload and its undo.
    let second = state.height;
    let total = block_reward(second).min(1_000_000);
    let (coinbase, _, _) = pq_coinbase(&ctx, total, &alice, &mut rng);
    let mut b2 = next_block(&state, &ts);
    b2.txs = vec![coinbase];
    let undo = LactUndo::record(&set_after_1, &b2.txs).expect("undo");
    apply(&mut state, &mut lact, &b2, &mut ts).expect("b2");
    storage
        .commit_chain_lact(
            second,
            std::slice::from_ref(&b2),
            &[state.effects.clone()],
            &state,
        )
        .expect("commit b2");
    storage.save_lact_batch(second, &b2).expect("payload");
    storage.attach_lact_undo(second, undo).expect("undo");
    let set_after_2 = lact.clone();
    assert!(
        set_after_2.len() > set_after_1.len(),
        "the PQ coinbase minted into the set"
    );

    // A competing legacy block at the same height replaces it. The set at the
    // fork point is taken *before* the commit, which is the only order that
    // works: the commit rewrites the undo record the rewind would read.
    let base = storage
        .lact_at(&set_after_2, state.height, second)
        .expect("set at the fork point");
    assert_eq!(base.len(), set_after_1.len(), "the fork point is before the coinbase");
    let mut fork_state = state_after_1.clone();
    let mut fork_ts = ts_after_1.clone();
    let mut fork_lact = set_after_1.clone();
    let alt = next_block(&state_after_1, &fork_ts);
    apply(&mut fork_state, &mut fork_lact, &alt, &mut fork_ts).expect("alt");
    storage
        .commit_chain_lact(
            second,
            std::slice::from_ref(&alt),
            &[fork_state.effects.clone()],
            &fork_state,
        )
        .expect("replace");
    // What the node does after a replacement: the replaced payload's row goes.
    storage
        .save_lact_batch(second, &LactBatch::legacy(alt.batch.clone()))
        .expect("clear");
    storage
        .attach_lact_undo(second, crate::storage::LactUndo::default())
        .expect("clear undo");

    // The branch is replayed: the replaced payload is undone, the winner's own
    // (there is none) applied.
    let after = crate::node::lact_replay_branch(&storage, base, second, fork_state.height)
        .expect("replay");
    assert_eq!(
        after.len(),
        fork_lact.len(),
        "the PQ set ends where the winning branch leaves it"
    );
    let mut got: Vec<[u8; 32]> = after.iter().map(|(outpoint, _)| *outpoint).collect();
    let mut want: Vec<[u8; 32]> = fork_lact.iter().map(|(outpoint, _)| *outpoint).collect();
    got.sort_unstable();
    want.sort_unstable();
    assert_eq!(got, want, "coin for coin");
    assert!(
        storage
            .load_lact_batch(second)
            .expect("load")
            .map(|b| b.txs.is_empty())
            .unwrap_or(true),
        "the replaced payload is gone from storage"
    );
}

/// A chunk of blocks says which of them carry a PQ payload: a legacy block's
/// header midstate is the fold of its body, a PQ block's is not.
#[cfg(feature = "node")]
#[test]
fn a_sync_chunk_tells_pq_blocks_from_legacy_ones() {
    use crate::node::lact_payload_needed;

    let mut rng = TestRng { state: 8_008 };
    let ctx = LactContext::lab();
    let (state, ts) = chain();
    let (alice, _) = wallet(1);

    let legacy = next_block(&state, &ts);
    let mut header = legacy.header().expect("header");
    header.height = state.height;
    header.prev_midstate = state.mw_midstate;
    assert!(
        !lact_payload_needed(&legacy.batch, &header),
        "a legacy block needs no payload"
    );

    let total = block_reward(state.height).min(1_000_000);
    let mut pq = next_block(&state, &ts);
    pq.txs = vec![pq_coinbase(&ctx, total, &alice, &mut rng).0];
    let mut header = pq.header().expect("header");
    header.height = state.height;
    header.prev_midstate = state.mw_midstate;
    assert!(
        lact_payload_needed(&pq.batch, &header),
        "a PQ block has to be asked for its payload"
    );
    // And the detector agrees with the midstate the template committed to.
    assert_ne!(
        header.post_tx_midstate,
        fold_block(&state.mw_midstate, &pq.batch)
    );
}

/// What the pool selects, sealed into a template, is a block that applies: the
/// payload the template commits to is the payload the ledger needs.
#[test]
fn the_pools_selection_seals_into_a_block_that_applies() {
    use super::lact::ledger::output_outpoint;
    use super::lact::mempool::LactMempool;

    let mut rng = TestRng { state: 3_311 };
    let ctx = LactContext::lab();
    let mut lact = LactUtxoSet::new(ctx.clone());
    let (mut state, mut ts) = chain();
    let (alice, alice_key) = wallet(1);
    let (bob, _) = wallet(2);

    // Block 1 mints a coin to Alice.
    let total = block_reward(state.height).min(1_000_000);
    let (coinbase, coin, opening) = pq_coinbase(&ctx, total, &alice, &mut rng);
    let mut b1 = next_block(&state, &ts);
    b1.txs = vec![coinbase];
    apply(&mut state, &mut lact, &b1, &mut ts).expect("b1");

    // She spends it, and the pool takes the transaction.
    let coinbase_id = b1.txs[0].id().expect("id");
    let outpoint = output_outpoint(&coinbase_id, 0);
    let tx = pq_transfer(
        &ctx,
        outpoint,
        &coin,
        &opening,
        &alice_key,
        &bob,
        opening.value,
        &mut rng,
    );
    let mut pool = LactMempool::with_limits(ctx.clone(), 8, 4_000_000);
    pool.insert(&tx, &lact).expect("admitted");
    assert_eq!(pool.len(), 1);

    // The miner's template carries what the pool selected, and commits to it.
    let selected = pool.select_for_block(MAX_LACT_TXS_PER_BLOCK, MAX_LACT_BLOCK_BYTES);
    assert_eq!(selected.len(), 1, "the pool offers its one transaction");
    let payout = WalletKeys::random().address();
    let stamp = ts.last().copied().expect("timestamps") + 60;
    let (template, _) = build_template_relayed(
        &state,
        &ts,
        &[],
        &[(payout, 1)],
        [0u8; 32],
        Some(stamp),
        None,
        None,
    )
    .expect("template");
    let template = template.with_lact(selected).expect("payload accepted");
    let prev = state.mw_midstate;
    let block = LactBatch {
        batch: template.batch.clone(),
        txs: template.lact_txs.clone(),
    };
    let header = block.header().expect("header");
    assert_eq!(
        header.post_tx_midstate,
        fold_block_pq(
            &prev,
            &template.batch,
            template.pq_root().expect("root")
        ),
        "the template folds its payload"
    );
    assert_ne!(
        header.post_tx_midstate,
        fold_block(&prev, &template.batch),
        "the template's hash commits to the payload"
    );

    // The block it describes applies, and the pool drops it as confirmed.
    apply(&mut state, &mut lact, &block, &mut ts).expect("the pool's block applies");
    assert_eq!(
        pool.remove_confirmed(&block.txs),
        1,
        "the confirmed transaction leaves the pool"
    );
    assert_eq!(pool.len(), 0);
}
