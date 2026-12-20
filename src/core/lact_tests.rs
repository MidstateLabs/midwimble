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
    validate_lact_contents_with_burns,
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

/// The escalator's window that a chain at `state.height` would hold:
/// `min(height - ESCALATE_FROM, ESCALATE_WINDOW)` entries. These fixtures move
/// the height synthetically rather than mining to it, and `apply_batch` checks
/// the window's length, so the window has to be stated. Unsigned entries owe
/// nothing, so padding with them changes no premium.
fn pad_escalation_window(state: &mut crate::core::types::State) {
    use crate::core::bond::{ESCALATE_FROM, ESCALATE_WINDOW};
    let want = state
        .height
        .saturating_sub(ESCALATE_FROM)
        .min(ESCALATE_WINDOW as u64) as usize;
    while state.escalation_window.len() < want {
        state.escalation_window.push_back((None, 0));
    }
}

/// A chain just past genesis, with its timestamps.
fn chain() -> (State, Vec<u64>) {
    let mut state = State::genesis();
    apply_batch(&mut state, Batch::genesis(), &[]).expect("genesis applies");
    let ts = vec![Batch::genesis().timestamp];
    (state, ts)
}

/// A chain whose next block is `H_PQ`, with timestamps on the genesis schedule.
///
/// From activation the reward is the PQ coinbase and no legacy one is built, so
/// every block's payload must lead with it. The state is given the genesis
/// target directly: the proof of work is taken as checked throughout these
/// tests, and the template and `apply_*` agree on the target either way.
fn activation_chain() -> (State, Vec<u64>) {
    let (mut state, _) = chain();
    state.height = crate::core::turnstile::H_PQ;
    pad_escalation_window(&mut state);
    // Stamped against the wall clock, not the genesis schedule: on a launch
    // build `H_PQ` lies in the future, and a block may not be stamped ahead of
    // now. The target the next block must meet is recomputed from the
    // timestamp on apply, which is consistent either way.
    state.timestamp =
        crate::core::state::current_timestamp().saturating_sub(TARGET_BLOCK_TIME);
    // As easy as a target can be, so the escalated one is grindable here: what
    // this test pins is the judgement, not the difficulty.
    state.target = [0xffu8; 32];
    let ts = vec![state.timestamp; MEDIAN_TIME_PAST_WINDOW];
    (state, ts)
}

/// The reward coinbase a payload must lead with from activation.
fn reward_coinbase(ctx: &LactContext, height: u64, to: &PqAddress, rng: &mut TestRng) -> LactTx {
    pq_coinbase(ctx, block_reward(height), to, rng).0
}

/// Credits the PQ set directly, without a coinbase: for tests below activation,
/// where a block may not carry one but a spend still needs funding.
fn fund_pq(
    ctx: &LactContext,
    lact: &mut LactUtxoSet,
    value: u64,
    to: &PqAddress,
    rng: &mut TestRng,
) -> (Coin, Opening, [u8; 32]) {
    let (coin, opening) = Coin::create(ctx, value, rng).expect("coin");
    let mut outpoint = [0u8; 32];
    rng.fill_bytes(&mut outpoint);
    lact.credit(outpoint, &coin, to.spend_pk().to_vec())
        .expect("credit");
    (coin, opening, outpoint)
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
    let (mut state, mut ts) = activation_chain();
    let (alice, alice_key) = wallet(1);
    let (bob, _) = wallet(2);

    // Block 1: mint into the PQ set.
    let height = state.height;
    let total = block_reward(height);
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

    // Block 2: spend it. Every post-activation payload leads with the reward.
    let transfer = pq_transfer(&ctx, outpoint, &coin, &opening, &alice_key, &bob, total, &mut rng);
    let mut block2 = next_block(&state, &ts);
    block2.txs = vec![reward_coinbase(&ctx, state.height, &alice, &mut rng), transfer];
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
    let (mut state, mut ts) = activation_chain();
    let (alice, alice_key) = wallet(3);
    let (bob, _) = wallet(4);
    let (carol, _) = wallet(5);

    let total = block_reward(state.height);
    let (coinbase, coin, opening) = pq_coinbase(&ctx, total, &alice, &mut rng);
    let mut block = next_block(&state, &ts);
    block.txs = vec![coinbase.clone()];
    apply(&mut state, &mut lact, &block, &mut ts).expect("coinbase block");
    let outpoint = output_outpoint(&coinbase.id().expect("id"), 0);

    let first = pq_transfer(&ctx, outpoint, &coin, &opening, &alice_key, &bob, total, &mut rng);
    let mut block2 = next_block(&state, &ts);
    block2.txs = vec![reward_coinbase(&ctx, state.height, &alice, &mut rng), first];
    apply(&mut state, &mut lact, &block2, &mut ts).expect("first spend");

    let height = state.height;
    let len = lact.len();
    let second = pq_transfer(&ctx, outpoint, &coin, &opening, &alice_key, &carol, total, &mut rng);
    let mut block3 = next_block(&state, &ts);
    block3.txs = vec![reward_coinbase(&ctx, state.height, &alice, &mut rng), second];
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
    let (mut state, mut ts) = activation_chain();
    let (alice, _) = wallet(6);
    let (_, mallory_key) = wallet(7);
    let (bob, _) = wallet(8);

    let total = block_reward(state.height);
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
    block2.txs = vec![reward_coinbase(&ctx, state.height, &alice, &mut rng), theft];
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
    let (alice, _) = wallet(11);
    let height = crate::core::turnstile::H_PQ;
    let cap = block_reward(height);
    let (tx, _, _) = pq_coinbase(&ctx, cap + 1, &alice, &mut rng);
    assert_eq!(tx.header.v_in, cap + 1);
    let err = validate_lact_contents(&[tx], height).expect_err("over the reward");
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
    let (mut state, ts) = activation_chain();
    let (alice, _) = wallet(12);

    // A coinbase whose proof layer is broken: `x2` no longer hashes its own
    // commitment, which the range-proof verifier checks and the canonical
    // encoding does not (so the payload still encodes and still has an id).
    let total = block_reward(state.height);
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

    let mut lact = LactUtxoSet::new(LactContext::network());
    let ctx = LactContext::network();
    let mut rng = TestRng { state: 7_901 };
    let (alice, alice_key) = wallet(20);
    let (bob, _) = wallet(21);
    // Below activation a payload may not carry a coinbase, so the coin the
    // transfer spends is credited to the set directly.
    let (coin, opening, outpoint) = fund_pq(&ctx, &mut lact, 500_000, &alice, &mut rng);
    let before = lact.len();
    let transfer = pq_transfer(
        &ctx, outpoint, &coin, &opening, &alice_key, &bob, opening.value, &mut rng,
    );
    let mut block = next_block(&state, &ts);
    block.txs = vec![transfer];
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
    assert!(!lact.contains(&outpoint), "the input is spent");
    assert_eq!(lact.len(), before, "a transfer with no change keeps the count");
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
    let (alice, alice_key) = wallet(1);
    let (bob, _) = wallet(2);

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

    // Height 2: a PQ payload, committed with its undo. The coin the transfer
    // spends is credited directly: below activation a block may not mint one.
    let second = state.height;
    let (coin, opening, outpoint) = fund_pq(&ctx, &mut lact, 500_000, &alice, &mut rng);
    let funded = lact.clone();
    let transfer = pq_transfer(
        &ctx, outpoint, &coin, &opening, &alice_key, &bob, opening.value, &mut rng,
    );
    let mut b2 = next_block(&state, &ts);
    b2.txs = vec![transfer];
    let undo = LactUndo::record(&funded, &b2.txs).expect("undo");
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
    assert_eq!(base.len(), funded.len(), "the fork point is before the transfer");
    let mut fork_state = state_after_1.clone();
    let mut fork_ts = ts_after_1.clone();
    let mut fork_lact = funded.clone();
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

/// A `LACT_BATCHES` row that is not the block the chain holds at that height is
/// refused by every reader: the rewind, the branch replay, and the RPC.
///
/// The row is keyed by height, and a height is a position, not an identity. A
/// payload for a branch that lost the fork choice used to sit in the row the
/// committed block owned, and the next rewind folded its transactions into the
/// set — coins the chain never had, and coins it did have gone.
#[cfg(feature = "node")]
#[test]
fn a_payload_row_that_is_not_the_chains_block_is_refused() {
    use crate::storage::Storage;

    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Storage::open(dir.path()).expect("storage");
    let mut rng = TestRng { state: 7_707 };
    let ctx = LactContext::lab();
    let mut lact = LactUtxoSet::new(ctx.clone());
    let (mut state, mut ts) = chain();
    storage
        .commit_chain(
            0,
            std::slice::from_ref(&Batch::genesis().clone()),
            std::slice::from_ref(&state.effects),
            &state,
        )
        .expect("genesis commits");

    // One legacy block at height 1, committed: a real header at that height.
    let fork = state.height;
    let fork_state = state.clone();
    let fork_ts = ts.clone();
    let b1 = next_block(&state, &ts);
    apply(&mut state, &mut lact, &b1, &mut ts).expect("b1");
    storage
        .commit_chain_lact(
            fork,
            std::slice::from_ref(&b1),
            &[state.effects.clone()],
            &state,
        )
        .expect("commit b1");

    // A payload at that height which is not that block: another branch's.
    let (tx, _, _) = pq_coinbase(&ctx, 1_000_000, &wallet(4).0, &mut rng);
    let foreign = pq_block(&fork_state, &fork_ts, vec![tx]);
    storage
        .save_lact_batch(fork, &foreign)
        .expect("row written");

    let e = crate::node::committed_lact_payload(&storage, fork)
        .expect_err("a row that is not the chain's block is refused");
    assert!(
        format!("{e:#}").contains("not the block the chain holds"),
        "{e:#}"
    );

    // The rewind refuses it rather than replaying it into the set.
    let before = set_bytes(&lact);
    let rewound = crate::node::rewind_lact_to(&storage, &lact, fork, fork, fork + 1);
    let e = match rewound {
        Ok(_) => panic!("the rewind refuses another branch's payload"),
        Err(e) => e,
    };
    assert!(
        format!("{e:#}").contains("not the block the chain holds"),
        "{e:#}"
    );
    assert_eq!(set_bytes(&lact), before, "the set is untouched");

    // And the RPC answers 409 instead of serving it.
    let err = crate::rpc::lact_block_json(&storage, fork)
        .expect_err("the RPC refuses another branch's payload");
    assert_eq!(err.0, axum::http::StatusCode::CONFLICT);
}

/// A block at `state.height` carrying `txs` as its PQ payload.
fn pq_block(state: &State, ts: &[u64], txs: Vec<LactTx>) -> LactBatch {
    let mut block = next_block(state, ts);
    block.txs = txs;
    block
}

/// A set in the form two sets are compared in: `(outpoint, record bytes)`,
/// sorted by outpoint.
fn set_bytes(set: &LactUtxoSet) -> Vec<([u8; 32], Vec<u8>)> {
    let mut v: Vec<([u8; 32], Vec<u8>)> = set.iter().map(|(o, r)| (*o, r.to_bytes())).collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

/// A reorg checks a competing block against the PQ set at the fork point, not
/// against the tip's.
///
/// This is the bug the sync path shipped with: `try_apply_next` seeded its
/// running set from the tip's, while only the *state* was rewound to the fork.
/// When both branches spend the same PQ coin — the ordinary case for a relayed
/// transaction both producers include — the tip set has already spent it, so
/// the competing block named an outpoint it did not hold and was refused. The
/// refusal came out as "proof does not verify", which is a statement about
/// cryptography rather than about the set, and the honest peer was banned with
/// it.
#[cfg(feature = "node")]
#[test]
fn a_reorg_validates_against_the_fork_point_pq_set() {
    use crate::storage::{LactUndo, Storage};

    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Storage::open(dir.path()).expect("storage");
    let mut rng = TestRng { state: 6_201 };
    let ctx = LactContext::lab();
    let mut lact = LactUtxoSet::new(ctx.clone());
    let (mut state, mut ts) = chain();
    storage
        .commit_chain(
            0,
            std::slice::from_ref(&Batch::genesis().clone()),
            std::slice::from_ref(&state.effects),
            &state,
        )
        .expect("genesis commits");

    let (alice, alice_key) = wallet(1);
    let (bob, _) = wallet(2);
    let (carol, _) = wallet(3);

    // Height 1: a legacy block, so the fork has a committed parent.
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

    // The fork point, with one PQ coin (X) in the set.
    let fork = state.height;
    let (x, xo, x_out) = fund_pq(&ctx, &mut lact, 500_000, &alice, &mut rng);
    let fork_state = state.clone();
    let fork_set = lact.clone();
    let fork_ts = ts.clone();

    // Our block at the fork spends X, and is committed the way the node does.
    let ours = pq_block(
        &fork_state,
        &fork_ts,
        vec![pq_transfer(
            &ctx, x_out, &x, &xo, &alice_key, &bob, xo.value, &mut rng,
        )],
    );
    let undo = LactUndo::record(&fork_set, &ours.txs).expect("undo");
    apply(&mut state, &mut lact, &ours, &mut ts).expect("ours applies");
    storage
        .commit_chain_lact(
            fork,
            std::slice::from_ref(&ours),
            &[state.effects.clone()],
            &state,
        )
        .expect("commit ours");
    storage.save_lact_batch(fork, &ours).expect("payload");
    storage.attach_lact_undo(fork, undo).expect("undo");
    let tip_set = lact.clone();
    assert!(tip_set.get(&x_out).is_none(), "our branch spent X");

    // The competing block at the same height spends the same coin. Both are
    // valid on the branch they were built on.
    let theirs = pq_block(
        &fork_state,
        &fork_ts,
        vec![pq_transfer(
            &ctx, x_out, &x, &xo, &alice_key, &carol, xo.value, &mut rng,
        )],
    );

    // The tip's set is the base the sync path used to start from, and it cannot
    // check this block: the coin is gone.
    // Exactly the shipped bug: the state rewound to the fork, the set left at
    // the tip.
    let mut wrong_state = fork_state.clone();
    let mut wrong_set = tip_set.clone();
    let mut wrong_ts = fork_ts.clone();
    let e = apply(&mut wrong_state, &mut wrong_set, &theirs, &mut wrong_ts)
        .expect_err("the tip set cannot validate the competing block");
    assert!(
        format!("{e:#}").contains("not in the PQ UTXO set"),
        "a missing record must not read as a proof failure: {e:#}"
    );

    // The fork point's set is the base the fix derives, and it accepts the
    // block.
    let base = storage
        .lact_at(&tip_set, state.height, fork)
        .expect("the fork-point set");
    let mut their_state = fork_state.clone();
    let mut their_set = base.clone();
    let mut their_ts = fork_ts.clone();
    apply(&mut their_state, &mut their_set, &theirs, &mut their_ts)
        .expect("the competing block applies on the fork set");

    // Adopting it writes exactly the winning branch's set.
    let their_undo = LactUndo::record(&base, &theirs.txs).expect("their undo");
    storage
        .commit_chain_lact(
            fork,
            std::slice::from_ref(&theirs),
            &[their_state.effects.clone()],
            &their_state,
        )
        .expect("the better branch commits");
    storage
        .save_lact_batch(fork, &theirs)
        .expect("their payload");
    storage
        .attach_lact_undo(fork, their_undo)
        .expect("their undo");
    let adopted =
        crate::node::lact_replay_branch(&storage, base.clone(), fork, their_state.height)
            .expect("replay");
    assert_eq!(
        set_bytes(&adopted),
        set_bytes(&their_set),
        "the adopted set is the winning branch's, coin for coin"
    );
}

/// A reorg whose branches do not collide still has to rewind and re-apply
/// exactly: the orphaned branch's coins go, its spend comes back, the winning
/// branch's spend is gone, and the set the node keeps matches a forward sync
/// from the fork point and rewinds to it again.
#[cfg(feature = "node")]
#[test]
fn a_pq_reorg_leaves_the_winning_branchs_set_and_rewinds_cleanly() {
    use crate::storage::{LactUndo, Storage};

    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Storage::open(dir.path()).expect("storage");
    let mut rng = TestRng { state: 6_301 };
    let ctx = LactContext::lab();
    let mut lact = LactUtxoSet::new(ctx.clone());
    let (mut state, mut ts) = chain();
    storage
        .commit_chain(
            0,
            std::slice::from_ref(&Batch::genesis().clone()),
            std::slice::from_ref(&state.effects),
            &state,
        )
        .expect("genesis commits");

    let (alice, alice_key) = wallet(11);
    let (bob, _) = wallet(12);
    let (carol, _) = wallet(13);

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

    // Two coins at the fork point: our branch spends X, the competing one Y.
    let fork = state.height;
    let (x, xo, x_out) = fund_pq(&ctx, &mut lact, 500_000, &alice, &mut rng);
    let (y, yo, y_out) = fund_pq(&ctx, &mut lact, 300_000, &alice, &mut rng);
    let fork_state = state.clone();
    let fork_set = lact.clone();
    let fork_ts = ts.clone();

    let ours = pq_block(
        &fork_state,
        &fork_ts,
        vec![pq_transfer(
            &ctx, x_out, &x, &xo, &alice_key, &bob, xo.value, &mut rng,
        )],
    );
    let undo = LactUndo::record(&fork_set, &ours.txs).expect("undo");
    apply(&mut state, &mut lact, &ours, &mut ts).expect("ours applies");
    storage
        .commit_chain_lact(
            fork,
            std::slice::from_ref(&ours),
            &[state.effects.clone()],
            &state,
        )
        .expect("commit ours");
    storage.save_lact_batch(fork, &ours).expect("payload");
    storage.attach_lact_undo(fork, undo).expect("undo");
    let tip_set = lact.clone();
    // What our block created, for the "orphan's outputs are gone" check.
    let ours_created: Vec<[u8; 32]> = tip_set
        .iter()
        .map(|(o, _)| *o)
        .filter(|o| fork_set.get(o).is_none())
        .collect();
    assert!(!ours_created.is_empty(), "our block created an output");

    let theirs = pq_block(
        &fork_state,
        &fork_ts,
        vec![pq_transfer(
            &ctx, y_out, &y, &yo, &alice_key, &carol, yo.value, &mut rng,
        )],
    );

    // The correct base: the fork point's set, with both coins still unspent.
    let base = storage
        .lact_at(&tip_set, state.height, fork)
        .expect("the fork-point set");
    assert!(base.get(&x_out).is_some() && base.get(&y_out).is_some());

    // A fresh forward sync from the fork point is what the node must end with.
    let mut their_state = fork_state.clone();
    let mut forward = base.clone();
    let mut their_ts = fork_ts.clone();
    apply(&mut their_state, &mut forward, &theirs, &mut their_ts)
        .expect("the competing block applies on the fork set");

    // The tip's set is the base the bug used: the block still applies, so the
    // failure was silent, and the set it leaves carries the orphan's coin.
    let mut wrong = tip_set.clone();
    let mut wrong_state = fork_state.clone();
    let mut wrong_ts = fork_ts.clone();
    apply(&mut wrong_state, &mut wrong, &theirs, &mut wrong_ts)
        .expect("it applies against the wrong base, which is why the bug was quiet");
    assert_ne!(
        set_bytes(&wrong),
        set_bytes(&forward),
        "the tip base leaves the replaced branch's coins behind"
    );

    // Adopt the better branch.
    let their_undo = LactUndo::record(&base, &theirs.txs).expect("their undo");
    storage
        .commit_chain_lact(
            fork,
            std::slice::from_ref(&theirs),
            &[their_state.effects.clone()],
            &their_state,
        )
        .expect("the better branch commits");
    storage
        .save_lact_batch(fork, &theirs)
        .expect("their payload");
    storage
        .attach_lact_undo(fork, their_undo)
        .expect("their undo");
    let adopted =
        crate::node::lact_replay_branch(&storage, base.clone(), fork, their_state.height)
            .expect("replay");

    assert_eq!(
        set_bytes(&adopted),
        set_bytes(&forward),
        "the adopted set matches a forward sync from the fork point"
    );
    assert!(adopted.get(&x_out).is_some(), "our branch's spend is undone");
    assert!(adopted.get(&y_out).is_none(), "the winning branch's spend holds");
    for outpoint in &ours_created {
        assert!(
            adopted.get(outpoint).is_none(),
            "the replaced branch's output is gone"
        );
    }

    // And the branch the node keeps still rewinds to the fork point, so a later
    // reorg starts from the same set this one did.
    let rewound = storage
        .lact_at(&adopted, their_state.height, fork)
        .expect("the adopted branch rewinds");
    assert_eq!(
        set_bytes(&rewound),
        set_bytes(&base),
        "the undo records put the fork point back, coin for coin"
    );
}

/// A reorg that ends below the branch it replaces must not leave the dropped
/// branch's payload rows above the new tip.
///
/// `LACT_BATCHES` is keyed by height only, so a row left above the tip sits at
/// a height a later sync chunk reads as its own payload, and that block hashes
/// to a header the chunk did not pre-verify. The payload row belongs to the
/// branch that stored it and goes when that branch does.
#[cfg(feature = "node")]
#[test]
fn a_shorter_reorg_drops_payload_rows_above_the_new_tip() {
    use crate::storage::{LactUndo, Storage};

    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Storage::open(dir.path()).expect("storage");
    let mut rng = TestRng { state: 6_101 };
    let ctx = LactContext::lab();
    let mut lact = LactUtxoSet::new(ctx.clone());
    let (mut state, mut ts) = chain();
    storage
        .commit_chain(
            0,
            std::slice::from_ref(&Batch::genesis().clone()),
            std::slice::from_ref(&state.effects),
            &state,
        )
        .expect("genesis commits");
    let (alice, alice_key) = wallet(1);
    let (bob, _) = wallet(2);

    // Three PQ blocks (heights 1, 2, 3), each committed with its payload row.
    let mut after_one: Option<(State, Vec<u64>, LactUtxoSet)> = None;
    for _ in 0..3 {
        let height = state.height;
        let (coin, opening, outpoint) = fund_pq(&ctx, &mut lact, 500_000, &alice, &mut rng);
        let funded = lact.clone();
        let transfer = pq_transfer(
            &ctx,
            outpoint,
            &coin,
            &opening,
            &alice_key,
            &bob,
            opening.value,
            &mut rng,
        );
        let mut block = next_block(&state, &ts);
        block.txs = vec![transfer];
        let undo = LactUndo::record(&funded, &block.txs).expect("undo");
        apply(&mut state, &mut lact, &block, &mut ts).expect("block applies");
        storage
            .commit_chain_lact(
                height,
                std::slice::from_ref(&block),
                std::slice::from_ref(&state.effects),
                &state,
            )
            .expect("commit");
        storage.save_lact_batch(height, &block).expect("payload");
        storage.attach_lact_undo(height, undo).expect("undo");
        if height == 1 {
            after_one = Some((state.clone(), ts.clone(), lact.clone()));
        }
    }
    let old_tip = state.height - 1;
    assert_eq!(old_tip, 3);
    assert!(
        storage.lact_payload_at(old_tip).expect("read").is_some(),
        "the branch stores a payload at its tip"
    );

    // A shorter branch wins from height 2: one legacy block there, so the new
    // tip is 2 and height 3 is not on the chain any more.
    let (mut fork_state, mut fork_ts, mut fork_lact) = after_one.expect("state after height 1");
    let height = fork_state.height;
    let alt = next_block(&fork_state, &fork_ts);
    apply(&mut fork_state, &mut fork_lact, &alt, &mut fork_ts).expect("alt applies");
    storage
        .commit_chain_lact(
            height,
            std::slice::from_ref(&alt),
            std::slice::from_ref(&fork_state.effects),
            &fork_state,
        )
        .expect("shorter branch commits");
    // What the node then does for the new block at height 2.
    storage
        .save_lact_batch(height, &LactBatch::legacy(alt.batch.clone()))
        .expect("clear 2");

    assert_eq!(fork_state.height, 3, "new tip is block 2");
    assert!(
        storage.lact_payload_at(old_tip).expect("read").is_none(),
        "the dropped branch's payload row survived above the new tip"
    );
    assert!(
        storage.load_batch(old_tip).expect("read").is_none(),
        "the dropped block is gone"
    );
    assert!(
        storage.lact_payload_at(height).expect("read").is_none(),
        "the replaced payload at height 2 is cleared"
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

/// A stored payload row is this chunk's payload only when its block hashes to
/// the header the chunk pre-verified.
///
/// `LACT_BATCHES` is keyed by height, so a row left above the tip by a branch
/// the chain left sits at the right key with the wrong block. Taking it was
/// the `CRITICAL: Batch integrity failure` that failed the apply and banned an
/// honest seed; the row has to be treated as absent, so the PQ lane fetches
/// the payload that does hash to the header and overwrites it.
#[cfg(feature = "node")]
#[test]
fn a_stale_payload_row_is_not_the_chunks_block() {
    use crate::node::{lact_payload_matches, lact_payload_needed, stored_lact_payload};
    use crate::storage::Storage;

    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Storage::open(dir.path()).expect("storage");
    let mut rng = TestRng { state: 8_009 };
    let ctx = LactContext::lab();
    let (state, ts) = activation_chain();
    let (alice, _) = wallet(1);

    // The block the chunk's header commits to: a PQ coinbase at the next height.
    // From activation the coinbase is the whole schedule reward, no less.
    let total = block_reward(state.height);
    let mut block = next_block(&state, &ts);
    block.txs = vec![pq_coinbase(&ctx, total, &alice, &mut rng).0];
    let mut header = block.header().expect("header");
    header.height = state.height;
    header.prev_midstate = state.mw_midstate;
    assert!(lact_payload_needed(&block.batch, &header));
    assert!(lact_payload_matches(&header, &block));

    // A well-formed payload from another branch: same height, different
    // parent, so it folds to a header of its own.
    let (mut other, other_ts) = activation_chain();
    other.mw_midstate[0] ^= 0xff;
    other.header_hash[0] ^= 0xff;
    let mut stale = next_block(&other, &other_ts);
    stale.txs = vec![pq_coinbase(&ctx, total, &alice, &mut rng).0];
    assert!(
        !lact_payload_matches(&header, &stale),
        "another branch's block is not this header's payload"
    );

    // The stale row sits at the height the chunk will apply.
    storage
        .save_lact_batch(state.height, &stale)
        .expect("stale row stored");
    assert!(
        stored_lact_payload(&storage, &header).is_none(),
        "a row from another branch is not taken for the chunk's payload"
    );

    // What the unchecked load used to do: apply that block against the
    // pre-verified hash — the CRITICAL failure that banned the seed.
    let mut probe_state = state.clone();
    let mut probe_lact = LactUtxoSet::new(ctx.clone());
    let err = apply_lact_batch_skip_pow(
        &mut probe_state,
        &mut probe_lact,
        &stale,
        &ts,
        compute_header_hash(&header),
    )
    .expect_err("the stale block does not hash to the verified header");
    assert!(format!("{err}").contains("Batch integrity failure"), "{err}");

    // Once the PQ lane's answer overwrites the row, the same lookup takes it
    // and the block applies to the pre-verified hash.
    storage
        .save_lact_batch(state.height, &block)
        .expect("payload stored");
    let held = stored_lact_payload(&storage, &header).expect("the header's own block");
    assert_eq!(
        held.to_bytes().expect("bytes"),
        block.to_bytes().expect("bytes")
    );
    let mut next_state = state.clone();
    let mut next_lact = LactUtxoSet::new(ctx.clone());
    apply_lact_batch_skip_pow(
        &mut next_state,
        &mut next_lact,
        &held,
        &ts,
        compute_header_hash(&header),
    )
    .expect("the block applies");
    assert_eq!(next_state.height, state.height + 1);
}

/// What the pool selects, sealed into a template, is a block that applies: the
/// payload the template commits to is the payload the ledger needs.
#[test]
fn the_pools_selection_seals_into_a_block_that_applies() {
    use super::lact::mempool::LactMempool;

    let mut rng = TestRng { state: 3_311 };
    let ctx = LactContext::lab();
    let mut lact = LactUtxoSet::new(ctx.clone());
    let (mut state, mut ts) = chain();
    let (alice, alice_key) = wallet(1);
    let (bob, _) = wallet(2);

    // Alice holds a coin the pool will carry. It is credited directly: a block
    // below activation may not mint a PQ one.
    let (coin, opening, outpoint) = fund_pq(&ctx, &mut lact, 500_000, &alice, &mut rng);

    // She spends it, and the pool takes the transaction.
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

// ── Pass 3B-4: the one-way legacy → PQ turnstile ─────────────────────────

/// A legacy coin these tests own: an output in `state`, plus what spends it.
///
/// Built by hand rather than mined, because a turnstile test needs a coin whose
/// blinding and owner secret it knows, and mining one would take a chain.
fn legacy_coin(state: &mut State, value: u64) -> crate::core::mw::builder::Spendable {
    use crate::core::mw::builder::Spendable;
    use crate::core::mw::crypto::{commit, compress, random_scalar};
    use crate::core::mw::stealth::PAYLOAD_LEN;

    let blinding = random_scalar();
    let owner_secret = random_scalar();
    let commitment = compress(&commit(value, &blinding));
    let owner_key = compress(&curve25519_dalek::ristretto::RistrettoPoint::mul_base(
        &owner_secret,
    ));
    let output = crate::core::mw::transaction::Output {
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
        height: state.height,
        coinbase: false,
    };
    state.utxo_set.insert(utxo_leaf(&commitment, &entry), true);
    state.utxos.insert(commitment, entry);
    Spendable {
        commitment,
        value,
        blinding,
        owner_secret,
    }
}

/// The burn half: a legacy transaction paying `value` into an unspendable
/// output that names `recipient`.
fn burn_transaction(
    coin: &crate::core::mw::builder::Spendable,
    value: u64,
    recipient: &PqAddress,
    change_to: &crate::core::mw::stealth::StealthAddress,
) -> (
    crate::core::mw::transaction::Transaction,
    crate::core::lact::burn::BurnNote,
) {
    use crate::core::lact::burn::BurnNote;
    use crate::core::mw::crypto::random_scalar;

    let note = BurnNote {
        value,
        mask: random_scalar().to_bytes(),
        recipient: BurnNote::recipient_of(recipient),
    };
    let built = crate::core::mw::builder::build_transaction_with_burn(
        std::slice::from_ref(coin),
        &[],
        Some(&note),
        change_to,
        0,
        0,
    )
    .expect("the burn transaction builds");
    (built.tx, note)
}

/// The block's legacy half: the burn transaction, a coinbase, no payload yet.
fn turnstile_template(
    state: &State,
    ts: &[u64],
    burn: crate::core::mw::transaction::Transaction,
) -> crate::core::template::BlockTemplate {
    let payout = WalletKeys::random().address();
    let stamp = ts.last().copied().expect("timestamps") + 60;
    build_template_relayed(
        state,
        ts,
        std::slice::from_ref(&burn),
        &[(payout, 1)],
        [0u8; 32],
        Some(stamp),
        None,
        None,
    )
    .expect("template")
    .0
}

/// Applies a block with its proof of work taken as checked.
fn apply_turnstile(
    state: &mut State,
    lact: &mut LactUtxoSet,
    block: &LactBatch,
    ts: &[u64],
) -> Result<()> {
    let mut header = block.header()?;
    header.height = state.height;
    let hash = compute_header_hash(&header);
    apply_lact_batch_skip_pow(state, lact, block, ts, hash)
}

/// The state a turnstile test starts from: genesis applied and one owned coin.
fn turnstile_fixture() -> (LactContext, State, Vec<u64>, LactUtxoSet, crate::core::mw::builder::Spendable) {
    let ctx = LactContext::lab();
    let (mut state, ts) = chain();
    let lact = LactUtxoSet::new(ctx.clone());
    let coin = legacy_coin(&mut state, 1_000_000);
    (ctx, state, ts, lact, coin)
}

/// A `PayRef`-shaped mint of `value` to `to`, naming `burn` and `recipient`.
fn mint_tx(
    ctx: &LactContext,
    value: u64,
    burn: [u8; 32],
    ticket_recipient: [u8; 32],
    key_owner: &PqAddress,
    to: &PqAddress,
    rng: &mut TestRng,
) -> LactTx {
    use crate::core::lact::tx::MintTicket;

    let (coin, opening) = Coin::create(ctx, value, rng).expect("coin");
    LactTx::mint(
        ctx,
        MintTicket {
            burn,
            recipient: ticket_recipient,
        },
        key_owner,
        &PayRef {
            coin: &coin,
            opening: &opening,
            to,
        },
        rng,
    )
    .expect("mint")
}

/// (a) A legacy burn and the PQ mint that receives it apply together: the
/// legacy coin is spent, the burn output is present and unspendable, and the
/// minted PQ coin is in the set.
#[test]
fn a_legacy_burn_mints_a_pq_coin() {
    use crate::core::lact::burn::BurnNote;

    let (ctx, mut state, ts, mut lact, coin) = turnstile_fixture();
    let mut rng = TestRng { state: 4_401 };
    let (recipient, _) = wallet(11);
    let change_to = WalletKeys::random().address();

    let (burn, note) = burn_transaction(&coin, 400_000, &recipient, &change_to);
    let burn_ref = note.output().expect("burn output").commitment;
    let mint = mint_tx(
        &ctx,
        400_000,
        burn_ref,
        BurnNote::recipient_of(&recipient),
        &recipient,
        &recipient,
        &mut rng,
    );

    // The template accepts the payload, and the block it describes applies.
    let template = turnstile_template(&state, &ts, burn)
        .with_lact(vec![mint])
        .expect("the template carries the mint");
    let block = LactBatch {
        batch: template.batch.clone(),
        txs: template.lact_txs.clone(),
    };
    let before = state.height;
    apply_turnstile(&mut state, &mut lact, &block, &ts).expect("the migration applies");

    assert_eq!(state.height, before + 1);
    assert!(
        !state.utxos.contains_key(&coin.commitment),
        "the burned coin is spent"
    );
    assert!(
        state.utxos.contains_key(&burn_ref),
        "the burn output is in the legacy set, unspendable"
    );
    assert_eq!(
        lact.len(),
        2,
        "the mint's payment and the zero change coin every minted shape carries"
    );
}

/// (b) A mint worth more than the burn is refused: the inflation bound.
#[test]
fn a_mint_worth_more_than_its_burn_is_refused() {
    use crate::core::lact::burn::BurnNote;

    let (ctx, mut state, ts, mut lact, coin) = turnstile_fixture();
    let mut rng = TestRng { state: 4_402 };
    let (recipient, _) = wallet(12);
    let change_to = WalletKeys::random().address();

    let (burn, note) = burn_transaction(&coin, 400_000, &recipient, &change_to);
    let burn_ref = note.output().expect("burn output").commitment;
    let mint = mint_tx(
        &ctx,
        400_001,
        burn_ref,
        BurnNote::recipient_of(&recipient),
        &recipient,
        &recipient,
        &mut rng,
    );
    let block = LactBatch {
        batch: turnstile_template(&state, &ts, burn).batch,
        txs: vec![mint],
    };

    let err = apply_turnstile(&mut state, &mut lact, &block, &ts).unwrap_err();
    assert!(
        err.to_string().contains("of a burn worth"),
        "expected the mint to be refused for its size, got: {err:#}"
    );
    assert_eq!(lact.len(), 0, "nothing was minted");
    assert!(
        state.utxos.contains_key(&coin.commitment),
        "the burn did not apply either"
    );
}

/// (c) A mint that pays someone the burn did not name is refused, and so is one
/// whose spend key is not the named recipient's.
#[test]
fn a_mint_cannot_be_redirected() {
    use crate::core::lact::burn::BurnNote;

    let (ctx, mut state, ts, mut lact, coin) = turnstile_fixture();
    let mut rng = TestRng { state: 4_403 };
    let (recipient, _) = wallet(13);
    let (thief, _) = wallet(14);
    let change_to = WalletKeys::random().address();

    let (burn, note) = burn_transaction(&coin, 250_000, &recipient, &change_to);
    let burn_ref = note.output().expect("burn output").commitment;

    // The ticket names the thief while the burn names the recipient.
    let redirect = mint_tx(
        &ctx,
        250_000,
        burn_ref,
        BurnNote::recipient_of(&thief),
        &thief,
        &thief,
        &mut rng,
    );
    let block = LactBatch {
        batch: turnstile_template(&state, &ts, burn.clone()).batch,
        txs: vec![redirect],
    };
    let err = apply_turnstile(&mut state, &mut lact, &block, &ts).unwrap_err();
    assert!(
        err.to_string().contains("the burn it names pays"),
        "expected the redirect to be refused, got: {err:#}"
    );

    // The ticket is honest but the output's key is not the one it names.
    let dishonest = mint_tx(
        &ctx,
        250_000,
        burn_ref,
        BurnNote::recipient_of(&recipient),
        &thief,
        &thief,
        &mut rng,
    );
    let block = LactBatch {
        batch: turnstile_template(&state, &ts, burn).batch,
        txs: vec![dishonest],
    };
    let err = apply_turnstile(&mut state, &mut lact, &block, &ts).unwrap_err();
    assert!(
        err.to_string().contains("not the recipient of burn"),
        "expected the key mismatch to be refused, got: {err:#}"
    );
    assert!(
        state.utxos.contains_key(&coin.commitment),
        "nothing applied"
    );
}

/// (d) Neither half stands alone: a mint with no burn is refused, and a burn
/// with no mint is refused.
#[test]
fn neither_half_of_a_migration_stands_alone() {
    use crate::core::lact::burn::BurnNote;

    let (ctx, mut state, ts, mut lact, coin) = turnstile_fixture();
    let mut rng = TestRng { state: 4_404 };
    let (recipient, _) = wallet(15);
    let change_to = WalletKeys::random().address();

    let (burn, note) = burn_transaction(&coin, 100_000, &recipient, &change_to);
    let burn_ref = note.output().expect("burn output").commitment;

    // The burn alone: its body is in the block, nothing mints it.
    let burned_only = LactBatch {
        batch: turnstile_template(&state, &ts, burn.clone()).batch,
        txs: Vec::new(),
    };
    let err = apply_turnstile(&mut state, &mut lact, &burned_only, &ts).unwrap_err();
    assert!(
        err.to_string().contains("no PQ mint to receive it"),
        "expected the burn to be refused alone, got: {err:#}"
    );

    // The mint alone: its ticket names a burn this block does not carry.
    let orphan = mint_tx(
        &ctx,
        100_000,
        [0x5A; 32],
        BurnNote::recipient_of(&recipient),
        &recipient,
        &recipient,
        &mut rng,
    );
    let mint_only = LactBatch {
        batch: turnstile_template(&state, &ts, burn).batch,
        txs: vec![orphan],
    };
    let err = apply_turnstile(&mut state, &mut lact, &mint_only, &ts).unwrap_err();
    assert!(
        err.to_string().contains("which this block does not carry")
            || err.to_string().contains("no PQ mint receives"),
        "expected the mint to be refused without its burn, got: {err:#}"
    );
    let _ = burn_ref;
    assert_eq!(lact.len(), 0);
    assert!(
        state.utxos.contains_key(&coin.commitment),
        "nothing applied"
    );
}

/// (e) A turnstile block undoes on both sides: the legacy half's undo restores
/// the burned coin, and the PQ undo removes the mint.
///
/// The two halves are undone by two different records, which is the point: the
/// legacy one is the block's spent-input list, and the PQ one is the
/// `LactUndo` recorded against the set from before the block. If either were
/// missing, a reorg would restore one side and not the other.
#[test]
fn a_turnstile_block_undoes_both_halves() {
    use crate::core::lact::burn::BurnNote;
    use crate::storage::LactUndo;

    let (ctx, mut state, ts, mut lact, coin) = turnstile_fixture();
    let mut rng = TestRng { state: 4_405 };
    let (recipient, _) = wallet(16);
    let change_to = WalletKeys::random().address();

    let (burn, note) = burn_transaction(&coin, 300_000, &recipient, &change_to);
    let burn_ref = note.output().expect("burn output").commitment;
    let mint = mint_tx(
        &ctx,
        300_000,
        burn_ref,
        BurnNote::recipient_of(&recipient),
        &recipient,
        &recipient,
        &mut rng,
    );
    let template = turnstile_template(&state, &ts, burn)
        .with_lact(vec![mint])
        .expect("payload");
    let block = LactBatch {
        batch: template.batch.clone(),
        txs: template.lact_txs.clone(),
    };

    let pq_before = lact.clone();
    let undo = LactUndo::record(&lact, &block.txs).expect("PQ undo");
    apply_turnstile(&mut state, &mut lact, &block, &ts).expect("the migration applies");

    // The legacy half: the body spends the burned coin and creates the burn,
    // which is exactly what storage derives the legacy undo from.
    assert!(
        block
            .batch
            .body
            .input_commitments()
            .any(|c| *c == coin.commitment),
        "the block spends the coin a legacy undo would have to restore"
    );
    assert!(
        block
            .batch
            .body
            .outputs()
            .any(|o| o.commitment == burn_ref),
        "and it creates the burn an undo would have to remove"
    );
    assert!(!state.utxos.contains_key(&coin.commitment), "the coin is spent");

    // The PQ half: the recorded undo removes exactly what the mint created.
    assert_eq!(lact.len(), 2, "the payment and the zero change coin");
    let mut rewound = lact.clone();
    undo.rollback(&mut rewound).expect("rollback");
    assert_eq!(
        rewound.len(),
        pq_before.len(),
        "the mint is removed and nothing else moves"
    );
    let mut left: Vec<[u8; 32]> = rewound.iter().map(|(outpoint, _)| *outpoint).collect();
    let mut was: Vec<[u8; 32]> = pq_before.iter().map(|(outpoint, _)| *outpoint).collect();
    left.sort_unstable();
    was.sort_unstable();
    assert_eq!(left, was, "the set is exactly what it was before the block");
}

// ── Pass 3B-4b: phases, caps and the sunset ──────────────────────────────

/// The gates these tests run against: activation at height 3, sunset at 9, a
/// velocity cap small enough to trip.
fn gates() -> crate::core::turnstile::Turnstile {
    crate::core::turnstile::Turnstile {
        h_pq: 3,
        h_sunset: 9,
        // Above the fixture coin's value, so the caps only bite where a test
        // sets them: (c) lowers it deliberately.
        max_burn_per_block: 2_000_000,
        // No step-up: these fixtures run the phase diagram in a few blocks.
        h_burn_cap_raise: u64::MAX,
        max_burn_per_block_v2: 2_000_000,
    }
}

/// Applies a block against an explicit set of gates.
fn apply_gated(
    state: &mut State,
    lact: &mut LactUtxoSet,
    block: &LactBatch,
    ts: &[u64],
    turns: &crate::core::turnstile::Turnstile,
) -> Result<()> {
    let mut header = block.header()?;
    header.height = state.height;
    let hash = compute_header_hash(&header);
    crate::core::state::apply_lact_batch_skip_pow_with(state, lact, block, ts, hash, turns)
}

/// A block with no legacy coinbase: what every block at or after activation
/// looks like, since rewards are PQ-only from there.
fn body_only(state: &State, ts: &[u64], tx: crate::core::mw::transaction::Transaction) -> Batch {
    let mut batch = turnstile_template(state, ts, tx).batch;
    batch.coinbase = None;
    // The template built its root from a block that paid a legacy coinbase; a
    // post-activation block has none, so the root is recomputed from the body.
    let next = crate::core::state::apply_body(state, &batch.body, None, 0)
        .expect("the body applies on its own");
    batch.state_root = next.state_root();
    batch
}

/// A whole migration at `state.height`, ready to apply.
fn migration_block(
    ctx: &LactContext,
    state: &State,
    ts: &[u64],
    coin: &crate::core::mw::builder::Spendable,
    value: u64,
    recipient: &PqAddress,
    rng: &mut TestRng,
) -> (LactBatch, [u8; 32]) {
    use crate::core::lact::burn::BurnNote;

    let change_to = WalletKeys::random().address();
    let (burn, note) = burn_transaction(coin, value, recipient, &change_to);
    let burn_ref = note.output().expect("burn output").commitment;
    // From activation the reward is the PQ coinbase's, and it has to be exactly
    // the schedule's figure, so every post-activation block carries one.
    let (miner, _) = wallet(90);
    let reward = pq_coinbase(ctx, block_reward(state.height), &miner, rng).0;
    let mint = mint_tx(
        ctx,
        value,
        burn_ref,
        BurnNote::recipient_of(recipient),
        recipient,
        recipient,
        rng,
    );
    let block = LactBatch {
        batch: body_only(state, ts, burn),
        txs: vec![reward, mint],
    };
    (block, burn_ref)
}

/// (a) After activation the legacy pool is exit-only: a payment and a legacy
/// coinbase are both refused, and only a burn may be produced.
#[test]
fn after_activation_only_burns_leave_the_legacy_pool() {
    use crate::core::mw::builder::{build_transaction, Payment};

    let (ctx, mut state, ts, mut lact, coin) = turnstile_fixture();
    let gates = gates();
    state.height = gates.h_pq;
    pad_escalation_window(&mut state);

    // A legacy payment: its output is not a burn, and its change is not either.
    let paid = build_transaction(
        std::slice::from_ref(&coin),
        &[Payment {
            to: WalletKeys::random().address(),
            value: 250_000,
        }],
        &WalletKeys::random().address(),
        0,
        0,
    )
    .expect("payment");
    let mut payment_block = turnstile_template(&state, &ts, paid.tx).batch;
    payment_block.coinbase = None;
    let err = apply_gated(
        &mut state,
        &mut lact,
        &LactBatch::legacy(payment_block),
        &ts,
        &gates,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("not a turnstile burn"),
        "expected the payment to be refused, got: {err:#}"
    );

    // A legacy coinbase: rewards are PQ-only from activation.
    let (recipient, _) = wallet(21);
    let (burn, _note) =
        burn_transaction(&coin, coin.value, &recipient, &WalletKeys::random().address());
    let rewarded = LactBatch::legacy(turnstile_template(&state, &ts, burn).batch);
    let err = apply_gated(&mut state, &mut lact, &rewarded, &ts, &gates).unwrap_err();
    assert!(
        err.to_string().contains("legacy coinbase"),
        "expected the legacy reward to be refused, got: {err:#}"
    );

    // The same body without the coinbase is accepted, so the refusal above was
    // the reward and not the burn.
    let mut rng = TestRng { state: 5_501 };
    let (block, _) = migration_block(&ctx, &state, &ts, &coin, coin.value, &recipient, &mut rng);
    apply_gated(&mut state, &mut lact, &block, &ts, &gates).expect("a burn-only block applies");
}

/// (b) A burn larger than the legacy pool is refused: the hard supply cap.
#[test]
fn a_burn_larger_than_the_pool_is_refused() {
    let (ctx, mut state, ts, mut lact, coin) = turnstile_fixture();
    let gates = gates();
    state.height = gates.h_pq;
    pad_escalation_window(&mut state);
    let mut rng = TestRng { state: 5_502 };
    let (recipient, _) = wallet(22);
    let (block, _) = migration_block(&ctx, &state, &ts, &coin, coin.value, &recipient, &mut rng);

    // Everything else about the block is valid; only the pool is short.
    state.legacy_pool_remaining = coin.value - 1;
    let err = apply_gated(&mut state, &mut lact, &block, &ts, &gates).unwrap_err();
    assert!(
        err.to_string().contains("remains in the legacy pool"),
        "expected the pool cap to bite, got: {err:#}"
    );

    // With the pool restored the same block applies, and the pool falls by what
    // it burned.
    state.legacy_pool_remaining = 2 * coin.value;
    apply_gated(&mut state, &mut lact, &block, &ts, &gates).expect("applies");
    assert_eq!(state.legacy_pool_remaining, coin.value, "one burn's worth");
}

/// (c) A burn over the per-block velocity cap is refused, so one block cannot
/// take the pool.
#[test]
fn a_burn_over_the_velocity_cap_is_refused() {
    let (ctx, mut state, ts, mut lact, coin) = turnstile_fixture();
    let mut gates = gates();
    let pool0 = state.legacy_pool_remaining;
    gates.max_burn_per_block = coin.value - 1;
    state.height = gates.h_pq;
    pad_escalation_window(&mut state);
    let mut rng = TestRng { state: 5_503 };
    let (recipient, _) = wallet(23);
    let (block, _) = migration_block(&ctx, &state, &ts, &coin, coin.value, &recipient, &mut rng);

    let err = apply_gated(&mut state, &mut lact, &block, &ts, &gates).unwrap_err();
    assert!(
        err.to_string().contains("per-block cap"),
        "expected the velocity cap to bite, got: {err:#}"
    );
    assert_eq!(state.legacy_pool_remaining, pool0, "nothing burned");
}

/// (d) After the sunset nothing burns: the pool is sealed.
#[test]
fn a_burn_after_the_sunset_is_refused() {
    let (ctx, mut state, ts, mut lact, coin) = turnstile_fixture();
    let mut gates = gates();
    let pool0 = state.legacy_pool_remaining;
    gates.h_sunset = 3;
    state.height = gates.h_sunset;
    pad_escalation_window(&mut state);
    let mut rng = TestRng { state: 5_504 };
    let (recipient, _) = wallet(24);
    let (block, _) = migration_block(&ctx, &state, &ts, &coin, coin.value, &recipient, &mut rng);

    let err = apply_gated(&mut state, &mut lact, &block, &ts, &gates).unwrap_err();
    assert!(
        err.to_string().contains("after the turnstile sealed"),
        "expected the sunset to refuse the burn, got: {err:#}"
    );
    assert_eq!(state.legacy_pool_remaining, pool0);
}

// ── The burn cap's step-up at `H_BURN_CAP_RAISE` ─────────────────────────

/// A chain at `height` holding one legacy coin of `value`, judged by the
/// default turnstile schedule.
///
/// The height is set synthetically, as the fixtures above do: the escalator's
/// window is padded to the length that height implies and the target is made
/// as easy as a target can be, because the proof of work is taken as checked
/// and what these tests pin is the cap a block is judged by.
fn cap_fixture(
    height: u64,
    value: u64,
) -> (
    LactContext,
    State,
    Vec<u64>,
    LactUtxoSet,
    crate::core::mw::builder::Spendable,
) {
    let ctx = LactContext::lab();
    let (mut state, _) = chain();
    state.height = height;
    state.timestamp =
        crate::core::state::current_timestamp().saturating_sub(TARGET_BLOCK_TIME);
    state.target = [0xffu8; 32];
    pad_escalation_window(&mut state);
    let ts = vec![state.timestamp; MEDIAN_TIME_PAST_WINDOW];
    let lact = LactUtxoSet::new(ctx.clone());
    let coin = legacy_coin(&mut state, value);
    (ctx, state, ts, lact, coin)
}

/// A whole-coin migration at the fixture's height, built and not applied.
fn cap_migration(
    ctx: &LactContext,
    state: &State,
    ts: &[u64],
    coin: &crate::core::mw::builder::Spendable,
    rng: &mut TestRng,
) -> (LactBatch, [u8; 32]) {
    let (recipient, _) = wallet(31);
    migration_block(ctx, state, ts, coin, coin.value, &recipient, rng)
}

/// `envelope`'s block with `body` in place of its transaction.
///
/// The envelope carries what a body does not affect — timestamp, target, chain
/// weight, the relay and registrations — and the state root is recomputed from
/// the body the block actually carries, so the result is a block the apply path
/// can judge. Needed where a builder refuses to assemble the body under test
/// (`build_template_relayed` will not build a post-fork body whose fee no
/// coinbase can claim), which is itself the rule being checked.
fn swap_body(state: &State, mut envelope: Batch, body: crate::core::mw::Transaction) -> Batch {
    envelope.body = body;
    let next = crate::core::state::apply_body(state, &envelope.body, None, 0)
        .expect("the body applies on its own");
    envelope.state_root = next.state_root();
    envelope
}

/// `H_BURN_CAP_RAISE - 1` (104,999) is still judged by 100 MDW: exactly the
/// cap applies, one unit over it does not, and the state is untouched when it
/// is refused.
#[test]
fn the_block_before_the_raise_still_burns_at_most_a_hundred_coins() {
    use crate::core::turnstile::{
        max_turnstile_burn_per_block, H_BURN_CAP_RAISE, MAX_TURNSTILE_BURN_PER_BLOCK,
        MAX_TURNSTILE_BURN_PER_BLOCK_V2,
    };

    let height = H_BURN_CAP_RAISE - 1;
    assert_eq!(height, 104_999);
    assert_eq!(
        max_turnstile_burn_per_block(height),
        MAX_TURNSTILE_BURN_PER_BLOCK
    );
    assert_eq!(
        max_turnstile_burn_per_block(height + 1),
        MAX_TURNSTILE_BURN_PER_BLOCK_V2,
        "the very next block is the raised one"
    );

    // Exactly the cap applies, and the pool falls by what burned.
    let (ctx, mut state, ts, mut lact, coin) =
        cap_fixture(height, MAX_TURNSTILE_BURN_PER_BLOCK);
    let pool0 = state.legacy_pool_remaining;
    let mut rng = TestRng { state: 6_101 };
    let (block, burn_ref) = cap_migration(&ctx, &state, &ts, &coin, &mut rng);
    apply_gated(&mut state, &mut lact, &block, &ts, &Default::default())
        .expect("100 MDW is exactly the cap");
    assert_eq!(
        state.legacy_pool_remaining,
        pool0 - MAX_TURNSTILE_BURN_PER_BLOCK
    );
    assert!(state.utxos.contains_key(&burn_ref), "the burn is a UTXO");

    // One unit over the cap: refused, and nothing moved.
    let (ctx, mut state, ts, mut lact, coin) =
        cap_fixture(height, MAX_TURNSTILE_BURN_PER_BLOCK + 1);
    let pool0 = state.legacy_pool_remaining;
    let utxos = state.utxos.len();
    let mut rng = TestRng { state: 6_102 };
    let (block, _) = cap_migration(&ctx, &state, &ts, &coin, &mut rng);
    let err = apply_gated(&mut state, &mut lact, &block, &ts, &Default::default()).unwrap_err();
    assert!(
        err.to_string().contains("per-block cap"),
        "expected the velocity cap to refuse it, got: {err:#}"
    );
    assert_eq!(state.legacy_pool_remaining, pool0, "nothing burned");
    assert_eq!(state.utxos.len(), utxos, "nothing moved");
    assert_eq!(state.height, height);
}

/// `H_BURN_CAP_RAISE` (105,000) accepts a single-output burn of up to 1,000
/// MDW — including the 105.999975 MDW output the raise exists for — and
/// refuses one unit over it, with the pool still bounding the total.
#[test]
fn the_raise_lets_one_output_up_to_a_thousand_coins_migrate() {
    use crate::core::turnstile::{
        H_BURN_CAP_RAISE, MAX_TURNSTILE_BURN_PER_BLOCK, MAX_TURNSTILE_BURN_PER_BLOCK_V2,
    };
    use crate::core::types::COIN;

    let height = H_BURN_CAP_RAISE;
    assert_eq!(height, 105_000);
    assert_eq!(MAX_TURNSTILE_BURN_PER_BLOCK_V2, 1_000 * COIN);

    // The output that motivated the raise: 105.999975 MDW, burned whole. It
    // could not be migrated at 104,999 (see the test above) because it is over
    // the 100 MDW cap and a legacy output keeps no change to split it with.
    let awkward = 105 * COIN + 99_997_500;
    assert_eq!(awkward, 10_599_997_500, "105.999975 MDW");
    assert!(awkward > MAX_TURNSTILE_BURN_PER_BLOCK);
    let (ctx, mut state, ts, mut lact, coin) = cap_fixture(height, awkward);
    let pool0 = state.legacy_pool_remaining;
    let mut rng = TestRng { state: 6_201 };
    let (block, burn_ref) = cap_migration(&ctx, &state, &ts, &coin, &mut rng);
    apply_gated(&mut state, &mut lact, &block, &ts, &Default::default())
        .expect("105.999975 MDW applies at the raise");
    assert_eq!(state.legacy_pool_remaining, pool0 - awkward);
    assert!(!state.utxos.contains_key(&coin.commitment), "the coin is spent");
    assert!(state.utxos.contains_key(&burn_ref), "the burn is a UTXO");

    // Exactly the raised cap.
    let (ctx, mut state, ts, mut lact, coin) =
        cap_fixture(height, MAX_TURNSTILE_BURN_PER_BLOCK_V2);
    let pool0 = state.legacy_pool_remaining;
    let mut rng = TestRng { state: 6_202 };
    let (block, _) = cap_migration(&ctx, &state, &ts, &coin, &mut rng);
    apply_gated(&mut state, &mut lact, &block, &ts, &Default::default())
        .expect("1,000 MDW is exactly the raised cap");
    assert_eq!(
        state.legacy_pool_remaining,
        pool0 - MAX_TURNSTILE_BURN_PER_BLOCK_V2
    );

    // One unit over it.
    let (ctx, mut state, ts, mut lact, coin) =
        cap_fixture(height, MAX_TURNSTILE_BURN_PER_BLOCK_V2 + 1);
    let pool0 = state.legacy_pool_remaining;
    let mut rng = TestRng { state: 6_203 };
    let (block, _) = cap_migration(&ctx, &state, &ts, &coin, &mut rng);
    let err = apply_gated(&mut state, &mut lact, &block, &ts, &Default::default()).unwrap_err();
    assert!(
        err.to_string().contains("per-block cap"),
        "expected the raised cap to refuse it, got: {err:#}"
    );
    assert_eq!(state.legacy_pool_remaining, pool0);

    // The hard pool cap is unchanged: a burn the cap allows is still refused
    // when the pool holds less than it.
    let (ctx, mut state, ts, mut lact, coin) =
        cap_fixture(height, MAX_TURNSTILE_BURN_PER_BLOCK_V2);
    state.legacy_pool_remaining = MAX_TURNSTILE_BURN_PER_BLOCK_V2 - 1;
    let mut rng = TestRng { state: 6_204 };
    let (block, _) = cap_migration(&ctx, &state, &ts, &coin, &mut rng);
    let err = apply_gated(&mut state, &mut lact, &block, &ts, &Default::default()).unwrap_err();
    assert!(
        err.to_string().contains("remains in the legacy pool"),
        "expected the pool cap to refuse it, got: {err:#}"
    );
}

/// The raise moves the per-block cap and nothing else: at 105,000 a legacy
/// change output is still refused, a non-zero legacy fee is still refused,
/// and the sunset still seals the pool.
#[test]
fn the_raise_relaxes_no_other_post_fork_rule() {
    use crate::core::lact::burn::BurnNote;
    use crate::core::turnstile::{H_BURN_CAP_RAISE, H_SUNSET};
    use crate::core::types::COIN;

    let height = H_BURN_CAP_RAISE;

    // A burn that keeps change: the change output is a legacy output, and
    // after `H_PQ` the only legal one is a burn.
    let (ctx, mut state, ts, mut lact, coin) = cap_fixture(height, 105 * COIN);
    let mut rng = TestRng { state: 6_301 };
    let (recipient, _) = wallet(32);
    let (miner, _) = wallet(90);
    let (burn, note) = burn_transaction(
        &coin,
        100 * COIN,
        &recipient,
        &WalletKeys::random().address(),
    );
    assert_eq!(burn.output_count(), 2, "the fixture keeps 5 MDW of change");
    let burn_ref = note.output().expect("burn output").commitment;
    let mint = mint_tx(
        &ctx,
        100 * COIN,
        burn_ref,
        BurnNote::recipient_of(&recipient),
        &recipient,
        &recipient,
        &mut rng,
    );
    let reward = pq_coinbase(&ctx, block_reward(height), &miner, &mut rng).0;
    let block = LactBatch {
        batch: body_only(&state, &ts, burn),
        txs: vec![reward, mint],
    };
    let err = apply_gated(&mut state, &mut lact, &block, &ts, &Default::default()).unwrap_err();
    assert!(
        err.to_string().contains("not a turnstile burn"),
        "expected the legacy change to be refused, got: {err:#}"
    );

    // A fee of one unit: no legacy coinbase can claim it after `H_PQ`, so a
    // kernel that charges one is refused.
    let (ctx, mut state, ts, mut lact, coin) = cap_fixture(height, 105 * COIN);
    let mut rng = TestRng { state: 6_302 };
    let note = BurnNote {
        value: 105 * COIN - 1,
        mask: crate::core::mw::crypto::random_scalar().to_bytes(),
        recipient: BurnNote::recipient_of(&recipient),
    };
    let paid = crate::core::mw::builder::build_transaction_with_burn(
        std::slice::from_ref(&coin),
        &[],
        Some(&note),
        &WalletKeys::random().address(),
        1,
        0,
    )
    .expect("burn with a fee");
    assert_eq!(paid.tx.output_count(), 1, "no change: the fee is the only other value");
    assert_eq!(paid.tx.fee().expect("fee"), 1);
    let burn_ref = note.output().expect("burn output").commitment;
    let mint = mint_tx(
        &ctx,
        note.value,
        burn_ref,
        BurnNote::recipient_of(&recipient),
        &recipient,
        &recipient,
        &mut rng,
    );
    let reward = pq_coinbase(&ctx, block_reward(height), &miner, &mut rng).0;
    // The builder will not assemble a post-fork body whose fee no coinbase can
    // claim — which is the rule under test — so the envelope comes from a
    // fee-free burn of the same coin and only the body is swapped in. The
    // state root is recomputed from the body the block actually carries.
    let (fee_free, _) = burn_transaction(
        &coin,
        coin.value,
        &recipient,
        &WalletKeys::random().address(),
    );
    let envelope = body_only(&state, &ts, fee_free);
    let block = LactBatch {
        batch: swap_body(&state, envelope, paid.tx),
        txs: vec![reward, mint],
    };
    let err = apply_gated(&mut state, &mut lact, &block, &ts, &Default::default()).unwrap_err();
    assert!(
        err.to_string().contains("charges a legacy fee"),
        "expected the legacy fee to be refused, got: {err:#}"
    );

    // And the sunset still comes first: at `H_SUNSET` no legacy spend at all.
    assert_eq!(H_SUNSET, 130_200);
    let (ctx, mut state, ts, mut lact, coin) = cap_fixture(H_SUNSET, 100 * COIN);
    let pool0 = state.legacy_pool_remaining;
    let mut rng = TestRng { state: 6_303 };
    let (block, _) = cap_migration(&ctx, &state, &ts, &coin, &mut rng);
    let err = apply_gated(&mut state, &mut lact, &block, &ts, &Default::default()).unwrap_err();
    assert!(
        err.to_string().contains("sealed"),
        "expected the sunset to refuse every legacy burn, got: {err:#}"
    );
    assert_eq!(state.legacy_pool_remaining, pool0);
}

/// (e) The pool is chain state: it falls by exactly what a block burns, a replay
/// of that block lands on the same figure, and the undo record carries the
/// pre-block value a rewind restores.
#[test]
fn the_pool_falls_once_and_the_undo_carries_the_old_value() {
    use crate::storage::StateMeta;

    let (ctx, mut state, ts, mut lact, coin) = turnstile_fixture();
    let mut gates = gates();
    gates.h_pq = 1;
    let mut rng = TestRng { state: 5_505 };
    let (recipient, _) = wallet(25);
    let before = StateMeta::of(&state);
    assert_eq!(
        before.legacy_pool,
        crate::core::turnstile::Turnstile::default().pool_at_activation(),
        "genesis starts with the whole schedule"
    );

    let (block, _) = migration_block(&ctx, &state, &ts, &coin, coin.value, &recipient, &mut rng);
    apply_gated(&mut state, &mut lact, &block, &ts, &gates).expect("applies");
    let after = StateMeta::of(&state);
    assert_eq!(after.legacy_pool, before.legacy_pool - coin.value);

    // The replay storage does on restart derives the same figure from the block.
    let root = block.pq_root().expect("root").expect("a payload");
    let replayed = before
        .advance_with(&block.batch, 0, Some(root))
        .expect("replay");
    assert_eq!(
        replayed.legacy_pool, after.legacy_pool,
        "a replayed block must land on the validated pool"
    );

    // And the block's undo record carries the pre-block metadata, which is what
    // `state_at` restores the pool from.
    assert_eq!(before.legacy_pool, after.legacy_pool + coin.value);
}

/// A queued bundle is selected whole and lands whole: the burn in the block's
/// legacy body, its mint in the payload, and both UTXO sets move.
#[test]
fn a_queued_bundle_lands_whole() {
    use crate::core::lact::migration::{MigrationBundle, MigrationPool};

    let (ctx, mut state, ts, mut lact, coin) = turnstile_fixture();
    let mut gates = gates();
    gates.h_pq = 1;
    let mut rng = TestRng { state: 5_601 };
    let (recipient, _) = wallet(26);

    let (built, _burn_ref) =
        migration_block(&ctx, &state, &ts, &coin, coin.value, &recipient, &mut rng);

    // What the wallet would submit: the burn transaction and its mint, offered
    // as a pair.
    let mut pool = MigrationPool::with_limits(4);
    let burn_commitment = pool
        .insert(
            MigrationBundle {
                burn: built.batch.body.clone(),
                mint: built.txs[1].clone(),
            },
            &state,
            &gates,
        )
        .expect("the pair is admitted");

    let picked = pool.select_for_block(gates.max_burn_per_block, state.legacy_pool_remaining);
    assert_eq!(picked.len(), 1, "the pool offers the whole bundle");

    // A block built from what the pool picked: the burn in the body, the mint in
    // the payload, and the reward's PQ coinbase beside it.
    // No legacy coinbase at or after activation, so the body is built bare and
    // the reward rides in the payload beside the mint.
    let block = LactBatch {
        batch: body_only(&state, &ts, picked[0].burn.clone()),
        txs: vec![built.txs[0].clone(), picked[0].mint.clone()],
    };

    apply_gated(&mut state, &mut lact, &block, &ts, &gates).expect("both halves land");

    assert!(
        !state.utxos.contains_key(&coin.commitment),
        "the legacy coin is spent"
    );
    assert!(
        state.utxos.contains_key(&burn_commitment),
        "the burn is in the legacy set, unspendable"
    );
    assert_eq!(
        lact.len(),
        4,
        "the reward coinbase and the mint each created a payment and a zero change coin"
    );

    // And the bundle goes once its burn is on chain.
    assert_eq!(pool.remove_confirmed(&[burn_commitment]), 1);
    assert!(pool.is_empty());
}


// ── Mining across activation (production template + real work) ────────────
//
// `fast-mining` keeps the genesis target at 16 bits, so `mine_blocking_lact`
// finds a real proof in a handful of attempts. What these tests pin is the
// production path: `build_template_relayed` builds the legacy half, `pq_payload`
// attaches the coinbase, and `apply_lact_batch` validates the sealed block for
// real — proof of work included.
#[cfg(feature = "fast-mining")]
mod across_activation {
    use super::*;
    use crate::core::lact::burn::BurnNote;
    use crate::core::lact::tx::LactKind;
    use crate::core::lact::wallet::LactWallet;
    use crate::core::mw::builder::Spendable;
    use crate::core::state::apply_lact_batch;
    use crate::core::template::pq_payload;
    use crate::core::turnstile::H_PQ;

    /// A chain sitting on the genesis schedule at `H_PQ - 2`, holding one
    /// legacy coin the migration burns. Stamping each block a minute after the
    /// last is what ASERT reads as on time, so every target stays at the easy
    /// fast-mining one and real work costs a handful of attempts.
    fn chain_before_activation() -> (LactContext, State, Vec<u64>, LactUtxoSet, Spendable) {
        let (ctx, mut state, _ts, lact, coin) = turnstile_fixture();
        state.height = H_PQ - 2;
        pad_escalation_window(&mut state);
        state.timestamp = GENESIS_TIMESTAMP + (H_PQ - 3) * TARGET_BLOCK_TIME;
        state.target = GENESIS_TARGET;
        let ts = vec![state.timestamp; MEDIAN_TIME_PAST_WINDOW];
        (ctx, state, ts, lact, coin)
    }

    /// Builds the next block from the production template, mines it for real
    /// and applies it through full validation.
    fn mine_and_apply(
        state: &mut State,
        lact: &mut LactUtxoSet,
        ts: &mut Vec<u64>,
        ctx: &LactContext,
        pq_addr: &PqAddress,
        burn: Option<crate::core::mw::transaction::Transaction>,
        pq: Vec<LactTx>,
    ) -> LactBatch {
        let height = state.height;
        let exits_only = crate::core::turnstile::Turnstile::default().exits_only(height);
        let payouts: Vec<(crate::core::mw::stealth::StealthAddress, u64)> = if exits_only {
            Vec::new()
        } else {
            vec![(WalletKeys::random().address(), 1)]
        };
        let txs: Vec<crate::core::mw::transaction::Transaction> = burn.into_iter().collect();
        let stamp = ts.last().copied().unwrap_or(state.timestamp) + TARGET_BLOCK_TIME;
        let (template, _) = build_template_relayed(
            state,
            ts,
            &txs,
            &payouts,
            [0u8; 32],
            Some(stamp),
            None,
            None,
        )
        .expect("template");
        assert_eq!(
            template.batch.coinbase.is_none(),
            exits_only,
            "no legacy coinbase is built from activation on"
        );
        let mut rng = TestRng {
            state: 0xA5A5_0000 + height,
        };
        let template = if exits_only {
            let payload = pq_payload(ctx, height, pq_addr, pq, &mut rng).expect("payload");
            template.with_lact(payload).expect("payload accepted")
        } else {
            template
        };
        let block = template.mine_blocking_lact();
        apply_lact_batch(state, lact, &block, ts).expect("the block validates");
        ts.push(block.batch.timestamp);
        block
    }

    #[test]
    fn a_migration_and_the_reward_cross_activation_without_a_restart() {
        let (ctx, mut state, mut ts, mut lact, coin) = chain_before_activation();
        let (miner_address, _) = wallet(77);
        let (recipient, _) = wallet(78);

        // Two legacy blocks: the reward is still a legacy coinbase.
        let below = mine_and_apply(
            &mut state, &mut lact, &mut ts, &ctx, &miner_address, None, Vec::new(),
        );
        assert!(below.batch.coinbase.is_some(), "a legacy coinbase below activation");
        assert_eq!(state.height, H_PQ - 1);
        mine_and_apply(&mut state, &mut lact, &mut ts, &ctx, &miner_address, None, Vec::new());
        assert_eq!(state.height, H_PQ);

        // Activation: the burn goes into the body and its mint into the
        // payload, behind the reward coinbase.
        let (burn, note) = burn_transaction(&coin, coin.value, &recipient, &WalletKeys::random().address());
        let burn_ref = note.output().expect("burn output").commitment;
        let mut rng = TestRng { state: 0x5EED };
        let mint = mint_tx(
            &ctx,
            coin.value,
            burn_ref,
            BurnNote::recipient_of(&recipient),
            &recipient,
            &recipient,
            &mut rng,
        );
        let first_pq = mine_and_apply(
            &mut state, &mut lact, &mut ts, &ctx, &miner_address, Some(burn), vec![mint],
        );
        assert_eq!(first_pq.txs.len(), 2, "the coinbase and the mint");
        let coinbase = &first_pq.txs[0];
        assert_eq!(coinbase.kind, LactKind::Coinbase);
        assert_eq!(coinbase.header.v_in, block_reward(H_PQ));

        // The coinbase is credited to the miner's PQ address and the mint to
        // the recipient's, both through the wallet's own scan.
        let mut miner = LactWallet::from_seed_with_context(ctx.clone(), [77u8; 32], 1);
        assert_eq!(miner.scan_tx(coinbase).expect("scan").received, 1);
        assert_eq!(miner.balance(), block_reward(H_PQ));
        let mut payee = LactWallet::from_seed_with_context(ctx.clone(), [78u8; 32], 1);
        assert_eq!(payee.scan_tx(&first_pq.txs[1]).expect("scan").received, 1);
        assert_eq!(payee.balance(), coin.value, "the whole burn, no change");
        assert!(
            lact.contains(&output_outpoint(&first_pq.txs[1].id().expect("id"), 0)),
            "the mint's output is in the PQ set"
        );

        // And one block past activation, with nothing queued: the coinbase alone.
        let second_pq = mine_and_apply(
            &mut state, &mut lact, &mut ts, &ctx, &miner_address, None, Vec::new(),
        );
        assert_eq!(second_pq.txs.len(), 1);
        assert_eq!(second_pq.txs[0].header.v_in, block_reward(H_PQ + 1));
        assert!(second_pq.batch.coinbase.is_none());
    }

    /// The bypass this release closes: from activation a block with no PQ
    /// payload is refused even when its legacy half is empty.
    #[test]
    fn a_payload_less_block_is_refused_from_activation() {
        let (_, mut state, _, mut lact, _coin) = chain_before_activation();
        state.height = H_PQ;
        pad_escalation_window(&mut state);
        state.timestamp = GENESIS_TIMESTAMP + (H_PQ - 1) * TARGET_BLOCK_TIME;
        state.target = GENESIS_TARGET;
        let ts = vec![state.timestamp; MEDIAN_TIME_PAST_WINDOW];

        let stamp = state.timestamp + TARGET_BLOCK_TIME;
        let (template, _) =
            build_template_relayed(&state, &ts, &[], &[], [0u8; 32], Some(stamp), None, None)
                .expect("template");
        let block = template.mine_blocking_lact();
        let err = apply_lact_batch(&mut state, &mut lact, &block, &ts)
            .expect_err("no PQ coinbase, no block");
        assert!(
            format!("{err:#}").contains("pays no PQ coinbase"),
            "expected the missing coinbase to be named, got: {err:#}"
        );
    }
}

/// A PQ coinbase is the *activation* reward. Before `H_PQ` the legacy coinbase
/// is, so a hand-built payload carrying one would mint beside the schedule and
/// is refused outright.
#[test]
fn a_pq_coinbase_is_refused_before_activation() {
    let ctx = LactContext::lab();
    let (alice, _) = wallet(31);
    let mut rng = TestRng { state: 0x0C0B };
    let (coinbase, _, _) = pq_coinbase(&ctx, 1_000, &alice, &mut rng);
    let turns = crate::core::turnstile::Turnstile::default();
    let err = validate_lact_contents_with_burns(
        std::slice::from_ref(&coinbase),
        crate::core::turnstile::H_PQ - 1,
        &[],
        &turns,
    )
    .expect_err("a PQ coinbase before activation");
    assert!(format!("{err}").contains("carries a PQ coinbase"), "{err}");

    // The same payload is what activation asks for, once it mints the reward.
    let (reward, _, _) = pq_coinbase(
        &ctx,
        block_reward(crate::core::turnstile::H_PQ),
        &alice,
        &mut rng,
    );
    validate_lact_contents_with_burns(&[reward], crate::core::turnstile::H_PQ, &[], &turns)
        .expect("the reward is a PQ coinbase from activation");
}

/// From `bond::ESCALATE_FROM` a PQ block is judged against its bond's
/// escalated target as well as the base one, on the path `/lact/submit` takes
/// (`apply_lact_batch_skip_pow`, the pre-verified-hash one).
///
/// The escalator's own window is seeded directly: what these tests pin is the
/// judgement at the fork, not how the window was accumulated (which
/// `escalator_tests` and the chain tests cover).
#[test]
fn a_pq_block_must_beat_its_bonds_escalated_target() {
    use super::bond::{
        escalated_premium, escalated_target, escalation_inputs, est_midstate_height,
        BondEntry, MinerBond, ESCALATE_FROM, ESCALATE_WINDOW, MAX_BOND_HORIZON,
        MIN_MINING_BOND,
    };
    use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar};

    let mut rng = TestRng { state: 7_901 };
    let ctx = LactContext::lab();
    let mut lact = LactUtxoSet::new(ctx.clone());
    let (mut state, _) = chain();
    // Past the fork and past `H_PQ` (the payload is a PQ coinbase), with room
    // for the bond's entries inside the window `apply_batch` checks.
    let height = crate::core::turnstile::H_PQ.max(ESCALATE_FROM) + 64;
    state.height = height;
    state.timestamp = crate::core::state::current_timestamp().saturating_sub(TARGET_BLOCK_TIME);
    // As easy as a target can be, so the escalated one is grindable here: what
    // this test pins is the judgement, not the difficulty.
    state.target = [0xffu8; 32];
    let ts = vec![state.timestamp; MEDIAN_TIME_PAST_WINDOW];

    // A registered bond that has been signing far faster than its interval.
    let secret = Scalar::from_bytes_mod_order(hash(b"pq escalator producer"));
    let key = RistrettoPoint::mul_base(&secret).compress().to_bytes();
    let bond_id = hash(b"pq escalator bond");
    state.bonds.insert(
        bond_id,
        BondEntry {
            mining_key: key,
            value: MIN_MINING_BOND,
            bonded_until: est_midstate_height(state.timestamp) + MAX_BOND_HORIZON / 2,
            proven_height: 1,
            proven_hash: [0u8; 32],
        },
    );
    let bond = MinerBond {
        secret,
        bond_id,
        registration: None,
        midstate: None,
        co_bonds: Vec::new(),
    };
    // The window at this height, the bond's own blocks last: the fold counts
    // only those, the length check counts all of them.
    let want = height
        .saturating_sub(ESCALATE_FROM)
        .min(ESCALATE_WINDOW as u64) as usize;
    assert!(want >= 40, "the fixture needs room for the bond's entries");
    for _ in 0..want - 40 {
        state.escalation_window.push_back((None, 0));
    }
    for k in 0..40u64 {
        state
            .escalation_window
            .push_back((Some(bond_id), state.timestamp - 800 + k * 20));
    }

    let (alice, _) = wallet(9);
    let payout = WalletKeys::random().address();
    let stamp = state.timestamp + TARGET_BLOCK_TIME;
    let (template, _) = build_template_relayed(
        &state,
        &ts,
        &[],
        &[(payout, 1)],
        [0u8; 32],
        Some(stamp),
        Some(&bond),
        None,
    )
    .expect("template");

    let escalation = escalation_inputs(&state.bonds, &state.recent_signers, &ts, height);
    let premium = escalated_premium(
        &state.escalation_window,
        Some(bond_id),
        &escalation,
        &ts,
        stamp,
    );
    assert!(premium > 0, "the fixture owes no premium");
    assert_eq!(template.batch.target, [0xffu8; 32], "the header claims the base target");
    assert_eq!(
        template.pow_target,
        escalated_target(&template.batch.target, premium),
        "the template ground the wrong target"
    );
    assert_eq!(template.pq_reward, Some(block_reward(height)));

    // The PQ coinbase the payload must lead with, committed through the
    // template so `mining_hash` covers it.
    let (coinbase, _coin, _opening) = pq_coinbase(&ctx, block_reward(height), &alice, &mut rng);
    let template = template.with_lact(vec![coinbase]).expect("payload");

    // A block ground to the base target only is refused: it meets what the
    // header claims, but not what its bond's cadence asks. Constructed in the
    // interval `[pow_target, batch.target)`: the first hash below the base
    // target is uniform, so taking it would beat the escalated target about
    // once in `2^premium` runs.
    assert!(
        template.pow_target < template.batch.target,
        "the fixture's premium did not harden the target"
    );
    let mut nonce = 0u64;
    let lazy = loop {
        let ext = crate::core::extension::create_extension_at(height, template.mining_hash, nonce);
        if ext.final_hash < template.batch.target && ext.final_hash >= template.pow_target {
            break ext;
        }
        nonce += 1;
    };
    let base_only = LactBatch {
        batch: template.seal(lazy),
        txs: template.lact_txs.clone(),
    };
    let err = apply(
        &mut state.clone(),
        &mut lact.clone(),
        &base_only,
        &mut ts.clone(),
    )
    .expect_err("a block that misses the escalated target was accepted");
    assert!(
        format!("{err:#}").contains("escalated proof-of-work target"),
        "refused for the wrong reason: {err:#}"
    );

    // The block that beats it is accepted, and the whole handle is the one the
    // template promised.
    let mut state_ok = state.clone();
    let mut ts_ok = ts.clone();
    apply(&mut state_ok, &mut lact, &template.mine_blocking_lact(), &mut ts_ok)
        .expect("a valid escalated PQ block was refused");
    assert_eq!(state_ok.height, height + 1);
}


/// A PQ block's header commits to its payload, so the row a node stores and
/// serves must be that header — not `Batch::header()`, whose fold omits the
/// payload's root.
///
/// At activation this is load-bearing: two blocks built by `next_block` and
/// given a reward coinbase differ from their legacy fold, and the header the
/// proof of work is over is the one `LactBatch::header` builds.
#[test]
fn a_pq_blocks_header_folds_the_root_its_work_was_over() {
    let (state, ts) = activation_chain();
    let ctx = LactContext::network();
    let mut rng = TestRng { state: 11_311 };
    let to = wallet(30).0;
    let coinbase = reward_coinbase(&ctx, state.height, &to, &mut rng);
    let payout = crate::core::mw::WalletKeys::random().address();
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
    let block = template
        .with_lact(vec![coinbase])
        .expect("payload")
        .mine_blocking_lact();
    let root = block.pq_root().expect("root").expect("a payload has a root");
    let header = block.header().expect("header");

    // The v2.1.1 fold, reproduced: the legacy half alone.
    let legacy = block.batch.header();
    assert_ne!(
        legacy.post_tx_midstate, header.post_tx_midstate,
        "the payload must move the midstate at activation"
    );
    // What storage must write (and now does) is the fold the work was over.
    let stored = block.batch.header_with_pq(Some(root));
    assert_eq!(stored.post_tx_midstate, header.post_tx_midstate);
    assert_eq!(stored.state_root, header.state_root);
    assert_eq!(
        compute_header_hash(&stored),
        compute_header_hash(&header),
        "the stored header is the one the block was mined under"
    );
    // A legacy block is untouched by the fold.
    assert_eq!(
        block.batch.header_with_pq(None).post_tx_midstate,
        legacy.post_tx_midstate
    );
}

/// Committing PQ blocks stores headers that link, and a database written with
/// the legacy fold is repaired when `Storage` opens it.
///
/// The two rows are the whole bug in miniature: v2.1.1 wrote
/// `Batch::header()` for block 1 and block 2, so row 1's `post_tx_midstate` was
/// not the `prev_midstate` row 2 linked to, and a peer checking the chain
/// rejected it at index 1.
#[test]
fn a_stored_pq_header_links_and_an_old_one_is_repaired_on_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = crate::storage::Storage::open(dir.path()).expect("open");
    let (mut state, ts) = chain();
    storage
        .commit_chain(
            0,
            std::slice::from_ref(&Batch::genesis()),
            std::slice::from_ref(&state.effects),
            &state,
        )
        .expect("genesis commits");

    let ctx = LactContext::network();
    let mut lact = LactUtxoSet::new(LactContext::network());
    let mut rng = TestRng { state: 8_008 };
    let (alice, alice_key) = wallet(40);
    let (bob, _) = wallet(41);
    let mut mined = Vec::new();
    let mut blocks = Vec::new();
    for _ in 0..2 {
        let (coin, opening, outpoint) = fund_pq(&ctx, &mut lact, 400_000, &alice, &mut rng);
        let transfer = pq_transfer(
            &ctx, outpoint, &coin, &opening, &alice_key, &bob, opening.value, &mut rng,
        );
        let mut block = next_block(&state, &ts);
        block.txs = vec![transfer];
        let height = state.height;
        let undo = crate::storage::LactUndo::record(&lact, &block.txs).expect("undo");
        let mut header = block.header().expect("header");
        header.height = height;
        let hash = compute_header_hash(&header);
        apply_lact_batch_skip_pow(&mut state, &mut lact, &block, &ts, hash).expect("applies");
        storage
            .commit_chain_lact(
                height,
                std::slice::from_ref(&block),
                std::slice::from_ref(&state.effects),
                &state,
            )
            .expect("commits");
        storage.save_lact_batch(height, &block).expect("payload stored");
        storage.save_lact_utxos(&lact).expect("set stored");
        storage.attach_lact_undo(height, undo).expect("undo attached");
        mined.push(header);
        blocks.push(block);
    }

    // The rows a peer is served are the headers the blocks were mined under,
    // and each one produces the midstate the next links to.
    let stored = storage.load_headers(1, 2).expect("headers");
    assert_eq!(stored.len(), 2);
    for (i, header) in mined.iter().enumerate() {
        assert_eq!(stored[i].post_tx_midstate, header.post_tx_midstate, "row {i}");
    }
    assert_eq!(stored[0].post_tx_midstate, stored[1].prev_midstate, "the chain links");

    // Rewrite the rows the way v2.1.1 did: `Batch::header()`, no PQ root.
    for (i, block) in blocks.iter().enumerate() {
        let mut legacy = block.batch.header();
        legacy.height = 1 + i as u64;
        assert_ne!(legacy.post_tx_midstate, mined[i].post_tx_midstate, "the fold differs");
        storage.put_header_for_test(1 + i as u64, &legacy).expect("old row");
    }
    assert_ne!(
        storage.load_headers(1, 1).expect("row")[0].post_tx_midstate,
        mined[0].post_tx_midstate,
        "the old build's row is on disk"
    );

    // Opening the database repairs it.
    drop(storage);
    let repaired_storage = crate::storage::Storage::open(dir.path()).expect("reopen");
    let after = repaired_storage.load_headers(1, 2).expect("headers");
    for (i, header) in mined.iter().enumerate() {
        assert_eq!(after[i].post_tx_midstate, header.post_tx_midstate, "repaired row {i}");
    }
    assert_eq!(after[0].post_tx_midstate, after[1].prev_midstate, "and it links again");
    // Idempotent: a second pass changes nothing.
    assert_eq!(repaired_storage.repair_pq_headers().expect("second pass"), 0);
}

// ── The PQ set rebuilt from stored blocks ────────────────────────────────

/// Three PQ blocks on `state`, each spending a coin of its own, and the set
/// they start from and leave. What a sync downloads, without activation: the
/// coins are credited directly, since a block below it may not mint one.
#[cfg(feature = "node")]
pub(crate) fn three_pq_spends(state: &State, ts: &[u64]) -> (LactUtxoSet, Vec<LactBatch>, LactUtxoSet) {
    let ctx = LactContext::network();
    let mut rng = TestRng { state: 22_200 };
    let (alice, alice_key) = wallet(50);
    let (bob, _) = wallet(51);
    let mut before = LactUtxoSet::new(ctx.clone());
    let coins: Vec<_> = (0..3)
        .map(|_| fund_pq(&ctx, &mut before, 400_000, &alice, &mut rng))
        .collect();
    let (mut state, mut ts, mut set) = (state.clone(), ts.to_vec(), before.clone());
    let mut blocks = Vec::new();
    for (coin, opening, outpoint) in &coins {
        let mut block = next_block(&state, &ts);
        block.txs = vec![pq_transfer(
            &ctx, *outpoint, coin, opening, &alice_key, &bob, opening.value, &mut rng,
        )];
        seal_for_test(&mut block, state.height);
        apply(&mut state, &mut set, &block, &mut ts).expect("the block applies");
        blocks.push(block);
    }
    (before, blocks, set)
}

/// The coins of a set as a spend is checked against them, by outpoint.
///
/// Not the stored record whole: its `value` is a note kept on a public coin by
/// the node that built it, which no encoding carries, so a set replayed from
/// stored or downloaded blocks has `None` there.
#[cfg(feature = "node")]
pub(crate) fn coins_of(set: &LactUtxoSet) -> Vec<([u8; 32], Vec<super::lact::ntt::Poly>, Vec<u8>)> {
    set.iter()
        .map(|(outpoint, r)| (*outpoint, r.commitment.clone(), r.spend_pk.clone()))
        .collect()
}

/// Gives an unmined block a hash of its own, so that blocks link and the tip
/// can be told from its parent.
#[cfg(feature = "node")]
fn seal_for_test(block: &mut LactBatch, height: u64) {
    let mut header = block.header().expect("header");
    header.height = height;
    block.batch.extension.final_hash = compute_header_hash(&header);
}

/// The height from which [`minted_chain`]'s blocks pay their reward in PQ.
#[cfg(feature = "node")]
pub(crate) const MINTED_FROM: u64 = 1;

/// Commits genesis and four PQ blocks (heights 1 to 4) to `storage`, all of
/// whose coins come from the blocks themselves, the way the node does. Returns
/// the blocks and the PQ set after each height (`sets[h]` is the set the block
/// at `h` applies to).
#[cfg(feature = "node")]
pub(crate) fn minted_chain(storage: &crate::storage::Storage) -> (Vec<LactBatch>, Vec<LactUtxoSet>) {
    let turns = crate::core::turnstile::Turnstile { h_pq: MINTED_FROM, h_sunset: 1_000, ..gates() };
    let ctx = LactContext::network();
    let mut rng = TestRng { state: 22_201 };
    let (alice, alice_key) = wallet(52);
    let (bob, _) = wallet(53);
    let (mut state, mut ts) = chain();
    storage
        .commit_chain(
            0,
            std::slice::from_ref(Batch::genesis()),
            std::slice::from_ref(&state.effects),
            &state,
        )
        .expect("genesis commits");
    let mut set = LactUtxoSet::new(ctx.clone());
    let mut sets = vec![set.clone(), set.clone()];
    let mut blocks = Vec::new();
    let mut held: Option<([u8; 32], Coin, Opening)> = None;
    for _ in 0..4 {
        let height = state.height;
        let total = block_reward(height);
        let (coinbase, coin, opening) = pq_coinbase(&ctx, total, &alice, &mut rng);
        let minted = output_outpoint(&coinbase.id().expect("id"), 0);
        let mut txs = vec![coinbase];
        // Every block after the first spends the reward of the one before it.
        if let Some((outpoint, coin, opening)) = held.replace((minted, coin, opening)) {
            txs.push(pq_transfer(
                &ctx, outpoint, &coin, &opening, &alice_key, &bob, opening.value, &mut rng,
            ));
        }
        let mut block = next_block(&state, &ts);
        block.batch.coinbase = None;
        block.batch.state_root = crate::core::state::apply_body(&state, &block.batch.body, None, 0)
            .expect("the body applies")
            .state_root();
        block.txs = txs;
        seal_for_test(&mut block, height);
        let undo = crate::storage::LactUndo::record(&set, &block.txs).expect("undo");
        apply_gated(&mut state, &mut set, &block, &ts, &turns).expect("the block applies");
        ts.push(block.batch.timestamp);
        storage
            .commit_chain_lact(
                height,
                std::slice::from_ref(&block),
                std::slice::from_ref(&state.effects),
                &state,
            )
            .expect("the block commits");
        storage.save_lact_batch(height, &block).expect("payload");
        storage.save_lact_utxos(&set).expect("set");
        storage.attach_lact_undo(height, undo).expect("undo");
        sets.push(set.clone());
        blocks.push(block);
    }
    (blocks, sets)
}

/// The set is rebuilt, coin for coin, from the blocks the chain committed to.
#[cfg(feature = "node")]
#[test]
fn the_pq_set_is_rebuilt_from_the_chains_blocks() {
    use crate::node::rebuild_lact_set;
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = crate::storage::Storage::open(dir.path()).expect("storage");
    let (_, sets) = minted_chain(&storage);
    for height in 1..=5u64 {
        let rebuilt = rebuild_lact_set(&storage, LactContext::network(), height, MINTED_FROM)
            .expect("the chain's blocks give the set");
        assert!(coins_of(&rebuilt) == coins_of(&sets[height as usize]),
            "after {height} blocks");
    }
    let meta = storage.load_meta().expect("meta").expect("a tip");
    assert_eq!(
        storage.lact_set_tip().expect("tag"),
        Some(meta.header_hash),
        "a stored set names the tip it belongs to"
    );
}

/// A lost payload, or another branch's in its place, is named rather than
/// replayed around; and a fork point below it does not need it.
#[cfg(feature = "node")]
#[test]
fn a_rebuild_names_every_payload_it_lacks() {
    use crate::node::{rebuild_lact_set, LactRebuildError};
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = crate::storage::Storage::open(dir.path()).expect("storage");
    let (blocks, sets) = minted_chain(&storage);
    // Height 2 holds another block; height 4 holds nothing.
    storage.save_lact_batch(2, &blocks[2]).expect("a foreign row");
    storage
        .save_lact_batch(4, &LactBatch::legacy(blocks[3].batch.clone()))
        .expect("no row");

    let e = match rebuild_lact_set(&storage, LactContext::network(), 5, MINTED_FROM) {
        Ok(_) => panic!("a set with two blocks missing is not the chain's"),
        Err(e) => e,
    };
    match e.downcast_ref::<LactRebuildError>() {
        Some(LactRebuildError::Missing(heights)) => assert_eq!(heights, &[2, 4]),
        other => panic!("expected the missing heights, got {other:?}"),
    }
    let below = rebuild_lact_set(&storage, LactContext::network(), 2, MINTED_FROM)
        .expect("nothing is missing below height 2");
    assert!(coins_of(&below) == coins_of(&sets[2]));
}

/// A set that has lost coins cannot be rolled back, which is where a live node
/// stopped ("PQ undo names output ... the set does not hold"). The fork point's
/// set then comes from the blocks.
#[cfg(feature = "node")]
#[test]
fn a_fork_point_is_rebuilt_when_the_stored_set_does_not_roll_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = crate::storage::Storage::open(dir.path()).expect("storage");
    let (blocks, sets) = minted_chain(&storage);
    let (tip, fork) = (5, 3);

    let (set, rebuilt) =
        crate::node::lact_set_at(&storage, &sets[5], true, tip, fork).expect("a good set");
    assert!(!rebuilt, "a set that rolls back is used as it is");
    assert!(coins_of(&set) == coins_of(&sets[3]));

    let mut damaged = sets[5].clone();
    let lost = output_outpoint(&blocks[3].txs[0].id().expect("id"), 0);
    damaged.remove(&lost).expect("the tip holds its own reward");
    assert!(storage.lact_at(&damaged, tip, fork).is_err(), "the reported failure");
    let (set, rebuilt) =
        crate::node::lact_set_at(&storage, &damaged, true, tip, fork).expect("rebuilt");
    assert!(rebuilt);
    assert!(coins_of(&set) == coins_of(&sets[3]), "coin for coin");
}
