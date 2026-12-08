//! A block at activation carries the migration that pays for it.
//!
//! `cargo test --features fast-mining --test activation_mining`
//!
//! From `H_PQ` the legacy pool is exit-only and the reward is a single PQ
//! coinbase, so a block's legacy body may carry nothing but turnstile burns and
//! its payload must mint exactly those burns. Both halves therefore have to be
//! drawn together: this test queues a migration, leaves an ordinary legacy
//! payment in the mempool across the crossing, and checks that the templates the
//! pool and merged miners ask for (`/mining/template`, `/merge/job`) carry the
//! burn and nothing else — then seals them and proves the chain accepts the
//! blocks and the migration lands.
//!
//! The chain starts from a snapshot at `H_PQ - 1` with live legacy coins
//! ([`support::seeded::seed_with_utxos`]): 87,000 blocks is more than a test can
//! mine, and the activation branch is the point.
#![cfg(feature = "fast-mining")]

use curve25519_dalek::ristretto::RistrettoPoint;
use midwimble::core::auxpow::bytes32;
use midwimble::core::extension::{create_extension_at, create_extension_with};
use midwimble::core::lact::burn::BurnNote;
use midwimble::core::lact::coin::{Coin, LactContext};
use midwimble::core::lact::ledger::outpoints_of;
use midwimble::core::lact::migration::MigrationBundle;
use midwimble::core::lact::stealth::{MasterSeed, PqAddress};
use midwimble::core::lact::tx::{LactKind, LactTx, MintTicket, PayRef};
use midwimble::core::lact::wallet::LactWallet;
use midwimble::core::lact::RngCore;
use midwimble::core::mw::builder::{build_transaction, build_transaction_with_burn, Payment, Spendable};
use midwimble::core::mw::crypto::{commit, compress, random_scalar};
use midwimble::core::mw::stealth::PAYLOAD_LEN;
use midwimble::core::mw::{Output, WalletKeys};
use midwimble::core::turnstile::H_PQ;
use midwimble::core::types::{block_reward, pow_algo_at, Extension, LactBatch};
use midwimble::node::{Node, NodeConfig};
use midwimble::rpc::RpcClient;
use serde_json::{json, Value};
use std::time::Duration;

mod support;
use support::*;

/// SplitMix64, for reproducible PQ coins.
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

fn hex32(v: &Value) -> [u8; 32] {
    let bytes = hex::decode(v.as_str().expect("hex string")).expect("hex");
    bytes.try_into().expect("32 bytes")
}

/// A legacy coin as the chain would hold it: the opening that spends it and the
/// snapshot entry that carries it.
fn coin(value: u64) -> (Spendable, seeded::SeededCoin) {
    let blinding = random_scalar();
    let owner_secret = random_scalar();
    let commitment = compress(&commit(value, &blinding));
    let owner_key = compress(&RistrettoPoint::mul_base(&owner_secret));
    let output = Output {
        commitment,
        owner_key,
        ephemeral_key: owner_key,
        view_tag: 0,
        payload: vec![0u8; PAYLOAD_LEN],
        recovery_commitment: [0u8; 32],
    };
    (
        Spendable {
            commitment,
            value,
            blinding,
            owner_secret,
        },
        seeded::SeededCoin {
            output,
            value,
            blinding,
        },
    )
}

/// The pair a wallet hands to `/lact/migrate`: the whole coin burned, and the
/// PQ mint that receives it.
fn migration(
    ctx: &LactContext,
    coin: &Spendable,
    to: &PqAddress,
    rng: &mut TestRng,
) -> MigrationBundle {
    let note = BurnNote {
        value: coin.value,
        mask: random_scalar().to_bytes(),
        recipient: BurnNote::recipient_of(to),
    };
    let burn = build_transaction_with_burn(
        std::slice::from_ref(coin),
        &[],
        Some(&note),
        &WalletKeys::random().address(),
        0,
        0,
    )
    .expect("burn transaction")
    .tx;
    let burn_commitment = note.output().expect("burn output").commitment;
    let (pay, opening) = Coin::create(ctx, coin.value, rng).expect("coin");
    let mint = LactTx::mint(
        ctx,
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

/// A nonce whose extension clears `target` for `mining_hash`, and the hash.
fn solve(height: u64, mining_hash: &[u8; 32], target: &[u8; 32]) -> Extension {
    (0u64..)
        .find_map(|nonce| {
            let ext = create_extension_at(height, *mining_hash, nonce);
            (ext.final_hash < *target).then_some(ext)
        })
        .expect("a nonce below the target")
}

/// The legacy body's transactions, as one kernel each.
fn body_kernels(batch: &midwimble::core::Batch) -> usize {
    batch.body.body.kernels.len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_at_activation_carries_its_migration_and_no_payment() {
    let dir = tempfile::tempdir().unwrap();
    // One coin per block: the first crosses into activation, the second pays
    // the merged block after it.
    let (migrate_one, utxo_one) = coin(1_000_000);
    let (payment_coin, payment_utxo) = coin(2_000_000);
    let (migrate_two, utxo_two) = coin(1_500_000);
    seeded::seed_with_utxos(dir.path(), H_PQ - 1, &[utxo_one, payment_utxo, utxo_two])
        .expect("a chain seeded before activation");

    let mut config = NodeConfig::new(
        dir.path().join("node"),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
    );
    config.poll_interval = Duration::from_millis(200);
    let (node, handle) = Node::new(config).await.unwrap();
    let _node = tokio::spawn(node.run());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let midwimble_rpc = listener.local_addr().unwrap().to_string();
    tokio::spawn(midwimble::rpc::serve_on(handle.clone(), listener));
    let (midstate_rpc, _mock) = start_mock_midstate().await;

    let ctx = LactContext::network();
    let recipient = MasterSeed::from_bytes([0x61u8; 32]).address();
    let mut rng = TestRng { state: 0xC0FFEE };
    let first = migration(&ctx, &migrate_one, &recipient, &mut rng);
    let second = migration(&ctx, &migrate_two, &recipient, &mut rng);
    // An ordinary payment: legal below activation, impossible from it.
    let payment = build_transaction(
        std::slice::from_ref(&payment_coin),
        &[Payment {
            to: WalletKeys::random().address(),
            value: 1_000_000,
        }],
        &WalletKeys::random().address(),
        100_000,
        H_PQ - 1,
    )
    .expect("payment")
    .tx;
    // And a second one to offer *at* activation, which admission must refuse.
    let late_payment = build_transaction(
        std::slice::from_ref(&payment_coin),
        &[Payment {
            to: WalletKeys::random().address(),
            value: 900_000,
        }],
        &WalletKeys::random().address(),
        200_000,
        H_PQ,
    )
    .expect("payment")
    .tx;

    let first_burn = first.burn_commitment().expect("burn");
    let second_burn = second.burn_commitment().expect("burn");
    let first_mint_outpoint = outpoints_of(&first.mint).expect("outpoints")[0];
    let second_mint_outpoint = outpoints_of(&second.mint).expect("outpoints")[0];
    let first_bundle = hex::encode(first.to_bytes().expect("bundle"));
    let second_bundle = hex::encode(second.to_bytes().expect("bundle"));

    tokio::task::spawn_blocking(move || {
        let mw = RpcClient::new(midwimble_rpc);
        let ms = RpcClient::new(midstate_rpc);
        let payout = WalletKeys::random().address().encode();

        // 1. A template on the last block before activation, asked for while
        //    the pool is empty: the payment queued next must not end up in it.
        let before = mw
            .post(
                "/mining/template",
                &json!({ "payouts": [{ "address": payout, "weight": 1 }] }),
            )
            .expect("/mining/template before activation");
        assert_eq!(before["height"], json!(H_PQ - 1), "{before}");

        // 2. A legacy payment and the migration are both waiting now, and the
        //    payment is a normal one: it is accepted below activation.
        mw.post(
            "/tx",
            &json!({ "tx_hex": hex::encode(bincode::serialize(&payment).unwrap()) }),
        )
        .expect("the payment is admitted before activation");
        let queued = mw.get("/mempool").expect("/mempool");
        assert_eq!(
            queued["transactions"].as_array().map(Vec::len),
            Some(1),
            "the legacy payment is in the mempool: {queued}"
        );
        mw.post("/lact/migrate", &json!({ "bundle_hex": first_bundle }))
            .expect("the migration is queued");

        // 3. Seal and submit the empty template. It crosses into activation
        //    without carrying the payment, which the exit-only rules now forbid.
        let mut batch: midwimble::core::Batch =
            bincode::deserialize(&hex::decode(before["template_hex"].as_str().unwrap()).unwrap())
                .expect("template");
        batch.extension = solve(H_PQ - 1, &hex32(&before["mining_hash"]), &hex32(&before["target"]));
        mw.post(
            "/mining/submit",
            &json!({ "block_hex": hex::encode(bincode::serialize(&batch).unwrap()) }),
        )
        .expect("/mining/submit");

        // 4. The chain is at activation and the payment is gone from the pool:
        //    it could never be mined again, so it is not left to be selected.
        let state = mw.get("/state").expect("/state");
        assert_eq!(state["height"], json!(H_PQ), "{state}");
        let pool = mw.get("/mempool").expect("/mempool");
        assert_eq!(
            pool["transactions"].as_array().map(Vec::len),
            Some(0),
            "the exit-only pool dropped the payment at the crossing: {pool}"
        );
        // And a new one is refused at admission, by name.
        let late = mw.post(
            "/tx",
            &json!({ "tx_hex": hex::encode(bincode::serialize(&late_payment).unwrap()) }),
        );
        let late_err = format!(
            "{:#}",
            late.expect_err("a payment must be refused at activation")
        );
        assert!(late_err.contains("exit-only"), "{late_err}");

        // 5. `/mining/template` at activation: the body is the migration's burn
        //    and the payload is the coinbase plus the mint that spends it.
        let tpl = mw
            .post(
                "/mining/template",
                &json!({ "payouts": [], "payout_pq": recipient.encode() }),
            )
            .expect("/mining/template at activation");
        assert_eq!(tpl["height"], json!(H_PQ), "{tpl}");
        let mut envelope = LactBatch::from_bytes(
            &hex::decode(tpl["lact_template"].as_str().expect("lact_template")).expect("hex"),
        )
        .expect("the template's PQ envelope");
        assert_eq!(envelope.txs.len(), 2, "coinbase and one mint");
        assert_eq!(envelope.txs[0].kind, LactKind::Coinbase);
        assert_eq!(envelope.txs[0].header.v_in, block_reward(H_PQ));
        assert_eq!(envelope.txs[1].kind, LactKind::Mint);
        assert_eq!(
            envelope.txs[1].mint_ticket().expect("ticket").burn,
            first_burn,
            "the payload mints the burn the body carries"
        );
        assert_eq!(
            body_kernels(&envelope.batch),
            1,
            "one legacy transaction: the burn, and not the payment"
        );
        assert_eq!(
            envelope.batch.body.body.inputs.len(),
            1,
            "the burn spends exactly the migration's coin"
        );
        let burns = midwimble::core::lact::burn::burns_in(&envelope.batch)
            .expect("the body's burns are well formed");
        assert_eq!(burns.len(), 1);
        assert_eq!(burns[0].commitment, first_burn);
        assert!(
            envelope.batch.coinbase.is_none(),
            "rewards are PQ-only from activation"
        );
        envelope.batch.extension = solve(
            H_PQ,
            &hex32(&tpl["mining_hash"]),
            &hex32(&tpl["target"]),
        );
        let sealed = mw
            .post(
                "/lact/submit",
                &json!({ "block_hex": hex::encode(envelope.to_bytes().expect("block")) }),
            )
            .expect("/lact/submit");
        assert_eq!(sealed["accepted"], true, "{sealed}");

        // 6. `/merge/job` on the next block: the same shape, sealed through a
        //    midstate parent instead of a plain nonce.
        mw.post("/lact/migrate", &json!({ "bundle_hex": second_bundle }))
            .expect("the second migration is queued");
        let job = mw
            .post(
                "/merge/job",
                &json!({ "payouts": [], "payout_pq": recipient.encode() }),
            )
            .expect("/merge/job at activation");
        assert_eq!(job["height"], json!(H_PQ + 1), "{job}");
        let algo = pow_algo_at(H_PQ + 1);
        assert_eq!(job["pow"], json!(algo.name()), "{job}");
        let values = midwimble::merge_mine::decompose_value(REWARD);
        let commit_index = values.len() - 1;
        let coinbase: Vec<Value> = values
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let salt = if i == commit_index {
                    hex32(&job["commitment"])
                } else {
                    midwimble::core::types::hash(&(i as u64).to_le_bytes())
                };
                json!({
                    "address": hex::encode([0x22u8; 32]),
                    "value": v,
                    "salt": hex::encode(salt),
                })
            })
            .collect();
        let parent = ms
            .post("/block_template", &json!({ "coinbase": coinbase }))
            .expect("/block_template");
        let parent_mining_hash = bytes32(&parent["mining_midstate"]).expect("parent hash");
        let target = hex32(&job["target"]);
        let (nonce, final_hash) = (0u64..)
            .find_map(|nonce| {
                let ext = create_extension_with(algo, parent_mining_hash, nonce);
                (ext.final_hash < target).then_some((nonce, ext.final_hash))
            })
            .expect("a nonce below the target");
        let merged = mw
            .post(
                "/merge/found",
                &json!({
                    "mining_hash": job["mining_hash"],
                    "batch_template": parent["batch_template"],
                    "commit_index": commit_index,
                    "nonce": nonce,
                    "final_hash": hex::encode(final_hash),
                }),
            )
            .expect("/merge/found at activation");
        assert_eq!(merged["accepted"], true, "{merged}");
        assert_eq!(merged["merged_mined"], true, "{merged}");
    })
    .await
    .unwrap();

    // Both blocks applied, and each migration's mint is in the PQ set.
    assert_eq!(handle.state().height, H_PQ + 2);
    let view = handle.lact_view();
    assert_eq!(view.error, None);
    assert!(view.utxos.contains(&first_mint_outpoint), "the first mint landed");
    assert!(view.utxos.contains(&second_mint_outpoint), "the second mint landed");
    // The burns stayed in the legacy set, unspendable, and their coins are gone.
    for (burn, coin) in [(&first_burn, &migrate_one), (&second_burn, &migrate_two)] {
        assert!(
            handle.state().utxos.contains_key(burn),
            "the burn stays in the legacy set"
        );
        assert!(
            !handle.state().utxos.contains_key(&coin.commitment),
            "the migrated coin is spent"
        );
    }

    // And the recipient's own wallet sees the coin, which is what confirms the
    // migration from the other side.
    let block = handle
        .storage()
        .load_lact_batch(H_PQ)
        .expect("load")
        .expect("the first block's payload is stored");
    let mut wallet = LactWallet::from_seed_with_context(ctx, [0x61u8; 32], 1);
    for tx in &block.txs {
        wallet.scan_tx(tx).expect("scan");
    }
    assert_eq!(
        wallet.balance(),
        block_reward(H_PQ) + migrate_one.value,
        "the recipient's wallet sees the block's reward and the migrated coin"
    );
}
