//! End-to-end consensus tests on a real (fast-mining) chain.
//!
//! Run with `cargo test --features fast-mining`.

use super::mw::crypto::{random_scalar, Point32};
use super::mw::{
    build_transaction, scan_output, Context, Input, Kernel, KernelFeatures, Payment, Spendable,
    StealthAddress, Transaction, TxBody, WalletKeys,
};
use super::state::{apply_batch, apply_body, choose_best_state, validate_block_contents};
use super::template::{build_template, select_transactions};
use super::types::*;
use anyhow::Result;

struct TestChain {
    state: State,
    timestamps: Vec<u64>,
    blocks: Vec<Batch>,
}

impl TestChain {
    fn new() -> Self {
        let mut state = State::genesis();
        apply_batch(&mut state, Batch::genesis(), &[]).unwrap();
        Self {
            state,
            timestamps: vec![Batch::genesis().timestamp],
            blocks: vec![Batch::genesis().clone()],
        }
    }

    fn make_block(&self, txs: &[Transaction], payout: &StealthAddress) -> Result<Batch> {
        Ok(build_template(&self.state, &self.timestamps, txs, payout, None)?.mine_blocking())
    }

    fn apply(&mut self, batch: Batch) -> Result<()> {
        apply_batch(&mut self.state, &batch, &self.timestamps)?;
        self.timestamps.push(batch.timestamp);
        self.blocks.push(batch);
        Ok(())
    }

    fn mine(&mut self, txs: &[Transaction], payout: &StealthAddress) -> Result<()> {
        let batch = self.make_block(txs, payout)?;
        self.apply(batch)
    }
}

/// Minimal wallet: tracks spendable outputs by scanning blocks.
struct TestWallet {
    keys: WalletKeys,
    coins: Vec<(Spendable, bool, u64)>, // (coin, is_coinbase, height)
}

impl TestWallet {
    fn new() -> Self {
        Self {
            keys: WalletKeys::random(),
            coins: Vec::new(),
        }
    }

    fn address(&self) -> StealthAddress {
        self.keys.address()
    }

    fn scan(&mut self, batch: &Batch, height: u64) {
        let spent: Vec<Point32> = batch.body.input_commitments().copied().collect();
        self.coins
            .retain(|(c, _, _)| !spent.contains(&c.commitment));
        let body = batch.body.outputs().map(|o| (o, false));
        let cb = batch
            .coinbase
            .iter()
            .flat_map(|c| c.outputs.outputs.iter())
            .map(|o| (o, true));
        for (output, is_cb) in body.chain(cb) {
            if let Some(owned) = scan_output(&self.keys, output) {
                self.coins.push((
                    Spendable {
                        commitment: output.commitment,
                        value: owned.value,
                        blinding: owned.blinding,
                        owner_secret: owned.owner_secret,
                    },
                    is_cb,
                    height,
                ));
            }
        }
    }

    fn scan_chain(&mut self, chain: &TestChain) {
        self.coins.clear();
        for (h, b) in chain.blocks.iter().enumerate() {
            self.scan(b, h as u64);
        }
    }

    fn balance(&self) -> u64 {
        self.coins.iter().map(|(c, _, _)| c.value).sum()
    }

    fn spendable_at(&self, height: u64) -> Vec<Spendable> {
        self.coins
            .iter()
            .filter(|(_, cb, h)| !*cb || height >= h + COINBASE_MATURITY)
            .map(|(c, _, _)| c.clone())
            .collect()
    }
}

/// Mines a coinbase to `wallet` and enough further blocks to mature it.
fn funded_chain(wallet: &mut TestWallet) -> TestChain {
    let mut chain = TestChain::new();
    let miner = TestWallet::new();
    chain.mine(&[], &wallet.address()).unwrap();
    for _ in 0..COINBASE_MATURITY {
        chain.mine(&[], &miner.address()).unwrap();
    }
    wallet.scan_chain(&chain);
    chain
}

#[test]
fn mine_spend_receive_and_audit() {
    let mut alice = TestWallet::new();
    let mut bob = TestWallet::new();
    let mut miner = TestWallet::new();
    let mut chain = funded_chain(&mut alice);
    assert_eq!(alice.balance(), block_reward(1));

    let fee = 50_000;
    let h = chain.state.height;
    let tx = build_transaction(
        &alice.spendable_at(h),
        &[Payment {
            to: bob.address(),
            value: 1_000_000,
        }],
        &alice.address(),
        fee,
        h,
    )
    .unwrap()
    .tx;
    chain.mine(&[tx], &miner.address()).unwrap();

    alice.scan_chain(&chain);
    bob.scan_chain(&chain);
    miner.scan_chain(&chain);
    assert_eq!(bob.balance(), 1_000_000);
    assert_eq!(alice.balance(), block_reward(1) - 1_000_000 - fee);
    // The miner of the last block collected its reward plus the fee.
    let last = chain.blocks.last().unwrap();
    let last_cb: u64 = last
        .coinbase
        .as_ref()
        .unwrap()
        .outputs
        .outputs
        .iter()
        .filter_map(|o| scan_output(&miner.keys, o))
        .map(|o| o.value)
        .sum();
    assert_eq!(last_cb, block_reward(h) + fee);

    chain.state.verify_supply().unwrap();
    // The supply audit genuinely constrains: inflate supply and it fails.
    let mut cooked = chain.state.clone();
    cooked.supply += 1;
    assert!(cooked.verify_supply().is_err());
}

/// Pluribit's flaw at the consensus layer: Alice paid Bob, so she knows the
/// output's blinding factor, and tries to spend it with her own key.
#[test]
fn payer_cannot_spend_payment() {
    let mut alice = TestWallet::new();
    let mut bob = TestWallet::new();
    let mut chain = funded_chain(&mut alice);

    let h = chain.state.height;
    let pay = build_transaction(
        &alice.spendable_at(h),
        &[Payment {
            to: bob.address(),
            value: 5_000_000,
        }],
        &alice.address(),
        50_000,
        h,
    )
    .unwrap()
    .tx;
    chain.mine(&[pay], &alice.address()).unwrap();
    bob.scan_chain(&chain);
    let bobs = bob.coins[0].0.clone();

    // Alice kept the blinding she generated (her wallet saw it at creation).
    // Simulate that knowledge directly: it is Bob's blinding factor.
    let alice_forged_coin = Spendable {
        commitment: bobs.commitment,
        value: bobs.value,
        blinding: bobs.blinding,
        owner_secret: random_scalar(), // all she can do: a key of her own
    };
    let h = chain.state.height;
    let theft = build_transaction(
        &[alice_forged_coin],
        &[Payment {
            to: alice.address(),
            value: 4_000_000,
        }],
        &alice.address(),
        50_000,
        h,
    )
    .unwrap()
    .tx;
    // Statelessly the theft transaction is perfectly well formed...
    theft.validate(Context::Relay).unwrap();
    // ...but consensus checks the owner key recorded for Bob's output.
    let err = chain
        .make_block(&[theft], &alice.address())
        .unwrap_err()
        .to_string();
    assert!(err.contains("owner key"), "{err}");

    // Bob, holding b, can spend it.
    let h = chain.state.height;
    let legit = build_transaction(
        &[bobs],
        &[Payment {
            to: alice.address(),
            value: 1,
        }],
        &bob.address(),
        50_000,
        h,
    )
    .unwrap()
    .tx;
    chain.mine(&[legit], &bob.address()).unwrap();
}

#[test]
fn double_spend_is_rejected() {
    let mut alice = TestWallet::new();
    let bob = TestWallet::new();
    let carol = TestWallet::new();
    let mut chain = funded_chain(&mut alice);
    let h = chain.state.height;
    let coins = alice.spendable_at(h);
    let to_bob = build_transaction(
        &coins,
        &[Payment {
            to: bob.address(),
            value: 10,
        }],
        &alice.address(),
        50_000,
        h,
    )
    .unwrap()
    .tx;
    let to_carol = build_transaction(
        &coins,
        &[Payment {
            to: carol.address(),
            value: 10,
        }],
        &alice.address(),
        50_000,
        h,
    )
    .unwrap()
    .tx;

    // Both in one block: aggregation refuses.
    assert!(chain
        .make_block(&[to_bob.clone(), to_carol.clone()], &alice.address())
        .is_err());
    // The selector keeps only one of them.
    assert_eq!(
        select_transactions(&[to_bob.clone(), to_carol.clone()], h, MAX_BLOCK_WEIGHT).len(),
        1
    );

    chain.mine(&[to_bob], &alice.address()).unwrap();
    let err = chain
        .make_block(&[to_carol], &alice.address())
        .unwrap_err()
        .to_string();
    assert!(err.contains("not found or already spent"), "{err}");
}

#[test]
fn kernel_replay_is_rejected() {
    let mut alice = TestWallet::new();
    let bob = TestWallet::new();
    let chain = funded_chain(&mut alice);
    let h = chain.state.height;
    let tx = build_transaction(
        &alice.spendable_at(h),
        &[Payment {
            to: bob.address(),
            value: 10,
        }],
        &alice.address(),
        50_000,
        h,
    )
    .unwrap()
    .tx;

    // Pretend the same kernel had already been mined (as it would be if the
    // inputs were ever re-created and the transaction replayed).
    let mut replay_state = chain.state.clone();
    replay_state.kernels.insert(tx.body.kernels[0].id(), true);
    let err = apply_body(&replay_state, &tx, None, 0)
        .unwrap_err()
        .to_string();
    assert!(err.contains("already on chain"), "{err}");

    // Without the prior kernel the same body applies.
    apply_body(&chain.state, &tx, None, 0).unwrap();
}

#[test]
fn immature_coinbase_cannot_be_spent() {
    let mut alice = TestWallet::new();
    let mut chain = TestChain::new();
    chain.mine(&[], &alice.address()).unwrap();
    alice.scan_chain(&chain);
    let (coin, is_cb, created) = alice.coins[0].clone();
    assert!(is_cb);
    let h = chain.state.height;
    assert!(h < created + COINBASE_MATURITY);
    let tx = build_transaction(
        &[coin],
        &[Payment {
            to: alice.address(),
            value: 1,
        }],
        &alice.address(),
        50_000,
        h,
    )
    .unwrap()
    .tx;
    let err = chain
        .make_block(&[tx], &alice.address())
        .unwrap_err()
        .to_string();
    assert!(err.contains("immature"), "{err}");
}

#[test]
fn time_locked_transaction_waits() {
    let mut alice = TestWallet::new();
    let mut chain = funded_chain(&mut alice);
    let h = chain.state.height;
    let tx = build_transaction(
        &alice.spendable_at(h),
        &[Payment {
            to: alice.address(),
            value: 1,
        }],
        &alice.address(),
        50_000,
        h + 2,
    )
    .unwrap()
    .tx;
    assert!(select_transactions(std::slice::from_ref(&tx), h, MAX_BLOCK_WEIGHT).is_empty());
    let err = chain
        .make_block(std::slice::from_ref(&tx), &alice.address())
        .unwrap_err()
        .to_string();
    assert!(err.contains("time-locked"), "{err}");
    chain.mine(&[], &alice.address()).unwrap();
    chain.mine(&[], &alice.address()).unwrap();
    chain.mine(&[tx], &alice.address()).unwrap();
}

#[test]
fn block_level_tampering_is_rejected() {
    let mut chain = TestChain::new();
    let miner = TestWallet::new();
    let good = chain.make_block(&[], &miner.address()).unwrap();

    let mut bad_root = good.clone();
    bad_root.state_root[0] ^= 1;
    assert!(apply_batch(&mut chain.state.clone(), &bad_root, &chain.timestamps).is_err());

    let mut bad_pow = good.clone();
    bad_pow.extension.nonce ^= 1;
    assert!(apply_batch(&mut chain.state.clone(), &bad_pow, &chain.timestamps).is_err());

    let mut no_coinbase = good.clone();
    no_coinbase.coinbase = None;
    assert!(apply_batch(&mut chain.state.clone(), &no_coinbase, &chain.timestamps).is_err());

    let mut future = good.clone();
    future.timestamp = u64::MAX / 2;
    assert!(apply_batch(&mut chain.state.clone(), &future, &chain.timestamps).is_err());

    // A failed application leaves the state untouched.
    let before = chain.state.mw_midstate;
    let mut s = chain.state.clone();
    let _ = apply_batch(&mut s, &bad_root, &chain.timestamps);
    assert_eq!(s.mw_midstate, before);
    assert_eq!(s.height, chain.state.height);

    chain.apply(good).unwrap();
}

#[test]
fn overpaying_coinbase_is_rejected() {
    let mut chain = TestChain::new();
    let miner = TestWallet::new();
    let template =
        build_template(&chain.state, &chain.timestamps, &[], &miner.address(), None).unwrap();
    let mut batch = template.batch.clone();
    batch.coinbase =
        Some(super::mw::build_coinbase(&[(miner.address(), block_reward(1) + 1)]).unwrap());
    let err = super::state::validate_block_contents(&batch, 1, false, block_reward(1), None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("coinbase does not pay exactly"), "{err}");
    chain.mine(&[], &miner.address()).unwrap();
}

#[test]
fn forged_owner_offset_is_rejected() {
    // Same as a valid transaction but with the owner offset changed, so the
    // owner sum no longer balances.
    let mut alice = TestWallet::new();
    let chain = funded_chain(&mut alice);
    let h = chain.state.height;
    let mut tx = build_transaction(
        &alice.spendable_at(h),
        &[Payment {
            to: alice.address(),
            value: 1,
        }],
        &alice.address(),
        50_000,
        h,
    )
    .unwrap()
    .tx;
    tx.owner_offset = random_scalar().to_bytes();
    assert!(tx.validate(Context::Relay).is_err());
}

#[test]
fn input_signature_cannot_move_to_another_output() {
    let mut alice = TestWallet::new();
    let chain = funded_chain(&mut alice);
    let coin = alice.spendable_at(chain.state.height)[0].clone();
    let genuine = Input::sign(coin.commitment, &coin.owner_secret);
    let mut moved = genuine.clone();
    moved.commitment = [9u8; 32];
    assert!(genuine.verify_signature());
    assert!(!moved.verify_signature());
    let _ = (Kernel::new, KernelFeatures::Plain, TxBody::default()); // silence unused imports in some cfgs
}

/// Once the cap is reached there is nothing to mint, so a block with no fees
/// carries no coinbase at all. Without this rule the chain would stall the
/// first time the mempool ran dry after the last coin was issued: a coinbase
/// is mandatory today, and a coinbase paying zero cannot be built.
#[test]
fn blocks_after_the_last_coin_need_no_coinbase() {
    let mut alice = TestWallet::new();
    let chain = funded_chain(&mut alice);
    let end = EMISSION
        .final_reward_height()
        .expect("the schedule reaches the cap");
    assert_eq!(block_reward(end + 1), 0);

    // A state whose next block is past the end of issuance.
    let mut after = chain.state.clone();
    after.height = end + 1;
    let supply = issued_before(after.height);
    after.supply = supply;

    // An empty block there pays nobody and carries no coinbase.
    let template = build_template(&after, &chain.timestamps, &[], &alice.address(), None).unwrap();
    assert!(template.batch.coinbase.is_none());
    validate_block_contents(&template.batch, after.height, false, block_reward(after.height), None).unwrap();
    let next = apply_body(&after, &template.batch.body, None, 0).unwrap();
    assert_eq!(next.supply, supply, "no coins after the cap");

    // Claiming anything there is invalid.
    let mut forged = template.batch.clone();
    forged.coinbase = Some(super::mw::build_coinbase(&[(alice.address(), 1)]).unwrap());
    assert!(validate_block_contents(&forged, after.height, true, block_reward(after.height), None).is_err());
}

/// Fees still have to be claimed after issuance ends: an unclaimed fee would
/// leave the chain's Pedersen supply audit permanently unbalanced.
#[test]
fn fees_after_the_last_coin_still_need_a_coinbase() {
    let mut alice = TestWallet::new();
    let mut chain = funded_chain(&mut alice);
    let bob = TestWallet::new();
    let fee = 5_000u64;
    let coins = alice.spendable_at(chain.state.height);
    let tx = build_transaction(
        &coins,
        &[Payment {
            to: bob.address(),
            value: 1_000_000,
        }],
        &alice.address(),
        fee,
        0,
    )
    .unwrap()
    .tx;

    let end = EMISSION.final_reward_height().unwrap();
    let mut after = chain.state.clone();
    after.height = end + 1;
    after.supply = issued_before(after.height);

    // From `H_PQ` the template never builds a legacy coinbase — the reward is
    // the PQ one, and a legacy fee has nobody to claim it — so the surviving
    // rule is the contents check. It is applied to this body with and without
    // a coinbase that claims the fee.
    let body = Transaction::aggregate(&[tx.clone()]).unwrap();
    let template = build_template(&after, &chain.timestamps, &[], &alice.address(), None).unwrap();
    let (cb, _) =
        super::mw::build_coinbase_with(&[(alice.address(), fee)], [0u8; 32]).unwrap();
    cb.verify_sum(fee).expect("the coinbase claims the fees");
    let mut paying = template.batch.clone();
    paying.body = body;
    paying.coinbase = Some(cb);
    paying.state_root =
        apply_body(&after, &paying.body, paying.coinbase.as_ref(), 0).unwrap().state_root();
    validate_block_contents(&paying, after.height, false, block_reward(after.height), None).unwrap();

    // Dropping the coinbase would burn the fee, and is rejected.
    paying.coinbase = None;
    assert!(validate_block_contents(&paying, after.height, false, block_reward(after.height), None).is_err());

    // The chain itself is unaffected at ordinary heights.
    chain.mine(&[tx], &alice.address()).unwrap();
}

/// Tiny rewards cannot promise one base unit to every address: that would
/// subsidise Sybil splitting. Verify conservation and proportional rounding.
#[test]
fn tiny_rewards_round_proportionally() {
    let payees: Vec<(StealthAddress, u64)> = (0..32)
        .map(|i| (TestWallet::new().address(), 1 + i as u64 * 97))
        .collect();
    let total_weight: u128 = payees.iter().map(|(_, w)| *w as u128).sum();
    for total in [0u64, 1, 2, 32, 100, 553, 1_108, 23_932_616] {
        let split = super::template::split_by_weight(total, &payees).unwrap();
        assert_eq!(split.iter().map(|(_, v)| *v).sum::<u64>(), total);
        assert!(split.len() <= payees.len());
        assert!(split.iter().all(|(_, v)| *v > 0));
        if total == 32 {
            assert!(
                split.len() < payees.len(),
                "minimum per address is a Sybil subsidy"
            );
        }
        for (address, weight) in &payees {
            let actual = split
                .iter()
                .find(|(recipient, _)| recipient == address)
                .map_or(0, |(_, value)| *value);
            let numerator = total as u128 * *weight as u128;
            let floor = (numerator / total_weight) as u64;
            let ceil = floor + u64::from(numerator % total_weight != 0);
            assert!(
                actual >= floor && actual <= ceil,
                "{actual} base units for weight {weight} at reward {total}: expected {floor}..={ceil}"
            );
        }
    }
}

#[test]
fn coinbase_rounding_ties_use_input_order_without_overflow() {
    let a = TestWallet::new().address();
    let b = TestWallet::new().address();
    let c = TestWallet::new().address();
    let payees = [(a, u64::MAX), (b, u64::MAX), (c, u64::MAX)];
    let split = super::template::split_by_weight(2, &payees).unwrap();
    assert_eq!(split, vec![(a, 1), (b, 1)]);

    let split = super::template::split_by_weight(u64::MAX, &payees).unwrap();
    assert_eq!(
        split.iter().map(|(_, v)| *v as u128).sum::<u128>(),
        u64::MAX as u128
    );
    let amounts: Vec<u64> = split.iter().map(|(_, value)| *value).collect();
    assert!(*amounts.iter().max().unwrap() - *amounts.iter().min().unwrap() <= 1);
}

#[test]
fn heavier_fork_wins() {
    let miner = TestWallet::new();
    let mut a = TestChain::new();
    let mut b = TestChain::new();
    a.mine(&[], &miner.address()).unwrap();
    b.mine(&[], &miner.address()).unwrap();
    b.mine(&[], &miner.address()).unwrap();
    assert_eq!(choose_best_state(&a.state, &b.state).height, b.state.height);
}

// ── Bonded mining ────────────────────────────────────────────────────────────
//
// Test builds leave the authorisation optional (see `bond::BONDED_MINING_FROM`)
// but check it in full whenever a block carries one, so these tests exercise
// the production rules through `apply_batch`.

use super::bond::{
    authorization_message, check_miner_authorization, devnet_registrations, est_midstate_height,
    min_remaining_bond_lock, MinerBond,
};
use super::relay::{RelayFeed, RelayHeaders};
use super::state::apply_registrations;
use super::template::{build_template_bonded, BlockTemplate};
use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar};

/// A lock comfortably inside `MAX_BOND_HORIZON` and well past the minimum
/// remaining lock, wherever the clock is.
fn locked_long() -> u64 {
    super::bond::est_midstate_height(super::state::current_timestamp())
        + super::bond::MAX_BOND_HORIZON / 2
}

/// A block producer with a fresh bond locked until `bonded_until`, proven on
/// a stand-in midstate whose headers its blocks relay.
fn bonded_miner(chain: &TestChain, seed: &[u8], bonded_until: u64) -> MinerBond {
    bonded_miners(chain, &[(seed, bonded_until)]).remove(0)
}

/// Producers whose bonds are proven on one stand-in midstate, so their
/// headers agree (separate stand-ins would be competing branches).
fn bonded_miners(chain: &TestChain, specs: &[(&[u8], u64)]) -> Vec<MinerBond> {
    let secrets: Vec<Scalar> = specs
        .iter()
        .map(|(seed, _)| Scalar::from_bytes_mod_order(hash(seed)))
        .collect();
    let bonds: Vec<([u8; 32], u64, [u8; 32])> = specs
        .iter()
        .zip(&secrets)
        .map(|((seed, until), secret)| {
            (
                RistrettoPoint::mul_base(secret).compress().to_bytes(),
                *until,
                hash(seed),
            )
        })
        .collect();
    let (registrations, headers) = devnet_registrations(&bonds, &chain.state.target);
    registrations
        .into_iter()
        .zip(secrets)
        .map(|(registration, secret)| MinerBond {
            co_bonds: Vec::new(),
            secret,
            bond_id: registration.bond_id(),
            registration: Some(registration),
            midstate: Some(headers.clone()),
        })
        .collect()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

impl TestChain {
    fn bonded_template(&self, bond: &MinerBond, payout: &StealthAddress) -> Result<BlockTemplate> {
        let payouts = [(*payout, 1u64)];
        Ok(build_template_bonded(
            &self.state,
            &self.timestamps,
            &[],
            &payouts,
            [0u8; 32],
            None,
            Some(bond),
        )?
        .0)
    }

    fn make_bonded_block(&self, bond: &MinerBond, payout: &StealthAddress) -> Result<Batch> {
        Ok(self.bonded_template(bond, payout)?.mine_blocking())
    }

    fn bonded_block_at(
        &self,
        bond: &MinerBond,
        payout: &StealthAddress,
        timestamp: u64,
    ) -> Result<Batch> {
        Ok(build_template_bonded(
            &self.state,
            &self.timestamps,
            &[],
            &[(*payout, 1u64)],
            [0u8; 32],
            Some(timestamp),
            Some(bond),
        )?
        .0
        .mine_blocking())
    }
}

/// A bond whose lock has run down leaves the set, and with it the state
/// root, at the first block whose earliest possible timestamp it cannot sign
/// at. Templates and validation agree on it, the diff says so, and the bond
/// cannot be registered again.
#[test]
fn expired_bonds_leave_the_bond_set() {
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let t0 = now();
    // `brief` is eligible for blocks stamped up to about t0 + 300.
    let mut bonds = bonded_miners(
        &chain,
        &[
            (b"lasting", locked_long()),
            (
                b"brief",
                est_midstate_height(t0 + 300) + min_remaining_bond_lock(t0 + 300),
            ),
        ],
    );
    let (lasting, brief) = (bonds.remove(0), bonds.remove(0));
    chain
        .apply(chain.bonded_block_at(&lasting, &payout, t0 + 60).unwrap())
        .unwrap();
    chain
        .apply(chain.bonded_block_at(&brief, &payout, t0 + 120).unwrap())
        .unwrap();
    let added: Vec<[u8; 32]> = chain
        .state
        .effects
        .bonds_added
        .iter()
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(added, vec![brief.bond_id]);
    chain
        .apply(chain.bonded_block_at(&lasting, &payout, t0 + 240).unwrap())
        .unwrap();
    chain
        .apply(chain.bonded_block_at(&lasting, &payout, t0 + 400).unwrap())
        .unwrap();
    assert!(
        chain.state.bonds.contains_key(&brief.bond_id),
        "still eligible at t0 + 241, the earliest that block could carry"
    );
    assert!(chain.state.effects.bonds_removed.is_empty());

    // The next block cannot be stamped before t0 + 401: the bond is gone.
    let root_before = chain.state.bonds.root();
    chain
        .apply(chain.bonded_block_at(&lasting, &payout, t0 + 500).unwrap())
        .unwrap();
    assert!(!chain.state.bonds.contains_key(&brief.bond_id));
    assert!(chain.state.bonds.contains_key(&lasting.bond_id));
    let removed: Vec<[u8; 32]> = chain
        .state
        .effects
        .bonds_removed
        .iter()
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(removed, vec![brief.bond_id]);
    assert_ne!(chain.state.bonds.root(), root_before);
    assert_eq!(
        chain.state.root_parts().bonds_root,
        chain.state.bonds.root()
    );

    // It cannot sign, and it cannot come back.
    let err = chain
        .bonded_block_at(&brief, &payout, t0 + 600)
        .unwrap_err();
    assert!(err.to_string().contains("not eligible"), "{err}");
}

#[test]
fn a_bonded_miner_registers_in_its_first_block_and_mines_on() {
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let bond = bonded_miner(&chain, b"bonded miner", locked_long());

    // The first block carries its own registration and is signed by the bond
    // it registers: this is how block 1 of the real chain gets mined.
    let first = chain.make_bonded_block(&bond, &payout).unwrap();
    assert_eq!(first.registrations.len(), 1);
    assert_eq!(first.miner.as_ref().unwrap().bond_id, bond.bond_id);
    chain.apply(first).unwrap();
    assert_eq!(
        chain.state.bonds.get(&bond.bond_id).unwrap().mining_key,
        bond.mining_key()
    );

    // After that the chain has it, and blocks carry only the signature.
    let second = chain.make_bonded_block(&bond, &payout).unwrap();
    assert!(second.registrations.is_empty());
    chain.apply(second).unwrap();
    assert_eq!(
        chain.state.root_parts().bonds_root,
        chain.state.bonds.root()
    );
}

#[test]
fn a_rebound_template_is_a_valid_block_with_its_own_extra() {
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let bond = bonded_miner(&chain, b"pool operator", locked_long());
    chain
        .apply(chain.make_bonded_block(&bond, &payout).unwrap())
        .unwrap();
    let template = chain.bonded_template(&bond, &payout).unwrap();
    let copy = super::template::rebind(&template, [7; 32], Some(&bond)).unwrap();
    let (cb, original) = (
        copy.batch.coinbase.as_ref().unwrap(),
        template.batch.coinbase.as_ref().unwrap(),
    );
    assert_eq!(cb.extra, [7; 32]);
    assert_eq!(cb.outputs, original.outputs);
    assert_ne!(copy.mining_hash, template.mining_hash);
    // The old signature does not cover a changed extra: re-signing is needed.
    let mut stale = template.batch.clone();
    stale.coinbase.as_mut().unwrap().extra = [7; 32];
    assert!(
        check_miner_authorization(&chain.state.bonds, &chain.state.mw_midstate, &stale).is_err()
    );
    check_miner_authorization(&chain.state.bonds, &chain.state.mw_midstate, &copy.batch).unwrap();
    // A nonce found for the copy seals a block the chain accepts.
    chain.apply(copy.mine_blocking()).unwrap();
}

#[test]
fn a_forged_signature_is_rejected_even_with_valid_work() {
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let bond = bonded_miner(&chain, b"honest", locked_long());
    chain
        .apply(chain.make_bonded_block(&bond, &payout).unwrap())
        .unwrap();

    // Someone who knows the bond id but not its mining key signs a block as
    // that bond and does the proof of work for it.
    let thief = Scalar::from_bytes_mod_order(hash(b"thief"));
    let mut template = chain.bonded_template(&bond, &payout).unwrap();
    let message = authorization_message(&chain.state.mw_midstate, &template.batch);
    template.batch.miner.as_mut().unwrap().signature =
        super::mw::crypto::schnorr_sign(&thief, &message);
    let mut header = template.batch.header();
    header.height = template.height;
    template.mining_hash = compute_header_hash(&header);
    let forged = template.mine_blocking();
    let err = chain.apply(forged).unwrap_err();
    assert!(err.to_string().contains("signature"), "{err}");
}

/// A bond the chain has never seen, or one whose lock is too short to sign,
/// cannot sign a block. While no registered bond can sign either, its
/// producer's blocks are unsigned; once one can, it cannot mine at all.
#[test]
fn unregistered_and_short_locked_bonds_cannot_mine() {
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let mut bonds = bonded_miners(
        &chain,
        &[
            (b"unregistered", locked_long()),
            (
                b"short lock",
                est_midstate_height(now()) + min_remaining_bond_lock(now()) - 1_000,
            ),
            (b"lasting", locked_long()),
        ],
    );
    // A bond with no registration to carry, and one whose lock runs out
    // within the month: it would register, but cannot authorise a block.
    let unregistered = MinerBond {
        registration: None,
        ..bonds.remove(0)
    };
    let (short, lasting) = (bonds.remove(0), bonds.remove(0));
    for bond in [&unregistered, &short] {
        let block = chain.make_bonded_block(bond, &payout).unwrap();
        assert!(block.miner.is_none() && block.registrations.is_empty());
    }
    chain
        .apply(chain.make_bonded_block(&lasting, &payout).unwrap())
        .unwrap();
    assert!(chain.make_bonded_block(&unregistered, &payout).is_err());
    let err = chain.make_bonded_block(&short, &payout).unwrap_err();
    assert!(err.to_string().contains("not eligible"), "{err}");
}

/// A producer whose own registration cannot go in its block, while another
/// bond can sign, is told which fix applies: a proof whose header the relay
/// no longer holds needs taking afresh (`midwimble bond register` does that),
/// one the relay has yet to bury needs relaying, and one the chain's rules
/// refuse is reported as such, not as a relay problem.
#[test]
fn a_producer_is_told_why_its_registration_waits() {
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let mut bonds = bonded_miners(
        &chain,
        &[
            (b"lasting", locked_long()),
            (b"stale", locked_long()),
            (b"early", locked_long()),
            (b"far", locked_long()),
        ],
    );
    let lasting = bonds.remove(0);
    chain
        .apply(chain.make_bonded_block(&lasting, &payout).unwrap())
        .unwrap();
    let relay = chain.state.relay.clone();

    // Another header at the proof's height, as a heavier midstate branch
    // leaves it.
    let mut stale = bonds.remove(0);
    stale.registration.as_mut().unwrap().proof.roots.chain_mmr = [7; 32];
    assert!(stale.registration.as_ref().unwrap().proof_is_stale(&relay));
    let err = chain.make_bonded_block(&stale, &payout).unwrap_err();
    let err = err.to_string();
    assert!(err.contains("can no longer verify"), "{err}");
    assert!(err.contains("re-run `midwimble bond register`"), "{err}");

    // A header the relay has not reached yet: relaying, not a fresh proof.
    let mut early = bonds.remove(0);
    early.registration.as_mut().unwrap().proof.midstate_height = relay.tip().height + 10;
    early.midstate = None;
    assert!(!early.registration.as_ref().unwrap().proof_is_stale(&relay));
    let err = chain.make_bonded_block(&early, &payout).unwrap_err();
    assert!(err.to_string().contains("does not verify yet"), "{err}");

    // Locked past the registration horizon: a rule, not the relay.
    let mut far = bonds.remove(0);
    let r = far.registration.as_mut().unwrap();
    r.proof.coin.script.bonded_until =
        est_midstate_height(now()) + super::bond::MAX_BOND_HORIZON + 10_000;
    far.bond_id = r.bond_id();
    let err = chain.make_bonded_block(&far, &payout).unwrap_err();
    let err = err.to_string();
    assert!(err.contains("cannot be registered now"), "{err}");
    assert!(!err.contains("relay"), "{err}");
}

#[test]
fn the_signature_binds_the_whole_block() {
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let bond = bonded_miner(&chain, b"binder", locked_long());
    chain
        .apply(chain.make_bonded_block(&bond, &payout).unwrap())
        .unwrap();
    let signed = chain.bonded_template(&bond, &payout).unwrap().batch;
    let prev = chain.state.mw_midstate;
    check_miner_authorization(&chain.state.bonds, &prev, &signed).unwrap();
    let tampers: [fn(&mut Batch); 4] = [
        |b| b.timestamp += 1,
        |b| b.state_root[0] ^= 1,
        |b| b.prev_header_hash[0] ^= 1,
        |b| b.coinbase = None,
    ];
    for tamper in tampers {
        let mut t = signed.clone();
        tamper(&mut t);
        assert!(check_miner_authorization(&chain.state.bonds, &prev, &t).is_err());
    }
    // And the proof of work covers the signature.
    assert_ne!(fold_block(&prev, &signed), fold_unsigned(&prev, &signed));
}

#[test]
fn registrations_are_verified_and_limited() {
    let chain = TestChain::new();
    let payout = TestWallet::new().address();
    let bond = bonded_miner(&chain, b"verified", locked_long());
    let block = chain.make_bonded_block(&bond, &payout).unwrap();
    let height = chain.state.height;
    // The first block relays the bond's midstate headers with it.
    let relayed = block
        .relay
        .as_ref()
        .expect("the block relays the bond's headers");
    assert_eq!(
        relayed.headers.len(),
        bond.midstate.as_ref().unwrap().headers.len()
    );
    let from = super::state::relay_start(&chain.state, &block);
    assert!(from.is_some(), "the run builds on the relay");
    validate_block_contents(&block, height, false, block_reward(height), from).unwrap();
    // A relayed header with a forged proof of work is caught with the
    // block's other proofs.
    let mut forged = block.clone();
    forged.relay.as_mut().unwrap().headers[5].nonce ^= 1;
    assert!(validate_block_contents(&forged, height, false, block_reward(height), from).is_err());
    // Two registrations in one block are refused outright.
    let mut two = block.clone();
    two.registrations.push(block.registrations[0].clone());
    assert!(validate_block_contents(&two, height, true, block_reward(height), from).is_err());
}

/// Without the relay holding its header, a registration has nothing to be
/// checked against: a producer whose bond file carries no headers cannot
/// register (its blocks are unsigned while no bond can sign) until something
/// relays them, and then it can.
#[test]
fn registrations_wait_for_the_relay() {
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let mut bond = bonded_miner(&chain, b"patient", locked_long());
    let headers = bond.midstate.take().unwrap();
    let waiting = chain.make_bonded_block(&bond, &payout).unwrap();
    assert!(waiting.miner.is_none() && waiting.registrations.is_empty());
    assert!(waiting.relay.is_none(), "it has nothing to relay");
    // A block from someone else relays the headers (a producer whose node
    // follows midstate)...
    let mut feed = RelayFeed::default();
    feed.add(&headers, true);
    let relaying = crate::core::template::build_template_relayed(
        &chain.state,
        &chain.timestamps,
        &[],
        &[(payout, 1)],
        [0; 32],
        None,
        None,
        Some(&feed),
    )
    .unwrap()
    .0
    .mine_blocking();
    assert!(relaying.relay.is_some());
    chain.apply(relaying).unwrap();
    assert_eq!(
        chain.state.relay.tip().hash,
        headers.headers.last().unwrap().final_hash
    );
    // ...and now the registration verifies and the bond mines.
    let first = chain.make_bonded_block(&bond, &payout).unwrap();
    assert!(first.relay.is_none(), "nothing left to relay");
    chain.apply(first).unwrap();
    assert!(chain.state.bonds.contains_key(&bond.bond_id));
}

/// The freeze unsigned blocks end: a bond proven further past the relay's
/// tip than one block can relay. While a block had to be signed, nothing
/// could be mined before the first bond registered, and no single block
/// could relay what its registration needed. Now blocks are unsigned while
/// no bond can sign, and relay midstate a day at a time until the proof is
/// buried; the block that registers the bond is signed by it.
#[test]
fn a_bond_proven_beyond_one_blocks_relay_still_registers() {
    use super::bond::{
        registration_cap, registration_work, BondCoin, BondRegistration, BondScript,
        MIN_MINING_BOND,
    };
    use super::relay::{devnet::DevnetMidstate, MAX_RELAY_HEADERS_PER_BLOCK};
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let secret = Scalar::from_bytes_mod_order(hash(b"late"));
    let coin = BondCoin {
        script: BondScript {
            mining_key: RistrettoPoint::mul_base(&secret).compress().to_bytes(),
            bonded_until: locked_long(),
            owner_pk: hash(b"late owner"),
        },
        value: MIN_MINING_BOND,
        salt: hash(b"late salt"),
    };
    // Midstate runs on past the root for more than a block can relay before
    // the coin is locked, then buries it.
    let mut midstate = DevnetMidstate::new();
    midstate.mine(MAX_RELAY_HEADERS_PER_BLOCK as u64 + 100);
    midstate.lock(&coin);
    midstate.mine(1);
    let proof = midstate.prove(&coin);
    let required = registration_work(&chain.state.target);
    let per =
        super::state::calculate_work(&midstate.target).min(registration_cap(&chain.state.target));
    midstate.mine(required.div_ceil(per) as u64 + 1);
    let registration = BondRegistration { proof };
    let bond = MinerBond {
        co_bonds: Vec::new(),
        secret,
        bond_id: registration.bond_id(),
        registration: Some(registration),
        midstate: Some(midstate.mined.clone()),
    };

    let first = chain.make_bonded_block(&bond, &payout).unwrap();
    assert!(first.miner.is_none() && first.registrations.is_empty());
    assert_eq!(
        first.relay.as_ref().unwrap().headers.len(),
        MAX_RELAY_HEADERS_PER_BLOCK
    );
    chain.apply(first).unwrap();
    assert!(chain.state.bonds.is_empty());

    let second = chain.make_bonded_block(&bond, &payout).unwrap();
    assert_eq!(second.registrations.len(), 1);
    assert_eq!(second.miner.as_ref().unwrap().bond_id, bond.bond_id);
    chain.apply(second).unwrap();
    assert!(chain.state.bonds.contains_key(&bond.bond_id));
    assert_eq!(chain.state.relay.tip().height, midstate.height());
}

/// The review's attack: one private midstate branch, mined once, holding
/// coins nobody locked, backs bond after bond. Here it does so only while it
/// is the relay's chain. Once a heavier branch (midstate's real chain, as an
/// honest producer relays it) replaces it, every bond proven on it is
/// revoked together: its coins are no longer known to exist.
#[test]
fn a_heavier_midstate_branch_revokes_bonds_proven_on_the_old_one() {
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let mut forged = bonded_miners(
        &chain,
        &[
            (b"forged 1", locked_long()),
            (b"forged 2", locked_long()),
            (b"forged 3", locked_long()),
        ],
    );
    for bond in &forged {
        chain
            .apply(chain.make_bonded_block(bond, &payout).unwrap())
            .unwrap();
        assert!(chain.state.bonds.contains_key(&bond.bond_id));
    }
    assert_eq!(chain.state.bonds.len(), 3, "one branch backed three bonds");
    let bond = forged.remove(0);
    let replaced = chain.state.relay.tip().height;

    // Another stand-in midstate from the same root, longer: heavier.
    let mut honest = super::relay::devnet::DevnetMidstate::new();
    honest.mine(bond.midstate.as_ref().unwrap().headers.len() as u64 + 3);
    let mut feed = RelayFeed::default();
    feed.add(&honest.mined, true);
    let block = crate::core::template::build_template_relayed(
        &chain.state,
        &chain.timestamps,
        &[],
        &[(payout, 1)],
        [0; 32],
        None,
        None,
        Some(&feed),
    )
    .unwrap()
    .0
    .mine_blocking();
    assert_eq!(
        block.relay.as_ref().unwrap().prev,
        super::relay::RelayEntry::root().hash
    );
    chain.apply(block).unwrap();
    assert!(
        chain.state.bonds.is_empty(),
        "every bond on the branch is revoked"
    );
    let mut revoked: Vec<[u8; 32]> = chain
        .state
        .effects
        .bonds_removed
        .iter()
        .map(|(id, _)| *id)
        .collect();
    let mut expected: Vec<[u8; 32]> = std::iter::once(bond.bond_id)
        .chain(forged.iter().map(|b| b.bond_id))
        .collect();
    revoked.sort();
    expected.sort();
    assert_eq!(revoked, expected);
    assert!(
        chain.state.effects.relay_removed.len() as u64
            >= replaced - super::relay::RelayEntry::root().height
    );
    assert!(chain.state.relay.tip().height > replaced);

    // It can no longer sign, and its old registration has nothing to stand
    // on: with no registered bond left, its producer's block is unsigned.
    let block = chain.make_bonded_block(&bond, &payout).unwrap();
    assert!(block.miner.is_none() && block.registrations.is_empty());
    // The lighter branch cannot come back.
    let old = bond.midstate.as_ref().unwrap();
    let lighter = RelayHeaders {
        prev: old.prev,
        headers: old.headers.clone(),
    };
    assert!(chain.state.relay.clone().extend(&lighter, now()).is_err());
}

#[test]
fn a_bond_registers_once() {
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let bond = bonded_miner(&chain, b"twice", locked_long());
    let first = chain.make_bonded_block(&bond, &payout).unwrap();
    let registration = first.registrations[0].clone();
    chain.apply(first).unwrap();
    let entry = registration
        .verify(&chain.state.relay, &chain.state.target)
        .unwrap();
    let mut state = chain.state.clone();
    assert!(apply_registrations(&mut state, &[(registration.bond_id(), entry)]).is_err());
}

/// Past the mainnet switch a producer over its per-bond cap may mint less,
/// and its own template pays the lower figure: `validate_block_contents`
/// accepts the block at the tapered subsidy and refuses it at the full
/// scheduled reward. That is the producer and the chain agreeing on what the
/// coinbase may claim — if they disagreed, `Coinbase::verify_sum` would fail
/// and the producer's blocks would be rejected the moment the switch landed.
///
/// The window is filled with blocks stamped now (a node refuses a block more
/// than 900s ahead of its clock, so the switch itself cannot be mined through
/// in a test); only the block under test is stamped past it.
#[test]
fn past_the_switch_a_template_pays_an_over_cap_block_less() {
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let mut bonds = bonded_miners(
        &chain,
        &[(b"greedy", locked_long()), (b"other", locked_long())],
    );
    let (greedy, other) = (bonds.remove(0), bonds.remove(0));

    // Both bonds on chain: one registration a block.
    chain
        .apply(chain.make_bonded_block(&greedy, &payout).unwrap())
        .unwrap();
    chain
        .apply(chain.make_bonded_block(&other, &payout).unwrap())
        .unwrap();
    // The greedy bond then takes the whole window for itself.
    for _ in 0..crate::core::bond::CAP_WINDOW {
        chain
            .apply(chain.make_bonded_block(&greedy, &payout).unwrap())
            .unwrap();
    }

    // One block stamped after the switch, built by this producer's template.
    let t = crate::core::bond::EARLY_BONDS_UNTIL + 60;
    let height = chain.state.height;
    let batch = chain.bonded_block_at(&greedy, &payout, t).unwrap();

    // What the chain will let it mint, worked out the way `apply_batch` does.
    let cap = crate::core::bond::signer_cap(&chain.state.bonds, t);
    let n = chain.next_n_at(greedy.bond_id, t);
    assert!(n > cap, "the greedy bond should be past its cap ({n} of {cap})");
    let scheduled = block_reward(height);
    let tapered = crate::core::bond::capped_subsidy(scheduled, n, cap);
    assert!(tapered < scheduled, "an over-cap block should mint less");

    // The template paid exactly the tapered figure, and nothing else passes.
    validate_block_contents(&batch, height, true, tapered, None).unwrap();
    assert!(validate_block_contents(&batch, height, true, scheduled, None).is_err());
}

// ── Over-cap blocks invalid from `bond::OVER_CAP_INVALID_FROM` ───────────────

impl TestChain {
    /// `n` for a block `id` would sign next: how many blocks of its window
    /// its bond would then have signed, that block included (worked out the
    /// way `apply_batch` does).
    fn next_n(&self, id: [u8; 32]) -> usize {
        self.next_n_at(id, now())
    }

    /// [`TestChain::next_n`] for a block stamped `timestamp`: from
    /// `OVER_CAP_INVALID_FROM` the window ages by its timestamp.
    fn next_n_at(&self, id: [u8; 32], timestamp: u64) -> usize {
        self.next_window_at(id, timestamp).0
    }

    /// `n` for the next block, signed by `id` and stamped `timestamp`, and
    /// what the last `CAP_WINDOW` blocks alone would make it (the window
    /// before it aged by time).
    fn next_window_at(&self, id: [u8; 32], timestamp: u64) -> (usize, usize) {
        let mut recent = self.state.recent_signers.clone();
        let mut times = self.state.recent_times.clone();
        let mut counts = self.state.signer_counts.clone();
        crate::core::bond::credit_in_window(
            &mut recent,
            &mut times,
            &mut counts,
            &self.state.bonds,
            self.state.height,
            Some(id),
            0,
            timestamp,
        );
        let window = crate::core::bond::SignerWindow {
            signers: &recent,
            times: &times,
            counts: &counts,
        };
        (
            crate::core::bond::signed_in_window(window, &id, self.state.height, timestamp),
            counts.get(&id).copied().unwrap_or(0) as usize,
        )
    }

    /// The work the next block can add in full, as far as the work cap
    /// allows (`bond::cap_work`).
    fn creditable(&self) -> u128 {
        let mut floor = self.state.work_floor.clone();
        let work = super::state::calculate_work(&self.state.target);
        crate::core::bond::cap_work(&mut floor, self.state.height, work)
    }

    /// The block `bond` would sign next on a node that ignored the signer
    /// window -- a modified miner, or one still on the old rules that does
    /// not know where its quota stands. It claims the full weight and pay
    /// of a block under its cap. The window is not in the state root, so
    /// only the per-bond cap can tell this block from an honest one.
    fn block_ignoring_the_window(&self, bond: &MinerBond, payout: &StealthAddress) -> Batch {
        self.block_ignoring_the_window_at(bond, payout, None)
    }

    /// [`TestChain::block_ignoring_the_window`], stamped `timestamp` if given.
    fn block_ignoring_the_window_at(
        &self,
        bond: &MinerBond,
        payout: &StealthAddress,
        timestamp: Option<u64>,
    ) -> Batch {
        let mut blind = self.state.clone();
        blind.recent_signers = Default::default();
        blind.recent_times = Default::default();
        blind.signer_counts = Default::default();
        build_template_bonded(
            &blind,
            &self.timestamps,
            &[],
            &[(*payout, 1u64)],
            [0u8; 32],
            timestamp,
            Some(bond),
        )
        .unwrap()
        .0
        .mine_blocking()
    }
}

/// The per-bond cap becomes a validity rule at `OVER_CAP_INVALID_FROM`
/// (128 in this build), through `apply_batch` on a real chain:
///
/// - below it, an over-cap block is valid, adds a sliver of its work, and
///   mints the tapered subsidy -- up to and including the block at `H - 1`;
/// - at `H`, the same producer's template refuses to build, and a block
///   built regardless is rejected as over its cap;
/// - from `H`, a block at the cap (`n == cap`) is valid and counts in full,
///   and the next (`n == cap + 1`) is invalid;
/// - the chain moves on with the other producer, under its cap.
#[test]
fn over_cap_blocks_are_invalid_from_the_activation_height() {
    use crate::core::bond::{capped_subsidy, signer_cap, sliver, OVER_CAP_INVALID_FROM};
    let from = OVER_CAP_INVALID_FROM;
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let mut bonds = bonded_miners(
        &chain,
        &[(b"over greedy", locked_long()), (b"over other", locked_long())],
    );
    let (greedy, other) = (bonds.remove(0), bonds.remove(0));
    chain
        .apply(chain.make_bonded_block(&greedy, &payout).unwrap())
        .unwrap();
    chain
        .apply(chain.make_bonded_block(&other, &payout).unwrap())
        .unwrap();
    let cap = signer_cap(&chain.state.bonds, now());
    assert_eq!(cap, crate::core::bond::CAP_WINDOW.div_ceil(2));

    // Applies a block and returns the weight it added.
    let apply = |chain: &mut TestChain, batch: Batch| -> u128 {
        let before = chain.state.weight();
        chain.apply(batch).unwrap();
        chain.state.weight() - before
    };

    // Taking turns, both stay at or under their caps, and every block
    // counts in full.
    while chain.state.height < from - 12 {
        let bond = if chain.state.height % 2 == 1 { &greedy } else { &other };
        assert!(chain.next_n(bond.bond_id) <= cap);
        let creditable = chain.creditable();
        let block = chain.make_bonded_block(bond, &payout).unwrap();
        assert_eq!(apply(&mut chain, block), creditable, "under its cap");
    }

    // Below the height, `greedy` signs past its cap: valid, a sliver of
    // work, a tapered subsidy. The last of them is at `H - 1`.
    let mut over = 0;
    while chain.state.height < from {
        let (height, n) = (chain.state.height, chain.next_n(greedy.bond_id));
        let creditable = chain.creditable();
        let block = chain.make_bonded_block(&greedy, &payout).unwrap();
        if n > cap {
            over += 1;
            let scheduled = block_reward(height);
            let tapered = capped_subsidy(scheduled, n, cap);
            assert!(tapered < scheduled);
            validate_block_contents(&block, height, true, tapered, None).unwrap();
            assert_eq!(apply(&mut chain, block), sliver(creditable), "{height}");
        } else {
            assert_eq!(apply(&mut chain, block), creditable, "{height}");
        }
    }
    assert!(over >= 4, "a real over-cap run below the height ({over})");
    assert_eq!(chain.state.height, from);
    assert!(chain.next_n(greedy.bond_id) > cap, "still over its cap at H");

    // At `H`: the template refuses, and a block built regardless is invalid.
    let err = chain
        .make_bonded_block(&greedy, &payout)
        .unwrap_err()
        .to_string();
    assert!(err.contains("over its bond's cap"), "{err}");
    let ignoring = chain.block_ignoring_the_window(&greedy, &payout);
    let err = chain.apply(ignoring).unwrap_err().to_string();
    assert!(err.contains("over its bond's cap"), "{err}");
    assert!(err.contains(&format!("cap of {cap}")), "{err}");
    assert_eq!(chain.state.height, from, "nothing applied");

    // The other producer carries on, at full weight, up to exactly its cap.
    let mut at_cap = false;
    while chain.next_n(other.bond_id) <= cap {
        at_cap |= chain.next_n(other.bond_id) == cap;
        let creditable = chain.creditable();
        let block = chain.make_bonded_block(&other, &payout).unwrap();
        assert_eq!(apply(&mut chain, block), creditable, "n <= cap counts in full");
    }
    assert!(at_cap, "a block at n == cap was applied");
    assert_eq!(chain.next_n(other.bond_id), cap + 1);
    assert!(chain.make_bonded_block(&other, &payout).is_err());
    let ignoring = chain.block_ignoring_the_window(&other, &payout);
    let err = chain.apply(ignoring).unwrap_err().to_string();
    assert!(err.contains("over its bond's cap"), "n == cap + 1: {err}");

    // By now the window has moved past `greedy`'s run, and it can sign again.
    assert!(chain.next_n(greedy.bond_id) <= cap);
    let creditable = chain.creditable();
    let block = chain.make_bonded_block(&greedy, &payout).unwrap();
    assert_eq!(apply(&mut chain, block), creditable);
}

// ── From `bond::OVER_CAP_INVALID_FROM`: bonds in use, and a window that ages ──

impl TestChain {
    /// The cap the next block, stamped `timestamp`, is judged against,
    /// whoever signs it (`bond::next_signer_cap`).
    fn next_cap_at(&self, timestamp: u64) -> usize {
        crate::core::bond::next_signer_cap(
            &self.state.recent_signers,
            &self.state.bonds,
            self.state.height,
            timestamp,
        )
    }

    /// How many bonds are in use for the next block, stamped `timestamp`
    /// (`bond::next_bonds_in_use`).
    fn in_use_at(&self, timestamp: u64) -> usize {
        crate::core::bond::next_bonds_in_use(
            &self.state.recent_signers,
            &self.state.bonds,
            timestamp,
        )
    }

    /// Whether `id` may sign the next block, stamped `timestamp`.
    fn may_sign_at(&self, id: [u8; 32], timestamp: u64) -> bool {
        self.next_n_at(id, timestamp) <= self.next_cap_at(timestamp)
    }
}

/// The stall v1.4.0 had, through `apply_batch` on a real chain, as mainnet
/// stood before height 50,000: three eligible bonds, so a cap of
/// `ceil(16 / 3) = 6` of the 16-block window counting every eligible bond,
/// and only two of them mining, so they can sign 12 blocks of every 16.
///
/// - Below the activation height the cap counts the idle bond, the two
///   bonds' blocks past it are tapered slivers, and the window does not age:
///   a block stamped long after its bond's others is still over.
/// - From the height the cap is a share among the bonds in use, and the idle
///   bond's one block left the window long ago: the cap is 8, so the two
///   bonds cover the window between them and keep a block a minute, every
///   block valid, counted in full and paid in full. On the old cap each of
///   those blocks is over: v1.4.0 refused them all, and the aging alone
///   would have let them through only as older blocks aged.
/// - When the idle bond signs again it is back in use, and the cap falls back
///   with it.
#[test]
fn from_the_height_an_idle_bond_does_not_slow_the_chain() {
    use crate::core::bond::{
        signer_cap, sliver, CAP_WINDOW, CAP_WINDOW_SECS, OVER_CAP_INVALID_FROM,
    };
    let from = OVER_CAP_INVALID_FROM;
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let mut bonds = bonded_miners(
        &chain,
        &[
            (b"stall idle", locked_long()),
            (b"stall a", locked_long()),
            (b"stall b", locked_long()),
        ],
    );
    let (idle, a, b) = (bonds.remove(0), bonds.remove(0), bonds.remove(0));
    // Stamped in the past, so the test can let time pass without waiting.
    let mut t = now() - 100_000;
    let apply = |chain: &mut TestChain, batch: Batch| -> u128 {
        let before = chain.state.weight();
        chain.apply(batch).unwrap();
        chain.state.weight() - before
    };

    // Each bond registers in the block it signs; the idle one signs that one
    // block and, until the end, never another.
    for bond in [&idle, &a, &b] {
        t += 1;
        let block = chain.bonded_block_at(bond, &payout, t).unwrap();
        apply(&mut chain, block);
    }
    let all = signer_cap(&chain.state.bonds, t);
    assert_eq!(all, CAP_WINDOW.div_ceil(3));
    assert!(
        2 * all < CAP_WINDOW,
        "on the old cap the bonds in use cannot cover the window"
    );

    // Below the height `a` and `b` take turns a minute apart, each signing
    // half the window: over the old cap, so slivers.
    let take_turns = |chain: &mut TestChain, t: &mut u64, until: u64| {
        while chain.state.height < until {
            *t += 60;
            let bond = [&a, &b][chain.state.height as usize % 2];
            let block = chain.bonded_block_at(bond, &payout, *t).unwrap();
            chain.apply(block).unwrap();
        }
    };
    take_turns(&mut chain, &mut t, from - CAP_WINDOW as u64 - 8);
    assert_eq!(
        chain.next_cap_at(t + 60),
        all,
        "below the height, every eligible bond"
    );

    // Below the height the window does not age: `a`, stamped long after
    // every one of its blocks in the window, is still over its cap, and its
    // block a sliver.
    t += 2 * CAP_WINDOW_SECS;
    let (n, by_blocks) = chain.next_window_at(a.bond_id, t);
    assert!(n > all && n == by_blocks, "no aging below the height: {n}");
    let creditable = chain.creditable();
    let block = chain.bonded_block_at(&a, &payout, t).unwrap();
    assert_eq!(apply(&mut chain, block), sliver(creditable));
    take_turns(&mut chain, &mut t, from);
    assert_eq!(chain.state.height, from);

    // At the height only `a` and `b` are in use: the cap is half the window.
    assert_eq!(chain.in_use_at(t + 60), 2);
    let cap = chain.next_cap_at(t + 60);
    assert_eq!(cap, CAP_WINDOW / 2);

    // A block a minute, in turn, for three windows: each at its cap, valid,
    // in full and paid in full, though over the old cap counted any way.
    let start = chain.state.height;
    while chain.state.height < start + 3 * CAP_WINDOW as u64 {
        t += 60;
        let bond = [&a, &b][chain.state.height as usize % 2];
        let (n, by_blocks) = chain.next_window_at(bond.bond_id, t);
        assert!(n <= cap, "under the cap: {n}");
        assert!(n > all, "over the old cap, even aged: {n}");
        assert_eq!(n, by_blocks, "on schedule nothing in the window has aged");
        let (height, creditable) = (chain.state.height, chain.creditable());
        let block = chain.bonded_block_at(bond, &payout, t).unwrap();
        validate_block_contents(&block, height, true, block_reward(height), None)
            .expect("mints the whole scheduled reward");
        assert_eq!(apply(&mut chain, block), creditable, "counts in full");
    }

    // The idle bond signs again: its first block puts it back in use for the
    // blocks after it, and the cap is back to a third of the window. `a`,
    // with half the window, now has to wait, while the idle bond, with one
    // block of it, does not.
    t += 60;
    let block = chain.bonded_block_at(&idle, &payout, t).unwrap();
    apply(&mut chain, block);
    t += 60;
    assert_eq!(chain.in_use_at(t), 3);
    assert_eq!(chain.next_cap_at(t), all);
    assert!(!chain.may_sign_at(a.bond_id, t));
    let err = chain
        .bonded_block_at(&a, &payout, t)
        .unwrap_err()
        .to_string();
    assert!(err.contains("over its bond's cap"), "{err}");
    let block = chain.bonded_block_at(&idle, &payout, t).unwrap();
    apply(&mut chain, block);
}

/// What the aging is still needed for once idle bonds no longer count: a
/// bond that stops mining stays in use while its blocks are in the window,
/// and only new blocks can move a window counted in blocks. Three bonds take
/// turns up to the height, a cap of 6 each; then `c` stops, and within a few
/// blocks `a` and `b` are both at their caps with `c`'s blocks still in the
/// window. Counted in blocks alone no block could ever be valid again: not
/// `a`'s or `b`'s, and `c` is not mining.
///
/// - The aging frees the quota: the first block stamped `CAP_WINDOW_SECS`
///   after enough of a bond's signatures is valid, counts in full and mints
///   the whole reward; a second earlier it is not.
/// - The blocks that follow move the window past `c`'s; once its last has
///   left, the cap rises to 8 and `a` and `b` keep a block a minute between
///   them, every block in full, without waiting -- and, covering the whole
///   window between them, any faster pace too.
#[test]
fn a_bond_that_stops_mining_cannot_stall_the_chain() {
    use crate::core::bond::{CAP_WINDOW, CAP_WINDOW_SECS, OVER_CAP_INVALID_FROM};
    let from = OVER_CAP_INVALID_FROM;
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let mut bonds = bonded_miners(
        &chain,
        &[
            (b"stops a", locked_long()),
            (b"stops b", locked_long()),
            (b"stops c", locked_long()),
        ],
    );
    let (a, b, c) = (bonds.remove(0), bonds.remove(0), bonds.remove(0));
    let mut t = now() - 100_000;
    let apply = |chain: &mut TestChain, batch: Batch| -> u128 {
        let before = chain.state.weight();
        chain.apply(batch).unwrap();
        chain.state.weight() - before
    };
    // Whichever of `a` and `b` may sign first, stamped no earlier than
    // `after`, and when.
    let first_free = |chain: &TestChain, after: u64| {
        (after..after + 2 * CAP_WINDOW_SECS)
            .find_map(|at| {
                [&a, &b]
                    .into_iter()
                    .find(|bond| chain.may_sign_at(bond.bond_id, at))
                    .map(|bond| (at, bond))
            })
            .expect("time frees the quota")
    };

    // The three take turns a minute apart up to the height, each under its
    // cap and every block in full.
    for bond in [&a, &b, &c] {
        t += 1;
        let block = chain.bonded_block_at(bond, &payout, t).unwrap();
        apply(&mut chain, block);
    }
    while chain.state.height < from {
        t += 60;
        let bond = [&a, &b, &c][chain.state.height as usize % 3];
        let creditable = chain.creditable();
        let block = chain.bonded_block_at(bond, &payout, t).unwrap();
        assert_eq!(apply(&mut chain, block), creditable);
    }
    let cap = chain.next_cap_at(t + 1);
    assert_eq!((chain.in_use_at(t + 1), cap), (3, CAP_WINDOW.div_ceil(3)));

    // `c` stops. `a` and `b` sign a second apart until neither may.
    loop {
        t += 1;
        match chain
            .bonded_block_at(&a, &payout, t)
            .or_else(|_| chain.bonded_block_at(&b, &payout, t))
        {
            Ok(block) => {
                let creditable = chain.creditable();
                assert_eq!(apply(&mut chain, block), creditable);
            }
            Err(e) => {
                assert!(e.to_string().contains("over its bond's cap"), "{e}");
                break;
            }
        }
    }
    // Stuck counted in blocks: `c` is still in use, and both are over.
    assert_eq!(
        chain.in_use_at(t),
        3,
        "`c`'s blocks are still in the window"
    );
    assert_eq!(chain.next_cap_at(t), cap);
    for bond in [&a, &b] {
        let (n, by_blocks) = chain.next_window_at(bond.bond_id, t);
        assert!(n > cap && by_blocks > cap, "{n} / {by_blocks}");
    }

    // The aging frees the quota, within a day: the first such moment, the
    // block is valid while still over its cap counted in blocks.
    let stuck = t;
    let (first, bond) = first_free(&chain, stuck);
    assert!(first <= stuck + CAP_WINDOW_SECS, "at most a day's wait");
    let (n, by_blocks) = chain.next_window_at(bond.bond_id, first);
    assert_eq!(n, cap, "exactly at the cap");
    assert!(by_blocks > cap, "over it counted in blocks ({by_blocks})");

    // A second earlier: refused, by the template and by consensus.
    assert!(chain.bonded_block_at(bond, &payout, first - 1).is_err());
    let early = chain.block_ignoring_the_window_at(bond, &payout, Some(first - 1));
    let err = chain.apply(early).unwrap_err().to_string();
    assert!(err.contains("over its bond's cap"), "{err}");

    // At `first`: valid, counted in full, and paid the whole reward.
    let (height, creditable) = (chain.state.height, chain.creditable());
    let block = chain.bonded_block_at(bond, &payout, first).unwrap();
    validate_block_contents(&block, height, true, block_reward(height), None)
        .expect("mints the whole scheduled reward");
    assert_eq!(apply(&mut chain, block), creditable, "counts in full");
    t = first;

    // Each block as soon as one of them may sign: the window moves on past
    // `c`'s blocks, and once its last has left, the cap rises.
    while chain.in_use_at(t + 1) == 3 {
        let (at, bond) = first_free(&chain, t + 1);
        let creditable = chain.creditable();
        let block = chain.bonded_block_at(bond, &payout, at).unwrap();
        assert_eq!(apply(&mut chain, block), creditable, "counts in full");
        t = at;
        assert!(
            chain.state.height < from + 4 * CAP_WINDOW as u64,
            "`c` leaves use"
        );
    }
    assert_eq!(chain.in_use_at(t + 60), 2);
    let cap = chain.next_cap_at(t + 60);
    assert_eq!(cap, CAP_WINDOW / 2);

    // From here the two keep a block a minute for three windows, every
    // block in full and none of them waiting.
    let start = chain.state.height;
    while chain.state.height < start + 3 * CAP_WINDOW as u64 {
        t += 60;
        let creditable = chain.creditable();
        let block = chain
            .bonded_block_at(&a, &payout, t)
            .or_else(|_| chain.bonded_block_at(&b, &payout, t))
            .expect("one of the two may sign");
        assert_eq!(apply(&mut chain, block), creditable, "every block in full");
    }

    // Between them the two cover the whole window, so they keep up any pace
    // the work allows: the cap is a share of the window, not a rate, and the
    // aging only ever lets a signature leave early.
    for _ in 0..2 * CAP_WINDOW {
        t += 10;
        let block = chain
            .bonded_block_at(&a, &payout, t)
            .or_else(|_| chain.bonded_block_at(&b, &payout, t))
            .expect("ten-second blocks, every one valid");
        chain.apply(block).unwrap();
    }
}

// ── The per-bond GCRA escalator from `bond::ESCALATE_FROM` ───────────────────

/// A chain of `n` blocks one bond signs at `spacing` seconds apart, mined from
/// `from` on: the chain's height is moved there first, because the escalator is
/// a height rule and mining to a mainnet activation height is not an option.
/// `from = 1` is an ordinary chain; `from = ESCALATE_FROM` lands every block at
/// or after the fork, so the window fills exactly as it would there.
fn escalating_chain(from: u64, n: usize, spacing: u64) -> (TestChain, MinerBond, StealthAddress) {
    let mut chain = TestChain::new();
    let payout = TestWallet::new().address();
    let bond = bonded_miner(&chain, b"escalator", locked_long());
    chain.state.height = from;
    let start = now();
    for k in 0..n {
        let stamp = start + k as u64 * spacing;
        let batch = chain.bonded_block_at(&bond, &payout, stamp).unwrap();
        chain.apply(batch).unwrap();
    }
    (chain, bond, payout)
}

/// The heights of `chain.blocks` when its fixture mined from `from`: genesis,
/// then `from` onwards.
fn chain_heights(chain: &TestChain, from: u64) -> Vec<u64> {
    let mined = chain.blocks.len().saturating_sub(1) as u64;
    let mut heights = vec![0u64];
    heights.extend(from..from + mined);
    heights
}

/// Copy of `chain` with both header-derived windows rebuilt the way storage
/// and snapshots do: the escalator's from `(height, signer, timestamp)`, and
/// the signer window (which fixes `N`) from the same headers' signer and
/// timestamp.
fn restored(chain: &TestChain, from: u64) -> State {
    let mut state = chain.state.clone();
    crate::core::bond::rebuild_escalation_window(
        &mut state,
        chain
            .blocks
            .iter()
            .zip(chain_heights(chain, from))
            .map(|(b, h)| (h, b.miner.as_ref().map(|m| m.bond_id), b.timestamp)),
    );
    crate::core::bond::rebuild_signer_window(
        &mut state,
        chain
            .blocks
            .iter()
            .map(|b| (b.miner.as_ref().map(|m| m.bond_id), b.timestamp)),
    );
    state
}

/// The template the bond would build next at `height`, with the chain's height
/// moved there first (the escalator is a height rule, so a test can put the
/// chain at its activation height without mining every block between).
fn template_at(
    chain: &TestChain,
    height: u64,
    bond: &MinerBond,
    payout: &StealthAddress,
) -> (BlockTemplate, u64) {
    let mut state = chain.state.clone();
    state.height = height;
    let stamp = chain.timestamps.last().copied().unwrap() + 20;
    let (template, _) = build_template_bonded(
        &state,
        &chain.timestamps,
        &[],
        &[(*payout, 1u64)],
        [0u8; 32],
        Some(stamp),
        Some(bond),
    )
    .unwrap();
    (template, stamp)
}

/// The chain's state with its height moved to `height`, as `template_at` builds
/// its templates: the escalator is a height rule, so the block is judged there.
fn state_at(chain: &TestChain, height: u64) -> State {
    let mut state = chain.state.clone();
    state.height = height;
    state
}

/// A proof of work that beats `target` but *not* `harder`: a block a node on
/// the base target would take and an escalated one must refuse. Deterministic:
/// the first hash below `target` is uniform, so taking it would miss `harder`
/// only sometimes ([`grind`] alone makes a flaky test).
fn grind_between(
    hash: [u8; 32],
    height: u64,
    target: &[u8; 32],
    harder: &[u8; 32],
) -> Extension {
    let mut nonce = 0u64;
    loop {
        let ext = crate::core::extension::create_extension_at(height, hash, nonce);
        if &ext.final_hash < target && &ext.final_hash >= harder {
            return ext;
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// A proof of work meeting `target` for `hash`, with no regard for a harder one.
fn grind(hash: [u8; 32], height: u64, target: &[u8; 32]) -> Extension {
    let mut nonce = 0u64;
    loop {
        let ext = crate::core::extension::create_extension_at(height, hash, nonce);
        if &ext.final_hash < target {
            return ext;
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// From `ESCALATE_FROM` a block whose signer owes premium must beat the harder
/// target — and is still credited its whole base work, so `depth`, `cap_work`
/// and headers-first sync see exactly what they saw before.
#[test]
fn the_escalator_accepts_a_block_that_beats_its_premium() {
    use crate::core::bond::ESCALATE_FROM;
    let (chain, bond, payout) = escalating_chain(ESCALATE_FROM, 14, 20);
    let height = chain.state.height;
    // The fixture mined every block at or after the fork, so the window holds
    // exactly them — the length the validator's fail-closed check expects.
    assert_eq!(chain.state.escalation_window.len(), 14);
    let (template, _) = template_at(&chain, height, &bond, &payout);
    let escalation = crate::core::bond::escalation_inputs(
        &chain.state.bonds,
        &chain.state.recent_signers,
        &chain.timestamps,
        height,
    );
    let premium = crate::core::bond::escalated_premium(
        &chain.state.escalation_window,
        Some(bond.bond_id),
        &escalation,
        &chain.timestamps,
        template.batch.timestamp,
    );
    assert!(premium > 0, "the fixture owes no premium, so it proves nothing");
    assert!(
        crate::core::bond::escalated_target(&template.batch.target, premium) < template.batch.target,
        "the premium did not harden the target"
    );
    assert_eq!(
        template.pow_target,
        crate::core::bond::escalated_target(&template.batch.target, premium),
        "the template did not grind the target the escalator asks for"
    );
    // The invariant: the header still claims the base ASERT target.
    let base = chain.state.target;
    assert_eq!(template.batch.target, base);

    let work = super::state::calculate_work(&base);
    let mut state = chain.state.clone();
    let before = state.weight();
    let capped_before = state.capped;
    let batch = template.mine_blocking();
    if let Err(e) = apply_batch(&mut state, &batch, &chain.timestamps) {
        panic!("a valid escalated block was refused: {e:#}");
    }
    assert_eq!(
        state.weight() - before,
        work,
        "an escalated block must credit its whole base work"
    );
    assert_eq!(state.capped, capped_before, "work was withheld");
    assert_eq!(state.height, height + 1);
    assert_eq!(state.escalation_window.len(), 15, "the window did not grow by one");
    assert_eq!(
        state.escalation_window.back().copied(),
        Some((Some(bond.bond_id), escalation.cand_mtp)),
        "the accepted block did not join the escalator's window"
    );
}

/// The same block, ground to the base target only, is refused: the premium is
/// proof of work, not a claim.
#[test]
fn the_escalator_rejects_a_block_that_meets_only_the_base_target() {
    use crate::core::bond::ESCALATE_FROM;
    let (chain, bond, payout) = escalating_chain(ESCALATE_FROM, 14, 20);
    let height = chain.state.height;
    let (template, _) = template_at(&chain, height, &bond, &payout);
    let lazy = template.seal(grind_between(
        template.mining_hash,
        height,
        &template.batch.target,
        &template.pow_target,
    ));
    let err = apply_batch(&mut chain.state.clone(), &lazy, &chain.timestamps).unwrap_err();
    let text = format!("{err:#}");
    assert!(
        text.contains("escalated proof-of-work target"),
        "refused for the wrong reason: {text}"
    );
}

/// The check is on the header's own hash, so it runs whether or not a mining
/// hash was pre-verified: the path headers-first sync and the LACT+ submit
/// path take.
#[test]
fn a_preverified_hash_is_still_checked_against_the_escalated_target() {
    use crate::core::bond::ESCALATE_FROM;
    let (chain, bond, payout) = escalating_chain(ESCALATE_FROM, 14, 20);
    let height = chain.state.height;
    let (template, _) = template_at(&chain, height, &bond, &payout);
    let lazy = template.seal(grind_between(
        template.mining_hash,
        height,
        &template.batch.target,
        &template.pow_target,
    ));
    let state = chain.state.clone();
    // The block that beats its premium still applies when its header hash is
    // handed over already verified.
    crate::core::state::apply_batch_skip_pow(
        &mut state.clone(),
        &template.mine_blocking(),
        &chain.timestamps,
        template.mining_hash,
    )
    .expect("a valid escalated block was refused on the pre-verified path");
    let err = crate::core::state::apply_batch_skip_pow(
        &mut state.clone(),
        &lazy,
        &chain.timestamps,
        template.mining_hash,
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("escalated proof-of-work target"),
        "the pre-verified path skipped the escalator: {err:#}"
    );
}

/// Below `ESCALATE_FROM` nothing changes: the base target is the whole rule,
/// the per-bond cap is still the validity rule, and an over-cap block is still
/// invalid — the `OVER_CAP_INVALID_FROM` behaviour the fork keeps for the
/// 50,000..`ESCALATE_FROM` range.
#[test]
fn below_the_activation_height_the_base_target_is_still_the_rule() {
    use crate::core::bond::ESCALATE_FROM;
    // `bond.rs` asserts at compile time that the fork is above
    // `OVER_CAP_INVALID_FROM`, so this block is on the cap rules.
    let below = ESCALATE_FROM - 1;

    let (chain, bond, payout) = escalating_chain(1, 14, 20);
    assert!(chain.state.escalation_window.is_empty(), "no window below the fork");
    let (template, _) = template_at(&chain, below, &bond, &payout);
    assert_eq!(
        template.pow_target, template.batch.target,
        "the escalator hardened a block below its activation height"
    );
    let work = super::state::calculate_work(&chain.state.target);
    let mut state = state_at(&chain, below);
    let before = state.weight();
    let batch = template.seal(grind(template.mining_hash, below, &template.batch.target));
    if let Err(e) = apply_batch(&mut state, &batch, &chain.timestamps) {
        panic!("a valid block below the fork was refused: {e:#}");
    }
    assert_eq!(state.weight() - before, work);
    assert_eq!(state.height, below + 1);
}

/// A node restored from a snapshot folds the same window as one that applied
/// every block, so both compute the same escalated target bit for bit — across
/// the activation height, hovering signers and a shrinking bond set.
#[test]
fn a_restored_node_computes_the_same_escalated_target() {
    use crate::core::bond::{escalated_premium, escalated_target, ESCALATE_FROM};
    let (chain, bond, payout) = escalating_chain(ESCALATE_FROM, 20, 20);
    let height = chain.state.height;
    let live = chain.state.clone();
    let reborn = restored(&chain, ESCALATE_FROM);
    assert_eq!(reborn.escalation_window, live.escalation_window);
    assert_eq!(reborn.escalation_window.len(), 20, "the window is the fork's blocks");
    assert_eq!(
        reborn.recent_signers, live.recent_signers,
        "the rebuilt signer window differs from the live one"
    );

    // A "mass expiry": both nodes lose the same bonds, so `N` falls back to
    // its floor on both and the premium must still agree.
    let mut expired = live.clone();
    expired.bonds = Default::default();
    let mut expired_restored = reborn.clone();
    expired_restored.bonds = Default::default();

    for height in [height, height + 1, height + 2] {
        for state in [&live, &expired] {
            let mut a = state.clone();
            a.height = height;
            let mut b = if state.bonds.is_empty() {
                expired_restored.clone()
            } else {
                reborn.clone()
            };
            b.height = height;
            let stamp = chain.timestamps.last().copied().unwrap() + 20;
            let esc_a = crate::core::bond::escalation_inputs(
                &a.bonds,
                &a.recent_signers,
                &chain.timestamps,
                height,
            );
            let esc_b = crate::core::bond::escalation_inputs(
                &b.bonds,
                &b.recent_signers,
                &chain.timestamps,
                height,
            );
            assert_eq!(esc_a, esc_b);
            let p_a =
                escalated_premium(&a.escalation_window, Some(bond.bond_id), &esc_a, &chain.timestamps, stamp);
            let p_b =
                escalated_premium(&b.escalation_window, Some(bond.bond_id), &esc_b, &chain.timestamps, stamp);
            assert_eq!(p_a, p_b, "premium differs at height {height}");
            assert_eq!(
                escalated_target(&a.target, p_a),
                escalated_target(&b.target, p_b),
                "pow_target differs at height {height}"
            );
        }
    }
    // And the templates both nodes build next agree.
    let (live_t, _) = template_at(&chain, height, &bond, &payout);
    let mut restored_chain = chain;
    restored_chain.state = reborn;
    let (restored_t, _) = template_at(&restored_chain, height, &bond, &payout);
    assert_eq!(live_t.pow_target, restored_t.pow_target);
    assert_eq!(live_t.batch.target, restored_t.batch.target);
}

/// A bond in the set that nobody proves or mines with, banked directly the way
/// an idle-bond griefing set is: eligible for as long as `locked_long`.
fn bank_idle_bond(state: &mut State, seed: &[u8]) -> [u8; 32] {
    let id = hash(seed);
    state.bonds.insert(
        id,
        crate::core::bond::BondEntry {
            mining_key: hash(&[seed, b"key".as_slice()].concat()),
            value: crate::core::bond::MIN_MINING_BOND,
            bonded_until: locked_long(),
            proven_height: 1,
            proven_hash: [0u8; 32],
        },
    );
    id
}

/// `N` counts the bonds in use, not the bonds registered: an idle eligible set
/// — the shape of idle-bond griefing — leaves `N`, `I` and every active
/// bond's premium where they were, and its withdrawal moves nothing either.
#[test]
fn idle_eligible_bonds_do_not_move_n_or_push_a_miner_into_debt() {
    use crate::core::bond::{
        escalated_premium, escalation_inputs, bonds_in_use_window, ESCALATE_FROM,
    };
    // Every block on the schedule, mined below the fork so the escalator's
    // window is empty and the bond in use owes nothing at the fork's height.
    let (mut chain, bond, payout) = escalating_chain(1, 14, 60);
    chain.state.height = ESCALATE_FROM;
    let height = chain.state.height;
    assert!(
        chain.state.escalation_window.is_empty(),
        "the fixture is not below the fork"
    );
    let stamp = chain.timestamps.last().copied().unwrap() + 60;
    let build = |state: &State| {
        build_template_bonded(
            state,
            &chain.timestamps,
            &[],
            &[(payout, 1u64)],
            [0u8; 32],
            Some(stamp),
            Some(&bond),
        )
        .unwrap()
        .0
    };
    let before = build(&chain.state);
    let esc_before = escalation_inputs(
        &chain.state.bonds,
        &chain.state.recent_signers,
        &chain.timestamps,
        height,
    );
    assert_eq!(esc_before.n, 1, "the fixture has more than one bond in use");
    assert_eq!(
        before.pow_target, before.batch.target,
        "the schedule already owes premium, so the test proves nothing"
    );

    // Twenty idle bonds, eligible at the next block's floor: more than twenty
    // times the one bond that mines, and over half of the set.
    let mut state = chain.state.clone();
    for k in 0..20u8 {
        let seed: Vec<u8> = [b"idle".as_slice(), &[k][..]].concat();
        bank_idle_bond(&mut state, &seed);
    }
    let floor_ts = esc_before.cand_mtp + 1;
    assert_eq!(
        state
            .bonds
            .values()
            .filter(|e| e.eligible_at(floor_ts))
            .count(),
        21,
        "the idle bonds are not eligible, so the fixture proves nothing"
    );
    assert_eq!(
        bonds_in_use_window(&state.recent_signers, &state.bonds, floor_ts),
        1,
        "an idle bond counted as in use"
    );
    let esc = escalation_inputs(&state.bonds, &state.recent_signers, &chain.timestamps, height);
    assert_eq!(esc.n, 1, "the idle set inflated N");
    assert_eq!(
        esc.i_secs(),
        esc_before.i_secs(),
        "I moved with the registrations"
    );
    let with_idle = build(&state);
    assert_eq!(with_idle.pow_target, with_idle.batch.target);
    assert_eq!(
        escalated_premium(
            &state.escalation_window,
            Some(bond.bond_id),
            &esc,
            &chain.timestamps,
            stamp
        ),
        0,
        "the idle set pushed the one bond in use into debt"
    );

    // The withdrawal of the idle set — what a griefing set is for — moves
    // neither `N` nor the target: the bonds that mine never saw it.
    let mut withdrawn = state.clone();
    for k in 0..20u8 {
        let seed: Vec<u8> = [b"idle".as_slice(), &[k][..]].concat();
        withdrawn.bonds.remove(&hash(&seed));
    }
    let after = escalation_inputs(
        &withdrawn.bonds,
        &withdrawn.recent_signers,
        &chain.timestamps,
        height,
    );
    assert_eq!(after.n, 1, "withdrawing an idle set moved N");
    assert_eq!(
        build(&withdrawn).pow_target,
        with_idle.pow_target,
        "withdrawing an idle set hardened the next block"
    );
}

/// `in_use` is a count of blocks, not of time: a producer that waits — or
/// mines in private for a day — cannot flush other bonds out of `N` while
/// their blocks are still in the window. That is the wait-and-flush lever
/// [`crate::core::bond::bonds_in_use`] denies the cap, and `N` reads the same
/// window the same way.
#[test]
fn a_day_of_waiting_does_not_flush_the_bonds_in_use() {
    use crate::core::bond::{
        bonds_in_use_window, escalation_inputs, CAP_WINDOW_SECS, ESCALATE_FROM,
    };
    let (chain, _bond, _payout) = escalating_chain(ESCALATE_FROM, 14, 20);
    let height = chain.state.height;
    let last = chain.timestamps.last().copied().unwrap();
    // A parent more than a day after the window's newest signature, with no
    // block mined in between: nothing has left the window, so nothing leaves
    // `N`.
    let mut parents: Vec<u64> = chain.timestamps[chain.timestamps.len() - 11..].to_vec();
    for ts in parents.iter_mut() {
        *ts = ts.saturating_add(2 * CAP_WINDOW_SECS);
    }
    let esc = escalation_inputs(
        &chain.state.bonds,
        &chain.state.recent_signers,
        &parents,
        height,
    );
    assert!(
        esc.cand_mtp.saturating_sub(last) > CAP_WINDOW_SECS,
        "the fixture did not wait out the aging window"
    );
    assert_eq!(
        bonds_in_use_window(
            &chain.state.recent_signers,
            &chain.state.bonds,
            esc.cand_mtp + 1
        ),
        1,
        "wall-clock time alone flushed the bond out of in_use"
    );
    assert_eq!(esc.n, 1, "N moved with the clock");
    assert_eq!(
        chain.state.recent_signers.len(),
        15,
        "the fixture's window changed, so the test proves nothing"
    );
}

/// A bond leaves `N` when its last block leaves the window, and only then: one
/// full `CAP_WINDOW` of newer blocks after its last signature. With the window
/// empty, `N` floors at 1 and never reads 0.
#[test]
fn a_bond_leaves_n_only_as_its_last_block_leaves_the_window() {
    use crate::core::bond::{
        bonds_in_use_window, credit_in_window, escalation_inputs, CAP_WINDOW, I_MULT,
        ESCALATE_FROM,
    };
    let (chain, bond, _payout) = escalating_chain(ESCALATE_FROM, 2, 20);
    let mut state = chain.state.clone();
    let idle = bank_idle_bond(&mut state, b"idle bond with one block");
    // A full window: the idle bond's only signature is its oldest entry, and
    // the bond that mines signed every one after it.
    let base = chain.timestamps.last().copied().unwrap();
    state.recent_signers = Default::default();
    state.recent_times = Default::default();
    state.signer_counts = Default::default();
    state.recent_signers.push_back(Some(idle));
    state.recent_times.push_back(base);
    for k in 1..CAP_WINDOW as u64 {
        state.recent_signers.push_back(Some(bond.bond_id));
        state.recent_times.push_back(base + k * 20);
    }
    let at = base + CAP_WINDOW as u64 * 20;
    assert_eq!(
        bonds_in_use_window(&state.recent_signers, &state.bonds, at),
        2,
        "the bond whose one block is the window's oldest is not in use"
    );
    // One more block pushes that block out, and the bond with it.
    credit_in_window(
        &mut state.recent_signers,
        &mut state.recent_times,
        &mut state.signer_counts,
        &state.bonds,
        0,
        Some(bond.bond_id),
        0,
        at,
    );
    assert_eq!(state.recent_signers.len(), CAP_WINDOW);
    assert!(
        state.recent_signers.iter().all(|s| *s != Some(idle)),
        "the oldest signature is still in the window"
    );
    assert_eq!(
        bonds_in_use_window(&state.recent_signers, &state.bonds, at + 20),
        1,
        "a bond that stopped mining is still counted"
    );

    // An empty window: `N` is the floor, 1, and `I` is a single bond's.
    let empty: im::Vector<Option<[u8; 32]>> = Default::default();
    assert_eq!(bonds_in_use_window(&empty, &state.bonds, at), 0);
    let esc = escalation_inputs(&state.bonds, &empty, &chain.timestamps, ESCALATE_FROM);
    assert_eq!(esc.n, 1, "N did not floor at 1");
    assert_eq!(esc.i_secs(), I_MULT);
}

/// A bond that has never signed owes nothing: its first block is judged at
/// `p_fp = 0`, joins the signer window, and `N` counts it from the next block
/// on — the floor of `N = 1` never deadlocks a new producer.
#[test]
fn a_previously_idle_bond_mines_its_first_block_free_and_joins_n() {
    use crate::core::bond::{
        escalated_premium, escalation_inputs, BondEntry, MinerBond, ESCALATE_FROM,
    };
    use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar};
    let (chain, _bond, payout) = escalating_chain(ESCALATE_FROM, 14, 20);
    let height = chain.state.height;
    let mut state = chain.state.clone();
    // A second bond, registered and eligible, that has never signed a block.
    let secret = Scalar::from_bytes_mod_order(hash(b"fresh bond secret"));
    let fresh_id = hash(b"fresh bond id");
    state.bonds.insert(
        fresh_id,
        BondEntry {
            mining_key: RistrettoPoint::mul_base(&secret).compress().to_bytes(),
            value: crate::core::bond::MIN_MINING_BOND,
            bonded_until: locked_long(),
            proven_height: 1,
            proven_hash: [0u8; 32],
        },
    );
    let fresh = MinerBond {
        secret,
        bond_id: fresh_id,
        registration: None,
        midstate: None,
        co_bonds: Vec::new(),
    };
    let before = escalation_inputs(
        &state.bonds,
        &state.recent_signers,
        &chain.timestamps,
        height,
    );
    assert_eq!(
        before.n, 1,
        "the bond counts before it has signed anything"
    );

    let stamp = chain.timestamps.last().copied().unwrap() + 20;
    let (template, _) = build_template_bonded(
        &state,
        &chain.timestamps,
        &[],
        &[(payout, 1u64)],
        [0u8; 32],
        Some(stamp),
        Some(&fresh),
    )
    .unwrap();
    assert_eq!(
        template.batch.miner.as_ref().map(|m| m.bond_id),
        Some(fresh_id),
        "the template did not sign with the new bond"
    );
    assert_eq!(
        escalated_premium(
            &state.escalation_window,
            Some(fresh_id),
            &before,
            &chain.timestamps,
            stamp
        ),
        0,
        "a bond with no cadence owes premium"
    );
    assert_eq!(
        template.pow_target, template.batch.target,
        "a first block was judged harder than the base target"
    );

    let batch = template.mine_blocking();
    let mut next = state.clone();
    apply_batch(&mut next, &batch, &chain.timestamps).expect("a new bond's first block was refused");
    assert_eq!(
        next.recent_signers.back(),
        Some(&Some(fresh_id)),
        "the first block did not join the signer window"
    );
    let mut ts = chain.timestamps.clone();
    ts.push(batch.timestamp);
    let after = escalation_inputs(&next.bonds, &next.recent_signers, &ts, next.height);
    assert_eq!(after.n, 2, "the new bond did not enter N");
}

/// The built-in miner (`crate::miner::Miner`) grinds the template's
/// `pow_target`, not the base target its header claims: the block it finds
/// from a bond that owes premium is one `apply_batch` accepts, where a block
/// ground to `batch.target` is refused.
#[cfg(feature = "node")]
#[test]
fn the_built_in_miner_grinds_the_escalated_target() {
    use crate::core::bond::ESCALATE_FROM;
    let (chain, bond, payout) = escalating_chain(ESCALATE_FROM, 14, 20);
    let height = chain.state.height;
    let (template, _) = template_at(&chain, height, &bond, &payout);
    let (pow_target, base) = (template.pow_target, template.batch.target);
    assert!(
        pow_target < base,
        "the fixture owes no premium, so the test proves nothing"
    );
    assert_eq!(
        crate::miner::grind_target(&template),
        pow_target,
        "the miner would grind the target the header claims, not the one it must beat"
    );
    let (mut miner, mut rx) = crate::miner::Miner::new(1);
    miner.start(template);
    let mined = rx.blocking_recv().expect("the miner found no block");
    assert_eq!(mined.job, 1);
    assert!(
        mined.batch.extension.final_hash < pow_target,
        "the miner's block does not beat the escalated target"
    );
    let mut state = state_at(&chain, height);
    apply_batch(&mut state, &mined.batch, &chain.timestamps)
        .expect("the built-in miner's own block was refused");
}

/// The per-bond cap is still the rule right up to `ESCALATE_FROM - 1`, and
/// gone at `ESCALATE_FROM`: that is the switch the fork makes, and it is the
/// only thing about over-cap blocks that moves.
#[test]
fn the_per_bond_cap_is_the_rule_below_the_fork_and_not_above_it() {
    use crate::core::bond::ESCALATE_FROM;
    let (chain, bond, payout) = escalating_chain(1, 14, 20);

    // A bond far past its cap: with two bonds in use each may sign half the
    // window, and this one has signed all of it.
    let mut stuffed = chain.state.clone();
    let elsewhere = [0x5au8; 32];
    stuffed.bonds.insert(
        elsewhere,
        crate::core::bond::BondEntry {
            mining_key: bond.mining_key(),
            value: crate::core::bond::MIN_MINING_BOND,
            bonded_until: locked_long(),
            proven_height: 1,
            proven_hash: [0u8; 32],
        },
    );
    let base = chain.timestamps.last().copied().unwrap();
    stuffed.recent_signers = Default::default();
    stuffed.recent_times = Default::default();
    stuffed.signer_counts = Default::default();
    // One entry from the second bond (so both are "in use", halving the cap)
    // and the rest from ours. The window keeps `CAP_WINDOW` entries, so this
    // is the most a single bond can be over its share.
    for k in 0..24u64 {
        let id = if k == 20 { elsewhere } else { bond.bond_id };
        stuffed.recent_signers.push_back(Some(id));
        stuffed.recent_times.push_back(base + k * 20);
        let seen = stuffed.signer_counts.get(&id).copied().unwrap_or(0);
        stuffed.signer_counts.insert(id, seen + 1);
    }

    let below = ESCALATE_FROM - 1;
    let mut below_state = stuffed.clone();
    below_state.height = below;
    let stamp = base + TARGET_BLOCK_TIME;
    let refused = build_template_bonded(
        &below_state,
        &chain.timestamps,
        &[],
        &[(payout, 1u64)],
        [0u8; 32],
        Some(stamp),
        Some(&bond),
    );
    assert!(
        refused.is_err(),
        "an over-cap block was buildable at {below}, below the fork"
    );

    // At the fork the same bond, in the same window, builds: the premium is
    // paid in work instead.
    let (template, _) = template_at(&chain, ESCALATE_FROM, &bond, &payout);
    let mut above = stuffed;
    above.height = ESCALATE_FROM;
    let built = build_template_bonded(
        &above,
        &chain.timestamps,
        &[],
        &[(payout, 1u64)],
        [0u8; 32],
        Some(template.batch.timestamp),
        Some(&bond),
    );
    assert!(
        built.is_ok(),
        "the cap still blocked a block at the fork: {:?}",
        built.err().map(|e| format!("{e:#}"))
    );
}
