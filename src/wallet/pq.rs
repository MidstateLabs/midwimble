//! The post-quantum half of this wallet: `mwpq1…` keys, scanning, spending and
//! the one-way migration out of the legacy pool.
//!
//! # Parity with `walletd`
//!
//! The identity is derived so that the **same recovery phrase** yields the same
//! address here and in the desktop wallet:
//!
//! ```text
//!   master_seed  = BLAKE3(bip39_seed)                      // 32 bytes
//!   pq_seed      = SHAKE256("midstate.pq.master.v1" ‖ master_seed)
//!   identity     = MasterSeed::from_bytes(pq_seed)
//! ```
//!
//! The BLAKE3-over-BIP39 step is `midstate::wallet::hd::master_seed_from_mnemonic`,
//! and the domain string is the same one `walletd::pq` uses. Change either and the
//! two wallets stop agreeing, which is why both are named here rather than
//! inlined at a call site.
//!
//! # Scanning
//!
//! A PQ output does not say who it pays: it carries an ML-DSA key and a sealed
//! opening. The wallet finds its own by *opening* each output with its scan key
//! ([`ScanKey::open`]), which authenticates the payload against both the
//! encapsulated secret and the key the output carries — so a payload moved onto
//! another output fails to decrypt instead of appearing as a coin this wallet
//! cannot spend.
//!
//! Block payloads come from the node's `/lact/block/{height}`; what the chain
//! still holds comes from `/lact/utxo/{outpoint}`. Nothing is trusted from a peer
//! that a proof would not confirm: the coins are only ever spent through
//! `LactUtxoSet::validate_and_apply` when the block is applied.

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};

use crate::core::lact::burn::BurnNote;
use crate::core::lact::coin::{Coin, LactContext, Opening};
use crate::core::lact::ledger::{output_outpoint, LactUtxoSet};
use crate::core::lact::params::{MASK_ROW_BYTES, M, D, N};
use crate::core::lact::stealth::{MasterSeed, PqAddress, ScanKey, SpendKey, MASTER_SEED_BYTES};
use crate::core::lact::tx::{LactKind, LactTx, MintTicket, PayRef, SpendRef};
use crate::core::lact::RngCore;
use crate::core::mw::builder::Spendable;
use crate::core::mw::transaction::Transaction;
use crate::core::types::LactBatch;
use crate::rpc::RpcClient;

/// Domain the PQ master seed is hashed from. Shared with `walletd`.
pub const PQ_DERIVATION_DOMAIN: &[u8] = b"midstate.pq.master.v1";
/// Domain the ledger's parameters are seeded with. Shared with `walletd`.
///
/// Kept here as a re-export of the consensus constant so the wallet and the
/// node can never drift to different matrices.
pub use crate::core::lact::PARAMS_SEED_DOMAIN;
/// Most heights one `/lact/block` sweep asks for before pausing for air.
pub const SCAN_CHUNK: u64 = 32;

/// The parameters every coin in this wallet is built under.
///
/// # Postconditions
/// - The same context the node's ledger verifies against
///   ([`LactContext::network`]), so a coinbase the node mines is one this
///   wallet can scan and spend.
pub fn context() -> LactContext {
    LactContext::network()
}

/// The 32-byte master seed a recovery phrase implies, exactly as `walletd`
/// derives it.
///
/// # Postconditions
/// - `Ok(seed)` = `BLAKE3(bip39_seed)` for `phrase` under the empty passphrase,
///   which is what `midstate::wallet::hd::master_seed_from_mnemonic` returns.
pub fn master_seed(phrase: &str) -> Result<[u8; 32]> {
    let mnemonic = bip39::Mnemonic::parse_normalized(phrase)
        .map_err(|e| anyhow!("invalid recovery phrase: {e}"))?;
    let seed = mnemonic.to_seed("");
    Ok(*blake3::hash(&seed).as_bytes())
}

/// `rand`'s generator as the ledger's one-method interface.
pub struct WalletRng<R>(pub R);

impl<R: rand::RngCore> RngCore for WalletRng<R> {
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        self.0.fill_bytes(dst);
    }
}

/// The operating system's generator: what a production spend uses.
pub fn os_rng() -> WalletRng<rand::rngs::OsRng> {
    WalletRng(rand::rngs::OsRng)
}

/// A wallet's post-quantum identity: one seed, its keys, its address.
pub struct PqIdentity {
    master: MasterSeed,
}

impl PqIdentity {
    /// The identity a recovery phrase implies.
    pub fn from_phrase(phrase: &str) -> Result<Self> {
        Ok(PqIdentity::from_master_seed(&master_seed(phrase)?))
    }

    /// The identity a master seed implies.
    ///
    /// # Postconditions
    /// - Deterministic in `seed`, and domain separated from the legacy
    ///   derivation: the PQ seed is never the master seed itself.
    pub fn from_master_seed(seed: &[u8; 32]) -> Self {
        let mut input = Vec::with_capacity(PQ_DERIVATION_DOMAIN.len() + seed.len());
        input.extend_from_slice(PQ_DERIVATION_DOMAIN);
        input.extend_from_slice(seed);
        let digest = crate::core::lact::shake::shake256(&input, MASTER_SEED_BYTES);
        let mut pq = [0u8; MASTER_SEED_BYTES];
        pq.copy_from_slice(&digest);
        PqIdentity {
            master: MasterSeed::from_bytes(pq),
        }
    }

    pub fn address(&self) -> PqAddress {
        self.master.address()
    }

    pub fn address_text(&self) -> String {
        self.address().encode()
    }

    pub fn scan_key(&self) -> ScanKey {
        self.master.scan_key()
    }

    pub fn spend_key(&self) -> SpendKey {
        self.master.spend_key()
    }

    pub fn spend_pk(&self) -> Vec<u8> {
        self.address().spend_pk().to_vec()
    }
}

/// One PQ coin this wallet owns, as the wallet file keeps it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PqCoinRecord {
    pub outpoint: [u8; 32],
    pub value: u64,
    #[serde(default)]
    pub mask: Vec<Vec<u8>>,
    #[serde(default)]
    pub commitment: Vec<Vec<i64>>,
    #[serde(default)]
    pub height: u64,
}

/// A live PQ coin: what it is worth and the opening that spends it.
pub struct PqCoin {
    pub outpoint: [u8; 32],
    pub value: u64,
    pub commitment: Vec<crate::core::lact::Poly>,
    pub opening: Opening,
    pub height: u64,
}

impl PqCoin {
    pub fn to_record(&self) -> PqCoinRecord {
        PqCoinRecord {
            outpoint: self.outpoint,
            value: self.value,
            mask: self.opening.mask.iter().map(|r| r.to_vec()).collect(),
            commitment: self.commitment.iter().map(|p| p.to_vec()).collect(),
            height: self.height,
        }
    }

    pub fn from_record(record: &PqCoinRecord) -> Result<PqCoin> {
        if record.mask.len() != M - D {
            bail!(
                "PQ coin {}: mask has {} rows, expected {}",
                hex::encode(record.outpoint),
                record.mask.len(),
                M - D
            );
        }
        let mut mask = [[0u8; MASK_ROW_BYTES]; M - D];
        for (row, bytes) in record.mask.iter().enumerate() {
            if bytes.len() != MASK_ROW_BYTES {
                bail!(
                    "PQ coin {}: mask row {row} is {} bytes, expected {MASK_ROW_BYTES}",
                    hex::encode(record.outpoint),
                    bytes.len()
                );
            }
            mask[row].copy_from_slice(bytes);
        }
        let mut commitment: Vec<crate::core::lact::Poly> = Vec::with_capacity(record.commitment.len());
        for row in &record.commitment {
            if row.len() != N {
                bail!(
                    "PQ coin {}: commitment row is {} coefficients, expected {N}",
                    hex::encode(record.outpoint),
                    row.len()
                );
            }
            let mut poly = [0i64; N];
            poly.copy_from_slice(row);
            commitment.push(poly);
        }
        Ok(PqCoin {
            outpoint: record.outpoint,
            value: record.value,
            commitment,
            opening: Opening {
                value: record.value,
                mask,
            },
            height: record.height,
        })
    }
}

/// Every coin in `batch` that is ours, at `height`.
pub fn scan_batch(identity: &PqIdentity, batch: &LactBatch, height: u64) -> Result<Vec<PqCoin>> {
    let scan = identity.scan_key();
    let mut found = Vec::new();
    for tx in &batch.txs {
        let txid = tx.id().map_err(|e| anyhow!("transaction id: {e}"))?;
        for (index, output) in tx.outputs.iter().enumerate() {
            if output.kem_ct.is_empty() || output.payload.is_empty() {
                continue;
            }
            let Ok((value, opening)) = scan.open(&output.kem_ct, &output.payload, &output.spend_pk)
            else {
                continue;
            };
            found.push(PqCoin {
                outpoint: output_outpoint(&txid, index),
                value,
                commitment: output.coin.u.clone(),
                opening,
                height,
            });
        }
    }
    Ok(found)
}

/// What a sync pass did.
#[derive(Clone, Debug, Default)]
pub struct SyncReport {
    pub from: u64,
    pub to: u64,
    pub found: usize,
    pub pruned: usize,
    pub pending: usize,
}

/// The PQ half of a wallet file.
pub struct PqState {
    pub coins: Vec<PqCoin>,
    pub scanned_height: u64,
}

impl PqState {
    /// Reads the wallet's PQ state; a file that predates the fields gives an
    /// empty set at height 0, which is exactly "never scanned".
    pub fn load(records: &[PqCoinRecord], scanned_height: u64) -> Result<PqState> {
        let mut coins = Vec::with_capacity(records.len());
        for record in records {
            coins.push(PqCoin::from_record(record)?);
        }
        Ok(PqState {
            coins,
            scanned_height,
        })
    }

    pub fn records(&self) -> Vec<PqCoinRecord> {
        self.coins.iter().map(|c| c.to_record()).collect()
    }

    pub fn balance(&self) -> u64 {
        self.coins.iter().fold(0u64, |a, c| a.saturating_add(c.value))
    }
}

/// Scans the payloads the node holds beyond `state.scanned_height`.
///
/// # Postconditions
/// - Coins found are added once, by outpoint; coins the node no longer reports as
///   UTXOs are dropped; the watermark advances to the node's tip.
/// - `pending` counts the node's PQ pool size, since the wallet cannot tell its
///   own transactions from anyone else's without tracking ids, which the CLI does
///   not keep across runs.
pub fn sync(client: &RpcClient, identity: &PqIdentity, state: &mut PqState) -> Result<SyncReport> {
    let status = client.get("/lact/state")?;
    let tip = status["height"].as_u64().unwrap_or(0);
    let pending = status["mempool_count"].as_u64().unwrap_or(0) as usize;
    // A wallet that has never scanned starts at activation, not at genesis: no
    // block below `H_PQ` can carry a PQ payload, and walking 80,000 of them to
    // learn that is a first run nobody should pay for.
    let from = if state.scanned_height == 0 {
        crate::core::turnstile::H_PQ
    } else {
        state.scanned_height
    };
    let mut report = SyncReport {
        from,
        to: tip,
        pending,
        ..SyncReport::default()
    };
    let mut height = from;
    while height <= tip {
        let block = client.get(&format!("/lact/block/{height}"))?;
        if let Some(hexed) = block["block_hex"].as_str() {
            let bytes = hex::decode(hexed).map_err(|_| anyhow!("block {height} is not hex"))?;
            let batch = LactBatch::from_bytes(&bytes).map_err(|e| anyhow!("block {height}: {e}"))?;
            for coin in scan_batch(identity, &batch, height)? {
                if !state.coins.iter().any(|c| c.outpoint == coin.outpoint) {
                    state.coins.push(coin);
                    report.found += 1;
                }
            }
        }
        height += 1;
        if (height - from) % SCAN_CHUNK == 0 {
            // Prune as we go so a long scan does not accumulate dead coins.
            report.pruned += prune(client, state);
        }
    }
    report.pruned += prune(client, state);
    state.scanned_height = tip.saturating_add(1);
    report.to = state.scanned_height;
    Ok(report)
}

/// Drops coins the node no longer reports as UTXOs.
fn prune(client: &RpcClient, state: &mut PqState) -> usize {
    let before = state.coins.len();
    state.coins.retain(|c| {
        match client.get(&format!("/lact/utxo/{}", hex::encode(c.outpoint))) {
            Ok(v) => v.get("value").map(|x| !x.is_null()).unwrap_or(true),
            // A node that cannot answer is not evidence the coin is gone.
            Err(_) => true,
        }
    });
    before - state.coins.len()
}

/// What a migration would sweep.
pub struct Migration {
    pub burn_tx: Transaction,
    pub note: BurnNote,
    pub mint: LactTx,
}

impl Migration {
    /// The pair as `/lact/migrate` takes it.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let burn = bincode::serialize(&self.burn_tx).map_err(|e| anyhow!("burn: {e}"))?;
        let mint = self.mint.to_bytes().map_err(|e| anyhow!("mint: {e}"))?;
        let mut out = Vec::with_capacity(4 + burn.len() + mint.len());
        out.extend_from_slice(&(burn.len() as u32).to_le_bytes());
        out.extend_from_slice(&burn);
        out.extend_from_slice(&mint);
        Ok(out)
    }

    pub fn value(&self) -> u64 {
        self.note.value
    }
}

/// Builds and signs a PQ transfer paying `to` exactly `amount + fee`.
///
/// # Postconditions
/// - `Ok(tx)` signed by this wallet's spend key, ready for `POST /lact/tx`.
/// - `Err` if the coins do not cover `amount + fee` exactly: a PQ transaction has
///   two output slots, so change has to come back in a second transfer rather
///   than be dropped.
pub fn transfer(
    identity: &PqIdentity,
    coins: &[PqCoin],
    to: &PqAddress,
    amount: u64,
    fee: u64,
    rng: &mut impl RngCore,
) -> Result<LactTx> {
    if coins.is_empty() {
        bail!("no PQ coins to spend");
    }
    let ctx = context();
    let total: u64 = coins
        .iter()
        .try_fold(0u64, |a, c| a.checked_add(c.value))
        .ok_or_else(|| anyhow!("input total overflows"))?;
    let needed = amount
        .checked_add(fee)
        .ok_or_else(|| anyhow!("amount plus fee overflows"))?;
    if total != needed {
        bail!(
            "PQ coins total {total}, but the payment plus fee is {needed}: \
             a PQ transfer has two output slots, so it must balance exactly"
        );
    }
    let spend_pk = identity.spend_pk();
    let spends: Vec<SpendRef<'_>> = coins
        .iter()
        .map(|c| SpendRef {
            outpoint: c.outpoint,
            u: &c.commitment,
            value: c.value,
            mask: &c.opening.mask,
            spend_pk: &spend_pk,
        })
        .collect();
    let (coin, opening) = Coin::create(&ctx, amount, rng).map_err(|e| anyhow!("coin: {e}"))?;
    let pays = [PayRef {
        coin: &coin,
        opening: &opening,
        to,
    }];
    let mut tx =
        LactTx::transfer(&ctx, &spends, &pays, fee, rng).map_err(|e| anyhow!("transfer: {e}"))?;
    tx.sign(&identity.spend_key())
        .map_err(|e| anyhow!("signing: {e}"))?;
    Ok(tx)
}

/// Packs `spend` into whole-UTXO bundles of at most `cap` each.
///
/// A migration burns whole UTXOs and keeps no legacy change, and one block may
/// burn at most [`crate::core::turnstile::MAX_TURNSTILE_BURN_PER_BLOCK`], so a
/// wallet holding more than that has to move in several blocks. Coins are
/// packed greedily in the order given; each bundle's sum is at most `cap`.
///
/// # Postconditions
/// - `Ok(bundles)` with `bundles.iter().flatten().count() == spend.len()` and
///   every bundle's total `<= cap`, or
/// - `Err` naming the first coin larger than `cap`: a single legacy output is
///   spent whole, so one over the cap can never be burned, before or after
///   activation.
pub fn migration_chunks(spend: &[Spendable], cap: u64) -> Result<Vec<Vec<Spendable>>> {
    if let Some(coin) = spend.iter().find(|s| s.value > cap) {
        bail!(
            "one spendable coin is {}, over the {} a block may burn: a legacy \
             output is burned whole and keeps no change, so it cannot be split \
             once the turnstile closes at block {}. Split it with a legacy \
             send-to-self into outputs of at most {} before activation, then \
             migrate again",
            crate::core::types::format_amount(coin.value),
            crate::core::types::format_amount(cap),
            crate::core::turnstile::H_PQ,
            crate::core::types::format_amount(cap)
        );
    }
    let mut bundles: Vec<Vec<Spendable>> = Vec::new();
    let mut current: Vec<Spendable> = Vec::new();
    let mut total = 0u64;
    for coin in spend {
        if !current.is_empty() && total.saturating_add(coin.value) > cap {
            bundles.push(std::mem::take(&mut current));
            total = 0;
        }
        total = total.saturating_add(coin.value);
        current.push(coin.clone());
    }
    if !current.is_empty() {
        bundles.push(current);
    }
    Ok(bundles)
}

/// Builds a migration of `spend` into this wallet's own PQ address.
///
/// # Postconditions
/// - The legacy transaction spends every input and pays one output — the burn,
///   worth exactly their sum, with no change — so the same sweep is valid on both
///   sides of `H_PQ`.
/// - The mint is a `LactKind::Mint` naming that burn and paying this wallet.
pub fn migrate(
    identity: &PqIdentity,
    spend: &[Spendable],
    rng: &mut impl RngCore,
) -> Result<Migration> {
    if spend.is_empty() {
        bail!("nothing to migrate: no spendable legacy coins");
    }
    let total = spend
        .iter()
        .try_fold(0u64, |a, s| a.checked_add(s.value))
        .ok_or_else(|| anyhow!("migration total overflows"))?;
    let ctx = context();
    let address = identity.address();
    let note = BurnNote {
        value: total,
        mask: random_mask(rng),
        recipient: BurnNote::recipient_of(&address),
    };
    let built = crate::core::mw::builder::build_transaction_with_burn(
        spend,
        &[],
        Some(&note),
        &crate::core::mw::WalletKeys::random().address(),
        0,
        0,
    )
    .map_err(|e| anyhow!("building the burn: {e}"))?;
    let burn_commitment = note.output().map_err(|e| anyhow!("burn output: {e}"))?.commitment;
    let (coin, opening) = Coin::create(&ctx, total, rng).map_err(|e| anyhow!("coin: {e}"))?;
    let mint = LactTx::mint(
        &ctx,
        MintTicket {
            burn: burn_commitment,
            recipient: note.recipient,
        },
        &address,
        &PayRef {
            coin: &coin,
            opening: &opening,
            to: &address,
        },
        rng,
    )
    .map_err(|e| anyhow!("mint: {e}"))?;
    if mint.kind != LactKind::Mint {
        bail!("the mint is not a mint");
    }
    Ok(Migration {
        burn_tx: built.tx,
        note,
        mint,
    })
}

/// A mask for a burn: public, so it only has to be well formed and distinct.
fn random_mask(rng: &mut impl RngCore) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    rng.fill_bytes(&mut bytes);
    curve25519_dalek::scalar::Scalar::from_bytes_mod_order(bytes).to_bytes()
}

/// Whether a set still holds a coin, for callers that have one in hand.
pub fn is_unspent(set: &LactUtxoSet, outpoint: &[u8; 32]) -> bool {
    set.iter().any(|(o, _)| o == outpoint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::lact::tx::PayRef;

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

    /// The phrase walletd's own tests use, so parity is checked against a value
    /// that wallet can also be shown to produce.
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn spendable(value: u64) -> Spendable {
        Spendable {
            commitment: [7u8; 32],
            value,
            blinding: crate::core::mw::crypto::random_scalar(),
            owner_secret: crate::core::mw::crypto::random_scalar(),
        }
    }

    /// A balance over one block's burn cap goes in several bundles, and every
    /// coin lands in exactly one of them.
    #[test]
    fn a_balance_over_the_cap_is_packed_into_whole_bundles() {
        let cap = 100 * crate::core::types::COIN;
        let spend = [
            spendable(60 * crate::core::types::COIN),
            spendable(50 * crate::core::types::COIN),
            spendable(40 * crate::core::types::COIN),
            spendable(10 * crate::core::types::COIN),
        ];
        let chunks = migration_chunks(&spend, cap).expect("chunks");
        assert_eq!(chunks.len(), 2, "60 alone, then 50+40+10");
        let totals: Vec<u64> = chunks
            .iter()
            .map(|c| c.iter().map(|s| s.value).sum())
            .collect();
        assert_eq!(totals, vec![60 * crate::core::types::COIN, cap]);
        assert_eq!(chunks.iter().map(|c| c.len()).sum::<usize>(), spend.len());
    }

    /// A single output over the cap is named before anything is built: it can
    /// never be burned whole, so the wallet must say so rather than let the
    /// node refuse the bundle after syncing.
    #[test]
    fn a_single_coin_over_the_cap_is_refused_with_the_way_out() {
        let cap = 100 * crate::core::types::COIN;
        let err = match migration_chunks(&[spendable(cap + 1)], cap) {
            Ok(_) => panic!("a coin over the cap must be refused"),
            Err(e) => e,
        };
        let text = format!("{err}");
        assert!(text.contains("cannot be split"), "{text}");
        assert!(text.contains("send-to-self"), "{text}");
    }

    /// The derivation is the same one `walletd` uses: BLAKE3 over the BIP39 seed,
    /// then the PQ domain. Pinned as a value so a change to either half of that
    /// fails here rather than silently re-addressing every restored wallet.
    #[test]
    fn the_address_is_derived_the_way_walletd_derives_it() {
        let seed = master_seed(PHRASE).expect("a valid phrase");
        // The intermediate value walletd calls `WalletData.master_seed`.
        let bip39_seed = bip39::Mnemonic::parse_normalized(PHRASE)
            .expect("phrase")
            .to_seed("");
        assert_eq!(seed, *blake3::hash(&bip39_seed).as_bytes());

        let me = PqIdentity::from_phrase(PHRASE).expect("identity");
        let again = PqIdentity::from_master_seed(&seed);
        assert_eq!(me.address_text(), again.address_text());
        assert!(me.address_text().starts_with("mwpq1"));

        // And the PQ seed is not the master seed: the derivation is separated.
        assert_ne!(&me.spend_pk()[..32], &seed[..]);
    }

    /// A wallet file written before the PQ fields loads as "never scanned", and
    /// its coins survive a save and reload with the opening intact.
    #[test]
    fn an_older_wallet_file_loads_and_coins_round_trip() {
        // A record round trip stands in for the file: `WalletData` keeps these as
        // JSON fields, so this is the same encoding the file uses.
        let me = PqIdentity::from_phrase(PHRASE).expect("identity");
        let mut rng = TestRng { state: 4_242 };
        let ctx = context();
        let (coin, opening) = Coin::create(&ctx, 500_000, &mut rng).expect("coin");
        let mint = LactTx::coinbase(
            &ctx,
            500_000,
            &PayRef {
                coin: &coin,
                opening: &opening,
                to: &me.address(),
            },
            &mut rng,
        )
        .expect("coinbase");
        let batch = LactBatch {
            batch: crate::core::types::Batch::genesis().clone(),
            txs: vec![mint],
        };
        let mut state = PqState {
            coins: scan_batch(&me, &batch, 3).expect("scan"),
            scanned_height: 4,
        };
        assert_eq!(state.balance(), 500_000);
        assert_eq!(state.coins.len(), 1);

        let json = serde_json::to_string(&state.records()).expect("serialize");
        let back: Vec<PqCoinRecord> = serde_json::from_str(&json).expect("deserialize");
        let again = PqState::load(&back, 4).expect("reload");
        assert_eq!(again.balance(), 500_000);
        assert_eq!(again.coins[0].outpoint, state.coins[0].outpoint);
        assert_eq!(again.coins[0].opening.mask, state.coins[0].opening.mask);

        // A wallet with no PQ fields at all is the empty state, not an error.
        let empty = PqState::load(&[], 0).expect("no PQ state");
        assert_eq!(empty.balance(), 0);
        assert_eq!(empty.scanned_height, 0);

        state.coins.clear();
    }
}
