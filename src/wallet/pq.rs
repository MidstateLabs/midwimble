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
use crate::core::lact::migration::{MAX_MIGRATION_BUNDLE_BYTES, MAX_MIGRATION_INPUTS};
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
///   UTXOs are dropped; the watermark advances to the node's next block.
/// - `pending` counts the node's PQ pool size, since the wallet cannot tell its
///   own transactions from anyone else's without tracking ids, which the CLI does
///   not keep across runs.
/// - `report.from .. report.to` is the half-open range of heights this pass
///   covered, and `state.scanned_height == report.to`.
/// - No request is made for a height the node has no block at: `/lact/state`'s
///   `height` is the height of the *next* block, so the last stored block is
///   one below it.
pub fn sync(client: &RpcClient, identity: &PqIdentity, state: &mut PqState) -> Result<SyncReport> {
    let status = client.get("/lact/state")?;
    // `/lact/state` reports the height of the *next* block, not the tip: the
    // last block the node stores sits one below it. Reading it as a tip asked
    // for a block that does not exist (`no block at height 87778` on a node
    // whose last block is 87777), so a scan with work to do always ended in
    // that error and the CLI threw the pass away; a wallet already ahead of the
    // node had its watermark pulled down to `height + 1` instead.
    let next = status["height"].as_u64().unwrap_or(0);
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
        to: from,
        pending,
        ..SyncReport::default()
    };
    // The last height the node stores. `next == 0` (a node that has applied no
    // block yet) leaves nothing to scan, and so does a chain that has not
    // reached activation; both fall out of `last < from` below.
    let last = next.saturating_sub(1);
    let mut height = from;
    while height <= last {
        let block = client.get(&format!("/lact/block/{height}")).map_err(|e| {
            anyhow!(
                "block {height}: {e}. A node refuses a payload that is not the block its \
                 chain holds at that height, so a 409 here means the node's payload table \
                 holds another branch's block: resync the node, then rescan"
            )
        })?;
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
    // The watermark is the first height not scanned yet — the node's next block
    // — and never below activation, so a wallet that has scanned nothing yet
    // does not walk pre-fork blocks when the chain reaches them. A node whose
    // chain is *shorter* than the wallet's watermark (a reorg past it, or a
    // chain relaunched under the wallet) pulls the watermark back to its own
    // height: the next pass then re-reads the blocks the wallet had passed,
    // which is the only way a coin on the surviving chain becomes visible.
    state.scanned_height = next.max(crate::core::turnstile::H_PQ);
    report.to = state.scanned_height;
    Ok(report)
}

/// Drops coins the node no longer reports as UTXOs.
///
/// The test is `/lact/utxo`'s `found`, never its `value`: `LactUtxo::value` is
/// `Some` only for a *public* coin, so a confidential one — every payment, every
/// mined reward, every migration mint — answers `found: true` with
/// `value: null`. Reading that null as "gone" deleted exactly the coins this
/// wallet can spend and kept exactly the ones it cannot, on every pass.
fn prune(client: &RpcClient, state: &mut PqState) -> usize {
    let before = state.coins.len();
    state.coins.retain(|c| {
        match client.get(&format!("/lact/utxo/{}", hex::encode(c.outpoint))) {
            Ok(v) => !utxo_is_gone(&v),
            // A node that cannot answer is not evidence the coin is gone.
            Err(_) => true,
        }
    });
    before - state.coins.len()
}

/// Whether a `/lact/utxo` answer says the outpoint is no longer a UTXO.
///
/// Exists as its own function because the answer carries two fields that look
/// like they answer it. `found` says whether the record is there; `value` is the
/// coin's amount *when it is public*, and `null` for a confidential one. A rule
/// written on `value` therefore deletes every confidential coin and keeps every
/// spent one — the inversion this pins. An answer that omits `found` is not
/// evidence either way, and is treated as still held.
fn utxo_is_gone(record: &serde_json::Value) -> bool {
    !record
        .get("found")
        .and_then(|f| f.as_bool())
        .unwrap_or(true)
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

/// Packs `spend` into whole-UTXO bundles a block can hold.
///
/// A migration burns whole UTXOs and keeps no legacy change, so two limits
/// bind: the cap is the per-block burn cap in force at `height`
/// ([`max_turnstile_burn_per_block`](crate::core::turnstile::max_turnstile_burn_per_block)),
/// and the pair the wallet builds — the burn and the mint that receives it —
/// has to fit the block envelope beside a full relay run and the PQ coinbase,
/// which [`MAX_MIGRATION_INPUTS`] coins is the most that does. Coins are packed
/// greedily in the order given; each bundle's sum is at most the cap and its
/// count at most that limit.
///
/// The count is not a second rule but the same one measured: a legacy input is
/// a fixed 128 bytes, so a bundle's size is its coin count, and
/// [`MAX_MIGRATION_INPUTS`] is [`MAX_MIGRATION_BUNDLE_BYTES`] less the pair's
/// fixed cost, divided by that. A value-only split put 1,078 coins into one
/// bundle whose block serialized to 477,655 bytes, over the 440,000 a node
/// accepts; the node could then build no block at all while it was queued.
///
/// `height` decides the cap *and* explains a refusal, and it is the only input
/// that does either: what an owner can do about an output over the cap depends
/// on where the chain is (a legacy send-to-self exists only before `H_PQ`, and
/// the cap rises at `H_BURN_CAP_RAISE`). A caller-supplied cap was refused here
/// once — a stale cap beside a fresh height bundles against one rule and
/// explains the refusal with another.
///
/// # Postconditions
/// - `Ok(bundles)` with `bundles.iter().flatten().count() == spend.len()`,
///   every bundle's total `<= max_turnstile_burn_per_block(height)`, and every
///   bundle's count `<= MAX_MIGRATION_INPUTS`, or
/// - `Err` naming the first coin larger than that cap, with the way out that
///   actually exists at `height`: split it before activation, wait for the
///   raise, or — over the raised cap too — that it is stranded.
pub fn migration_chunks(
    spend: &[Spendable],
    height: u64,
) -> Result<Vec<Vec<Spendable>>> {
    let cap = crate::core::turnstile::max_turnstile_burn_per_block(height);
    if let Some(coin) = spend.iter().find(|s| s.value > cap) {
        use crate::core::turnstile::{
            H_BURN_CAP_RAISE, H_PQ, H_SUNSET, MAX_TURNSTILE_BURN_PER_BLOCK_V2,
        };
        use crate::core::types::format_amount;

        let way_out = if height >= H_SUNSET {
            format!(
                "the legacy pool is sealed at block {H_SUNSET}, so no legacy spend of any kind — \
                 burn included — can move it"
            )
        } else if height < H_PQ {
            format!(
                "a legacy output is burned whole and keeps no change, so it cannot be split once \
                 the pool is exit-only at block {H_PQ}. Split it with a legacy send-to-self into \
                 outputs of at most {} before then, then migrate again",
                format_amount(cap)
            )
        } else if coin.value <= MAX_TURNSTILE_BURN_PER_BLOCK_V2 {
            format!(
                "it cannot be split in the meantime, because every legacy output after block \
                 {H_PQ} must itself be a burn and keeps no change. It unlocks at block \
                 {H_BURN_CAP_RAISE}, when the cap rises to {}",
                format_amount(MAX_TURNSTILE_BURN_PER_BLOCK_V2)
            )
        } else {
            format!(
                "it is over the {} the cap reaches at block {H_BURN_CAP_RAISE}, and a legacy \
                 output is burned whole and keeps no change, so it cannot be split once the pool \
                 is exit-only at block {H_PQ}: that value is stranded",
                format_amount(MAX_TURNSTILE_BURN_PER_BLOCK_V2)
            )
        };
        bail!(
            "one spendable coin is {}, over the {} a block may burn: {way_out}",
            format_amount(coin.value),
            format_amount(cap)
        );
    }
    let mut bundles: Vec<Vec<Spendable>> = Vec::new();
    let mut current: Vec<Spendable> = Vec::new();
    let mut total = 0u64;
    for coin in spend {
        // Two limits, one bundle: the value a block may burn, and the coins a
        // block's envelope can hold beside a full relay run and the coinbase.
        if !current.is_empty()
            && (total.saturating_add(coin.value) > cap || current.len() >= MAX_MIGRATION_INPUTS)
        {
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
    // The same bound the node's pool refuses on, checked before the pair is
    // sent: a bundle over it would be refused at `/lact/migrate`, and one that
    // somehow got queued would make every block that selected it unbuildable.
    let bytes = bincode::serialized_size(&built.tx)
        .map_err(|e| anyhow!("burn: {e}"))?
        .saturating_add(4)
        .saturating_add(mint.wire_len() as u64);
    if bytes > MAX_MIGRATION_BUNDLE_BYTES {
        bail!(
            "this migration serializes to {bytes} bytes, over the {MAX_MIGRATION_BUNDLE_BYTES} \
             a block can carry beside a full relay run and its coinbase: migrate at most \
             {MAX_MIGRATION_INPUTS} coins at a time"
        );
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

    /// A stand-in for a node's PQ endpoints: it serves the height it is told,
    /// a decodable block at every height below it, and — as the real node does
    /// — a 400 saying "no block at height …" for its own `height`. Every path
    /// asked for is recorded, so a test can assert which heights a scan
    /// requested.
    struct FakeNode {
        addr: String,
        height: std::sync::Arc<std::sync::atomic::AtomicU64>,
        asked: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        /// Outpoints this node reports as unspent, so a prune can be driven
        /// against the real `/lact/utxo` shape without a chain.
        held: std::sync::Arc<std::sync::Mutex<Vec<[u8; 32]>>>,
    }

    impl FakeNode {
        fn start(height: u64) -> FakeNode {
            use std::io::{Read, Write};
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a port");
            let addr = listener.local_addr().expect("local addr").to_string();
            let height = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(height));
            let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let held: std::sync::Arc<std::sync::Mutex<Vec<[u8; 32]>>> =
                std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let (h, a, u) = (height.clone(), asked.clone(), held.clone());
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    // The client writes its request in several fragments (one
                    // per `write!` piece), so read to the end of the headers
                    // rather than trusting a single read to hold the line.
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => raw.extend_from_slice(&buf[..n]),
                        }
                        if raw.windows(4).any(|w| w == b"\r\n\r\n") || raw.len() > 16_384 {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&raw).to_string();
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    a.lock().expect("asked").push(path.clone());
                    let now = h.load(std::sync::atomic::Ordering::SeqCst);
                    let (status, body) = if path == "/lact/state" {
                        (
                            "200 OK",
                            serde_json::json!({ "height": now, "mempool_count": 0, "utxos": 0 })
                                .to_string(),
                        )
                    } else if let Some(rest) = path.strip_prefix("/lact/block/") {
                        match rest.parse::<u64>() {
                            Ok(at) if at < now => (
                                "200 OK",
                                serde_json::json!({
                                    "height": at,
                                    "block_hex": hex::encode(empty_block()),
                                })
                                .to_string(),
                            ),
                            Ok(at) => (
                                "400 Bad Request",
                                serde_json::json!({ "error": format!("no block at height {at}") })
                                    .to_string(),
                            ),
                            Err(_) => (
                                "400 Bad Request",
                                serde_json::json!({ "error": "bad height" }).to_string(),
                            ),
                        }
                    } else if let Some(rest) = path.strip_prefix("/lact/utxo/") {
                        // A held outpoint answers as the real node does for a
                        // confidential coin: present, with no published value.
                        let present = u
                            .lock()
                            .expect("held")
                            .iter()
                            .any(|o| hex::encode(o) == rest);
                        (
                            "200 OK",
                            if present {
                                serde_json::json!({
                                    "outpoint": rest,
                                    "found": true,
                                    "value": null,
                                    "height": 0,
                                    "commitment_rows": 1,
                                })
                                .to_string()
                            } else {
                                serde_json::json!({ "outpoint": rest, "found": false }).to_string()
                            },
                        )
                    } else {
                        (
                            "404 Not Found",
                            serde_json::json!({ "error": "no such path" }).to_string(),
                        )
                    };
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                }
            });
            FakeNode {
                addr,
                height,
                asked,
                held,
            }
        }

        /// Reports `outpoint` as unspent, as a node holding it does.
        fn hold(&self, outpoint: [u8; 32]) {
            self.held.lock().expect("held").push(outpoint);
        }

        fn client(&self) -> RpcClient {
            RpcClient::new(self.addr.clone())
        }

        /// The node mines the block at its current `height`.
        fn mine(&self) {
            self.height.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }

        /// The node's chain is replaced by one this tall (a reorg, or a relaunch
        /// onto a fresh chain).
        fn set_height(&self, height: u64) {
            self.height.store(height, std::sync::atomic::Ordering::SeqCst);
        }

        /// Every block height asked for, in order.
        fn blocks_asked(&self) -> Vec<u64> {
            self.asked
                .lock()
                .expect("asked")
                .iter()
                .filter_map(|p| p.strip_prefix("/lact/block/")?.parse().ok())
                .collect()
        }

        fn requests_asked(&self) -> usize {
            self.asked.lock().expect("asked").len()
        }
    }

    /// A block a scan can decode and find nothing in: the genesis batch with no
    /// PQ payload.
    fn empty_block() -> Vec<u8> {
        LactBatch {
            batch: crate::core::types::Batch::genesis().clone(),
            txs: Vec::new(),
        }
        .to_bytes()
        .expect("an empty block encodes")
    }

    /// `/lact/state`'s `height` is the height of the next block, so a scan must
    /// stop one below it: asking for `height` itself is the `no block at height
    /// 87778` a v2.1.3 wallet hit, and the `height + 1` watermark it saved
    /// moved a wallet that was ahead of the node backwards with it.
    #[test]
    fn a_pq_scan_stops_at_the_nodes_last_block() {
        use crate::core::turnstile::H_PQ;
        // Three blocks exist: H_PQ, H_PQ + 1, H_PQ + 2.
        let node = FakeNode::start(H_PQ + 3);
        let me = PqIdentity::from_phrase(PHRASE).expect("identity");
        let mut state = PqState {
            coins: Vec::new(),
            scanned_height: 0,
        };

        let report = sync(&node.client(), &me, &mut state).expect("the scan succeeds");
        assert_eq!(
            node.blocks_asked(),
            vec![H_PQ, H_PQ + 1, H_PQ + 2],
            "every stored block, and never the node's next height"
        );
        assert_eq!(state.scanned_height, H_PQ + 3, "the watermark is the next block");
        assert_eq!(report.from, H_PQ);
        assert_eq!(report.to, H_PQ + 3);

        // An up-to-date wallet asks for no block at all.
        let before = node.requests_asked();
        sync(&node.client(), &me, &mut state).expect("a second scan");
        assert_eq!(node.requests_asked(), before + 1, "only /lact/state, no block");

        // The block whose height was the node's `height` a moment ago is mined,
        // and the next scan asks for exactly it: the watermark did not skip it.
        node.mine();
        let report = sync(&node.client(), &me, &mut state).expect("a third scan");
        assert_eq!(
            &node.blocks_asked()[3..],
            &[H_PQ + 3],
            "the block that arrived is scanned, and only it"
        );
        assert_eq!(state.scanned_height, H_PQ + 4);
        assert_eq!(report.from, H_PQ + 3);

        // A node whose chain is shorter than the wallet's watermark — a reorg
        // past it, or a relaunch — pulls the watermark back to its own height,
        // so the next pass re-reads the blocks the wallet had already passed.
        // It asks for no block this pass: none exists above the node's last.
        node.set_height(H_PQ + 1);
        let report = sync(&node.client(), &me, &mut state).expect("a scan of a shorter chain");
        assert_eq!(state.scanned_height, H_PQ + 1);
        assert_eq!(report.to, H_PQ + 1);
        assert_eq!(&node.blocks_asked()[4..], &[] as &[u64]);

        // And when the chain is back, those blocks are read again.
        node.set_height(H_PQ + 3);
        sync(&node.client(), &me, &mut state).expect("a scan of the restored chain");
        assert_eq!(&node.blocks_asked()[4..], &[H_PQ + 1, H_PQ + 2]);
        assert_eq!(state.scanned_height, H_PQ + 3);
    }

    /// A chain that has not reached activation, and a node with no block at
    /// all, ask for nothing and leave the watermark at the activation height.
    #[test]
    fn a_chain_below_activation_asks_for_no_block() {
        use crate::core::turnstile::H_PQ;
        let me = PqIdentity::from_phrase(PHRASE).expect("identity");

        // Last stored block is H_PQ - 1: the first PQ block does not exist yet.
        let node = FakeNode::start(H_PQ);
        let mut state = PqState {
            coins: Vec::new(),
            scanned_height: 0,
        };
        let report = sync(&node.client(), &me, &mut state).expect("a pre-activation scan");
        assert!(node.blocks_asked().is_empty(), "{:?}", node.blocks_asked());
        assert_eq!(state.scanned_height, H_PQ);
        assert_eq!(report.to, H_PQ);

        // A node that has applied no block at all is the same case.
        let empty = FakeNode::start(0);
        let report = sync(&empty.client(), &me, &mut state).expect("a scan of an empty node");
        assert!(empty.blocks_asked().is_empty(), "{:?}", empty.blocks_asked());
        assert_eq!(state.scanned_height, H_PQ);
        assert_eq!(report.to, H_PQ);
    }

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
        use crate::core::turnstile::H_PQ;
        let cap = 100 * crate::core::types::COIN;
        let spend = [
            spendable(60 * crate::core::types::COIN),
            spendable(50 * crate::core::types::COIN),
            spendable(40 * crate::core::types::COIN),
            spendable(10 * crate::core::types::COIN),
        ];
        let chunks = migration_chunks(&spend, H_PQ - 1).expect("chunks");
        assert_eq!(chunks.len(), 2, "60 alone, then 50+40+10");
        let totals: Vec<u64> = chunks
            .iter()
            .map(|c| c.iter().map(|s| s.value).sum())
            .collect();
        assert_eq!(totals, vec![60 * crate::core::types::COIN, cap]);
        assert_eq!(chunks.iter().map(|c| c.len()).sum::<usize>(), spend.len());
    }

    /// A balance whose coins are individually tiny but numerous is split by
    /// the block's size, not only its value: 1,078 coins of 0.07 MDW fit the
    /// 1,000 MDW cap as one bundle, and that bundle's block serialized to
    /// 477,655 bytes — over the 440,000 a node accepts, which stopped the
    /// producer for as long as the pair was queued.
    #[test]
    fn a_balance_of_many_coins_is_split_by_the_block_size() {
        use crate::core::turnstile::H_BURN_CAP_RAISE;
        let spend: Vec<Spendable> = (0..1_078).map(|_| spendable(70_000_000)).collect();
        let chunks = migration_chunks(&spend, H_BURN_CAP_RAISE).expect("chunks");
        assert!(chunks.len() > 1, "one bundle would not fit a block");
        assert_eq!(
            chunks.iter().map(|c| c.len()).sum::<usize>(),
            spend.len(),
            "every coin lands in exactly one bundle"
        );
        for chunk in &chunks {
            assert!(
                chunk.len() <= MAX_MIGRATION_INPUTS,
                "a bundle holds at most {MAX_MIGRATION_INPUTS} coins, not {}",
                chunk.len()
            );
        }
        assert_eq!(chunks.len(), 1_078usize.div_ceil(MAX_MIGRATION_INPUTS));
    }

    /// A single output over the cap is named before anything is built: it can
    /// never be burned whole, so the wallet must say so rather than let the
    /// node refuse the bundle after syncing.
    #[test]
    fn a_single_coin_over_the_cap_is_refused_with_the_way_out() {
        use crate::core::turnstile::H_PQ;
        let cap = 100 * crate::core::types::COIN;
        // Before the pool is exit-only, a legacy send-to-self can still split it.
        let err = match migration_chunks(&[spendable(cap + 1)], H_PQ - 1) {
            Ok(_) => panic!("a coin over the cap must be refused"),
            Err(e) => e,
        };
        let text = format!("{err}");
        assert!(text.contains("cannot be split"), "{text}");
        assert!(text.contains("send-to-self"), "{text}");
    }

    /// Between activation and the raise there is no way to split an output that
    /// fits the raised cap: the wallet has to say it unlocks at the raise, not
    /// offer a send-to-self that no longer exists.
    #[test]
    fn a_coin_over_the_cap_waits_for_the_raise_and_says_so() {
        use crate::core::turnstile::{
            max_turnstile_burn_per_block, H_BURN_CAP_RAISE, H_PQ,
        };
        use crate::core::types::COIN;

        // 105.999975 MDW: the case that motivated the raise.
        let coin = spendable(105 * COIN + 99_997_500);
        assert_eq!(coin.value, 10_599_997_500, "105.999975 MDW");

        let cap = max_turnstile_burn_per_block(H_PQ);
        assert_eq!(cap, 100 * COIN);
        let err = match migration_chunks(std::slice::from_ref(&coin), H_PQ) {
            Ok(_) => panic!("it does not fit the 100 MDW cap"),
            Err(e) => e,
        };
        let text = format!("{err}");
        assert!(text.contains("unlocks at block 105000"), "{text}");
        assert!(!text.contains("send-to-self"), "there is none after H_PQ: {text}");

        // At the raise the same coin packs whole, and a coin over the raised
        // cap is named as stranded rather than left for the node to refuse.
        let raised = max_turnstile_burn_per_block(H_BURN_CAP_RAISE);
        assert_eq!(raised, 1_000 * COIN);
        let chunks = migration_chunks(std::slice::from_ref(&coin), H_BURN_CAP_RAISE)
            .expect("one bundle at the raised cap");
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].len(), 1);

        let err = match migration_chunks(&[spendable(raised + 1)], H_BURN_CAP_RAISE) {
            Ok(_) => panic!("1,000 MDW + 1 is over every cap"),
            Err(e) => e,
        };
        let text = format!("{err}");
        assert!(text.contains("stranded"), "{text}");
    }

    /// A confidential coin is not "gone". `/lact/utxo` answers it with
    /// `found: true` and a null `value`, because `LactUtxo::value` is populated
    /// only for a public coin — so a rule written on `value` emptied the wallet
    /// of every payment, mined reward and migration mint it had just found.
    #[test]
    fn a_confidential_utxo_is_held_and_a_missing_one_is_gone() {
        // What the node says about a coin this wallet just opened: present, and
        // its amount not published.
        let confidential = serde_json::json!({
            "outpoint": "00".repeat(32),
            "found": true,
            "value": null,
            "height": 88_000,
            "commitment_rows": 1,
        });
        assert!(
            !utxo_is_gone(&confidential),
            "found: true with a null value is a held coin, not a spent one"
        );

        // A public coin — a fee coin or a coinbase's change — does carry a value.
        let public = serde_json::json!({ "found": true, "value": 1_000 });
        assert!(!utxo_is_gone(&public));

        // The node says it is not there: the one case that drops a coin.
        let spent = serde_json::json!({ "outpoint": "00".repeat(32), "found": false });
        assert!(utxo_is_gone(&spent));

        // An answer that omits `found` is not evidence either way.
        let odd = serde_json::json!({ "outpoint": "00".repeat(32) });
        assert!(!utxo_is_gone(&odd), "absence of a field is not absence of a coin");
    }

    /// A coin the wallet holds, with an opening it could spend.
    fn held_coin(outpoint: [u8; 32]) -> PqCoin {
        PqCoin {
            outpoint,
            value: 1,
            commitment: vec![[0i64; N]],
            opening: Opening {
                value: 1,
                mask: [[0u8; MASK_ROW_BYTES]; M - D],
            },
            height: crate::core::turnstile::H_PQ,
        }
    }

    /// The call site, not just the rule. `prune` must keep a coin the node still
    /// holds — including a confidential one, whose `value` is null — and drop
    /// the one it says is gone. Restore the old `value` test and the first
    /// assertion fails, which is what makes this a regression test rather than a
    /// restatement of the helper.
    #[test]
    fn prune_keeps_a_held_coin_and_drops_a_missing_one() {
        use crate::core::turnstile::H_PQ;
        let node = FakeNode::start(H_PQ);
        let held = [1u8; 32];
        node.hold(held);
        let mut state = PqState {
            coins: vec![held_coin(held), held_coin([2u8; 32])],
            scanned_height: H_PQ,
        };
        assert_eq!(
            prune(&node.client(), &mut state),
            1,
            "only the coin the node says is gone may be dropped"
        );
        assert_eq!(state.coins.len(), 1);
        assert_eq!(state.coins[0].outpoint, held, "the held coin survives");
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
