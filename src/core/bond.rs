//! Bonded proof of work: recognising a midstate mining bond
//! (`docs/BONDED_POW.md`).
//!
//! A bond is an ordinary midstate coin locked by a P2SH script that commits
//! to a midwimble mining key and an unlock height. Midstate needs no consensus
//! change to hold one — its script VM already has the timelock and signature
//! opcodes — and never learns what the coin is for. Midwimble recognises a
//! bond by the exact script template below and proves that it exists with an
//! SMT inclusion proof against a midstate header.
//!
//! A registered bond authorises the blocks its key signs
//! (`check_miner_authorization`); from `BONDED_MINING_FROM` a block must be
//! signed whenever a registered bond could sign it, and an unsigned block
//! counts for only a sliver of its work (`credit_in_window`). Fork choice
//! caps how much work any one bond's blocks add (`credit_work`), so a
//! producer's capacity scales with the bonds behind it, co-bonds included.
//! Fork choice also caps the work any one block adds, at a quarter above the
//! lowest block of the week before (`cap_work`), so hashrate alone cannot
//! stand in for bonds.
//!
//! The header a bond is proven against must be on the midstate relay's chain
//! (`core/relay.rs`): consensus's own view of midstate, fed by blocks. A bond
//! whose header a heavier midstate branch replaces is revoked.
//!
//! A network may open with an early phase ([`EARLY_BONDS_UNTIL`]): blocks
//! stamped before it accept a smaller bond with a shorter lock, so it can
//! start as a testnet anyone can mine and become mainnet in place. From then
//! on only bonds meeting the full minimums count.
//!
//! A month after that ([`BOND_RETARGET_FROM`]) what a *new* bond must lock
//! starts following midwimble's own difficulty: one doubling of the bond per
//! [`WORK_DOUBLINGS_PER_BOND_DOUBLING`] doublings of work since genesis, up
//! to [`MAX_MINING_BOND`] ([`registration_min_bond`]). The retarget is a
//! gate on registration only — [`eligible`] keeps asking every bond the
//! launch minimum and nothing more — so a bond already locked is never
//! stranded by it, and the stock reprices as locks run out rather than all
//! at once.

use super::anchor::HeaderLink;
use super::auxpow::midstate_coin_id;
use super::mmr::{verify_utxo_proof, UtxoAccumulator, UtxoProof};
use super::mw::crypto::{schnorr_sign, schnorr_verify, SchnorrSig};
use super::relay::{window_left, MidstateHeaders, Relay};
use super::state::calculate_work;
use super::types::{
    compute_header_hash, fold_unsigned, hash, hash_concat, hash_domain, Batch, BatchHeader,
    NETWORK_MAGIC,
};
use anyhow::{anyhow, bail, Result};
use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar};
use primitive_types::U256;
use serde::{Deserialize, Serialize};

/// Midstate opcodes the template uses (midstate `src/core/script.rs`).
const OP_PUSH_DATA: u8 = 0x01;
const OP_DROP: u8 = 0x10;
const OP_CHECKSIGVERIFY: u8 = 0x32;
const OP_CHECKTIMEVERIFY: u8 = 0x33;

/// Midstate heights at which its UTXO hashing and state-root preimage changed.
const MIDSTATE_V2_ACTIVATION_HEIGHT: u64 = 100_000;
const MIDSTATE_V4_ACTIVATION_HEIGHT: u64 = 163_675;

/// Smallest bond that grants eligibility once the early phase is over, in
/// midstate base units: 2^37 (128 gMDS) on mainnet. A launch parameter, so a
/// testnet can set it low enough that testers risk nothing
/// (`types::LAUNCH_MIN_MINING_BOND`). What a block needs is
/// [`min_mining_bond`] at its timestamp.
pub const MIN_MINING_BOND: u64 = super::types::LAUNCH_MIN_MINING_BOND;

/// How many midstate blocks a bond must stay locked beyond the height it is
/// judged at (30 days on mainnet), once the early phase is over. This *is*
/// the unbonding delay: a bond stops counting this long before its owner can
/// spend it, so neither chain has to track an unbonding state. Also a launch
/// parameter, so a testnet's bonds free up in a day or two. What a block
/// needs is [`min_remaining_bond_lock`] at its timestamp.
pub const MIN_REMAINING_BOND_LOCK: u64 = super::types::LAUNCH_MIN_REMAINING_BOND_LOCK;

/// End of the network's early phase, as a block timestamp; zero if it had
/// none. Blocks stamped before it take [`EARLY_MIN_MINING_BOND`] locked for
/// [`EARLY_MIN_REMAINING_BOND_LOCK`] instead, so a network can open as a
/// testnet, cheap for anyone to mine, and become mainnet without a restart:
/// from this moment the bonds that cannot meet the full minimums stop
/// counting, and leave the bond set with the first block that cannot be
/// stamped before it (`types::LAUNCH_EARLY_BONDS_UNTIL`).
pub const EARLY_BONDS_UNTIL: u64 = super::types::LAUNCH_EARLY_BONDS_UNTIL;

/// Smallest bond during the early phase (`types::LAUNCH_EARLY_MIN_MINING_BOND`).
pub const EARLY_MIN_MINING_BOND: u64 = super::types::LAUNCH_EARLY_MIN_MINING_BOND;

/// The unbonding delay during the early phase
/// (`types::LAUNCH_EARLY_MIN_REMAINING_BOND_LOCK`).
pub const EARLY_MIN_REMAINING_BOND_LOCK: u64 =
    super::types::LAUNCH_EARLY_MIN_REMAINING_BOND_LOCK;

/// The minimums a bond must meet to authorise a block: the full ones and,
/// for blocks stamped before `early_until`, an early phase's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BondRules {
    pub min_bond: u64,
    pub min_lock: u64,
    /// End of the early phase, as a block timestamp; zero for none.
    pub early_until: u64,
    pub early_min_bond: u64,
    pub early_min_lock: u64,
}

/// This network's rules, from its launch parameters.
pub const BOND_RULES: BondRules = BondRules {
    min_bond: MIN_MINING_BOND,
    min_lock: MIN_REMAINING_BOND_LOCK,
    early_until: EARLY_BONDS_UNTIL,
    early_min_bond: EARLY_MIN_MINING_BOND,
    early_min_lock: EARLY_MIN_REMAINING_BOND_LOCK,
};

impl BondRules {
    pub fn in_early_phase(&self, block_timestamp: u64) -> bool {
        block_timestamp < self.early_until
    }

    pub fn min_bond_at(&self, block_timestamp: u64) -> u64 {
        if self.in_early_phase(block_timestamp) {
            self.early_min_bond
        } else {
            self.min_bond
        }
    }

    pub fn min_lock_at(&self, block_timestamp: u64) -> u64 {
        if self.in_early_phase(block_timestamp) {
            self.early_min_lock
        } else {
            self.min_lock
        }
    }

    /// Whether a bond of `value` locked until midstate height `bonded_until`
    /// may authorise a block stamped `block_timestamp`: see
    /// [`Bond::eligible_at`].
    pub fn eligible(&self, value: u64, bonded_until: u64, block_timestamp: u64) -> bool {
        value >= self.min_bond_at(block_timestamp)
            && bonded_until
                >= est_midstate_height(block_timestamp)
                    .saturating_add(self.min_lock_at(block_timestamp))
    }

    /// Whether the early phase asks less than the full rules, never more.
    /// Then a bond's eligibility only ever runs down as time passes, which
    /// is what lets the bond set forget a bond for good
    /// ([`BondSet::prune_expired`]). `types.rs` refuses to build a network
    /// whose rules break it.
    pub const fn early_phase_asks_less(&self) -> bool {
        self.early_min_bond <= self.min_bond && self.early_min_lock <= self.min_lock
    }
}

const _: () = assert!(BOND_RULES.early_phase_asks_less());

/// Whether a block stamped `block_timestamp` falls in the early phase.
pub fn in_early_phase(block_timestamp: u64) -> bool {
    BOND_RULES.in_early_phase(block_timestamp)
}

/// Smallest bond that can authorise a block stamped `block_timestamp`.
pub fn min_mining_bond(block_timestamp: u64) -> u64 {
    BOND_RULES.min_bond_at(block_timestamp)
}

/// Midstate blocks a bond must still be locked for to authorise a block
/// stamped `block_timestamp`.
pub fn min_remaining_bond_lock(block_timestamp: u64) -> u64 {
    BOND_RULES.min_lock_at(block_timestamp)
}

// ── Bond-size retarget ──────────────────────────────────────────────────────

/// How long after the early phase ends the bond-size retarget begins (30
/// days). Until then a registration needs only [`min_mining_bond`], so the
/// retarget cannot move the bar out from under a network that has only just
/// opened: every bond registered in the first month is priced at the launch
/// minimum, and keeps that price for as long as it stays locked.
pub const BOND_RETARGET_DELAY: u64 = 30 * 24 * 60 * 60;

/// First block timestamp whose registrations are priced by the retarget
/// ([`registration_min_bond`]): one month after [`EARLY_BONDS_UNTIL`].
pub const BOND_RETARGET_FROM: u64 = EARLY_BONDS_UNTIL.saturating_add(BOND_RETARGET_DELAY);

/// Doublings of midwimble's work per block that raise the minimum a *new*
/// bond must lock by one doubling: at four, midwimble's hashrate has to rise
/// 16-fold to double the bond.
///
/// Genesis was targeted at a hundredth of midstate's hashrate, so full
/// merged-mining adoption is around 100× — six doublings, one step. That
/// leaves the second step for growth beyond midstate's own hashrate, which
/// is the point at which midwimble, not midstate, is why the hashrate is
/// there. A faster setting would spend both steps on adoption alone and
/// leave the retarget pinned at its ceiling with nothing left to say.
pub const WORK_DOUBLINGS_PER_BOND_DOUBLING: u32 = 4;

/// How far the retarget may raise the minimum above the launch minimum, in
/// doublings: 2^37 → 2^39 (128 → 512 gMDS) on mainnet.
///
/// The ceiling is what keeps the flywheel from eating its own float. At the
/// cap's [`CAP_K`] eligible bonds, a 2^37 minimum locks about 4.4% of
/// midstate's terminal supply, 2^38 about 9% and 2^39 about 17.5%. Against
/// what midstate has actually *minted* so far those figures are roughly
/// three times larger, and that is the number that binds in the early years:
/// the retarget is indexed to midwimble's difficulty, which can rise faster
/// than midstate's supply grows. Two steps is the usable range.
pub const MAX_BOND_DOUBLINGS: u32 = 2;

/// The largest minimum the retarget can ask for: the launch minimum shifted
/// up by [`MAX_BOND_DOUBLINGS`]. Still a power of two, so still a midstate
/// coin value.
pub const MAX_MINING_BOND: u64 = MIN_MINING_BOND << MAX_BOND_DOUBLINGS;

/// The ceiling has to fit in the width of a coin value, so that
/// [`registration_min_bond`] can shift without overflowing.
const _: () = assert!(MIN_MINING_BOND.leading_zeros() > MAX_BOND_DOUBLINGS);
/// A retarget that could ask *less* than [`min_mining_bond`] would be inert,
/// because [`eligible`] still holds every bond to that minimum.
const _: () = assert!(MAX_MINING_BOND >= MIN_MINING_BOND);
/// The retarget begins after the early phase, never during it: an early
/// network is being bootstrapped, not priced.
const _: () = assert!(BOND_RETARGET_FROM >= EARLY_BONDS_UNTIL);

/// Whole doublings of work per block between `midwimble_target` and the
/// target midwimble launched at; negative if midwimble is easier than it
/// launched.
///
/// Whole doublings, because a midstate coin's value is a power of two and so
/// the minimum bond can only move in doublings: there is no point measuring
/// the input more finely than the output can be set. It also makes the step
/// coarse — a 16× move in hashrate — which is far larger than anything
/// ASERT's retarget does block to block, so the figure is stable without
/// needing to be averaged.
pub fn work_doublings_since_genesis(midwimble_target: &[u8; 32]) -> i32 {
    fn bits(target: &[u8; 32]) -> i32 {
        // `max(1)` only guards `ilog2`: a target of zero is not a valid one.
        calculate_work(target).max(1).ilog2() as i32
    }
    bits(midwimble_target) - bits(&super::types::GENESIS_TARGET)
}

/// Smallest bond a *registration* carried by a block with this target and
/// timestamp may lock: [`min_mining_bond`] doubled once per
/// [`WORK_DOUBLINGS_PER_BOND_DOUBLING`] doublings of midwimble's work since
/// genesis, up to [`MAX_MINING_BOND`].
///
/// This is the retarget, and it is deliberately only a gate on *new* bonds.
/// A bond already in the set is judged by [`eligible`] alone, which asks the
/// launch minimum and nothing more, so raising this bar never strands a bond
/// anyone has already locked. The retarget controls the inflow; the stock
/// follows it within one unbonding delay, because a bond's eligibility runs
/// out with its lock ([`MIN_REMAINING_BOND_LOCK`]) and re-locking it is a
/// fresh registration at whatever the bar is then. Same shape as difficulty
/// steering hashrate: the lever acts on the margin and the stock converges.
///
/// Keeping it out of [`eligible`] is also what preserves the invariant the
/// bond set is built on — that a bond's eligibility only ever runs down as
/// time passes ([`BondSet::prune_expired`] forgets a bond for good). A
/// minimum that could fall would let a forgotten bond qualify again.
pub fn registration_min_bond(midwimble_target: &[u8; 32], block_timestamp: u64) -> u64 {
    let floor = min_mining_bond(block_timestamp);
    if block_timestamp < BOND_RETARGET_FROM {
        return floor;
    }
    let steps = (work_doublings_since_genesis(midwimble_target)
        / WORK_DOUBLINGS_PER_BOND_DOUBLING as i32)
        .clamp(0, MAX_BOND_DOUBLINGS as i32) as u32;
    floor << steps
}

/// The locking script of a mining bond:
///
/// ```text
/// PUSH_DATA <mining key>    DROP              binds the key into the address
/// PUSH_INT  <bonded_until>  CHECKTIMEVERIFY   unspendable below that height
/// PUSH_DATA <owner key>     CHECKSIGVERIFY    only the owner can spend it
/// PUSH_INT  1
/// ```
///
/// Spent with one witness item, the owner's signature. The mining key plays
/// no part in execution, but a midstate address is the hash of its script, so
/// the address — and with it the coin id — commits to the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BondScript {
    pub mining_key: [u8; 32],
    pub bonded_until: u64,
    pub owner_pk: [u8; 32],
}

fn push_data(bc: &mut Vec<u8>, data: &[u8]) {
    bc.push(OP_PUSH_DATA);
    bc.extend_from_slice(&(data.len() as u16).to_le_bytes());
    bc.extend_from_slice(data);
}

/// Midstate's minimal little-endian integer encoding (`script::from_u64`).
fn int_bytes(v: u64) -> Vec<u8> {
    let b = v.to_le_bytes();
    let mut len = 8;
    while len > 1 && b[len - 1] == 0 {
        len -= 1;
    }
    b[..len].to_vec()
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn op(&mut self, want: u8) -> Result<()> {
        if self.bytes.get(self.at) != Some(&want) {
            bail!("not a mining bond script");
        }
        self.at += 1;
        Ok(())
    }

    fn push(&mut self) -> Result<&'a [u8]> {
        self.op(OP_PUSH_DATA)?;
        let len = self
            .bytes
            .get(self.at..self.at + 2)
            .ok_or_else(|| anyhow!("truncated bond script"))?;
        let len = u16::from_le_bytes([len[0], len[1]]) as usize;
        self.at += 2;
        let data = self
            .bytes
            .get(self.at..self.at + len)
            .ok_or_else(|| anyhow!("truncated bond script"))?;
        self.at += len;
        Ok(data)
    }

    fn push32(&mut self) -> Result<[u8; 32]> {
        self.push()?
            .try_into()
            .map_err(|_| anyhow!("bond script key is not 32 bytes"))
    }
}

impl BondScript {
    pub fn to_bytecode(&self) -> Vec<u8> {
        let mut bc = Vec::with_capacity(83);
        push_data(&mut bc, &self.mining_key);
        bc.push(OP_DROP);
        push_data(&mut bc, &int_bytes(self.bonded_until));
        bc.push(OP_CHECKTIMEVERIFY);
        push_data(&mut bc, &self.owner_pk);
        bc.push(OP_CHECKSIGVERIFY);
        push_data(&mut bc, &int_bytes(1));
        bc
    }

    /// Recognises exactly the template. Any other script — including this one
    /// with extra opcodes or an integer written non-minimally — is not a bond,
    /// so every bond has one encoding and one address.
    pub fn parse(bytecode: &[u8]) -> Result<Self> {
        let mut r = Reader {
            bytes: bytecode,
            at: 0,
        };
        let mining_key = r.push32()?;
        r.op(OP_DROP)?;
        let until = r.push()?;
        if until.is_empty() || until.len() > 8 {
            bail!("bond lock height is not a u64");
        }
        let mut le = [0u8; 8];
        le[..until.len()].copy_from_slice(until);
        let bonded_until = u64::from_le_bytes(le);
        r.op(OP_CHECKTIMEVERIFY)?;
        let owner_pk = r.push32()?;
        r.op(OP_CHECKSIGVERIFY)?;
        let parsed = Self {
            mining_key,
            bonded_until,
            owner_pk,
        };
        // Re-encoding catches everything else at once: a missing or different
        // final push, trailing bytes, and non-minimal integers.
        if parsed.to_bytecode() != bytecode {
            bail!("not the canonical mining bond encoding");
        }
        Ok(parsed)
    }

    /// The midstate address holding the bond: the hash of its script.
    pub fn address(&self) -> [u8; 32] {
        hash(&self.to_bytecode())
    }
}

/// A midstate coin locked by a bond script.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BondCoin {
    pub script: BondScript,
    pub value: u64,
    pub salt: [u8; 32],
}

impl BondCoin {
    /// The midstate coin id, which also serves as the bond's id: unique per
    /// coin, so one bond cannot be counted twice.
    pub fn coin_id(&self) -> [u8; 32] {
        midstate_coin_id(&self.script.address(), self.value, &self.salt)
    }
}

/// What a midstate header's `state_root` commits to (midstate
/// `core/state.rs`, state-root validation):
///
/// ```text
/// state_root = H( H( H(coins, commitments), chain_mmr ), burned_wots )
/// ```
///
/// The chain MMR root is the one from *before* the block appended itself, and
/// the burned-WOTS term exists from V4 activation onwards. A proof server that
/// returned the node's current roots instead would hand out proofs that match
/// no header at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MidstateRoots {
    /// UTXO SMT root after the block's transactions and coinbase.
    pub coins: [u8; 32],
    pub commitments: [u8; 32],
    /// Chain MMR root before the block itself was appended.
    pub chain_mmr: [u8; 32],
    /// Present exactly when the header is at or above V4 activation.
    pub burned_wots: Option<[u8; 32]>,
}

impl MidstateRoots {
    /// The `state_root` a midstate header at `height` carries for these roots.
    pub fn state_root(&self, height: u64) -> Result<[u8; 32]> {
        let smt = hash_concat(&self.coins, &self.commitments);
        let root = hash_concat(&smt, &self.chain_mmr);
        match (height >= MIDSTATE_V4_ACTIVATION_HEIGHT, self.burned_wots) {
            (true, Some(burned)) => Ok(hash_concat(&root, &burned)),
            (false, None) => Ok(root),
            _ => bail!("burned-WOTS root does not fit a header at height {height}"),
        }
    }
}

/// Evidence that a bond coin was unspent in the midstate state committed by
/// one particular header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BondProof {
    pub coin: BondCoin,
    /// Height of the midstate header the proof is against.
    pub midstate_height: u64,
    pub roots: MidstateRoots,
    pub smt: UtxoProof,
}

/// A bond proven to exist, unspent, at a midstate height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bond {
    pub id: [u8; 32],
    pub mining_key: [u8; 32],
    pub value: u64,
    pub bonded_until: u64,
    pub proven_at: u64,
}

impl BondProof {
    /// Checks the bond coin is in the UTXO set that the midstate header at
    /// `midstate_height` commits to with `header_state_root`. Obtaining that
    /// header — and knowing it is the one midwimble consensus agreed on — is
    /// the caller's job.
    pub fn verify(&self, header_state_root: &[u8; 32]) -> Result<Bond> {
        if self.midstate_height < MIDSTATE_V2_ACTIVATION_HEIGHT {
            bail!("bonds are only recognised against midstate's V2 state");
        }
        if self.roots.state_root(self.midstate_height)? != *header_state_root {
            bail!("roots do not match the midstate header's state root");
        }
        let id = self.coin.coin_id();
        if !verify_utxo_proof(&id, &self.smt, &self.roots.coins, true) {
            bail!("bond coin is not in midstate's UTXO set at that height");
        }
        Ok(Bond {
            id,
            mining_key: self.coin.script.mining_key,
            value: self.coin.value,
            bonded_until: self.coin.script.bonded_until,
            proven_at: self.midstate_height,
        })
    }
}

/// Midstate's genesis time. Its ASERT, like midwimble's, is anchored here, so
/// its height tracks `(t − genesis) / 60` — running ahead of that by
/// `240 · log2(hashrate / calibration)` blocks, never behind it for long.
const MIDSTATE_GENESIS_TIMESTAMP: u64 = 1_772_274_770;

/// Pads the clock estimate of midstate's height by seven days, more than
/// midstate's lead over its schedule at any plausible hashrate (about 3,500
/// blocks at today's roughly 28,000 times its calibration).
pub const CLOCK_MARGIN: u64 = 7 * 24 * 60;

/// Midstate's height as judged from a midwimble block's timestamp, estimated
/// high on purpose: an error can only retire a bond early, never let it mine
/// after it could have been spent. Deterministic from midwimble's own chain,
/// so a stalled or unreachable midstate never stops a bonded miner.
pub fn est_midstate_height(timestamp: u64) -> u64 {
    timestamp.saturating_sub(MIDSTATE_GENESIS_TIMESTAMP) / 60 + CLOCK_MARGIN
}

impl Bond {
    /// Version-1 eligibility for a block with this timestamp: at least
    /// [`min_mining_bond`], and still locked for at least
    /// [`min_remaining_bond_lock`] beyond the estimated midstate height (the
    /// early phase's minimums before [`EARLY_BONDS_UNTIL`], the full ones
    /// from it). Nothing can spend a bond before its lock height, so the
    /// proof it was registered with keeps holding until then. The value is a
    /// gate, never a weight: a bigger bond buys no more mining power.
    ///
    /// Once false, never true again at a later timestamp: the estimated
    /// height only rises, and the early minimums are at most the full ones
    /// (checked at compile time, [`BondRules::early_phase_asks_less`]).
    pub fn eligible_at(&self, block_timestamp: u64) -> bool {
        eligible(self.value, self.bonded_until, block_timestamp)
    }
}

fn eligible(value: u64, bonded_until: u64, block_timestamp: u64) -> bool {
    BOND_RULES.eligible(value, bonded_until, block_timestamp)
}

// ── Registration ─────────────────────────────────────────────────────────────

/// A registration's header must be buried under a day of work, measured in
/// blocks of the *registering midwimble block's own target*.
///
/// The headers above it are the relay's, so they are midstate's chain as far
/// as consensus knows it, and a bond on a branch that loses is revoked. The
/// burial guards the time in between: hijacking the relay long enough to
/// register a bond costs at least a day of midwimble's entire network's work,
/// on top of outweighing what honest producers relay, however midstate's
/// block reward has decayed.
pub const REGISTRATION_WORK_BLOCKS: u128 = 24 * 60;

/// No header counts for more than 1/60 of the requirement, so a burial needs
/// at least 60 headers' worth of real work. Without the cap, one improbably
/// lucky hash on a very hard target could stand in for the day.
pub const REGISTRATION_MIN_HEADERS: u128 = 60;

/// The work a registration in a block with this target must show.
pub fn registration_work(midwimble_target: &[u8; 32]) -> u128 {
    calculate_work(midwimble_target).saturating_mul(REGISTRATION_WORK_BLOCKS)
}

/// The most any one header above a bond's header is credited with, towards a
/// registration in a block with this target.
pub fn registration_cap(midwimble_target: &[u8; 32]) -> u128 {
    (registration_work(midwimble_target) / REGISTRATION_MIN_HEADERS).max(1)
}

/// Work the headers `above` a bond's header are credited with, towards a
/// registration in a block with `midwimble_target` (for tools that hold the
/// headers themselves; consensus counts the relay's).
pub fn credited_work(above: &[HeaderLink], midwimble_target: &[u8; 32]) -> u128 {
    let cap = registration_cap(midwimble_target);
    above.iter().fold(0u128, |sum, h| {
        sum.saturating_add(calculate_work(&h.target).min(cap))
    })
}

/// A bond proof, to be checked against the midstate relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BondRegistration {
    pub proof: BondProof,
}

impl BondRegistration {
    /// Verifies a registration in a block with `midwimble_target`, against
    /// the relay as that block leaves it: the proof's header is on the
    /// relay's chain, the proof rebuilds its state root, and the headers
    /// relayed above it carry a day of work at the block's target. Returns
    /// the entry the bond set gains, which records the header it was proven
    /// against.
    ///
    /// Nothing here hashes a chain: the relay's headers had their proof of
    /// work checked once, when they were relayed.
    pub fn verify(&self, relay: &Relay, midwimble_target: &[u8; 32]) -> Result<BondEntry> {
        let height = self.proof.midstate_height;
        let header = relay.get(height).filter(|e| !e.is_root()).ok_or_else(|| {
            anyhow!(
                "the bond's midstate header (height {height}) is not on the relay's chain: relay it first"
            )
        })?;
        let bond = self.proof.verify(&header.state_root)?;
        let required = registration_work(midwimble_target);
        let credited = relay.credited_above(height, registration_cap(midwimble_target));
        if credited < required {
            bail!(
                "{credited} units of relayed midstate work above the bond's header; a block at this target requires {required}"
            );
        }
        Ok(BondEntry {
            mining_key: bond.mining_key,
            value: bond.value,
            bonded_until: bond.bonded_until,
            proven_height: height,
            proven_hash: header.hash,
        })
    }

    /// Whether this registration has gone stale on `relay`: its header has
    /// left the window (or is the root, which nothing is proven against), or
    /// a heavier midstate branch has put another header at its height. More
    /// relaying cannot help then; the bond needs a fresh proof, and since its
    /// coin cannot be spent before its lock height, a fresh proof against a
    /// newer header registers it just as well. A header the relay has not
    /// reached yet is not stale. Tooling only: consensus asks
    /// [`BondRegistration::verify`].
    pub fn proof_is_stale(&self, relay: &Relay) -> bool {
        let height = self.proof.midstate_height;
        if height > relay.tip().height {
            return false;
        }
        match relay.get(height) {
            Some(e) if !e.is_root() => self.proof.verify(&e.state_root).is_err(),
            _ => true,
        }
    }
}

// ── A proof's shelf life (tooling, not consensus) ──────────────────────────

/// About how many midstate headers above a proof's header bury it for a
/// registration in a block at `midwimble_target`, if each carries
/// `header_work`: never fewer than [`REGISTRATION_MIN_HEADERS`].
///
/// That is `1440 × share` headers, `share` being midwimble's work per block
/// over midstate's: an hour while midwimble's difficulty is under 1/24 of
/// midstate's, a day at parity, and the whole relay window
/// ([`RELAY_WINDOW`](super::relay::RELAY_WINDOW)) at twice midstate's, past
/// which no proof can register at all. A proof can register from its burial
/// until its header leaves the window: for the window less this many headers.
pub fn burial_headers(midwimble_target: &[u8; 32], header_work: u128) -> u64 {
    let per = header_work.min(registration_cap(midwimble_target)).max(1);
    u64::try_from(registration_work(midwimble_target).div_ceil(per)).unwrap_or(u64::MAX)
}

/// Headers of the relay window a held proof must have left for `midwimble
/// bond register` to keep it rather than take a fresh one: an hour.
///
/// "Less left than a fresh proof's burial" looks like the natural rule and is
/// wrong: from parity on, a proof can register for a day or less after its
/// day of burial, so that rule would discard every proof as soon as it was
/// buried, and the take-the-proof-then-collect-its-burial runs would never
/// finish. A proof with more than an hour left is still a live chance, and
/// `--fresh-proof` trades it for a fresh one on request.
pub const PROOF_REFRESH_MARGIN: u64 = 60;

/// Where a proof held in a bond file stands, with midstate's chain at `tip`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldProof {
    /// Its header stays in the relay's window for `left` more headers.
    Live { left: u64 },
    /// Its header leaves the window within [`PROOF_REFRESH_MARGIN`] headers:
    /// too soon to count on.
    Expiring { left: u64 },
    /// Its header has left the window: no block can carry it any more.
    Expired,
}

impl HeldProof {
    /// Judges a proof taken at midstate height `proof_height`.
    pub fn at(proof_height: u64, tip: u64) -> Self {
        match window_left(proof_height, tip) {
            None => Self::Expired,
            Some(left) if left < PROOF_REFRESH_MARGIN => Self::Expiring { left },
            Some(left) => Self::Live { left },
        }
    }

    /// Whether to take a fresh proof instead of keeping this one.
    pub fn needs_refresh(self) -> bool {
        !matches!(self, Self::Live { .. })
    }
}

// ── Bonded mining in consensus ──────────────────────────────────────────────

/// First height whose block must be authorised by a registered, eligible
/// bond whenever one could sign it ([`any_can_sign`]). Genesis is fixed data
/// that nobody mines, so bonded mining begins with the first mined block.
///
/// While no registered bond can sign (before the first registration, or if
/// every bond has lapsed) a block may be unsigned, and fork choice credits
/// it with only the over-cap sliver ([`credit_in_window`]): enough to keep
/// the chain, and the midstate relay with it, moving until a bond registers,
/// never enough to win against signed blocks.
#[cfg(not(feature = "fast-mining"))]
pub const BONDED_MINING_FROM: u64 = 1;
/// Test builds: an authorisation is optional, but checked in full whenever a
/// block carries one. Temporary, until the node, pool and merge miner sign
/// their templates and the integration tests mine bonded blocks.
#[cfg(feature = "fast-mining")]
pub const BONDED_MINING_FROM: u64 = u64::MAX;

/// A block carries at most one registration. A producer registers its own
/// bond in the first block it mines, and the cap bounds how much
/// verification any one block can demand.
pub const MAX_REGISTRATIONS_PER_BLOCK: usize = 1;

/// Registration weight: 256 units for the ~8 KB proof, in line with what
/// transaction data weighs per byte.
const REGISTRATION_WEIGHT: u64 = 256;

/// A registered bond as the chain's state holds it, keyed by bond id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BondEntry {
    pub mining_key: [u8; 32],
    pub value: u64,
    pub bonded_until: u64,
    /// The relay entry the bond was proven against: if a heavier midstate
    /// branch replaces it, the bond is revoked.
    pub proven_height: u64,
    pub proven_hash: [u8; 32],
}

impl BondEntry {
    /// See [`Bond::eligible_at`].
    pub fn eligible_at(&self, block_timestamp: u64) -> bool {
        eligible(self.value, self.bonded_until, block_timestamp)
    }
}

/// The leaf a bond contributes to the bond set's commitment: every field of
/// its entry, under its id.
pub fn bond_leaf(id: &[u8; 32], entry: &BondEntry) -> [u8; 32] {
    hash_domain(
        b"midwimble.bond-leaf.v1",
        &[
            id,
            &entry.mining_key,
            &entry.value.to_le_bytes(),
            &entry.bonded_until.to_le_bytes(),
            &entry.proven_height.to_le_bytes(),
            &entry.proven_hash,
        ],
    )
}

/// The registered bonds, by bond id, with a sparse Merkle commitment kept up
/// to date as bonds come and go, so the state root never re-sorts the set.
///
/// The set holds only bonds that can still authorise a block: before each
/// block is applied, bonds no longer eligible at the earliest timestamp it
/// (or any later block) may carry are removed ([`BondSet::prune_expired`]).
/// Serialised as its entries alone; the commitment is rebuilt on load.
#[derive(Clone, Debug, Default)]
pub struct BondSet {
    entries: im::HashMap<[u8; 32], BondEntry>,
    leaves: UtxoAccumulator,
}

impl PartialEq for BondSet {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl Eq for BondSet {}

impl Serialize for BondSet {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        let mut entries: Vec<(&[u8; 32], &BondEntry)> = self.entries.iter().collect();
        entries.sort_by_key(|(id, _)| **id);
        entries.serialize(s)
    }
}

impl<'de> Deserialize<'de> for BondSet {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let entries = Vec::<([u8; 32], BondEntry)>::deserialize(d)?;
        let len = entries.len();
        let set: BondSet = entries.into_iter().collect();
        if set.len() != len {
            return Err(serde::de::Error::custom("duplicate bond id"));
        }
        Ok(set)
    }
}

impl FromIterator<([u8; 32], BondEntry)> for BondSet {
    fn from_iter<I: IntoIterator<Item = ([u8; 32], BondEntry)>>(iter: I) -> Self {
        let mut set = BondSet::default();
        for (id, entry) in iter {
            set.insert(id, entry);
        }
        set
    }
}

impl BondSet {
    pub fn get(&self, id: &[u8; 32]) -> Option<&BondEntry> {
        self.entries.get(id)
    }

    pub fn contains_key(&self, id: &[u8; 32]) -> bool {
        self.entries.contains_key(id)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&[u8; 32], &BondEntry)> {
        self.entries.iter()
    }

    pub fn keys(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.entries.keys()
    }

    pub fn values(&self) -> impl Iterator<Item = &BondEntry> {
        self.entries.values()
    }

    /// Adds or replaces a bond, returning the entry it replaced.
    pub fn insert(&mut self, id: [u8; 32], entry: BondEntry) -> Option<BondEntry> {
        let old = self.entries.insert(id, entry);
        if let Some(old) = &old {
            self.leaves.remove(&bond_leaf(&id, old), true);
        }
        self.leaves.insert(bond_leaf(&id, &entry), true);
        old
    }

    pub fn remove(&mut self, id: &[u8; 32]) -> Option<BondEntry> {
        let old = self.entries.remove(id)?;
        self.leaves.remove(&bond_leaf(id, &old), true);
        Some(old)
    }

    /// The commitment the state root carries.
    pub fn root(&self) -> [u8; 32] {
        self.leaves.root(true)
    }

    /// Removes every bond that is not eligible at `earliest_timestamp`, the
    /// smallest timestamp the next block may carry, and returns them in id
    /// order. Timestamps must exceed the median of the last eleven, and that
    /// median never falls, so no later block on this chain could be
    /// authorised by them either (eligibility only runs down with time, the
    /// end of the early phase included: see [`Bond::eligible_at`]): removing
    /// them changes nothing but the size of the set. Early-phase bonds below
    /// the full minimums leave at the first block that cannot be stamped
    /// before [`EARLY_BONDS_UNTIL`].
    pub fn prune_expired(&mut self, earliest_timestamp: u64) -> Vec<([u8; 32], BondEntry)> {
        let mut expired: Vec<([u8; 32], BondEntry)> = self
            .entries
            .iter()
            .filter(|(_, e)| !e.eligible_at(earliest_timestamp))
            .map(|(id, e)| (*id, *e))
            .collect();
        expired.sort_by_key(|(id, _)| *id);
        for (id, _) in &expired {
            self.remove(id);
        }
        expired
    }

    /// Removes every bond proven against a midstate header above `height`,
    /// and returns them in id order: a heavier branch from `height` replaced
    /// those headers, so their coins are no longer known to exist.
    pub fn revoke_above(&mut self, height: u64) -> Vec<([u8; 32], BondEntry)> {
        let mut revoked: Vec<([u8; 32], BondEntry)> = self
            .entries
            .iter()
            .filter(|(_, e)| e.proven_height > height)
            .map(|(id, e)| (*id, *e))
            .collect();
        revoked.sort_by_key(|(id, _)| *id);
        for (id, _) in &revoked {
            self.remove(id);
        }
        revoked
    }
}

impl BondRegistration {
    /// The bond's id: its midstate coin id.
    pub fn bond_id(&self) -> [u8; 32] {
        self.proof.coin.coin_id()
    }

    /// Whether the bond, once registered, could sign a block stamped
    /// `block_timestamp` ([`Bond::eligible_at`]).
    pub fn eligible_at(&self, block_timestamp: u64) -> bool {
        let coin = &self.proof.coin;
        eligible(coin.value, coin.script.bonded_until, block_timestamp)
    }

    /// Checks a registration against the midstate headers carried with it
    /// (a bond file's): they link and carry valid proof of work, and the
    /// proof rebuilds the state root of its header among them. Returns the
    /// work credited above that header at `midwimble_target`. What the chain
    /// accepts is decided against its relay ([`BondRegistration::verify`]);
    /// this catches a bad file before it costs a block.
    pub fn check_carried(
        &self,
        carried: &MidstateHeaders,
        midwimble_target: &[u8; 32],
    ) -> Result<u128> {
        let index = self
            .proof
            .midstate_height
            .checked_sub(carried.start)
            .map(|i| i as usize)
            .filter(|i| *i < carried.headers.len())
            .ok_or_else(|| {
                anyhow!("the carried midstate headers do not include the proof's header")
            })?;
        carried.verify()?;
        self.proof.verify(&carried.headers[index].state_root)?;
        Ok(credited_work(
            &carried.headers[index + 1..],
            midwimble_target,
        ))
    }

    pub fn weight(&self) -> u64 {
        REGISTRATION_WEIGHT
    }
}

/// A block's bonded-mining authorisation: the bond it is mined under, and
/// that bond's mining-key signature over [`authorization_message`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinerAuth {
    pub bond_id: [u8; 32],
    pub signature: SchnorrSig,
}

impl MinerAuth {
    pub fn hash(&self) -> [u8; 32] {
        hash_domain(
            b"midwimble.miner-auth.v1",
            &[&self.bond_id, &self.signature.e, &self.signature.s],
        )
    }
}

/// What a bonded miner signs for `batch` on a chain whose midstate is
/// `prev_midstate`: the mining hash the block would have without its
/// authorisation (and without its signer, which the authorisation names).
/// The signature covers every other byte of the block, the chain weight its
/// header claims included, and the proof of work then covers the signature
/// and the signer, so a found block cannot be re-attributed to another bond.
/// Merged mining keeps that property, because the midstate parent commits to
/// the full mining hash.
pub fn authorization_message(prev_midstate: &[u8; 32], batch: &Batch) -> [u8; 32] {
    let header = BatchHeader {
        height: 0,
        prev_header_hash: batch.prev_header_hash,
        prev_midstate: *prev_midstate,
        post_tx_midstate: fold_unsigned(prev_midstate, batch),
        extension: batch.extension.clone(),
        timestamp: batch.timestamp,
        target: batch.target,
        state_root: batch.state_root,
        signer: None,
        chain_weight: batch.chain_weight,
        aux_pow: None,
    };
    hash_domain(
        b"midwimble.block-authorisation.v1",
        &[&compute_header_hash(&header), NETWORK_MAGIC],
    )
}

/// Checks `batch`'s authorisation against the bond set, which already
/// includes any registration the block itself carries.
pub fn check_miner_authorization(
    bonds: &BondSet,
    prev_midstate: &[u8; 32],
    batch: &Batch,
) -> Result<()> {
    let auth = batch
        .miner
        .as_ref()
        .ok_or_else(|| anyhow!("block is not authorised by a mining bond"))?;
    let bond = bonds.get(&auth.bond_id).ok_or_else(|| {
        anyhow!(
            "block is mined under an unregistered bond {}",
            hex::encode(auth.bond_id)
        )
    })?;
    if !bond.eligible_at(batch.timestamp) {
        bail!(
            "bond {} is not eligible at this block's time (too small, or its lock ends too soon)",
            hex::encode(auth.bond_id)
        );
    }
    let message = authorization_message(prev_midstate, batch);
    if !schnorr_verify(&bond.mining_key, &message, &auth.signature) {
        bail!("the block's miner signature does not verify under its bond's mining key");
    }
    Ok(())
}

/// What a block producer needs in order to mine under a bond.
#[derive(Clone)]
pub struct MinerBond {
    pub secret: Scalar,
    pub bond_id: [u8; 32],
    /// The bond's registration, carried in this producer's blocks until the
    /// chain has it.
    pub registration: Option<BondRegistration>,
    /// Midstate headers from the proof's header through its burial, relayed
    /// by this producer's blocks where the relay lacks them.
    pub midstate: Option<MidstateHeaders>,
    /// Bonds others locked naming this producer's mining key. Blocks are
    /// signed with whichever bond has the most fork-choice quota left.
    pub co_bonds: Vec<CoBond>,
}

/// A bond someone else locked naming this producer's mining key. They keep
/// the coin, which only their owner key can spend; the producer signs with it.
#[derive(Clone, Debug)]
pub struct CoBond {
    pub bond_id: [u8; 32],
    /// Carried in this producer's blocks, one a block, until the chain has it.
    pub registration: Option<BondRegistration>,
    /// As [`MinerBond::midstate`].
    pub midstate: Option<MidstateHeaders>,
}

impl std::fmt::Debug for MinerBond {
    /// Never prints the secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MinerBond")
            .field("bond_id", &hex::encode(self.bond_id))
            .field("registered_here", &self.registration.is_some())
            .finish_non_exhaustive()
    }
}

impl MinerBond {
    /// The bond to sign the next block with: of this producer's own bond and
    /// its co-bonds, the registered, eligible one with the most fork-choice
    /// quota left, the producer's own on ties. `counts` is what each bond has
    /// used of the next block's window ([`quota_used`]); the cap that is
    /// measured against is the same whichever bond signs
    /// ([`next_signer_cap`]), so the least used has the most left.
    pub fn choose_signer(
        &self,
        bonds: &BondSet,
        counts: &im::HashMap<[u8; 32], u32>,
        block_timestamp: u64,
    ) -> [u8; 32] {
        self.signer_for(bonds, counts, block_timestamp, None)
            .unwrap_or(self.bond_id)
    }

    /// [`MinerBond::choose_signer`] among only the bonds that can sign now:
    /// `None` when none of this producer's bonds is registered and eligible.
    ///
    /// From `bond::ESCALATE_FROM` the choice is by the escalator: the bond
    /// with the lowest `(premium, arrival time)` signs, so a producer holding
    /// several bonds spreads blocks over the least-indebted one instead of
    /// piling them on one and paying premium. Ties break on bond id, so the
    /// choice is the same on every node.
    pub fn signer_for(
        &self,
        bonds: &BondSet,
        counts: &im::HashMap<[u8; 32], u32>,
        block_timestamp: u64,
        escalation: Option<EscalationView<'_>>,
    ) -> Option<[u8; 32]> {
        let key = self.mining_key();
        let candidates = std::iter::once(self.bond_id)
            .chain(self.co_bonds.iter().map(|c| c.bond_id))
            .filter(|id| {
                bonds
                    .get(id)
                    .is_some_and(|e| e.mining_key == key && e.eligible_at(block_timestamp))
            });
        match escalation {
            Some((window, esc)) if esc.active => candidates
                .map(|id| {
                    let (x, p_fp) = escalation_state(window, Some(id), esc);
                    (p_fp, x, id)
                })
                .min()
                .map(|(_, _, id)| id),
            _ => candidates.min_by_key(|id| counts.get(id).copied().unwrap_or(0)),
        }
    }

    pub fn mining_key(&self) -> [u8; 32] {
        RistrettoPoint::mul_base(&self.secret).compress().to_bytes()
    }

    pub fn sign(&self, message: &[u8; 32]) -> SchnorrSig {
        schnorr_sign(&self.secret, message)
    }
}

/// Test-build bonds on a stand-in midstate (`relay::devnet`): each coin is
/// locked, one header commits to all of them, and enough headers bury it to
/// register at `midwimble_target` (with a quarter to spare, should the target
/// harden). Returns each bond's registration and the headers, from the relay's
/// root on, that a block relays so the registrations verify. Bonds that are to
/// share a chain must come from one call: separate calls mine competing
/// branches of the same relay root.
///
/// Fast-mining builds only: the headers are mined with short extensions,
/// which a real network could never accept.
#[cfg(feature = "fast-mining")]
pub fn devnet_registrations(
    bonds: &[([u8; 32], u64, [u8; 32])],
    midwimble_target: &[u8; 32],
) -> (Vec<BondRegistration>, MidstateHeaders) {
    let mut midstate = super::relay::devnet::DevnetMidstate::new();
    let coins: Vec<BondCoin> = bonds
        .iter()
        .map(|&(mining_key, bonded_until, salt)| BondCoin {
            script: BondScript {
                mining_key,
                bonded_until,
                owner_pk: hash(b"test bond owner"),
            },
            value: MIN_MINING_BOND,
            salt,
        })
        .collect();
    for coin in &coins {
        midstate.lock(coin);
    }
    midstate.mine(1);
    let registrations: Vec<BondRegistration> = coins
        .iter()
        .map(|coin| BondRegistration {
            proof: midstate.prove(coin),
        })
        .collect();
    let required = registration_work(midwimble_target);
    let per = calculate_work(&midstate.target).min(registration_cap(midwimble_target));
    let burial = (required + required / 4).div_ceil(per.max(1)) as u64 + 1;
    midstate.mine(burial);
    (registrations, midstate.mined.clone())
}

/// [`devnet_registrations`] for one bond.
#[cfg(feature = "fast-mining")]
pub fn devnet_registration(
    mining_key: [u8; 32],
    bonded_until: u64,
    salt: [u8; 32],
    midwimble_target: &[u8; 32],
) -> (BondRegistration, MidstateHeaders) {
    let (mut registrations, headers) =
        devnet_registrations(&[(mining_key, bonded_until, salt)], midwimble_target);
    (registrations.remove(0), headers)
}

// ── The producer's bond file and midstate RPC parsing ──────────────────────

/// What a block producer keeps on disk (`midwimble node --mining-bond`): the
/// mining secret and, as `midwimble bond register` fills them in, the bond
/// coin, the proof taken against midstate's tip, and the finished
/// registration. Guard it like a wallet key: whoever holds it can mine as the
/// bond (though never spend it; that takes the owner's midstate key).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BondFile {
    /// Mining secret, hex. Empty in a co-bond file.
    #[serde(default)]
    pub secret: String,
    /// A co-bond file's mining key, hex: the key of the producer (pool) the
    /// bond is locked to. The file holds no secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mining_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coin: Option<BondCoin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<BondProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration: Option<BondRegistration>,
    /// Midstate headers from the relay's tip when the registration was made
    /// (or the proof's header, if the relay had it) through the proof's
    /// burial. A producer relays whatever the chain still lacks of them, so a
    /// bond can be registered without a midstate node feeding the relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub midstate_headers: Option<MidstateHeaders>,
}

impl BondFile {
    pub fn generate() -> Self {
        Self {
            secret: hex::encode(super::mw::crypto::random_scalar().to_bytes()),
            ..Self::default()
        }
    }

    pub fn secret(&self) -> Result<Scalar> {
        let bytes: [u8; 32] = hex::decode(&self.secret)?
            .try_into()
            .map_err(|_| anyhow!("bond file secret must be 32 bytes"))?;
        super::mw::crypto::scalar_from_bytes(&bytes)
            .ok_or_else(|| anyhow!("bond file secret is not a canonical scalar"))
    }

    pub fn mining_key(&self) -> Result<[u8; 32]> {
        if let Some(key) = &self.mining_pubkey {
            let bytes: [u8; 32] = hex::decode(key)?
                .try_into()
                .map_err(|_| anyhow!("mining_pubkey must be 32 bytes"))?;
            if curve25519_dalek::ristretto::CompressedRistretto(bytes)
                .decompress()
                .is_none()
            {
                bail!("mining_pubkey is not a valid mining key");
            }
            return Ok(bytes);
        }
        Ok(RistrettoPoint::mul_base(&self.secret()?)
            .compress()
            .to_bytes())
    }

    /// A co-bond file: the bond will name `mining_key`, someone else's.
    pub fn co_bond(mining_key: [u8; 32]) -> Self {
        Self {
            mining_pubkey: Some(hex::encode(mining_key)),
            ..Self::default()
        }
    }

    /// What a producer adds with `--co-bond`. Needs a finished registration.
    pub fn co_bond_entry(&self) -> Result<CoBond> {
        let registration = self.registration.clone().ok_or_else(|| {
            anyhow!("this co-bond is not registered yet: finish `midwimble bond register` first")
        })?;
        if registration.proof.coin.script.mining_key != self.mining_key()? {
            bail!("this file's mining key is not the registered bond's");
        }
        Ok(CoBond {
            bond_id: registration.bond_id(),
            registration: Some(registration),
            midstate: self.midstate_headers.clone(),
        })
    }

    /// What the node mines with. Needs a finished registration.
    pub fn miner_bond(&self) -> Result<MinerBond> {
        if self.mining_pubkey.is_some() {
            bail!("this is a co-bond file: its producer adds it with --co-bond, alongside their own --mining-bond");
        }
        let registration = self.registration.clone().ok_or_else(|| {
            anyhow!("this bond is not registered yet: finish `midwimble bond register` first")
        })?;
        let bond = MinerBond {
            co_bonds: Vec::new(),
            secret: self.secret()?,
            bond_id: registration.bond_id(),
            registration: Some(registration),
            midstate: self.midstate_headers.clone(),
        };
        let registered_key = bond
            .registration
            .as_ref()
            .unwrap()
            .proof
            .coin
            .script
            .mining_key;
        if bond.mining_key() != registered_key {
            bail!("this file's secret is not the registered bond's mining key");
        }
        Ok(bond)
    }
}

/// One header of midstate's `GET /headers` response, as a link plus the hash
/// of the header before it.
pub fn header_link_from_json(h: &serde_json::Value) -> Result<(HeaderLink, [u8; 32])> {
    use super::auxpow::bytes32;
    let u64_of = |v: &serde_json::Value| {
        v.as_u64()
            .ok_or_else(|| anyhow!("midstate header field is not a u64"))
    };
    let link = HeaderLink {
        post_tx_midstate: bytes32(&h["post_tx_midstate"])?,
        state_root: bytes32(&h["state_root"])?,
        timestamp: u64_of(&h["timestamp"])?,
        target: bytes32(&h["target"])?,
        nonce: u64_of(&h["extension"]["nonce"])?,
        final_hash: bytes32(&h["extension"]["final_hash"])?,
    };
    Ok((link, bytes32(&h["prev_header_hash"])?))
}

/// A bond proof from midstate's `GET /utxo_proof/:coin_id` response.
pub fn bond_proof_from_json(coin: BondCoin, v: &serde_json::Value) -> Result<BondProof> {
    use super::auxpow::bytes32;
    if let Some(e) = v.get("error") {
        bail!("midstate refused the proof: {e}");
    }
    let roots = MidstateRoots {
        coins: bytes32(&v["coins_root"])?,
        commitments: bytes32(&v["commitments_root"])?,
        chain_mmr: bytes32(&v["chain_mmr_root"])?,
        burned_wots: match &v["burned_wots_root"] {
            serde_json::Value::Null => None,
            b => Some(bytes32(b)?),
        },
    };
    Ok(BondProof {
        coin,
        midstate_height: v["height"]
            .as_u64()
            .ok_or_else(|| anyhow!("proof has no height"))?,
        roots,
        smt: serde_json::from_value(v["proof"].clone())?,
    })
}

// --- Fork-choice cap (co-bonded mining) -------------------------------------

/// Over any `CAP_WINDOW` blocks, one bond adds full work to fork choice for at
/// most its cap of them ([`signer_cap_in`]). Below [`OVER_CAP_INVALID_FROM`],
/// blocks beyond that stay valid and pay (tapered, [`capped_subsidy`]), but
/// add only `1 / OVER_CAP_WORK_DIVISOR` of their work, so a chain outweighs
/// another only with enough bonds behind its hashrate: a pool's capacity
/// scales with the bonds co-signed to its mining key. From
/// [`OVER_CAP_INVALID_FROM`] such a block is invalid ([`check_signer_cap`]).
#[cfg(not(feature = "fast-mining"))]
pub const CAP_WINDOW: usize = 24 * 60;
/// Test and devnet builds use a small window, so the cap is reachable.
#[cfg(feature = "fast-mining")]
pub const CAP_WINDOW: usize = 16;
/// With at least this many eligible bonds (from [`OVER_CAP_INVALID_FROM`],
/// bonds in use: [`signer_cap_in`]), each may sign `1 / CAP_K` of the window
/// at full weight; with fewer, they share it equally.
///
/// 360 divides the window exactly: four full-weight blocks a bond a day. A
/// pool with a share `s` of the hashrate then needs about `360 × s` bonds (108
/// at 30%), so the capital behind block production grows with the hashrate it
/// covers, while a miner with less than 1/360 of it needs only its one bond.
#[cfg(not(feature = "fast-mining"))]
pub const CAP_K: usize = 360;
#[cfg(feature = "fast-mining")]
pub const CAP_K: usize = 4;
pub const OVER_CAP_WORK_DIVISOR: u128 = 1024;

/// First height at which an over-cap block is **invalid**: a signed block
/// whose bond has signed `n > cap` of its window, this block included -- the
/// same test that, below this height, tapers its subsidy ([`capped_subsidy`])
/// and drops its work to a [`sliver`] ([`credit_in_window`]). See
/// `docs/OVER_CAP_INVALID.md`.
///
/// Two more changes take effect at this height, both loosenings, which keep
/// the rule from stalling the chain. On the old cap, eligible bonds that
/// nobody mines with lower every bond's cap without signing anything, so
/// whenever the bonds in use cannot cover [`CAP_WINDOW`] blocks between them
/// the window fills, no valid block can be built, and a window counted in
/// blocks never moves again.
///
/// - The window ages by time: it is the last [`CAP_WINDOW`] blocks, less any
///   stamped [`CAP_WINDOW_SECS`] (a day) or more before the block being
///   judged ([`signed_in_window`]). A signature leaves the window a day after
///   its block however few blocks follow, so no stall lasts more than a day.
/// - The cap is a share among the bonds in use -- the eligible bonds that
///   signed at least one other block of the window -- rather than among
///   every eligible bond ([`signer_cap_in`]). Idle bonds no longer slow the
///   chain: the bonds that mine can always cover the window between them.
///
/// Each needs the other. Without the aging, a bond that stops mining stays
/// in use until its blocks leave the window, which only new blocks can make
/// them do, while the bonds still mining may all be at their caps: the chain
/// stops for good. Without the share among bonds in use, the chain keeps
/// moving, but only as fast as the bonds in use can sign, below schedule for
/// as long as idle bonds stay eligible. Below this height the window is the
/// last [`CAP_WINDOW`] blocks and the cap [`signer_cap`], as they always were.
///
/// Below this height nothing changes: an over-cap block is valid, mints the
/// tapered subsidy and adds a sliver of work, and every such block already on
/// the chain stays valid for good. From it, consensus rejects the block
/// outright ([`check_signer_cap`], called from `state::apply_batch`), a
/// producer's template refuses to build one (`template::build_template_*`),
/// and headers-first sync no longer accepts a signed header claiming the
/// sliver ([`credit_possible`]).
///
/// This is a hard fork. Every node, pool and merge miner has to run a release
/// that carries the height before the chain reaches it, and the height has to
/// be announced far enough ahead for producers to register the bonds their
/// hashrate needs (about `360 × s` bonds for a share `s`): a node on the old
/// rules keeps following over-cap blocks this rule rejects, and splits off
/// the moment one is mined at or above the height.
///
/// Mainnet activates at height 50,000: about five and a half days of 60 s
/// blocks past the chain's height of about 41,800 on 2026-11-12 UTC, so
/// there is time to announce it, ship the release and register bonds first.
/// Moving it is itself a consensus change, and it must never be moved to a
/// height the chain has already reached; the assertion below refuses a
/// mainnet height at or below [`OVER_CAP_INVALID_NOT_BEFORE`].
#[cfg(not(feature = "fast-mining"))]
pub const OVER_CAP_INVALID_FROM: u64 = 50_000;
/// Test and devnet builds activate it after eight signer windows (height
/// 128): high enough that the chains the existing tests build, which run
/// bonds past their caps within the first few dozen blocks, stay on the old
/// rule, and low enough for a test to mine across the boundary.
#[cfg(feature = "fast-mining")]
pub const OVER_CAP_INVALID_FROM: u64 = 8 * CAP_WINDOW as u64;

/// The lowest mainnet [`OVER_CAP_INVALID_FROM`] a build will accept: a
/// guard against scheduling the fork at a height the chain has already
/// passed, or too soon to announce. The chain was at about height 41,850 on
/// 2026-11-12 UTC; this is two days of blocks past that.
#[cfg(not(feature = "fast-mining"))]
pub const OVER_CAP_INVALID_NOT_BEFORE: u64 = 41_850 + 2 * 24 * 60;
#[cfg(not(feature = "fast-mining"))]
const _: () = assert!(
    OVER_CAP_INVALID_FROM >= OVER_CAP_INVALID_NOT_BEFORE,
    "OVER_CAP_INVALID_FROM must be a future height, announced in advance"
);
/// The window and the taper are what the rule is defined on, so it can only
/// start once a window of blocks exists below it; never at genesis.
const _: () = assert!(OVER_CAP_INVALID_FROM > CAP_WINDOW as u64);

/// How long a signature counts against its bond's cap from
/// [`OVER_CAP_INVALID_FROM`], by block timestamp: the time [`CAP_WINDOW`]
/// blocks take on schedule (a day on mainnet). A block of the window stamped
/// this long or longer before the block being judged no longer counts.
///
/// The clock is the blocks' own timestamps, which every header carries, so
/// storage, snapshots and headers-first sync rebuild the window from what
/// they already hold. A block may be stamped at most
/// `types::MAX_FUTURE_BLOCK_TIME` (15 minutes) past a node's clock, and must
/// be stamped past the median of the eleven before it (about six blocks
/// back), so by choosing its timestamps a producer shortens its own window
/// by twenty minutes or so at most while blocks come about once a minute;
/// and a chain mined in private cannot be stamped past the moment it is
/// published, so it gets no more quota than the time it took. A block
/// stamped far ahead also makes the next block's target easier by ASERT,
/// and fork choice then credits every block for a week at most a quarter
/// above that easy one (`cap_work`): a chain that games its timestamps
/// cripples its own weight.
pub const CAP_WINDOW_SECS: u64 = CAP_WINDOW as u64 * super::types::TARGET_BLOCK_TIME;
/// A block stamped as far ahead as nodes accept cannot age out signatures
/// made just now: the window outlasts the future limit.
const _: () = assert!(CAP_WINDOW_SECS > super::types::MAX_FUTURE_BLOCK_TIME);
/// Fork choice credits a block with at most a quarter more than the lowest
/// work among its chain's previous `WORK_CAP_WINDOW` blocks (`cap_work`).
///
/// The per-bond cap counts blocks, not work. Without this, an attacker with
/// `r` times the honest hashrate could let ASERT raise its private chain's
/// difficulty, which takes hours, and then fill each quota slot with `r` times
/// the work of an honest block: a day-long rewrite would need about `1/r` of
/// the bonds. A fork younger than the window inherits its floor from the
/// history it shares with the honest chain, so extra hashrate buys it no
/// weight: outweighing the honest chain takes more full-weight blocks, and so
/// more bonds. Honest growth faster than a quarter in a window is credited
/// late, and alike on every branch that shares the window.
#[cfg(not(feature = "fast-mining"))]
pub const WORK_CAP_WINDOW: usize = 7 * 24 * 60;
/// Test and devnet builds use four signer windows, so a test can reach the
/// cap and see a low block leave the window.
#[cfg(feature = "fast-mining")]
pub const WORK_CAP_WINDOW: usize = 4 * CAP_WINDOW;
/// The cap is the window's lowest work plus `1 / WORK_CAP_HEADROOM` of it.
pub const WORK_CAP_HEADROOM: u128 = 4;
/// How far past the block's estimated midstate height a registration may lock
/// its coin, so a forged registration expires instead of holding a quota slot
/// forever.
pub const MAX_BOND_HORIZON: u64 = 365 * 24 * 60;

// --- Per-bond GCRA escalator (Candidate v3) ---------------------------------

/// First height at which a block's proof of work is judged against its
/// producer's **escalated** target ([`escalated_target`]) as well as the base
/// ASERT one: the per-bond GCRA escalator, Candidate v3.
///
/// From here a valid block must beat the base target its header claims — so
/// fork choice, `depth`, `cap_work`, `registration_work` and headers-first sync
/// are untouched — *and* that target divided by `2^p`, where `p` is the
/// premium its bond's recent cadence has built up ([`escalation_state`]), less
/// the relief a block stamped well after its parent's newest header earns
/// ([`gap_relief`]). The premium only ever hardens: a bond that signs faster
/// than one block per `I_MULT × N` seconds works progressively harder, up to
/// `E_MAX` bits (256×), and nothing it does makes the chain easier.
///
/// Like [`OVER_CAP_INVALID_FROM`] this is a hard fork: every node, pool and
/// merge miner has to run a release that carries the height before the chain
/// reaches it.
///
/// Mainnet activates at 95,000: 8,000 blocks (about five and a half days of
/// 60 s blocks) after `H_PQ`, where the reward is already minted by the PQ
/// coinbase and the legacy half mints nothing, so the escalator never meets a
/// legacy coinbase. The gap is the time a producer needs to hear of the height
/// and register the bonds its hashrate asks for.
#[cfg(not(feature = "fast-mining"))]
pub const ESCALATE_FROM: u64 = 95_000;
/// Test and devnet builds activate it after [`OVER_CAP_INVALID_FROM`], high
/// enough that the chains the existing tests build stay on the old rules.
#[cfg(feature = "fast-mining")]
pub const ESCALATE_FROM: u64 = 256;
const _: () = assert!(ESCALATE_FROM > OVER_CAP_INVALID_FROM);
/// Mainnet's height must also be past `H_PQ`, so that a block at it is judged
/// on its proof of work alone: before the PQ switch a signed block's reward
/// is still the legacy coinbase's, which the escalator's fork does not touch.
#[cfg(not(feature = "fast-mining"))]
const _: () = assert!(ESCALATE_FROM > super::turnstile::H_PQ);
/// The window must fit inside the headers a snapshot carries, or a node that
/// boots from one could never rebuild more than part of it. Mainnet keeps
/// `SNAPSHOT_HEADERS` (10,080) = the window + 1,440 spare for the eleven-header
/// median lookback and a reorg.
#[cfg(not(feature = "fast-mining"))]
const _: () = assert!(
    super::snapshot::SNAPSHOT_HEADERS >= ESCALATE_WINDOW + super::types::MEDIAN_TIME_PAST_WINDOW,
    "the escalator's window does not fit in a snapshot's headers"
);

/// How many blocks back the GCRA fold reads, and so how many
/// `(signer, parent MTP-11)` entries the state keeps. A fixed count, not a
/// time: the fold is a pure function of the window, which storage and
/// snapshots rebuild from headers they already hold. `SNAPSHOT_HEADERS`
/// (10,080 on mainnet) leaves 1,440 spare for the 11-header MTP lookback and
/// reorgs.
pub const ESCALATE_WINDOW: usize = 8_640;
/// The ideal interval between one bond's blocks, in seconds, per eligible
/// bond: `I = I_MULT × N`. With `N` bonds the network may produce a block
/// every 40 s (`h = 60 / 40 = 1.5` the schedule), which is the headroom the
/// escalator leaves before it bites.
pub const I_MULT: u64 = 40;
/// The burst allowance, in multiples of `I`: a bond may bunch `B` blocks
/// worth of lateness before it starts paying premium.
pub const B_MULT: u64 = 4;
/// The premium ceiling, in bits: 2^8 = 256× the base work.
pub const E_MAX: u64 = 8;
/// How far past its parent's newest header a block may be stamped before it
/// earns relief: `2 × MAX_FUTURE_BLOCK_TIME` (30 minutes). Inside this, a
/// backdate-then-forwarddate sandwich buys nothing: the anchor is the newest
/// header, and timestamps must already exceed the parent's MTP-11.
pub const GAP_GRACE: u64 = 2 * super::types::MAX_FUTURE_BLOCK_TIME;
/// Seconds of gap per bit of relief: the full `E_MAX` bits arrive at
/// `GAP_GRACE + E_MAX × GAP_TAU` (34 minutes).
pub const GAP_TAU: u64 = 30;

/// The parent-fixed inputs of the escalator: everything a block's premium is
/// judged against, computed from the parent alone, before the relay is
/// extended and before the block's own registrations join the set.
///
/// `N` is the count of eligible bonds that are **in use** — that signed at
/// least one block of the parent's signer window — which is what sets `I`: it
/// is taken before this block's registrations so that a block cannot register
/// a bond and immediately dilute its own premium, and before the block exists
/// at all, so it is the same whoever signs it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Escalation {
    /// Median-time-past of the parent: the MTP-11 the block must be stamped
    /// after, and the reference the fold measures lateness against.
    pub cand_mtp: u64,
    /// Eligible bonds in use at `cand_mtp + 1` (those that signed a block of
    /// the parent's trailing [`CAP_WINDOW`]-block signer window), at least 1.
    pub n: u64,
    /// Whether the escalator is active at this block's height.
    pub active: bool,
}

impl Escalation {
    /// `I`: the ideal seconds between one bond's blocks.
    pub fn i_secs(&self) -> u64 {
        I_MULT.saturating_mul(self.n)
    }
    /// `B`: the burst allowance in seconds.
    pub fn b_secs(&self) -> u64 {
        B_MULT.saturating_mul(self.i_secs())
    }
    /// `D_max`: how far the fold's arrival time may run past the burst.
    pub fn d_max(&self) -> u64 {
        E_MAX.saturating_mul(self.i_secs())
    }
}

/// What [`MinerBond::signer_for`] needs to choose by the escalator: the
/// window to fold over and the block's parent-fixed inputs.
pub type EscalationView<'a> = (&'a im::Vector<(Option<[u8; 32]>, u64)>, &'a Escalation);

/// The bonds in use for the escalator's `N`: the bonds of `bonds` eligible at
/// `block_timestamp` that signed at least one block of `signers`, the parent's
/// signer window ([`super::types::State::recent_signers`], the last
/// [`CAP_WINDOW`] blocks of the chain, `None` for an unsigned block).
///
/// Counted in blocks, **not** aged by time, for the reason [`bonds_in_use`]
/// gives for the cap: a window aged by timestamps can be *waited out*. A
/// producer that parks the chain, or mines one in private, for a day would see
/// every other bond's signatures flush out of `in_use` while their blocks
/// stayed in the window, so `N` — and `I` with it — would collapse to whatever
/// the producer itself signs, and every honest bond that had been signing at
/// the schedule would start owing premium. Only new blocks move a window
/// counted in blocks, and producing them costs the work the network's hashrate
/// is.
pub fn bonds_in_use_window(
    signers: &im::Vector<Option<[u8; 32]>>,
    bonds: &BondSet,
    block_timestamp: u64,
) -> usize {
    let mut seen = std::collections::HashSet::new();
    let mut in_use = 0;
    for id in signers.iter().flatten() {
        if seen.insert(*id) && bonds.get(id).is_some_and(|e| e.eligible_at(block_timestamp)) {
            in_use += 1;
        }
    }
    in_use
}

/// [`Escalation`] for the block at `height` on `bonds`, from the timestamps of
/// its ancestors and the parent's signer window. The one definition, called by
/// `state::apply_batch` and `template::build_template_relayed` alike, so a
/// producer and a validator cannot disagree about `N`.
///
/// `N` counts only the eligible bonds **in use** ([`bonds_in_use_window`]),
/// floored at 1. Counting every eligible bond instead makes `I = I_MULT × N` a
/// count of registrations rather than of miners, so the ideal interval moves
/// whenever idle bonds come and go: a set that thins out — expiries, a relay
/// fork that revokes bonds, or a griefing set withdrawn — drops `I` by the same
/// factor, and producers signing at the old pace start owing premium at once.
/// The chain then stalls while ASERT relaxes `batch.target` to compensate,
/// which is what made idle bonds a lever on everyone else's difficulty.
///
/// Strictly a function of the parent: `bonds`, `signers`, and the ancestor
/// timestamps that fix `cand_mtp`. Nothing here reads the block's own
/// timestamp or signer, so `N` is fixed before any work is ground.
pub fn escalation_inputs(
    bonds: &BondSet,
    signers: &im::Vector<Option<[u8; 32]>>,
    previous_timestamps: &[u64],
    height: u64,
) -> Escalation {
    let cand_mtp = super::state::median_time_floor(previous_timestamps).unwrap_or(0);
    let floor_ts = cand_mtp.saturating_add(1);
    let n = bonds_in_use_window(signers, bonds, floor_ts).max(1) as u64;
    Escalation {
        cand_mtp,
        n,
        active: height >= ESCALATE_FROM,
    }
}

/// The pure, deterministic GCRA fold over one bond's blocks in the window:
/// its theoretical arrival time and the premium (16.16 fixed point) that
/// implies for a block `cand_mtp` stamped now.
///
/// No per-bond state is persisted: the fold is a function of the window, which
/// every node rebuilds from headers. `None` (an unsigned block) has no bond,
/// so no premium and no escalation.
pub fn escalation_state(
    window: &im::Vector<(Option<[u8; 32]>, u64)>,
    signer: Option<[u8; 32]>,
    esc: &Escalation,
) -> (u64, u64) {
    let Some(id) = signer else {
        return (0, 0);
    };
    let (i_secs, b_secs, d_max) = (esc.i_secs(), esc.b_secs(), esc.d_max());
    let mut x: u64 = 0;
    for (s, mtp_k) in window.iter() {
        if *s != Some(id) {
            continue;
        }
        let mtp_k = *mtp_k;
        x = x
            .max(mtp_k)
            .saturating_add(i_secs)
            .min(mtp_k.saturating_add(b_secs).saturating_add(d_max));
    }
    let debt = x.saturating_sub(esc.cand_mtp.saturating_add(b_secs));
    let p_fp = (((debt as u128) << 16) / (i_secs as u128)).min((E_MAX as u128) << 16) as u64;
    (x, p_fp)
}

/// Relief for a block stamped well after its parent's newest header, in 16.16
/// fixed point, capped at [`E_MAX`] bits.
///
/// The anchor is the maximum of the parent's last eleven timestamps — the same
/// eleven `median_time_floor` reads, so a caller that passes a longer history
/// than the timestamp rule needs cannot be moved by an older outlier.
pub fn gap_relief(previous_timestamps: &[u64], ts_cand: u64) -> u64 {
    let anchor_ts = previous_timestamps
        .iter()
        .rev()
        .take(super::types::MEDIAN_TIME_PAST_WINDOW)
        .copied()
        .max()
        .unwrap_or(0);
    let gap = ts_cand.saturating_sub(anchor_ts);
    (((gap.saturating_sub(GAP_GRACE) as u128) << 16) / (GAP_TAU as u128))
        .min((E_MAX as u128) << 16) as u64
}

/// The premium a block signed by `signer` pays: the fold's premium less the
/// gap relief, floored at zero. Never negative: relief cannot make a block
/// easier than the base target.
pub fn escalated_premium(
    window: &im::Vector<(Option<[u8; 32]>, u64)>,
    signer: Option<[u8; 32]>,
    esc: &Escalation,
    previous_timestamps: &[u64],
    ts_cand: u64,
) -> u64 {
    if !esc.active {
        return 0;
    }
    let (_, p_fp) = escalation_state(window, signer, esc);
    p_fp.saturating_sub(gap_relief(previous_timestamps, ts_cand))
}

/// `base_target × 2^(-p_fp / 65536)`, in the same 16.16 fixed-point idiom as
/// ASERT (`state::asert_target`), clamped to `1..=base_target`.
///
/// The identity at `p_fp == 0` is exact, so a block with no premium is judged
/// against the base target bit for bit, and the result is monotone
/// non-increasing in `p_fp`: more premium is always more work, never less.
pub fn escalated_target(base_target: &[u8; 32], p_fp: u64) -> [u8; 32] {
    if p_fp == 0 {
        return *base_target;
    }
    let shifts = (p_fp >> 16) as usize;
    let frac = p_fp & 0xFFFF;
    // 2^(frac/65536) in 16.16, the polynomial ASERT uses. The premium divides
    // by it, so this is 2^(-frac/65536) to the same precision.
    let mut factor = 65536u64;
    factor += (frac * 45426) >> 16;
    factor += (frac * frac * 15746) >> 32;
    factor += (frac * frac * frac * 3643) >> 48;

    let t = U256::from_big_endian(base_target);
    let f = U256::from(factor);
    let one = U256::from(65536u64);
    // t * 65536 / factor, without overflowing `t * 65536`.
    let mut target = t / f * one + (t % f) * one / f;
    if shifts >= 256 {
        target = U256::zero();
    } else {
        target >>= shifts;
    }
    let ceiling = U256::from_big_endian(&[0xff; 32]);
    target = target.min(ceiling);
    if target.is_zero() {
        target = U256::one();
    }
    target.to_big_endian()
}

/// Full-weight blocks one bond may sign per `CAP_WINDOW` while `sharing`
/// bonds share the window: an equal share, never below `1 / CAP_K`.
fn cap_among(sharing: usize) -> usize {
    CAP_WINDOW.div_ceil(sharing.clamp(1, CAP_K))
}

/// Full-weight blocks one bond may sign per `CAP_WINDOW` below
/// [`OVER_CAP_INVALID_FROM`]: an equal share among the bonds eligible at
/// `block_timestamp`, never below `1 / CAP_K`. Counting registered bonds
/// rather than recent signers keeps an attacker's private chain, where only
/// the attacker signs, under the same cap. From that height the share is
/// among the bonds in use instead ([`signer_cap_in`]); this stays the cap of
/// every block below it.
pub fn signer_cap(bonds: &BondSet, block_timestamp: u64) -> usize {
    let eligible = bonds
        .values()
        .filter(|e| e.eligible_at(block_timestamp))
        .count();
    cap_among(eligible)
}

/// The bonds in use for a block signed by `signer` and stamped
/// `block_timestamp`, with `window` its signer window with it already
/// counted (as [`credit_in_window`] leaves it): the bonds of `bonds` eligible
/// at that time that signed at least one *other* block of the window, one of
/// the [`CAP_WINDOW`]` - 1` blocks before it. From [`OVER_CAP_INVALID_FROM`]
/// the cap is an equal share of the window among these ([`signer_cap_in`]).
///
/// The block itself never counts, so the figure is the same whoever signs
/// it ([`next_bonds_in_use`] works it out before the block exists), and a
/// bond comes into use with its first block and leaves it once its last has
/// left the window. Counted in blocks, not aged by time: on a chain mined in
/// private, the bonds that signed the blocks it forked from stay in use, and
/// so keep the private chain's cap down, until the private chain itself has
/// pushed their blocks out of the window. The aging of `n`
/// ([`signed_in_window`]) is still what keeps the chain moving: a bond that
/// stops mining stays in use while its blocks are in the window, and only
/// new blocks can move a window counted in blocks.
pub fn bonds_in_use(
    window: SignerWindow,
    signer: Option<[u8; 32]>,
    bonds: &BondSet,
    block_timestamp: u64,
) -> usize {
    window
        .counts
        .iter()
        .filter(|(id, signed)| **signed > u32::from(signer.as_ref() == Some(*id)))
        .filter(|(id, _)| {
            bonds
                .get(id)
                .is_some_and(|e| e.eligible_at(block_timestamp))
        })
        .count()
}

/// The cap the block at `height`, stamped `block_timestamp` and signed by
/// `signer`, is judged against, for validity ([`check_signer_cap`]), weight
/// ([`credit_in_window`]) and pay ([`subsidy_for`]) alike. `window` is its
/// signer window with it already counted, as [`credit_in_window`] leaves it,
/// and `bonds` the set as the block leaves it.
///
/// Below [`OVER_CAP_INVALID_FROM`] it is [`signer_cap`], a share among every
/// eligible bond. From it, an equal share among the bonds in use
/// ([`bonds_in_use`]), never below `1 / CAP_K`: a registered bond that signs
/// nothing no longer lowers every other bond's cap, so the bonds in use can
/// always cover the window between them, and the chain keeps its pace
/// (`CAP_WINDOW` blocks a day) however many registered bonds sit idle. Only
/// ever a loosening of [`signer_cap`]: the bonds in use are some of the
/// eligible ones, so the cap is at least as high.
pub fn signer_cap_in(
    window: SignerWindow,
    signer: Option<[u8; 32]>,
    bonds: &BondSet,
    height: u64,
    block_timestamp: u64,
) -> usize {
    signer_cap_in_from(
        OVER_CAP_INVALID_FROM,
        window,
        signer,
        bonds,
        height,
        block_timestamp,
    )
}

/// [`signer_cap_in`] with the activation height given, so tests can pin the
/// boundary on any build.
fn signer_cap_in_from(
    from: u64,
    window: SignerWindow,
    signer: Option<[u8; 32]>,
    bonds: &BondSet,
    height: u64,
    block_timestamp: u64,
) -> usize {
    if height < from {
        return signer_cap(bonds, block_timestamp);
    }
    cap_among(bonds_in_use(window, signer, bonds, block_timestamp))
}

/// [`bonds_in_use`] for the next block, stamped `block_timestamp`, before it
/// exists: the bonds of `bonds` eligible at that time that signed any of the
/// last [`CAP_WINDOW`]` - 1` blocks of `signers` (the oldest leaves as the
/// block joins). The same whoever signs the block.
pub fn next_bonds_in_use(
    signers: &im::Vector<Option<[u8; 32]>>,
    bonds: &BondSet,
    block_timestamp: u64,
) -> usize {
    let skip = signers.len().saturating_sub(CAP_WINDOW - 1);
    let in_window: std::collections::HashSet<&[u8; 32]> =
        signers.iter().skip(skip).flatten().collect();
    in_window
        .into_iter()
        .filter(|id| {
            bonds
                .get(id)
                .is_some_and(|e| e.eligible_at(block_timestamp))
        })
        .count()
}

/// The cap the next block, at `height` and stamped `block_timestamp`, will
/// be judged against, whoever signs it ([`signer_cap_in`]), worked out from
/// the signers of the blocks before it, with `bonds` the set the block will
/// leave behind. The explorer and `GET /bonds` show it; a producer's
/// template applies the same rule through [`check_signer_cap`].
pub fn next_signer_cap(
    signers: &im::Vector<Option<[u8; 32]>>,
    bonds: &BondSet,
    height: u64,
    block_timestamp: u64,
) -> usize {
    if !over_cap_invalid_at(height) {
        return signer_cap(bonds, block_timestamp);
    }
    cap_among(next_bonds_in_use(signers, bonds, block_timestamp))
}

/// The coinbase subsidy a signed block may mint: the whole `reward` while its
/// bond has signed at most `cap` of the last [`CAP_WINDOW`] blocks, and
/// `reward × cap / n` (rounded down) once it has signed `n > cap` of them,
/// this block included.
///
/// This is the pay-side of the test fork choice already applies to work: the
/// same `n > signer_cap` that drops an over-cap block to a [`sliver`]
/// ([`credit_in_window`]) tapers what it may mint, so a producer earns the
/// full reward only by spreading its hashrate over enough bonds. The curve is
/// smooth — at `n == cap + 1` the loss is one part in `n`, so there is no
/// cliff to stop mining at, or to switch keys to dodge.
///
/// The withheld part is **not** redistributed: it is never minted at all, so
/// the chain's supply ends below the emission schedule by the sum of every
/// block's withholding. Callers leave unsigned blocks and blocks stamped
/// before [`EARLY_BONDS_UNTIL`] untapered.
///
/// Integer maths throughout, in `u128` so the product cannot overflow: a
/// signed over-cap block has `n >= 2`, so the division is always defined.
pub fn capped_subsidy(reward: u64, n: usize, cap: usize) -> u64 {
    if n <= cap {
        return reward;
    }
    ((reward as u128 * cap as u128) / n as u128) as u64
}

/// The per-bond window a block is judged by, with that block already counted,
/// as [`credit_in_window`] leaves it: the signers of the last [`CAP_WINDOW`]
/// blocks and their timestamps, oldest first and this block last, and how
/// many of them each bond signed.
#[derive(Clone, Copy, Debug)]
pub struct SignerWindow<'a> {
    pub signers: &'a im::Vector<Option<[u8; 32]>>,
    pub times: &'a im::Vector<u64>,
    pub counts: &'a im::HashMap<[u8; 32], u32>,
}

/// The latest timestamp a block may carry and no longer count in the window
/// of a block stamped `block_timestamp`: [`CAP_WINDOW_SECS`] before it.
fn aged_at(block_timestamp: u64) -> u64 {
    block_timestamp.saturating_sub(CAP_WINDOW_SECS)
}

/// `n` for the block at `height`, stamped `block_timestamp` and signed by
/// `id`: how many blocks of its window `id` signed, this block included.
/// What the cap is tested against, for validity ([`check_signer_cap`]), for
/// weight ([`credit_in_window`]) and for pay ([`subsidy_for`]) alike.
///
/// Below [`OVER_CAP_INVALID_FROM`] the window is the last [`CAP_WINDOW`]
/// blocks. From it, those blocks less any stamped [`CAP_WINDOW_SECS`] or more
/// before this one: a signature counts while it is both among the last
/// [`CAP_WINDOW`] blocks and less than a day older than the block judged.
/// Blocks of the window stamped *after* this one (the median-time rule allows
/// it) still count. In normal running the two limits fall together, a day of
/// blocks on schedule; the time limit binds only when blocks come slower than
/// that, which is exactly when counting blocks alone would stall.
pub fn signed_in_window(
    window: SignerWindow,
    id: &[u8; 32],
    height: u64,
    block_timestamp: u64,
) -> usize {
    signed_in_window_from(OVER_CAP_INVALID_FROM, window, id, height, block_timestamp)
}

/// [`signed_in_window`] with the activation height given, so tests can pin
/// the boundary on any build.
fn signed_in_window_from(
    from: u64,
    window: SignerWindow,
    id: &[u8; 32],
    height: u64,
    block_timestamp: u64,
) -> usize {
    let n = window.counts.get(id).copied().unwrap_or(0) as usize;
    if height < from {
        return n;
    }
    let aged = aged_at(block_timestamp);
    let stale = window
        .signers
        .iter()
        .zip(window.times.iter())
        .filter(|(signer, time)| signer.as_ref() == Some(id) && **time <= aged)
        .count();
    n.saturating_sub(stale)
}

/// What each bond has already signed of the window a block at `height`
/// stamped `block_timestamp` would be judged by, not counting that block:
/// the last [`CAP_WINDOW`]` - 1` blocks of `signers` and `times` (the oldest
/// leaves as the block joins), less, from [`OVER_CAP_INVALID_FROM`], those
/// stamped [`CAP_WINDOW_SECS`] or more before it. A bond may sign that block
/// while its figure here is under its [`signer_cap`]. Producers choose their
/// signer by this, and the explorer shows it.
pub fn quota_used(
    signers: &im::Vector<Option<[u8; 32]>>,
    times: &im::Vector<u64>,
    height: u64,
    block_timestamp: u64,
) -> im::HashMap<[u8; 32], u32> {
    let skip = signers.len().saturating_sub(CAP_WINDOW - 1);
    let ages = over_cap_invalid_at(height);
    let aged = aged_at(block_timestamp);
    let mut used = im::HashMap::new();
    for (signer, time) in signers.iter().zip(times.iter()).skip(skip) {
        if let Some(id) = signer {
            if !(ages && *time <= aged) {
                *used.entry(*id).or_insert(0) += 1;
            }
        }
    }
    used
}

/// What the block at `height` may mint, which is the whole of the taper rule
/// in one place: the scheduled reward for an unsigned block or one stamped
/// before the mainnet switch, and [`capped_subsidy`] of it for a signed block
/// from the switch on.
///
/// `window` must be the signer window **with this block already counted**,
/// as [`credit_in_window`] leaves it, so [`signed_in_window`] is `n`; `bonds`
/// is the set as the block leaves it, the same one the cap
/// ([`signer_cap_in`]) was taken against.
/// Three places have to agree on this figure exactly -- the node applying a
/// block, storage replaying one, and a producer's template paying its own
/// coinbase -- and a disagreement is a chain split, so they all call this
/// rather than keeping a copy of the rule. From [`OVER_CAP_INVALID_FROM`] a
/// valid block is never over its cap, so this is the whole reward there.
pub fn subsidy_for(
    signer: Option<[u8; 32]>,
    window: SignerWindow,
    bonds: &BondSet,
    height: u64,
    block_timestamp: u64,
) -> u64 {
    let reward = super::types::block_reward(height);
    // From ESCALATE_FROM the per-bond cap is replaced by the escalator, which
    // a producer pays in proof of work (`escalated_target`): a valid block
    // mints the schedule's whole reward and nothing is withheld, so the burn
    // is zero there. (On mainnet the height is past `H_PQ`, where the legacy
    // half mints nothing at all, so this only matters to test builds.)
    if height >= ESCALATE_FROM {
        return reward;
    }
    match signer {
        Some(id) if block_timestamp >= EARLY_BONDS_UNTIL => {
            let n = signed_in_window(window, &id, height, block_timestamp);
            let cap = signer_cap_in(window, signer, bonds, height, block_timestamp);
            capped_subsidy(reward, n, cap)
        }
        _ => reward,
    }
}

/// Whether an over-cap block at `height` is invalid rather than tapered:
/// from [`OVER_CAP_INVALID_FROM`] on.
pub fn over_cap_invalid_at(height: u64) -> bool {
    height >= OVER_CAP_INVALID_FROM
}

/// The consensus half of [`OVER_CAP_INVALID_FROM`]: from that height, a
/// signed block is invalid when its bond has signed more than its cap
/// ([`signer_cap_in`], a share among the bonds in use) of its window
/// ([`signed_in_window`]): the last [`CAP_WINDOW`] blocks, less those stamped
/// [`CAP_WINDOW_SECS`] or more before it.
///
/// `window` must be the signer window **with this block already counted**,
/// as [`credit_in_window`] leaves it; `bonds` is the set as the block leaves
/// it, registrations included, the same one the cap is taken against for the
/// taper ([`subsidy_for`]) and the sliver. So the test is exactly the one
/// those apply -- `n > cap` on the same `n` and the same cap -- and a block
/// at the cap (`n == cap`) is valid and counts in full, while the first past
/// it (`n == cap + 1`) is not. There is no allowance for luck: a producer
/// that wants to mine more than its cap registers more bonds, or waits for
/// its signatures to leave the window.
///
/// Unsigned blocks are untouched: whether a block may be unsigned is
/// `BONDED_MINING_FROM`'s rule, checked before this, and an unsigned block
/// never counts against a bond's cap, nor puts any bond in use.
///
/// The node applying a block (`state::apply_batch`) and a producer building
/// one (`template::build_template_*`) both call this, so they cannot disagree
/// on what a valid block is.
pub fn check_signer_cap(
    signer: Option<[u8; 32]>,
    window: SignerWindow,
    bonds: &BondSet,
    height: u64,
    block_timestamp: u64,
) -> Result<()> {
    check_signer_cap_from(
        OVER_CAP_INVALID_FROM,
        signer,
        window,
        bonds,
        height,
        block_timestamp,
    )
}

/// [`check_signer_cap`] with the activation height given, so tests can pin
/// the boundary on any build.
fn check_signer_cap_from(
    from: u64,
    signer: Option<[u8; 32]>,
    window: SignerWindow,
    bonds: &BondSet,
    height: u64,
    block_timestamp: u64,
) -> Result<()> {
    let Some(id) = signer else {
        return Ok(());
    };
    if height < from {
        return Ok(());
    }
    let n = signed_in_window_from(from, window, &id, height, block_timestamp);
    let cap = signer_cap_in_from(from, window, signer, bonds, height, block_timestamp);
    if n > cap {
        bail!(
            "block {height} is over its bond's cap: bond {} has signed {n} of its window (the \
             last {} blocks, less any stamped {}s or more before this one), this one included, \
             against a cap of {cap}, its share among the {} eligible bonds that signed the \
             window's other blocks; from height {from} an over-cap block is invalid",
            hex::encode(id),
            CAP_WINDOW,
            CAP_WINDOW_SECS,
            bonds_in_use(window, signer, bonds, block_timestamp)
        );
    }
    Ok(())
}

/// Whether any registered bond could sign a block timestamped
/// `block_timestamp`. From [`BONDED_MINING_FROM`] a block must be signed
/// exactly when one could.
pub fn any_can_sign(bonds: &BondSet, block_timestamp: u64) -> bool {
    bonds.values().any(|e| e.eligible_at(block_timestamp))
}

/// What fork choice credits an over-cap or unsigned block: a sliver of its
/// work, never zero, so a longer chain is always a heavier one.
pub fn sliver(work: u128) -> u128 {
    (work / OVER_CAP_WORK_DIVISOR).max(1)
}

/// Records a block in the fork-choice windows and returns the work it adds to
/// its chain's weight: its work as far as [`cap_work`] allows, all of that
/// while the bond has signed at most its cap ([`signer_cap_in`]) of its
/// window, this block included ([`signed_in_window`]), and a sliver beyond
/// (never zero, so a longer chain is always a heavier one). From
/// [`BONDED_MINING_FROM`] an unsigned block adds only the sliver.
/// `state.height` is the block's own height.
pub fn credit_work(
    state: &mut super::types::State,
    signer: Option<[u8; 32]>,
    work: u128,
    block_timestamp: u64,
) -> u128 {
    let work = cap_work(&mut state.work_floor, state.height, work);
    credit_in_window(
        &mut state.recent_signers,
        &mut state.recent_times,
        &mut state.signer_counts,
        &state.bonds,
        state.height,
        signer,
        work,
        block_timestamp,
    )
}

/// The work fork choice may credit the block at `height`: at most the lowest
/// work among the previous `WORK_CAP_WINDOW` blocks plus a quarter of it.
/// Then adds the block's own work to the window.
///
/// `floor` holds `(height, work)` pairs from the window, oldest first, with
/// work strictly rising: each is a block no later block has undercut, so the
/// front is the window's minimum and every update is amortised O(1). It is
/// left holding exactly the window the next block will see, so a window
/// rebuilt from stored blocks is identical. An empty window (before genesis)
/// caps nothing. Storage replays blocks through this on its own copy and must
/// weigh each one exactly as the node did.
pub fn cap_work(floor: &mut im::Vector<(u64, u128)>, height: u64, work: u128) -> u128 {
    fn keep_window_of(floor: &mut im::Vector<(u64, u128)>, height: u64) {
        let oldest = height.saturating_sub(WORK_CAP_WINDOW as u64);
        while floor.front().is_some_and(|&(h, _)| h < oldest) {
            floor.pop_front();
        }
    }
    keep_window_of(floor, height);
    let credited = match floor.front() {
        Some(&(_, low)) => work.min(low.saturating_add(low / WORK_CAP_HEADROOM)),
        None => work,
    };
    while floor.back().is_some_and(|&(_, w)| w >= work) {
        floor.pop_back();
    }
    floor.push_back((height, work));
    keep_window_of(floor, height + 1);
    credited
}

/// The per-bond half of [`credit_work`], on a bare window, for the block at
/// `height` stamped `block_timestamp`: records its signer and timestamp
/// (`recent` and `times` stay the same length, oldest first) and returns the
/// work it adds. Storage replays blocks onto its own records and must weigh
/// each one exactly as the node did.
#[allow(clippy::too_many_arguments)]
pub fn credit_in_window(
    recent: &mut im::Vector<Option<[u8; 32]>>,
    times: &mut im::Vector<u64>,
    counts: &mut im::HashMap<[u8; 32], u32>,
    bonds: &BondSet,
    height: u64,
    signer: Option<[u8; 32]>,
    work: u128,
    block_timestamp: u64,
) -> u128 {
    debug_assert_eq!(
        recent.len(),
        times.len(),
        "the window's two halves move together"
    );
    recent.push_back(signer);
    times.push_back(block_timestamp);
    if let Some(id) = signer {
        let count = counts.get(&id).copied().unwrap_or(0);
        counts.insert(id, count + 1);
    }
    while recent.len() > CAP_WINDOW {
        times.pop_front();
        if let Some(Some(old)) = recent.pop_front() {
            match counts.get(&old).copied() {
                Some(count) if count > 1 => {
                    counts.insert(old, count - 1);
                }
                _ => {
                    counts.remove(&old);
                }
            }
        }
    }
    let window = SignerWindow {
        signers: recent,
        times,
        counts,
    };
    match signer {
        // From ESCALATE_FROM a signed block's premium is paid in proof of work
        // (`escalated_target`), not in forfeited weight: it credits the full
        // base work, never the escalated work (which would move `depth`,
        // `cap_work` and headers-first sync) and never the sliver.
        Some(_) if height >= ESCALATE_FROM => work,
        Some(id)
            if signed_in_window(window, &id, height, block_timestamp)
                > signer_cap_in(window, signer, bonds, height, block_timestamp) =>
        {
            sliver(work)
        }
        None if height >= BONDED_MINING_FROM => sliver(work),
        _ => work,
    }
}

/// Whether the block at `height` could add `credited` to its chain's weight,
/// given `creditable`, its work as far as the work cap allows ([`cap_work`]):
/// for a signed block, all of that or, below [`OVER_CAP_INVALID_FROM`], the
/// sliver an over-cap block adds (from that height an over-cap block is
/// invalid, so a signed block can only add all of it); for an unsigned one,
/// the sliver from [`BONDED_MINING_FROM`] and all of it before
/// ([`credit_in_window`]). Headers-first sync checks claimed chain weights
/// with this (the work window is in the headers; the bond set is not, so
/// below the activation height which of a signed block's two is right is
/// settled when the block is applied).
pub fn credit_possible(creditable: u128, signed: bool, height: u64, credited: u128) -> bool {
    match (signed, height >= BONDED_MINING_FROM) {
        (true, _) if over_cap_invalid_at(height) => credited == creditable,
        (true, _) => credited == creditable || credited == sliver(creditable),
        (false, true) => credited == sliver(creditable),
        (false, false) => credited == creditable,
    }
}

/// Rebuilds the window from the signers and timestamps of the blocks before
/// `state`, oldest first (storage does this after loading or rewinding, and
/// snapshots after verifying: both from the headers, which carry both).
pub fn rebuild_signer_window(
    state: &mut super::types::State,
    blocks: impl IntoIterator<Item = (Option<[u8; 32]>, u64)>,
) {
    state.recent_signers = im::Vector::new();
    state.recent_times = im::Vector::new();
    state.signer_counts = im::HashMap::new();
    for (signer, timestamp) in blocks {
        credit_in_window(
            &mut state.recent_signers,
            &mut state.recent_times,
            &mut state.signer_counts,
            &state.bonds,
            0,
            signer,
            0,
            timestamp,
        );
    }
}

/// Rebuilds the escalator's window (`State::escalation_window`) from the
/// headers before `state`, oldest first, exactly as [`rebuild_signer_window`]
/// does for the cap.
///
/// `blocks` is `(height, signer, timestamp)`. **Every** timestamp feeds the
/// median, so an entry at the activation height is measured against the same
/// eleven ancestors the validator used, whatever the caller's range started at;
/// only blocks at or after [`ESCALATE_FROM`] join the window, which is why a
/// burst before the fork cannot carry debt across it.
pub fn rebuild_escalation_window(
    state: &mut super::types::State,
    blocks: impl IntoIterator<Item = (u64, Option<[u8; 32]>, u64)>,
) {
    let mut times: Vec<u64> = Vec::new();
    let mut entries: std::collections::VecDeque<(Option<[u8; 32]>, u64)> =
        std::collections::VecDeque::new();
    for (height, signer, timestamp) in blocks {
        let mtp = super::state::median_time_floor(&times).unwrap_or(0);
        if height >= ESCALATE_FROM {
            entries.push_back((signer, mtp));
            while entries.len() > ESCALATE_WINDOW {
                entries.pop_front();
            }
        }
        times.push(timestamp);
    }
    state.escalation_window = entries.into_iter().collect();
}

/// Rebuilds the work window from the `(height, work)` of the blocks before
/// `state`, oldest first (storage does this after loading or rewinding, and
/// snapshots after verifying). The window decides the chain weight the next
/// block must claim, so every block in it must be given: storage and
/// snapshots keep a full window of headers.
pub fn rebuild_work_floor(
    state: &mut super::types::State,
    works: impl IntoIterator<Item = (u64, u128)>,
) {
    state.work_floor = im::Vector::new();
    for (height, work) in works {
        cap_work(&mut state.work_floor, height, work);
    }
}

/// The cheap, stateful checks on a block's registrations, run before any
/// header's proof of work: not already registered, at least
/// [`registration_min_bond`] for the block's target and time, eligible at
/// the block's time (a bond that could never sign is not worth the space,
/// and one already pruned could otherwise come back), and locked no further
/// out than `MAX_BOND_HORIZON`.
///
/// The bond minimum is the block's own retargeted one, not the launch
/// minimum: this is the only place the retarget applies, which is what
/// leaves every bond already in the set priced as it was registered.
pub fn precheck_registrations(
    bonds: &BondSet,
    registrations: &[BondRegistration],
    midwimble_target: &[u8; 32],
    block_timestamp: u64,
) -> Result<()> {
    let horizon = est_midstate_height(block_timestamp).saturating_add(MAX_BOND_HORIZON);
    let min_bond = registration_min_bond(midwimble_target, block_timestamp);
    for registration in registrations {
        let id = registration.bond_id();
        if bonds.contains_key(&id) {
            bail!("bond {} is already registered", hex::encode(id));
        }
        let (value, bonded_until) = (
            registration.proof.coin.value,
            registration.proof.coin.script.bonded_until,
        );
        if value < min_bond {
            bail!(
                "bond {} locks {} units; a mining bond is at least {}{}",
                hex::encode(id),
                value,
                min_bond,
                if min_bond > min_mining_bond(block_timestamp) {
                    " at this block's difficulty"
                } else if EARLY_BONDS_UNTIL > 0 && !in_early_phase(block_timestamp) {
                    " now that the early phase is over"
                } else {
                    ""
                }
            );
        }
        if bonded_until > horizon {
            bail!(
                "bond {} is locked until midstate height {}; a registration may lock at most to {}",
                hex::encode(id),
                bonded_until,
                horizon
            );
        }
        if !eligible(value, bonded_until, block_timestamp) {
            bail!(
                "bond {} is not eligible at this block's time: its lock ends too soon",
                hex::encode(id)
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod cap_tests {
    use super::*;

    fn eligible_bond() -> BondEntry {
        BondEntry {
            mining_key: [0u8; 32],
            value: MIN_MINING_BOND,
            bonded_until: u64::MAX,
            proven_height: 0,
            proven_hash: [0; 32],
        }
    }

    /// A window given only as a tally, for testing the rule on its own: it
    /// holds no blocks, so nothing in it ages.
    struct Tally {
        signers: im::Vector<Option<[u8; 32]>>,
        times: im::Vector<u64>,
        counts: im::HashMap<[u8; 32], u32>,
    }

    impl Tally {
        fn of(counts: im::HashMap<[u8; 32], u32>) -> Self {
            Self {
                signers: im::Vector::new(),
                times: im::Vector::new(),
                counts,
            }
        }

        fn window(&self) -> SignerWindow<'_> {
            SignerWindow {
                signers: &self.signers,
                times: &self.times,
                counts: &self.counts,
            }
        }
    }

    /// A signed block adds all its work or, over its cap, a sliver; an
    /// unsigned one adds all of it before bonded mining begins and only the
    /// sliver after: nothing else.
    #[test]
    fn possible_credits() {
        let work = 1u128 << 40;
        let sliver = work / OVER_CAP_WORK_DIVISOR;
        let (bonded, before) = (BONDED_MINING_FROM, BONDED_MINING_FROM - 1);
        for h in [bonded, before] {
            assert!(credit_possible(work, true, h, work));
            // The over-cap sliver, only while over-cap blocks are valid.
            assert_eq!(
                credit_possible(work, true, h, sliver),
                !over_cap_invalid_at(h),
                "{h}"
            );
            for other in [0, sliver - 1, sliver + 1, work - 1, work + 1] {
                assert!(!credit_possible(work, true, h, other), "{other}");
                assert!(!credit_possible(work, false, h, other), "{other}");
            }
        }
        assert!(credit_possible(work, false, before, work));
        assert!(!credit_possible(work, false, before, sliver));
        assert!(credit_possible(work, false, bonded, sliver));
        assert!(
            !credit_possible(work, false, bonded, work),
            "an unsigned block counts for a sliver once bonded mining begins"
        );
        // Tiny work: the sliver is never zero, so a longer chain is heavier.
        assert!(credit_possible(1, true, bonded, 1));
        assert!(!credit_possible(1, true, bonded, 0));
        assert!(credit_possible(1, false, bonded, 1));
    }

    /// The same rule as the block's own weighing: an unsigned block in the
    /// bonded era is credited the sliver, before it all its work.
    #[test]
    fn unsigned_blocks_count_for_a_sliver_once_bonded_mining_begins() {
        let none = BondSet::default();
        let work = 1u128 << 30;
        for (height, expected) in [
            (BONDED_MINING_FROM, sliver(work)),
            (BONDED_MINING_FROM - 1, work),
        ] {
            let (mut recent, mut times, mut counts) =
                (im::Vector::new(), im::Vector::new(), im::HashMap::new());
            let credited = credit_in_window(
                &mut recent,
                &mut times,
                &mut counts,
                &none,
                height,
                None,
                work,
                0,
            );
            assert_eq!(credited, expected, "height {height}");
            assert!(credit_possible(work, false, height, credited));
            assert_eq!(recent.back(), Some(&None), "recorded as unsigned");
            assert!(counts.is_empty());
        }
        // Who could sign decides whether a block may be unsigned.
        let t = 1_800_000_000;
        let mut bonds = BondSet::default();
        assert!(!any_can_sign(&bonds, t));
        let edge = est_midstate_height(t) + min_remaining_bond_lock(t);
        bonds.insert(
            [7; 32],
            BondEntry {
                bonded_until: edge,
                ..eligible_bond()
            },
        );
        assert!(any_can_sign(&bonds, t));
        assert!(
            !any_can_sign(&bonds, t + 24 * 60 * 60),
            "a day later its lock is too short to sign"
        );
    }

    /// Revocation removes exactly the bonds proven above the fork.
    #[test]
    fn revocation_removes_bonds_proven_above_a_fork() {
        let at = |h: u64| BondEntry {
            proven_height: h,
            ..eligible_bond()
        };
        let mut set: BondSet = (0..10).map(|i| (bond_id(i), at(100 + i as u64))).collect();
        let revoked = set.revoke_above(104);
        let ids: Vec<[u8; 32]> = revoked.iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, (5..10).map(bond_id).collect::<Vec<_>>());
        assert_eq!(set.len(), 5);
        assert!(set.revoke_above(104).is_empty());
    }

    /// A distinct bond id for each `i`, beyond the 256 a repeated byte allows.
    fn bond_id(i: usize) -> [u8; 32] {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(i as u64).to_le_bytes());
        id
    }

    /// The over-cap rule on its own, at an activation height of our choosing
    /// so it runs on any build: below the height an over-cap block passes
    /// (it is tapered and weighed as a sliver elsewhere); from it, `n == cap`
    /// passes and `n == cap + 1` does not, with nothing in between. Unsigned
    /// blocks never count against a cap.
    #[test]
    fn over_cap_blocks_are_invalid_from_the_activation_height() {
        let mut bonds = BondSet::default();
        for i in 0..3 {
            bonds.insert(bond_id(i), eligible_bond());
        }
        let cap = signer_cap(&bonds, 0);
        assert_eq!(cap, CAP_WINDOW.div_ceil(3));
        let id = bond_id(0);
        // All three bonds in use, so the cap is the same on either side of
        // the height: `id` has signed `n` of the window, the others one each.
        let with_n = |n: u32| {
            Tally::of(
                [(id, n), (bond_id(1), 1), (bond_id(2), 1)]
                    .into_iter()
                    .collect(),
            )
        };
        let from = 1_000;
        let check = |height: u64, n: u32| {
            check_signer_cap_from(from, Some(id), with_n(n).window(), &bonds, height, 0)
        };
        for height in [0, 1, from - 1] {
            for n in [1, cap as u32, cap as u32 + 1, CAP_WINDOW as u32] {
                check(height, n).unwrap_or_else(|e| panic!("{height}/{n}: {e}"));
            }
        }
        for height in [from, from + 1, u64::MAX] {
            check(height, 1).unwrap();
            check(height, cap as u32).expect("at the cap is valid");
            for n in [cap as u32 + 1, cap as u32 + 2, CAP_WINDOW as u32] {
                let err = check(height, n).unwrap_err().to_string();
                assert!(err.contains("over its bond's cap"), "{height}/{n}: {err}");
                assert!(err.contains(&format!("cap of {cap}")), "{err}");
            }
        }
        // The same test the taper and the sliver apply: exactly where the
        // rule starts rejecting, they start withholding.
        let reward = 1_000_000;
        assert_eq!(capped_subsidy(reward, cap, cap), reward);
        assert!(capped_subsidy(reward, cap + 1, cap) < reward);
        // Unsigned, at any height and whatever the window holds.
        for height in [from - 1, from, u64::MAX] {
            check_signer_cap_from(from, None, with_n(u32::MAX).window(), &bonds, height, 0)
                .unwrap();
        }
        // A bond the window has never seen is at `n == 0`, under any cap.
        check_signer_cap_from(from, Some(bond_id(9)), with_n(99).window(), &bonds, from, 0)
            .unwrap();
    }

    /// The build's own activation height: the boundary falls between
    /// `OVER_CAP_INVALID_FROM - 1` and `OVER_CAP_INVALID_FROM` (50,000 on
    /// mainnet, 128 in fast-mining builds).
    #[test]
    fn the_builds_activation_height_is_the_boundary() {
        let from = OVER_CAP_INVALID_FROM;
        assert!(from > CAP_WINDOW as u64, "never at or near genesis");
        assert!(!over_cap_invalid_at(from - 1));
        assert!(over_cap_invalid_at(from));
        let mut bonds = BondSet::default();
        for i in 0..2 {
            bonds.insert(bond_id(i), eligible_bond());
        }
        let over = signer_cap(&bonds, 0) as u32 + 1;
        // Both bonds in use, so the cap is the same either side.
        let tally = Tally::of([(bond_id(0), over), (bond_id(1), 1)].into_iter().collect());
        let at = |h: u64| check_signer_cap(Some(bond_id(0)), tally.window(), &bonds, h, 0);
        at(from - 1).expect("the last height of the old rule");
        at(from).expect_err("the first height of the new one");
        // Headers-first sync agrees: a signed header claiming the sliver is
        // possible below the height and not from it.
        let work = 1u128 << 40;
        assert!(credit_possible(work, true, from - 1, sliver(work)));
        assert!(!credit_possible(work, true, from, sliver(work)));
        assert!(credit_possible(work, true, from, work));
    }

    /// A signer window's three parts, as `credit_in_window` keeps them.
    type Parts = (
        im::Vector<Option<[u8; 32]>>,
        im::Vector<u64>,
        im::HashMap<[u8; 32], u32>,
    );

    /// A window of real blocks, `(signer, timestamp)` oldest first, pushed
    /// through `credit_in_window` as consensus records them.
    fn window_of(blocks: &[(Option<[u8; 32]>, u64)]) -> Parts {
        let none = BondSet::default();
        let (mut signers, mut times, mut counts) =
            (im::Vector::new(), im::Vector::new(), im::HashMap::new());
        for (signer, ts) in blocks {
            credit_in_window(
                &mut signers,
                &mut times,
                &mut counts,
                &none,
                0,
                *signer,
                0,
                *ts,
            );
        }
        (signers, times, counts)
    }

    /// From the activation height the window ages by time: a signature stops
    /// counting once its block is stamped `CAP_WINDOW_SECS` or more before
    /// the block judged, however few blocks have followed it. Below the
    /// height the window is blocks alone, as it always was.
    #[test]
    fn from_the_height_a_signature_leaves_the_window_a_day_after_its_block() {
        let (a, b) = (bond_id(1), bond_id(2));
        let t0 = 1_800_000_000u64;
        let day = CAP_WINDOW_SECS;
        let from = 1_000;
        // `a` signs three blocks a minute apart around one of `b`'s; then,
        // after a silence, `a` signs the block judged, stamped `t`.
        let n = |t: u64, height: u64, id: [u8; 32]| {
            let (s, ti, c) = window_of(&[
                (Some(a), t0),
                (Some(a), t0 + 60),
                (Some(b), t0 + 90),
                (Some(a), t0 + 120),
                (Some(a), t),
            ]);
            let window = SignerWindow {
                signers: &s,
                times: &ti,
                counts: &c,
            };
            signed_in_window_from(from, window, &id, height, t)
        };
        // Below the height every block of the window counts, however old.
        assert_eq!(n(t0 + 10 * day, from - 1, a), 4);
        // From it: nothing has aged a second short of a day...
        assert_eq!(n(t0 + 121, from, a), 4);
        assert_eq!(n(t0 + day - 1, from, a), 4);
        // ...a block stamped exactly a day before the one judged counts no
        // more, then the next, and so on...
        assert_eq!(n(t0 + day, from, a), 3);
        assert_eq!(n(t0 + 60 + day - 1, from, a), 3);
        assert_eq!(n(t0 + 60 + day, from, a), 2);
        assert_eq!(n(t0 + 120 + day, from, a), 1);
        // ...and the block judged always counts itself.
        assert_eq!(n(u64::MAX, from, a), 1);
        // Another bond's blocks age alike and never count against `a`.
        assert_eq!(n(t0 + 89 + day, from, b), 1);
        assert_eq!(n(t0 + 90 + day, from, b), 0);

        // A block stamped after the one judged (the median-time rule allows
        // a block to be stamped earlier than the one before it) still counts.
        let (s, ti, c) = window_of(&[(Some(a), t0 + 500), (Some(a), t0 + 400)]);
        let window = SignerWindow {
            signers: &s,
            times: &ti,
            counts: &c,
        };
        assert_eq!(signed_in_window_from(from, window, &a, from, t0 + 400), 2);

        // Time only ever lets a signature leave early: the window is still at
        // most CAP_WINDOW blocks, however close together they are stamped.
        let crowded: Vec<_> = (0..CAP_WINDOW + 5).map(|_| (Some(a), t0)).collect();
        let (s, ti, c) = window_of(&crowded);
        assert_eq!((s.len(), ti.len()), (CAP_WINDOW, CAP_WINDOW));
        let window = SignerWindow {
            signers: &s,
            times: &ti,
            counts: &c,
        };
        assert_eq!(
            signed_in_window_from(from, window, &a, from, t0),
            CAP_WINDOW
        );
    }

    /// The case the aging exists for. A bond over its cap counted in blocks,
    /// whose oldest signature in the window is a day older than the block it
    /// signs, is under it counted in time: from the height that block is
    /// valid, counts in full and mints the whole reward. Below the height
    /// nothing changes: the same block is a tapered sliver.
    #[test]
    fn over_its_cap_in_blocks_but_not_in_time_is_valid_from_the_height() {
        let mut bonds = BondSet::default();
        bonds.insert(bond_id(1), eligible_bond());
        bonds.insert(bond_id(2), eligible_bond());
        let (a, b) = (bond_id(1), bond_id(2));
        let cap = signer_cap(&bonds, 0);
        let day = CAP_WINDOW_SECS;
        let t0 = EARLY_BONDS_UNTIL.max(1_800_000_000);
        let work = 1u128 << 40;
        // `a` signed one block at `t0` and `cap - 1` more a day later; the
        // block judged is its next, so it has signed `cap + 1` of the window.
        // `b` signed one block in between, so both bonds are in use and the
        // cap is the same on either side of the height.
        let judged_at = t0 + day + cap as u64;
        let history = |first: u64| -> Vec<(Option<[u8; 32]>, u64)> {
            [(Some(a), first), (Some(b), t0 + day - 1)]
                .into_iter()
                .chain((0..cap as u64 - 1).map(|k| (Some(a), t0 + day + k)))
                .collect()
        };
        // Weight, pay and validity of `a`'s next block at `height`, after
        // `history`.
        let judge = |first: u64, height: u64| {
            let (mut s, mut ti, mut c) = window_of(&history(first));
            let credited = credit_in_window(
                &mut s,
                &mut ti,
                &mut c,
                &bonds,
                height,
                Some(a),
                work,
                judged_at,
            );
            let window = SignerWindow {
                signers: &s,
                times: &ti,
                counts: &c,
            };
            assert_eq!(c[&a] as usize, cap + 1, "over its cap counted in blocks");
            let paid = subsidy_for(Some(a), window, &bonds, height, judged_at);
            let valid = check_signer_cap(Some(a), window, &bonds, height, judged_at);
            (credited, paid, valid)
        };
        let (h, below) = (OVER_CAP_INVALID_FROM, OVER_CAP_INVALID_FROM - 1);
        let reward = |height| super::super::types::block_reward(height);

        // The first signature is a day older than the block: it has left.
        let (credited, paid, valid) = judge(t0, h);
        valid.expect("at its cap counted in time");
        assert_eq!(credited, work, "counts in full");
        assert_eq!(paid, reward(h), "mints the whole reward");
        // Below the height the window is blocks alone: a tapered sliver.
        let (credited, paid, valid) = judge(t0, below);
        valid.expect("over-cap blocks are valid below the height");
        assert_eq!(credited, sliver(work));
        assert_eq!(paid, capped_subsidy(reward(below), cap + 1, cap));

        // A second younger, and it is still in the window: over its cap.
        let (credited, _, valid) = judge(t0 + cap as u64 + 1, h);
        let err = valid.unwrap_err().to_string();
        assert!(err.contains("over its bond's cap"), "{err}");
        assert!(err.contains(&format!("cap of {cap}")), "{err}");
        assert_eq!(
            credited,
            sliver(work),
            "an invalid block weighs as it always did"
        );
    }

    /// `quota_used` is exactly what the next block's window holds before
    /// that block joins it: plus one, it is `n` for whichever bond signs.
    /// Checked on a long, irregular chain of blocks, below and from the
    /// height, with gaps of more than a day and runs of a few seconds.
    #[test]
    fn quota_used_is_what_the_next_blocks_window_holds() {
        let bonds: Vec<[u8; 32]> = (0..3).map(bond_id).collect();
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let none = BondSet::default();
        let (mut s, mut ti, mut c) = (im::Vector::new(), im::Vector::new(), im::HashMap::new());
        let mut t = 1_800_000_000u64;
        for i in 0..3 * CAP_WINDOW {
            t += match next() % 10 {
                0 => CAP_WINDOW_SECS + next() % 600,
                1..=3 => next() % 5,
                _ => next() % 180,
            };
            let height = if i % 2 == 0 {
                OVER_CAP_INVALID_FROM
            } else {
                OVER_CAP_INVALID_FROM - 1
            };
            let used = quota_used(&s, &ti, height, t);
            for id in &bonds {
                let (mut s2, mut t2, mut c2) = (s.clone(), ti.clone(), c.clone());
                credit_in_window(&mut s2, &mut t2, &mut c2, &none, height, Some(*id), 0, t);
                let window = SignerWindow {
                    signers: &s2,
                    times: &t2,
                    counts: &c2,
                };
                assert_eq!(
                    signed_in_window(window, id, height, t),
                    used.get(id).copied().unwrap_or(0) as usize + 1,
                    "block {i}, height {height}"
                );
            }
            let signer = (next() % 4 != 0).then(|| bonds[(next() % 3) as usize]);
            credit_in_window(&mut s, &mut ti, &mut c, &none, height, signer, 0, t);
        }
    }

    /// From the activation height the cap is an equal share among the bonds
    /// in use: the eligible bonds that signed at least one *other* block of
    /// the window. An idle bond, a bond that can no longer sign, an unsigned
    /// block and the block's own first signature put nobody in use, however
    /// the blocks are stamped; a bond leaves use once its last block has left
    /// the window. Below the height the cap is a share among every eligible
    /// bond, as it always was.
    #[test]
    fn from_the_height_the_cap_is_shared_among_the_bonds_in_use() {
        let from = 1_000;
        let t = 1_800_000_000u64;
        let (a, b, idle, late) = (bond_id(1), bond_id(2), bond_id(3), bond_id(4));
        let (expired, small) = (bond_id(5), bond_id(6));
        let mut bonds = BondSet::default();
        for id in [a, b, idle, late] {
            bonds.insert(id, eligible_bond());
        }
        let lapsed = BondEntry {
            bonded_until: 0,
            ..eligible_bond()
        };
        let undersized = BondEntry {
            value: min_mining_bond(t) / 2,
            ..eligible_bond()
        };
        bonds.insert(expired, lapsed);
        bonds.insert(small, undersized);
        assert_eq!(
            signer_cap(&bonds, t),
            CAP_WINDOW.div_ceil(4),
            "four eligible"
        );

        // `a` and `b` mine; `expired` and `small` signed blocks once but can
        // no longer sign; one block is unsigned; `idle` and `late` signed none.
        let history = [Some(a), Some(expired), Some(b), None, Some(small), Some(a)];
        // The cap of a block `signer` signs after `history` and stamps `at`,
        // at `height`, and how many bonds are in use for it.
        let cap_of = |history: &[Option<[u8; 32]>], signer: Option<[u8; 32]>, at: u64, height| {
            let blocks: Vec<_> = history
                .iter()
                .map(|s| (*s, t))
                .chain(std::iter::once((signer, at)))
                .collect();
            let (s, ti, c) = window_of(&blocks);
            let window = SignerWindow {
                signers: &s,
                times: &ti,
                counts: &c,
            };
            let cap = signer_cap_in_from(from, window, signer, &bonds, height, at);
            (cap, bonds_in_use(window, signer, &bonds, at))
        };
        let pair = (CAP_WINDOW.div_ceil(2), 2);
        for signer in [Some(a), Some(b), Some(late), Some(idle), None] {
            // Below the height: every eligible bond, used or not.
            assert_eq!(
                cap_of(&history, signer, t, from - 1).0,
                signer_cap(&bonds, t)
            );
            // From it: `a` and `b` alone, whoever signs...
            assert_eq!(cap_of(&history, signer, t, from), pair, "{signer:?}");
            // ...and counted in blocks, not time: stamped ten days on, every
            // signature in the window has aged, and the same two are in use.
            let later = t + 10 * CAP_WINDOW_SECS;
            assert_eq!(cap_of(&history, signer, later, from), pair, "{signer:?}");
        }
        // `late`'s first block does not put it in use; its second does, for
        // whoever signs the block after its first.
        let mut with_late = history.to_vec();
        with_late.push(Some(late));
        let three = (CAP_WINDOW.div_ceil(3), 3);
        assert_eq!(cap_of(&with_late, Some(late), t, from), three);
        assert_eq!(cap_of(&with_late, Some(a), t, from), three);
        assert_eq!(cap_of(&with_late, None, t, from), three);

        // A bond leaves use once its last block has left the window: `a`
        // mining alone, `b`'s one block is first the oldest of the window,
        // then gone, and a lone producer is uncapped.
        let mut alone = history.to_vec();
        alone.extend(std::iter::repeat_n(Some(a), CAP_WINDOW + 1 - history.len()));
        assert_eq!(
            cap_of(&alone, Some(a), t, from),
            pair,
            "b's block is the oldest"
        );
        alone.push(Some(a));
        assert_eq!(
            cap_of(&alone, Some(a), t, from),
            (CAP_WINDOW, 1),
            "b has left"
        );

        // Never below `1 / CAP_K` of the window, however many are in use.
        let many: Vec<[u8; 32]> = (100..100 + (CAP_K + 10).min(CAP_WINDOW - 1))
            .map(bond_id)
            .collect();
        let crowd: BondSet = many.iter().map(|id| (*id, eligible_bond())).collect();
        let blocks: Vec<_> = many.iter().map(|id| (Some(*id), t)).collect();
        let (s, ti, c) = window_of(&blocks);
        let window = SignerWindow {
            signers: &s,
            times: &ti,
            counts: &c,
        };
        let cap = signer_cap_in_from(from, window, Some(many[0]), &crowd, from, t);
        assert!(many.len() > CAP_K, "more in use than CAP_K");
        assert_eq!(cap, CAP_WINDOW / CAP_K);
    }

    /// The cap of the next block is the same whoever signs it, and is what
    /// `next_signer_cap` and `next_bonds_in_use` work out before the block
    /// exists, from the signers alone; it is never below the share among
    /// every eligible bond. Checked on a long, irregular chain, below and
    /// from the height, with gaps of more than a day, unsigned blocks, and
    /// bonds that are registered but can no longer sign.
    #[test]
    fn the_next_blocks_cap_is_the_same_whoever_signs_it() {
        let ids: Vec<[u8; 32]> = (0..6).map(bond_id).collect();
        let mut bonds = BondSet::default();
        for (i, id) in ids.iter().enumerate() {
            let entry = match i {
                4 => BondEntry {
                    bonded_until: 0,
                    ..eligible_bond()
                },
                _ => eligible_bond(),
            };
            bonds.insert(*id, entry);
        }
        let mut x = 0x517c_c1b7_2722_0a95u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let (mut s, mut ti, mut c) = (im::Vector::new(), im::Vector::new(), im::HashMap::new());
        let mut t = 1_800_000_000u64;
        let mut seen = std::collections::HashSet::new();
        for i in 0..4 * CAP_WINDOW {
            t += match next() % 10 {
                0 => CAP_WINDOW_SECS + next() % 600,
                1..=3 => next() % 5,
                _ => next() % 180,
            };
            let height = if i % 2 == 0 {
                OVER_CAP_INVALID_FROM
            } else {
                OVER_CAP_INVALID_FROM - 1
            };
            let in_use = next_bonds_in_use(&s, &bonds, t);
            let cap = next_signer_cap(&s, &bonds, height, t);
            assert!(cap >= signer_cap(&bonds, t), "only ever a loosening");
            seen.insert(in_use);
            for signer in ids.iter().map(|id| Some(*id)).chain([None]) {
                let (mut s2, mut t2, mut c2) = (s.clone(), ti.clone(), c.clone());
                credit_in_window(&mut s2, &mut t2, &mut c2, &bonds, height, signer, 0, t);
                let window = SignerWindow {
                    signers: &s2,
                    times: &t2,
                    counts: &c2,
                };
                assert_eq!(
                    bonds_in_use(window, signer, &bonds, t),
                    in_use,
                    "block {i}, {signer:?}"
                );
                assert_eq!(
                    signer_cap_in(window, signer, &bonds, height, t),
                    cap,
                    "block {i}, height {height}, {signer:?}"
                );
            }
            // Mostly the first three bonds; now and then the rest, so bonds
            // come into use and leave it.
            let signer = match next() % 12 {
                0 => None,
                1 => Some(ids[3 + (next() % 3) as usize]),
                _ => Some(ids[(next() % 3) as usize]),
            };
            credit_in_window(&mut s, &mut ti, &mut c, &bonds, height, signer, 0, t);
        }
        assert!(seen.len() >= 3, "bonds came into use and left it: {seen:?}");
    }

    /// The bonds in use are counted in blocks, not by time, so a chain mined
    /// in private cannot shed the honest bonds to raise its own cap: the
    /// bonds that signed the blocks it forked from stay in use, however far
    /// apart its own blocks are stamped, until it has pushed their last
    /// blocks out of the window with blocks of its own. Until then the
    /// attacker is held to the honest chain's cap or below; its cap rises
    /// only after a whole window of its own blocks, which the aging lets it
    /// sign no faster than that cap a day per bond.
    #[test]
    fn on_a_private_chain_the_honest_bonds_stay_in_use_for_a_window() {
        let w = CAP_WINDOW;
        let honest: Vec<[u8; 32]> = (0..CAP_K.min(w / 2)).map(bond_id).collect();
        let h = honest.len();
        let attacker = bond_id(1_000);
        let bonds: BondSet = honest
            .iter()
            .chain([&attacker])
            .map(|id| (*id, eligible_bond()))
            .collect();
        let height = OVER_CAP_INVALID_FROM;
        let mut t = 1_800_000_000u64;
        let (mut s, mut ti, mut c) = (im::Vector::new(), im::Vector::new(), im::HashMap::new());
        // A window of honest blocks, the bonds taking turns on schedule.
        for i in 0..w {
            t += super::super::types::TARGET_BLOCK_TIME;
            credit_in_window(
                &mut s,
                &mut ti,
                &mut c,
                &bonds,
                height,
                Some(honest[i % h]),
                0,
                t,
            );
        }
        let honest_cap = next_signer_cap(&s, &bonds, height, t);
        assert_eq!(honest_cap, w.div_ceil(h));

        // The attacker forks here and mines alone, each block stamped ten
        // days after the last, so every signature before it has aged.
        for p in 0..w {
            t += 10 * CAP_WINDOW_SECS;
            // The window holds the last `w - 1 - p` honest blocks, which
            // name `min(w - 1 - p, h)` honest bonds, and the attacker once it
            // has signed one.
            let expected = (w - 1 - p).min(h) + usize::from(p > 0);
            assert_eq!(next_bonds_in_use(&s, &bonds, t), expected, "{p}");
            let next_cap = next_signer_cap(&s, &bonds, height, t);
            // The rule as consensus applies it, on the window with the
            // attacker's block counted, timestamps and all.
            credit_in_window(
                &mut s,
                &mut ti,
                &mut c,
                &bonds,
                height,
                Some(attacker),
                0,
                t,
            );
            let window = SignerWindow {
                signers: &s,
                times: &ti,
                counts: &c,
            };
            assert_eq!(
                bonds_in_use(window, Some(attacker), &bonds, t),
                expected,
                "{p}"
            );
            let cap = signer_cap_in(window, Some(attacker), &bonds, height, t);
            assert_eq!(cap, next_cap);
            if p + h < w {
                assert!(
                    cap <= honest_cap,
                    "{p} private blocks: {cap} > {honest_cap}"
                );
            }
        }
        assert_eq!(
            next_signer_cap(&s, &bonds, height, t + 1),
            w,
            "a window of its own blocks later, the honest bonds have left it"
        );
    }

    #[test]
    fn cap_is_an_equal_share_never_below_one_kth() {
        let mut bonds = BondSet::default();
        assert_eq!(
            signer_cap(&bonds, 0),
            CAP_WINDOW,
            "a lone producer is uncapped"
        );
        for i in 0..3 {
            bonds.insert(bond_id(i), eligible_bond());
        }
        assert_eq!(signer_cap(&bonds, 0), CAP_WINDOW.div_ceil(3));
        for i in 3..CAP_K + 10 {
            bonds.insert(bond_id(i), eligible_bond());
        }
        assert_eq!(signer_cap(&bonds, 0), CAP_WINDOW.div_ceil(CAP_K));
        assert_eq!(
            CAP_WINDOW % CAP_K,
            0,
            "K divides the window, so the cap is exact"
        );

        // Expired and undersized bonds do not dilute the cap.
        let mut few = BondSet::default();
        few.insert([1; 32], eligible_bond());
        few.insert(
            [2; 32],
            BondEntry {
                bonded_until: 0,
                ..eligible_bond()
            },
        );
        few.insert(
            [3; 32],
            BondEntry {
                value: min_mining_bond(0) / 2,
                ..eligible_bond()
            },
        );
        assert_eq!(signer_cap(&few, 0), CAP_WINDOW);
    }

    /// A lone producer's window is all its own blocks, and that is its cap:
    /// it must never be weighed down by itself (the bug that stopped the
    /// testnet's only miner one window after a restart).
    #[test]
    fn a_lone_producer_is_never_capped() {
        let mut state = super::super::types::State::genesis();
        state.bonds.insert([1; 32], eligible_bond());
        let work = 1u128 << 40;
        for _ in 0..3 * CAP_WINDOW {
            assert_eq!(credit_work(&mut state, Some([1; 32]), work, 0), work);
        }
        assert_eq!(state.signer_counts[&[1; 32]] as usize, CAP_WINDOW);
        // A window rebuilt full of its blocks (a restart) still credits in full.
        let blocks = vec![(Some([1u8; 32]), 0u64); CAP_WINDOW];
        rebuild_signer_window(&mut state, blocks);
        assert_eq!(credit_work(&mut state, Some([1; 32]), work, 0), work);
    }

    /// The pay-side of the cap: inside it a block mints the whole reward,
    /// past it the subsidy falls away as `cap / n`. The step at the boundary
    /// is one part in `n`, so there is no cliff to stop mining at.
    #[test]
    fn the_subsidy_tapers_only_past_the_cap() {
        let reward = 23_932_616u64;
        // At the cap and under it, the block mints everything.
        assert_eq!(capped_subsidy(reward, 1, 36), reward);
        assert_eq!(capped_subsidy(reward, 35, 36), reward);
        assert_eq!(capped_subsidy(reward, 36, 36), reward);
        // One past it: a slope, not a cliff — less than 1/36 is withheld.
        let just_over = capped_subsidy(reward, 37, 36);
        assert_eq!(just_over, (reward as u128 * 36 / 37) as u64);
        assert!(just_over < reward && just_over > reward - reward / 36);
        // Far past it, pay falls off with the overshoot. The bond that signed
        // 1,387 of the last 1,440 against a cap of 36 keeps about 2.6%.
        assert_eq!(capped_subsidy(reward, 72, 36), reward / 2);
        assert_eq!(
            capped_subsidy(reward, 1_387, 36),
            (reward as u128 * 36 / 1_387) as u64
        );
        assert!(capped_subsidy(reward, 1_387, 36) * 38 < reward);
    }

    /// Integer maths, rounded down, and never a panic. What the rounding
    /// leaves behind is simply not minted: nobody is paid it.
    #[test]
    fn the_taper_rounds_down_and_never_overflows() {
        assert_eq!(capped_subsidy(10, 4, 3), 7); // 7.5 floors to 7
        assert_eq!(capped_subsidy(1, 2, 1), 0); // a whole block's reward withheld
        assert_eq!(capped_subsidy(0, 1_000, 1), 0); // after the last coin is issued
                                                    // The product is taken in u128, so the largest reward cannot wrap.
        assert_eq!(capped_subsidy(u64::MAX, 2, 1), u64::MAX / 2);
    }

    /// The whole rule, as the node, storage and a producer's template all
    /// now read it. Only a signed block, past its cap, stamped from the
    /// switch on, mints less than the schedule.
    #[test]
    fn the_taper_only_bites_on_a_signed_over_cap_block_after_the_switch() {
        let mut bonds = BondSet::default();
        bonds.insert([1; 32], eligible_bond());
        bonds.insert([2; 32], eligible_bond());
        let switch = EARLY_BONDS_UNTIL;
        let cap = signer_cap(&bonds, switch);
        let height = 1;
        let full = super::super::types::block_reward(height);

        let over = Tally::of(std::iter::once(([1u8; 32], (cap + 1) as u32)).collect());

        // Stamped a second before the switch, an over-cap bond still mints
        // the lot: the rule is not live yet.
        assert_eq!(
            subsidy_for(Some([1; 32]), over.window(), &bonds, height, switch - 1),
            full
        );
        // From the switch it keeps cap/n.
        let tapered = subsidy_for(Some([1; 32]), over.window(), &bonds, height, switch);
        assert_eq!(tapered, capped_subsidy(full, cap + 1, cap));
        assert!(tapered < full);
        // An unsigned block is never tapered, whatever the window holds.
        assert_eq!(
            subsidy_for(None, over.window(), &bonds, height, switch),
            full
        );
        // Nor is a bond still inside its cap.
        let inside = Tally::of(std::iter::once(([2u8; 32], cap as u32)).collect());
        assert_eq!(
            subsidy_for(Some([2; 32]), inside.window(), &bonds, height, switch),
            full
        );
    }

    /// A lone producer fills the window with its own blocks and is still
    /// inside its cap, so it is never tapered — the same reason it is never
    /// weighed down (`a_lone_producer_is_never_capped`). This is why the
    /// taper barely bites in the first window after the switch.
    #[test]
    fn a_lone_producer_mints_in_full() {
        let mut bonds = BondSet::default();
        bonds.insert([1; 32], eligible_bond());
        let cap = signer_cap(&bonds, 0);
        assert_eq!(cap, CAP_WINDOW);
        assert_eq!(capped_subsidy(23_932_616, CAP_WINDOW, cap), 23_932_616);
    }

    #[test]
    fn a_bond_past_its_cap_adds_a_sliver_until_its_blocks_age_out() {
        let mut state = super::super::types::State::genesis();
        state.bonds.insert([1; 32], eligible_bond());
        state.bonds.insert([2; 32], eligible_bond());
        let cap = signer_cap(&state.bonds, 0);
        assert_eq!(cap, CAP_WINDOW / 2);
        let work = 1u128 << 40;

        for _ in 0..cap {
            assert_eq!(credit_work(&mut state, Some([1; 32]), work, 0), work);
        }
        assert_eq!(
            credit_work(&mut state, Some([1; 32]), work, 0),
            work / OVER_CAP_WORK_DIVISOR
        );

        // Bond 2 fills the rest of the window.
        for _ in 0..CAP_WINDOW - cap - 1 {
            assert_eq!(credit_work(&mut state, Some([2; 32]), work, 0), work);
        }
        assert_eq!(state.recent_signers.len(), CAP_WINDOW);
        assert_eq!(state.signer_counts[&[1; 32]] as usize, cap + 1);

        // Two more blocks evict two of bond 1's: it is back under its cap.
        credit_work(&mut state, None, work, 0);
        credit_work(&mut state, None, work, 0);
        assert_eq!(state.signer_counts[&[1; 32]] as usize, cap - 1);
        assert_eq!(credit_work(&mut state, Some([1; 32]), work, 0), work);
        assert!(
            !state.signer_counts.contains_key(&[0; 32]),
            "unsigned blocks count for nobody"
        );

        // Rebuilding from the same signers reproduces the window exactly.
        let blocks: Vec<_> = state
            .recent_signers
            .iter()
            .copied()
            .zip(state.recent_times.iter().copied())
            .collect();
        let mut rebuilt = super::super::types::State::genesis();
        rebuilt.bonds = state.bonds.clone();
        rebuild_signer_window(&mut rebuilt, blocks);
        assert_eq!(rebuilt.recent_signers, state.recent_signers);
        assert_eq!(rebuilt.recent_times, state.recent_times);
        assert_eq!(rebuilt.signer_counts, state.signer_counts);
    }

    /// Appends `n` blocks of `work` to `state`, signed in turn by `signers`,
    /// keeping the books `apply_batch` keeps.
    fn extend(state: &mut super::super::types::State, signers: &[[u8; 32]], n: usize, work: u128) {
        for i in 0..n {
            let credited = credit_work(state, Some(signers[i % signers.len()]), work, 0);
            state.depth += work;
            state.capped += work - credited;
            state.height += 1;
        }
    }

    #[test]
    fn a_low_block_caps_credit_for_exactly_one_window() {
        let mut floor = im::Vector::new();
        let work = 1u128 << 40;
        assert_eq!(
            cap_work(&mut floor, 0, work),
            work,
            "an empty window caps nothing"
        );
        for h in 1..10 {
            assert_eq!(cap_work(&mut floor, h, work), work);
        }
        // A quarter over the floor is the most a block can count for.
        assert_eq!(cap_work(&mut floor, 10, 4 * work), work + work / 4);
        // One block at half the work...
        assert_eq!(cap_work(&mut floor, 11, work / 2), work / 2);
        // ...caps every block after it while it is in the window, and no longer.
        let window = WORK_CAP_WINDOW as u64;
        for h in 12..12 + window {
            assert_eq!(
                cap_work(&mut floor, h, work),
                work / 2 + work / 8,
                "height {h}"
            );
        }
        assert_eq!(cap_work(&mut floor, 12 + window, work), work);
    }

    #[test]
    fn the_floor_is_the_lowest_work_of_the_window_before() {
        // Work wandering within a factor of two, over two windows and more.
        let n = 2 * WORK_CAP_WINDOW + 50;
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let works: Vec<u128> = (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (1u128 << 40) + u128::from(x % 4096) * (1 << 28)
            })
            .collect();
        let mut floor = im::Vector::new();
        for (h, &work) in works.iter().enumerate() {
            let credited = cap_work(&mut floor, h as u64, work);
            if h % 7 == 0 || h + 8 > n {
                let low = works[h.saturating_sub(WORK_CAP_WINDOW)..h].iter().min();
                let expected = low.map_or(work, |&l| work.min(l + l / WORK_CAP_HEADROOM));
                assert_eq!(credited, expected, "height {h}");
            }
        }
        // The window rebuilt from stored blocks (a restart) is the same window.
        let mut state = super::super::types::State::genesis();
        rebuild_work_floor(
            &mut state,
            (n - WORK_CAP_WINDOW..n).map(|h| (h as u64, works[h])),
        );
        assert_eq!(state.work_floor, floor);
    }

    /// What the per-bond cap alone missed. It counts blocks, so an attacker
    /// with ten times the honest hashrate could let difficulty climb tenfold
    /// and sign a day with a fifth of the honest bonds: each of its four
    /// blocks a bond a day would carry ten blocks' work. Against the work cap
    /// it loses. A chain with more full-weight blocks still wins, and that
    /// takes bonds.
    #[test]
    fn hashrate_cannot_stand_in_for_bonds() {
        let d = 1u128 << 40;
        let honest: Vec<[u8; 32]> = (0..CAP_K).map(bond_id).collect();
        let few: Vec<[u8; 32]> = (CAP_K..CAP_K + CAP_K.div_ceil(5)).map(bond_id).collect();
        let many: Vec<[u8; 32]> = (2 * CAP_K..3 * CAP_K + 1).map(bond_id).collect();
        let mut shared = super::super::types::State::genesis();
        for id in honest.iter().chain(&few).chain(&many) {
            shared.bonds.insert(*id, eligible_bond());
        }
        let share = CAP_WINDOW / CAP_K;
        assert_eq!(signer_cap(&shared.bonds, 0), share);

        // A week of history at honest difficulty, every block within its share.
        extend(&mut shared, &honest, WORK_CAP_WINDOW, d);
        assert_eq!(shared.capped, 0);
        let mut honest_day = shared.clone();
        extend(&mut honest_day, &honest, CAP_WINDOW, d);
        assert_eq!(honest_day.capped, 0, "the honest day counts in full");

        let mut rich = shared.clone();
        extend(&mut rich, &few, CAP_WINDOW, 10 * d);
        let slots = (share * few.len()) as u128;
        assert!(
            slots * 10 * d > CAP_WINDOW as u128 * d,
            "by block count alone it would win"
        );
        assert!(
            rich.weight() < honest_day.weight(),
            "ten times the hashrate buys no weight"
        );

        let mut bonded = shared.clone();
        extend(&mut bonded, &many, CAP_WINDOW + 1, d);
        assert!(
            bonded.weight() > honest_day.weight(),
            "more full-weight blocks still win"
        );
    }

    /// The commitment depends on the set alone, however it was reached, and
    /// pruning removes exactly the bonds that can no longer sign.
    #[test]
    fn the_bond_set_commits_to_its_entries_and_prunes_expired_bonds() {
        let t = 1_800_000_000;
        let lasting = |i: usize| {
            (
                bond_id(i),
                BondEntry {
                    bonded_until: u64::MAX,
                    ..eligible_bond()
                },
            )
        };
        let ending = |i: usize, until: u64| {
            (
                bond_id(i),
                BondEntry {
                    bonded_until: until,
                    ..eligible_bond()
                },
            )
        };
        let edge = est_midstate_height(t) + min_remaining_bond_lock(t);
        let mut set: BondSet = (0..20).map(lasting).collect();
        let reversed: BondSet = (0..20).rev().map(lasting).collect();
        assert_eq!(set.root(), reversed.root());
        let before = set.root();
        set.insert(ending(100, edge).0, ending(100, edge).1);
        set.insert(ending(101, edge - 1).0, ending(101, edge - 1).1);
        assert_ne!(set.root(), before);
        // Replacing an entry replaces its leaf.
        let mut replaced = set.clone();
        replaced.insert(
            bond_id(0),
            BondEntry {
                value: MIN_MINING_BOND * 2,
                ..eligible_bond()
            },
        );
        assert_ne!(replaced.root(), set.root());
        replaced.insert(bond_id(0), lasting(0).1);
        assert_eq!(replaced.root(), set.root());

        // At `t` the bond ending at the edge still signs; the one before it
        // cannot, now or ever again.
        let pruned = set.prune_expired(t);
        assert_eq!(pruned, vec![ending(101, edge - 1)]);
        assert!(set.contains_key(&bond_id(100)));
        let pruned = set.prune_expired(t + 60);
        assert_eq!(pruned, vec![ending(100, edge)]);
        assert_eq!(set.len(), 20);
        assert_eq!(
            set.root(),
            reversed.root(),
            "back to the lasting bonds alone"
        );

        // Round trip: entries only, commitment rebuilt.
        let bytes = bincode::serialize(&set).unwrap();
        let back: BondSet = bincode::deserialize(&bytes).unwrap();
        assert_eq!(back, set);
        assert_eq!(back.root(), set.root());
        let twice = bincode::serialize(&vec![lasting(1), lasting(1)]).unwrap();
        assert!(bincode::deserialize::<BondSet>(&twice).is_err());
    }

    #[test]
    fn registrations_must_be_eligible_when_made() {
        let t = 1_800_000_000;
        let reg = |until: u64| BondRegistration {
            proof: BondProof {
                coin: BondCoin {
                    script: BondScript {
                        mining_key: [1; 32],
                        bonded_until: until,
                        owner_pk: [2; 32],
                    },
                    value: MIN_MINING_BOND,
                    salt: [3; 32],
                },
                midstate_height: 300_000,
                roots: MidstateRoots {
                    coins: [0; 32],
                    commitments: [0; 32],
                    chain_mmr: [0; 32],
                    burned_wots: None,
                },
                smt: UtxoAccumulator::from_set([[0; 32]], true)
                    .prove(&[0; 32], true)
                    .unwrap(),
            },
        };
        let edge = est_midstate_height(t) + min_remaining_bond_lock(t);
        let none = BondSet::default();
        precheck_registrations(&none, &[reg(edge)], &crate::core::types::GENESIS_TARGET, t).unwrap();
        let err = precheck_registrations(&none, &[reg(edge - 1)], &crate::core::types::GENESIS_TARGET, t).unwrap_err();
        assert!(err.to_string().contains("not eligible"), "{err}");
    }

    /// A bond whose value and lock come from the arguments, locked as long
    /// as wanted, with nothing else of note.
    fn entry(value: u64, bonded_until: u64) -> BondEntry {
        BondEntry {
            value,
            bonded_until,
            ..eligible_bond()
        }
    }

    /// The early phase: before `EARLY_BONDS_UNTIL` the early minimums
    /// decide, from it the full ones. An early bond that falls short of them
    /// stops counting exactly at the switch, leaves the set with the first
    /// block that cannot be stamped before it, and cannot be registered any
    /// more; a full bond carries on as if nothing happened.
    #[test]
    fn the_early_phase_ends_at_its_switch() {
        if EARLY_BONDS_UNTIL == 0 {
            // A launch without an early phase: the full minimums, always.
            for t in [0, 1_800_000_000, u64::MAX] {
                assert!(!in_early_phase(t));
                assert_eq!(min_mining_bond(t), MIN_MINING_BOND);
                assert_eq!(min_remaining_bond_lock(t), MIN_REMAINING_BOND_LOCK);
            }
            return;
        }
        let (last, first) = (EARLY_BONDS_UNTIL - 1, EARLY_BONDS_UNTIL);
        assert!(in_early_phase(last) && !in_early_phase(first));
        assert_eq!(min_mining_bond(last), EARLY_MIN_MINING_BOND);
        assert_eq!(min_mining_bond(first), MIN_MINING_BOND);
        assert_eq!(min_remaining_bond_lock(last), EARLY_MIN_REMAINING_BOND_LOCK);
        assert_eq!(min_remaining_bond_lock(first), MIN_REMAINING_BOND_LOCK);

        // Small but long-locked; full-sized but locked only as long as the
        // early phase asks; full on both counts.
        let small = entry(EARLY_MIN_MINING_BOND, u64::MAX);
        let short = entry(
            MIN_MINING_BOND,
            est_midstate_height(last) + EARLY_MIN_REMAINING_BOND_LOCK,
        );
        let full = entry(
            MIN_MINING_BOND,
            est_midstate_height(first) + MIN_REMAINING_BOND_LOCK,
        );
        for e in [&small, &short, &full] {
            assert!(e.eligible_at(last), "{e:?} counts in the early phase");
        }
        assert!(full.eligible_at(first));
        assert_eq!(
            small.eligible_at(first),
            EARLY_MIN_MINING_BOND >= MIN_MINING_BOND
        );
        assert_eq!(
            short.eligible_at(first),
            EARLY_MIN_REMAINING_BOND_LOCK >= MIN_REMAINING_BOND_LOCK
        );

        // The set: everything stays while the next block may still be
        // stamped before the switch; the short-falling bonds go once it
        // cannot.
        let mut set: BondSet = [(bond_id(1), small), (bond_id(2), short), (bond_id(3), full)]
            .into_iter()
            .collect();
        assert!(set.prune_expired(last).is_empty());
        let gone: Vec<[u8; 32]> = set
            .prune_expired(first)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        let mut expected = Vec::new();
        if EARLY_MIN_MINING_BOND < MIN_MINING_BOND {
            expected.push(bond_id(1));
        }
        if EARLY_MIN_REMAINING_BOND_LOCK < MIN_REMAINING_BOND_LOCK {
            expected.push(bond_id(2));
        }
        expected.sort();
        assert_eq!(gone, expected);
        assert!(set.contains_key(&bond_id(3)));
        // Signing follows the same line: a lone early bond can sign the last
        // early block, and nothing can sign the first one after.
        let lone: BondSet = [(bond_id(1), small)].into_iter().collect();
        assert!(any_can_sign(&lone, last));
        assert_eq!(
            any_can_sign(&lone, first),
            EARLY_MIN_MINING_BOND >= MIN_MINING_BOND
        );

        // Registrations: an early bond registers until the switch, not after.
        if EARLY_MIN_MINING_BOND < MIN_MINING_BOND {
            let reg = BondRegistration {
                proof: BondProof {
                    coin: BondCoin {
                        script: BondScript {
                            mining_key: [1; 32],
                            bonded_until: est_midstate_height(first)
                                + MIN_REMAINING_BOND_LOCK,
                            owner_pk: [2; 32],
                        },
                        value: EARLY_MIN_MINING_BOND,
                        salt: [3; 32],
                    },
                    midstate_height: 300_000,
                    roots: MidstateRoots {
                        coins: [0; 32],
                        commitments: [0; 32],
                        chain_mmr: [0; 32],
                        burned_wots: None,
                    },
                    smt: UtxoAccumulator::from_set([[0; 32]], true)
                        .prove(&[0; 32], true)
                        .unwrap(),
                },
            };
            let none = BondSet::default();
            precheck_registrations(&none, std::slice::from_ref(&reg), &crate::core::types::GENESIS_TARGET, last).unwrap();
            let err = precheck_registrations(&none, &[reg], &crate::core::types::GENESIS_TARGET, first)
                .unwrap_err()
                .to_string();
            assert!(err.contains("early phase is over"), "{err}");
        }
    }

    /// Whether, under `rules`, some bond is eligible at a later moment but
    /// not at an earlier one, over a grid of sizes, locks and moments around
    /// the rules' switch: the one thing `prune_expired` may never meet.
    fn eligibility_comes_back(rules: &BondRules) -> Option<String> {
        let switch = rules.early_until.max(1_792_122_068);
        let times = [
            switch - 7 * 86_400,
            switch - 3_600,
            switch - 1,
            switch,
            switch + 1,
            switch + 3_600,
            switch + 40 * 86_400,
        ];
        let values = [
            rules.early_min_bond / 2,
            rules.early_min_bond,
            rules.min_bond / 2,
            rules.min_bond,
            rules.min_bond * 2,
        ];
        let base = est_midstate_height(switch);
        let locks = [
            base,
            base + rules.early_min_lock,
            base + rules.min_lock,
            base + rules.min_lock + 20 * 1_440,
            u64::MAX,
        ];
        for &value in &values {
            for &until in &locks {
                for (i, &earlier) in times.iter().enumerate() {
                    for &later in &times[i..] {
                        if rules.eligible(value, until, later)
                            && !rules.eligible(value, until, earlier)
                        {
                            return Some(format!(
                                "value {value}, locked until {until}: eligible at {later} but not at {earlier}"
                            ));
                        }
                    }
                }
            }
        }
        None
    }

    /// Eligibility never comes back: whatever a bond's size and lock, once
    /// it cannot sign at some time it cannot sign at any later one, across
    /// the switch too. `prune_expired` depends on it. It holds for this
    /// build's rules and for any whose early phase asks less; an early phase
    /// asking more would break it, which is why `types.rs` refuses one.
    #[test]
    fn eligibility_only_runs_down_with_time() {
        let switch = 1_793_404_800;
        let mainnet = BondRules {
            min_bond: 1 << 37,
            min_lock: 43_200,
            early_until: 0,
            early_min_bond: 1 << 37,
            early_min_lock: 43_200,
        };
        let early = BondRules {
            early_until: switch,
            early_min_bond: 1 << 24,
            early_min_lock: 2_880,
            ..mainnet
        };
        let smaller_only = BondRules {
            early_min_lock: 43_200,
            ..early
        };
        let shorter_only = BondRules {
            early_min_bond: 1 << 37,
            ..early
        };
        for rules in [BOND_RULES, mainnet, early, smaller_only, shorter_only] {
            assert!(rules.early_phase_asks_less());
            assert_eq!(eligibility_comes_back(&rules), None, "{rules:?}");
        }
        for wrong in [
            BondRules {
                early_min_bond: 1 << 38,
                ..early
            },
            BondRules {
                early_min_lock: 43_201,
                ..early
            },
        ] {
            assert!(!wrong.early_phase_asks_less());
            assert!(eligibility_comes_back(&wrong).is_some(), "{wrong:?}");
        }
    }

    /// The rules on their own: the early minimums decide before the switch
    /// and the full ones from it, whatever this build was launched with.
    #[test]
    fn bond_rules_switch_at_their_early_until() {
        let switch = 1_793_404_800;
        let rules = BondRules {
            min_bond: 1 << 37,
            min_lock: 43_200,
            early_until: switch,
            early_min_bond: 1 << 24,
            early_min_lock: 2_880,
        };
        assert!(rules.in_early_phase(switch - 1) && !rules.in_early_phase(switch));
        assert_eq!(rules.min_bond_at(switch - 1), 1 << 24);
        assert_eq!(rules.min_bond_at(switch), 1 << 37);
        assert_eq!(rules.min_lock_at(switch - 1), 2_880);
        assert_eq!(rules.min_lock_at(switch), 43_200);
        let lasting = u64::MAX;
        assert!(rules.eligible(1 << 24, lasting, switch - 1));
        assert!(!rules.eligible(1 << 24, lasting, switch), "too small from the switch");
        let early_lock = est_midstate_height(switch - 1) + 2_880;
        assert!(rules.eligible(1 << 37, early_lock, switch - 1));
        assert!(!rules.eligible(1 << 37, early_lock, switch), "too short from the switch");
        let full_lock = est_midstate_height(switch) + 43_200;
        assert!(rules.eligible(1 << 37, full_lock, switch - 1));
        assert!(rules.eligible(1 << 37, full_lock, switch));
        // Without an early phase the full rules hold from the start.
        let none = BondRules {
            early_until: 0,
            ..rules
        };
        assert!(!none.in_early_phase(0));
        assert!(!none.eligible(1 << 24, lasting, switch - 1));
        // This build's rules are what its launch parameters say.
        assert_eq!(BOND_RULES.min_bond, crate::core::types::LAUNCH_MIN_MINING_BOND);
        assert_eq!(BOND_RULES.early_until, crate::core::types::LAUNCH_EARLY_BONDS_UNTIL);
    }

    #[test]
    fn a_producer_signs_with_the_bond_that_has_the_most_quota_left() {
        let co = |id: [u8; 32]| CoBond {
            bond_id: id,
            registration: None,
            midstate: None,
        };
        let mut producer = MinerBond {
            secret: Scalar::from_bytes_mod_order([7u8; 32]),
            bond_id: [1; 32],
            registration: None,
            midstate: None,
            co_bonds: vec![co([2; 32]), co([3; 32])],
        };
        let mine = BondEntry {
            mining_key: producer.mining_key(),
            ..eligible_bond()
        };
        let mut bonds = BondSet::default();
        bonds.insert([1; 32], mine);
        bonds.insert([2; 32], mine);
        // Registered, but naming someone else's key: never this producer's to sign.
        bonds.insert(
            [3; 32],
            BondEntry {
                mining_key: [9; 32],
                ..eligible_bond()
            },
        );

        let mut counts = im::HashMap::new();
        assert_eq!(
            producer.choose_signer(&bonds, &counts, 0),
            [1; 32],
            "own bond on ties"
        );
        counts.insert([1; 32], 5);
        counts.insert([2; 32], 2);
        assert_eq!(producer.choose_signer(&bonds, &counts, 0), [2; 32]);
        counts.insert([2; 32], 9);
        assert_eq!(producer.choose_signer(&bonds, &counts, 0), [1; 32]);

        // An unregistered co-bond is skipped, however much quota it has.
        producer.co_bonds.push(co([4; 32]));
        counts.insert([1; 32], 100);
        assert_eq!(producer.choose_signer(&bonds, &counts, 0), [2; 32]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::mmr::UtxoAccumulator;

    /// A real midstate mainnet header, height 297691, checked against its
    /// predecessor's hash with the exact code the relay uses. Production
    /// builds only: it needs the real million-step extension.
    #[cfg(not(feature = "fast-mining"))]
    #[test]
    fn verifies_a_real_midstate_header() {
        let prev = [
            0, 0, 0, 69, 80, 103, 194, 112, 22, 147, 243, 28, 0, 248, 178, 198, 115, 71, 111, 209,
            96, 194, 254, 189, 159, 129, 242, 85, 223, 228, 248, 243,
        ];
        let mut target = [255u8; 32];
        target[..6].copy_from_slice(&[0, 0, 4, 193, 32, 127]);
        let link = HeaderLink {
            post_tx_midstate: [
                77, 173, 143, 201, 58, 55, 42, 180, 120, 49, 199, 104, 109, 234, 237, 174, 168, 31,
                199, 241, 102, 160, 92, 127, 150, 150, 136, 33, 175, 108, 75, 79,
            ],
            state_root: [
                84, 171, 15, 189, 239, 148, 177, 127, 181, 83, 162, 142, 181, 144, 7, 138, 72, 17,
                227, 169, 3, 9, 21, 136, 138, 20, 150, 166, 46, 120, 122, 200,
            ],
            timestamp: 1_789_993_393,
            target,
            nonce: 9_297_194_912_428,
            final_hash: [
                0, 0, 0, 102, 168, 40, 225, 155, 113, 82, 165, 33, 248, 48, 166, 12, 34, 149, 135,
                177, 254, 193, 74, 112, 88, 28, 39, 93, 45, 106, 77, 205,
            ],
        };
        use crate::core::relay::RelayHeaders;
        let relayed = |link: &HeaderLink| {
            RelayHeaders {
                prev,
                headers: vec![link.clone()],
            }
            .verify_pow(297_691)
        };
        relayed(&link).unwrap();
        let mut flipped = link.clone();
        flipped.state_root[31] ^= 1;
        assert!(relayed(&flipped).is_err());
    }

    fn script() -> BondScript {
        BondScript {
            mining_key: [0x11; 32],
            bonded_until: 400_000,
            owner_pk: [0x22; 32],
        }
    }

    /// Computed with an independent BLAKE3 (Python `blake3`) from the byte
    /// layout midstate's own `push_data`/`push_int` produce. Midstate's side
    /// (`script::compile_mining_bond`) carries the same vector.
    #[test]
    fn golden_vector() {
        let bc = script().to_bytecode();
        assert_eq!(
            hex::encode(&bc),
            "0120001111111111111111111111111111111111111111111111111111111111111111\
             10010300801a0633012000222222222222222222222222222222222222222222222222\
             22222222222222223201010001"
        );
        assert_eq!(
            hex::encode(script().address()),
            "22fd4a4255a093856e1b4a714deb228676742accbe4e3145a6fbcb50f757b67f"
        );
        let coin = BondCoin {
            script: script(),
            value: 1 << 34,
            salt: [0x33; 32],
        };
        assert_eq!(
            hex::encode(coin.coin_id()),
            "55bc6798dad6d8bdb3b69263e8509db120146acb61c3fb5cb4be37aee8226429"
        );
    }

    #[test]
    fn parser_accepts_only_the_template() {
        let bc = script().to_bytecode();
        assert_eq!(BondScript::parse(&bc).unwrap(), script());
        for until in [0u64, 1, 255, 256, u64::MAX] {
            let s = BondScript {
                bonded_until: until,
                ..script()
            };
            assert_eq!(BondScript::parse(&s.to_bytecode()).unwrap(), s);
        }
        // Trailing opcode.
        let mut extra = bc.clone();
        extra.push(OP_DROP);
        assert!(BondScript::parse(&extra).is_err());
        // Lock height padded to four bytes: executes the same on midstate, but
        // would give one bond two addresses.
        let mut padded = Vec::new();
        push_data(&mut padded, &[0x11; 32]);
        padded.push(OP_DROP);
        push_data(&mut padded, &[0x80, 0x1a, 0x06, 0x00]);
        // Everything after the lock-height push: 35 (key) + 1 (DROP) + 6.
        padded.extend_from_slice(&bc[42..]);
        assert_eq!(bc[42], OP_CHECKTIMEVERIFY);
        assert!(BondScript::parse(&padded).is_err());
        // Truncated, and a different final push.
        assert!(BondScript::parse(&bc[..bc.len() - 1]).is_err());
        let mut two = bc.clone();
        *two.last_mut().unwrap() = 2;
        assert!(BondScript::parse(&two).is_err());
        assert!(BondScript::parse(&[]).is_err());
    }

    /// Builds a midstate-shaped UTXO set holding the bond and returns a proof
    /// plus the header state root it must verify against.
    fn proven(coin: &BondCoin, height: u64) -> (BondProof, [u8; 32]) {
        let mut coins = UtxoAccumulator::new();
        for i in 0..50u8 {
            coins.insert(hash(&[i]), true);
        }
        coins.insert(coin.coin_id(), true);
        let roots = MidstateRoots {
            coins: coins.root(true),
            commitments: hash(b"commitments"),
            chain_mmr: hash(b"chain mmr before the block"),
            burned_wots: (height >= MIDSTATE_V4_ACTIVATION_HEIGHT).then(|| hash(b"burned")),
        };
        let proof = BondProof {
            coin: *coin,
            midstate_height: height,
            roots,
            smt: coins.prove(&coin.coin_id(), true).unwrap(),
        };
        let header_root = roots.state_root(height).unwrap();
        (proof, header_root)
    }

    fn coin() -> BondCoin {
        BondCoin {
            script: script(),
            value: MIN_MINING_BOND,
            salt: [0x33; 32],
        }
    }

    #[test]
    fn proof_verifies_against_the_header_root() {
        let (proof, root) = proven(&coin(), 300_000);
        let bond = proof.verify(&root).unwrap();
        assert_eq!(bond.id, coin().coin_id());
        assert_eq!(bond.mining_key, [0x11; 32]);
        assert_eq!(bond.proven_at, 300_000);
        // Before V4 the burned-WOTS term is absent, and must be.
        let (early, early_root) = proven(&coin(), 150_000);
        early.verify(&early_root).unwrap();
    }

    #[test]
    fn tampering_is_caught() {
        let (proof, root) = proven(&coin(), 300_000);
        // Another header.
        assert!(proof.verify(&hash(b"another header")).is_err());
        // Claiming a different mining key, value or owner changes the coin id,
        // so the SMT path no longer leads to the committed root.
        for tampered in [
            BondCoin {
                script: BondScript {
                    mining_key: [0x99; 32],
                    ..script()
                },
                ..coin()
            },
            BondCoin {
                value: MIN_MINING_BOND * 2,
                ..coin()
            },
            BondCoin {
                script: BondScript {
                    bonded_until: 900_000,
                    ..script()
                },
                ..coin()
            },
        ] {
            let mut forged = proof.clone();
            forged.coin = tampered;
            assert!(forged.verify(&root).is_err());
        }
        // A pre-V4 shape presented for a post-V4 header, and vice versa.
        let mut shape = proof.clone();
        shape.roots.burned_wots = None;
        assert!(shape.verify(&root).is_err());
        // Below V2 bonds are not recognised at all.
        let mut ancient = proof;
        ancient.midstate_height = 99_999;
        assert!(ancient.verify(&root).is_err());
    }

    /// The bond size and lock are launch parameters now, so a build can be
    /// given bad ones. These are the properties every build must keep, and
    /// the reason `types.rs` refuses the worst of them at compile time.
    #[test]
    fn bond_parameters_stay_usable() {
        for (bond, lock) in [
            (MIN_MINING_BOND, MIN_REMAINING_BOND_LOCK),
            (EARLY_MIN_MINING_BOND, EARLY_MIN_REMAINING_BOND_LOCK),
        ] {
            assert_eq!(
                bond.count_ones(),
                1,
                "a bond is one midstate coin, and coin values are powers of two"
            );
            assert!(bond >= 1 << 20, "a bond has to cost something");
            assert!(lock >= 24 * 60, "the unbonding delay must outlast a reorg");
        }
        assert!(
            BOND_RULES.early_phase_asks_less(),
            "the early phase asks less, never more"
        );
        // Eligibility follows whatever this build was given, both ways, in
        // whichever phase the moment falls (the day before the switch, if
        // there is one, and a moment after it).
        for t in [EARLY_BONDS_UNTIL.max(1_792_122_068) - 86_400, 1_800_000_000] {
            let bond = Bond {
                id: [0; 32],
                mining_key: [0x11; 32],
                value: min_mining_bond(t),
                bonded_until: est_midstate_height(t) + min_remaining_bond_lock(t),
                proven_at: 300_000,
            };
            assert!(bond.eligible_at(t));
            assert!(!bond.eligible_at(t + 60), "the lock runs down");
            assert!(!Bond {
                value: min_mining_bond(t) / 2,
                ..bond
            }
            .eligible_at(t));
        }
    }

    #[test]
    fn eligibility_is_a_gate() {
        let t = 1_800_000_000;
        let bond = Bond {
            id: [0; 32],
            mining_key: [0x11; 32],
            value: min_mining_bond(t),
            bonded_until: est_midstate_height(t) + min_remaining_bond_lock(t),
            proven_at: 300_000,
        };
        assert!(bond.eligible_at(t));
        // A minute later one more block of the lock has run down: that is how
        // a bond unbonds, with no state to track.
        assert!(!bond.eligible_at(t + 60));
        assert!(!Bond {
            value: min_mining_bond(t) / 2,
            ..bond
        }
        .eligible_at(t));
        // The clock runs a week ahead of midstate's nominal schedule.
        assert_eq!(
            est_midstate_height(MIDSTATE_GENESIS_TIMESTAMP),
            CLOCK_MARGIN
        );
    }

    /// Registrations against a relay of mined midstate headers, so these run
    /// with the test build's short extensions.
    #[cfg(feature = "fast-mining")]
    mod registration {
        use super::*;
        use crate::core::relay::devnet::DevnetMidstate;
        use crate::core::relay::{Relay, RelayHeaders};

        /// 3 units of work: a day is 4,320 units, capped at 72 a header.
        const MW_TARGET: [u8; 32] = {
            let mut t = [0; 32];
            t[0] = 0x40;
            t
        };

        /// A relay holding the stand-in's headers, and a registration for
        /// `coin()` proven at its first header.
        fn relayed(above: u64) -> (Relay, BondRegistration, DevnetMidstate) {
            let mut ms = DevnetMidstate::new();
            ms.lock(&coin());
            ms.mine(1);
            let registration = BondRegistration {
                proof: ms.prove(&coin()),
            };
            ms.mine(above);
            let mut relay = Relay::genesis();
            let run = ms.from_height(ms.mined.start);
            relay
                .extend(
                    &RelayHeaders {
                        prev: run.prev,
                        headers: run.headers,
                    },
                    crate::core::state::current_timestamp(),
                )
                .unwrap();
            (relay, registration, ms)
        }

        #[test]
        fn a_day_of_relayed_work_registers_the_bond() {
            assert_eq!(registration_work(&MW_TARGET), 4_320);
            // Each stand-in header is worth over 72 units: 60 are a day.
            let (relay, reg, _) = relayed(60);
            let entry = reg.verify(&relay, &MW_TARGET).unwrap();
            assert_eq!(entry.mining_key, [0x11; 32]);
            assert_eq!(entry.proven_height, reg.proof.midstate_height);
            assert_eq!(
                entry.proven_hash,
                relay.get(entry.proven_height).unwrap().hash
            );
        }

        #[test]
        fn less_than_a_day_does_not() {
            let (relay, reg, _) = relayed(59);
            let err = reg.verify(&relay, &MW_TARGET).unwrap_err().to_string();
            assert!(err.contains("units of relayed midstate work"), "{err}");
        }

        /// The yardstick is the registering block's own target: the same
        /// headers fall short once midwimble's hashrate has grown past what
        /// they carry (at 64 units a block, a day is more than 60 of them).
        #[test]
        fn the_bar_rises_with_midwimbles_hashrate() {
            let mut harder = MW_TARGET;
            harder[0] = 0x04;
            let (relay, reg, _) = relayed(60);
            assert!(
                registration_cap(&harder) > relay.tip().work,
                "each header now counts in full"
            );
            assert!(reg.verify(&relay, &harder).is_err());
        }

        /// The header must be on the relay's chain, and the proof must match
        /// its state root: a proof against any other header, a header the
        /// relay never saw, or the root, is refused.
        #[test]
        fn the_header_must_be_the_relays() {
            let (relay, reg, ms) = relayed(60);
            let mut elsewhere = reg.clone();
            elsewhere.proof.midstate_height += 1;
            assert!(elsewhere.verify(&relay, &MW_TARGET).is_err());
            let mut unseen = reg.clone();
            unseen.proof.midstate_height = ms.height() + 10;
            let err = unseen.verify(&relay, &MW_TARGET).unwrap_err().to_string();
            assert!(err.contains("not on the relay's chain"), "{err}");
            let mut at_root = reg.clone();
            at_root.proof.midstate_height = relay.base().height;
            assert!(at_root.verify(&relay, &MW_TARGET).is_err());
            // A coin the header's state does not hold.
            let mut forged = reg.clone();
            forged.proof.coin.value *= 2;
            assert!(forged.verify(&relay, &MW_TARGET).is_err());
        }

        /// A proof goes stale only when relaying more cannot help it: its
        /// header is not the relay's at its height, has left the window, or
        /// is the root. Buried or not, a header the relay holds is live, and
        /// so is one the relay has yet to reach.
        #[test]
        fn a_proof_is_stale_only_once_its_header_is_gone() {
            let (relay, reg, _) = relayed(5);
            assert!(!reg.proof_is_stale(&relay), "relayed, not yet buried");
            let (relay, reg, _) = relayed(60);
            assert!(!reg.proof_is_stale(&relay), "relayed and buried");
            let mut ahead = reg.clone();
            ahead.proof.midstate_height = relay.tip().height + 1;
            assert!(!ahead.proof_is_stale(&relay), "not reached yet");
            // Another header at its height, as a heavier branch leaves it.
            let mut replaced = reg.clone();
            replaced.proof.roots.chain_mmr = [7; 32];
            assert!(replaced.proof_is_stale(&relay));
            let mut below = reg.clone();
            below.proof.midstate_height = relay.base().height - 1;
            assert!(below.proof_is_stale(&relay), "below the window");
            let mut at_root = reg;
            at_root.proof.midstate_height = relay.base().height;
            assert!(at_root.proof_is_stale(&relay));
        }
    }
}

#[cfg(test)]
mod shelf_life_tests {
    use super::*;
    use crate::core::relay::RELAY_WINDOW;
    use crate::core::types::GENESIS_TARGET;

    /// The burial is a day of midwimble's work counted in midstate headers:
    /// an hour while midstate's headers are much heavier than midwimble's
    /// blocks, `1440 × share` headers above that, a day at parity, and the
    /// whole window at twice midstate's difficulty, where nothing registers.
    #[test]
    fn the_burial_is_a_day_of_midwimbles_work_in_midstate_headers() {
        let t = GENESIS_TARGET;
        let w = calculate_work(&t);
        assert_eq!(burial_headers(&t, w * 100), REGISTRATION_MIN_HEADERS as u64);
        assert_eq!(burial_headers(&t, w * 24), REGISTRATION_MIN_HEADERS as u64);
        assert_eq!(burial_headers(&t, w * 4), 360, "a quarter share: six hours");
        assert_eq!(burial_headers(&t, w), 1440, "parity: a day");
        assert!(burial_headers(&t, w / 2) >= RELAY_WINDOW, "never, at twice");
        assert_eq!(
            burial_headers(&t, 0) as u128,
            registration_work(&t),
            "no work never divides by zero"
        );
    }

    #[test]
    fn a_held_proof_is_kept_until_an_hour_before_its_header_leaves() {
        let h = 400_000;
        let live = |left| HeldProof::Live { left };
        assert_eq!(HeldProof::at(h, h), live(RELAY_WINDOW));
        assert_eq!(HeldProof::at(h, h - 5), live(RELAY_WINDOW + 5));
        let last_hour = h + RELAY_WINDOW - PROOF_REFRESH_MARGIN;
        assert_eq!(HeldProof::at(h, last_hour), live(PROOF_REFRESH_MARGIN));
        assert_eq!(
            HeldProof::at(h, last_hour + 1),
            HeldProof::Expiring {
                left: PROOF_REFRESH_MARGIN - 1
            }
        );
        // The window's lowest entry can still register; one past it cannot.
        assert_eq!(
            HeldProof::at(h, h + RELAY_WINDOW),
            HeldProof::Expiring { left: 0 }
        );
        assert_eq!(HeldProof::at(h, h + RELAY_WINDOW + 1), HeldProof::Expired);
        assert_eq!(HeldProof::at(h, u64::MAX), HeldProof::Expired);
        assert!(!HeldProof::at(h, h + 100).needs_refresh());
        assert!(HeldProof::at(h, last_hour + 1).needs_refresh());
        assert!(HeldProof::at(h, h + RELAY_WINDOW + 1).needs_refresh());
    }

    /// `bond register` runs once to take a proof and again once it is buried
    /// with a quarter to spare. The second run must keep the proof, or the
    /// two runs would chase each other for ever, and it does from a tiny
    /// share to past parity.
    #[test]
    fn a_proof_just_buried_is_kept() {
        let t = GENESIS_TARGET;
        let w = calculate_work(&t);
        let h = 400_000;
        for header_work in [w * 100, w * 4, w * 2, w, w * 4 / 5] {
            let burial = burial_headers(&t, header_work);
            let second_run = h + burial + burial / 4;
            assert!(
                !HeldProof::at(h, second_run).needs_refresh(),
                "a burial of {burial} headers"
            );
        }
    }
}

#[cfg(test)]
mod retarget_tests {
    use super::*;
    use primitive_types::U256;

    /// A target carrying `doublings` more work per block than genesis: work
    /// is `U256::MAX / target`, so halving the target doubles the work.
    fn harder_by(doublings: u32) -> [u8; 32] {
        (U256::from_big_endian(&super::super::types::GENESIS_TARGET) >> doublings as usize)
            .to_big_endian()
    }

    /// The easiest target there is, so the least work a block can carry.
    const EASIEST: [u8; 32] = [0xff; 32];

    /// A moment the retarget is in force, and past any early phase.
    fn retargeting() -> u64 {
        BOND_RETARGET_FROM + 1
    }

    #[test]
    fn work_doublings_are_measured_against_genesis() {
        assert_eq!(
            work_doublings_since_genesis(&super::super::types::GENESIS_TARGET),
            0,
            "genesis is the zero point"
        );
        for d in 1..=12u32 {
            assert_eq!(
                work_doublings_since_genesis(&harder_by(d)),
                d as i32,
                "{d} halvings of the target is {d} doublings of work"
            );
        }
        assert!(
            work_doublings_since_genesis(&EASIEST) < 0,
            "a chain easier than it launched reads negative"
        );
    }

    /// Nothing changes until the retarget begins: a month of mainnet prices
    /// every bond at the launch minimum however the hashrate moves.
    #[test]
    fn the_retarget_is_inert_before_it_begins() {
        let before = BOND_RETARGET_FROM - 1;
        for d in [0, 4, 8, 64] {
            assert_eq!(
                registration_min_bond(&harder_by(d), before),
                min_mining_bond(before),
                "the retarget cannot bite at {before} (+{d} doublings)"
            );
        }
    }

    /// One doubling of the bond per `WORK_DOUBLINGS_PER_BOND_DOUBLING`
    /// doublings of work, and no partial steps in between.
    #[test]
    fn the_minimum_doubles_once_per_four_doublings_of_work() {
        let t = retargeting();
        let floor = min_mining_bond(t);
        let per = WORK_DOUBLINGS_PER_BOND_DOUBLING;
        for step in 0..=MAX_BOND_DOUBLINGS {
            for within in 0..per {
                let d = step * per + within;
                assert_eq!(
                    registration_min_bond(&harder_by(d), t),
                    floor << step,
                    "{d} doublings of work should ask {} units",
                    floor << step
                );
            }
        }
    }

    /// The ceiling holds however far midwimble's hashrate runs, and the
    /// floor holds however far it falls: the retarget only ever adds to what
    /// [`eligible`] already asks, so it can never strand a bond.
    #[test]
    fn the_retarget_stays_between_the_launch_minimum_and_the_ceiling() {
        let t = retargeting();
        for d in [0, 1, 7, 8, 9, 40, 100, 200] {
            let min = registration_min_bond(&harder_by(d), t);
            assert!(
                (min_mining_bond(t)..=MAX_MINING_BOND).contains(&min),
                "+{d} doublings asked {min}, outside [{}, {}]",
                min_mining_bond(t),
                MAX_MINING_BOND
            );
            assert_eq!(min.count_ones(), 1, "a bond is one midstate coin: {min}");
        }
        assert_eq!(
            registration_min_bond(&EASIEST, t),
            min_mining_bond(t),
            "an easier chain never asks less than the launch minimum"
        );
        assert_eq!(
            registration_min_bond(&harder_by(200), t),
            MAX_MINING_BOND,
            "the ceiling is the ceiling"
        );
        assert_eq!(
            registration_min_bond(&[0; 32], t),
            min_mining_bond(t),
            "a degenerate target reads as no work at all, which asks the \
             floor rather than the ceiling: the safe direction"
        );
    }

    /// The minimum only ever rises with the work, never falls with it.
    #[test]
    fn the_minimum_is_monotone_in_the_work() {
        let t = retargeting();
        let mut last = 0;
        for d in 0..=40u32 {
            let min = registration_min_bond(&harder_by(d), t);
            assert!(min >= last, "+{d} doublings dropped the minimum");
            last = min;
        }
    }

    fn registration(value: u64, bonded_until: u64) -> BondRegistration {
        BondRegistration {
            proof: BondProof {
                coin: BondCoin {
                    script: BondScript {
                        mining_key: [1; 32],
                        bonded_until,
                        owner_pk: [2; 32],
                    },
                    value,
                    salt: [3; 32],
                },
                midstate_height: 300_000,
                roots: MidstateRoots {
                    coins: [0; 32],
                    commitments: [0; 32],
                    chain_mmr: [0; 32],
                    burned_wots: None,
                },
                smt: UtxoAccumulator::from_set([[0; 32]], true)
                    .prove(&[0; 32], true)
                    .unwrap(),
            },
        }
    }

    /// Past the switch, a registration at the launch minimum is refused once
    /// the work has doubled the bar, and one at the new bar is taken.
    #[test]
    fn a_registration_under_the_retargeted_minimum_is_refused() {
        let t = retargeting();
        let target = harder_by(WORK_DOUBLINGS_PER_BOND_DOUBLING);
        let asked = registration_min_bond(&target, t);
        assert_eq!(asked, min_mining_bond(t) * 2, "one step up");
        let until = est_midstate_height(t) + min_remaining_bond_lock(t);
        let none = BondSet::default();

        let err = precheck_registrations(&none, &[registration(asked / 2, until)], &target, t)
            .unwrap_err()
            .to_string();
        assert!(err.contains("at least"), "{err}");
        assert!(err.contains("at this block's difficulty"), "{err}");

        precheck_registrations(&none, &[registration(asked, until)], &target, t)
            .expect("a bond at the retargeted minimum registers");
        // And the same bond would have been fine at genesis difficulty.
        precheck_registrations(
            &none,
            &[registration(asked / 2, until)],
            &super::super::types::GENESIS_TARGET,
            t,
        )
        .expect("the launch minimum still registers while the work has not moved");
    }

    /// The whole point of gating the retarget at registration: a bond locked
    /// under the old minimum keeps signing, and keeps counting towards the
    /// cap, after the bar has risen above it. The retarget prices the inflow
    /// and the stock follows as locks run out, rather than stranding coins
    /// their owners can no longer move.
    #[test]
    fn a_bond_registered_under_the_old_minimum_is_grandfathered() {
        let t = retargeting();
        let target = harder_by(MAX_BOND_DOUBLINGS * WORK_DOUBLINGS_PER_BOND_DOUBLING);
        assert_eq!(registration_min_bond(&target, t), MAX_MINING_BOND);

        let old = BondEntry {
            mining_key: [7; 32],
            value: min_mining_bond(t),
            bonded_until: u64::MAX,
            proven_height: 0,
            proven_hash: [0; 32],
        };
        assert!(
            old.value < registration_min_bond(&target, t),
            "the bar has risen above this bond"
        );
        assert!(
            old.eligible_at(t),
            "a bond already locked still authorises blocks"
        );

        let mut bonds = BondSet::default();
        bonds.insert([9; 32], old);
        assert_eq!(
            signer_cap(&bonds, t),
            signer_cap(&{
                let mut rich = BondSet::default();
                rich.insert([9; 32], BondEntry { value: MAX_MINING_BOND, ..old });
                rich
            }, t),
            "the cap counts bonds, not what they lock: an old bond is a full slot"
        );
        assert!(
            bonds.prune_expired(t).is_empty(),
            "and the retarget never prunes it"
        );
    }
}

/// The per-bond GCRA escalator (Candidate v3): the fold, the gap relief and the
/// escalated target, pinned as pure functions so a change to any of them shows
/// up here rather than as a chain split.
#[cfg(test)]
mod escalator_tests {
    use super::*;
    use crate::core::types::State;

    fn base() -> [u8; 32] {
        // A typical ASERT target: some leading zero bits, so doubling and
        // halving actually move it.
        let mut t = [0u8; 32];
        t[0] = 0x00;
        t[1] = 0x0f;
        t[31] = 0xff;
        t
    }

    fn u256(b: &[u8; 32]) -> U256 {
        U256::from_big_endian(b)
    }

    fn esc(n: u64) -> Escalation {
        Escalation {
            cand_mtp: 1_000_000,
            n,
            active: true,
        }
    }

    /// No premium means the base target bit for bit, which is what keeps every
    /// block below the fork on the rules it was mined under.
    #[test]
    fn no_premium_is_the_exact_identity() {
        let t = base();
        assert_eq!(escalated_target(&t, 0), t);
        // And an inactive escalator never produces one.
        let idle = Escalation::default();
        let window = im::Vector::new();
        assert_eq!(
            escalated_premium(&window, Some([1u8; 32]), &idle, &[1, 2, 3], 10),
            0
        );
    }

    /// More premium is always more work: the target never rises, never reaches
    /// zero, and halves for every whole bit.
    #[test]
    fn the_target_only_hardens_and_halves_per_bit() {
        let t = base();
        let mut last = u256(&t);
        for p in (0..=(E_MAX << 16)).step_by(1024) {
            let got = u256(&escalated_target(&t, p));
            assert!(got <= last, "target rose at premium {p}");
            assert!(!got.is_zero(), "target hit zero at premium {p}");
            assert!(got <= u256(&t), "target above base at premium {p}");
            last = got;
        }
        // One whole bit is a halving (within the fixed-point rounding).
        for bit in 1..=E_MAX {
            let halved = u256(&escalated_target(&t, bit << 16));
            let exact = u256(&t) >> (bit as usize);
            let diff = if halved > exact {
                halved - exact
            } else {
                exact - halved
            };
            assert!(
                diff <= exact / 1_000_000 + U256::one(),
                "{bit} bits: {halved:?} is not {exact:?}"
            );
        }
    }

    /// The ceiling is 256× the base work — `E_MAX` bits — and the fold's own
    /// premium is capped there, so no cadence can ask for more.
    #[test]
    fn premium_is_capped_at_eight_bits() {
        // A bond that signs every block of a window stamped one second apart.
        let mut window = im::Vector::new();
        for k in 0..64u64 {
            window.push_back((Some([7u8; 32]), 1_000_000 + k));
        }
        let e = esc(1);
        let (_, p) = escalation_state(&window, Some([7u8; 32]), &e);
        assert_eq!(p, E_MAX << 16, "the fold's premium runs past E_MAX");
        let t = base();
        assert_eq!(
            u256(&escalated_target(&t, p)),
            u256(&t) >> E_MAX,
            "the ceiling is not 256x"
        );
    }

    /// A bond signing faster than its interval accrues debt; one signing slower
    /// does not. `I = 40 × N`, so with one bond anything under 40 s is fast.
    #[test]
    fn the_fold_charges_a_bond_signing_faster_than_its_interval() {
        let e = esc(1);
        let i = e.i_secs();
        assert_eq!(i, 40);
        let fast: im::Vector<(Option<[u8; 32]>, u64)> =
            (0..40u64).map(|k| (Some([7u8; 32]), 1_000_000 + k * 20)).collect();
        let slow: im::Vector<(Option<[u8; 32]>, u64)> =
            (0..40u64).map(|k| (Some([7u8; 32]), 1_000_000 + k * 120)).collect();
        let mut e_fast = e;
        e_fast.cand_mtp = 1_000_000 + 39 * 20;
        let mut e_slow = e;
        e_slow.cand_mtp = 1_000_000 + 39 * 120;
        let (_, p_fast) = escalation_state(&fast, Some([7u8; 32]), &e_fast);
        let (_, p_slow) = escalation_state(&slow, Some([7u8; 32]), &e_slow);
        assert!(p_fast > 0, "a 20 s cadence with I = 40 s owes nothing?");
        assert_eq!(p_slow, 0, "a 120 s cadence owes premium");
        // And another bond's blocks are not counted against it.
        let (_, p_other) = escalation_state(&fast, Some([9u8; 32]), &e_fast);
        assert_eq!(p_other, 0);
    }

    /// The anchor is the newest of the last eleven timestamps, so backdating one
    /// block and forward-dating the next buys nothing.
    #[test]
    fn gap_relief_cannot_be_manufactured_by_a_backdate_then_forwarddate() {
        // Eleven headers, one backdated an hour, the newest stamped now.
        let newest = 2_000_000u64;
        let mut ts: Vec<u64> = (0..10).map(|k| newest - 600 + k * 60).collect();
        ts.push(newest);
        assert_eq!(gap_relief(&ts, newest), 0);
        assert_eq!(gap_relief(&ts, newest + GAP_GRACE), 0);

        // A backdated block inside the eleven does not lower the anchor: the
        // relief is what the *other* headers' newest stamp allows, not what an
        // hour-early parent would.
        let mut sandwiched = ts.clone();
        sandwiched[10] = newest - 3_600; // the parent itself, an hour early
        assert_eq!(
            gap_relief(&sandwiched, newest + GAP_GRACE),
            (2u64 << 16),
            "a backdated parent bought more relief than the newest header allows"
        );

        // Relief starts past the grace and reaches E_MAX at 34 minutes.
        let one_bit = 1u64 << 16;
        assert_eq!(
            gap_relief(&ts, newest + GAP_GRACE + GAP_TAU),
            one_bit,
            "one bit per GAP_TAU past the grace"
        );
        assert_eq!(
            gap_relief(&ts, newest + GAP_GRACE + E_MAX * GAP_TAU),
            E_MAX << 16
        );
        assert_eq!(
            gap_relief(&ts, newest + GAP_GRACE + 100 * GAP_TAU),
            E_MAX << 16,
            "relief is capped"
        );
        // The grace is exactly two future limits, so relief cannot begin while
        // a block could still be stamped within the timestamp rule's slack.
        assert_eq!(GAP_GRACE, 2 * crate::core::types::MAX_FUTURE_BLOCK_TIME);

        // Relief only ever lowers the premium, never lifts it past zero.
        let e = esc(1);
        let window: im::Vector<(Option<[u8; 32]>, u64)> =
            (0..40u64).map(|k| (Some([7u8; 32]), 1_000_000 + k * 20)).collect();
        let mut e_now = e;
        e_now.cand_mtp = 1_000_000 + 39 * 20;
        let charged = escalated_premium(&window, Some([7u8; 32]), &e_now, &ts, e_now.cand_mtp);
        assert!(charged > 0);
        assert_eq!(
            escalated_premium(
                &window,
                Some([7u8; 32]),
                &e_now,
                &ts,
                newest + GAP_GRACE + E_MAX * GAP_TAU
            ),
            0,
            "full relief must not go negative"
        );
    }

    /// The anchor is the newest of the **last eleven** stamps, the very window
    /// `median_time_floor` reads: a caller that hands over a longer history
    /// cannot be moved by an older outlier.
    #[test]
    fn gap_relief_reads_the_same_eleven_stamps_as_the_median() {
        let newest = 2_000_000u64;
        // Fifteen stamps, oldest first, the first an hour ahead of its
        // neighbours: outside the eleven the timestamp rule reads.
        let mut outlier: Vec<u64> = (0..15).map(|k| newest - 840 + k * 60).collect();
        let plain = outlier.clone();
        outlier[0] = newest + 3_600;
        let one_bit = newest + GAP_GRACE + GAP_TAU;
        assert_eq!(
            gap_relief(&outlier, one_bit),
            gap_relief(&plain, one_bit),
            "an outlier outside the last eleven moved the anchor"
        );
        // And the eleven it does read still set it exactly.
        assert_eq!(gap_relief(&outlier, one_bit), 1u64 << 16);
        assert_eq!(gap_relief(&outlier, newest + GAP_GRACE), 0);
        assert_eq!(
            gap_relief(&outlier, newest + GAP_GRACE + E_MAX * GAP_TAU),
            E_MAX << 16
        );
    }


    /// The representative base target these vectors were computed against.
    const VECTOR_BASE: [u8; 32] = [
        0x00, 0x0f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];

    /// Deterministic golden vectors, emitted by the Gate-1 Python model
    /// (`/tmp/verify_v3.py`, `emit_rust`): the fold, the relief, the effective
    /// premium and the escalated target are pinned bit for bit against an
    /// independent implementation of the same rule.
    #[test]
    fn the_fold_matches_the_python_golden_vectors() {
        let (a, b) = ([0xa1u8; 32], [0xb2u8; 32]);
        let vectors: Vec<(u64, u64, Vec<u64>, u64, Vec<(u8, u64)>, u64, u64, u64, u64, [u8; 32])> = vec![
            // 0: zero debt
            (1u64, 1000000u64, vec![999400, 999460, 999520, 999580, 999640, 999700, 999760, 999820, 999880, 999940, 1000000], 1000300u64,
             vec![(1u8, 995000u64)], 995040u64, 0u64, 0u64, 0u64,
             [0x00, 0x0f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            // 1: fractional debt
            (1u64, 1000000u64, vec![999400, 999460, 999520, 999580, 999640, 999700, 999760, 999820, 999880, 999940, 1000000], 1000060u64,
             vec![(1u8, 1000180u64)], 1000220u64, 98304u64, 0u64, 98304u64,
             [0x00, 0x05, 0xa8, 0xcf, 0x46, 0xa7, 0x7b, 0xb6, 0x12, 0xec, 0x75, 0x14, 0x40, 0x05, 0xa8, 0xcf, 0x46, 0xa7, 0x7b, 0xb6, 0x12, 0xec, 0x75, 0x14, 0x40, 0x05, 0xa8, 0xcf, 0x46, 0xa7, 0x7b, 0xb5]),
            // 2: E_MAX clamp
            (1u64, 1000000u64, vec![999400, 999460, 999520, 999580, 999640, 999700, 999760, 999820, 999880, 999940, 1000000], 1000060u64,
             vec![(1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64), (1u8, 1000300u64)], 1000780u64, 524288u64, 0u64, 524288u64,
             [0x00, 0x00, 0x0f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            // 3: partial relief
            (1u64, 1000000u64, vec![999400, 999460, 999520, 999580, 999640, 999700, 999760, 999820, 999880, 999940, 1000000], 1001920u64,
             vec![(1u8, 1000320u64)], 1000360u64, 327680u64, 262144u64, 65536u64,
             [0x00, 0x07, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            // 4: full relief
            (1u64, 1000000u64, vec![999400, 999460, 999520, 999580, 999640, 999700, 999760, 999820, 999880, 999940, 1000000], 1002040u64,
             vec![(1u8, 1000320u64)], 1000360u64, 327680u64, 524288u64, 0u64,
             [0x00, 0x0f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            // 5: outlier outside the 11
            (1u64, 1000000u64, vec![1003600, 999160, 999220, 999280, 999340, 999400, 999460, 999520, 999580, 999640, 999700, 999760, 999820, 999880, 999940], 1001770u64,
             vec![(1u8, 1000320u64)], 1000360u64, 327680u64, 65536u64, 262144u64,
             [0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            // 6: other bonds ignored
            (1u64, 1000000u64, vec![999400, 999460, 999520, 999580, 999640, 999700, 999760, 999820, 999880, 999940, 1000000], 1000060u64,
             vec![(1u8, 998000u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64), (0u8, 1000400u64)], 998040u64, 0u64, 0u64, 0u64,
             [0x00, 0x0f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            // 7: at the burst bound
            (1u64, 1000000u64, vec![999400, 999460, 999520, 999580, 999640, 999700, 999760, 999820, 999880, 999940, 1000000], 1000060u64,
             vec![(1u8, 1000120u64)], 1000160u64, 0u64, 0u64, 0u64,
             [0x00, 0x0f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        ];
        assert_eq!(vectors.len(), 8, "the golden set shrank");
        for (n, cand_mtp, prev, ts, window, want_x, want_p, want_relief, want_peff, want_target) in
            vectors
        {
            let mut w: im::Vector<(Option<[u8; 32]>, u64)> = im::Vector::new();
            for (tag, mtp) in window {
                w.push_back((if tag == 1 { Some(a) } else { Some(b) }, mtp));
            }
            let esc = Escalation {
                cand_mtp,
                n,
                active: true,
            };
            let (x, p) = escalation_state(&w, Some(a), &esc);
            assert_eq!(x, want_x, "x at cand_mtp {cand_mtp}");
            assert_eq!(p, want_p, "p_fp at cand_mtp {cand_mtp}");
            assert_eq!(gap_relief(&prev, ts), want_relief, "relief at ts {ts}");
            assert_eq!(
                escalated_premium(&w, Some(a), &esc, &prev, ts),
                want_peff,
                "p_eff at ts {ts}"
            );
            assert_eq!(
                escalated_target(&VECTOR_BASE, want_peff),
                want_target,
                "pow_target at p_eff {want_peff}"
            );
        }
    }

    /// Every premium the rule can ask for: the target never rises, is the base
    /// target at zero and an exact 256x at `E_MAX`, and stays within 1% of
    /// `2^(-p/65536)` throughout — the 16.16 polynomial is ASERT's, so the only
    /// error is its truncation.
    #[test]
    fn the_target_is_monotone_and_accurate_over_every_premium() {
        let t = base();
        let base_u = u256(&t);
        // The top 128 bits as f64: the ratio is scale-free, and the shift keeps
        // full relative precision.
        let base_hi = (base_u >> 128).low_u128() as f64;
        let mut last = base_u;
        let mut max_err = 0.0f64;
        let steps = (E_MAX << 16) + 1;
        for p in 0..steps {
            let got = u256(&escalated_target(&t, p));
            assert!(got <= last, "the target rose at premium {p}");
            last = got;
            let expect = base_hi * 2f64.powf(-(p as f64) / 65536.0);
            let err = ((got >> 128).low_u128() as f64 - expect).abs() / expect;
            max_err = max_err.max(err);
        }
        assert_eq!(u256(&escalated_target(&t, 0)), base_u, "not the identity at 0");
        assert_eq!(
            u256(&escalated_target(&t, E_MAX << 16)),
            base_u >> E_MAX,
            "not 256x at E_MAX"
        );
        assert!(
            max_err < 0.01,
            "max relative error {max_err:e} over {steps} premiums"
        );
        eprintln!(
            "escalated_target: {steps} premiums, max relative error {:.3e}",
            max_err
        );
    }

    /// The window a restored node rebuilds from headers folds to exactly what a
    /// node that applied every block had: that is what makes the premium
    /// consensus rather than local history.
    #[test]
    fn a_window_rebuilt_from_headers_matches_the_live_one() {
        // Every block at or after the fork, so the window fills exactly as a
        // chain that crossed it would: nine thousand blocks is more than the
        // window holds.
        let blocks: Vec<(u64, Option<[u8; 32]>, u64)> = (0..9_000u64)
            .map(|k| {
                let signer = if k % 3 == 0 { None } else { Some([(k % 5) as u8; 32]) };
                (ESCALATE_FROM + k, signer, 1_000_000 + k * 37)
            })
            .collect();

        // What `apply_batch` leaves, block by block.
        let mut live: im::Vector<(Option<[u8; 32]>, u64)> = im::Vector::new();
        let mut times: Vec<u64> = Vec::new();
        for (_, signer, ts) in &blocks {
            let mtp = crate::core::state::median_time_floor(&times).unwrap_or(0);
            live.push_back((*signer, mtp));
            if live.len() > ESCALATE_WINDOW {
                live.pop_front();
            }
            times.push(*ts);
        }

        let mut restored = State::genesis();
        rebuild_escalation_window(&mut restored, blocks.clone());
        assert_eq!(restored.escalation_window, live);
        assert_eq!(restored.escalation_window.len(), ESCALATE_WINDOW);

        // Nothing before the fork joins it, whatever the caller passes: the
        // first two hundred blocks relabelled below the activation height.
        let mut below = State::genesis();
        rebuild_escalation_window(
            &mut below,
            blocks
                .iter()
                .take(200)
                .map(|(h, signer, ts)| (h - ESCALATE_FROM, *signer, *ts)),
        );
        assert!(below.escalation_window.is_empty(), "the window is gated by height");

        // Every bond folds the same on both.
        for id in 0..5u8 {
            let e = Escalation {
                cand_mtp: 1_000_000 + 8_999 * 37,
                n: 5,
                active: true,
            };
            assert_eq!(
                escalation_state(&live, Some([id; 32]), &e),
                escalation_state(&restored.escalation_window, Some([id; 32]), &e),
                "bond {id} folds differently after a restore"
            );
        }

        // The eleven headers before the window are what make its oldest entry
        // exact: without them that entry would read 0, not the real MTP-11.
        let mut short = State::genesis();
        rebuild_escalation_window(
            &mut short,
            blocks[blocks.len() - ESCALATE_WINDOW..].to_vec(),
        );
        assert_eq!(short.escalation_window.len(), ESCALATE_WINDOW);
        assert_eq!(short.escalation_window.len(), ESCALATE_WINDOW);
        assert_ne!(
            short.escalation_window.front(),
            live.front(),
            "the MTP lookback changed nothing, so the test proves nothing"
        );
        assert_eq!(short.escalation_window.back(), live.back());
    }
}

/// `MinerBond::signer_for` from `ESCALATE_FROM`: a producer holding several
/// bonds signs with the least-indebted one, ties broken on bond id.
#[cfg(test)]
mod escalator_signer_tests {
    use super::*;

    fn bond_set(ids: &[[u8; 32]], key: [u8; 32]) -> BondSet {
        let until = est_midstate_height(1_000_000) + MAX_BOND_HORIZON / 2;
        let mut bonds = BondSet::default();
        for id in ids {
            bonds.insert(
                *id,
                BondEntry {
                    mining_key: key,
                    value: MIN_MINING_BOND,
                    bonded_until: until,
                    proven_height: 1,
                    proven_hash: [0u8; 32],
                },
            );
        }
        bonds
    }

    #[test]
    fn the_signer_rotates_away_from_an_indebted_bond() {
        let secret = Scalar::from_bytes_mod_order(hash(b"rotating producer"));
        let key = RistrettoPoint::mul_base(&secret).compress().to_bytes();
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let bonds = bond_set(&[a, b], key);
        let producer = MinerBond {
            secret,
            bond_id: a,
            registration: None,
            midstate: None,
            co_bonds: vec![CoBond {
                bond_id: b,
                registration: None,
                midstate: None,
            }],
        };
        let counts = im::HashMap::new();

        // Before the fork the least-used bond wins, as it always has.
        let mut used = im::HashMap::new();
        used.insert(b, 3u32);
        assert_eq!(producer.signer_for(&bonds, &used, 1_000_000, None), Some(a));

        // From the fork the escalator decides: `a` has signed the window at one
        // second apart and owes the maximum, `b` signed nothing.
        let mut window: im::Vector<(Option<[u8; 32]>, u64)> = im::Vector::new();
        for k in 0..32u64 {
            window.push_back((Some(a), 1_000_000 + k));
        }
        let esc = Escalation {
            cand_mtp: 1_000_031,
            n: 2,
            active: true,
        };
        assert_eq!(
            producer.signer_for(&bonds, &counts, 1_000_000, Some((&window, &esc))),
            Some(b),
            "the producer kept piling blocks on the indebted bond"
        );

        // With both equally indebted the tie breaks on bond id, so every node
        // picks the same signer for the same template.
        for k in 0..32u64 {
            window.push_back((Some(b), 1_000_000 + k));
        }
        assert_eq!(
            producer.signer_for(&bonds, &counts, 1_000_000, Some((&window, &esc))),
            Some(a)
        );
    }
}
