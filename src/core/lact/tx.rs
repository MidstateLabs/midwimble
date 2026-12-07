//! LACT+ transaction envelope: coins in, coins out, one balance header.
//!
//! Exists because a header is not a transaction. [`Header`] proves that two
//! sides of *some* coin set balance, non-negative and digit by digit, but it
//! says nothing about which coins those are, what the fee was, or how the
//! recipient is to find the output. This module ties the header to concrete
//! commitments and carries the two credentials that make a payment land: the
//! ML-KEM-768 ciphertext that delivers an opening to its recipient, and the
//! ML-DSA-65 key that authorises spending an output.
//!
//! # Where this sits, and how it coexists with legacy transactions
//!
//! Midwimble's legacy path is `mw::Transaction` inside a [`Batch`]: Pedersen
//! commitments, Schnorr owner keys, kernel excess. Nothing here touches it —
//! the legacy wire formats and golden vectors are unchanged by design, and the
//! two paths never share a struct, a tag or a length.
//!
//! [`Batch`]: crate::core::types::Batch
//!
//! Coexistence is by **parallel envelope plus state-key compatibility**:
//!
//! - The UTXO map is already keyed by a 32-byte outpoint (`types::Point32`), so
//!   a LACT+ output id fits beside a Pedersen commitment without re-keying the
//!   accumulator. What a PQ output needs and a legacy one does not is its own
//!   *record* (31,568 bytes of coin against 100-odd bytes of output), which is a
//!   storage decision, not a format collision.
//! - This envelope carries its own `version` byte and `kind` tag, so a decoder
//!   can tell a PQ transaction from a legacy one before it parses anything else,
//!   and a later version can add fields without re-reading old blocks.
//! - A block body would carry `Vec<LactTx>` in a *new* batch version rather than
//!   inside `TxBody`. That is deliberate: `…metadata.v1` hashes are consensus,
//!   so retro-fitting a new output shape into them would re-hash history. The
//!   block plumbing is a later pass; this pass proves the envelope and its
//!   verifier on their own.
//!
//! # What `verify` proves, and what it deliberately does not
//!
//! `verify` is self-contained: it checks every output's range proof, both header
//! challenges, and that the header's signed `pk` is exactly the sum of the
//! commitments the transaction claims to move. It does **not** check, and must
//! not be read as checking:
//!
//! - **That an input is unspent.** LACT+ keeps no spent set; the same commitment
//!   twice in one header is arithmetically sound. The ledger rejects the replay,
//!   which is why [`LactInput::outpoint`] is in the envelope.
//! - **That an input's `u` is the commitment the chain holds.** The rows are
//!   carried so the header verifies without state. Consensus must use its own
//!   copy from the UTXO set — the same split the reference makes.
//! - **That a spend key belongs to the output being spent.** `verify` checks
//!   that each input carries a valid ML-DSA-65 signature by *its own* key over
//!   the digest, and refuses an unsigned input outright. It cannot know which
//!   key the spent output committed to, because that output is not in the
//!   transaction: consensus must compare `input.spend_pk` with the UTXO record,
//!   exactly as it compares `input.u`. Without that comparison an attacker can
//!   substitute their own key and sign over the new digest — pinned by
//!   `substituted_spend_key_is_rejected`, which asserts both halves of that
//!   statement.
//! - **That the recipient can open an output.** The delivery slots are covered
//!   by the digest, so nobody can alter them after signing, but decrypting them
//!   is the recipient's business (see [`stealth`](crate::core::lact::stealth)).
//!
//! # Fees
//!
//! The construction balances exactly — the reference returns 0 when the two
//! sides differ — so a fee cannot be implicit. It is a **public output**: the
//! fee coin is `H(binary(fee))`, a mint coin whose value anyone can recompute.
//! [`LactTx::fee`] is the plaintext amount and [`LactTx::verify`] checks the two
//! agree, so the miner is paid exactly `fee` and no witness can redirect it.
//!
//! The cost is a shape limit worth stating plainly: a side holds at most
//! [`MAX_ADDITIONS`] coins, so a fee consumes an output slot. A two-recipient
//! payment therefore pays no fee in the same header; a wallet that must pay one
//! folds the fee into an output or splits the transaction.
//!
//! # Minted transactions and finding F-LACT-4
//!
//! A minted header commits to `c_hat_p[j] = c_j - 2c_{j+1}`, the carry *excess*
//! of its two plaintext amounts, which is invariant under moving up to `2^k - 1`
//! between them when the low `k` bits of one are zero: on its own, the header
//! accepts `v_in + 1 … + 15`. This envelope closes that by **deriving** both
//! public commitments from the plaintext amounts — the account coin
//! `H(binary(v_in))` and the change coin `H(binary(v_in - v_out))` — and folding
//! *those* into `pk`. `pk` is what the header's signature covers, so a moved
//! amount no longer matches and the transaction is refused. The reference does
//! not do this: `lactx_tx_verify` takes the change coin's commitment from the
//! transaction's own records, so it binds the coin *set* rather than the claimed
//! totals. Ours is strictly stronger, and pinned by
//! `f_lact4_*` in this module's tests.

use crate::core::lact::coin::{unpack_vec, Coin, LactContext, Opening};
use crate::core::lact::header::{pack_vec, CoinRef, Header, MAX_ADDITIONS};
use crate::core::lact::ntt::{highbits, reduce_exact, roundup_poly, Poly};
use crate::core::lact::params::{
    D, M, MASK_ROW_BYTES, N, PACKED_COIN_BYTES, PACKED_U_BYTES, RANK, U_BOUND_BYTE, U_ERROR,
};
use crate::core::lact::shake::shake256;
use crate::core::lact::stealth::{seal_opening, verify_spend, PqAddress, SpendKey};
use crate::core::lact::{LactError, RngCore};

/// Domain tag for the transaction digest every spend signature covers.
const SIGHASH_DOMAIN: &[u8] = b"mw-pq-tx-sighash.v1";

/// Wire version of this envelope.
///
/// Exists so a decoder rejects a record it does not understand instead of
/// guessing, and so a later pass can add fields under `2` while old blocks keep
/// reading as `1`.
pub const LACT_TX_VERSION: u8 = 2;

/// The version before a mint could name its burn. Decoded for compatibility:
/// nothing in this tree writes it any more, but a payload written by an older
/// build is still a valid PQ transaction.

/// Maximum inputs in one transaction — the header's [`MAX_ADDITIONS`].
pub const MAX_TX_INPUTS: usize = MAX_ADDITIONS;

/// Maximum outputs in one transaction.
pub const MAX_TX_OUTPUTS: usize = MAX_ADDITIONS;

pub use crate::core::lact::stealth::{
    MLDSA65_PK_BYTES, MLDSA65_SIG_BYTES, MLKEM768_CT_BYTES, OPENING_PAYLOAD_BYTES,
};

/// Largest opaque slot the decoder will accept, so every length is bounded
/// before it is used.
const MAX_SLOT_BYTES: usize = MLDSA65_SIG_BYTES;

/// Bytes before the header in the envelope: version, kind, counts, fee.
/// `version ‖ kind ‖ in_len ‖ out_len ‖ fee ‖ burn flag`.
///
/// The burn section's 32 bytes, when present, are counted separately: the flag
/// is in the prefix so a transaction without a mint ticket has the same layout
/// it always had, one byte longer.
const PREFIX_BYTES: usize = 1 + 1 + 1 + 1 + 8 + 1;

/// The outpoint naming the minted-coin account a coinbase input draws on.
///
/// A coinbase transaction spends from an account, not a UTXO: the account's
/// commitment is `H(binary(total))`, derivable and therefore never stored.
pub const COINBASE_ACCOUNT_OUTPOINT: [u8; 32] = [0u8; 32];

/// An all-zero opening row set, used for public coins that have no mask.
const NO_MASK: [[u8; MASK_ROW_BYTES]; M - D] = [[0u8; MASK_ROW_BYTES]; M - D];

/// Which statement the envelope makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LactKind {
    /// Inputs and outputs balance exactly; both totals stay hidden.
    Transfer,
    /// A public minted total pays one confidential output and returns the rest
    /// as a public change coin; [`Header::v_in`] and [`Header::v_out`] carry
    /// both amounts in the clear.
    Coinbase,
    /// A public total minted against a legacy burn in the same block.
    ///
    /// Shaped exactly like [`LactKind::Coinbase`] — one input on the mint
    /// account, a minted header, `v_in` and `v_out` in the clear — but it names
    /// the burn it is paid from and pays nothing but that burn's recipient. A
    /// mint is never a subsidy: its whole total is already-minted legacy value
    /// that the burn removed from circulation.
    Mint,
}

/// What a [`LactKind::Mint`] names: the legacy burn that funds it and the key
/// allowed to spend it.
///
/// Both halves are checked against the block the mint is in: `burn` must be the
/// commitment of a burn output in that block's legacy body, and `recipient`
/// must equal that burn's recipient *and* hash to the mint output's `spend_pk`.
/// That triple is what makes a burn un-hijackable: the burner chose the key,
/// the mint must pay it, and the coins are spendable by nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MintTicket {
    /// Commitment of the burn in the same block, which is its chain-wide id.
    pub burn: [u8; 32],
    /// `SHAKE256(burn.recipient ‖ …)` over the ML-DSA spend key of the mint's
    /// output; equal to the burn note's recipient commitment.
    pub recipient: [u8; 32],
}

impl LactKind {
    /// The byte this kind occupies on the wire.
    ///
    /// # Postconditions
    /// - Returns 0 for [`LactKind::Transfer`], 1 for [`LactKind::Coinbase`] and
    ///   2 for [`LactKind::Mint`].
    pub fn tag(self) -> u8 {
        match self {
            LactKind::Transfer => 0,
            LactKind::Coinbase => 1,
            LactKind::Mint => 2,
        }
    }

    /// Whether this kind draws on the mint account rather than on PQ coins.
    pub fn is_minted(self) -> bool {
        matches!(self, LactKind::Coinbase | LactKind::Mint)
    }

    /// Decodes the wire tag.
    ///
    /// # Postconditions
    /// - `Err(Range)` for any byte that is not a defined kind.
    fn from_tag(tag: u8) -> Result<LactKind, LactError> {
        match tag {
            0 => Ok(LactKind::Transfer),
            1 => Ok(LactKind::Coinbase),
            2 => Ok(LactKind::Mint),
            _ => Err(LactError::Range),
        }
    }
}

/// Enforces which slots a public or confidential output must carry.
///
/// Exists because the two are not interchangeable: a confidential output
/// without a delivery slot is a coin nobody can open, and a public output with
/// one would be paying for 3,236 bytes of ciphertext that no key can use.
///
/// # Postconditions
/// - `Ok(())` for a public output with every slot empty, or a confidential one
///   with every slot at its FIPS length.
/// - `Err(InvalidProof)` otherwise.
fn check_output_credentials(out: &LactOutput, public: bool) -> Result<(), LactError> {
    let empty = out.kem_ct.is_empty() && out.payload.is_empty() && out.spend_pk.is_empty();
    if public {
        return if empty { Ok(()) } else { Err(LactError::InvalidProof) };
    }
    if out.kem_ct.len() != MLKEM768_CT_BYTES
        || out.payload.len() != OPENING_PAYLOAD_BYTES
        || out.spend_pk.len() != MLDSA65_PK_BYTES
    {
        return Err(LactError::InvalidProof);
    }
    Ok(())
}

/// Human-readable name of a kind, for diagnostics and tests.
impl core::fmt::Display for LactKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            LactKind::Transfer => "transfer",
            LactKind::Coinbase => "coinbase",
            LactKind::Mint => "mint",
        })
    }
}

/// A coin being spent: its outpoint, its commitment rows and its opening.
///
/// Exists instead of a whole [`Coin`] because the header only ever needs `u`
/// from an input: the range proof was checked when the coin was created, and
/// re-carrying 31,568 bytes to recompute one sum would be most of the
/// transaction's weight.
pub struct SpendRef<'a> {
    /// Identifier of the UTXO in the ledger's view. Not used by the proof.
    pub outpoint: [u8; 32],
    /// Commitment rows, `RANK` polynomials.
    pub u: &'a [Poly],
    /// The amount this coin commits to.
    pub value: u64,
    /// The opening that makes `u` open to `value`.
    pub mask: &'a [[u8; MASK_ROW_BYTES]; M - D],
    /// The ML-DSA-65 key the output being spent carried — the address's spend
    /// key, which this spender can sign under.
    pub spend_pk: &'a [u8],
}

/// An output being created: the coin, its opening, and where it is going.
pub struct PayRef<'a> {
    /// The coin as it will sit in the UTXO set.
    pub coin: &'a Coin,
    /// Its opening, also the plaintext sealed for the recipient.
    pub opening: &'a Opening,
    /// The recipient's address: the builder seals the opening to it and stamps
    /// its spend key into the output.
    pub to: &'a PqAddress,
}

/// One input on the wire.
#[derive(Clone)]
pub struct LactInput {
    /// The UTXO this input spends. The verifier does not use it; the ledger
    /// does, which is why it is in the envelope rather than implicit.
    pub outpoint: [u8; 32],
    /// Commitment rows of the coin being spent (`RANK`), so the header's `pk`
    /// can be recomputed without state.
    pub u: Vec<Poly>,
    /// ML-DSA-65 spend key; empty until the quantum-spend pass fills it.
    pub spend_pk: Vec<u8>,
    /// ML-DSA-65 signature over the transaction digest; empty until then.
    pub spend_sig: Vec<u8>,
}

/// One output on the wire.
#[derive(Clone)]
pub struct LactOutput {
    /// The coin, range-proved and self-verifying.
    pub coin: Coin,
    /// ML-KEM-768 ciphertext carrying the shared secret; empty until the
    /// quantum-spend pass.
    pub kem_ct: Vec<u8>,
    /// Sealed opening for the recipient; empty until then.
    pub payload: Vec<u8>,
    /// ML-DSA-65 one-time spend key the recipient's stealth address commits to;
    /// empty until then.
    pub spend_pk: Vec<u8>,
}

/// A LACT+ transaction: the envelope that makes a header mean something.
#[derive(Clone)]
pub struct LactTx {
    /// Transfer or coinbase.
    pub kind: LactKind,
    /// Public fee in base units; zero for a minted transaction.
    pub fee: u64,
    /// For a [`LactKind::Mint`], the ticket naming the legacy burn in the same
    /// block that funds it and the key allowed to spend the result; `None` for
    /// every other kind.
    pub burn: Option<MintTicket>,
    /// Coins being spent.
    pub inputs: Vec<LactInput>,
    /// Coins being created.
    pub outputs: Vec<LactOutput>,
    /// The balance header over exactly these commitments.
    pub header: Header,
}

impl core::fmt::Debug for LactTx {
    /// Summary form: a transaction's full contents are megabytes of
    /// polynomials, so `{:?}` reports what a log line needs — the shape and
    /// the size — rather than every coefficient.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LactTx")
            .field("kind", &self.kind)
            .field("fee", &self.fee)
            .field("inputs", &self.inputs.len())
            .field("outputs", &self.outputs.len())
            .field("bytes", &self.wire_len())
            .finish()
    }
}

/// Commitment rows of a public mint coin holding `value`.
///
/// # Postconditions
/// - Returns `RANK` rows, the reference's `lactx_mint_coin_create`.
fn mint_u(ctx: &LactContext, value: u64) -> Vec<Poly> {
    Coin::mint(ctx, value).u
}

/// Folds `RANK` commitment rows into `acc` with `sign`, unreduced.
///
/// # Preconditions
/// - `acc` and `rows` both hold `RANK` polynomials.
fn add_rows(acc: &mut [Poly], rows: &[Poly], sign: i64) {
    for (a, r) in acc.iter_mut().zip(rows.iter()) {
        for i in 0..N {
            a[i] += sign * r[i];
        }
    }
}

/// Rejects an opaque slot that is neither empty nor a canonical length.
///
/// Emptiness is legal at the frame level because the two cases that need it are
/// real: a public output (the fee coin, the coinbase change) has nothing to
/// deliver, and an input is unsigned between building and signing. Whether a
/// given slot *must* be populated is a question for `verify`, which knows which
/// kind of output it is looking at.
///
/// # Postconditions
/// - `Ok(())` for an empty slot or one of the canonical lengths.
/// - `Err(Length)` for anything else.
fn check_slot(bytes: &[u8], canonical: &[usize]) -> Result<(), LactError> {
    if bytes.is_empty() || canonical.contains(&bytes.len()) {
        return Ok(());
    }
    Err(LactError::Length)
}

impl LactTx {
    /// Builds a transfer: `spends` in, `pays` out, `fee` to the miner.
    ///
    /// Mirrors `lactx_header_create` plus the fee convention in the module
    /// docs: the fee is a public output, so it occupies an output slot.
    ///
    /// # Preconditions
    /// - One or two coins per side, and `sum(spends) == sum(pays) + fee`.
    /// - `pays.len() + (fee > 0)` is at most [`MAX_TX_OUTPUTS`].
    ///
    /// # Postconditions
    /// - On `Ok`, `verify` accepts the transaction and the pinned reference
    ///   accepts its header.
    /// - On `Err(Range)`, the two sides do not balance.
    /// - On `Err(Count)`, the shape does not fit the construction.
    pub fn transfer(
        ctx: &LactContext,
        spends: &[SpendRef<'_>],
        pays: &[PayRef<'_>],
        fee: u64,
        rng: &mut impl RngCore,
    ) -> Result<LactTx, LactError> {
        if spends.is_empty() || spends.len() > MAX_TX_INPUTS || pays.is_empty() {
            return Err(LactError::Count);
        }
        let out_len = pays.len() + usize::from(fee > 0);
        if out_len > MAX_TX_OUTPUTS {
            return Err(LactError::Count);
        }
        for s in spends {
            if s.u.len() != RANK {
                return Err(LactError::Length);
            }
        }
        let total_in: u64 = spends.iter().map(|s| s.value).sum();
        let total_out: u64 = pays
            .iter()
            .map(|p| p.opening.value)
            .sum::<u64>()
            .checked_add(fee)
            .ok_or(LactError::Range)?;
        if total_in != total_out {
            return Err(LactError::Range);
        }

        // Seal each opening to its recipient before the header is built: the
        // spend key the output will carry is public both to the header (through
        // the envelope's digest) and to the payee (who must sign with it).
        let mut sealed = Vec::with_capacity(pays.len());
        for p in pays {
            sealed.push(seal_opening(p.to, p.opening.value, p.opening, rng)?);
        }

        // The fee coin is a real output: the header balances over it, so the
        // miner's payment is proved rather than implied. It is public, so it
        // carries no delivery slots.
        let fee_coin = if fee > 0 { Some(Coin::mint(ctx, fee)) } else { None };
        let ins: Vec<CoinRef<'_>> = spends
            .iter()
            .map(|s| CoinRef { u: s.u, value: s.value, mask: s.mask })
            .collect();
        let mut outs: Vec<CoinRef<'_>> = pays
            .iter()
            .map(|p| CoinRef {
                u: &p.coin.u,
                value: p.opening.value,
                mask: &p.opening.mask,
            })
            .collect();
        if let Some(ref c) = fee_coin {
            outs.push(CoinRef { u: &c.u, value: fee, mask: &NO_MASK });
        }

        let header = Header::create(ctx, &ins, &outs, rng)?;
        drop(outs);

        let mut outputs: Vec<LactOutput> = pays
            .iter()
            .zip(sealed.iter())
            .map(|(p, s)| LactOutput {
                coin: p.coin.clone(),
                kem_ct: s.kem_ct.to_vec(),
                payload: s.payload.to_vec(),
                spend_pk: s.spend_pk.to_vec(),
            })
            .collect();
        if let Some(c) = fee_coin {
            outputs.push(LactOutput {
                coin: c,
                kem_ct: Vec::new(),
                payload: Vec::new(),
                spend_pk: Vec::new(),
            });
        }

        Ok(LactTx {
            kind: LactKind::Transfer,
            fee,
            burn: None,
            inputs: spends
                .iter()
                .map(|s| LactInput {
                    outpoint: s.outpoint,
                    u: s.u.to_vec(),
                    spend_pk: s.spend_pk.to_vec(),
                    spend_sig: Vec::new(),
                })
                .collect(),
            outputs,
            header,
        })
    }

    /// Builds a coinbase transaction: `total` minted, one confidential output of
    /// `pay.opening.value`, the rest returned as a public change coin.
    ///
    /// Mirrors `lactx_minted_header_create`. The change is public by
    /// construction, which is what lets a verifier recompute `pk` from the
    /// plaintext amounts and so refuse an inflated `v_in` — see the module docs.
    ///
    /// # Preconditions
    /// - `total > 0` and `pay.opening.value <= total`.
    ///
    /// # Postconditions
    /// - On `Ok`, `verify` accepts the transaction and the pinned reference
    ///   accepts its header.
    /// - On `Err(Range)`, the output exceeds the minted total.
    pub fn coinbase(
        ctx: &LactContext,
        total: u64,
        pay: &PayRef<'_>,
        rng: &mut impl RngCore,
    ) -> Result<LactTx, LactError> {
        if pay.opening.value > total {
            return Err(LactError::Range);
        }
        let sealed = seal_opening(pay.to, pay.opening.value, pay.opening, rng)?;
        let out = CoinRef {
            u: &pay.coin.u,
            value: pay.opening.value,
            mask: &pay.opening.mask,
        };
        let header = Header::create_minted(ctx, total, &out, rng)?;
        let change = Coin::mint(ctx, total - pay.opening.value);

        Ok(LactTx {
            kind: LactKind::Coinbase,
            fee: 0,
            burn: None,
            inputs: vec![LactInput {
                outpoint: COINBASE_ACCOUNT_OUTPOINT,
                u: mint_u(ctx, total),
                spend_pk: Vec::new(),
                spend_sig: Vec::new(),
            }],
            outputs: vec![
                LactOutput {
                    coin: pay.coin.clone(),
                    kem_ct: sealed.kem_ct.to_vec(),
                    payload: sealed.payload.to_vec(),
                    spend_pk: sealed.spend_pk.to_vec(),
                },
                LactOutput {
                    coin: change,
                    kem_ct: Vec::new(),
                    payload: Vec::new(),
                    spend_pk: Vec::new(),
                },
            ],
            header,
        })
    }

    /// Mints `value` against a legacy burn in the same block, all of it to the
    /// key the burn named.
    ///
    /// The transaction is coinbase-shaped — one input on the mint account, a
    /// minted header whose `v_in` and `v_out` are both `value` — but it is not a
    /// subsidy: `value` is already-minted legacy value that the burn removed
    /// from circulation. `burn` names that burn by its commitment and
    /// `recipient` is the burn note's recipient commitment, which the output's
    /// `spend_pk` slot must hash to.
    ///
    /// `pay` supplies the recipient's coin and opening; the caller must have
    /// created that coin for exactly `value`, and the output carries
    /// `address.spend_pk()` rather than a one-time key, because the recipient is
    /// named by that key on the burn and consensus checks the two against each
    /// other.
    ///
    /// # Postconditions
    /// - `Ok(tx)` with `kind == Mint`, one output, `v_in == v_out == value`,
    ///   `fee == 0`, and `burn == Some(ticket)`.
    /// - `Err(Range)` for a zero value or an opening whose value differs.
    pub fn mint(
        ctx: &LactContext,
        ticket: MintTicket,
        address: &super::stealth::PqAddress,
        pay: &PayRef<'_>,
        rng: &mut impl RngCore,
    ) -> Result<LactTx, LactError> {
        let value = pay.opening.value;
        if value == 0 {
            return Err(LactError::Range);
        }
        let mut sealed = seal_opening(pay.to, value, pay.opening, rng)?;
        // The address key, not the one-time key the seal produced: the burn
        // names the former, and this is where consensus can see it.
        let key = address.spend_pk();
        if key.len() != sealed.spend_pk.len() {
            return Err(LactError::Length);
        }
        sealed.spend_pk.copy_from_slice(key);
        let out = CoinRef {
            u: &pay.coin.u,
            value,
            mask: &pay.opening.mask,
        };
        let header = Header::create_minted(ctx, value, &out, rng)?;
        Ok(LactTx {
            kind: LactKind::Mint,
            fee: 0,
            burn: Some(ticket),
            inputs: vec![LactInput {
                outpoint: COINBASE_ACCOUNT_OUTPOINT,
                u: mint_u(ctx, value),
                spend_pk: Vec::new(),
                spend_sig: Vec::new(),
            }],
            outputs: vec![
                LactOutput {
                    coin: pay.coin.clone(),
                    kem_ct: sealed.kem_ct.to_vec(),
                    payload: sealed.payload.to_vec(),
                    spend_pk: sealed.spend_pk.to_vec(),
                },
                // A minted header always carries two public amounts, so the
                // second slot is the change coin — zero, because a mint pays
                // its whole value and the burner chose the payee.
                LactOutput {
                    coin: Coin::mint(ctx, 0),
                    kem_ct: Vec::new(),
                    payload: Vec::new(),
                    spend_pk: Vec::new(),
                },
            ],
            header,
        })
    }

    /// The burn a mint names, if it is one.
    pub fn mint_ticket(&self) -> Option<MintTicket> {
        self.burn
    }

    /// Verifies the transaction against the given parameters.
    ///
    /// # Preconditions
    /// - The transaction came from `from_bytes` or a trusted constructor.
    ///
    /// # Postconditions
    /// - `Ok(())` only if every output's range proof holds, the header verifies,
    ///   and `pk` equals the sum of the commitments the envelope moves.
    /// - `Err(InvalidProof)` for any proof-level failure, including a minted
    ///   amount that does not match its derived commitments.
    /// - `Err(Unsupported)` when a quantum-spend slot is populated: the slot is
    ///   well formed but its signature is not checked yet.
    pub fn verify(&self, ctx: &LactContext) -> Result<(), LactError> {
        self.check_shape()?;
        // Authority first: ML-DSA verification is cheap, and every proof below
        // is worthless if the wrong party authorised the spend.
        self.verify_signatures()?;
        self.header.verify(ctx)?;
        match self.kind {
            LactKind::Transfer => self.verify_transfer(ctx),
            // A mint is coinbase-shaped: a minted header over one public total.
            LactKind::Coinbase | LactKind::Mint => self.verify_coinbase(ctx),
        }
    }

    /// Checks every input's ML-DSA-65 spend signature over [`LactTx::sighash`].
    ///
    /// # Postconditions
    /// - `Ok(())` for a transfer whose every input carries a signature by the
    ///   key its spent output committed to, and for a coinbase whose input
    ///   carries none (the mint account is public and the block's proof of work
    ///   is its authority).
    /// - `Err(InvalidProof)` for a missing signature — an unauthenticated spend
    ///   is not a transaction this verifier accepts, which is what makes the
    ///   signature a second factor rather than decoration.
    fn verify_signatures(&self) -> Result<(), LactError> {
        if self.kind.is_minted() {
            for i in &self.inputs {
                if !i.spend_pk.is_empty() || !i.spend_sig.is_empty() {
                    // A coinbase input is an account, not a coin: a key there
                    // would suggest an authority that does not exist.
                    return Err(LactError::InvalidProof);
                }
            }
            return Ok(());
        }
        let digest = self.sighash()?;
        for i in &self.inputs {
            if i.spend_pk.len() != MLDSA65_PK_BYTES || i.spend_sig.len() != MLDSA65_SIG_BYTES {
                return Err(LactError::InvalidProof);
            }
            verify_spend(&i.spend_pk, &digest, &i.spend_sig)?;
        }
        Ok(())
    }

    /// The digest every spend signature covers: the canonical bytes with the
    /// signature slots emptied, under a domain tag.
    ///
    /// # Postconditions
    /// - Deterministic in every field except the signatures themselves, so an
    ///   input can be signed without knowing the others' signatures.
    pub fn sighash(&self) -> Result<[u8; 32], LactError> {
        let bytes = self.encode(false)?;
        let digest = shake256(&[SIGHASH_DOMAIN, &bytes].concat(), 32);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    /// Signs every input with one spend key.
    ///
    /// # Preconditions
    /// - Every input's output was paid to this key's address.
    ///
    /// # Postconditions
    /// - On `Ok`, `verify` accepts the authority layer.
    /// - `Err(InvalidProof)` if any input carries a different spend key, so a
    ///   wallet cannot silently sign another person's coin as if it were its own.
    pub fn sign(&mut self, signer: &SpendKey) -> Result<(), LactError> {
        let digest = self.sighash()?;
        let pk = signer.verifying_key();
        for index in 0..self.inputs.len() {
            self.sign_at(index, &digest, &pk, signer)?;
        }
        Ok(())
    }

    /// Signs one input, for a spend that draws on more than one address.
    ///
    /// # Postconditions
    /// - Same contract as [`LactTx::sign`], for the input at `index`.
    pub fn sign_input(&mut self, index: usize, signer: &SpendKey) -> Result<(), LactError> {
        let digest = self.sighash()?;
        let pk = signer.verifying_key();
        self.sign_at(index, &digest, &pk, signer)
    }

    /// Shared body of the two signing entry points.
    fn sign_at(
        &mut self,
        index: usize,
        digest: &[u8; 32],
        pk: &[u8; MLDSA65_PK_BYTES],
        signer: &SpendKey,
    ) -> Result<(), LactError> {
        let input = self.inputs.get_mut(index).ok_or(LactError::Count)?;
        if input.spend_pk[..] != pk[..] {
            return Err(LactError::InvalidProof);
        }
        input.spend_sig = signer.sign(digest).to_vec();
        Ok(())
    }

    /// Checks the envelope's internal consistency, before any proof work.
    ///
    /// # Postconditions
    /// - `Ok(())` exactly when counts, tags and slot lengths agree with the
    ///   header and with each other.
    fn check_shape(&self) -> Result<(), LactError> {
        if self.inputs.is_empty()
            || self.inputs.len() > MAX_TX_INPUTS
            || self.outputs.is_empty()
            || self.outputs.len() > MAX_TX_OUTPUTS
        {
            return Err(LactError::Count);
        }
        if self.header.in_len != self.inputs.len() || self.header.out_len != self.outputs.len() {
            return Err(LactError::Length);
        }
        for i in &self.inputs {
            if i.u.len() != RANK {
                return Err(LactError::Length);
            }
            check_slot(&i.spend_pk, &[MLDSA65_PK_BYTES])?;
            check_slot(&i.spend_sig, &[MLDSA65_SIG_BYTES])?;
        }
        for o in &self.outputs {
            check_slot(&o.kem_ct, &[MLKEM768_CT_BYTES])?;
            check_slot(&o.payload, &[OPENING_PAYLOAD_BYTES])?;
            check_slot(&o.spend_pk, &[MLDSA65_PK_BYTES])?;
        }
        match self.kind {
            LactKind::Coinbase => {
                if self.inputs.len() != 1 || self.outputs.len() != 2 {
                    return Err(LactError::Count);
                }
                if self.fee != 0
                    || self.header.v_in == 0
                    || self.header.v_out == 0
                    || self.header.v_out > self.header.v_in
                {
                    return Err(LactError::InvalidProof);
                }
            }
            LactKind::Transfer => {
                // A minted header proves a different statement; refusing it here
                // keeps one envelope from meaning two things.
                if self.header.v_in != 0 || self.header.v_out != 0 {
                    return Err(LactError::InvalidProof);
                }
            }
            LactKind::Mint => {
                // Coinbase-shaped, but with nothing kept back: `v_in == v_out`
                // means the change coin is worth zero, so a miner cannot take a
                // cut of a burn its owner gave to someone else.
                if self.inputs.len() != 1 || self.outputs.len() != 2 {
                    return Err(LactError::Count);
                }
                if self.fee != 0
                    || self.header.v_in == 0
                    || self.header.v_in != self.header.v_out
                {
                    return Err(LactError::InvalidProof);
                }
            }
        }
        if self.burn.is_some() != (self.kind == LactKind::Mint) {
            // A burn reference on anything else would be a field no rule reads.
            return Err(LactError::InvalidProof);
        }
        Ok(())
    }

    /// Recomputes `pk` from the envelope's commitments and compares it with the
    /// header's signed copy.
    ///
    /// # Preconditions
    /// - `acc` holds `Σ out.u - Σ in.u` (plus `header.u` where the shape needs
    ///   it), unreduced.
    ///
    /// # Postconditions
    /// - `Ok(())` iff the rounded high bits equal `header.pk` row for row, the
    ///   reference's `lactx_tx_verify` comparison.
    fn check_pk(&self, acc: &mut [Poly]) -> Result<(), LactError> {
        for row in acc.iter_mut() {
            roundup_poly(row, U_ERROR);
            reduce_exact(row);
            for c in row.iter_mut() {
                *c = highbits(*c, U_ERROR);
            }
        }
        if acc.iter().zip(self.header.pk.iter()).all(|(a, b)| a == b) {
            Ok(())
        } else {
            Err(LactError::InvalidProof)
        }
    }

    /// The transfer statement: every output in range, the fee public and exact.
    ///
    /// # Postconditions
    /// - `Ok(())` only if the fee coin is present exactly when charged and the
    ///   header's `pk` covers precisely these commitments.
    fn verify_transfer(&self, ctx: &LactContext) -> Result<(), LactError> {
        let fee_u = if self.fee > 0 { Some(mint_u(ctx, self.fee)) } else { None };
        let mut fee_seen = false;
        for out in &self.outputs {
            // A public output has no range proof to check: it is the fee coin,
            // and its commitment must be exactly the one the plaintext fee
            // implies.
            let public = fee_u.as_ref().is_some_and(|u| &out.coin.u == u);
            if public {
                if fee_seen {
                    return Err(LactError::InvalidProof);
                }
                fee_seen = true;
                check_output_credentials(out, true)?;
                continue;
            }
            check_output_credentials(out, false)?;
            out.coin.verify(ctx).map_err(|_| LactError::InvalidProof)?;
        }
        if fee_u.is_some() && !fee_seen {
            return Err(LactError::InvalidProof);
        }

        let mut acc = vec![[0i64; N]; RANK];
        for out in &self.outputs {
            add_rows(&mut acc, &out.coin.u, 1);
        }
        for inp in &self.inputs {
            add_rows(&mut acc, &inp.u, -1);
        }
        // The reference adds the carrier's `u` only when a side carries more
        // than one coin; at 1-in/1-out it is structurally zero, so adding it
        // would only let an envelope smuggle a commitment into `pk`.
        if self.inputs.len() >= 2 || self.outputs.len() >= 2 {
            add_rows(&mut acc, &self.header.u, 1);
        }
        self.check_pk(&mut acc)
    }

    /// The coinbase statement: both public commitments derived, then `pk`.
    ///
    /// # Postconditions
    /// - `Ok(())` only if the account commitment is `H(binary(v_in))`, the change
    ///   commitment is `H(binary(v_in - v_out))`, the paying output's range proof
    ///   holds, and `pk` covers them. A `v_in` moved by even one unit changes
    ///   both derived commitments and fails here (finding F-LACT-4).
    fn verify_coinbase(&self, ctx: &LactContext) -> Result<(), LactError> {
        let v_in = self.header.v_in;
        let v_out = self.header.v_out;
        let u_account = mint_u(ctx, v_in);
        let u_change = mint_u(ctx, v_in - v_out);

        if self.inputs[0].u != u_account {
            return Err(LactError::InvalidProof);
        }
        if self.outputs[1].coin.u != u_change {
            return Err(LactError::InvalidProof);
        }
        check_output_credentials(&self.outputs[1], true)?;
        check_output_credentials(&self.outputs[0], false)?;
        self.outputs[0]
            .coin
            .verify(ctx)
            .map_err(|_| LactError::InvalidProof)?;

        let mut acc = vec![[0i64; N]; RANK];
        add_rows(&mut acc, &self.outputs[0].coin.u, 1);
        add_rows(&mut acc, &u_change, 1);
        add_rows(&mut acc, &u_account, -1);
        add_rows(&mut acc, &self.header.u, 1);
        self.check_pk(&mut acc)
    }

    /// The inputs' outpoints, in order.
    ///
    /// # Postconditions
    /// - One entry per input; a duplicate means two inputs name the same UTXO,
    ///   which this verifier cannot refuse (LACT+ keeps no spent set) and the
    ///   ledger must.
    pub fn input_outpoints(&self) -> Vec<[u8; 32]> {
        self.inputs.iter().map(|i| i.outpoint).collect()
    }

    /// Number of bytes [`LactTx::to_bytes`] will write.
    ///
    /// # Postconditions
    /// - Returns the exact packed length for a shape [`LactTx::to_bytes`]
    ///   accepts. The value is unspecified for a shape it would reject, which is
    ///   why `to_bytes` validates before writing.
    pub fn wire_len(&self) -> usize {
        let in_len = self.inputs.len().clamp(1, MAX_TX_INPUTS);
        let out_len = self.outputs.len().clamp(1, MAX_TX_OUTPUTS);
        let mut total = PREFIX_BYTES + Header::packed_len(in_len, out_len);
        total += self.burn.map_or(0, |_| 64);
        for i in &self.inputs {
            total += 32 + PACKED_U_BYTES + 2 + i.spend_pk.len() + 2 + i.spend_sig.len();
        }
        for o in &self.outputs {
            total += PACKED_COIN_BYTES
                + 2
                + o.kem_ct.len()
                + 2
                + o.payload.len()
                + 2
                + o.spend_pk.len();
        }
        total
    }

    /// Encodes the transaction in the canonical form described in the module
    /// docs.
    ///
    /// # Postconditions
    /// - Returns `version ‖ kind ‖ in_len ‖ out_len ‖ fee ‖ header ‖ inputs ‖
    ///   outputs`, each record at its own fixed width apart from the length-
    ///   prefixed authorisation slots.
    /// - `Err` for any shape the decoder would refuse, so nothing unround-
    ///   trippable is ever written.
    pub fn to_bytes(&self) -> Result<Vec<u8>, LactError> {
        self.encode(true)
    }

    /// Canonical bytes, with the spend signatures optional.
    ///
    /// # Postconditions
    /// - With `include_sigs == false`, each signature slot is written as an
    ///   empty slot (a zero length), so the frame stays self-describing and the
    ///   digest is injective over everything else.
    fn encode(&self, include_sigs: bool) -> Result<Vec<u8>, LactError> {
        self.check_shape()?;
        let mut out = Vec::with_capacity(self.wire_len());
        out.push(LACT_TX_VERSION);
        out.push(self.kind.tag());
        out.push(self.inputs.len() as u8);
        out.push(self.outputs.len() as u8);
        out.extend_from_slice(&self.fee.to_le_bytes());
        match &self.burn {
            None => out.push(0),
            Some(ticket) => {
                out.push(1);
                out.extend_from_slice(&ticket.burn);
                out.extend_from_slice(&ticket.recipient);
            }
        }
        out.extend_from_slice(&self.header.to_bytes()?);
        for i in &self.inputs {
            out.extend_from_slice(&i.outpoint);
            out.extend_from_slice(&pack_vec(&i.u, U_BOUND_BYTE)?);
            push_slot(&mut out, &i.spend_pk)?;
            if include_sigs {
                push_slot(&mut out, &i.spend_sig)?;
            } else {
                push_slot(&mut out, &[])?;
            }
        }
        for o in &self.outputs {
            out.extend_from_slice(&o.coin.to_bytes()?);
            push_slot(&mut out, &o.kem_ct)?;
            push_slot(&mut out, &o.payload)?;
            push_slot(&mut out, &o.spend_pk)?;
        }
        Ok(out)
    }

    /// Decodes a transaction from its canonical form.
    ///
    /// # Preconditions
    /// - `bytes` is a whole envelope, as written by [`LactTx::to_bytes`].
    ///
    /// # Postconditions
    /// - On `Ok`, every field is canonical and `verify` is meaningful.
    /// - On `Err`, nothing is allocated from an unchecked length: every slot is
    ///   bounded against the remaining input first.
    /// - `Err(Unsupported)` for a version this build does not know.
    pub fn from_bytes(bytes: &[u8]) -> Result<LactTx, LactError> {
        if bytes.len() < PREFIX_BYTES {
            return Err(LactError::Length);
        }
        let version = bytes[0];
        if version != LACT_TX_VERSION && version != 1 {
            return Err(LactError::Unsupported);
        }
        let kind = LactKind::from_tag(bytes[1])?;
        let in_len = bytes[2] as usize;
        let out_len = bytes[3] as usize;
        if in_len == 0 || in_len > MAX_TX_INPUTS || out_len == 0 || out_len > MAX_TX_OUTPUTS {
            return Err(LactError::Count);
        }
        let mut at = 4usize;
        let mut fee = [0u8; 8];
        fee.copy_from_slice(take(bytes, &mut at, 8)?);
        let fee = u64::from_le_bytes(fee);
        let burn = if version >= 2 {
            match take(bytes, &mut at, 1)?[0] {
                0 => None,
                1 => {
                    let mut burn = [0u8; 32];
                    burn.copy_from_slice(take(bytes, &mut at, 32)?);
                    let mut recipient = [0u8; 32];
                    recipient.copy_from_slice(take(bytes, &mut at, 32)?);
                    Some(MintTicket { burn, recipient })
                }
                _ => return Err(LactError::Range),
            }
        } else {
            None
        };

        let header_len = Header::packed_len(in_len, out_len);
        let header = Header::from_bytes(take(bytes, &mut at, header_len)?, in_len, out_len)?;

        let mut inputs = Vec::with_capacity(in_len);
        for _ in 0..in_len {
            let mut outpoint = [0u8; 32];
            outpoint.copy_from_slice(take(bytes, &mut at, 32)?);
            let u = unpack_vec(take(bytes, &mut at, PACKED_U_BYTES)?, RANK, U_BOUND_BYTE)?;
            let spend_pk = read_slot(bytes, &mut at)?;
            let spend_sig = read_slot(bytes, &mut at)?;
            inputs.push(LactInput {
                outpoint,
                u,
                spend_pk,
                spend_sig,
            });
        }
        let mut outputs = Vec::with_capacity(out_len);
        for _ in 0..out_len {
            let coin = Coin::from_bytes(take(bytes, &mut at, PACKED_COIN_BYTES)?)?;
            let kem_ct = read_slot(bytes, &mut at)?;
            let payload = read_slot(bytes, &mut at)?;
            let spend_pk = read_slot(bytes, &mut at)?;
            outputs.push(LactOutput {
                coin,
                kem_ct,
                payload,
                spend_pk,
            });
        }
        if at != bytes.len() {
            return Err(LactError::Length);
        }

        Ok(LactTx {
            kind,
            fee,
            burn,
            inputs,
            outputs,
            header,
        })
    }

    /// Identifier of this transaction: `SHAKE256` over its canonical bytes.
    ///
    /// # Postconditions
    /// - Returns a 32-byte id, stable across a wire round trip.
    pub fn id(&self) -> Result<[u8; 32], LactError> {
        let bytes = self.to_bytes()?;
        let digest = shake256(&bytes, 32);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }
}

/// Slices `n` bytes at `*at`, advancing it.
///
/// # Postconditions
/// - `Err(Length)` rather than a panic when the slice would run past the end.
fn take<'a>(bytes: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8], LactError> {
    let end = at.checked_add(n).ok_or(LactError::Length)?;
    if end > bytes.len() {
        return Err(LactError::Length);
    }
    let slice = &bytes[*at..end];
    *at = end;
    Ok(slice)
}

/// Writes one length-prefixed slot.
///
/// # Postconditions
/// - `Err(Length)` if the slot exceeds [`MAX_SLOT_BYTES`].
fn push_slot(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), LactError> {
    if bytes.len() > MAX_SLOT_BYTES {
        return Err(LactError::Length);
    }
    out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Reads one length-prefixed slot, bounded before it is allocated.
///
/// # Postconditions
/// - `Err(Length)` if the length exceeds [`MAX_SLOT_BYTES`] or the payload runs
///   past the end of the input.
fn read_slot(bytes: &[u8], at: &mut usize) -> Result<Vec<u8>, LactError> {
    let mut len = [0u8; 2];
    len.copy_from_slice(take(bytes, at, 2)?);
    let len = u16::from_le_bytes(len) as usize;
    if len > MAX_SLOT_BYTES {
        return Err(LactError::Length);
    }
    Ok(take(bytes, at, len)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::lact::stealth::{MasterSeed, MLKEM768_CT_BYTES, OPENING_PAYLOAD_BYTES};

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

    /// A wallet: one master seed, from which its address and both keys derive.
    struct Wallet {
        seed: MasterSeed,
        /// Cached because deriving it runs both key generations.
        address: PqAddress,
    }

    impl Wallet {
        fn new(tag: u8) -> Wallet {
            let seed = MasterSeed::from_bytes([tag; 32]);
            let address = seed.address();
            Wallet { seed, address }
        }

        fn address(&self) -> &PqAddress {
            &self.address
        }

        fn spend_key(&self) -> SpendKey {
            self.seed.spend_key()
        }

        fn scan_key(&self) -> crate::core::lact::stealth::ScanKey {
            self.seed.scan_key()
        }
    }

    /// A created coin plus its opening.
    fn coin(ctx: &LactContext, value: u64, rng: &mut TestRng) -> (Coin, Opening) {
        Coin::create(ctx, value, rng).expect("coin")
    }

    /// Bytes of one input record: outpoint, commitment, key slot, signature slot.
    fn input_record() -> usize {
        32 + PACKED_U_BYTES + 2 + MLDSA65_PK_BYTES + 2 + MLDSA65_SIG_BYTES
    }

    /// Offset of the first output's coin.
    fn first_coin_at(header_len: usize) -> usize {
        PREFIX_BYTES + header_len + input_record()
    }

    /// A spendable reference over a coin, owned by `owner`.
    fn spend<'a>(outpoint: u8, c: &'a Coin, o: &'a Opening, owner: &'a Wallet) -> SpendRef<'a> {
        SpendRef {
            outpoint: [outpoint; 32],
            u: &c.u,
            value: o.value,
            mask: &o.mask,
            spend_pk: owner.address().spend_pk(),
        }
    }

    /// An output reference over a coin, addressed to `to`.
    fn pay<'a>(c: &'a Coin, o: &'a Opening, to: &'a PqAddress) -> PayRef<'a> {
        PayRef {
            coin: c,
            opening: o,
            to,
        }
    }

    /// One input, one payment and a fee: the shape a fee forces.
    #[test]
    fn transfer_with_a_fee_round_trips() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_001 };
        let bob = Wallet::new(1);
        let alice = Wallet::new(2);
        let (in0, o0) = coin(&ctx, 1_000_000, &mut rng);
        let (p0, po0) = coin(&ctx, 690_000, &mut rng);

        let mut tx = LactTx::transfer(
            &ctx,
            &[spend(1, &in0, &o0, &bob)],
            &[pay(&p0, &po0, alice.address())],
            310_000,
            &mut rng,
        )
        .expect("transfer");
        // Unsigned is unauthenticated, not acceptable.
        assert_eq!(tx.verify(&ctx), Err(LactError::InvalidProof));
        tx.sign(&bob.spend_key()).expect("sign");

        assert_eq!(tx.kind, LactKind::Transfer);
        assert_eq!(tx.fee, 310_000);
        assert_eq!(tx.header.v_in, 0);
        tx.verify(&ctx).expect("created transfer must verify");

        let bytes = tx.to_bytes().expect("encode");
        assert_eq!(bytes.len(), tx.wire_len());
        // 12 prefix + 38,384 header + 11,057 input (commitment, key, signature)
        // + 34,810 payment + 20,574 public fee coin.
        assert_eq!(bytes.len(), 115_838);
        let back = LactTx::from_bytes(&bytes).expect("decode");
        assert_eq!(back.to_bytes().expect("re-encode"), bytes);
        back.verify(&ctx).expect("round-tripped transfer must verify");
        assert_eq!(back.id().expect("id"), tx.id().expect("id"));
        assert_eq!(tx.outputs.len(), 2, "payment coin plus the fee coin");
    }

    /// Two inputs and two confidential outputs, no fee.
    #[test]
    fn two_in_two_out_transfer_verifies() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_002 };
        let bob = Wallet::new(3);
        let alice = Wallet::new(4);
        let (a, oa) = coin(&ctx, 600_000, &mut rng);
        let (b, ob) = coin(&ctx, 400_000, &mut rng);
        let (c, oc) = coin(&ctx, 700_000, &mut rng);
        let (d, od) = coin(&ctx, 300_000, &mut rng);

        let mut tx = LactTx::transfer(
            &ctx,
            &[spend(2, &a, &oa, &bob), spend(3, &b, &ob, &bob)],
            &[pay(&c, &oc, alice.address()), pay(&d, &od, alice.address())],
            0,
            &mut rng,
        )
        .expect("transfer");
        tx.sign(&bob.spend_key()).expect("sign");
        tx.verify(&ctx).expect("plain transfer must verify");
        let back = LactTx::from_bytes(&tx.to_bytes().expect("encode")).expect("decode");
        back.verify(&ctx).expect("round-tripped transfer must verify");
        // 13 + 58,864 header + 2 x 11,057 inputs + 2 x 34,810 outputs. The
        // prefix is one byte longer than it was before the mint ticket: every
        // transaction carries a burn flag, present or not, so the layout stays
        // self-describing.
        assert_eq!(tx.to_bytes().expect("encode").len(), 150_611);
    }

    /// Two inputs swept into one payment and a fee: the wallet's "sweep and
    /// pay" shape, which is the widest one that can still charge a fee.
    #[test]
    fn sweep_pays_one_recipient_and_a_fee() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_015 };
        let bob = Wallet::new(5);
        let alice = Wallet::new(6);
        let (a, oa) = coin(&ctx, 600_000, &mut rng);
        let (b, ob) = coin(&ctx, 400_000, &mut rng);
        let (p, po) = coin(&ctx, 950_000, &mut rng);

        let mut tx = LactTx::transfer(
            &ctx,
            &[spend(7, &a, &oa, &bob), spend(8, &b, &ob, &bob)],
            &[pay(&p, &po, alice.address())],
            50_000,
            &mut rng,
        )
        .expect("sweep");
        tx.sign(&bob.spend_key()).expect("sign");
        assert_eq!(tx.inputs.len(), 2);
        assert_eq!(tx.outputs.len(), 2, "payment plus the fee coin");
        tx.verify(&ctx).expect("sweep must verify");

        // A fee needs an output slot, and a side holds at most two.
        let (p2, po2) = coin(&ctx, 100_000, &mut rng);
        assert_eq!(
            LactTx::transfer(
                &ctx,
                &[spend(7, &a, &oa, &bob), spend(8, &b, &ob, &bob)],
                &[pay(&p, &po, alice.address()), pay(&p2, &po2, alice.address())],
                50_000,
                &mut rng,
            )
            .err(),
            Some(LactError::Count)
        );
    }

    /// A coinbase transaction, end to end.
    #[test]
    fn coinbase_round_trips() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_003 };
        let miner = Wallet::new(7);
        let (p, po) = coin(&ctx, 250_000, &mut rng);

        let tx = LactTx::coinbase(&ctx, 1_000_000, &pay(&p, &po, miner.address()), &mut rng)
            .expect("coinbase");
        assert_eq!(tx.kind, LactKind::Coinbase);
        assert_eq!(tx.header.v_in, 1_000_000);
        assert_eq!(tx.header.v_out, 250_000);
        assert_eq!(tx.outputs.len(), 2);
        tx.verify(&ctx).expect("coinbase must verify");

        let bytes = tx.to_bytes().expect("encode");
        // A coinbase pays one delivery and returns the rest publicly, so it
        // carries 3,236 bytes of slots rather than a transfer's 8,497.
        assert_eq!(bytes.len(), 110_577);
        let back = LactTx::from_bytes(&bytes).expect("decode");
        assert_eq!(back.to_bytes().expect("re-encode"), bytes);
        back.verify(&ctx).expect("round-tripped coinbase must verify");
    }

    /// The whole non-interactive payment, from address to second spend.
    ///
    /// Alice publishes an address; Bob pays it without talking to her; Alice
    /// scans the ciphertext, opens the opening, checks it against the coin, and
    /// then spends the coin in a transaction of her own.
    #[test]
    fn non_interactive_payment_and_spend() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_100 };
        let alice = Wallet::new(21);
        let bob = Wallet::new(22);
        let address = alice.address();

        // Bob pays Alice 400,000 out of a 1,000,000 coin.
        let (bobs_coin, bobs_opening) = coin(&ctx, 1_000_000, &mut rng);
        let (paid, paid_opening) = coin(&ctx, 400_000, &mut rng);
        let mut payment = LactTx::transfer(
            &ctx,
            &[spend(1, &bobs_coin, &bobs_opening, &bob)],
            &[pay(&paid, &paid_opening, address)],
            600_000,
            &mut rng,
        )
        .expect("payment");
        payment.sign(&bob.spend_key()).expect("bob signs");
        payment.verify(&ctx).expect("payment verifies");

        // Alice scans: the output carries her spend key and a ciphertext only
        // she can open.
        let received = &payment.outputs[0];
        assert_eq!(&received.spend_pk[..], address.spend_pk());
        assert_eq!(received.kem_ct.len(), MLKEM768_CT_BYTES);
        assert_eq!(received.payload.len(), OPENING_PAYLOAD_BYTES);
        let (value, opening) = alice
            .scan_key()
            .open(&received.kem_ct, &received.payload, &received.spend_pk)
            .expect("alice opens her payment");
        assert_eq!(value, 400_000);
        assert_eq!(opening.value, 400_000);
        received
            .coin
            .open(&ctx, opening.value, &opening.mask)
            .expect("the opening matches the coin she was paid");

        // Alice spends it, one block later, with no help from Bob.
        let (change, change_opening) = coin(&ctx, 150_000, &mut rng);
        let carol = Wallet::new(23);
        let mut spend_tx = LactTx::transfer(
            &ctx,
            &[SpendRef {
                outpoint: [9u8; 32],
                u: &received.coin.u,
                value: opening.value,
                mask: &opening.mask,
                spend_pk: &received.spend_pk,
            }],
            &[pay(&change, &change_opening, &carol.address())],
            250_000,
            &mut rng,
        )
        .expect("alice spends");
        spend_tx.sign(&alice.spend_key()).expect("alice signs");
        spend_tx.verify(&ctx).expect("alice's spend verifies");

        // And Bob cannot sign Alice's coin: his key is not the one it carries.
        let mut theft = LactTx::from_bytes(&spend_tx.to_bytes().expect("encode")).expect("decode");
        assert_eq!(
            theft.sign(&bob.spend_key()).err(),
            Some(LactError::InvalidProof)
        );
    }

    /// F-LACT-4: a minted total moved by one unit is now refused.
    ///
    /// The header alone accepts `v_in + 1 … + 15` because it commits to the
    /// carry excess rather than the amount; deriving the account and change
    /// commitments from the plaintext totals is what closes it.
    #[test]
    fn f_lact4_inflated_mint_total_is_rejected() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_004 };
        let miner = Wallet::new(8);
        let (p, po) = coin(&ctx, 250_000, &mut rng);
        let base = LactTx::coinbase(&ctx, 1_000_000, &pay(&p, &po, miner.address()), &mut rng)
            .expect("coinbase");
        base.verify(&ctx).expect("baseline");

        // The header on its own cannot see these: `c_hat_p` is unchanged, so
        // even its minted `u` check passes. That is the finding.
        for extra in [1u64, 2, 15] {
            let mut tx =
                LactTx::coinbase(&ctx, 1_000_000, &pay(&p, &po, miner.address()), &mut rng)
                    .expect("coinbase");
            tx.header.v_in = 1_000_000 + extra;
            tx.header
                .verify(&ctx)
                .expect("the header alone must accept it — that is F-LACT-4");
            assert_eq!(
                tx.verify(&ctx),
                Err(LactError::InvalidProof),
                "v_in +{extra} verified"
            );
        }

        // A larger move changes the carries, so even the header refuses it.
        let mut visible =
            LactTx::coinbase(&ctx, 1_000_000, &pay(&p, &po, miner.address()), &mut rng)
                .expect("coinbase");
        visible.header.v_in = 1_000_016;
        assert!(visible.header.verify(&ctx).is_err());
        assert_eq!(visible.verify(&ctx), Err(LactError::InvalidProof));
    }

    /// F-LACT-4, strongest form: an attacker who controls the *envelope* and
    /// re-derives every commitment from the inflated total still fails, because
    /// `pk` is what the header's signature covers.
    #[test]
    fn f_lact4_rederived_envelope_is_rejected() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_014 };
        let miner = Wallet::new(9);
        let (p, po) = coin(&ctx, 250_000, &mut rng);
        let mut tx = LactTx::coinbase(&ctx, 1_000_000, &pay(&p, &po, miner.address()), &mut rng)
            .expect("coinbase");
        tx.header.v_in += 1;
        tx.inputs[0].u = mint_u(&ctx, tx.header.v_in);
        tx.outputs[1].coin = Coin::mint(&ctx, tx.header.v_in - tx.header.v_out);
        assert_eq!(tx.verify(&ctx), Err(LactError::InvalidProof));
    }

    /// F-LACT-4: the output side is bound too, including the carry-invariant
    /// `+32` that the header alone cannot see.
    #[test]
    fn f_lact4_moved_output_amount_is_rejected() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_005 };
        let miner = Wallet::new(10);
        let (p, po) = coin(&ctx, 250_000, &mut rng);
        for extra in [1u64, 32] {
            let mut tx =
                LactTx::coinbase(&ctx, 1_000_000, &pay(&p, &po, miner.address()), &mut rng)
                    .expect("coinbase");
            tx.header.v_out = 250_000 + extra;
            assert_eq!(
                tx.verify(&ctx),
                Err(LactError::InvalidProof),
                "v_out +{extra} verified"
            );
        }
    }

    /// The same attack through the wire: the field survives the round trip and
    /// the verifier still refuses it.
    #[test]
    fn f_lact4_survives_a_wire_round_trip() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_006 };
        let miner = Wallet::new(11);
        let (p, po) = coin(&ctx, 250_000, &mut rng);
        let tx = LactTx::coinbase(&ctx, 1_000_000, &pay(&p, &po, miner.address()), &mut rng)
            .expect("coinbase");
        let bytes = tx.to_bytes().expect("encode");

        // `v_in` sits 16 bytes before the hints, i.e. just past the header's
        // fixed fields; locate it from the header's own packing.
        let v_at = PREFIX_BYTES + Header::packed_len(1, 2) - 768 - 16;
        let mut tampered = bytes.clone();
        tampered[v_at..v_at + 8].copy_from_slice(&1_000_001u64.to_le_bytes());
        let back = LactTx::from_bytes(&tampered).expect("decode");
        assert_eq!(back.header.v_in, 1_000_001);
        assert_eq!(back.verify(&ctx), Err(LactError::InvalidProof));
    }

    /// A fee nobody can be paid, and a fee that does not balance.
    #[test]
    fn wrong_fees_are_rejected() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_007 };
        let bob = Wallet::new(12);
        let alice = Wallet::new(13);
        let (in0, o0) = coin(&ctx, 1_000_000, &mut rng);
        let (p0, po0) = coin(&ctx, 690_000, &mut rng);
        let mut tx = LactTx::transfer(
            &ctx,
            &[spend(1, &in0, &o0, &bob)],
            &[pay(&p0, &po0, alice.address())],
            310_000,
            &mut rng,
        )
        .expect("transfer");
        tx.sign(&bob.spend_key()).expect("sign");

        // Claim a different fee than the coin in the transaction carries. The
        // envelope's shape check refuses it, and the signature would too: the
        // fee is in the digest.
        let mut raised = LactTx::from_bytes(&tx.to_bytes().expect("encode")).expect("decode");
        raised.fee += 1;
        assert_eq!(raised.verify(&ctx), Err(LactError::InvalidProof));
        let mut lowered = LactTx::from_bytes(&tx.to_bytes().expect("encode")).expect("decode");
        lowered.fee = 0;
        assert_eq!(lowered.verify(&ctx), Err(LactError::InvalidProof));

        // The two sides must balance at creation.
        assert_eq!(
            LactTx::transfer(
                &ctx,
                &[spend(1, &in0, &o0, &bob)],
                &[pay(&p0, &po0, alice.address())],
                310_001,
                &mut rng,
            )
            .err(),
            Some(LactError::Range)
        );
    }

    /// A corrupted coin is a rejected transaction, not a parse error.
    #[test]
    fn corrupted_output_coin_is_rejected() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_008 };
        let bob = Wallet::new(14);
        let alice = Wallet::new(15);
        let (in0, o0) = coin(&ctx, 1_000_000, &mut rng);
        let (p0, po0) = coin(&ctx, 500_000, &mut rng);
        let mut tx = LactTx::transfer(
            &ctx,
            &[spend(1, &in0, &o0, &bob)],
            &[pay(&p0, &po0, alice.address())],
            500_000,
            &mut rng,
        )
        .expect("transfer");
        tx.sign(&bob.spend_key()).expect("sign");

        let mut bytes = tx.to_bytes().expect("encode");
        let coin_at = first_coin_at(Header::packed_len(1, 2));
        bytes[coin_at] ^= 0x01; // the coin's `x2` challenge
        let back = LactTx::from_bytes(&bytes).expect("decode");
        // Either the signature or the range proof notices; both are rejections.
        assert_eq!(back.verify(&ctx), Err(LactError::InvalidProof));
    }

    /// Substituting a commitment changes `pk`, so the header refuses it.
    #[test]
    fn substituted_commitment_is_rejected() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_009 };
        let bob = Wallet::new(16);
        let alice = Wallet::new(17);
        let (a, oa) = coin(&ctx, 600_000, &mut rng);
        let (b, ob) = coin(&ctx, 400_000, &mut rng);
        let (c, oc) = coin(&ctx, 700_000, &mut rng);
        let (d, od) = coin(&ctx, 300_000, &mut rng);
        let mut tx = LactTx::transfer(
            &ctx,
            &[spend(2, &a, &oa, &bob), spend(3, &b, &ob, &bob)],
            &[pay(&c, &oc, alice.address()), pay(&d, &od, alice.address())],
            0,
            &mut rng,
        )
        .expect("transfer");
        tx.sign(&bob.spend_key()).expect("sign");

        let mut swapped = LactTx::from_bytes(&tx.to_bytes().expect("encode")).expect("decode");
        swapped.outputs[0].coin.u = swapped.outputs[1].coin.u.clone();
        assert_eq!(swapped.verify(&ctx), Err(LactError::InvalidProof));

        let mut moved = LactTx::from_bytes(&tx.to_bytes().expect("encode")).expect("decode");
        moved.inputs[0].u = moved.inputs[1].u.clone();
        assert_eq!(moved.verify(&ctx), Err(LactError::InvalidProof));
    }

    /// Tampering with a delivery slot after signing changes the digest.
    #[test]
    fn tampered_delivery_is_rejected() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_020 };
        let bob = Wallet::new(24);
        let alice = Wallet::new(25);
        let (in0, o0) = coin(&ctx, 100_000, &mut rng);
        let (p0, po0) = coin(&ctx, 40_000, &mut rng);
        let mut tx = LactTx::transfer(
            &ctx,
            &[spend(1, &in0, &o0, &bob)],
            &[pay(&p0, &po0, alice.address())],
            60_000,
            &mut rng,
        )
        .expect("transfer");
        tx.sign(&bob.spend_key()).expect("sign");
        tx.verify(&ctx).expect("baseline");

        // The first output starts right after the header and the input record.
        let ct_at = first_coin_at(Header::packed_len(1, 2)) + PACKED_COIN_BYTES + 2;
        let mut bytes = tx.to_bytes().expect("encode");
        bytes[ct_at] ^= 0x01;
        let back = LactTx::from_bytes(&bytes).expect("decode");
        assert_eq!(back.verify(&ctx), Err(LactError::InvalidProof));

        // Empty delivery slots on a confidential output are not a free lunch.
        let mut stripped = LactTx::from_bytes(&tx.to_bytes().expect("encode")).expect("decode");
        stripped.outputs[0].kem_ct.clear();
        assert_eq!(stripped.verify(&ctx), Err(LactError::InvalidProof));
    }

    /// Removing a signature is refused: the second factor is required.
    #[test]
    fn unsigned_spend_is_rejected() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_021 };
        let bob = Wallet::new(26);
        let alice = Wallet::new(27);
        let (in0, o0) = coin(&ctx, 1_000_000, &mut rng);
        let (p0, po0) = coin(&ctx, 400_000, &mut rng);
        let mut tx = LactTx::transfer(
            &ctx,
            &[spend(1, &in0, &o0, &bob)],
            &[pay(&p0, &po0, alice.address())],
            600_000,
            &mut rng,
        )
        .expect("transfer");
        tx.sign(&bob.spend_key()).expect("sign");

        let mut stripped = LactTx::from_bytes(&tx.to_bytes().expect("encode")).expect("decode");
        stripped.inputs[0].spend_sig.clear();
        assert_eq!(stripped.verify(&ctx), Err(LactError::InvalidProof));
    }

    /// Replacing the spend key is refused even with a valid signature from it:
    /// the ledger's job is to tie the key to the spent output, and the envelope
    /// still catches the substitution whenever the digest changes.
    #[test]
    fn substituted_spend_key_is_rejected() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_022 };
        let bob = Wallet::new(28);
        let mallory = Wallet::new(29);
        let alice = Wallet::new(30);
        let (in0, o0) = coin(&ctx, 1_000_000, &mut rng);
        let (p0, po0) = coin(&ctx, 400_000, &mut rng);
        let mut tx = LactTx::transfer(
            &ctx,
            &[spend(1, &in0, &o0, &bob)],
            &[pay(&p0, &po0, alice.address())],
            600_000,
            &mut rng,
        )
        .expect("transfer");
        tx.sign(&bob.spend_key()).expect("sign");

        // Mallory swaps in her own key. She can produce a valid signature over
        // the *new* digest, so the envelope alone cannot tell — this is exactly
        // why consensus must compare the input's key with the spent output's.
        let mut swapped = LactTx::from_bytes(&tx.to_bytes().expect("encode")).expect("decode");
        swapped.inputs[0].spend_pk = mallory.spend_key().verifying_key().to_vec();
        swapped
            .sign(&mallory.spend_key())
            .expect("mallory signs her own key");
        // Without the ledger's check it verifies; the assertion that matters is
        // that bob's signature no longer does.
        let mut stale = LactTx::from_bytes(&tx.to_bytes().expect("encode")).expect("decode");
        stale.inputs[0].spend_pk = mallory.spend_key().verifying_key().to_vec();
        assert_eq!(stale.verify(&ctx), Err(LactError::InvalidProof));
        assert!(swapped.verify(&ctx).is_ok(), "no self-contained link to the output");
    }

    /// RBF: two fee bumps over the same UTXO both verify, and ML-DSA is
    /// many-time so the second signature costs nothing.
    #[test]
    fn rbf_fee_bumps_both_verify() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_023 };
        let bob = Wallet::new(31);
        let alice = Wallet::new(32);
        let (in0, o0) = coin(&ctx, 1_000_000, &mut rng);
        let (p0, po0) = coin(&ctx, 690_000, &mut rng);

        let mut low = LactTx::transfer(
            &ctx,
            &[spend(1, &in0, &o0, &bob)],
            &[pay(&p0, &po0, alice.address())],
            310_000,
            &mut rng,
        )
        .expect("transfer");
        low.sign(&bob.spend_key()).expect("sign");
        low.verify(&ctx).expect("first fee");

        // A bump needs a different payment coin, so build a second output for
        // the same recipient with a smaller value.
        let (p1, po1) = coin(&ctx, 689_000, &mut rng);
        let mut bumped = LactTx::transfer(
            &ctx,
            &[spend(1, &in0, &o0, &bob)],
            &[pay(&p1, &po1, alice.address())],
            311_000,
            &mut rng,
        )
        .expect("transfer");
        bumped.sign(&bob.spend_key()).expect("sign");
        bumped.verify(&ctx).expect("bumped fee");

        assert_ne!(
            low.inputs[0].spend_sig, bumped.inputs[0].spend_sig,
            "different digests must produce different signatures"
        );
        assert_ne!(low.sighash().expect("digest"), bumped.sighash().expect("digest"));
    }

    /// LACT+ has no spent set: a duplicated input passes the proof layer.
    ///
    /// This is a property of the construction, not a bug in the port, and the
    /// ledger — not this verifier — is what must reject the replay. Pinned so
    /// nobody "fixes" it by comparing commitments in the proof layer.
    #[test]
    fn duplicate_inputs_pass_the_proof_layer() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_011 };
        let bob = Wallet::new(18);
        let alice = Wallet::new(19);
        let (a, oa) = coin(&ctx, 500_000, &mut rng);
        let (out, oo) = coin(&ctx, 1_000_000, &mut rng);
        let mut tx = LactTx::transfer(
            &ctx,
            &[spend(4, &a, &oa, &bob), spend(4, &a, &oa, &bob)],
            &[pay(&out, &oo, alice.address())],
            0,
            &mut rng,
        )
        .expect("transfer");
        tx.sign(&bob.spend_key()).expect("sign");
        assert_eq!(tx.input_outpoints(), vec![[4u8; 32]; 2]);
        tx.verify(&ctx)
            .expect("the proof layer cannot see the duplicate; the ledger must");
    }

    /// Median timings on this host, printed for `docs/LACT_BENCHMARKS.md`.
    ///
    /// Not an assertion: the host swaps, so a threshold would be a flaky test.
    /// Run with `cargo test --release --lib tx::tests::timing_report -- --nocapture`.
    #[test]
    fn timing_report() {
        use crate::core::lact::stealth::{seal_opening, verify_spend};
        use std::time::Instant;
        let ctx = LactContext::lab();
        let reps = 15;
        let median = |mut ms: Vec<f64>| {
            ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
            ms[reps / 2]
        };
        let mut rng = TestRng { state: 7_001 };
        let bob = Wallet::new(40);
        let alice = Wallet::new(41);

        // ML-KEM-768: one encapsulation and one decapsulation.
        let addr = alice.address();
        let opening = Opening {
            value: 123_456,
            mask: [[0x3C; MASK_ROW_BYTES]; M - D],
        };
        let mut ms = Vec::with_capacity(reps);
        let mut sealed = None;
        for _ in 0..reps {
            let start = Instant::now();
            let s = seal_opening(&addr, opening.value, &opening, &mut rng).expect("seal");
            ms.push(start.elapsed().as_secs_f64() * 1e3);
            sealed = Some(s);
        }
        println!("ML-KEM-768 encapsulate + seal: {:.2} ms", median(ms));

        let sealed = sealed.expect("sealed");
        let mut ms = Vec::with_capacity(reps);
        for _ in 0..reps {
            let start = Instant::now();
            alice
                .scan_key()
                .open(&sealed.kem_ct, &sealed.payload, addr.spend_pk())
                .expect("open");
            ms.push(start.elapsed().as_secs_f64() * 1e3);
        }
        println!("ML-KEM-768 decapsulate + open: {:.2} ms", median(ms));

        // ML-DSA-65: sign and verify a real transaction digest.
        let digest = [0x5Au8; 32];
        let spend_key = bob.spend_key();
        let mut ms = Vec::with_capacity(reps);
        let mut sig = None;
        for _ in 0..reps {
            let start = Instant::now();
            sig = Some(spend_key.sign(&digest));
            ms.push(start.elapsed().as_secs_f64() * 1e3);
        }
        println!("ML-DSA-65 sign: {:.2} ms", median(ms));

        let sig = sig.expect("sig");
        let pk = spend_key.verifying_key();
        let mut ms = Vec::with_capacity(reps);
        for _ in 0..reps {
            let start = Instant::now();
            verify_spend(&pk, &digest, &sig).expect("verify");
            ms.push(start.elapsed().as_secs_f64() * 1e3);
        }
        println!("ML-DSA-65 verify: {:.2} ms", median(ms));

        // The envelope: build, sign, and verify a 1-in/2-out payment.
        let (in0, o0) = coin(&ctx, 1_000_000, &mut rng);
        let (p0, po0) = coin(&ctx, 690_000, &mut rng);
        let mut tx = LactTx::transfer(
            &ctx,
            &[spend(1, &in0, &o0, &bob)],
            &[pay(&p0, &po0, alice.address())],
            310_000,
            &mut rng,
        )
        .expect("transfer");
        tx.sign(&bob.spend_key()).expect("sign");

        let mut ms = Vec::with_capacity(reps);
        for _ in 0..reps {
            let start = Instant::now();
            tx.verify(&ctx).expect("verify");
            ms.push(start.elapsed().as_secs_f64() * 1e3);
        }
        println!("signed LactTx verify (1-in/2-out, fee): {:.2} ms", median(ms));

        let (i1, io1) = coin(&ctx, 600_000, &mut rng);
        let (i2, io2) = coin(&ctx, 400_000, &mut rng);
        let (o1, oo1) = coin(&ctx, 700_000, &mut rng);
        let (o2, oo2) = coin(&ctx, 300_000, &mut rng);
        let mut wide = LactTx::transfer(
            &ctx,
            &[spend(5, &i1, &io1, &bob), spend(6, &i2, &io2, &bob)],
            &[pay(&o1, &oo1, alice.address()), pay(&o2, &oo2, alice.address())],
            0,
            &mut rng,
        )
        .expect("2-in/2-out");
        wide.sign(&bob.spend_key()).expect("sign");
        let mut ms = Vec::with_capacity(reps);
        for _ in 0..reps {
            let start = Instant::now();
            wide.verify(&ctx).expect("verify");
            ms.push(start.elapsed().as_secs_f64() * 1e3);
        }
        println!("signed LactTx verify (2-in/2-out): {:.2} ms", median(ms));

        let (cp, cpo) = coin(&ctx, 250_000, &mut rng);
        let cb = LactTx::coinbase(&ctx, 1_000_000, &pay(&cp, &cpo, alice.address()), &mut rng)
            .expect("coinbase");
        let mut ms = Vec::with_capacity(reps);
        for _ in 0..reps {
            let start = Instant::now();
            cb.verify(&ctx).expect("verify");
            ms.push(start.elapsed().as_secs_f64() * 1e3);
        }
        println!("coinbase LactTx verify: {:.2} ms", median(ms));
        println!(
            "wire: transfer {} B, 2-in/2-out {} B, coinbase {} B",
            tx.wire_len(),
            wide.wire_len(),
            cb.wire_len()
        );
    }

    /// Malformed envelopes are refused before anything is allocated.
    #[test]
    fn wire_defects_are_rejected() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_012 };
        let bob = Wallet::new(33);
        let alice = Wallet::new(34);
        let (in0, o0) = coin(&ctx, 1_000_000, &mut rng);
        let (p0, po0) = coin(&ctx, 500_000, &mut rng);
        let mut tx = LactTx::transfer(
            &ctx,
            &[spend(1, &in0, &o0, &bob)],
            &[pay(&p0, &po0, alice.address())],
            500_000,
            &mut rng,
        )
        .expect("transfer");
        tx.sign(&bob.spend_key()).expect("sign");
        let bytes = tx.to_bytes().expect("encode");

        assert_eq!(LactTx::from_bytes(&bytes[..bytes.len() - 1]).err(), Some(LactError::Length));
        assert_eq!(LactTx::from_bytes(&bytes[..11]).err(), Some(LactError::Length));

        let mut version = bytes.clone();
        version[0] = 3;
        assert_eq!(LactTx::from_bytes(&version).err(), Some(LactError::Unsupported));

        let mut kind = bytes.clone();
        kind[1] = 9;
        assert_eq!(LactTx::from_bytes(&kind).err(), Some(LactError::Range));

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(LactTx::from_bytes(&trailing).err(), Some(LactError::Length));

        let mut counts = bytes.clone();
        counts[2] = 3;
        assert_eq!(LactTx::from_bytes(&counts).err(), Some(LactError::Count));
    }

    /// The envelope's counts must agree with the header's, both ways round.
    #[test]
    fn shape_mismatch_is_rejected() {
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 1_013 };
        let bob = Wallet::new(35);
        let alice = Wallet::new(36);
        let (in0, o0) = coin(&ctx, 1_000_000, &mut rng);
        let (p0, po0) = coin(&ctx, 500_000, &mut rng);
        let mut tx = LactTx::transfer(
            &ctx,
            &[spend(1, &in0, &o0, &bob)],
            &[pay(&p0, &po0, alice.address())],
            500_000,
            &mut rng,
        )
        .expect("transfer");
        tx.sign(&bob.spend_key()).expect("sign");

        tx.header.in_len = 2;
        assert_eq!(tx.verify(&ctx), Err(LactError::Length));
        assert_eq!(tx.to_bytes().err(), Some(LactError::Length));

        // A minted header must not pass as a transfer.
        let (p1, po1) = coin(&ctx, 100_000, &mut rng);
        let mut minted = LactTx::coinbase(&ctx, 1_000_000, &pay(&p1, &po1, alice.address()), &mut rng)
            .expect("cb");
        minted.kind = LactKind::Transfer;
        assert_eq!(minted.verify(&ctx), Err(LactError::InvalidProof));
    }
}
