//! Pure-Rust LACT+ monetary accounting — foundation layer.
//!
//! Exists as the native counterpart to `experiments/lact-lab`: the same
//! published construction (MDPI Cryptography 7(2):24), written from the paper in
//! safe Rust with no C, no FFI and no `unsafe`, so it can eventually become
//! consensus code instead of a licence-bound experiment.
//!
//! # Status of this module
//!
//! Implemented and oracle-checked:
//!
//! * [`params`] — the pinned instance, extracted from the reference rather than
//!   invented, including packed widths.
//! * [`ntt`] — Montgomery NTT and polynomial arithmetic, verified
//!   element-for-element against vectors produced by the reference.
//! * [`pack`] — the reference's bit-sliced wire format, with strict length and
//!   range checks before any allocation.
//! * [`coin`] — the matrix `H`, public-value minting, confidential coin
//!   creation (`Coin::create`), the range-proof verifier, and canonical
//!   encode/decode. Acceptance is cross-checked in **both** directions: this
//!   engine verifies a coin the reference produced, and the reference verifies
//!   coins this engine produced, including that each side's mask bytes open the
//!   other side's commitment.
//!
//! * [`header`] — the transaction half: `Header::create` for one- and two-coin
//!   sides (the carry proof included), `Header::create_minted` for the coinbase
//!   path, and `Header::verify` for both, with the packed form byte-identical to
//!   the reference's packer. Cross-checked in **both** directions: the reference
//!   accepts what this engine creates at 1-in/1-out, 2-in/1-out, 1-in/2-out,
//!   2-in/2-out and minted, and this engine accepts what the reference creates.
//!
//! * [`tx`] — the transaction envelope: which commitments a header is over, the
//!   public fee, and the ML-KEM ciphertext and ML-DSA signature slots every
//!   payment carries. It is where finding **F-LACT-4** is closed: a minted header commits to
//!   the carry *excess* of its two plaintext amounts rather than the amounts, so
//!   [`tx::LactTx::verify`] derives both public commitments from the amounts and
//!   folds them into `pk`, which the header signs. Strictly stronger than the
//!   reference, whose transaction layer binds the coin set instead.
//!
//! * [`stealth`] — the delivery and authority layer: ML-KEM-768 encapsulation
//!   keys and ML-DSA-65 spend keys derived from one master seed, a 3,137-byte
//!   address, a 196-byte sealed opening, and the signature every spend carries.
//!   It is where the design's hardest trade-off is recorded: ML-DSA has no
//!   public-key rerandomisation, so a payer-computable one-time key would hand
//!   the *payer* the spend key. Outputs therefore carry the address's static
//!   spend key, which costs output linkability for a reused address and buys
//!   recipient-only spending.
//!
//! * [`ledger`] — what the envelope cannot check: [`ledger::LactUtxoSet`] keeps
//!   the commitments and spend keys of unspent outputs, refuses a repeat spend,
//!   a duplicated input, a substituted commitment or a substituted key, and only
//!   then runs the envelope's own verifier. Every check precedes the first
//!   mutation, so a rejection cannot half-apply.
//!
//! * [`wallet`] — the client side: [`wallet::LactWallet`] holds one 32-byte seed,
//!   derives indexed subaddresses from it, scans outputs by trying their
//!   payloads against the watched scan keys, and builds, seals and signs
//!   transfers.
//!
//! **Not implemented yet:** the activity proof (the reference's `delta` is
//! create-only and never verified) and block-body wiring. [`tx`] coexists with
//! the legacy path as a parallel, versioned envelope; nothing in this module may
//! be connected to consensus before the integration pass says so.
//!
//! # Finding F-LACT-2 (resolved)
//!
//! The reference's value-mask sampler clamps only the zero-bit branch, so a set
//! bit could emit a coefficient of `ALPHA - 1`, whose response then failed the
//! `|z_i| < ALPHA - 1` check: creation cost was `0.65^popcount(value)`, and
//! `u32::MAX` never terminated in the reference. This engine clamps both
//! branches to 509, which bounds every response at 510 — inside the prover's
//! bound and well inside the verifier's `ALPHA`. Creation is now flat in the
//! value; the analysis is recorded in `docs/LACT_BENCHMARKS.md`.
//!
//! # Preconditions
//! - No consensus code calls into this module. It is inert until Pass 2.
//!
//! # Postconditions
//! - Every fallible entry point returns [`LactError`]; nothing panics on
//!   untrusted input and no loop runs without a bound.

pub mod burn;
pub mod coin;
pub mod header;
pub mod ledger;
pub mod mempool;
pub mod migration;
pub mod ntt;
pub mod pack;
pub mod params;
pub mod shake;
pub mod stealth;
pub mod tx;
pub mod wallet;

pub use coin::{Coin, LactContext};
pub use header::Header;
pub use mempool::{LactMempool, MempoolError, MEMPOOL_MAX_BYTES, MEMPOOL_MAX_TXS};
pub use ntt::Poly;

/// Fixed laboratory seed used by the tests and cross-checks in this module.
///
/// Exists so every vector in `core::lact` is derived from one documented seed
/// that also exists in the C oracle (`experiments/lact-lab`).
///
/// # Postconditions
/// - 48 bytes, matching `LAB_SEED` in the demonstrator.
pub const LAB_SEED: [u8; 48] = *b"MIDWIMBLE-LACT-LAB-SEED-000000000000000000000000";

/// Domain the production parameters are seeded with.
///
/// Exists as one constant both halves of the crate read: the node's ledger,
/// the coinbase it mines and the wallet that scans its rewards must all run on
/// the same matrix ([`LactContext::network`]), and `walletd` derives it from
/// this same string.
pub const PARAMS_SEED_DOMAIN: &[u8] = b"midstate.pq.params.v1";

/// Minimal cryptographically-secure generator interface.
///
/// Exists because `core::lact` must stay dependency-free, so it cannot name
/// `rand::RngCore`; the prove path still needs unpredictable mask bytes. Any
/// caller type — `rand::rngs::OsRng`, a HSM handle, a test PRNG — implements
/// this one method and passes `&mut self`.
///
/// # Security
/// - Implementations must be cryptographically secure in production. A
///   predictable mask reveals the committed value even though the proof still
///   verifies.
pub trait RngCore {
    /// Fills `dst` completely with random bytes.
    ///
    /// # Postconditions
    /// - Every byte of `dst` is written.
    fn fill_bytes(&mut self, dst: &mut [u8]);
}

/// Failure modes of the LACT+ engine.
///
/// Exists so callers can distinguish a malformed encoding from a rejected proof
/// without matching on strings; the parser and the verifier must not be
/// conflated, because one means "this node is being fed garbage" and the other
/// means "this transaction is invalid".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LactError {
    /// A buffer or slice length did not match the format's fixed size.
    Length,
    /// A coefficient, value or count was outside its permitted range.
    Range,
    /// More inputs or outputs than [`params::MAX_COINS_PER_SIDE`].
    Count,
    /// A rejection-sampling loop hit [`params::MAX_REJECTION_ITERS`].
    RejectionExhausted,
    /// The cryptographic proof did not verify.
    InvalidProof,
    /// An input names an outpoint the ledger does not hold.
    ///
    /// Distinct from [`LactError::InvalidProof`] on purpose: a missing record
    /// is a statement about *this node's set*, not about the transaction's
    /// mathematics, and a log line that calls it a proof failure sends the
    /// reader after the wrong bug (a reorg that did not rewind the set reads
    /// exactly like this).
    UnknownInput,
    /// An input's commitment or spend key is not the one the ledger recorded.
    ///
    /// Also a set-dependent fact, not a proof failure: the transaction is
    /// internally consistent but names a coin this node holds differently.
    InputMismatch,
    /// The operation exists in the interface but not yet in this engine.
    Unsupported,
}

impl core::fmt::Display for LactError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            LactError::Length => "length mismatch",
            LactError::Range => "value out of range",
            LactError::Count => "too many inputs or outputs",
            LactError::RejectionExhausted => "rejection sampling exhausted",
            LactError::InvalidProof => "proof does not verify",
            LactError::UnknownInput => "input is not in the PQ UTXO set",
            LactError::InputMismatch => "input does not match the coin on record",
            LactError::Unsupported => "not implemented in this pass",
        };
        f.write_str(s)
    }
}

impl std::error::Error for LactError {}

#[cfg(test)]
mod tests {
    use super::params::*;
    use super::LactError;

    /// The modulus is the published one, not a typo of it.
    #[test]
    fn q_is_the_published_modulus() {
        assert_eq!(Q, (1i64 << 44) - (1i64 << 14) + 1);
        assert_eq!(Q % 512, 1, "a 512nd root of unity must exist");
    }

    /// Limits are the documented ones and cannot be zero.
    #[test]
    fn limits_are_sane() {
        assert_eq!(MAX_COINS_PER_SIDE, 16);
        assert!(MAX_REJECTION_ITERS >= 1024);
        assert_eq!(N, 256);
        assert_eq!(L, 64);
        assert_eq!(M - D, 1);
        assert_eq!(U_BOUND_BYTE, 30);
    }

    /// The packed sizes are the reference's arithmetic, not literals.
    #[test]
    fn packed_sizes_are_derived() {
        assert_eq!(PACKED_COIN_BYTES, 31_568);
        assert_eq!(PACKED_U_BYTES, 5_760);
        assert_eq!(PACKED_Z_BYTES, 20_480);
        assert_eq!(PACKED_R_BYTES, 1_056);
        assert_eq!(PACKED_HINT_BYTES, 384);
    }

    /// Errors render without allocating and never panic.
    #[test]
    fn error_display_is_total() {
        for e in [
            LactError::Length,
            LactError::Range,
            LactError::Count,
            LactError::RejectionExhausted,
            LactError::InvalidProof,
            LactError::Unsupported,
        ] {
            assert!(!e.to_string().is_empty());
        }
    }
}
