//! Commitment context and public-value commitments.
//!
//! Exists as the first half of the LACT+ coin: the matrix `H` every commitment
//! is built from, and the *public* commitment used for minting (and later for
//! the fee term). The confidential coin — with its embedded range proof — is the
//! next unit and is deliberately absent rather than stubbed.
//!
//! # Preconditions
//! - A [`LactContext`] is built once from the network seed; a different seed
//!   produces a different matrix and therefore different commitments.
//!
//! # Postconditions
//! - Every constructor returns a value whose fields are canonical (reduced,
//!   bounded); no function mutates shared state.
//!
//! # Security
//! - `Coin::mint` commits to a **public** value: it hides nothing and is only
//!   safe for amounts that are meant to be visible (coinbase, fees). Using it
//!   for a payment would publish the amount.
//! - `LactContext` holds only public parameters; it contains no secrets.

use crate::core::lact::ntt::{highbits, invntt_tomont, ntt, pointwise_montgomery, reduce64, Poly};
use crate::core::lact::params::{M, N, RANK, SEED_LEN, U_ERROR};
use crate::core::lact::shake::{derive_seed, poly_uniform, shake256};
use crate::core::lact::{LactError, LAB_SEED};

/// Public parameters: the expanded matrix `H` in NTT domain.
///
/// Exists so every commitment in a run uses the same 6x4 matrix, derived from
/// one 48-byte seed exactly as `lactx_init` derives it.
pub struct LactContext {
    /// Derived domain seed (`shake256` of the caller's seed).
    pub seed: [u8; SEED_LEN],
    /// Expanded matrix, row-major `RANK × M`, in NTT domain.
    pub h: Vec<[Poly; M]>,
}

impl LactContext {
    /// Expands the matrix from a 48-byte seed.
    ///
    /// # Preconditions
    /// - `seed` is the network's fixed seed; the same seed must be used by every
    ///   verifier or nothing will match.
    ///
    /// # Postconditions
    /// - `h[i][j] == poly_uniform(derive_seed(seed), (i << 8) + j)`, matching
    ///   `lactx_init` and `poly_matrix_expand`.
    /// - Never fails; the expansion is total.
    pub fn init(seed: &[u8; SEED_LEN]) -> Self {
        let derived = derive_seed(seed);
        let mut h = Vec::with_capacity(RANK);
        for i in 0..RANK {
            let mut row = [[0i64; N]; M];
            for j in 0..M {
                row[j] = poly_uniform(&derived, ((i as u16) << 8) + j as u16);
            }
            h.push(row);
        }
        LactContext { seed: derived, h }
    }

    /// Expands the laboratory context.
    ///
    /// # Postconditions
    /// - Equivalent to `init(&LAB_SEED)`.
    pub fn lab() -> Self {
        Self::init(&LAB_SEED)
    }
}

/// A public-value commitment: `u = highbits(H · [bits(v), 0, 0, 0])`.
///
/// Exists for amounts that are not secret — minted coins and, later, the fee
/// term in the balance equation. It is **not** the confidential construction.
pub struct Coin {
    /// The commitment vector, one polynomial per matrix row.
    pub u: Vec<Poly>,
    /// The value this commitment was built for, kept so `open` can be exact.
    value: u64,
}

impl Coin {
    /// Builds the public commitment for `value`.
    ///
    /// # Preconditions
    /// - `value` is the amount being minted or accounted as a fee.
    ///
    /// # Postconditions
    /// - `u` holds `RANK` reduced high-bit polynomials.
    /// - The commitment is deterministic in `(ctx, value)`; two calls agree.
    pub fn mint(ctx: &LactContext, value: u64) -> Self {
        // s = [bits(value), 0, 0, 0], transformed exactly as the reference does.
        let mut s = [[0i64; N]; M];
        for i in 0..64 {
            s[0][i] = ((value >> i) & 1) as i64;
        }
        for poly in s.iter_mut() {
            ntt(poly);
        }

        let mut u = Vec::with_capacity(RANK);
        for row in ctx.h.iter() {
            let mut acc = [0i64; N];
            pointwise_montgomery(&mut acc, &row[0], &s[0]);
            for j in 1..M {
                let mut t = [0i64; N];
                pointwise_montgomery(&mut t, &row[j], &s[j]);
                for (a, b) in acc.iter_mut().zip(t.iter()) {
                    *a += *b;
                }
            }
            invntt_tomont(&mut acc);
            for c in acc.iter_mut() {
                *c = reduce64(*c);
            }
            for c in acc.iter_mut() {
                *c = highbits(*c, U_ERROR);
            }
            u.push(acc);
        }
        Coin { u, value }
    }

    /// Checks that `value` is the amount this commitment was built for.
    ///
    /// # Preconditions
    /// - `ctx` is the same context the coin was minted under.
    ///
    /// # Postconditions
    /// - `Ok(())` only if recomputing the commitment from `value` reproduces
    ///   `u` exactly.
    /// - `Err(InvalidProof)` for any other value.
    pub fn open(&self, ctx: &LactContext, value: u64) -> Result<(), LactError> {
        let again = Coin::mint(ctx, value);
        if again.u == self.u {
            Ok(())
        } else {
            Err(LactError::InvalidProof)
        }
    }

    /// The value this coin was minted for.
    ///
    /// # Postconditions
    /// - Returns the constructor argument; for a public commitment this is not
    ///   secret, which is why it can be stored plainly.
    pub fn value(&self) -> u64 {
        self.value
    }

    /// Placeholder for the confidential verifier.
    ///
    /// # Postconditions
    /// - Always returns `Err(Unsupported)`: a confidentiality proof does not
    ///   exist yet, so accepting anything here would be unsound.
    pub fn verify(&self, _ctx: &LactContext) -> Result<(), LactError> {
        Err(LactError::Unsupported)
    }

    /// Hashes the commitment vector for debugging and tests.
    ///
    /// # Postconditions
    /// - Returns a 32-byte digest of the packed commitments; stable for equal
    ///   vectors.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut bytes = Vec::with_capacity(RANK * N * 8);
        for poly in &self.u {
            for c in poly.iter() {
                bytes.extend_from_slice(&c.to_le_bytes());
            }
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&shake256(&bytes, 32));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The expanded matrix matches the reference for `LAB_SEED`.
    #[test]
    fn matrix_matches_oracle() {
        let ctx = LactContext::lab();
        let want: [i64; 8] = [
            827715, 2618697, 7331486, 4149550, 3567477, 7382234, 1567399, 6872873,
        ];
        assert_eq!(&ctx.h[0][0][..8], &want);
    }

    /// Minting is deterministic and opens for its own value.
    #[test]
    fn mint_round_trip() {
        let ctx = LactContext::lab();
        for v in [0u64, 1, 1_000_000, u32::MAX as u64] {
            let c = Coin::mint(&ctx, v);
            assert_eq!(c.value(), v);
            c.open(&ctx, v).expect("open");
            let again = Coin::mint(&ctx, v);
            assert_eq!(c.fingerprint(), again.fingerprint());
        }
    }

    /// A different value does not open the commitment.
    #[test]
    fn wrong_value_is_rejected() {
        let ctx = LactContext::lab();
        let c = Coin::mint(&ctx, 42);
        assert_eq!(c.open(&ctx, 43), Err(LactError::InvalidProof));
    }

    /// Distinct values give distinct commitments.
    #[test]
    fn commitments_are_distinct() {
        let ctx = LactContext::lab();
        assert_ne!(
            Coin::mint(&ctx, 1).fingerprint(),
            Coin::mint(&ctx, 2).fingerprint()
        );
    }

    /// The confidential verifier is honestly unimplemented.
    #[test]
    fn confidential_verify_is_unsupported() {
        let ctx = LactContext::lab();
        let c = Coin::mint(&ctx, 7);
        assert_eq!(c.verify(&ctx), Err(LactError::Unsupported));
    }
}
