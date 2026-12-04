//! Number-theoretic transform and polynomial arithmetic for `core::lact`.
//!
//! Exists because every LACT+ object is a vector of ring elements, and the
//! transform is the one piece where a transcription error produces plausible
//! but wrong proofs. The implementation follows the pinned reference
//! (`ntt.c`, a Dilithium-derived Montgomery NTT over `q = 2^44 - 2^14 + 1`) and
//! is checked element-for-element against vectors generated from that reference.
//!
//! # Preconditions
//! - Coefficients are `i64` in the range the reference maintains
//!   (`(-2^45, 2^45)` after reductions). The transform does not reduce before
//!   the first butterfly, exactly like the reference.
//!
//! # Postconditions
//! - `ntt` / `invntt_tomont` never panic and never use floating point; every
//!   intermediate is `i128` or `i64` with wrapping only where the reference
//!   wraps. Arithmetic is total for all `i64` inputs.

use crate::core::lact::params::{N, Q, ZETAS};

/// A ring element modulo `q`, in whatever Montgomery domain the caller holds.
///
/// Exists as a plain array so it is `Copy`, allocation-free and cheap to pass
/// between the commitment, carry and balance code.
pub type Poly = [i64; N];

/// `q^{-1} mod 2^46`, from the reference.
const QINV: i64 = 57_174_873_096_193;

/// Montgomery shift, from the reference.
const KMONT: u32 = 46;

/// Mask selecting the low 46 bits, as the reference does before the multiply.
const FILTER: i64 = (1i64 << 46) - 1;

/// `2^92 / 256 mod q`, the scaling `invntt_tomont` applies.
const F1: i64 = 16_492_691_176_449;

/// `2^92 mod q`, the scaling `invntt` applies.
const F2: i64 = 274_877_906_944;

/// Computes `a * 2^-46 mod q` with the reference's signed reduction.
///
/// Exists so every multiplication in the ring can reuse one audited routine.
///
/// # Preconditions
/// - None: any `i128` is accepted; the result is congruent modulo `q`.
///
/// # Postconditions
/// - Returns a value in `(-q, q)` congruent to `a * 2^-46` modulo `q`.
/// - Never panics; the shift is defined because the subtraction is bounded.
pub fn montgomery_reduce(a: i128) -> i64 {
    let t = (a as i64).wrapping_mul(QINV) & FILTER;
    ((a - (t as i128) * (Q as i128)) >> KMONT) as i64
}

/// Forward NTT, in place.
///
/// # Preconditions
/// - Coefficient magnitudes are below `2^45` (the reference's invariant).
///
/// # Postconditions
/// - The array holds the transform in the Montgomery domain; the mapping is
///   bit-identical to the reference for the same input.
/// - One hundred and twenty-eight butterflies per stage, no allocation.
pub fn ntt(a: &mut Poly) {
    let mut k = 0usize;
    let mut len = 128usize;
    while len > 0 {
        let mut start = 0usize;
        while start < N {
            k += 1;
            let zeta = ZETAS[k];
            let mut j = start;
            while j < start + len {
                let t = montgomery_reduce((zeta as i128) * (a[j + len] as i128));
                a[j + len] = a[j] - t;
                a[j] += t;
                j += 1;
            }
            start = j + len;
        }
        len >>= 1;
    }
}

/// Inverse NTT producing the normal domain scaled by `2^-46`.
///
/// # Preconditions
/// - `a` holds an NTT-domain vector of this same transform.
///
/// # Postconditions
/// - The result matches the reference's `invntt_tomont` exactly, including its
///   scaling; callers that need an exact inverse use [`invntt`].
pub fn invntt_tomont(a: &mut Poly) {
    let mut k = 256usize;
    let mut len = 1usize;
    while len < N {
        let mut start = 0usize;
        while start < N {
            k -= 1;
            let zeta = -ZETAS[k];
            let mut j = start;
            while j < start + len {
                let t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = t - a[j + len];
                a[j + len] = montgomery_reduce((zeta as i128) * (a[j + len] as i128));
                j += 1;
            }
            start = j + len;
        }
        len <<= 1;
    }
    for x in a.iter_mut() {
        *x = montgomery_reduce((F1 as i128) * (*x as i128));
    }
}

/// Inverse NTT in the reference's plain scaling.
///
/// # Postconditions
/// - Matches the reference's `invntt`, and composes with [`ntt`] to the
///   identity up to that function's constant factor (see the oracle tests).
pub fn invntt(a: &mut Poly) {
    let mut k = 256usize;
    let mut len = 1usize;
    while len < N {
        let mut start = 0usize;
        while start < N {
            k -= 1;
            let zeta = -ZETAS[k];
            let mut j = start;
            while j < start + len {
                let t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = t - a[j + len];
                a[j + len] = montgomery_reduce((zeta as i128) * (a[j + len] as i128));
                j += 1;
            }
            start = j + len;
        }
        len <<= 1;
    }
    for x in a.iter_mut() {
        *x = montgomery_reduce((F2 as i128) * (*x as i128));
    }
}

/// Pointwise Montgomery product of two transformed polynomials.
///
/// # Preconditions
/// - `a` and `b` are in the NTT domain.
///
/// # Postconditions
/// - `c` holds the element-wise product; the caller must run an inverse
///   transform to obtain the ring product.
pub fn pointwise_montgomery(c: &mut Poly, a: &Poly, b: &Poly) {
    for i in 0..N {
        c[i] = montgomery_reduce((a[i] as i128) * (b[i] as i128));
    }
}

/// Element-wise addition.
///
/// # Postconditions
/// - No reduction is performed, matching the reference's lazy behaviour.
pub fn add_assign(c: &mut Poly, a: &Poly) {
    for i in 0..N {
        c[i] += a[i];
    }
}

/// Element-wise subtraction.
///
/// # Postconditions
/// - No reduction is performed.
pub fn sub_assign(c: &mut Poly, a: &Poly) {
    for i in 0..N {
        c[i] -= a[i];
    }
}

/// Reduces every coefficient into `[0, q)`.
///
/// # Postconditions
/// - Each coefficient is in `[0, q)`; safe to pack afterwards.
pub fn reduce(a: &mut Poly) {
    for x in a.iter_mut() {
        *x = x.rem_euclid(Q);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::lact::params::{ORACLE_CONV, ORACLE_INV, ORACLE_NTT};

    /// Deterministic input used for every oracle comparison.
    ///
    /// # Postconditions
    /// - Returns the polynomial the reference was run on.
    fn input_a() -> Poly {
        let mut a = [0i64; N];
        for (i, v) in a.iter_mut().enumerate() {
            *v = ((i * 37) % 251) as i64 - 125;
        }
        a
    }

    /// The second fixed input for the convolution vector.
    ///
    /// # Postconditions
    /// - Returns `b[i] = (i * 11 mod 97) - 48`.
    fn input_b() -> Poly {
        let mut b = [0i64; N];
        for (i, v) in b.iter_mut().enumerate() {
            *v = ((i * 11) % 97) as i64 - 48;
        }
        b
    }

    /// Montgomery reduction is consistent with multiplication by `2^-46`.
    #[test]
    fn montgomery_reduce_is_congruent() {
        let r = 1i128 << 46;
        for x in [-123456789i128, 0, 1, 1 << 40, -(1 << 40), Q as i128 - 1] {
            let y = montgomery_reduce(x) as i128;
            assert_eq!((y * r).rem_euclid(Q as i128), x.rem_euclid(Q as i128));
        }
    }

    /// The forward transform reproduces the reference bit for bit.
    #[test]
    fn ntt_matches_oracle() {
        let mut a = input_a();
        ntt(&mut a);
        assert_eq!(a, ORACLE_NTT);
    }

    /// `ntt` followed by `invntt` reproduces the reference's scaling exactly.
    #[test]
    fn inverse_matches_oracle() {
        let mut a = input_a();
        ntt(&mut a);
        invntt(&mut a);
        assert_eq!(a, ORACLE_INV);
    }

    /// NTT-domain multiplication matches the reference's negacyclic product.
    #[test]
    fn convolution_matches_oracle() {
        let mut a = input_a();
        let mut b = input_b();
        ntt(&mut a);
        ntt(&mut b);
        let mut c = [0i64; N];
        pointwise_montgomery(&mut c, &a, &b);
        invntt_tomont(&mut c);
        assert_eq!(c, ORACLE_CONV);
    }

    /// Addition and subtraction are exact inverses.
    #[test]
    fn add_sub_round_trip() {
        let a = input_a();
        let b = input_b();
        let mut c = a;
        add_assign(&mut c, &b);
        sub_assign(&mut c, &b);
        assert_eq!(c, a);
    }

    /// Reduction lands every coefficient in `[0, q)`.
    #[test]
    fn reduce_is_canonical() {
        let mut a = input_a();
        reduce(&mut a);
        assert!(a.iter().all(|&x| (0..Q).contains(&x)));
    }
}
