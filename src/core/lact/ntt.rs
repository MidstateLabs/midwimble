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

use crate::core::lact::params::{CHI, GAMMA2, K1, K11, N, Q, Q2, ZETAS};
use crate::core::lact::LactError;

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


/// Reduces a `i64` modulo `q` using the reference's shift-and-subtract.
///
/// Exists because the reference's polynomial code assumes coefficients arrive in
/// roughly `[-2^50, 2^50]`; this is the function that puts them there.
///
/// # Preconditions
/// - `a` is in `[-2^50, 2^50]`, the range the library maintains.
///
/// # Postconditions
/// - Returns a value congruent to `a` modulo `q`.
pub fn reduce64(a: i64) -> i64 {
    let t = (a + (1i64 << K11)) >> K1;
    a - t * Q
}

/// Reduces a `i64` into `[-(q-1)/2, (q-1)/2]`.
///
/// # Postconditions
/// - The result is centred: `|result| <= q/2`.
/// - Congruent to `a` modulo `q`.
pub fn reduce64_exact(a: i64) -> i64 {
    let t = (a + (1i64 << K11)) >> K1;
    let mut t = a - t * Q;
    if t > Q2 {
        t = -Q + t;
    }
    if t < -Q2 {
        t = Q + t;
    }
    t
}

/// Returns `a * 2^p` reduced, the reference's `roundup`.
///
/// # Postconditions
/// - Congruent to `a * 2^p` modulo `q`.
pub fn roundup(a: i64, p: u32) -> i64 {
    reduce64(a << p)
}

/// Returns the high bits of `a` at shift `p`, as the reference computes them.
///
/// # Preconditions
/// - `p` is in `1..K1`.
///
/// # Postconditions
/// - The special case `a == (q-1)/2` maps to zero, matching the reference.
pub fn highbits(a: i64, p: u32) -> i64 {
    let mut a = a;
    if a == (Q - 1) >> 1 {
        a = 0;
    }
    (a & ((((1i64 << (K1 - p)) - 1) << (p - 1)))) >> p
}

/// Checks that every coefficient of `a` is below `bound`.
///
/// # Preconditions
/// - `bound <= GAMMA2`.
///
/// # Postconditions
/// - Returns `false` if any `|coef| >= bound`, matching `poly_chknorm`.
pub fn chknorm(a: &Poly, bound: i64) -> bool {
    if bound > GAMMA2 {
        return false;
    }
    for &c in a.iter() {
        let t = c >> 63;
        let abs = c - (t & (2 * c));
        if abs >= bound {
            return false;
        }
    }
    true
}

/// Computes hint coefficients between two vectors, rejecting out-of-range ones.
///
/// Exists for the `t2`/`y` hint reconciliation: a hint may only cancel a
/// difference of exactly `±1`, and the reference rejects more than [`CHI`]
/// non-zero hints.
///
/// # Postconditions
/// - `Ok(hint)` where each entry is `-1`, `0` or `1`;
///   `Err(InvalidProof)` if any difference exceeds that or the count is over
///   [`CHI`].
pub fn hints(a: &[Poly], b: &[Poly]) -> Result<Vec<Poly>, LactError> {
    if a.len() != b.len() || a.is_empty() {
        return Err(LactError::Length);
    }
    let mut out = Vec::with_capacity(a.len());
    let mut count = 0u32;
    for (pa, pb) in a.iter().zip(b.iter()) {
        let mut h = [0i64; N];
        for i in 0..N {
            let d = pa[i] - pb[i];
            match d {
                0 => {}
                1 | -1 => {
                    h[i] = d;
                    count += 1;
                }
                _ => return Err(LactError::InvalidProof),
            }
        }
        out.push(h);
    }
    if count > CHI {
        return Err(LactError::InvalidProof);
    }
    Ok(out)
}

/// Applies a hint vector to `a`, the reference's `poly_n_makeup`.
///
/// Exists because the reconstructed `t2` and the stored hints differ by exactly
/// the hint value, and the reference **subtracts** it: `a -= hint`, not `a +=
/// hint`. Getting the sign wrong leaves every coefficient off by one where a
/// hint is set, which changes the challenge and rejects a valid coin.
///
/// # Postconditions
/// - `a[i] -= hint[i]` for every non-zero hint; zero hints are a no-op.
pub fn makeup(a: &mut Poly, hint: &Poly) {
    for i in 0..N {
        if hint[i] != 0 {
            a[i] -= hint[i];
        }
    }
}


/// Multiplies `a` by `value * X^i` in the negacyclic ring, the reference's
/// `poly_easy_mul`.
///
/// Exists because the challenge response uses rotation by a known index rather
/// than a general convolution, which is far cheaper.
///
/// # Preconditions
/// - `i < N`.
///
/// # Postconditions
/// - `c[j + i] = value * a[j]`, with the wrap-around negated.
pub fn easy_mul(c: &mut Poly, a: &Poly, i: usize, value: i64) {
    let mut tmp = [0i64; N];
    for j in 0..(N - i) {
        tmp[j + i] = value * a[j];
    }
    for j in (N - i)..N {
        tmp[j + i - N] = -(value * a[j]);
    }
    *c = tmp;
}

/// Reduces every coefficient into the centred range, the reference's
/// `poly_reduce_exact`.
///
/// # Postconditions
/// - Each coefficient is in `[-(q-1)/2, (q-1)/2]`.
pub fn reduce_exact(a: &mut Poly) {
    for x in a.iter_mut() {
        *x = reduce64_exact(*x);
    }
}

/// Replaces every coefficient by `a * 2^p`, the reference's `poly_roundup`.
///
/// # Postconditions
/// - Coefficients are congruent to `2^p` times their input modulo `q`.
pub fn roundup_poly(a: &mut Poly, p: u32) {
    for x in a.iter_mut() {
        *x = roundup(*x, p);
    }
}

/// Element-wise addition of two polynomials into a third.
///
/// # Postconditions
/// - `c[i] = a[i] + b[i]`, unreduced.
pub fn add_poly(c: &mut Poly, a: &Poly, b: &Poly) {
    for i in 0..N {
        c[i] = a[i] + b[i];
    }
}

/// Element-wise subtraction of two polynomials into a third.
///
/// # Postconditions
/// - `c[i] = a[i] - b[i]`, unreduced.
pub fn sub_poly(c: &mut Poly, a: &Poly, b: &Poly) {
    for i in 0..N {
        c[i] = a[i] - b[i];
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


    /// `reduce64` is congruent to its input modulo `q`.
    #[test]
    fn reduce64_is_congruent() {
        for a in [0i64, 1, -1, 1 << 40, -(1 << 40), (1 << 49) - 1] {
            assert_eq!(reduce64(a).rem_euclid(Q), a.rem_euclid(Q));
        }
    }

    /// `reduce64_exact` lands in the centred range.
    #[test]
    fn reduce64_exact_is_centred() {
        for a in [0i64, 1, -1, Q, Q - 1, -Q, (1 << 49) - 1, -((1 << 49) - 1)] {
            let r = reduce64_exact(a);
            assert!(r >= -(Q / 2) && r <= Q / 2, "{a} -> {r}");
            assert_eq!(r.rem_euclid(Q), a.rem_euclid(Q));
        }
    }

    /// `highbits` extracts the expected window of a small value.
    #[test]
    fn highbits_matches_the_formula() {
        let p = 14u32;
        for a in [0i64, 1 << p, (1 << (p + 3)) + 7, -(1 << p)] {
            let expected = (a & (((1i64 << (K1 - p)) - 1) << (p - 1))) >> p;
            assert_eq!(highbits(a, p), expected, "a={a}");
        }
    }

    /// `roundup` multiplies by `2^p` modulo `q`.
    #[test]
    fn roundup_matches_multiplication() {
        for a in [1i64, 3, -7, 1000] {
            assert_eq!(roundup(a, 5).rem_euclid(Q), (a << 5).rem_euclid(Q));
        }
    }

    /// `chknorm` accepts small vectors and rejects large ones.
    #[test]
    fn chknorm_bounds() {
        let mut a = [0i64; N];
        assert!(chknorm(&a, 100));
        a[7] = 99;
        assert!(chknorm(&a, 100));
        a[7] = 100;
        assert!(!chknorm(&a, 100));
        a[7] = -100;
        assert!(!chknorm(&a, 100));
    }

    /// Hints cancel a one-unit difference and makeup recovers the target.
    ///
    /// `hints(a, b)` returns `a - b`; `makeup(x, h)` subtracts `h`, so applying
    /// it to `a` yields `b` — the sign convention of the reference's
    /// `poly_n_makeup`, which subtracts rather than adds.
    #[test]
    fn hints_and_makeup_round_trip() {
        let a = [5i64; N];
        let mut b = [5i64; N];
        b[3] = 6;
        b[4] = 4;
        let h = hints(&[a], &[b]).expect("hints");
        let mut x = a;
        makeup(&mut x, &h[0]);
        assert_eq!(x, b);
    }

    /// A difference larger than one is refused rather than hinted.
    #[test]
    fn oversized_hint_is_refused() {
        let a = [5i64; N];
        let mut b = [5i64; N];
        b[0] = 7;
        assert_eq!(hints(&[a], &[b]), Err(LactError::InvalidProof));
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
