//! Bit-packed wire encoding for LACT+ ring elements.
//!
//! Exists because a coin's wire size decides whether block weight is workable,
//! and because the deserialiser is where hostile bytes first reach the verifier.
//! Each coefficient occupies `bits` bits, least-significant bit first, and rows
//! are concatenated; the widths come from [`crate::core::lact::params`], so a
//! packed coin is 31,568 bytes, the same arithmetic the reference uses.
//!
//! # Caveat
//! Widths match the reference exactly; the *bit order within a block* has not
//! yet been checked byte-for-byte against `lactx_pack`. A coin written here is
//! therefore **not** yet claimed to be byte-identical with one written by the C
//! reference. That check needs a packed coin vector from the oracle and is
//! listed as open work in the module status.
//!
//! # Preconditions
//! - `bits` is in `1..=63` and `bits * N` is a multiple of eight.
//!
//! # Postconditions
//! - Every function validates lengths before writing and returns
//!   [`LactError::Length`] or [`LactError::Range`] instead of panicking.

use crate::core::lact::ntt::Poly;
use crate::core::lact::params::{HINT_BITS, N, R_BITS, T1_BITS, U_BITS, Z_BITS};
use crate::core::lact::LactError;

/// Returns the packed length of one polynomial at `bits` bits per coefficient.
///
/// # Preconditions
/// - `bits * N` is a multiple of eight (true for every width used here).
///
/// # Postconditions
/// - Returns `N * bits / 8`, the only length the packer accepts.
pub fn packed_len(bits: usize) -> usize {
    N * bits / 8
}

/// Validates a bit width.
///
/// # Postconditions
/// - `Ok(())` for a width in `1..=63` that divides the byte stream evenly;
///   `Err(Length)` otherwise, before any allocation.
fn check_bits(bits: usize) -> Result<(), LactError> {
    if bits == 0 || bits > 63 || (N * bits) % 8 != 0 {
        return Err(LactError::Length);
    }
    Ok(())
}

/// Inclusive magnitude bound for a signed `bits`-bit coefficient.
///
/// # Postconditions
/// - Returns `2^(bits-1) - 1`, the largest value that round-trips.
fn max_magnitude(bits: usize) -> i64 {
    if bits >= 63 {
        i64::MAX
    } else {
        (1i64 << (bits - 1)) - 1
    }
}

/// Packs one polynomial into `out`.
///
/// # Preconditions
/// - `out.len() == packed_len(bits)`.
/// - Every coefficient satisfies `|coef| <= 2^(bits-1) - 1`.
///
/// # Postconditions
/// - On `Ok`, `out` holds the encoding and [`unpack_poly`] recovers the exact
///   coefficients.
/// - On `Err`, `out` may be partially written but is never read out of bounds.
pub fn pack_poly(out: &mut [u8], a: &Poly, bits: usize) -> Result<(), LactError> {
    check_bits(bits)?;
    if out.len() != packed_len(bits) {
        return Err(LactError::Length);
    }
    out.fill(0);
    let limit = max_magnitude(bits);
    let mask = if bits >= 63 { u64::MAX } else { (1u64 << bits) - 1 };
    for (i, &coef) in a.iter().enumerate() {
        if coef > limit || coef < -limit - 1 {
            return Err(LactError::Range);
        }
        let encoded = (coef as u64) & mask;
        for b in 0..bits {
            let bit = ((encoded >> b) & 1) as u8;
            let at = i * bits + b;
            out[at / 8] |= bit << (at % 8);
        }
    }
    Ok(())
}

/// Unpacks one polynomial from `bytes`.
///
/// # Preconditions
/// - `bytes.len() == packed_len(bits)` and `bits` is valid.
///
/// # Postconditions
/// - On `Ok`, `a` holds the sign-extended coefficients.
/// - On `Err`, `a` is left untouched.
pub fn unpack_poly(a: &mut Poly, bytes: &[u8], bits: usize) -> Result<(), LactError> {
    check_bits(bits)?;
    if bytes.len() != packed_len(bits) {
        return Err(LactError::Length);
    }
    let mut out = [0i64; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let mut raw: u64 = 0;
        for b in 0..bits {
            let at = i * bits + b;
            let bit = ((bytes[at / 8] >> (at % 8)) & 1) as u64;
            raw |= bit << b;
        }
        // Sign-extend from `bits` to 64.
        let shift = 64 - bits;
        *slot = ((raw << shift) as i64) >> shift;
    }
    *a = out;
    Ok(())
}

/// Packs several polynomials back to back.
///
/// # Preconditions
/// - `out.len() == polys.len() * packed_len(bits)`.
///
/// # Postconditions
/// - On `Ok`, each polynomial is recoverable with [`unpack_many`].
pub fn pack_many(out: &mut [u8], polys: &[Poly], bits: usize) -> Result<(), LactError> {
    check_bits(bits)?;
    let width = packed_len(bits);
    if out.len() != width * polys.len() {
        return Err(LactError::Length);
    }
    for (i, p) in polys.iter().enumerate() {
        pack_poly(&mut out[i * width..(i + 1) * width], p, bits)?;
    }
    Ok(())
}

/// Unpacks `polys.len()` polynomials from `bytes`.
///
/// # Preconditions
/// - `bytes.len() == polys.len() * packed_len(bits)`.
///
/// # Postconditions
/// - On `Ok`, every entry is filled; on `Err`, no entry is modified.
pub fn unpack_many(polys: &mut [Poly], bytes: &[u8], bits: usize) -> Result<(), LactError> {
    check_bits(bits)?;
    let width = packed_len(bits);
    if bytes.len() != width * polys.len() {
        return Err(LactError::Length);
    }
    let mut staged = vec![[0i64; N]; polys.len()];
    for (i, p) in staged.iter_mut().enumerate() {
        unpack_poly(p, &bytes[i * width..(i + 1) * width], bits)?;
    }
    polys.copy_from_slice(&staged);
    Ok(())
}

/// Bit widths used by each coin component.
///
/// Exists so callers do not pass a literal and silently mis-size a record.
///
/// # Postconditions
/// - Returns `(u, t1, hint, z, r)` widths for the pinned parameters.
pub fn coin_widths() -> (usize, usize, usize, usize, usize) {
    (U_BITS, T1_BITS, HINT_BITS, Z_BITS, R_BITS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::lact::params::{PACKED_COIN_BYTES, PACKED_U_BYTES, RANK};

    /// Builds a polynomial that fits in ten bits.
    ///
    /// # Postconditions
    /// - Every coefficient is in `[-500, 499]`.
    fn sample() -> Poly {
        let mut a = [0i64; N];
        for (i, v) in a.iter_mut().enumerate() {
            *v = ((i as i64 * 7919) % 1000) - 500;
        }
        a
    }

    /// Packing then unpacking returns the same coefficients at every width.
    #[test]
    fn round_trip_all_widths() {
        for bits in [2usize, 10, 20, 30, 33] {
            // Scale the sample to the width so every coefficient fits.
            let lim = max_magnitude(bits).min(1000);
            let mut a = [0i64; N];
            for (i, v) in a.iter_mut().enumerate() {
                *v = ((i as i64 * 7919) % (2 * lim + 1)) - lim;
            }
            let mut buf = vec![0u8; packed_len(bits)];
            pack_poly(&mut buf, &a, bits).expect("pack");
            let mut b = [0i64; N];
            unpack_poly(&mut b, &buf, bits).expect("unpack");
            assert_eq!(a, b, "bits {bits}");
        }
    }

    /// Negative coefficients survive the two's-complement encoding.
    #[test]
    fn negative_coefficients_round_trip() {
        let mut a = [0i64; N];
        a[0] = -1;
        a[1] = -(1i64 << 28);
        a[2] = (1i64 << 28) - 1;
        let mut buf = vec![0u8; packed_len(30)];
        pack_poly(&mut buf, &a, 30).expect("pack");
        let mut b = [0i64; N];
        unpack_poly(&mut b, &buf, 30).expect("unpack");
        assert_eq!(a, b);
    }

    /// A short or oversized buffer is rejected before anything is written.
    #[test]
    fn wrong_length_is_rejected() {
        let a = sample();
        let mut short = vec![0u8; packed_len(U_BITS) - 1];
        assert_eq!(pack_poly(&mut short, &a, U_BITS), Err(LactError::Length));
        let mut long = vec![0u8; packed_len(U_BITS) + 8];
        assert_eq!(pack_poly(&mut long, &a, U_BITS), Err(LactError::Length));

        let mut b = [0i64; N];
        assert_eq!(unpack_poly(&mut b, &short, U_BITS), Err(LactError::Length));
    }

    /// An impossible width is refused outright.
    #[test]
    fn bad_width_is_rejected() {
        let a = sample();
        let mut buf = vec![0u8; 64];
        assert_eq!(pack_poly(&mut buf, &a, 0), Err(LactError::Length));
        assert_eq!(pack_poly(&mut buf, &a, 64), Err(LactError::Length));
    }

    /// A coefficient too large for the width is refused, not truncated.
    #[test]
    fn oversized_coefficient_is_rejected() {
        let mut a = sample();
        a[0] = 1 << 11;
        let mut buf = vec![0u8; packed_len(10)];
        assert_eq!(pack_poly(&mut buf, &a, 10), Err(LactError::Range));
    }

    /// The component widths reproduce the reference's packed coin size.
    #[test]
    fn coin_size_matches_the_reference() {
        let (u, t1, hint, z, r) = coin_widths();
        let total = 48
            + packed_len(u) * RANK
            + packed_len(t1) * RANK
            + packed_len(hint) * RANK
            + packed_len(z) * 64
            + packed_len(r);
        assert_eq!(total, PACKED_COIN_BYTES);
        assert_eq!(total, 31_568);
        assert_eq!(packed_len(u) * RANK, PACKED_U_BYTES);
    }
}
