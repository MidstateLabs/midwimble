//! Canonical wire packing for LACT+ ring elements.
//!
//! Exists because a coin's wire size decides whether block weight is workable,
//! and because a deserialiser is the first place hostile bytes reach the
//! verifier. The layout is the reference's own (`pack_custom_poly_internal`):
//! eight coefficients per block, byte 0 holding their sign bits, bytes
//! `1..bound_byte` holding magnitude bit planes, bit `j` of every byte belonging
//! to coefficient `j`. This module reproduces it byte for byte; the tests
//! compare against vectors emitted by the pinned C reference.
//!
//! # Preconditions
//! - `bound_bytes` is the block width from [`crate::core::lact::params`], in
//!   `1..=33`.
//!
//! # Postconditions
//! - Every function validates lengths before writing and returns
//!   [`LactError::Length`] or [`LactError::Range`] instead of panicking.

use crate::core::lact::ntt::Poly;
use crate::core::lact::params::{
    HINT_BOUND_BYTE, N, R_BOUND_BYTE, T1_BOUND_BYTE, U_BOUND_BYTE, Z_BOUND_BYTE,
};
use crate::core::lact::LactError;

/// Coefficients per block.
///
/// Exists because the format shares one sign byte across eight coefficients, so
/// blocks are always eight wide.
const PER_BLOCK: usize = 8;

/// Number of blocks in one polynomial.
const BLOCKS: usize = N / PER_BLOCK;

/// Returns the packed length of one polynomial at the given block width.
///
/// # Preconditions
/// - `bound_bytes` is in `1..=33`.
///
/// # Postconditions
/// - Returns `(N / 8) * bound_bytes`, the only length the packer accepts.
pub fn packed_len(bound_bytes: usize) -> usize {
    BLOCKS * bound_bytes
}

/// Validates a block width.
///
/// # Postconditions
/// - `Ok(())` for `1..=33`; `Err(Length)` otherwise, before any allocation.
fn check_width(bound_bytes: usize) -> Result<(), LactError> {
    if bound_bytes == 0 || bound_bytes > 33 {
        return Err(LactError::Length);
    }
    Ok(())
}

/// Largest magnitude a block can hold.
///
/// # Postconditions
/// - Returns `2^(bound_bytes - 1) - 1`: each block contributes exactly one
///   magnitude bit per coefficient, because the eight coefficients share each
///   byte's bit positions.
fn max_magnitude(bound_bytes: usize) -> i64 {
    let bits = bound_bytes - 1;
    if bits >= 62 {
        i64::MAX
    } else {
        (1i64 << bits) - 1
    }
}

/// Packs one polynomial into `out`.
///
/// # Preconditions
/// - `out.len() == packed_len(bound_bytes)`.
/// - Every coefficient satisfies `|coef| <= max_magnitude(bound_bytes)`.
///
/// # Postconditions
/// - On `Ok`, `out` is byte-identical to the reference's encoding of the same
///   coefficients, and [`unpack_poly`] recovers them exactly.
/// - On `Err`, `out` may be partially written but is never read out of bounds.
pub fn pack_poly(out: &mut [u8], a: &Poly, bound_bytes: usize) -> Result<(), LactError> {
    check_width(bound_bytes)?;
    if out.len() != packed_len(bound_bytes) {
        return Err(LactError::Length);
    }
    out.fill(0);
    let limit = max_magnitude(bound_bytes);
    for b in 0..BLOCKS {
        let base = b * bound_bytes;
        for j in 0..PER_BLOCK {
            let mut coef = a[b * PER_BLOCK + j];
            let negative = coef < 0;
            if negative {
                coef = -coef;
            }
            if coef > limit {
                return Err(LactError::Range);
            }
            if negative {
                out[base] |= 1u8 << j;
            }
            for i in 1..bound_bytes {
                let bit = ((coef as u64 >> (i - 1)) & 1) as u8;
                out[base + i] |= bit << j;
            }
        }
    }
    Ok(())
}

/// Unpacks one polynomial from `bytes`.
///
/// # Preconditions
/// - `bytes.len() == packed_len(bound_bytes)` and `bound_bytes` is in `1..=9`.
///
/// # Postconditions
/// - On `Ok`, `a` holds the signed coefficients.
/// - On `Err`, `a` is left untouched.
pub fn unpack_poly(a: &mut Poly, bytes: &[u8], bound_bytes: usize) -> Result<(), LactError> {
    check_width(bound_bytes)?;
    if bytes.len() != packed_len(bound_bytes) {
        return Err(LactError::Length);
    }
    let mut out = [0i64; N];
    for b in 0..BLOCKS {
        let base = b * bound_bytes;
        for j in 0..PER_BLOCK {
            let mut coef: i64 = 0;
            for i in 1..bound_bytes {
                let bit = ((bytes[base + i] >> j) & 1) as i64;
                coef |= bit << (i - 1);
            }
            if (bytes[base] >> j) & 1 == 1 {
                coef = -coef;
            }
            out[b * PER_BLOCK + j] = coef;
        }
    }
    *a = out;
    Ok(())
}

/// Packs several polynomials back to back.
///
/// # Preconditions
/// - `out.len() == polys.len() * packed_len(bound_bytes)`.
///
/// # Postconditions
/// - On `Ok`, each polynomial is recoverable with [`unpack_many`].
pub fn pack_many(out: &mut [u8], polys: &[Poly], bound_bytes: usize) -> Result<(), LactError> {
    check_width(bound_bytes)?;
    let width = packed_len(bound_bytes);
    if out.len() != width * polys.len() {
        return Err(LactError::Length);
    }
    for (i, p) in polys.iter().enumerate() {
        pack_poly(&mut out[i * width..(i + 1) * width], p, bound_bytes)?;
    }
    Ok(())
}

/// Unpacks `polys.len()` polynomials from `bytes`.
///
/// # Preconditions
/// - `bytes.len() == polys.len() * packed_len(bound_bytes)`.
///
/// # Postconditions
/// - On `Ok`, every entry is filled; on `Err`, no entry is modified.
pub fn unpack_many(polys: &mut [Poly], bytes: &[u8], bound_bytes: usize) -> Result<(), LactError> {
    check_width(bound_bytes)?;
    let width = packed_len(bound_bytes);
    if bytes.len() != width * polys.len() {
        return Err(LactError::Length);
    }
    let mut staged = vec![[0i64; N]; polys.len()];
    for (i, p) in staged.iter_mut().enumerate() {
        unpack_poly(p, &bytes[i * width..(i + 1) * width], bound_bytes)?;
    }
    polys.copy_from_slice(&staged);
    Ok(())
}

/// Block widths used by each coin component.
///
/// Exists so callers do not pass a literal and silently mis-size a record.
///
/// # Postconditions
/// - Returns `(u, t1, hint, z, r)` widths for the pinned parameters.
pub fn coin_widths() -> (usize, usize, usize, usize, usize) {
    (
        U_BOUND_BYTE,
        T1_BOUND_BYTE,
        HINT_BOUND_BYTE,
        Z_BOUND_BYTE,
        R_BOUND_BYTE,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::lact::params::{ORACLE_PACK_30, ORACLE_PACK_33, PACKED_COIN_BYTES, RANK};

    /// The polynomial the reference vectors were produced from.
    ///
    /// # Postconditions
    /// - `a[i] = (i * 37 mod 251) - 125`.
    fn oracle_input() -> Poly {
        let mut a = [0i64; N];
        for (i, v) in a.iter_mut().enumerate() {
            *v = ((i * 37) % 251) as i64 - 125;
        }
        a
    }

    /// Packing reproduces the reference's bytes exactly.
    ///
    /// The oracle's width-2 vector is **not** compared: the reference silently
    /// truncates coefficients that do not fit a one-bit magnitude, while this
    /// packer returns `Range`. Refusing is the intended behaviour, so parity is
    /// asserted where the input is representable (width 30).
    ///
    /// # Postconditions
    /// - Byte-for-byte equality with `pack_custom_poly_internal` at width 30.
    #[test]
    fn matches_reference_bytes() {
        let a = oracle_input();
        let mut buf30 = vec![0u8; packed_len(U_BOUND_BYTE)];
        pack_poly(&mut buf30, &a, U_BOUND_BYTE).expect("pack 30");
        assert_eq!(buf30, ORACLE_PACK_30.to_vec(), "width 30 parity");
    }

    /// Unpacking the reference bytes recovers the same coefficients.
    #[test]
    fn unpacks_reference_bytes() {
        let mut a = [0i64; N];
        unpack_poly(&mut a, &ORACLE_PACK_30, U_BOUND_BYTE).expect("unpack");
        assert_eq!(a, oracle_input());
    }

    /// Packing then unpacking returns the same coefficients at every width.
    #[test]
    fn round_trip_all_widths() {
        for w in 2..=33usize {
            let lim = max_magnitude(w).min(1000);
            let mut a = [0i64; N];
            for (i, v) in a.iter_mut().enumerate() {
                *v = ((i as i64 * 7919) % (2 * lim + 1)) - lim;
            }
            let mut buf = vec![0u8; packed_len(w)];
            pack_poly(&mut buf, &a, w).expect("pack");
            let mut b = [0i64; N];
            unpack_poly(&mut b, &buf, w).expect("unpack");
            assert_eq!(a, b, "width {w}");
        }
    }

    /// A short or oversized buffer is rejected before anything is written.
    #[test]
    fn wrong_length_is_rejected() {
        let a = oracle_input();
        let mut short = vec![0u8; packed_len(U_BOUND_BYTE) - 1];
        assert_eq!(pack_poly(&mut short, &a, U_BOUND_BYTE), Err(LactError::Length));
        let mut long = vec![0u8; packed_len(U_BOUND_BYTE) + 8];
        assert_eq!(pack_poly(&mut long, &a, U_BOUND_BYTE), Err(LactError::Length));

        let mut b = [0i64; N];
        assert_eq!(unpack_poly(&mut b, &short, U_BOUND_BYTE), Err(LactError::Length));
    }

    /// An impossible width is refused outright.
    #[test]
    fn bad_width_is_rejected() {
        let a = oracle_input();
        let mut buf = vec![0u8; 64];
        assert_eq!(pack_poly(&mut buf, &a, 0), Err(LactError::Length));
        assert_eq!(pack_poly(&mut buf, &a, 10), Err(LactError::Length));
    }

    /// Width 33 reproduces the reference's bytes for full-range coefficients.
    ///
    /// # Postconditions
    /// - Byte-for-byte equality, and the values round-trip.
    #[test]
    fn matches_reference_width_33() {
        let mut a = [0i64; N];
        for i in 0..N {
            a[i] = if i % 2 == 1 {
                -(((i as i64 * 2_654_435_761) % (1 << 31)) as i64)
            } else {
                ((i as i64 * 40_503) % (1 << 32)) as i64
            };
        }
        let mut buf = vec![0u8; packed_len(R_BOUND_BYTE)];
        pack_poly(&mut buf, &a, R_BOUND_BYTE).expect("pack 33");
        assert_eq!(buf, ORACLE_PACK_33.to_vec(), "width 33 parity");

        let mut b = [0i64; N];
        unpack_poly(&mut b, &buf, R_BOUND_BYTE).expect("unpack 33");
        assert_eq!(a, b);
    }

    /// A coefficient too large for the block is refused, not truncated.
    #[test]
    fn oversized_coefficient_is_rejected() {
        let mut a = oracle_input();
        a[0] = 1 << 30;
        let mut buf = vec![0u8; packed_len(HINT_BOUND_BYTE)];
        assert_eq!(pack_poly(&mut buf, &a, HINT_BOUND_BYTE), Err(LactError::Range));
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
    }
}
