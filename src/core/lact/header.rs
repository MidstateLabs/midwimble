//! LACT+ transaction header: canonical encoding and the verifier.
//!
//! Exists because the coin proves only that a single amount is in range; a
//! transaction also has to show that its inputs and outputs balance, that every
//! carry is non-negative, and that the author knows the openings. The reference
//! does that in `lactx_header.c` with two challenges: `x0` signs `(pk, y)`, and
//! `x2` binds `(u, t1, t2)` for the carry proof.
//!
//! This module implements the **verification half** only. `Header::create` is
//! deliberately absent rather than stubbed: a prover that compiles but emits a
//! witness the reference rejects is worse than none, because it invites wiring.
//!
//! # Origami
//!
//! The reference's `lactx_header_carry` also builds `header->delta` through
//! `coin_hash`/`hash_self_mul`/`hash_self_div` over a 392-bit modulus
//! (`ORIGAMI_HASH_BYTES = 49`). That field is **not** in the packed wire form
//! and `lactx_header_verify` never reads it, so it is omitted here and recorded
//! as unverified in the pinned reference rather than reimplemented blind.
//!
//! # Preconditions
//! - A [`LactContext`] built from the same seed the header was created under.
//! - `from_bytes` receives exactly the packed size for the shape it declares.
//!
//! # Postconditions
//! - `verify` returns `Ok` only if every norm bound holds and both challenges
//!   recompute to the stored values; it never panics on untrusted input.
//! - No loop is unbounded and no allocation is sized from an untrusted length
//!   before that length is checked.

use crate::core::lact::coin::{matmul_ntt, unpack_vec, LactContext};
use crate::core::lact::ntt::{
    add_poly, chknorm, easy_mul, highbits, invntt_tomont, makeup, ntt, pointwise_montgomery,
    reduce64, reduce_exact, roundup_poly, sub_poly, Poly,
};
use crate::core::lact::pack::{pack_poly, packed_len};
use crate::core::lact::params::{
    ALPHA_BITS, D, GAMMA1, HINT_BOUND_BYTE, L, M, N, RANK, R_BOUND_BYTE, SEED_LEN, T1_BOUND_BYTE,
    T1_ERROR, T2_ERROR, TAU2, TAU3, U_BOUND_BYTE, U_ERROR,
};
use crate::core::lact::shake::{poly_challenge, shake256};
use crate::core::lact::LactError;

/// Block width of the packed `pk` rows (`K1 - pk_ERROR`, with `pk_ERROR = u_ERROR`).
const PK_BOUND_BYTE: usize = U_BOUND_BYTE;

/// Block width of the packed `y` rows (`K1 - y_ERROR`).
const Y_BOUND_BYTE: usize = 11;

/// Rounding parameter for `y` — `y_ERROR`.
const Y_ERROR: u32 = 33;

/// Block width of the packed `t2` used inside the second challenge.
const T2_BOUND_BYTE: usize = 11;

/// Number of additions the reference supports per side — `MAX_ADDITIONS`.
pub const MAX_ADDITIONS: usize = 2;

/// Number of carry rows a side needs — the reference's `get_carry_range`.
///
/// `ceil(log2(additions))`: two coins need one row, three or four need two.
///
/// # Postconditions
/// - Returns 0 for a single coin, 1 for two, 2 for three or four.
pub fn carry_range(additions: usize) -> usize {
    match additions {
        0 | 1 => 0,
        2 => 1,
        3 | 4 => 2,
        _ => 0,
    }
}

/// Bits per carry coefficient for a side of `len` coins.
///
/// The reference computes `ALPHA_BITS + ceil(log2(len - 1) / 2)`, which is
/// undefined for `len == 1` (`log2(0)`); the demonstrator's shim already
/// substitutes `ALPHA_BITS` there, and this matches it.
///
/// # Postconditions
/// - Returns at least `ALPHA_BITS`.
pub fn carry_bits(len: usize) -> u32 {
    if len < 2 {
        return ALPHA_BITS;
    }
    // ceil(log2(len - 1) / 2) for the small lengths the reference accepts.
    let n = (len - 1) as f64;
    ALPHA_BITS + (n.log2() / 2.0).ceil() as u32
}

/// Block width, in bytes, of a packed signature row.
///
/// # Postconditions
/// - Returns `ceil(log2(TAU3 * additions)) + 1`, the value `pack_poly_sig`
///   derives per row.
fn sig_width(additions: usize) -> usize {
    ((TAU3 as f64 * additions as f64).log2().ceil() as usize) + 1
}

/// Packed bytes of one signature row — `get_sig_bytes` divided by the row count.
///
/// # Postconditions
/// - Returns `packed_len(sig_width(additions))`, i.e. 608 bytes at 2-in/2-out.
fn sig_row_bytes(additions: usize) -> usize {
    packed_len(sig_width(additions))
}

/// A LACT+ transaction header.
///
/// Field order mirrors the reference's `header_t` and the packed layout mirrors
/// `lactx_pack.c`, so a header this engine encodes is byte-identical to one the
/// reference packs.
pub struct Header {
    /// Challenge signing `(pk, y)`.
    pub x0: [u8; SEED_LEN],
    /// Challenge binding `(u, t1, t2)`.
    pub x2: [u8; SEED_LEN],
    /// Public key rows (`RANK`).
    pub pk: Vec<Poly>,
    /// Balance signature rows (`M - D`).
    pub sigma: Vec<Poly>,
    /// Commitment rows (`RANK`).
    pub u: Vec<Poly>,
    /// Commitment to the carry masks (`RANK`).
    pub t1: Vec<Poly>,
    /// Input carry responses, indexed `j * in_carries + l`.
    pub z0: Vec<Poly>,
    /// Output carry responses, indexed `j * out_carries + l`.
    pub z1: Vec<Poly>,
    /// Blinding responses (`M - D`).
    pub r: Vec<Poly>,
    /// Hints reconciling `y` with its high bits (`RANK`).
    pub y_hints: Vec<Poly>,
    /// Hints reconciling `t2` with its high bits (`RANK`).
    pub t2_hints: Vec<Poly>,
    /// Plaintext input total; non-zero selects the minted path.
    pub v_in: u64,
    /// Plaintext output total; non-zero selects the minted path.
    pub v_out: u64,
    /// Number of input coins.
    pub in_len: usize,
    /// Number of output coins.
    pub out_len: usize,
}

impl Header {
    /// Number of bytes the packed form occupies for a given shape.
    ///
    /// # Preconditions
    /// - `in_len` and `out_len` are in `1..=MAX_ADDITIONS`.
    ///
    /// # Postconditions
    /// - Returns the exact length `from_bytes` requires and `to_bytes` emits.
    pub fn packed_len(in_len: usize, out_len: usize) -> usize {
        let z0 = L * packed_len(carry_bits(in_len) as usize + 1) * carry_range(in_len);
        let z1 = L * packed_len(carry_bits(out_len) as usize + 1) * carry_range(out_len);
        2 * SEED_LEN
            + packed_len(PK_BOUND_BYTE) * RANK
            + sig_row_bytes(in_len + out_len) * (M - D)
            + packed_len(U_BOUND_BYTE) * RANK
            + packed_len(T1_BOUND_BYTE) * RANK
            + z0
            + z1
            + packed_len(R_BOUND_BYTE) * (M - D)
            + 16
            + packed_len(HINT_BOUND_BYTE) * RANK * 2
    }

    /// Checks the internal vector shapes against the declared counts.
    ///
    /// # Postconditions
    /// - `Ok` exactly when every vector has the length its field requires.
    fn check_shape(&self) -> Result<(), LactError> {
        let in_carries = carry_range(self.in_len);
        let out_carries = carry_range(self.out_len);
        if self.in_len == 0 || self.out_len == 0 || self.in_len > MAX_ADDITIONS || self.out_len > MAX_ADDITIONS {
            return Err(LactError::Count);
        }
        if self.pk.len() != RANK
            || self.u.len() != RANK
            || self.t1.len() != RANK
            || self.y_hints.len() != RANK
            || self.t2_hints.len() != RANK
            || self.sigma.len() != M - D
            || self.r.len() != M - D
            || self.z0.len() != L * in_carries
            || self.z1.len() != L * out_carries
        {
            return Err(LactError::Length);
        }
        Ok(())
    }

    /// Encodes the header in the canonical 58,864-byte (2-in/2-out) form.
    ///
    /// # Postconditions
    /// - Returns `x0 ‖ x2 ‖ pk ‖ sigma ‖ u ‖ t1 ‖ z0 ‖ z1 ‖ R ‖ v_in ‖ v_out ‖
    ///   y_hints ‖ t2_hints`, each at the reference's own width.
    pub fn to_bytes(&self) -> Result<Vec<u8>, LactError> {
        self.check_shape()?;
        let mut out = Vec::with_capacity(Header::packed_len(self.in_len, self.out_len));
        out.extend_from_slice(&self.x0);
        out.extend_from_slice(&self.x2);
        out.extend_from_slice(&pack_vec(&self.pk, PK_BOUND_BYTE)?);
        out.extend_from_slice(&pack_vec(&self.sigma, sig_width(self.in_len + self.out_len))?);
        out.extend_from_slice(&pack_vec(&self.u, U_BOUND_BYTE)?);
        out.extend_from_slice(&pack_vec(&self.t1, T1_BOUND_BYTE)?);
        // Carry rows are stored row-major by digit: `z[j * carries + l]` becomes
        // block `l` of the wire, matching `shim_header_pack`.
        for (len, carries, polys) in [
            (self.in_len, carry_range(self.in_len), &self.z0),
            (self.out_len, carry_range(self.out_len), &self.z1),
        ] {
            let width = carry_bits(len) as usize + 1;
            for l in 0..carries {
                for j in 0..L {
                    let mut buf = vec![0u8; packed_len(width)];
                    pack_poly(&mut buf, &polys[j * carries + l], width)?;
                    out.extend_from_slice(&buf);
                }
            }
        }
        out.extend_from_slice(&pack_vec(&self.r, R_BOUND_BYTE)?);
        out.extend_from_slice(&self.v_in.to_le_bytes());
        out.extend_from_slice(&self.v_out.to_le_bytes());
        out.extend_from_slice(&pack_vec(&self.y_hints, HINT_BOUND_BYTE)?);
        out.extend_from_slice(&pack_vec(&self.t2_hints, HINT_BOUND_BYTE)?);
        Ok(out)
    }

    /// Decodes a header from its canonical form.
    ///
    /// # Preconditions
    /// - `bytes.len()` is exactly `Header::packed_len(in_len, out_len)`.
    ///
    /// # Postconditions
    /// - On `Ok`, every field is canonical and `verify` is meaningful.
    /// - On `Err`, nothing is allocated beyond what the caller already held.
    pub fn from_bytes(bytes: &[u8], in_len: usize, out_len: usize) -> Result<Header, LactError> {
        if in_len == 0 || out_len == 0 || in_len > MAX_ADDITIONS || out_len > MAX_ADDITIONS {
            return Err(LactError::Count);
        }
        if bytes.len() != Header::packed_len(in_len, out_len) {
            return Err(LactError::Length);
        }
        let sig_block = sig_width(in_len + out_len);
        let mut at = 0usize;
        let take = |n: usize, at: &mut usize| {
            let s = &bytes[*at..*at + n];
            *at += n;
            s
        };

        let mut x0 = [0u8; SEED_LEN];
        x0.copy_from_slice(take(SEED_LEN, &mut at));
        let mut x2 = [0u8; SEED_LEN];
        x2.copy_from_slice(take(SEED_LEN, &mut at));

        let pk = unpack_vec(take(packed_len(PK_BOUND_BYTE) * RANK, &mut at), RANK, PK_BOUND_BYTE)?;
        let sigma = unpack_vec(take(sig_row_bytes(in_len + out_len) * (M - D), &mut at), M - D, sig_block)?;
        let u = unpack_vec(take(packed_len(U_BOUND_BYTE) * RANK, &mut at), RANK, U_BOUND_BYTE)?;
        let t1 = unpack_vec(take(packed_len(T1_BOUND_BYTE) * RANK, &mut at), RANK, T1_BOUND_BYTE)?;

        let in_carries = carry_range(in_len);
        let out_carries = carry_range(out_len);
        let mut z0 = vec![[0i64; N]; L * in_carries];
        let mut z1 = vec![[0i64; N]; L * out_carries];
        for (len, carries, polys) in [
            (in_len, in_carries, &mut z0),
            (out_len, out_carries, &mut z1),
        ] {
            let width = carry_bits(len) as usize + 1;
            for l in 0..carries {
                for j in 0..L {
                    let block = take(packed_len(width), &mut at);
                    unpack_into(&mut polys[j * carries + l], block, width)?;
                }
            }
        }

        let r = unpack_vec(take(packed_len(R_BOUND_BYTE) * (M - D), &mut at), M - D, R_BOUND_BYTE)?;

        let mut v = [0u8; 16];
        v.copy_from_slice(take(16, &mut at));
        let v_in = u64::from_le_bytes(v[..8].try_into().unwrap());
        let v_out = u64::from_le_bytes(v[8..].try_into().unwrap());

        let y_hints = unpack_vec(take(packed_len(HINT_BOUND_BYTE) * RANK, &mut at), RANK, HINT_BOUND_BYTE)?;
        let t2_hints = unpack_vec(take(packed_len(HINT_BOUND_BYTE) * RANK, &mut at), RANK, HINT_BOUND_BYTE)?;

        Ok(Header {
            x0,
            x2,
            pk,
            sigma,
            u,
            t1,
            z0,
            z1,
            r,
            y_hints,
            t2_hints,
            v_in,
            v_out,
            in_len,
            out_len,
        })
    }

    /// Verifies the balance signature and, for a multi-coin side, the carry proof.
    ///
    /// Mirrors `lactx_header_verify`. The minted path (`v_in`/`v_out` non-zero)
    /// is not implemented here and returns [`LactError::Unsupported`].
    ///
    /// # Preconditions
    /// - The header came from `from_bytes` or a trusted constructor.
    ///
    /// # Postconditions
    /// - `Ok(())` if and only if every norm bound holds and both challenges
    ///   recompute to the stored seeds.
    pub fn verify(&self, ctx: &LactContext) -> Result<(), LactError> {
        self.check_shape()?;
        if self.v_in != 0 || self.v_out != 0 {
            return Err(LactError::Unsupported);
        }

        let in_carries = carry_range(self.in_len);
        let out_carries = carry_range(self.out_len);
        let in_alpha = 1i64 << carry_bits(self.in_len);
        let out_alpha = 1i64 << carry_bits(self.out_len);
        let additions = (self.in_len + self.out_len) as i64;

        // --- norms -------------------------------------------------------
        for sigma in &self.sigma {
            if !chknorm(sigma, additions * TAU3) {
                return Err(LactError::InvalidProof);
            }
        }
        if self.in_len >= 2 {
            for j in 0..L {
                if !chknorm(&self.z0[j], in_alpha) {
                    return Err(LactError::InvalidProof);
                }
            }
        }
        if self.out_len >= 2 {
            for j in 0..L {
                if !chknorm(&self.z1[j], out_alpha) {
                    return Err(LactError::InvalidProof);
                }
            }
        }
        if self.in_len >= 2 || self.out_len >= 2 {
            for r in &self.r {
                if !chknorm(r, TAU2) {
                    return Err(LactError::InvalidProof);
                }
            }
        }

        // --- challenge 0: x0 = H(pk, y) -----------------------------------
        let mut x0 = poly_challenge(&self.x0);
        ntt(&mut x0);

        let mut s = [[0i64; N]; M];
        for j in 0..(M - D) {
            s[D + j] = self.sigma[j];
            ntt(&mut s[D + j]);
        }
        let mut y = matmul_ntt(ctx, &s);
        for p in y.iter_mut() {
            invntt_tomont(p);
            reduce_exact(p);
        }

        let mut pk_ntt = self.pk.clone();
        for p in pk_ntt.iter_mut() {
            roundup_poly(p, U_ERROR);
            ntt(p);
            let copy = *p;
            pointwise_montgomery(p, &copy, &x0);
            invntt_tomont(p);
        }
        for i in 0..RANK {
            let prev = y[i];
            sub_poly(&mut y[i], &prev, &pk_ntt[i]);
            for c in y[i].iter_mut() {
                *c = reduce64(*c);
            }
            for c in y[i].iter_mut() {
                *c = highbits(*c, Y_ERROR);
            }
            makeup(&mut y[i], &self.y_hints[i]);
        }

        let pk_bytes = pack_vec(&self.pk, PK_BOUND_BYTE)?;
        let y_bytes = pack_vec(&y, Y_BOUND_BYTE)?;
        let want0 = shake256(&[pk_bytes, y_bytes].concat(), SEED_LEN);
        if want0 != self.x0 {
            return Err(LactError::InvalidProof);
        }

        if self.in_len < 2 && self.out_len < 2 {
            return Ok(());
        }

        // --- challenge 1 and 2: x2 = H(u, t1, t2) -------------------------
        let u_bytes = pack_vec(&self.u, U_BOUND_BYTE)?;
        let t1_bytes = pack_vec(&self.t1, T1_BOUND_BYTE)?;
        let mut x1 = poly_challenge(&shake_seed(&[u_bytes.clone(), t1_bytes.clone()].concat()));
        ntt(&mut x1);
        let x2_plain = poly_challenge(&self.x2);
        let mut x2 = x2_plain;
        ntt(&mut x2);

        let mut s = [[0i64; N]; M];
        if self.in_len >= 2 {
            let mut z0_ntt = vec![[0i64; N]; in_carries * L];
            for l in 0..in_carries {
                for j in 0..L {
                    z0_ntt[l * L + j] = self.z0[j * in_carries + l];
                    ntt(&mut z0_ntt[l * L + j]);
                }
            }
            let mut z = [0i64; N];
            z_hat_p(&mut z, &self.z0, in_carries);
            let prev = s[0];
            sub_poly(&mut s[0], &prev, &z);
            z_hat(&mut z, &self.z0, &z0_ntt, &x2_plain, in_carries);
            let prev = s[2];
            add_poly(&mut s[2], &prev, &z);
        }
        if self.out_len >= 2 {
            let mut z1_ntt = vec![[0i64; N]; out_carries * L];
            for l in 0..out_carries {
                for j in 0..L {
                    z1_ntt[l * L + j] = self.z1[j * out_carries + l];
                    ntt(&mut z1_ntt[l * L + j]);
                }
            }
            let mut z = [0i64; N];
            z_hat_p(&mut z, &self.z1, out_carries);
            let prev = s[0];
            add_poly(&mut s[0], &prev, &z);
            z_hat(&mut z, &self.z1, &z1_ntt, &x2_plain, out_carries);
            let prev = s[1];
            add_poly(&mut s[1], &prev, &z);
        }

        ntt(&mut s[0]);
        let copy = s[0];
        pointwise_montgomery(&mut s[0], &copy, &x1);
        invntt_tomont(&mut s[0]);

        if !chknorm(&s[1], GAMMA1) || !chknorm(&s[2], GAMMA1) {
            return Err(LactError::InvalidProof);
        }

        for (j, r) in self.r.iter().enumerate() {
            s[D + j] = *r;
        }
        for p in s.iter_mut() {
            ntt(p);
        }
        // The reference subtracts in the NTT domain and inverts once.
        let mut t2 = matmul_ntt(ctx, &s);

        let mut tmp = self.u.clone();
        for p in tmp.iter_mut() {
            roundup_poly(p, U_ERROR);
            ntt(p);
            let copy = *p;
            pointwise_montgomery(p, &copy, &x1);
            invntt_tomont(p);
        }
        let mut t1r = self.t1.clone();
        for p in t1r.iter_mut() {
            roundup_poly(p, T1_ERROR);
        }
        for i in 0..RANK {
            let prev = tmp[i];
            add_poly(&mut tmp[i], &prev, &t1r[i]);
            for c in tmp[i].iter_mut() {
                *c = reduce64(*c);
            }
            ntt(&mut tmp[i]);
            let copy = tmp[i];
            pointwise_montgomery(&mut tmp[i], &copy, &x2);
            let prev = t2[i];
            sub_poly(&mut t2[i], &prev, &tmp[i]);
        }
        for p in t2.iter_mut() {
            invntt_tomont(p);
            for c in p.iter_mut() {
                *c = reduce64(*c);
            }
            for c in p.iter_mut() {
                *c = highbits(*c, T2_ERROR);
            }
        }
        for i in 0..RANK {
            makeup(&mut t2[i], &self.t2_hints[i]);
        }

        let t2_bytes = pack_vec(&t2, T2_BOUND_BYTE)?;
        let want2 = shake256(&[u_bytes, t1_bytes, t2_bytes].concat(), SEED_LEN);
        if want2 != self.x2 {
            return Err(LactError::InvalidProof);
        }
        Ok(())
    }
}

/// Hashes bytes into a 48-byte challenge seed.
///
/// # Postconditions
/// - Returns the `shake256` digest, ready for [`poly_challenge`].
fn shake_seed(input: &[u8]) -> [u8; SEED_LEN] {
    let d = shake256(input, SEED_LEN);
    let mut s = [0u8; SEED_LEN];
    s.copy_from_slice(&d);
    s
}

/// Packs a slice of polynomials at one width.
///
/// # Postconditions
/// - Returns exactly `polys.len() * packed_len(bound)` bytes.
fn pack_vec(polys: &[Poly], bound: usize) -> Result<Vec<u8>, LactError> {
    let w = packed_len(bound);
    let mut out = vec![0u8; w * polys.len()];
    for (i, p) in polys.iter().enumerate() {
        pack_poly(&mut out[i * w..(i + 1) * w], p, bound)?;
    }
    Ok(out)
}

/// Unpacks one polynomial into an existing buffer.
///
/// # Postconditions
/// - On `Ok`, `p` holds the decoded coefficients.
fn unpack_into(p: &mut Poly, bytes: &[u8], bound: usize) -> Result<(), LactError> {
    crate::core::lact::pack::unpack_poly(p, bytes, bound)
}

/// Multiplication by `value * X^i` with the reference's index wraparound.
///
/// The carry polynomials are rotated by `N - (j * carries + l) + j`, which is
/// exactly `N` whenever `l == 0` and `carries == 1`. In C that index makes the
/// first loop run zero times and the second write `tmp[j] = -(value * a[j])`,
/// i.e. a plain negation with no rotation.
///
/// # Preconditions
/// - `i <= N`.
///
/// # Postconditions
/// - Matches the reference for every index it can produce.
fn easy_mul_wrapped(c: &mut Poly, a: &Poly, i: usize, value: i64) {
    if i >= N {
        easy_mul(c, a, 0, -value);
    } else {
        easy_mul(c, a, i, value);
    }
}

/// Computes `sum_j sum_l z[j*carries+l] * X^(N - (j*carries+l) + j) * -(2^l)`,
/// the reference's `set_z_hat_p`.
///
/// # Postconditions
/// - Returns the centred-reduced polynomial the verifier folds into `s[0]`.
fn z_hat_p(z_hat: &mut Poly, z: &[Poly], carries: usize) {
    let mut acc = [0i64; N];
    for j in 0..L {
        for l in 0..carries {
            if j + 1 < L {
                let idx = N - ((j + 1) * carries + l) + (j + 1) - 1;
                let mut tmp = [0i64; N];
                easy_mul_wrapped(&mut tmp, &z[(j + 1) * carries + l], idx, -(1i64 << l));
                let prev = acc;
                sub_poly(&mut acc, &prev, &tmp);
                let prev = acc;
                sub_poly(&mut acc, &prev, &tmp);
            }
            let idx = N - (j * carries + l) + j;
            let mut tmp = [0i64; N];
            easy_mul_wrapped(&mut tmp, &z[j * carries + l], idx, -(1i64 << l));
            let prev = acc;
            add_poly(&mut acc, &prev, &tmp);
        }
    }
    reduce_exact(&mut acc);
    *z_hat = acc;
}

/// Computes `sum_{i=1}^{L-1} sum_l z_i (z_i - x2 rot(1, i))`, the reference's
/// `set_z_hat`.
///
/// # Preconditions
/// - `z_ntt` is `l`-major: entry `l * L + i` is `ntt(z[i * carries + l])`.
///
/// # Postconditions
/// - Returns the centred-reduced aggregate.
fn z_hat(z_hat: &mut Poly, z: &[Poly], z_ntt: &[Poly], x2: &Poly, carries: usize) {
    let mut acc = [0i64; N];
    for i in 1..L {
        for l in 0..carries {
            let mut rot = [0i64; N];
            easy_mul_wrapped(&mut rot, x2, i * carries + l, 1);
            let mut diff = [0i64; N];
            sub_poly(&mut diff, &z[i * carries + l], &rot);
            ntt(&mut diff);
            let copy = diff;
            pointwise_montgomery(&mut diff, &copy, &z_ntt[l * L + i]);
            let prev = acc;
            add_poly(&mut acc, &prev, &diff);
        }
    }
    invntt_tomont(&mut acc);
    reduce_exact(&mut acc);
    *z_hat = acc;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A packed header produced by the pinned C reference (2-in/2-out).
    static ORACLE_HEADER: &[u8] = include_bytes!("testdata/oracle_header.bin");

    /// The reference's header decodes and verifies.
    #[test]
    fn verifies_the_oracle_header() {
        let ctx = LactContext::lab();
        assert_eq!(ORACLE_HEADER.len(), Header::packed_len(2, 2));
        let h = Header::from_bytes(ORACLE_HEADER, 2, 2).expect("decode");
        h.verify(&ctx).expect("oracle header must verify");
    }

    /// Encoding is byte-identical to the reference's packer.
    #[test]
    fn round_trip_is_byte_identical() {
        let h = Header::from_bytes(ORACLE_HEADER, 2, 2).expect("decode");
        assert_eq!(h.to_bytes().expect("encode"), ORACLE_HEADER);
    }

    /// Corrupting any field breaks verification.
    #[test]
    fn corrupted_fields_are_rejected() {
        let ctx = LactContext::lab();
        let base = Header::from_bytes(ORACLE_HEADER, 2, 2).expect("decode");
        base.verify(&ctx).expect("baseline");

        let x2_at = SEED_LEN;
        let pk_at = 2 * SEED_LEN;
        let sig_at = pk_at + packed_len(PK_BOUND_BYTE) * RANK;
        let u_at = sig_at + sig_row_bytes(4) * (M - D);
        let t1_at = u_at + packed_len(U_BOUND_BYTE) * RANK;
        let z0_at = t1_at + packed_len(T1_BOUND_BYTE) * RANK;
        let z1_at = z0_at + L * packed_len(carry_bits(2) as usize + 1) * carry_range(2);
        let r_at = z1_at + L * packed_len(carry_bits(2) as usize + 1) * carry_range(2);

        // Byte 0 of a packed block is the sign plane, and the sign of a zero
        // coefficient is not observable, so the carry rows are corrupted in the
        // magnitude plane instead.
        for (at, what) in [
            (0usize, "x0"),
            (x2_at, "x2"),
            (pk_at, "pk"),
            (sig_at, "sigma"),
            (u_at, "u"),
            (t1_at, "t1"),
            (z0_at + 1, "z0"),
            (z1_at + 1, "z1"),
            (r_at, "R"),
        ] {
            let mut bytes = ORACLE_HEADER.to_vec();
            bytes[at] ^= 0x01;
            match Header::from_bytes(&bytes, 2, 2) {
                Err(_) => {}
                Ok(h) => assert!(
                    h.verify(&ctx).is_err(),
                    "flip in {what} at {at} was accepted"
                ),
            }
        }
    }

    /// A wrong plaintext total is refused rather than silently re-pathed.
    #[test]
    fn wrong_fee_is_rejected() {
        let ctx = LactContext::lab();
        let h = Header::from_bytes(ORACLE_HEADER, 2, 2).expect("decode");
        let v_at = ORACLE_HEADER.len() - 2 * packed_len(HINT_BOUND_BYTE) * RANK - 16;

        for delta in [1u64, 1_000_000] {
            let mut bytes = ORACLE_HEADER.to_vec();
            let mut v = [0u8; 16];
            v.copy_from_slice(&bytes[v_at..v_at + 16]);
            v[..8].copy_from_slice(&delta.to_le_bytes());
            bytes[v_at..v_at + 16].copy_from_slice(&v);
            let tampered = Header::from_bytes(&bytes, 2, 2).expect("decode");
            assert_eq!(tampered.verify(&ctx), Err(LactError::Unsupported));
        }
    }

    /// A header claiming a different shape is refused before allocation.
    #[test]
    fn wrong_shape_is_rejected() {
        assert_eq!(Header::from_bytes(ORACLE_HEADER, 2, 1).err(), Some(LactError::Length));
        assert_eq!(Header::from_bytes(&ORACLE_HEADER[..100], 2, 2).err(), Some(LactError::Length));
        assert_eq!(Header::from_bytes(ORACLE_HEADER, 0, 2).err(), Some(LactError::Count));
        assert_eq!(Header::from_bytes(ORACLE_HEADER, 3, 2).err(), Some(LactError::Count));
    }

    /// Packed sizes match the reference's arithmetic.
    #[test]
    fn packed_sizes_match_the_reference() {
        assert_eq!(Header::packed_len(2, 2), 58_864);
        assert_eq!(carry_range(2), 1);
        assert_eq!(carry_range(4), 2);
        assert_eq!(carry_bits(2), 9);
        assert_eq!(carry_bits(4), 10);
        assert_eq!(sig_row_bytes(4), 608);
    }

    /// Median `Header::verify` timing on this host, printed for the docs.
    #[test]
    fn timing_report() {
        use std::time::Instant;
        let ctx = LactContext::lab();
        let h = Header::from_bytes(ORACLE_HEADER, 2, 2).expect("decode");
        let reps = 10;
        let mut ms = Vec::with_capacity(reps);
        for _ in 0..reps {
            let start = Instant::now();
            h.verify(&ctx).expect("verify");
            ms.push(start.elapsed().as_secs_f64() * 1e3);
        }
        ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "core::lact {reps} reps: header verify median {:.2} ms (min {:.2}, max {:.2})",
            ms[reps / 2],
            ms[0],
            ms[reps - 1]
        );
    }
}
