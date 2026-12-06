//! LACT+ transaction header: canonical encoding and the verifier.
//!
//! Exists because the coin proves only that a single amount is in range; a
//! transaction also has to show that its inputs and outputs balance, that every
//! carry is non-negative, and that the author knows the openings. The reference
//! does that in `lactx_header.c` with two challenges: `x0` signs `(pk, y)`, and
//! `x2` binds `(u, t1, t2)` for the carry proof.
//!
//! This module implements both halves for the balanced path and the minted
//! path: [`Header::create`] / [`Header::create_minted`] emit a witness, and
//! [`Header::verify`] recomputes both challenges from stored bytes alone.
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
    add_poly, chknorm, easy_mul, hints, highbits, invntt, invntt_tomont, makeup, ntt,
    pointwise_montgomery, reduce64, reduce_exact, roundup_poly, sub_poly, Poly,
};
use crate::core::lact::pack::{pack_poly, packed_len};
use crate::core::lact::params::{
    ALPHA_BITS, BETA, D, GAMMA1, HINT_BOUND_BYTE, L, M, MASK_ROW1_BYTES, MASK_ROW2_BYTES,
    MASK_ROW_BYTES, MAX_REJECTION_ITERS, N, RANK, R_BOUND_BYTE, SEED_LEN, T1_BOUND_BYTE, T1_ERROR,
    T2_ERROR, TAU, TAU1, TAU1_BITS, TAU2, TAU2_BITS, TAU3, TAU_BITS, U_BOUND_BYTE, U_ERROR,
};
use crate::core::lact::shake::{poly_challenge, shake256};
use crate::core::lact::{LactError, RngCore};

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
#[derive(Clone)]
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
    /// Mirrors `lactx_header_verify`, including its dispatch: any non-zero
    /// `v_in`/`v_out` routes to the minted verifier, which checks a different
    /// statement (the amounts are public, so there is no balance proof).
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
            return self.verify_minted(ctx);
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

    /// Verifies a minted header, mirroring `lactx_minted_header_verify`.
    ///
    /// The statement is much smaller than the plain one: the amounts are in the
    /// clear, so the verifier checks the one-time signature over `(pk, y)` and
    /// re-derives `u` from the two plaintext amounts. There is no carry proof,
    /// no `t1`/`t2` and no opening to check; `sigma` is the only witness.
    ///
    /// # Postconditions
    /// - `Ok(())` only if `sigma` is in range, `x0` recomputes, and `u` equals
    ///   the commitment to `(v_out, v_in - v_out)`.
    /// - `Err(InvalidProof)` when `v_out > v_in`: the reference reaches the same
    ///   verdict through unsigned underflow, and rejects on the `u` mismatch.
    fn verify_minted(&self, ctx: &LactContext) -> Result<(), LactError> {
        if self.v_out > self.v_in {
            return Err(LactError::InvalidProof);
        }

        for sigma in &self.sigma {
            if !chknorm(sigma, self.out_len as i64 * TAU3) {
                return Err(LactError::InvalidProof);
            }
        }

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
            for c in p.iter_mut() {
                *c = reduce64(*c);
            }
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

        let pk_bytes = pack_vec(&self.pk, PK_BOUND_BYTE).map_err(|_| LactError::InvalidProof)?;
        let y_bytes = pack_vec(&y, Y_BOUND_BYTE).map_err(|_| LactError::InvalidProof)?;
        let want0 = shake256(&[pk_bytes, y_bytes].concat(), SEED_LEN);
        if want0 != self.x0 {
            return Err(LactError::InvalidProof);
        }

        // Open `u` from the two public amounts. `v_in - v_out` is the minted
        // change, so a wrong `v_in`/`v_out` pair commits to different carries.
        let mut c1 = [0i64; N];
        set_carries(&mut c1, &[self.v_out, self.v_in - self.v_out]);
        let mut s = [[0i64; N]; M];
        for j in 0..L {
            s[0][j] = c1[j] - 2 * c1[j + 1];
        }
        ntt(&mut s[0]);
        let mut u = matmul_ntt(ctx, &s);
        for p in u.iter_mut() {
            invntt_tomont(p);
            for c in p.iter_mut() {
                *c = reduce64(*c);
            }
            for c in p.iter_mut() {
                *c = highbits(*c, U_ERROR);
            }
        }
        if u != self.u {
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
pub(crate) fn pack_vec(polys: &[Poly], bound: usize) -> Result<Vec<u8>, LactError> {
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

    /// Minted headers produced by the pinned C reference: a partial mint and a
    /// full one, so both ratios of the two public amounts are covered.
    static ORACLE_MINTED: &[u8] = include_bytes!("testdata/oracle_minted.bin");
    static ORACLE_MINTED_FULL: &[u8] = include_bytes!("testdata/oracle_minted_full.bin");

    /// The reference's minted headers decode, verify and re-encode.
    #[test]
    fn verifies_the_minted_oracle_headers() {
        let ctx = LactContext::lab();
        for bytes in [ORACLE_MINTED, ORACLE_MINTED_FULL] {
            assert_eq!(bytes.len(), Header::packed_len(1, 2));
            let h = Header::from_bytes(bytes, 1, 2).expect("decode");
            assert!(h.v_in != 0 && h.v_out != 0, "a minted header carries both totals");
            h.verify(&ctx).expect("reference minted header must verify");
            assert_eq!(h.to_bytes().expect("encode"), bytes);
        }
    }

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

    /// A non-zero plaintext total routes to the minted verifier, which refuses
    /// a header whose `u` does not open to the claimed amounts.
    #[test]
    fn wrong_fee_is_rejected() {
        let ctx = LactContext::lab();
        let v_at = ORACLE_HEADER.len() - 2 * packed_len(HINT_BOUND_BYTE) * RANK - 16;

        for delta in [1u64, 1_000_000] {
            let mut bytes = ORACLE_HEADER.to_vec();
            let mut v = [0u8; 16];
            v.copy_from_slice(&bytes[v_at..v_at + 16]);
            v[..8].copy_from_slice(&delta.to_le_bytes());
            bytes[v_at..v_at + 16].copy_from_slice(&v);
            let tampered = Header::from_bytes(&bytes, 2, 2).expect("decode");
            assert_eq!(tampered.verify(&ctx), Err(LactError::InvalidProof));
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

    /// SplitMix64 for reproducible proof creation in tests.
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

    /// A header this engine creates verifies, round-trips and is accepted by the
    /// reference (the last part is checked out of tree by `oracle-header-check`).
    #[test]
    fn creates_a_one_in_one_out_header() {
        use crate::core::lact::coin::Coin;

        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 0xC0FFEE };
        let (cin, oin) = Coin::create(&ctx, 500_000, &mut rng).expect("input coin");
        let (cout, oout) = Coin::create(&ctx, 500_000, &mut rng).expect("output coin");

        let ins = [CoinRef { u: &cin.u, value: oin.value, mask: &oin.mask }];
        let outs = [CoinRef { u: &cout.u, value: oout.value, mask: &oout.mask }];
        let h = Header::create(&ctx, &ins, &outs, &mut rng).expect("create");

        h.verify(&ctx).expect("created header must verify");
        let bytes = h.to_bytes().expect("encode");
        assert_eq!(bytes.len(), Header::packed_len(1, 1));
        let back = Header::from_bytes(&bytes, 1, 1).expect("decode");
        assert_eq!(back.to_bytes().expect("re-encode"), bytes);
        back.verify(&ctx).expect("round-tripped header must verify");
    }

    /// Builds a header for one shape and checks it end to end.
    fn round_trip_shape(values_in: &[u64], values_out: &[u64], seed: u64) {
        use crate::core::lact::coin::Coin;
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: seed };
        let mut c_in = Vec::new();
        let mut o_in = Vec::new();
        for v in values_in {
            let (c, o) = Coin::create(&ctx, *v, &mut rng).expect("input coin");
            c_in.push(c);
            o_in.push(o);
        }
        let mut c_out = Vec::new();
        let mut o_out = Vec::new();
        for v in values_out {
            let (c, o) = Coin::create(&ctx, *v, &mut rng).expect("output coin");
            c_out.push(c);
            o_out.push(o);
        }
        let ins: Vec<CoinRef<'_>> = c_in
            .iter()
            .zip(o_in.iter())
            .map(|(c, o)| CoinRef { u: &c.u, value: o.value, mask: &o.mask })
            .collect();
        let outs: Vec<CoinRef<'_>> = c_out
            .iter()
            .zip(o_out.iter())
            .map(|(c, o)| CoinRef { u: &c.u, value: o.value, mask: &o.mask })
            .collect();

        let h = Header::create(&ctx, &ins, &outs, &mut rng).expect("create");
        h.verify(&ctx).expect("created header must verify");
        let bytes = h.to_bytes().expect("encode");
        assert_eq!(bytes.len(), Header::packed_len(ins.len(), outs.len()));
        let back = Header::from_bytes(&bytes, ins.len(), outs.len()).expect("decode");
        assert_eq!(back.to_bytes().expect("re-encode"), bytes);
        back.verify(&ctx).expect("round-tripped header must verify");
    }

    /// Two-in/two-out creation reconciles its own carry proof.
    #[test]
    fn creates_a_two_in_two_out_header() {
        // One diagnosed attempt first, so a failure names the stage it died in.
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 7 };
        let masks = CarryMasks::sample(2, 2, &mut rng);
        let mut trace = CarryTrace { stages: Vec::new() };
        let one = carry_proof(
            &ctx,
            &[600_000, 400_000],
            &[700_000, 300_000],
            &masks,
            Some(&mut trace),
        )
        .expect("carry proof");
        if one.is_none() {
            panic!("carry proof rejected:\n{}", diagnose(&trace));
        }

        round_trip_shape(&[600_000, 400_000], &[700_000, 300_000], 7);
        round_trip_shape(&[1, 999_999], &[500_000, 500_000], 11);
        // Dense amounts: the carry digit is 1 nearly everywhere.
        round_trip_shape(
            &[0x0F0F_0F0F_0F0F_0F0F, 0xF0F0_F0F0_F0F0_F0F0],
            &[0xFFFF_FFFF_FFFF_FFFE, 1],
            13,
        );
    }

    /// The unbalanced shapes exercise one carry side only.
    #[test]
    fn creates_mixed_shape_headers() {
        round_trip_shape(&[600_000, 400_000], &[1_000_000], 21);
        round_trip_shape(&[1_000_000], &[600_000, 400_000], 22);
    }

    /// A minted header pays a public amount into one confidential output.
    #[test]
    fn creates_a_minted_header() {
        use crate::core::lact::coin::Coin;
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 31 };
        let (coin, opening) = Coin::create(&ctx, 250_000, &mut rng).expect("output coin");
        let out = CoinRef { u: &coin.u, value: opening.value, mask: &opening.mask };
        let coinbase = 1_000_000u64;

        let h = Header::create_minted(&ctx, coinbase, &out, &mut rng).expect("create");
        assert_eq!(h.v_in, coinbase);
        assert_eq!(h.v_out, 250_000);
        assert_eq!((h.in_len, h.out_len), (1, 2));
        h.verify(&ctx).expect("minted header must verify");

        let bytes = h.to_bytes().expect("encode");
        assert_eq!(bytes.len(), Header::packed_len(1, 2));
        let back = Header::from_bytes(&bytes, 1, 2).expect("decode");
        assert_eq!(back.to_bytes().expect("re-encode"), bytes);
        back.verify(&ctx).expect("round-tripped minted header must verify");
    }

    /// Every minted amount is committed through the carry vector.
    #[test]
    fn minted_wrong_amounts_are_rejected() {
        use crate::core::lact::coin::Coin;
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 37 };
        let (coin, opening) = Coin::create(&ctx, 250_000, &mut rng).expect("output coin");
        let out = CoinRef { u: &coin.u, value: opening.value, mask: &opening.mask };
        let base = Header::create_minted(&ctx, 1_000_000, &out, &mut rng).expect("create");

        let v_at = Header::packed_len(1, 2) - 2 * packed_len(HINT_BOUND_BYTE) * RANK - 16;
        let bytes = base.to_bytes().expect("encode");
        for (d_in, d_out) in [(16u64, 0u64), (0, 1), (16, 1), (1_000_000, 0)] {
            let mut b = bytes.clone();
            let mut v = [0u8; 16];
            v.copy_from_slice(&b[v_at..v_at + 16]);
            let v_in = base.v_in + d_in;
            let v_out = base.v_out + d_out;
            v[..8].copy_from_slice(&v_in.to_le_bytes());
            v[8..].copy_from_slice(&v_out.to_le_bytes());
            b[v_at..v_at + 16].copy_from_slice(&v);
            let h = Header::from_bytes(&b, 1, 2).expect("decode");
            assert_eq!(
                h.verify(&ctx),
                Err(LactError::InvalidProof),
                "v_in {v_in} v_out {v_out} was accepted"
            );
        }

        // Fewer outputs than inputs is a mint, more is inflation.
        let mut b = bytes.clone();
        let mut v = [0u8; 16];
        v.copy_from_slice(&b[v_at..v_at + 16]);
        v[8..].copy_from_slice(&1_000_001u64.to_le_bytes());
        b[v_at..v_at + 16].copy_from_slice(&v);
        assert_eq!(
            Header::from_bytes(&b, 1, 2).expect("decode").verify(&ctx),
            Err(LactError::InvalidProof)
        );
    }

    /// Finding F-LACT-4: the minted header commits to the carry *excess*, not
    /// to the plaintext totals, so small shifts are invisible to `verify`.
    ///
    /// `c_hat_p[j] = c[j] - 2c[j+1] = -(count_bit_j - bit_j(total))`, which for
    /// `[250_000, 750_000]` is zero in the low sixteen digits: raising `v_in` by
    /// 1..=15 leaves `u` — and therefore `x0` — untouched and this engine
    /// accepts the header, exactly as the reference does. What closes the hole
    /// in the reference is not the header but the transaction layer: the minted
    /// change coin is a *public* coin whose commitment is `H(binary(coinbase -
    /// v_out))`, and the `pk` consistency check across the coins fails once the
    /// claimed total moves. A consensus integration must therefore check `pk`
    /// against the coins; `Header::verify` alone is not an amount check for
    /// minted headers, and this test pins that limitation rather than hiding it.
    #[test]
    fn minted_header_does_not_bind_the_exact_total() {
        use crate::core::lact::coin::Coin;
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 43 };
        let (coin, opening) = Coin::create(&ctx, 250_000, &mut rng).expect("output coin");
        let out = CoinRef { u: &coin.u, value: opening.value, mask: &opening.mask };
        let base = Header::create_minted(&ctx, 1_000_000, &out, &mut rng).expect("create");
        let bytes = base.to_bytes().expect("encode");
        let v_at = Header::packed_len(1, 2) - 2 * packed_len(HINT_BOUND_BYTE) * RANK - 16;

        let mut invisible = 0;
        for d in 1..=15u64 {
            let mut b = bytes.clone();
            let mut v = [0u8; 16];
            v.copy_from_slice(&b[v_at..v_at + 16]);
            v[..8].copy_from_slice(&(base.v_in + d).to_le_bytes());
            b[v_at..v_at + 16].copy_from_slice(&v);
            let h = Header::from_bytes(&b, 1, 2).expect("decode");
            if h.verify(&ctx).is_ok() {
                invisible += 1;
            }
        }
        assert_eq!(
            invisible, 15,
            "the reference-level gap changed shape; re-derive the finding"
        );
    }

    /// A mint above the coinbase total never reaches the prover.
    #[test]
    fn minted_amount_above_coinbase_is_rejected() {
        use crate::core::lact::coin::Coin;
        let ctx = LactContext::lab();
        let mut rng = TestRng { state: 41 };
        let (coin, opening) = Coin::create(&ctx, 150, &mut rng).expect("output coin");
        let out = CoinRef { u: &coin.u, value: opening.value, mask: &opening.mask };
        assert_eq!(
            Header::create_minted(&ctx, 100, &out, &mut rng).err(),
            Some(LactError::Range)
        );
        assert_eq!(
            Header::create_minted(&ctx, 0, &out, &mut rng).err(),
            Some(LactError::Range)
        );
    }

    /// Reports how the recomputed `t2` differs from the committed one.
    fn diagnose(trace: &CarryTrace) -> String {
        let last = trace
            .stages
            .last()
            .map(|(n, _)| n.clone())
            .unwrap_or_default();
        let mut out = format!(
            "last stage {last} ({} stages dumped)\n",
            trace.stages.len()
        );
        let find = |name: &str| {
            trace
                .stages
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
        };
        for i in 0..RANK {
            if let (Some(a), Some(b)) = (find(&format!("t22[{i}]")), find(&format!("t2[{i}]"))) {
                let diffs: Vec<i64> = a.iter().zip(b.iter()).map(|(x, y)| x - y).collect();
                let over = diffs.iter().filter(|d| d.abs() > 1).count();
                let one = diffs.iter().filter(|d| d.abs() == 1).count();
                let max = diffs.iter().map(|d| d.abs()).max().unwrap();
                out += &format!(
                    "row {i}: ±1 {one}, >1 {over}, max {max}, first {:?}\n",
                    &diffs[..4]
                );
            }
        }
        out
    }

    /// Median timings on this host, printed for `docs/LACT_BENCHMARKS.md`.
    ///
    /// Not an assertion: the host swaps, so the number is a range, and a test
    /// that failed on a slow machine would be worthless. Run it with
    /// `cargo test --release --lib timing_report -- --nocapture`.
    #[test]
    fn timing_report() {
        use crate::core::lact::coin::Coin;
        use std::time::Instant;
        let ctx = LactContext::lab();
        let reps = 15;
        let median = |mut ms: Vec<f64>| {
            ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
            ms[reps / 2]
        };
        let mut rng = TestRng { state: 99 };

        // verify: the stored 2-in/2-out oracle header.
        let oracle = Header::from_bytes(ORACLE_HEADER, 2, 2).expect("decode");
        let mut ms = Vec::with_capacity(reps);
        for _ in 0..reps {
            let start = Instant::now();
            oracle.verify(&ctx).expect("verify");
            ms.push(start.elapsed().as_secs_f64() * 1e3);
        }
        println!("header verify (2-in/2-out, oracle): {:.2} ms", median(ms));

        // create: 1-in/1-out.
        let mut ms = Vec::with_capacity(reps);
        for _ in 0..reps {
            let (ci, oi) = Coin::create(&ctx, 500_000, &mut rng).expect("in");
            let (co, oo) = Coin::create(&ctx, 500_000, &mut rng).expect("out");
            let ins = [CoinRef { u: &ci.u, value: oi.value, mask: &oi.mask }];
            let outs = [CoinRef { u: &co.u, value: oo.value, mask: &oo.mask }];
            let start = Instant::now();
            Header::create(&ctx, &ins, &outs, &mut rng).expect("create");
            ms.push(start.elapsed().as_secs_f64() * 1e3);
        }
        println!("header create (1-in/1-out): {:.2} ms", median(ms));

        // create: 2-in/2-out, the carry proof.
        let mut ms = Vec::with_capacity(reps);
        for _ in 0..reps {
            let (a, oa) = Coin::create(&ctx, 600_000, &mut rng).expect("a");
            let (b, ob) = Coin::create(&ctx, 400_000, &mut rng).expect("b");
            let (c, oc) = Coin::create(&ctx, 700_000, &mut rng).expect("c");
            let (d, od) = Coin::create(&ctx, 300_000, &mut rng).expect("d");
            let ins = [
                CoinRef { u: &a.u, value: oa.value, mask: &oa.mask },
                CoinRef { u: &b.u, value: ob.value, mask: &ob.mask },
            ];
            let outs = [
                CoinRef { u: &c.u, value: oc.value, mask: &oc.mask },
                CoinRef { u: &d.u, value: od.value, mask: &od.mask },
            ];
            let start = Instant::now();
            Header::create(&ctx, &ins, &outs, &mut rng).expect("create");
            ms.push(start.elapsed().as_secs_f64() * 1e3);
        }
        println!("header create (2-in/2-out): {:.2} ms", median(ms));

        // create_minted: the coinbase path.
        let (coin, opening) = Coin::create(&ctx, 250_000, &mut rng).expect("out");
        let out = CoinRef { u: &coin.u, value: opening.value, mask: &opening.mask };
        let mut ms = Vec::with_capacity(reps);
        let mut minted = None;
        for _ in 0..reps {
            let start = Instant::now();
            let h = Header::create_minted(&ctx, 1_000_000, &out, &mut rng).expect("minted");
            ms.push(start.elapsed().as_secs_f64() * 1e3);
            minted = Some(h);
        }
        println!("header create_minted (1-in/2-out, public amounts): {:.2} ms", median(ms));

        let minted = minted.expect("minted header");
        let mut ms = Vec::with_capacity(reps);
        for _ in 0..reps {
            let start = Instant::now();
            minted.verify(&ctx).expect("minted verify");
            ms.push(start.elapsed().as_secs_f64() * 1e3);
        }
        println!("minted header verify: {:.2} ms", median(ms));
    }
}

/// A coin participating in a header: its commitment, its amount and its opening.
///
/// Exists so creation can both read `u` (for the balance commitment) and the
/// mask rows (for the signature), which the coin type keeps together.
pub struct CoinRef<'a> {
    /// Commitment rows, `RANK` polynomials.
    pub u: &'a [Poly],
    /// The amount this coin commits to.
    pub value: u64,
    /// The opening key, `(M - D)` packed `tau` rows.
    pub mask: &'a [[u8; MASK_ROW_BYTES]; M - D],
}

/// Carry vector of one side: `c[0] = 0`, `c[j+1] = (sum_i bit_j(v_i) + c[j]) / 2`.
///
/// Mirrors `set_carries`. The vector is the running sum of the coin amounts in
/// binary, so `c[j]` counts how many coins carry into bit `j`.
fn set_carries(c: &mut Poly, values: &[u64]) {
    *c = [0i64; N];
    for j in 0..L {
        let mut tmp = 0i64;
        for v in values {
            tmp += ((v >> j) & 1) as i64;
        }
        c[j + 1] = (tmp + c[j]) / 2;
    }
}

/// Samples one carry mask, mirroring `get_custom_value_mask`.
///
/// The reference clamps only the `b == 0` branch, exactly as it does for value
/// masks; the same F-LACT-2 reasoning applies, so both branches are clamped to
/// `2^bits - 2` here to keep the response inside `alpha - 1`.
fn carry_mask(row: &[u8], bits: u32) -> Poly {
    let p = crate::core::lact::coin::decode_mask(row, bits);
    // The response adds a `+/-1` challenge term wherever the carry bit is set,
    // so the mask needs two units of headroom below `alpha - 1`, not one.
    let bound = (1i64 << bits) - 3;
    let mut out = p;
    for c in out.iter_mut() {
        *c = (*c).clamp(-bound, bound);
    }
    out
}

/// `sum_j sum_l d[l][j] * X^(j*carries + l) * (2*bit - 1)`, the reference's
/// `set_carries_hat`.
fn carries_hat(c: &Poly, d: &[Vec<Poly>], carries: usize) -> Poly {
    let mut acc = [0i64; N];
    for j in 1..L {
        for l in 0..carries {
            let bit = ((c[j] >> l) & 1) as i64;
            let mut z = [0i64; N];
            easy_mul_wrapped(&mut z, &d[l][j], j * carries + l, 2 * bit - 1);
            let prev = acc;
            add_poly(&mut acc, &prev, &z);
        }
    }
    for x in acc.iter_mut() {
        *x = reduce64(*x);
    }
    acc
}

/// `sum_j sum_l d[l][j]^2` in the NTT domain, the reference's `set_d_hat`.
fn d_hat(d_ntt: &[Vec<Poly>], carries: usize) -> Poly {
    let mut acc = [0i64; N];
    for j in 1..L {
        for l in 0..carries {
            let mut z = [0i64; N];
            pointwise_montgomery(&mut z, &d_ntt[l][j], &d_ntt[l][j]);
            let prev = acc;
            add_poly(&mut acc, &prev, &z);
        }
    }
    invntt_tomont(&mut acc);
    for x in acc.iter_mut() {
        *x = reduce64(*x);
    }
    acc
}

/// `sum_j sum_l (d[l][j] - 2 d[l][j+1]) * X^(N - (j*carries+l) + j) * -(2^l)`,
/// the reference's `set_d_hat_p`.
fn d_hat_p(d: &[Vec<Poly>], carries: usize) -> Poly {
    let mut acc = [0i64; N];
    for j in 0..L {
        for l in 0..carries {
            if j + 1 < L {
                let idx = N - ((j + 1) * carries + l) + (j + 1) - 1;
                let mut tmp = [0i64; N];
                easy_mul_wrapped(&mut tmp, &d[l][j + 1], idx, -(1i64 << l));
                let prev = acc;
                sub_poly(&mut acc, &prev, &tmp);
                let prev = acc;
                sub_poly(&mut acc, &prev, &tmp);
            }
            let idx = N - (j * carries + l) + j;
            let mut tmp = [0i64; N];
            easy_mul_wrapped(&mut tmp, &d[l][j], idx, -(1i64 << l));
            let prev = acc;
            add_poly(&mut acc, &prev, &tmp);
        }
    }
    acc
}

// ------------------------------------------------------- carry-proof material

/// Bytes in one carry-mask row for a side whose carries are `bits` wide.
///
/// # Postconditions
/// - Returns `(N / 8) * (bits + 1)`, the reference's `a_BYTES` at `bits` bits.
fn carry_row_bytes(bits: u32) -> usize {
    (N / 8) * (bits as usize + 1)
}

/// Pre-sampled blinding material for the carry proof.
///
/// Exists so the carry half of a header can be re-created from a stored
/// transcript. Two callers need that: a wallet replaying a proof after a crash
/// (the rejection loop is otherwise irreproducible), and the differential
/// harness in `experiments/lact-lab`, which has to drive the C reference and
/// this engine from one set of mask bytes — two provers that sample
/// independently never meet, so a stage diff between them would say nothing.
///
/// Row layouts match the sampler's: `d*[l][j]` is carry digit `l` at bit
/// position `j`, and `d*[l][0]` / `d*[l][L]` are structurally zero because the
/// carry vector starts and ends at zero.
pub(crate) struct CarryMasks {
    /// Input carry masks: `carry_range(in_len)` digits by `L + 1` positions.
    d0: Vec<Vec<Poly>>,
    /// Output carry masks, same shape for `out_len`.
    d1: Vec<Vec<Poly>>,
    /// `tau` rows committed to in `u` (`M - D`).
    r: Vec<Poly>,
    /// `tau1` rows committed to in `t1` (`M - D`).
    r1: Vec<Poly>,
    /// `tau2` rows committed to in `t2` (`M - D`).
    r2: Vec<Poly>,
}

impl CarryMasks {
    /// Samples fresh blinding material for a header of the given shape.
    ///
    /// # Postconditions
    /// - Every row is independently random; the carry rows carry the F-LACT-2
    ///   clamp from [`carry_mask`], the `tau` rows do not need one.
    fn sample(in_len: usize, out_len: usize, rng: &mut impl RngCore) -> CarryMasks {
        let mut d0 = vec![vec![[0i64; N]; L + 1]; carry_range(in_len)];
        let mut d1 = vec![vec![[0i64; N]; L + 1]; carry_range(out_len)];
        for (carries, bits, d) in [
            (carry_range(in_len), carry_bits(in_len), &mut d0),
            (carry_range(out_len), carry_bits(out_len), &mut d1),
        ] {
            for l in 0..carries {
                for j in 0..L {
                    let mut row = vec![0u8; carry_row_bytes(bits)];
                    rng.fill_bytes(&mut row);
                    d[l][j] = carry_mask(&row, bits);
                }
            }
        }

        let mut r = vec![[0i64; N]; M - D];
        let mut r1 = vec![[0i64; N]; M - D];
        let mut r2 = vec![[0i64; N]; M - D];
        for j in 0..(M - D) {
            let mut row = [0u8; MASK_ROW_BYTES];
            rng.fill_bytes(&mut row);
            r[j] = crate::core::lact::coin::decode_mask(&row, TAU_BITS);

            let mut row1 = [0u8; MASK_ROW1_BYTES];
            rng.fill_bytes(&mut row1);
            r1[j] = crate::core::lact::coin::decode_mask(&row1, TAU1_BITS);

            let mut row2 = vec![0u8; MASK_ROW2_BYTES];
            rng.fill_bytes(&mut row2);
            r2[j] = crate::core::lact::coin::decode_mask(&row2, TAU2_BITS);
        }
        CarryMasks { d0, d1, r, r1, r2 }
    }
}

/// Collects the carry prover's stage values, for differential comparison.
///
/// Exists because a verdict says nothing about *where* two provers diverge: the
/// first differing stage names the algebra. Only the prover's own intermediates
/// are dumped — no verifier state — so the harness cannot launder a bug by
/// comparing a stage that both sides recompute from stored bytes.
pub(crate) struct CarryTrace {
    /// Labelled 256-coefficient blocks, in dump order.
    pub(crate) stages: Vec<(String, Vec<i64>)>,
}

impl CarryTrace {
    /// Appends one polynomial under `name`.
    fn dump(&mut self, name: &str, p: &Poly) {
        self.stages.push((name.to_string(), p.to_vec()));
    }

    /// Appends every row of `ps` under `name[i]`.
    fn dump_rows(&mut self, name: &str, ps: &[Poly]) {
        for (i, p) in ps.iter().enumerate() {
            self.stages.push((format!("{name}[{i}]"), p.to_vec()));
        }
    }
}

/// The carry/range half of a header, with no reference to which coins hold the
/// amounts.
///
/// Exists because the reference splits the same way: `lactx_header_carry` owns
/// the digits, `u`, `t1`, `t2` and the `z`/`R` reconciliation, while the
/// balance signature over the openings is a separate pass. Keeping the halves
/// apart is what made the minted path expressible at all — it reuses the
/// commitment machinery but signs a different statement.
pub(crate) struct CarryProof {
    pub(crate) u: Vec<Poly>,
    pub(crate) t1: Vec<Poly>,
    /// The committed `t2` (high bits, before hints).
    pub(crate) t2: Vec<Poly>,
    pub(crate) x2: [u8; SEED_LEN],
    pub(crate) z0: Vec<Poly>,
    pub(crate) z1: Vec<Poly>,
    pub(crate) r: Vec<Poly>,
    pub(crate) t2_hints: Vec<Poly>,
    /// `u`'s blinding rows, in the NTT domain: the balance signature adds
    /// `invntt` of them to `sigma`, and `invntt` of the normal-domain mask is a
    /// different polynomial.
    pub(crate) u_masks: Vec<Poly>,
}

/// Proves that the input and output amounts are non-negative digit by digit.
///
/// Mirrors `lactx_header_carry` with the reference's samplers replaced by
/// [`CarryMasks`], so the algebra is identical and only the randomness source
/// differs. Origami's `delta` is omitted: the reference never packs it and
/// never verifies it.
///
/// # Preconditions
/// - `v_in` and `v_out` are one or two amounts each; both sides are non-empty.
/// - `masks` was sampled or decoded for exactly these lengths.
///
/// # Postconditions
/// - `Ok(Some(_))` iff every norm bound held and the `t2` hints reconciled.
/// - `Ok(None)` where the reference would jump back to its rejection point.
fn carry_proof(
    ctx: &LactContext,
    v_in: &[u64],
    v_out: &[u64],
    masks: &CarryMasks,
    trace: Option<&mut CarryTrace>,
) -> Result<Option<CarryProof>, LactError> {
    let mut trace = trace;
    let in_len = v_in.len();
    let out_len = v_out.len();
    let in_carries = carry_range(in_len);
    let out_carries = carry_range(out_len);
    let in_alpha = 1i64 << carry_bits(in_len);
    let out_alpha = 1i64 << carry_bits(out_len);

    // --- carry vectors and their commitments ---------------------------
    let mut c0 = [0i64; N];
    let mut c1 = [0i64; N];
    if in_len >= 2 {
        set_carries(&mut c0, v_in);
    }
    if out_len >= 2 {
        set_carries(&mut c1, v_out);
    }

    let mut c0_hat = [0i64; N];
    let mut c1_hat = [0i64; N];
    let mut c0_hat_p = [0i64; N];
    let mut c1_hat_p = [0i64; N];
    let mut d0_hat = [0i64; N];
    let mut d1_hat = [0i64; N];
    let mut d0_hat_p = [0i64; N];
    let mut d1_hat_p = [0i64; N];

    if in_len >= 2 {
        for j in 0..L {
            c0_hat_p[j] = c0[j] - 2 * c0[j + 1];
        }
        c0_hat = carries_hat(&c0, &masks.d0, in_carries);
        let mut d0_ntt = masks.d0.clone();
        for l in 0..in_carries {
            for j in 1..L {
                ntt(&mut d0_ntt[l][j]);
            }
        }
        d0_hat = d_hat(&d0_ntt, in_carries);
        d0_hat_p = d_hat_p(&masks.d0, in_carries);
    }
    if out_len >= 2 {
        for j in 0..L {
            c1_hat_p[j] = c1[j] - 2 * c1[j + 1];
        }
        c1_hat = carries_hat(&c1, &masks.d1, out_carries);
        let mut d1_ntt = masks.d1.clone();
        for l in 0..out_carries {
            for j in 1..L {
                ntt(&mut d1_ntt[l][j]);
            }
        }
        d1_hat = d_hat(&d1_ntt, out_carries);
        d1_hat_p = d_hat_p(&masks.d1, out_carries);
    }

    if let Some(t) = trace.as_deref_mut() {
        t.dump("c0", &c0);
        t.dump("c0_hat_p", &c0_hat_p);
        t.dump("c0_hat", &c0_hat);
        t.dump("d0_hat", &d0_hat);
        t.dump("d0_hat_p", &d0_hat_p);
        t.dump("c1", &c1);
        t.dump("c1_hat_p", &c1_hat_p);
        t.dump("c1_hat", &c1_hat);
        t.dump("d1_hat", &d1_hat);
        t.dump("d1_hat_p", &d1_hat_p);
    }

    // --- commitments u and t1 ------------------------------------------
    let mut u = vec![[0i64; N]; RANK];
    let mut t1 = vec![[0i64; N]; RANK];
    let mut s_u = [[0i64; N]; M];
    let mut s_t1 = [[0i64; N]; M];
    let mut s_t2 = [[0i64; N]; M];
    for j in 0..(M - D) {
        s_u[D + j] = masks.r[j];
        s_t1[D + j] = masks.r1[j];
        s_t2[D + j] = masks.r2[j];
    }
    if in_len >= 2 {
        let prev = s_u[0];
        sub_poly(&mut s_u[0], &prev, &c0_hat_p);
        let prev = s_t1[2];
        add_poly(&mut s_t1[2], &prev, &c0_hat);
        let prev = s_t2[0];
        sub_poly(&mut s_t2[0], &prev, &d0_hat_p);
        let prev = s_t2[2];
        add_poly(&mut s_t2[2], &prev, &d0_hat);
    }
    if out_len >= 2 {
        let prev = s_u[0];
        add_poly(&mut s_u[0], &prev, &c1_hat_p);
        let prev = s_t1[1];
        add_poly(&mut s_t1[1], &prev, &c1_hat);
        let prev = s_t2[0];
        add_poly(&mut s_t2[0], &prev, &d1_hat_p);
        let prev = s_t2[1];
        add_poly(&mut s_t2[1], &prev, &d1_hat);
    }

    let mut s_u_ntt = s_u;
    for p in s_u_ntt.iter_mut() {
        ntt(p);
    }
    u = matmul_ntt(ctx, &s_u_ntt);
    for p in u.iter_mut() {
        invntt_tomont(p);
        for c in p.iter_mut() {
            *c = reduce64(*c);
        }
        for c in p.iter_mut() {
            *c = highbits(*c, U_ERROR);
        }
    }
    let u_masks = s_u_ntt[D..M].to_vec();

    let mut s_t1_ntt = s_t1;
    for p in s_t1_ntt.iter_mut() {
        ntt(p);
    }
    t1 = matmul_ntt(ctx, &s_t1_ntt);
    for p in t1.iter_mut() {
        invntt_tomont(p);
        for c in p.iter_mut() {
            *c = reduce64(*c);
        }
        for c in p.iter_mut() {
            *c = highbits(*c, T1_ERROR);
        }
    }
    let s_t1 = s_t1_ntt;

    if let Some(t) = trace.as_deref_mut() {
        t.dump_rows("u", &u);
        t.dump_rows("t1", &t1);
    }

    // --- x1, t2, x2 ------------------------------------------------------
    let u_bytes = pack_vec(&u, U_BOUND_BYTE)?;
    let t1_bytes = pack_vec(&t1, T1_BOUND_BYTE)?;
    let mut x1 = poly_challenge(&shake_seed(&[u_bytes.clone(), t1_bytes.clone()].concat()));
    ntt(&mut x1);

    let mut s_t2_ntt = s_t2;
    for p in s_t2_ntt.iter_mut() {
        ntt(p);
    }
    let copy = s_t2_ntt[0];
    pointwise_montgomery(&mut s_t2_ntt[0], &copy, &x1);
    invntt_tomont(&mut s_t2_ntt[0]);
    reduce_exact(&mut s_t2_ntt[0]);
    ntt(&mut s_t2_ntt[0]);
    let mut t2 = matmul_ntt(ctx, &s_t2_ntt);
    for p in t2.iter_mut() {
        invntt_tomont(p);
        for c in p.iter_mut() {
            *c = reduce64(*c);
        }
        for c in p.iter_mut() {
            *c = highbits(*c, T2_ERROR);
        }
    }
    let s_t2 = s_t2_ntt;

    if let Some(t) = trace.as_deref_mut() {
        t.dump_rows("t2", &t2);
    }

    let t2_bytes = pack_vec(&t2, T2_BOUND_BYTE)?;
    let mut x2 = [0u8; SEED_LEN];
    x2.copy_from_slice(&shake256(&[u_bytes, t1_bytes, t2_bytes].concat(), SEED_LEN));
    let x2_plain = poly_challenge(&x2);
    let mut x2_ntt = x2_plain;
    ntt(&mut x2_ntt);

    // --- z responses ------------------------------------------------------
    let mut z0 = vec![[0i64; N]; L * in_carries];
    let mut z1 = vec![[0i64; N]; L * out_carries];
    for (carries, c, d, z, alpha) in [
        (in_carries, &c0, &masks.d0, &mut z0, in_alpha),
        (out_carries, &c1, &masks.d1, &mut z1, out_alpha),
    ] {
        if carries == 0 {
            continue;
        }
        for i in 0..L {
            for l in 0..carries {
                if c[i] == 0 {
                    z[i * carries + l] = d[l][i];
                } else {
                    let bit = (c[i] >> l) & 1;
                    let mut tmp = [0i64; N];
                    easy_mul_wrapped(&mut tmp, &x2_plain, i * carries + l, bit);
                    add_poly(&mut z[i * carries + l], &tmp, &d[l][i]);
                }
                if !chknorm(&z[i * carries + l], alpha - 1) {
                    return Ok(None);
                }
            }
        }
    }
    if let Some(t) = trace.as_deref_mut() {
        t.dump_rows("z0", &z0);
        t.dump_rows("z1", &z1);
    }

    // --- R = x2 (x1 r + r1) + r2 -----------------------------------------
    let mut s_t1_norm = s_t1;
    for p in s_t1_norm.iter_mut() {
        invntt(p);
        for c in p.iter_mut() {
            *c = reduce64(*c);
        }
    }
    let mut s_t2_norm = s_t2;
    for p in s_t2_norm.iter_mut() {
        invntt(p);
        for c in p.iter_mut() {
            *c = reduce64(*c);
        }
    }
    let mut r = vec![[0i64; N]; M - D];
    let bound = TAU2 - BETA * BETA * TAU - BETA * TAU1;
    for j in 0..(M - D) {
        let mut rj = [0i64; N];
        pointwise_montgomery(&mut rj, &s_u_ntt[D + j], &x1);
        invntt_tomont(&mut rj);
        let prev = rj;
        add_poly(&mut rj, &prev, &s_t1_norm[D + j]);
        ntt(&mut rj);
        let copy = rj;
        pointwise_montgomery(&mut rj, &copy, &x2_ntt);
        invntt_tomont(&mut rj);
        let prev = rj;
        add_poly(&mut rj, &prev, &s_t2_norm[D + j]);
        reduce_exact(&mut rj);
        if !chknorm(&rj, bound) {
            return Ok(None);
        }
        r[j] = rj;
    }
    if let Some(t) = trace.as_deref_mut() {
        t.dump_rows("R", &r);
    }

    // --- second pass: aggregate, hints ------------------------------------
    let mut s = [[0i64; N]; M];
    if in_len >= 2 {
        let mut z0_ntt = vec![[0i64; N]; in_carries * L];
        for l in 0..in_carries {
            for j in 0..L {
                z0_ntt[l * L + j] = z0[j * in_carries + l];
                ntt(&mut z0_ntt[l * L + j]);
            }
        }
        let mut t = [0i64; N];
        z_hat_p(&mut t, &z0, in_carries);
        let prev = s[0];
        sub_poly(&mut s[0], &prev, &t);
        z_hat(&mut s[2], &z0, &z0_ntt, &x2_plain, in_carries);
    }
    if out_len >= 2 {
        let mut z1_ntt = vec![[0i64; N]; out_carries * L];
        for l in 0..out_carries {
            for j in 0..L {
                z1_ntt[l * L + j] = z1[j * out_carries + l];
                ntt(&mut z1_ntt[l * L + j]);
            }
        }
        let mut t = [0i64; N];
        z_hat_p(&mut t, &z1, out_carries);
        let prev = s[0];
        add_poly(&mut s[0], &prev, &t);
        z_hat(&mut s[1], &z1, &z1_ntt, &x2_plain, out_carries);
    }

    if let Some(t) = trace.as_deref_mut() {
        t.dump("s_p", &s[0]);
        t.dump("s1", &s[1]);
        t.dump("s2", &s[2]);
    }

    ntt(&mut s[0]);
    let copy = s[0];
    pointwise_montgomery(&mut s[0], &copy, &x1);
    invntt_tomont(&mut s[0]);
    if !chknorm(&s[1], GAMMA1) || !chknorm(&s[2], GAMMA1) {
        return Ok(None);
    }
    for (j, rj) in r.iter().enumerate() {
        s[D + j] = *rj;
    }
    for p in s.iter_mut() {
        ntt(p);
    }
    let mut t22 = matmul_ntt(ctx, &s);
    let mut tmp = u.clone();
    for p in tmp.iter_mut() {
        roundup_poly(p, U_ERROR);
        ntt(p);
        let copy = *p;
        pointwise_montgomery(p, &copy, &x1);
        invntt_tomont(p);
    }
    let mut t1r = t1.clone();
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
        pointwise_montgomery(&mut tmp[i], &copy, &x2_ntt);
        let prev = t22[i];
        sub_poly(&mut t22[i], &prev, &tmp[i]);
    }
    for p in t22.iter_mut() {
        invntt_tomont(p);
        for c in p.iter_mut() {
            *c = reduce64(*c);
        }
    }
    if let Some(t) = trace.as_deref_mut() {
        t.dump_rows("t22_pre", &t22);
    }
    for p in t22.iter_mut() {
        for c in p.iter_mut() {
            *c = highbits(*c, T2_ERROR);
        }
    }
    if let Some(t) = trace.as_deref_mut() {
        t.dump_rows("t22", &t22);
    }

    let t2_hints = match hints(&t22, &t2) {
        Ok(h) => h,
        Err(_) => return Ok(None),
    };
    if let Some(t) = trace.as_deref_mut() {
        t.dump_rows("t2_hints", &t2_hints);
    }

    Ok(Some(CarryProof {
        u,
        t1,
        t2,
        x2,
        z0,
        z1,
        r,
        t2_hints,
        u_masks,
    }))
}

impl Header {
    /// Creates a balanced header proving that the inputs equal the outputs.
    ///
    /// Mirrors `lactx_header_create` for the plain (non-minted) path, omitting
    /// Origami's `delta` — which the reference computes, never packs and never
    /// verifies.
    ///
    /// # Preconditions
    /// - One or two coins per side, and the two sides sum to the same amount.
    /// - Every coin's `u` has `RANK` rows.
    ///
    /// # Postconditions
    /// - On `Ok`, `verify` accepts the header and the reference does too.
    /// - On `Err(RejectionExhausted)`, [`MAX_REJECTION_ITERS`] attempts failed.
    pub fn create(
        ctx: &LactContext,
        ins: &[CoinRef<'_>],
        outs: &[CoinRef<'_>],
        rng: &mut impl RngCore,
    ) -> Result<Header, LactError> {
        if ins.is_empty() || outs.is_empty() || ins.len() > MAX_ADDITIONS || outs.len() > MAX_ADDITIONS {
            return Err(LactError::Count);
        }
        let total_in: u64 = ins.iter().map(|c| c.value).sum();
        let total_out: u64 = outs.iter().map(|c| c.value).sum();
        if total_in != total_out {
            return Err(LactError::Range);
        }
        for c in ins.iter().chain(outs.iter()) {
            if c.u.len() != RANK {
                return Err(LactError::Length);
            }
        }
        for _ in 0..MAX_REJECTION_ITERS {
            let masks = CarryMasks::sample(ins.len(), outs.len(), rng);
            if let Some(h) = create_attempt(ctx, ins, outs, &masks, rng, None)? {
                return Ok(h);
            }
        }
        Err(LactError::RejectionExhausted)
    }

    /// Creates a coinbase-style header whose amounts are public.
    ///
    /// Mirrors `lactx_minted_header_create`: one public input coin holding
    /// `coinbase`, one confidential output of `out.value`, and one public coin
    /// for the remainder. The reference's minted header carries `v_in = coinbase`
    /// and `v_out = out.value` in the clear, so a verifier checks the mint total
    /// instead of a balance proof; only the confidential output has an opening.
    ///
    /// # Preconditions
    /// - `coinbase > 0` and `out.value <= coinbase`: the reference returns 0
    ///   above the mint total, and a header with `v_in == 0` is not minted at
    ///   all. `out.value == 0` is permitted and mirrors the reference.
    /// - `out.u` has `RANK` rows and `out.mask` is the opening those rows commit.
    ///
    /// # Postconditions
    /// - On `Ok`, `verify` accepts the header, `v_in == coinbase`, `v_out ==
    ///   out.value`, and the reference accepts it too.
    /// - On `Err(Range)`, the output exceeds the mint total.
    pub fn create_minted(
        ctx: &LactContext,
        coinbase: u64,
        out: &CoinRef<'_>,
        rng: &mut impl RngCore,
    ) -> Result<Header, LactError> {
        if coinbase == 0 || out.value > coinbase {
            return Err(LactError::Range);
        }
        if out.u.len() != RANK {
            return Err(LactError::Length);
        }
        for _ in 0..MAX_REJECTION_ITERS {
            if let Some(h) = minted_attempt(ctx, coinbase, out, rng)? {
                return Ok(h);
            }
        }
        Err(LactError::RejectionExhausted)
    }
}

/// One attempt at a plain header; `Ok(None)` means the reference would have
/// jumped back to its rejection point.
fn create_attempt(
    ctx: &LactContext,
    ins: &[CoinRef<'_>],
    outs: &[CoinRef<'_>],
    masks: &CarryMasks,
    rng: &mut impl RngCore,
    trace: Option<&mut CarryTrace>,
) -> Result<Option<Header>, LactError> {
    let in_len = ins.len();
    let out_len = outs.len();
    let multi = in_len >= 2 || out_len >= 2;
    let v_in: Vec<u64> = ins.iter().map(|c| c.value).collect();
    let v_out: Vec<u64> = outs.iter().map(|c| c.value).collect();

    // A single coin per side needs no carry proof: there is no digit to carry.
    let (u, t1, x2, _header_t2, z0, z1, r, t2_hints, u_masks) = if multi {
        match carry_proof(ctx, &v_in, &v_out, masks, trace)? {
            Some(p) => (p.u, p.t1, p.x2, p.t2, p.z0, p.z1, p.r, p.t2_hints, p.u_masks),
            None => return Ok(None),
        }
    } else {
        (
            vec![[0i64; N]; RANK],
            vec![[0i64; N]; RANK],
            [0u8; SEED_LEN],
            vec![[0i64; N]; RANK],
            Vec::new(),
            Vec::new(),
            vec![[0i64; N]; M - D],
            vec![[0i64; N]; RANK],
            Vec::new(),
        )
    };

    // --- balance commitment and signature ------------------------------
    let mut pk = vec![[0i64; N]; RANK];
    let mut sigma = vec![[0i64; N]; M - D];
    let mut s_y = [[0i64; N]; M];
    for coin in ins.iter() {
        for row in 0..RANK {
            let prev = pk[row];
            sub_poly(&mut pk[row], &prev, &coin.u[row]);
        }
        for j in 0..(M - D) {
            let m = crate::core::lact::coin::decode_mask(&coin.mask[j], TAU_BITS);
            let prev = sigma[j];
            sub_poly(&mut sigma[j], &prev, &m);
        }
    }
    let mut r3 = vec![[0i64; N]; M - D];
    for coin in outs.iter() {
        for row in 0..RANK {
            let prev = pk[row];
            add_poly(&mut pk[row], &prev, &coin.u[row]);
        }
        for j in 0..(M - D) {
            let m = crate::core::lact::coin::decode_mask(&coin.mask[j], TAU_BITS);
            let prev = sigma[j];
            add_poly(&mut sigma[j], &prev, &m);
            let mut seed = vec![0u8; (N / 8) * 17];
            rng.fill_bytes(&mut seed);
            r3[j] = crate::core::lact::coin::decode_mask(&seed, 16);
            let prev = s_y[D + j];
            add_poly(&mut s_y[D + j], &prev, &r3[j]);
        }
    }
    if multi {
        for row in 0..RANK {
            let prev = pk[row];
            add_poly(&mut pk[row], &prev, &u[row]);
        }
        for j in 0..(M - D) {
            // `u_masks` is the NTT-domain row the reference transforms with
            // `poly_inv_ntt`; inverting the normal-domain mask instead would
            // differ by the transform's scale and break `x0`.
            let mut m = u_masks[j];
            invntt(&mut m);
            reduce_exact(&mut m);
            let prev = sigma[j];
            add_poly(&mut sigma[j], &prev, &m);
        }
    }

    for p in pk.iter_mut() {
        roundup_poly(p, U_ERROR);
        for c in p.iter_mut() {
            *c = reduce64(*c);
        }
        for c in p.iter_mut() {
            *c = highbits(*c, U_ERROR);
        }
    }

    let mut s_y_ntt = s_y;
    for p in s_y_ntt.iter_mut() {
        ntt(p);
    }
    let mut y = matmul_ntt(ctx, &s_y_ntt);
    for p in y.iter_mut() {
        invntt_tomont(p);
        for c in p.iter_mut() {
            *c = reduce64(*c);
        }
        for c in p.iter_mut() {
            *c = highbits(*c, Y_ERROR);
        }
    }

    let pk_bytes = pack_vec(&pk, PK_BOUND_BYTE)?;
    let y_bytes = pack_vec(&y, Y_BOUND_BYTE)?;
    let mut x0 = [0u8; SEED_LEN];
    x0.copy_from_slice(&shake256(&[pk_bytes, y_bytes].concat(), SEED_LEN));
    let mut x0_ntt = poly_challenge(&x0);
    ntt(&mut x0_ntt);

    let sig_bound = (in_len + out_len) as i64 * (TAU3 - BETA);
    for j in 0..(M - D) {
        ntt(&mut sigma[j]);
        let copy = sigma[j];
        pointwise_montgomery(&mut sigma[j], &copy, &x0_ntt);
        invntt_tomont(&mut sigma[j]);
        // `s_y` was transformed before the commitment, so the reference adds
        // `invntt(ntt(r3))`, not `r3`; the two differ by the transform's scale.
        let mut r3n = s_y_ntt[D + j];
        invntt(&mut r3n);
        let prev = sigma[j];
        add_poly(&mut sigma[j], &prev, &r3n);
        reduce_exact(&mut sigma[j]);
        if !chknorm(&sigma[j], sig_bound) {
            return Ok(None);
        }
    }

    let mut s = [[0i64; N]; M];
    for j in 0..(M - D) {
        s[D + j] = sigma[j];
        ntt(&mut s[D + j]);
    }
    let mut y2 = matmul_ntt(ctx, &s);
    for p in y2.iter_mut() {
        invntt_tomont(p);
        for c in p.iter_mut() {
            *c = reduce64(*c);
        }
    }
    let mut pkr = pk.clone();
    for p in pkr.iter_mut() {
        roundup_poly(p, U_ERROR);
        ntt(p);
        let copy = *p;
        pointwise_montgomery(p, &copy, &x0_ntt);
        invntt_tomont(p);
    }
    for i in 0..RANK {
        let prev = y2[i];
        sub_poly(&mut y2[i], &prev, &pkr[i]);
        for c in y2[i].iter_mut() {
            *c = reduce64(*c);
        }
        for c in y2[i].iter_mut() {
            *c = highbits(*c, Y_ERROR);
        }
    }
    let y_hints = match hints(&y2, &y) {
        Ok(h) => h,
        Err(_) => return Ok(None),
    };

    Ok(Some(Header {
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
        v_in: 0,
        v_out: 0,
        in_len,
        out_len,
    }))
}

/// Commitment rows of a public minted coin holding `value`.
///
/// # Postconditions
/// - Returns `RANK` polynomials, the reference's `lactx_mint_coin_create`.
fn mint_coin_u(ctx: &LactContext, value: u64) -> Vec<Poly> {
    crate::core::lact::coin::Coin::mint(ctx, value).u
}

/// One attempt at a minted header; `Ok(None)` means the reference would have
/// jumped back to its rejection point.
///
/// The statement is smaller than the plain one: the amounts are public, so
/// there is no balance proof and no carry commitment over the input, and the
/// only opening signed is the confidential output's.
fn minted_attempt(
    ctx: &LactContext,
    coinbase: u64,
    out: &CoinRef<'_>,
    rng: &mut impl RngCore,
) -> Result<Option<Header>, LactError> {
    let v_out = out.value;
    let change = coinbase - v_out;
    let in_u = mint_coin_u(ctx, coinbase);
    let change_u = mint_coin_u(ctx, change);

    let mut sigma = vec![[0i64; N]; M - D];
    let mut s_y = [[0i64; N]; M];
    for j in 0..(M - D) {
        sigma[j] = crate::core::lact::coin::decode_mask(&out.mask[j], TAU_BITS);
        let mut seed = vec![0u8; (N / 8) * 17];
        rng.fill_bytes(&mut seed);
        s_y[D + j] = crate::core::lact::coin::decode_mask(&seed, 16);
    }

    // u commits to the two plaintext amounts as one carry vector.
    let mut c1 = [0i64; N];
    set_carries(&mut c1, &[v_out, change]);
    let mut s_u = [[0i64; N]; M];
    for j in 0..L {
        s_u[0][j] = c1[j] - 2 * c1[j + 1];
    }
    let mut s_u_ntt = s_u;
    for p in s_u_ntt.iter_mut() {
        ntt(p);
    }
    let mut u = matmul_ntt(ctx, &s_u_ntt);
    for p in u.iter_mut() {
        invntt_tomont(p);
        for c in p.iter_mut() {
            *c = reduce64(*c);
        }
        for c in p.iter_mut() {
            *c = highbits(*c, U_ERROR);
        }
    }

    let mut pk = vec![[0i64; N]; RANK];
    for row in 0..RANK {
        let prev = out.u[row];
        sub_poly(&mut pk[row], &prev, &in_u[row]);
        let prev = pk[row];
        add_poly(&mut pk[row], &prev, &change_u[row]);
        let prev = pk[row];
        add_poly(&mut pk[row], &prev, &u[row]);
    }
    for p in pk.iter_mut() {
        roundup_poly(p, U_ERROR);
        for c in p.iter_mut() {
            *c = reduce64(*c);
        }
        for c in p.iter_mut() {
            *c = highbits(*c, U_ERROR);
        }
    }

    let mut s_y_ntt = s_y;
    for p in s_y_ntt.iter_mut() {
        ntt(p);
    }
    let mut y = matmul_ntt(ctx, &s_y_ntt);
    for p in y.iter_mut() {
        invntt_tomont(p);
        for c in p.iter_mut() {
            *c = reduce64(*c);
        }
        for c in p.iter_mut() {
            *c = highbits(*c, Y_ERROR);
        }
    }

    let pk_bytes = pack_vec(&pk, PK_BOUND_BYTE)?;
    let y_bytes = pack_vec(&y, Y_BOUND_BYTE)?;
    let mut x0 = [0u8; SEED_LEN];
    x0.copy_from_slice(&shake256(&[pk_bytes, y_bytes].concat(), SEED_LEN));
    let mut x0_ntt = poly_challenge(&x0);
    ntt(&mut x0_ntt);

    // Two outputs, so the signature bound is `out_len * (TAU3 - BETA)`.
    let sig_bound = 2 * (TAU3 - BETA);
    for j in 0..(M - D) {
        ntt(&mut sigma[j]);
        let copy = sigma[j];
        pointwise_montgomery(&mut sigma[j], &copy, &x0_ntt);
        invntt_tomont(&mut sigma[j]);
        let mut r3n = s_y_ntt[D + j];
        invntt(&mut r3n);
        let prev = sigma[j];
        add_poly(&mut sigma[j], &prev, &r3n);
        reduce_exact(&mut sigma[j]);
        if !chknorm(&sigma[j], sig_bound) {
            return Ok(None);
        }
    }

    let mut s = [[0i64; N]; M];
    for j in 0..(M - D) {
        s[D + j] = sigma[j];
        ntt(&mut s[D + j]);
    }
    let mut y2 = matmul_ntt(ctx, &s);
    for p in y2.iter_mut() {
        invntt_tomont(p);
        for c in p.iter_mut() {
            *c = reduce64(*c);
        }
    }
    let mut pkr = pk.clone();
    for p in pkr.iter_mut() {
        roundup_poly(p, U_ERROR);
        ntt(p);
        let copy = *p;
        pointwise_montgomery(p, &copy, &x0_ntt);
        invntt_tomont(p);
    }
    for i in 0..RANK {
        let prev = y2[i];
        sub_poly(&mut y2[i], &prev, &pkr[i]);
        for c in y2[i].iter_mut() {
            *c = reduce64(*c);
        }
        for c in y2[i].iter_mut() {
            *c = highbits(*c, Y_ERROR);
        }
    }
    let y_hints = match hints(&y2, &y) {
        Ok(h) => h,
        Err(_) => return Ok(None),
    };

    Ok(Some(Header {
        x0,
        x2: [0u8; SEED_LEN],
        pk,
        sigma,
        u,
        t1: vec![[0i64; N]; RANK],
        // `in_len == 1` needs no input carries and the minted verifier reads
        // neither `z` side; zeros keep the encoding deterministic, where the
        // reference leaves these rows uninitialised.
        z0: Vec::new(),
        z1: vec![[0i64; N]; L * carry_range(2)],
        r: vec![[0i64; N]; M - D],
        y_hints,
        t2_hints: vec![[0i64; N]; RANK],
        v_in: coinbase,
        v_out,
        in_len: 1,
        out_len: 2,
    }))
}
