//! Commitment context, public-value commitments, and the confidential coin
//! (creation and verification).
//!
//! Exists as the accounting core of LACT+: the matrix `H` every commitment is
//! built from, the public commitment used for minting and fees, the proving
//! half of the confidential coin, and its verifier (norms, challenge
//! recomputation, `t2` reconstruction).
//!
//! # Preconditions
//! - A [`LactContext`] is built once from the network seed; a different seed
//!   produces a different matrix and therefore different commitments.
//!
//! # Postconditions
//! - Constructors return canonical values; verification never mutates state.
//! - `from_bytes` validates length before allocating the record.
//!
//! # Security
//! - `Coin::mint` commits to a **public** value: it hides nothing and is only
//!   safe for amounts meant to be visible (coinbase, fees).
//! - Verification checks the proof, not ownership: it says nothing about who may
//!   spend the coin. Spend authority is a separate layer by design.
//! - `Coin::create` takes its randomness from the caller's generator; passing a
//!   non-cryptographic generator voids every hiding property of the opening.

use crate::core::lact::ntt::{
    add_poly, chknorm, easy_mul, hints, highbits, invntt, invntt_tomont, makeup, ntt,
    pointwise_montgomery, reduce64, reduce_exact, roundup_poly, sub_poly, Poly,
};
use crate::core::lact::pack::{pack_poly, packed_len, unpack_poly};
use crate::core::lact::params::{
    ALPHA, ALPHA_BITS, BETA, D, GAMMA1, HINT_BOUND_BYTE, L, M, MASK_ROW1_BYTES, MASK_ROW2_BYTES,
    MASK_ROW_BYTES, MAX_REJECTION_ITERS, N, RANK, R_BOUND_BYTE, SEED_LEN, T1_BOUND_BYTE, T1_ERROR,
    T2_ERROR, TAU, TAU1, TAU2, TAU2_BITS, TAU1_BITS, TAU_BITS, U_BOUND_BYTE, U_ERROR,
    VALUE_MASK_BYTES, Z_BOUND_BYTE,
};
use crate::core::lact::shake::{derive_seed, poly_challenge, poly_uniform, shake256};
use crate::core::lact::{LactError, RngCore, LAB_SEED};

/// Width of the packed `t2` used inside the challenge hash (`K1 - t2_ERROR`).
const T2_BOUND_BYTE: usize = 11;

/// Length of a challenge seed, in bytes.
const CHALLENGE_SEED: usize = SEED_LEN;

/// Length of the stored `x2` challenge.
const X2_LEN: usize = SEED_LEN;

/// Public parameters: the expanded matrix `H` in NTT domain.
///
/// Exists so every commitment in a run uses the same 6x4 matrix, derived from
/// one 48-byte seed exactly as `lactx_init` derives it.
#[derive(Clone)]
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
    /// - `seed` is the network's fixed seed; every verifier must use the same.
    ///
    /// # Postconditions
    /// - `h[i][j] == poly_uniform(derive_seed(seed), (i << 8) + j)`, matching
    ///   `lactx_init` and `poly_matrix_expand`.
    pub fn init(seed: &[u8; SEED_LEN]) -> Self {
        Self::resume(&derive_seed(seed))
    }

    /// Rebuilds a context from a seed this type already derived.
    ///
    /// [`LactContext::init`] stores the *derived* seed rather than the network's,
    /// so reading a stored context's [`LactContext::seed`] back through `init`
    /// would derive it twice and produce a different matrix — and therefore a set
    /// whose commitments no longer verify. This takes the field as it stands.
    ///
    /// # Preconditions
    /// - `seed` is a [`LactContext::seed`] (an already-derived domain seed), not
    ///   the network's fixed seed.
    ///
    /// # Postconditions
    /// - A context with the same `seed` and matrix as the one it was stored from,
    ///   so every commitment in the set still verifies.
    pub fn resume(seed: &[u8; SEED_LEN]) -> Self {
        let mut h = Vec::with_capacity(RANK);
        for i in 0..RANK {
            let mut row = [[0i64; N]; M];
            for j in 0..M {
                row[j] = poly_uniform(seed, ((i as u16) << 8) + j as u16);
            }
            h.push(row);
        }
        LactContext { seed: *seed, h }
    }

    /// Expands the laboratory context.
    ///
    /// # Postconditions
    /// - Equivalent to `init(&LAB_SEED)`.
    pub fn lab() -> Self {
        Self::init(&LAB_SEED)
    }

    /// The context every production coin is built under.
    ///
    /// Seeded from one fixed domain string the desktop wallet (`walletd`)
    /// shares, so a coinbase a node mines, a transfer a wallet builds and a
    /// proof a verifier checks all commit to the same matrix. A node whose
    /// ledger ran on a different seed would reject every wallet transaction,
    /// and a wallet could not scan its own rewards.
    ///
    /// # Postconditions
    /// - `seed = PARAMS_SEED_DOMAIN ‖ zeros` handed to [`LactContext::init`],
    ///   identical on every node and wallet.
    pub fn network() -> Self {
        let mut seed = [0u8; super::params::SEED_LEN];
        seed[..super::PARAMS_SEED_DOMAIN.len()].copy_from_slice(super::PARAMS_SEED_DOMAIN);
        Self::init(&seed)
    }
}

/// A coin opening: the value and the mask rows that commit to it.
///
/// Exists so a receiver can later prove and spend; it is secret material.
///
/// The mask is stored in the reference's own mask format (see
/// [`crate::core::lact::params::MASK_ROW_BYTES`]), one byte string per padding
/// row. Storing decoded coefficients instead would make `open` depend on a
/// second encoder, and a re-encoding that differs by one bit silently produces a
/// different commitment.
pub struct Opening {
    /// The committed value.
    pub value: u64,
    /// The opening key, `(M - D)` packed `tau` rows.
    pub mask: [[u8; MASK_ROW_BYTES]; M - D],
}

impl Drop for Opening {
    fn drop(&mut self) {
        // Overwrite the secret material. The compiler is free to elide this,
        // which is why it is documented rather than claimed as guaranteed.
        for row in self.mask.iter_mut() {
            for b in row.iter_mut() {
                *b = 0;
            }
        }
        self.value = 0;
    }
}

/// A LACT+ coin: commitment, range proof and challenge.
///
/// Exists as the unit of confidential value. Its fields mirror the reference's
/// `coin_t`, which is what makes the packed form byte-compatible.
#[derive(Clone)]
pub struct Coin {
    /// Challenge `x2 = H(u, t1, t2)`, 48 bytes.
    pub x2: [u8; X2_LEN],
    /// Commitment vector, one polynomial per matrix row.
    pub u: Vec<Poly>,
    /// Commitment to the value mask.
    pub t1: Vec<Poly>,
    /// Hints reconciling `t2` with its high bits.
    pub t2_hints: Vec<Poly>,
    /// Response polynomials.
    pub z: Vec<Poly>,
    /// Blinding responses.
    pub r: Vec<Poly>,
    /// Set for public-value minted coins, whose proof does not exist.
    value: Option<u64>,
}

impl Coin {
    /// Builds the public commitment for `value`.
    ///
    /// # Preconditions
    /// - `value` is the amount being minted or accounted as a fee.
    ///
    /// # Postconditions
    /// - `u` holds `RANK` reduced high-bit polynomials; the proof fields are
    ///   zero because a public commitment carries no range proof.
    pub fn mint(ctx: &LactContext, value: u64) -> Self {
        let u = commit(ctx, value, &[[0u8; MASK_ROW_BYTES]; M - D]);
        Coin {
            x2: [0u8; X2_LEN],
            u,
            t1: vec![[0i64; N]; RANK],
            t2_hints: vec![[0i64; N]; RANK],
            z: vec![[0i64; N]; L],
            r: vec![[0i64; N]; M - D],
            value: Some(value),
        }
    }

    /// Creates a confidential coin together with its opening.
    ///
    /// Mirrors the reference's `lactx_coin_create`: sample value masks, commit,
    /// derive `x1`, commit to the masks, derive `x2`, respond, and reconcile the
    /// `t2` hints. Any stage that the reference answers with `goto
    /// rejection_point` returns here to the top of the loop.
    ///
    /// # Preconditions
    /// - `rng` is cryptographically secure; this is the only source of hiding.
    ///
    /// # Postconditions
    /// - On `Ok`, `coin.verify(ctx)` succeeds and `coin.open(ctx, value, &opening.mask)`
    ///   succeeds, and the coin is accepted by the pinned C reference.
    /// - On `Err(RejectionExhausted)`, nothing is retained: the loop ran
    ///   [`MAX_REJECTION_ITERS`] times without an acceptable witness.
    /// - Never loops unboundedly and never panics on any `value`.
    pub fn create(
        ctx: &LactContext,
        value: u64,
        rng: &mut impl RngCore,
    ) -> Result<(Coin, Opening), LactError> {
        create_bounded(ctx, value, rng, MAX_REJECTION_ITERS)
    }

    /// Verifies the coin's commitment and embedded range proof.
    ///
    /// # Preconditions
    /// - The coin came from `from_bytes` or from a trusted constructor.
    ///
    /// # Postconditions
    /// - `Ok(())` if and only if every norm bound holds and the recomputed
    ///   challenge equals the stored `x2`.
    /// - Public minted coins verify by recomputing their commitment.
    pub fn verify(&self, ctx: &LactContext) -> Result<(), LactError> {
        if let Some(v) = self.value {
            let again = commit(ctx, v, &[[0u8; MASK_ROW_BYTES]; M - D]);
            return if again == self.u {
                Ok(())
            } else {
                Err(LactError::InvalidProof)
            };
        }

        if self.u.len() != RANK
            || self.t1.len() != RANK
            || self.t2_hints.len() != RANK
            || self.z.len() != L
            || self.r.len() != M - 3
        {
            return Err(LactError::Length);
        }

        for z in &self.z {
            if !chknorm(z, ALPHA) {
                return Err(LactError::InvalidProof);
            }
        }
        for r in &self.r {
            if !chknorm(r, TAU2) {
                return Err(LactError::InvalidProof);
            }
        }

        // A field that cannot even be packed is a rejected proof, not a
        // different error class: the verifier's contract is Ok or InvalidProof,
        // so a consensus caller never learns which internal check tripped.
        let u_bytes = pack_vec(&self.u, U_BOUND_BYTE).map_err(|_| LactError::InvalidProof)?;
        let t1_bytes = pack_vec(&self.t1, T1_BOUND_BYTE).map_err(|_| LactError::InvalidProof)?;

        let digest = shake256(&[u_bytes.clone(), t1_bytes.clone()].concat(), CHALLENGE_SEED);
        let mut x1_seed = [0u8; CHALLENGE_SEED];
        x1_seed.copy_from_slice(&digest);
        let mut x1 = poly_challenge(&x1_seed);
        ntt(&mut x1);

        let x2_plain = poly_challenge(&self.x2);
        let mut x2 = x2_plain;
        ntt(&mut x2);

        // s0 = x1 * sum(z_i)
        let mut s0 = [0i64; N];
        for z in &self.z {
            let prev = s0;
            add_poly(&mut s0, &prev, z);
        }
        ntt(&mut s0);
        let s0_copy = s0;
        pointwise_montgomery(&mut s0, &s0_copy, &x1);
        invntt_tomont(&mut s0);
        reduce_exact(&mut s0);

        // s1 = sum z_i (z_i - x2 rot(1, i))
        let mut s1 = [0i64; N];
        for (i, zi) in self.z.iter().enumerate() {
            let mut rot = [0i64; N];
            easy_mul(&mut rot, &x2_plain, i, 1);
            let mut diff = [0i64; N];
            sub_poly(&mut diff, zi, &rot);
            ntt(&mut diff);
            let mut zi_ntt = *zi;
            ntt(&mut zi_ntt);
            let diff_copy = diff;
            pointwise_montgomery(&mut diff, &diff_copy, &zi_ntt);
            let prev = s1;
            add_poly(&mut s1, &prev, &diff);
        }
        invntt_tomont(&mut s1);
        reduce_exact(&mut s1);
        if !chknorm(&s1, GAMMA1) {
            return Err(LactError::InvalidProof);
        }

        // s = [s0, s1, 0, R...]
        let mut s: Vec<Poly> = vec![[0i64; N]; M];
        s[0] = s0;
        s[1] = s1;
        for (j, r) in self.r.iter().enumerate() {
            s[D + j] = *r;
        }
        for poly in s.iter_mut() {
            ntt(poly);
        }

        // t2 = H s - x2 (x1 u + t1)
        let mut t2 = matmul(ctx, &s);

        let mut tmp = self.u.clone();
        for p in tmp.iter_mut() {
            roundup_poly(p, U_ERROR);
        }
        for p in tmp.iter_mut() {
            ntt(p);
            let copy = *p;
            pointwise_montgomery(p, &copy, &x1);
            invntt_tomont(p);
            for c in p.iter_mut() {
                *c = reduce64(*c);
            }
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
            invntt_tomont(&mut tmp[i]);
            for c in tmp[i].iter_mut() {
                *c = reduce64(*c);
            }

            let prev = t2[i];
            sub_poly(&mut t2[i], &prev, &tmp[i]);
            for c in t2[i].iter_mut() {
                *c = reduce64(*c);
            }
            for c in t2[i].iter_mut() {
                *c = highbits(*c, T2_ERROR);
            }
            // `poly_n_makeup` subtracts the hint; adding it leaves every hinted
            // coefficient one apart from the committed value.
            makeup(&mut t2[i], &self.t2_hints[i]);
        }

        let t2_bytes = pack_vec(&t2, T2_BOUND_BYTE).map_err(|_| LactError::InvalidProof)?;
        let want = shake256(&[u_bytes, t1_bytes, t2_bytes].concat(), CHALLENGE_SEED);
        if want == self.x2 {
            Ok(())
        } else {
            Err(LactError::InvalidProof)
        }
    }

    /// Checks that `(value, mask)` opens this coin.
    ///
    /// # Preconditions
    /// - `mask` is the `(M - D)`-row opening key; pass all zeros to open a
    ///   public minted coin.
    ///
    /// # Postconditions
    /// - `Ok(())` only if recomputing the commitment reproduces `u`.
    pub fn open(
        &self,
        ctx: &LactContext,
        value: u64,
        mask: &[[u8; MASK_ROW_BYTES]; M - D],
    ) -> Result<(), LactError> {
        let again = commit(ctx, value, mask);
        if again == self.u {
            Ok(())
        } else {
            Err(LactError::InvalidProof)
        }
    }

    /// Returns the value of a public minted coin.
    ///
    /// # Postconditions
    /// - `Some(v)` for minted coins, `None` for confidential ones, whose value
    ///   is not stored.
    pub fn value(&self) -> Option<u64> {
        self.value
    }

    /// Encodes the coin in the canonical 31,568-byte form.
    ///
    /// # Postconditions
    /// - Returns `x2 || u || t1 || t2_hints || z || R`, each packed at the
    ///   reference's widths.
    pub fn to_bytes(&self) -> Result<Vec<u8>, LactError> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.x2);
        out.extend_from_slice(&pack_vec(&self.u, U_BOUND_BYTE)?);
        out.extend_from_slice(&pack_vec(&self.t1, T1_BOUND_BYTE)?);
        out.extend_from_slice(&pack_vec(&self.t2_hints, HINT_BOUND_BYTE)?);
        out.extend_from_slice(&pack_vec(&self.z, Z_BOUND_BYTE)?);
        out.extend_from_slice(&pack_vec(&self.r, R_BOUND_BYTE)?);
        Ok(out)
    }

    /// Decodes a coin from its canonical form.
    ///
    /// # Preconditions
    /// - `bytes.len()` is exactly the packed coin size.
    ///
    /// # Postconditions
    /// - On `Ok`, every field is canonical and `verify` is meaningful.
    /// - On `Err`, nothing is allocated beyond the caller's slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Coin, LactError> {
        let width_u = packed_len(U_BOUND_BYTE) * RANK;
        let width_t1 = packed_len(T1_BOUND_BYTE) * RANK;
        let width_h = packed_len(HINT_BOUND_BYTE) * RANK;
        let width_z = packed_len(Z_BOUND_BYTE) * L;
        let width_r = packed_len(R_BOUND_BYTE) * (M - 3);
        let total = X2_LEN + width_u + width_t1 + width_h + width_z + width_r;
        if bytes.len() != total {
            return Err(LactError::Length);
        }

        let mut at = 0usize;
        let mut x2 = [0u8; X2_LEN];
        x2.copy_from_slice(&bytes[at..at + X2_LEN]);
        at += X2_LEN;

        let u = unpack_vec(&bytes[at..at + width_u], RANK, U_BOUND_BYTE)?;
        at += width_u;
        let t1 = unpack_vec(&bytes[at..at + width_t1], RANK, T1_BOUND_BYTE)?;
        at += width_t1;
        let t2_hints = unpack_vec(&bytes[at..at + width_h], RANK, HINT_BOUND_BYTE)?;
        at += width_h;
        let z = unpack_vec(&bytes[at..at + width_z], L, Z_BOUND_BYTE)?;
        at += width_z;
        let r = unpack_vec(&bytes[at..at + width_r], M - 3, R_BOUND_BYTE)?;

        Ok(Coin {
            x2,
            u,
            t1,
            t2_hints,
            z,
            r,
            value: None,
        })
    }
}

/// Creation loop with an injectable attempt cap.
///
/// Exists as a free function so [`Coin::create`] keeps the pinned
/// [`MAX_REJECTION_ITERS`] cap while tests can drive the same code with a
/// smaller one; the alternative is a test that spends minutes of NTTs proving
/// a loop bound.
///
/// # Postconditions
/// - `Ok` exactly when a witness survives every reference rejection check
///   within `cap` attempts; otherwise [`LactError::RejectionExhausted`].
fn create_bounded(
    ctx: &LactContext,
    value: u64,
    rng: &mut impl RngCore,
    cap: usize,
) -> Result<(Coin, Opening), LactError> {
    let mut b = [0i64; N];
    for i in 0..L {
        b[i] = ((value >> i) & 1) as i64;
    }

    for _ in 0..cap {
        // a_i in [-ALPHA, ALPHA], one packed value-mask row each.
        let mut a = vec![[0i64; N]; L];
        let mut a_ntt = vec![[0i64; N]; L];
        for i in 0..L {
            let mut seed = [0u8; VALUE_MASK_BYTES];
            rng.fill_bytes(&mut seed);
            a[i] = decode_value_mask(&seed);
            a_ntt[i] = a[i];
            ntt(&mut a_ntt[i]);
        }

        // u = H [b, 0, 0, r_0, ..]
        let mut mask = [[0u8; MASK_ROW_BYTES]; M - D];
        let mut s_u = [[0i64; N]; M];
        s_u[0] = b;
        for j in 0..(M - D) {
            rng.fill_bytes(&mut mask[j]);
            s_u[D + j] = decode_mask(&mask[j], TAU_BITS);
        }
        for p in s_u.iter_mut() {
            ntt(p);
        }
        let mut u = matmul(ctx, &s_u);
        for p in u.iter_mut() {
            for c in p.iter_mut() {
                *c = highbits(*c, U_ERROR);
            }
        }

        // t1 = H [0, sum_i a_i rot(2 b_i - 1, i), 0, r1_0, ..]
        let mut s_t1 = [[0i64; N]; M];
        for i in 0..L {
            let mut z = [0i64; N];
            easy_mul(&mut z, &a[i], i, 2 * b[i] - 1);
            let prev = s_t1[1];
            add_poly(&mut s_t1[1], &prev, &z);
        }
        for c in s_t1[1].iter_mut() {
            *c = reduce64(*c);
        }
        for j in 0..(M - D) {
            let mut seed = [0u8; MASK_ROW1_BYTES];
            rng.fill_bytes(&mut seed);
            s_t1[D + j] = decode_mask(&seed, TAU1_BITS);
        }
        for p in s_t1.iter_mut() {
            ntt(p);
        }
        let mut t1 = matmul(ctx, &s_t1);
        for p in t1.iter_mut() {
            for c in p.iter_mut() {
                *c = highbits(*c, T1_ERROR);
            }
        }

        // x1 = H(u, t1)
        let u_bytes = pack_vec(&u, U_BOUND_BYTE)?;
        let t1_bytes = pack_vec(&t1, T1_BOUND_BYTE)?;
        let x1_digest = shake256(&[u_bytes.clone(), t1_bytes.clone()].concat(), CHALLENGE_SEED);
        let mut x1_seed = [0u8; CHALLENGE_SEED];
        x1_seed.copy_from_slice(&x1_digest);
        let mut x1 = poly_challenge(&x1_seed);
        ntt(&mut x1);

        // t2 = H [x1 sum_i a_i, sum_i a_i a_i, 0, r2_0, ..]
        let mut s_t2 = [[0i64; N]; M];
        for i in 0..L {
            let prev = s_t2[0];
            add_poly(&mut s_t2[0], &prev, &a[i]);
            let mut z = [0i64; N];
            pointwise_montgomery(&mut z, &a_ntt[i], &a_ntt[i]);
            let prev = s_t2[1];
            add_poly(&mut s_t2[1], &prev, &z);
        }
        invntt_tomont(&mut s_t2[1]);
        ntt(&mut s_t2[0]);
        let copy = s_t2[0];
        pointwise_montgomery(&mut s_t2[0], &copy, &x1);
        invntt_tomont(&mut s_t2[0]);
        for c in s_t2[0].iter_mut() {
            *c = reduce64(*c);
        }
        for c in s_t2[1].iter_mut() {
            *c = reduce64(*c);
        }
        for j in 0..(M - D) {
            let mut seed = [0u8; MASK_ROW2_BYTES];
            rng.fill_bytes(&mut seed);
            s_t2[D + j] = decode_mask(&seed, TAU2_BITS);
        }
        for p in s_t2.iter_mut() {
            ntt(p);
        }
        let mut t2 = matmul(ctx, &s_t2);
        for p in t2.iter_mut() {
            for c in p.iter_mut() {
                *c = highbits(*c, T2_ERROR);
            }
        }

        // x2 = H(u, t1, t2)
        let t2_bytes = pack_vec(&t2, T2_BOUND_BYTE)?;
        let x2_digest =
            shake256(&[u_bytes, t1_bytes, t2_bytes].concat(), CHALLENGE_SEED);
        let mut x2 = [0u8; X2_LEN];
        x2.copy_from_slice(&x2_digest);
        let x2_plain = poly_challenge(&x2);
        let mut x2_ntt = x2_plain;
        ntt(&mut x2_ntt);

        // z_i = x2 rot(b_i, i) + a_i; the reference rejects |z_i| >= ALPHA - 1.
        let mut z = vec![[0i64; N]; L];
        let mut rejected = false;
        for i in 0..L {
            if b[i] == 0 {
                z[i] = a[i];
            } else {
                let mut rot = [0i64; N];
                easy_mul(&mut rot, &x2_plain, i, 1);
                add_poly(&mut z[i], &rot, &a[i]);
            }
            if !chknorm(&z[i], ALPHA - 1) {
                rejected = true;
                break;
            }
        }
        if rejected {
            continue;
        }

        // R_j = x2 (x1 r_j + r1_j) + r2_j
        let mut r = vec![[0i64; N]; M - D];
        for j in 0..(M - D) {
            let mut acc = [0i64; N];
            pointwise_montgomery(&mut acc, &s_u[D + j], &x1);
            invntt_tomont(&mut acc);
            reduce_exact(&mut acc);

            let mut r1 = s_t1[D + j];
            invntt(&mut r1);
            reduce_exact(&mut r1);

            let mut sum = [0i64; N];
            add_poly(&mut sum, &acc, &r1);
            ntt(&mut sum);
            let copy = sum;
            pointwise_montgomery(&mut sum, &copy, &x2_ntt);
            invntt_tomont(&mut sum);

            let mut r2 = s_t2[D + j];
            invntt(&mut r2);
            reduce_exact(&mut r2);

            let mut rj = [0i64; N];
            add_poly(&mut rj, &sum, &r2);
            for c in rj.iter_mut() {
                *c = reduce64(*c);
            }
            // TAU2 - BETA^2 TAU - BETA TAU1, the reference's R bound.
            let bound = TAU2 - BETA * BETA * TAU - BETA * TAU1;
            if !chknorm(&rj, bound) {
                rejected = true;
                break;
            }
            r[j] = rj;
        }
        if rejected {
            continue;
        }

        // s = [x1 sum z_i, sum z_i (z_i - x2 rot(1, i)), 0, R]
        let mut s = [[0i64; N]; M];
        for i in 0..L {
            let prev = s[0];
            add_poly(&mut s[0], &prev, &z[i]);

            let mut rot = [0i64; N];
            easy_mul(&mut rot, &x2_plain, i, 1);
            let mut diff = [0i64; N];
            sub_poly(&mut diff, &z[i], &rot);
            ntt(&mut diff);
            let mut zi_ntt = z[i];
            ntt(&mut zi_ntt);
            let copy = diff;
            pointwise_montgomery(&mut diff, &copy, &zi_ntt);
            let prev = s[1];
            add_poly(&mut s[1], &prev, &diff);
        }
        invntt_tomont(&mut s[1]);
        reduce_exact(&mut s[1]);
        ntt(&mut s[0]);
        let copy = s[0];
        pointwise_montgomery(&mut s[0], &copy, &x1);
        invntt_tomont(&mut s[0]);
        reduce_exact(&mut s[0]);
        if !chknorm(&s[0], GAMMA1) || !chknorm(&s[1], GAMMA1) {
            continue;
        }
        for (j, rj) in r.iter().enumerate() {
            s[D + j] = *rj;
        }
        for p in s.iter_mut() {
            ntt(p);
        }
        let mut hs = matmul(ctx, &s);

        // t2' = Hs - x2 (x1 u + t1)
        let mut tmp = u.clone();
        for p in tmp.iter_mut() {
            roundup_poly(p, U_ERROR);
        }
        for p in tmp.iter_mut() {
            ntt(p);
            let copy = *p;
            pointwise_montgomery(p, &copy, &x1);
            invntt_tomont(p);
            for c in p.iter_mut() {
                *c = reduce64(*c);
            }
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
            invntt_tomont(&mut tmp[i]);
            for c in tmp[i].iter_mut() {
                *c = reduce64(*c);
            }
            let prev = hs[i];
            sub_poly(&mut hs[i], &prev, &tmp[i]);
            for c in hs[i].iter_mut() {
                *c = reduce64(*c);
            }
            for c in hs[i].iter_mut() {
                *c = highbits(*c, T2_ERROR);
            }
        }

        // Hints reconcile the recomputed t2 with the committed one; more
        // than CHI non-zero entries is a rejection, not an error.
        let t2_hints = match hints(&hs, &t2) {
            Ok(h) => h,
            Err(_) => continue,
        };

        return Ok((
            Coin {
                x2,
                u,
                t1,
                t2_hints,
                z,
                r,
                value: None,
            },
            Opening { value, mask },
        ));
    }
    Err(LactError::RejectionExhausted)
}


/// Computes `u = highbits(H * [bits(v), 0, 0, mask])`.
///
/// Exists because minting and the opening check need identical commitment
/// arithmetic, and a second copy would drift.
///
/// # Preconditions
/// - `mask` holds `(M - D)` packed `tau` rows, little-endian bit planes as the
///   reference's `set_mask` reads them.
///
/// # Postconditions
/// - Returns `RANK` reduced high-bit polynomials, deterministic in its inputs.
fn commit(ctx: &LactContext, value: u64, mask: &[[u8; MASK_ROW_BYTES]; M - D]) -> Vec<Poly> {
    let mut s = [[0i64; N]; M];
    for i in 0..L {
        s[0][i] = ((value >> i) & 1) as i64;
    }
    for (j, row) in mask.iter().enumerate() {
        s[D + j] = decode_mask(row, TAU_BITS);
    }
    for poly in s.iter_mut() {
        ntt(poly);
    }

    let mut u = matmul(ctx, &s);
    for p in u.iter_mut() {
        for c in p.iter_mut() {
            *c = highbits(*c, U_ERROR);
        }
    }
    u
}

/// Decodes one packed mask row into a polynomial.
///
/// Mirrors the reference's `set_mask`: eight coefficients share each block's
/// sign byte, magnitude bit `j` of coefficient `i` lives in bit `i % 8` of byte
/// `(N / 8) * (j + 1) + i / 8`, and the sign bit lives in byte `i / 8`.
///
/// # Preconditions
/// - `row.len() == (N / 8) * (bits + 1)`; `bits` is in `1..=32`.
///
/// # Postconditions
/// - Every coefficient has magnitude below `2^bits`, negated where the sign bit
///   is set.
pub(crate) fn decode_mask(row: &[u8], bits: u32) -> Poly {
    let period = N / 8;
    let mut out = [0i64; N];
    for (i, c) in out.iter_mut().enumerate() {
        let byte = i / 8;
        let bit = i % 8;
        let mut coef = ((row[period + byte] >> bit) & 1) as i64;
        for j in 1..bits as usize {
            coef |= (((row[period * (j + 1) + byte] >> bit) & 1) as i64) << j;
        }
        *c = if (row[byte] >> bit) & 1 == 1 { -coef } else { coef };
    }
    out
}

/// Largest magnitude a value-mask coefficient may take.
///
/// `create` checks `|z_i| < ALPHA - 1`, and the response to a set value bit is
/// `z_i = a_i + x2 rot(1, i)` with the challenge coefficient in `{0, ±1}`, so
/// the response adds at most one unit. 509 therefore bounds the response at
/// 510, safely inside the 511 bound.
const VALUE_MASK_MAX: i64 = 509;

/// Decodes one value-mask row, clamped so every response passes the norm check.
///
/// The reference's `get_value_mask` clamps only when the committed bit is
/// **zero**, where the response is `z_i = a_i` and one unit of headroom suffices.
/// For a set bit the sampler leaves `|a_i| = 511` in about 1/512 of coefficients
/// and the response reaches `ALPHA`, so `|z_i| < ALPHA - 1` rejects: that is
/// finding F-LACT-2, whose cost is exponential in the popcount of the value
/// (0.65^popcount, measured against the reference).
///
/// Clamping both branches to `ALPHA - 2` bounds the response by `ALPHA - 1`,
/// which the verifier accepts (its own bound is `ALPHA`), so the rejection
/// disappears without touching the wire format or the verifier. Saturating
/// rather than resampling keeps creation constant-time; it moves two of 1024
/// magnitude values, the same class of deviation the reference already makes on
/// the zero-bit branch.
///
/// # Preconditions
/// - `row.len() == VALUE_MASK_BYTES`.
///
/// # Postconditions
/// - Every coefficient is in `[-ALPHA + 2, ALPHA - 2]`, so `|z_i| < ALPHA - 1`
///   holds for any unit rotation.
fn decode_value_mask(row: &[u8]) -> Poly {
    let mut p = decode_mask(row, ALPHA_BITS);
    for c in p.iter_mut() {
        *c = (*c).clamp(-VALUE_MASK_MAX, VALUE_MASK_MAX);
    }
    p
}

/// Computes the matrix product `H * s`, inverse-transformed and reduced.
///
/// Exists because creation and verification both need `H s` and a second copy
/// is exactly how the two drift apart.
///
/// # Preconditions
/// - `s` holds `M` polynomials already in the NTT domain.
///
/// # Postconditions
/// - Each returned polynomial is `invntt_tomont(sum_j H[i][j] * s[j])` reduced
///   with [`reduce64`], identical to the reference's `poly_matrix_mul`.
fn matmul(ctx: &LactContext, s: &[Poly]) -> Vec<Poly> {
    let mut out = matmul_ntt(ctx, s);
    for p in out.iter_mut() {
        invntt_tomont(p);
        for c in p.iter_mut() {
            *c = reduce64(*c);
        }
    }
    out
}

/// Computes `H * s` in the NTT domain, without the inverse transform.
///
/// Exists because the header verifier subtracts `x2 (x1 u + t1)` from `H s`
/// *before* inverting, so it needs the product unreduced; keeping one product
/// routine is what stops the coin and header paths from drifting apart.
///
/// # Preconditions
/// - `s` holds `M` polynomials already in the NTT domain.
///
/// # Postconditions
/// - Each returned polynomial is the unreduced pointwise sum `sum_j H[i][j] s[j]`.
pub(crate) fn matmul_ntt(ctx: &LactContext, s: &[Poly]) -> Vec<Poly> {
    let mut out = Vec::with_capacity(RANK);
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
        out.push(acc);
    }
    out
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

/// Unpacks a fixed number of polynomials at one width.
///
/// # Postconditions
/// - On `Ok`, returns exactly `count` polynomials.
pub(crate) fn unpack_vec(bytes: &[u8], count: usize, bound: usize) -> Result<Vec<Poly>, LactError> {
    let w = packed_len(bound);
    if bytes.len() != w * count {
        return Err(LactError::Length);
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut p = [0i64; N];
        unpack_poly(&mut p, &bytes[i * w..(i + 1) * w], bound)?;
        out.push(p);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A packed coin produced by the pinned C reference under `LAB_SEED`.
    static ORACLE_COIN: &[u8] = include_bytes!("testdata/oracle_coin.bin");

    /// SplitMix64, used only to make proof creation reproducible in tests.
    ///
    /// Exists so a failing test replays exactly; it is not a CSPRNG and must
    /// never be used outside `#[cfg(test)]`.
    struct TestRng {
        state: u64,
    }

    impl TestRng {
        /// Creates a generator from a fixed seed.
        const fn new(seed: u64) -> Self {
            TestRng { state: seed }
        }
    }

    impl RngCore for TestRng {
        fn fill_bytes(&mut self, dst: &mut [u8]) {
            for chunk in dst.chunks_mut(8) {
                self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                let bytes = z.to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
        }
    }

    /// A generator that always yields `0xFF`: every value mask is `-511`, which
    /// the reference rejects on the first norm check.
    ///
    /// Exists so the bounded-rejection path has a deterministic trigger instead
    /// of a value that merely rejects with overwhelming probability.
    struct MaxMaskRng;

    impl RngCore for MaxMaskRng {
        fn fill_bytes(&mut self, dst: &mut [u8]) {
            dst.fill(0xFF);
        }
    }

    /// The expanded matrix matches the reference for `LAB_SEED`.
    #[test]
    fn matrix_matches_oracle() {
        let ctx = LactContext::lab();
        let want: [i64; 8] = [
            827715, 2618697, 7331486, 4149550, 3567477, 7382234, 1567399, 6872873,
        ];
        assert_eq!(&ctx.h[0][0][..8], &want);
    }

    /// The oracle record decodes to the coefficients the reference holds.
    ///
    /// The `R` row is the only width-33 field and it sits at index `D` of the
    /// witness vector — the two things a >32-bit unpack bug or an off-by-one
    /// row index destroys first. Both are pinned here to values read out of the
    /// reference's own `coin_t` (see `testdata/README.md`).
    #[test]
    fn oracle_fields_match_reference() {
        let coin = Coin::from_bytes(ORACLE_COIN).expect("decode");
        assert_eq!(
            &coin.r[0][..8],
            &[1205041215, 755116140, -1930127605, 1269127763, -498339483, -85720365, 637041419, -731474421]
        );
        assert_eq!(
            &coin.z[0][..8],
            &[-178, 15, -435, 133, -399, 335, 120, 44]
        );
        assert_eq!(
            &coin.u[0][..4],
            &[403406537, 408091739, 195186048, 42176822]
        );
        assert_eq!(&coin.t1[0][..4], &[63296, 185944, 313924, 415746]);
    }

    /// The reference's own mask bytes open the reference's own coin.
    ///
    /// This is the decisive check on the mask encoding: `R`, `t1` and `u` are
    /// committed through rows `D..M`, decoded with the reference's `set_mask`
    /// bit layout. Decoding the mask as little-endian integers instead produces
    /// a different `u` and fails here even though self-round-trips still pass.
    #[test]
    fn opens_the_oracle_coin() {
        let ctx = LactContext::lab();
        let coin = Coin::from_bytes(ORACLE_COIN).expect("decode");

        let text = include_str!("testdata/oracle_coin_opening.txt");
        let mut value = 0u64;
        let mut mask = [[0u8; MASK_ROW_BYTES]; M - D];
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some("value"), Some(v)) => value = v.parse().expect("value"),
                (Some("mask"), Some(hex)) => {
                    assert_eq!(hex.len(), MASK_ROW_BYTES * (M - D) * 2, "mask length");
                    for (i, byte) in mask.iter_mut().flatten().enumerate() {
                        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex");
                    }
                }
                _ => {}
            }
        }
        assert_eq!(value, 1_000_000);
        coin.open(&ctx, value, &mask).expect("reference mask must open");
    }

    /// The pure-Rust verifier accepts a coin the C reference produced.
    #[test]
    fn verifies_the_oracle_coin() {
        let ctx = LactContext::lab();
        let coin = Coin::from_bytes(ORACLE_COIN).expect("decode oracle coin");
        assert_eq!(coin.to_bytes().expect("encode"), ORACLE_COIN);
        coin.verify(&ctx).expect("oracle coin must verify");
    }

    /// Flipping one byte in any field breaks verification.
    #[test]
    fn corrupted_fields_are_rejected() {
        let ctx = LactContext::lab();
        let base = Coin::from_bytes(ORACLE_COIN).expect("decode");
        base.verify(&ctx).expect("baseline");

        let u_at = X2_LEN;
        let t1_at = u_at + packed_len(U_BOUND_BYTE) * RANK;
        let hint_at = t1_at + packed_len(T1_BOUND_BYTE) * RANK;
        let z_at = hint_at + packed_len(HINT_BOUND_BYTE) * RANK;
        let r_at = z_at + packed_len(Z_BOUND_BYTE) * L;

        // A hint block's byte 0 is the sign plane. Flipping the *sign* of an
        // all-zero hint row yields -0, which is not observable, so the hint
        // corruption targets byte 1 (magnitude plane) instead: there it turns a
        // 0 into +/-1 and changes the recomputed t2.
        for at in [0, u_at, t1_at, hint_at + 1, z_at, r_at] {
            let mut bytes = ORACLE_COIN.to_vec();
            bytes[at] ^= 0x01;
            match Coin::from_bytes(&bytes) {
                Err(_) => {}
                Ok(c) => assert_eq!(
                    c.verify(&ctx),
                    Err(LactError::InvalidProof),
                    "flip at {at} was accepted"
                ),
            }
        }
    }

    /// Wrong lengths are refused before any allocation.
    #[test]
    fn wrong_lengths_are_rejected() {
        let short = &ORACLE_COIN[..ORACLE_COIN.len() - 1];
        assert_eq!(Coin::from_bytes(short).err(), Some(LactError::Length));
        let mut long = ORACLE_COIN.to_vec();
        long.push(0);
        assert_eq!(Coin::from_bytes(&long).err(), Some(LactError::Length));
        assert_eq!(Coin::from_bytes(&[]).err(), Some(LactError::Length));
    }

    /// Minting is deterministic and opens for its own value.
    #[test]
    fn mint_round_trip() {
        let ctx = LactContext::lab();
        for v in [0u64, 1, 1_000_000, u32::MAX as u64] {
            let c = Coin::mint(&ctx, v);
            assert_eq!(c.value(), Some(v));
            c.verify(&ctx).expect("minted coin");
        }
    }

    /// A different value does not open the commitment.
    #[test]
    fn wrong_value_is_rejected() {
        let ctx = LactContext::lab();
        let c = Coin::mint(&ctx, 42);
        let empty = [[0u8; MASK_ROW_BYTES]; M - D];
        assert_eq!(c.open(&ctx, 43, &empty), Err(LactError::InvalidProof));
    }

    /// `create` output survives the wire form and verifies and opens.
    ///
    /// Covers the extremes this engine can actually prove: zero, one, a
    /// multi-bit amount, and a value above 32 bits. `u32::MAX` is deliberately
    /// absent — see [`create_is_bounded_for_dense_values`] for why it cannot be
    /// proven at all within any sane budget.
    #[test]
    fn create_round_trip() {
        let ctx = LactContext::lab();
        let values = [0u64, 1, 3, 1_000_000, 1u64 << 60];
        for (n, v) in values.iter().enumerate() {
            let mut rng = TestRng::new(0x5EED_0000 + n as u64);
            let (coin, opening) = Coin::create(&ctx, *v, &mut rng).expect("create");
            assert_eq!(opening.value, *v);

            let bytes = coin.to_bytes().expect("encode");
            assert_eq!(bytes.len(), crate::core::lact::params::PACKED_COIN_BYTES);
            let back = Coin::from_bytes(&bytes).expect("decode");
            back.verify(&ctx).expect("created coin must verify");
            back.open(&ctx, *v, &opening.mask).expect("must open");
        }
    }

    /// A wrong value or a wrong mask fails to open a created coin.
    #[test]
    fn wrong_opening_is_rejected() {
        let ctx = LactContext::lab();
        let mut rng = TestRng::new(7);
        let (coin, opening) = Coin::create(&ctx, 1_234_567, &mut rng).expect("create");

        assert_eq!(
            coin.open(&ctx, opening.value + 1, &opening.mask),
            Err(LactError::InvalidProof)
        );

        let mut bad = opening.mask;
        bad[0][0] ^= 0x01;
        assert_eq!(
            coin.open(&ctx, opening.value, &bad),
            Err(LactError::InvalidProof)
        );
    }

    /// The rejection loop is bounded and reports exhaustion instead of spinning.
    ///
    /// Runs a reduced cap: the cap is a constant, and the point of the test is
    /// that hitting it returns an error rather than looping. Exercising all
    /// [`MAX_REJECTION_ITERS`] attempts would cost minutes of NTTs under
    /// `cargo test`, so the loop count is injected.
    #[test]
    fn rejection_is_bounded() {
        let ctx = LactContext::lab();
        let mut rng = MaxMaskRng;
        assert_eq!(
            create_bounded(&ctx, 0, &mut rng, 3).err(),
            Some(LactError::RejectionExhausted)
        );
    }

    /// Reports median `create` and `verify` timings on this host.
    ///
    /// Not an assertion about speed — the numbers are printed for
    /// `docs/LACT_BENCHMARKS.md`, which is measured with
    /// `cargo test --lib core::lact --release -- --nocapture`. `v = 1` is used
    /// because creation cost is exponential in value popcount (finding
    /// F-LACT-2); timing a dense value would measure the rejection loop, not
    /// the arithmetic.
    #[test]
    fn timing_report() {
        use std::time::Instant;

        let ctx = LactContext::lab();
        let reps = 10usize;
        let mut create_ms = Vec::with_capacity(reps);
        let mut verify_ms = Vec::with_capacity(reps);
        let mut coins = Vec::with_capacity(reps);

        for n in 0..reps {
            let mut rng = TestRng::new(0x1234_5678 + n as u64);
            let start = Instant::now();
            let (coin, _opening) = Coin::create(&ctx, 1, &mut rng).expect("create");
            create_ms.push(start.elapsed().as_secs_f64() * 1e3);
            coins.push(coin);
        }
        for coin in &coins {
            let start = Instant::now();
            coin.verify(&ctx).expect("verify");
            verify_ms.push(start.elapsed().as_secs_f64() * 1e3);
        }

        let median = |v: &mut Vec<f64>| {
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            v[v.len() / 2]
        };
        let (c_med, c_min, c_max) = (median(&mut create_ms), create_ms[0], create_ms[reps - 1]);
        let (v_med, v_min, v_max) = (median(&mut verify_ms), verify_ms[0], verify_ms[reps - 1]);
        println!(
            "core::lact {} reps: create(v=1) median {c_med:.2} ms (min {c_min:.2}, max {c_max:.2}); \
             verify median {v_med:.2} ms (min {v_min:.2}, max {v_max:.2})",
            reps
        );

        // The value the reference could not prove at all, to show the cost is
        // flat in popcount after the F-LACT-2 clamp.
        let mut dense = Vec::with_capacity(5);
        for n in 0..5u64 {
            let mut rng = TestRng::new(0xFEED_0000 + n);
            let start = Instant::now();
            Coin::create(&ctx, u32::MAX as u64, &mut rng).expect("create");
            dense.push(start.elapsed().as_secs_f64() * 1e3);
        }
        println!(
            "core::lact 5 reps: create(v=u32::MAX, popcount 32) median {:.2} ms (min {:.2}, max {:.2})",
            median(&mut dense),
            dense[0],
            dense[4]
        );
    }

    /// Dense values prove first time.
    ///
    /// Regression for finding F-LACT-2. The reference sampler leaves value-mask
    /// coefficients at `ALPHA - 1` for set bits, so its responses reach `ALPHA`
    /// and the `|z_i| < ALPHA - 1` check rejects; acceptance is about
    /// `0.65^popcount(value)`, so `u32::MAX` (32 set bits) never terminates —
    /// measured, not inferred: a 90-second run of the C `lactx_coin_create`
    /// with `0xFFFFFFFF` returned nothing. After clamping both branches to 509
    /// no response can reach the bound, so the cost is flat in popcount.
    #[test]
    fn create_proves_dense_values() {
        let ctx = LactContext::lab();
        for (n, v) in [u32::MAX as u64, (1u64 << 60) - 1].into_iter().enumerate() {
            let mut rng = TestRng::new(0xD3E5_0000 + n as u64);
            let (coin, opening) = Coin::create(&ctx, v, &mut rng).expect("dense value must prove");
            let bytes = coin.to_bytes().expect("encode");
            let back = Coin::from_bytes(&bytes).expect("decode");
            back.verify(&ctx).expect("dense coin must verify");
            back.open(&ctx, v, &opening.mask).expect("dense coin must open");
        }
    }

    /// The public entry point keeps the pinned hard cap.
    #[test]
    fn create_uses_the_pinned_cap() {
        // One call site: `create` delegates with `MAX_REJECTION_ITERS`. The cap
        // no longer fires for any representable value, but it is what turns a
        // future sampler regression into an error instead of a consensus stall.
        assert_eq!(MAX_REJECTION_ITERS, 4096);
    }
}
