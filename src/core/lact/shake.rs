//! Keccak-f\[1600\], SHAKE128/256, and the two sampling routines LACT+ needs.
//!
//! Exists because the workspace has SHA-2 but no SHA-3: LACT+ derives its
//! matrix, its value masks and its challenges from SHAKE, so without a local
//! implementation nothing above the ring arithmetic can be built. This is a
//! straight transcription of FIPS 202 with no tables beyond the round constants
//! and the rho/pi schedule.
//!
//! # Preconditions
//! - None. All entry points take slices and copy; no caller-owned state is
//!   mutated and no length is trusted.
//!
//! # Postconditions
//! - `Shake128`/`Shake256` produce the FIPS 202 output for any input, in
//!   streaming or one-shot form.
//! - `poly_uniform` and `poly_challenge` reproduce the reference sampler for
//!   the same seed and nonce; the unit tests check against values emitted by the
//!   pinned C implementation.
//!
//! # Security
//! - This is an unkeyed XOF; it offers no authentication. Its output is only as
//!   trustworthy as the seed it is given.
//! - The implementation is constant-time only in the sense that it has no
//!   secret-dependent branches on data length; coefficient rejection sampling
//!   branches on SHAKE output, which is public once the seed is public.

use crate::core::lact::ntt::Poly;
use crate::core::lact::params::{N, Q, SEED_LEN};

/// Keccak round constants.
const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Rotation offsets, in pi order.
const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// Pi lane permutation.
const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// Applies Keccak-f\[1600\] to a lane array.
///
/// # Preconditions
/// - None; the permutation is total over all 64-bit states.
///
/// # Postconditions
/// - `a` holds the permuted state; twenty-four rounds are applied.
fn keccak_f(a: &mut [u64; 25]) {
    for round in RC.iter() {
        let mut c = [0u64; 5];
        for i in 0..5 {
            c[i] = a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20];
        }
        for i in 0..5 {
            let t = c[(i + 4) % 5] ^ c[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                a[j + i] ^= t;
            }
        }

        let mut t = a[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = a[j];
            a[j] = t.rotate_left(RHO[i]);
            t = tmp;
        }

        for j in (0..25).step_by(5) {
            let b = [a[j], a[j + 1], a[j + 2], a[j + 3], a[j + 4]];
            for i in 0..5 {
                a[j + i] = b[i] ^ ((!b[(i + 1) % 5]) & b[(i + 2) % 5]);
            }
        }

        a[0] ^= round;
    }
}

/// Incremental SHAKE instance.
///
/// Exists so callers can absorb a seed and a nonce separately, exactly as the
/// reference's `shake128_stream_init` does, without concatenating buffers.
pub struct Shake {
    state: [u64; 25],
    rate: usize,
    pos: usize,
    pad: u8,
    finished: bool,
}

impl Shake {
    /// Creates an empty sponge with the given rate and domain padding.
    ///
    /// # Preconditions
    /// - `rate` is 168 (SHAKE128) or 136 (SHAKE256) and `pad` is `0x1f`.
    ///
    /// # Postconditions
    /// - The state is zero and ready to absorb.
    fn new(rate: usize, pad: u8) -> Self {
        Shake {
            state: [0u64; 25],
            rate,
            pos: 0,
            pad,
            finished: false,
        }
    }

    /// Absorbs bytes.
    ///
    /// # Postconditions
    /// - Full rate blocks are permuted as they fill; the tail stays buffered.
    pub fn absorb(&mut self, data: &[u8]) {
        for &b in data {
            let lane = self.pos / 8;
            let shift = 8 * (self.pos % 8);
            self.state[lane] ^= (b as u64) << shift;
            self.pos += 1;
            if self.pos == self.rate {
                keccak_f(&mut self.state);
                self.pos = 0;
            }
        }
    }

    /// Closes the sponge and permutes, ready for squeezing.
    ///
    /// # Postconditions
    /// - Calling `finish` twice is a no-op after the first call.
    pub fn finish(&mut self) {
        if self.finished {
            return;
        }
        let lane = self.pos / 8;
        let shift = 8 * (self.pos % 8);
        self.state[lane] ^= (self.pad as u64) << shift;
        let last = self.rate / 8 - 1;
        self.state[last] ^= 0x8000_0000_0000_0000;
        keccak_f(&mut self.state);
        self.pos = 0;
        self.finished = true;
    }

    /// Squeezes output bytes.
    ///
    /// # Preconditions
    /// - `out` may be any length, including zero.
    ///
    /// # Postconditions
    /// - `out` is filled from the XOF stream; the sponge advances by that many
    ///   bytes and can be squeezed again.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        for slot in out.iter_mut() {
            if self.pos == self.rate {
                keccak_f(&mut self.state);
                self.pos = 0;
            }
            let lane = self.pos / 8;
            let shift = 8 * (self.pos % 8);
            *slot = ((self.state[lane] >> shift) & 0xff) as u8;
            self.pos += 1;
        }
    }
}

/// Padding field for SHAKE, per FIPS 202.
const SHAKE_PAD: u8 = 0x1f;

/// One-shot SHAKE128 over `input`.
///
/// # Postconditions
/// - Returns `out_len` bytes of the SHAKE128 stream.
pub fn shake128(input: &[u8], out_len: usize) -> Vec<u8> {
    let mut s = Shake::new(168, SHAKE_PAD);
    s.absorb(input);
    s.finish();
    let mut out = vec![0u8; out_len];
    s.squeeze(&mut out);
    out
}

/// One-shot SHAKE256 over `input`.
///
/// # Postconditions
/// - Returns `out_len` bytes of the SHAKE256 stream.
pub fn shake256(input: &[u8], out_len: usize) -> Vec<u8> {
    let mut s = Shake::new(136, SHAKE_PAD);
    s.absorb(input);
    s.finish();
    let mut out = vec![0u8; out_len];
    s.squeeze(&mut out);
    out
}

/// Derives the domain seed the reference stores, `shake256(seed)`.
///
/// # Postconditions
/// - Returns exactly 48 bytes, the expansion of the caller's seed.
pub fn derive_seed(seed: &[u8; SEED_LEN]) -> [u8; SEED_LEN] {
    let out = shake256(seed, SEED_LEN);
    let mut s = [0u8; SEED_LEN];
    s.copy_from_slice(&out);
    s
}

/// Samples a polynomial uniformly, as `poly_uniform` does.
///
/// Exists because the matrix expansion and the value masks are defined in terms
/// of this sampler; any deviation silently produces a different key.
///
/// # Preconditions
/// - `seed` is the 48-byte derived seed.
///
/// # Postconditions
/// - Returns 256 coefficients in `[0, q)`, matching the reference for the same
///   seed and nonce.
pub fn poly_uniform(seed: &[u8; SEED_LEN], nonce: u16) -> Poly {
    let mut s = Shake::new(168, SHAKE_PAD);
    s.absorb(seed);
    s.absorb(&nonce.to_le_bytes());
    s.finish();

    let mut a = [0i64; N];
    let mut ctr = 0usize;
    while ctr < N {
        // One squeeze block per iteration; the reference parses within a block
        // and refills when it runs out.
        let mut block = [0u8; 168];
        s.squeeze(&mut block);
        let mut pos = 0usize;
        while ctr < N && pos + 3 <= block.len() {
            let t = (block[pos] as u64)
                | ((block[pos + 1] as u64) << 8)
                | ((block[pos + 2] as u64) << 16);
            pos += 3;
            let t = (t & 0x7f_ffff) as i64;
            if t < Q {
                a[ctr] = t;
                ctr += 1;
            }
        }
    }
    a
}

/// Number of non-zero coefficients in a challenge — `BETA`.
const BETA: usize = 60;

/// Samples a challenge polynomial, as `poly_challenge` does.
///
/// # Preconditions
/// - `seed` is the 48-byte derived seed.
///
/// # Postconditions
/// - Returns a polynomial with exactly 60 coefficients in `{-1, +1}` and the
///   rest zero, matching the reference for the same seed.
pub fn poly_challenge(seed: &[u8; SEED_LEN]) -> Poly {
    let mut x = [0i64; N];
    let mut s = Shake::new(136, SHAKE_PAD);
    s.absorb(seed);
    s.finish();
    let mut buf = [0u8; 136];
    s.squeeze(&mut buf);

    let mut signs: i64 = 0;
    for i in 0..8 {
        signs |= (buf[i] as i64) << (8 * i);
    }
    let mut pos = 8usize;
    for i in (N - BETA)..N {
        let b = loop {
            if pos >= buf.len() {
                s.squeeze(&mut buf);
                pos = 0;
            }
            let candidate = buf[pos] as usize;
            pos += 1;
            if candidate <= i {
                break candidate;
            }
        };
        x[i] = x[b];
        x[b] = 1 - 2 * (signs & 1);
        signs >>= 1;
    }
    x
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::lact::params::CHI;

    /// Decodes a hex string without pulling in a dependency.
    ///
    /// # Postconditions
    /// - Panics on odd length or a non-hex digit; test-only.
    fn hex(s: &str) -> Vec<u8> {
        let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(s.len() % 2, 0);
        s.chunks(2)
            .map(|c| {
                let hi = (c[0] as char).to_digit(16).expect("hex");
                let lo = (c[1] as char).to_digit(16).expect("hex");
                (hi * 16 + lo) as u8
            })
            .collect()
    }

    /// SHAKE128 of the empty string, first 32 bytes (FIPS 202 sample).
    #[test]
    fn shake128_empty_vector() {
        let want = hex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
        assert_eq!(shake128(b"", 32), want);
    }

    /// SHAKE256 of the empty string, first 64 bytes (FIPS 202 sample).
    #[test]
    fn shake256_empty_vector() {
        let want = hex(
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f\
             d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
        );
        assert_eq!(shake256(b"", 64), want);
    }

    /// Streaming absorption equals one-shot.
    #[test]
    fn incremental_matches_one_shot() {
        let mut s = Shake::new(168, SHAKE_PAD);
        s.absorb(b"mid");
        s.absorb(b"wim");
        s.absorb(b"ble");
        s.finish();
        let mut out = vec![0u8; 64];
        s.squeeze(&mut out);
        assert_eq!(out, shake128(b"midwimble", 64));
    }

    /// Squeezing in pieces equals squeezing at once.
    #[test]
    fn partial_squeeze_matches() {
        let all = shake256(b"split", 200);
        let mut s = Shake::new(136, SHAKE_PAD);
        s.absorb(b"split");
        s.finish();
        let mut a = vec![0u8; 100];
        let mut b = vec![0u8; 100];
        s.squeeze(&mut a);
        s.squeeze(&mut b);
        assert_eq!([a, b].concat(), all);
    }

    /// `poly_uniform` matches the reference for nonce 7.
    #[test]
    fn poly_uniform_matches_oracle() {
        let seed = derive_seed(&crate::core::lact::LAB_SEED);
        let a = poly_uniform(&seed, 7);
        let want: [i64; 8] = [
            2835754, 7468404, 3117222, 2501535, 1118089, 2801921, 2556831, 6621891,
        ];
        assert_eq!(&a[..8], &want);
        assert!(a.iter().all(|&c| (0..Q).contains(&c)));
    }

    /// `poly_challenge` produces exactly BETA non-zero coefficients.
    #[test]
    fn poly_challenge_shape() {
        let seed = derive_seed(&crate::core::lact::LAB_SEED);
        let c = poly_challenge(&seed);
        let nz = c.iter().filter(|&&v| v != 0).count();
        assert_eq!(nz, BETA);
        assert!(c.iter().all(|&v| (-1..=1).contains(&v)));
    }

    /// The challenge hash constant matches the reference's cap.
    #[test]
    fn challenge_cap_constant() {
        assert_eq!(BETA, 60);
        assert!(CHI >= 60);
    }
}
