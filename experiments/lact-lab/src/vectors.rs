//! Deterministic vectors for the LACT+ demonstrator.
//!
//! Exists so every test and benchmark starts from the same context seed and
//! masks: a failure can then be reproduced exactly, and a byte flipped in a test
//! is the only difference from a passing run.
//!
//! # Preconditions
//! - A [`LactContext`] built from [`LAB_SEED`]; vectors built under a different
//!   seed are not interchangeable.
//!
//! # Postconditions
//! - [`fixture_two_in_two_out`] returns coins that each verify and a header that
//!   verifies, or an error; it never returns a partially built fixture.

use crate::{Coin, Error, Header, LactContext, Payment};

/// Fixed context seed for every vector in this crate.
///
/// # Postconditions
/// - 48 bytes, non-zero, and never used for anything but laboratory runs.
pub const LAB_SEED: [u8; 48] = *b"MIDWIMBLE-LACT-LAB-SEED-000000000000000000000000";

/// SplitMix64, used only to derive reproducible masks.
///
/// Exists to avoid a dependency on `rand` in a crate that must stay isolated
/// and auditable; it is not a cryptographic generator and must never be used to
/// produce real key material.
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    /// Creates a generator from a fixed state.
    ///
    /// # Postconditions
    /// - The same state always yields the same sequence.
    pub const fn new(state: u64) -> Self {
        DeterministicRng { state }
    }

    /// Returns the next 64-bit output.
    ///
    /// # Postconditions
    /// - Advances the internal state exactly once.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Fills and returns one mask row.
    ///
    /// # Postconditions
    /// - The row is [`crate::mask_bytes()`] long and drawn from the stream.
    pub fn mask(&mut self) -> Vec<u8> {
        let mut row = vec![0u8; crate::mask_bytes()];
        for chunk in row.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        row
    }
}

/// A complete two-in, two-out confidential transaction fixture.
///
/// Exists so positive tests, negative tests and benchmarks share one shape:
/// inputs of 6 and 4, outputs of 7 and 3 (no fee, because the reference
/// implementation has no fee field and requires exact balance).
pub struct Fixture {
    /// The two input coins, in spending order.
    pub inputs: Vec<Coin>,
    /// Mask rows for the inputs, parallel to `inputs`.
    pub input_masks: Vec<Vec<u8>>,
    /// Input values, parallel to `inputs`.
    pub input_values: Vec<u64>,
    /// The two output coins.
    pub outputs: Vec<Coin>,
    /// Mask rows for the outputs, parallel to `outputs`.
    pub output_masks: Vec<Vec<u8>>,
    /// Output values, parallel to `outputs`.
    pub output_values: Vec<u64>,
    /// The header proving balance, range and carries.
    pub header: Header,
}

impl Fixture {
    /// Borrows the inputs as header payments.
    ///
    /// # Postconditions
    /// - Returns one `Payment` per input, in the same order.
    pub fn input_payments(&self) -> Vec<Payment<'_>> {
        self.inputs
            .iter()
            .zip(&self.input_masks)
            .zip(&self.input_values)
            .map(|((coin, mask), &v)| Payment { coin, v, mask })
            .collect()
    }

    /// Borrows the outputs as header payments.
    ///
    /// # Postconditions
    /// - Returns one `Payment` per output, in the same order.
    pub fn output_payments(&self) -> Vec<Payment<'_>> {
        self.outputs
            .iter()
            .zip(&self.output_masks)
            .zip(&self.output_values)
            .map(|((coin, mask), &v)| Payment { coin, v, mask })
            .collect()
    }

    /// Returns the canonical packed bytes of the whole 2-in/2-out transaction.
    ///
    /// Exists so the demonstrator can report a real wire size instead of an
    /// in-memory struct size. The coins are included in full (a Midwimble
    /// transaction would reference spent coins by identifier, but the reference
    /// construction re-proves them), followed by the packed header.
    ///
    /// # Postconditions
    /// - The vector is `4 * packed_coin_size() + packed_header_size(2, 2)` long.
    pub fn packed_transaction(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            4 * crate::packed_coin_size() + crate::packed_header_size(2, 2),
        );
        for coin in self.inputs.iter().chain(self.outputs.iter()) {
            out.extend_from_slice(&coin.packed());
        }
        out.extend_from_slice(&self.header.packed());
        out
    }
}

/// Builds the canonical 2-in/2-out fixture (6 + 4 in, 7 + 3 out, no fee).
///
/// # Preconditions
/// - `ctx` is a context built from [`LAB_SEED`].
///
/// # Postconditions
/// - Every returned coin verifies and the header verifies, or `Err` is
///   returned and nothing is handed back.
pub fn fixture_two_in_two_out(ctx: &LactContext) -> Result<Fixture, Error> {
    let mut rng = DeterministicRng::new(0x5EED_1234_ABCD_0001);
    let mut make = |v: u64| -> Result<(Coin, Vec<u8>), Error> {
        let mut mask = rng.mask();
        let coin = Coin::create(ctx, v, &mut mask)?;
        Ok((coin, mask))
    };

    let (in0, in0_mask) = make(6)?;
    let (in1, in1_mask) = make(4)?;
    let (out0, out0_mask) = make(7)?;
    let (out1, out1_mask) = make(3)?;

    let inputs = vec![in0, in1];
    let input_masks = vec![in0_mask, in1_mask];
    let input_values = vec![6u64, 4u64];
    let outputs = vec![out0, out1];
    let output_masks = vec![out0_mask, out1_mask];
    // 10 in, 10 out. The reference has no fee field and rejects any header whose
    // sums differ, so every fixture here is zero-fee (see finding F-LAB-1).
    let output_values = vec![7u64, 3u64];

    let header = build_header(
        ctx,
        &inputs,
        &input_masks,
        &input_values,
        &outputs,
        &output_masks,
        &output_values,
    )?;

    Ok(Fixture {
        inputs,
        input_masks,
        input_values,
        outputs,
        output_masks,
        output_values,
        header,
    })
}

/// Builds a header over explicit coin/value/mask arrays.
///
/// Exists so negative tests can assemble sums that do not balance without
/// duplicating the plumbing in `Header::create`.
///
/// # Preconditions
/// - `out_masks`/`in_masks` are parallel to `outs`/`ins`.
///
/// # Postconditions
/// - Returns the header or the construction's rejection; inputs are untouched.
#[allow(clippy::too_many_arguments)]
pub fn build_header(
    ctx: &LactContext,
    ins: &[Coin],
    in_masks: &[Vec<u8>],
    in_values: &[u64],
    outs: &[Coin],
    out_masks: &[Vec<u8>],
    out_values: &[u64],
) -> Result<Header, Error> {
    let i: Vec<Payment<'_>> = ins
        .iter()
        .zip(in_masks)
        .zip(in_values)
        .map(|((coin, mask), &v)| Payment { coin, v, mask })
        .collect();
    let o: Vec<Payment<'_>> = outs
        .iter()
        .zip(out_masks)
        .zip(out_values)
        .map(|((coin, mask), &v)| Payment { coin, v, mask })
        .collect();
    Header::create(ctx, &o, &i)
}
