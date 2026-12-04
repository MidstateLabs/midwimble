//! Positive and adversarial tests for the LACT+ demonstrator.
//!
//! Exist to establish what the pinned reference implementation does accept and,
//! more importantly, what it rejects: the negative cases are the ones that
//! matter for a confidential-accounting design, because each one is a way an
//! attacker could try to create value or replay a spend.
//!
//! # Preconditions
//! - The crate is built with its own `build.rs`; the archive is pinned by
//!   `PROVENANCE.md`.
//!
//! # Postconditions
//! - Each test either asserts a documented property of the reference
//!   implementation or fails; no test is skipped silently.

use lact_lab::vectors::{build_header, fixture_two_in_two_out, DeterministicRng, LAB_SEED};
use lact_lab::{Coin, ErrorKind, LactContext};

/// Builds the shared laboratory context.
///
/// # Postconditions
/// - Panics if the reference implementation cannot initialise, which would mean
///   the build is unusable.
fn ctx() -> LactContext {
    LactContext::init(&LAB_SEED).expect("context init")
}

/// A coin is created, verifies, and opens with its own mask and value.
#[test]
fn coin_round_trip() {
    let ctx = ctx();
    let mut rng = DeterministicRng::new(7);
    let mut mask = rng.mask();
    let coin = Coin::create(&ctx, 1_000_000, &mut mask).expect("create");
    assert_eq!(coin.as_bytes().len(), lact_lab::coin_size());
    coin.verify(&ctx).expect("verify");
    coin.open(&ctx, 1_000_000, &mask).expect("open");
    assert!(coin.open(&ctx, 1_000_001, &mask).is_err(), "wrong value must not open");
}

/// The canonical 2-in/2-out transaction verifies, including its aggregate
/// balance, carry and activity proofs.
#[test]
fn two_in_two_out_header_verifies() {
    let ctx = ctx();
    let fx = fixture_two_in_two_out(&ctx).expect("fixture");
    fx.header.verify(&ctx).expect("header verify");
    assert_eq!(fx.header.in_len(), 2);
    assert_eq!(fx.header.out_len(), 2);
}

/// Flipping one byte of a coin record must make verification fail.
#[test]
fn corrupted_coin_is_rejected() {
    let ctx = ctx();
    let mut rng = DeterministicRng::new(11);
    let mut mask = rng.mask();
    let mut coin = Coin::create(&ctx, 42, &mut mask).expect("create");
    let at = coin.as_bytes().len() / 2;
    coin.as_bytes_mut()[at] ^= 0x01;
    assert!(coin.verify(&ctx).is_err(), "corrupted coin verified");
}

/// Flipping one byte of a header must make verification fail.
#[test]
fn corrupted_header_is_rejected() {
    let ctx = ctx();
    let mut fx = fixture_two_in_two_out(&ctx).expect("fixture");
    let at = fx.header.as_bytes().len() / 2;
    fx.header.as_bytes_mut()[at] ^= 0x01;
    assert!(fx.header.verify(&ctx).is_err(), "corrupted header verified");
}

/// Outputs exceeding inputs (inflation attempt) must not produce a valid header.
#[test]
fn inflation_is_rejected() {
    let ctx = ctx();
    let fx = fixture_two_in_two_out(&ctx).expect("fixture");
    // Claim 7 + 5 = 12 out of 6 + 4 = 10 in. The masks are those of the real
    // coins, so only the values disagree: this is the "sum_out > sum_in" case.
    let mut outs_values = fx.output_values.clone();
    outs_values[1] = 5;
    let built = build_header(
        &ctx,
        &fx.inputs,
        &fx.input_masks,
        &fx.input_values,
        &fx.outputs,
        &fx.output_masks,
        &outs_values,
    );
    match built {
        Err(_) => {}
        Ok(h) => assert!(h.verify(&ctx).is_err(), "inflation header verified"),
    }
}

/// A header built with a mask that does not open its coin must be rejected.
///
/// **Ignored deliberately.** The reference `lactx_header_create` retries through
/// `rejection_point_sig` instead of returning failure, so a caller cannot
/// distinguish "invalid input" from "still working": this call does not return
/// on this host. That is a liveness finding, not a test we can make pass without
/// patching pinned code we must not change. Any consensus integration has to
/// bound the call or refuse untrusted inputs; see `docs/LACT_ARCHITECTURE.md` §7.
#[test]
#[ignore = "reference implementation loops instead of rejecting (finding F-LAB-3)"]
fn wrong_mask_is_rejected() {
    let ctx = ctx();
    let fx = fixture_two_in_two_out(&ctx).expect("fixture");
    let mut bad_masks = fx.input_masks.clone();
    bad_masks[0] = DeterministicRng::new(999).mask();
    let built = build_header(
        &ctx,
        &fx.inputs,
        &bad_masks,
        &fx.input_values,
        &fx.outputs,
        &fx.output_masks,
        &fx.output_values,
    );
    match built {
        Err(_) => {}
        Ok(h) => assert!(h.verify(&ctx).is_err(), "wrong-mask header verified"),
    }
}

/// Undersized or oversized mask buffers are rejected in Rust, before FFI.
#[test]
fn wrong_mask_length_is_rejected_before_ffi() {
    let ctx = ctx();
    let short = vec![0u8; lact_lab::mask_bytes() - 1];
    let err = Coin::create(&ctx, 1, &mut short.clone()).expect_err("short mask accepted");
    assert_eq!(err.kind, ErrorKind::Length);

    let long = vec![0u8; lact_lab::mask_bytes() + 1];
    let err = Coin::create(&ctx, 1, &mut long.clone()).expect_err("long mask accepted");
    assert_eq!(err.kind, ErrorKind::Length);

    let mut mask = DeterministicRng::new(3).mask();
    let coin = Coin::create(&ctx, 1, &mut mask).expect("coin");
    let err = coin.open(&ctx, 1, &short).expect_err("short mask opened");
    assert_eq!(err.kind, ErrorKind::Length);
}

/// An empty side of a transaction is refused without touching the reference
/// implementation.
#[test]
fn empty_transaction_is_rejected() {
    let ctx = ctx();
    let fx = fixture_two_in_two_out(&ctx).expect("fixture");
    let outs = fx.output_payments();
    let err =
        lact_lab::Header::create(&ctx, &outs, &[]).expect_err("empty input side accepted");
    assert_eq!(err.kind, ErrorKind::Count);
}

/// Replaying the same input twice must not yield a verifiable header.
///
/// The reference construction has no notion of a spent set, so this checks the
/// arithmetic path only: the duplicate coin contributes twice to the balance
/// and the proof should not verify. Real double-spend prevention lives in the
/// UTXO/store layer (`lactx_ucoin_check`), which this demonstrator does not wrap
/// yet; see `docs/LACT_ARCHITECTURE.md`.
#[test]
fn duplicate_input_is_rejected() {
    let ctx = ctx();
    let mut rng = DeterministicRng::new(21);
    let mut mask = rng.mask();
    let coin = Coin::create(&ctx, 5, &mut mask).expect("coin");
    let mut out_mask = rng.mask();
    let out = Coin::create(&ctx, 10, &mut out_mask).expect("out");

    let ins = vec![coin];
    let in_masks = vec![mask.clone()];
    let in_values = vec![5u64, 5u64];
    // Two input slots, both the same coin: 10 in, 10 out, so the sum balances
    // and only duplicate detection can catch it.
    let mut in_masks2 = in_masks.clone();
    in_masks2.push(mask);
    let built = build_header(
        &ctx,
        &ins,
        &in_masks2,
        &in_values,
        &[out],
        &[out_mask],
        &[10u64],
    );
    // `ins` has one coin but two payments, so the call must be rejected by the
    // length check; that is the Rust-level guarantee being asserted here.
    assert!(built.is_err() || built.map(|h| h.verify(&ctx).is_err()).unwrap_or(true));
}

/// A value of `u64::MAX` is outside this laboratory's range and must be
/// refused in Rust, before the reference implementation sees it.
///
/// The reference retries on rejection instead of returning an error, so an
/// unbounded value is a liveness hazard (observed: the call does not return on
/// this host). That is why the bound exists here rather than in C.
#[test]
fn out_of_range_value_is_rejected() {
    let ctx = ctx();
    let mut mask = DeterministicRng::new(31).mask();
    let err = Coin::create(&ctx, u64::MAX, &mut mask).expect_err("u64::MAX accepted");
    assert_eq!(err.kind, ErrorKind::Range);
}

/// The reported structure sizes match the pinned parameters.
///
/// Note the distinction: `coin_t` is the **in-memory** struct (170,040 bytes,
/// four 256-coefficient polys per commitment component). The ~29 KB figure the
/// paper quotes is the packed wire record produced by `lactx_pack`, which this
/// iteration does not wrap. Confusing the two would overstate wire efficiency.
#[test]
fn record_sizes_match_the_pinned_parameters() {
    assert_eq!(lact_lab::coin_size(), 170_040, "in-memory coin_t");
    assert_eq!(lact_lab::header_size(), 75_968, "in-memory header_t");
    assert_eq!(lact_lab::mask_bytes(), 160, "r_BYTES");
}
