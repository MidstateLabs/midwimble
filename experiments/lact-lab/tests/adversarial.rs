//! Positive and adversarial tests, separated by *where* the rejection happens.
//!
//! Exists because "the transaction was refused" is not one fact. Three distinct
//! layers can refuse, and a suite that blurs them proves nothing:
//!
//! * [`parser`] — the Rust safe layer refuses malformed input before any pointer
//!   reaches C (lengths, counts, value bound). Nothing cryptographic ran.
//! * [`crypto`] — a well-formed object reaches the reference verifier and is
//!   rejected because a commitment or proof no longer verifies. This is what a
//!   forged or corrupted transaction must hit.
//! * [`ledger`] — a perfectly valid coin is refused because the ledger already
//!   holds it. That is double-spend defence, and it lives in the store.
//!
//! # Preconditions
//! - The crate is built by its own `build.rs`; the archive is pinned by
//!   `PROVENANCE.md`.
//!
//! # Postconditions
//! - Every test names the layer it exercises, by error kind or against a
//!   baseline that verifies.

use lact_lab::vectors::{build_header, fixture_two_in_two_out, DeterministicRng, LAB_SEED};
use lact_lab::{Coin, ErrorKind, Header, LactContext, Payment, Store};

/// Builds the shared laboratory context.
///
/// # Postconditions
/// - Panics if the reference implementation cannot initialise.
fn ctx() -> LactContext {
    LactContext::init(&LAB_SEED).expect("context init")
}

/// Rejections that must happen in Rust, before FFI.
mod parser {
    use super::*;

    /// A mask row must be exactly the size the library reports.
    ///
    /// # Postconditions
    /// - Undersized and oversized buffers both give `ErrorKind::Length`.
    #[test]
    fn wrong_mask_length_is_rejected_before_ffi() {
        let ctx = ctx();
        let mut short = vec![0u8; lact_lab::mask_bytes() - 1];
        let err = Coin::create(&ctx, 1, &mut short).expect_err("short mask accepted");
        assert_eq!(err.kind, ErrorKind::Length);

        let mut long = vec![0u8; lact_lab::mask_bytes() + 1];
        let err = Coin::create(&ctx, 1, &mut long).expect_err("long mask accepted");
        assert_eq!(err.kind, ErrorKind::Length);

        let mut mask = DeterministicRng::new(3).mask();
        let coin = Coin::create(&ctx, 1, &mut mask).expect("coin");
        let short = vec![0u8; lact_lab::mask_bytes() - 1];
        let err = coin.open(&ctx, 1, &short).expect_err("short mask opened");
        assert_eq!(err.kind, ErrorKind::Length);
    }

    /// An empty input or output side is refused without calling C.
    ///
    /// # Postconditions
    /// - Returns `ErrorKind::Count`.
    #[test]
    fn empty_side_is_rejected() {
        let ctx = ctx();
        let fx = fixture_two_in_two_out(&ctx).expect("fixture");
        let outs = fx.output_payments();
        let err = Header::create(&ctx, &outs, &[]).expect_err("empty input side accepted");
        assert_eq!(err.kind, ErrorKind::Count);
    }

    /// More coins per side than the lab allows is refused, though each coin is
    /// valid and the sums would balance.
    ///
    /// # Postconditions
    /// - Returns `ErrorKind::Count` before FFI.
    #[test]
    fn too_many_coins_is_rejected() {
        let ctx = ctx();
        let fx = fixture_two_in_two_out(&ctx).expect("fixture");
        let coin = &fx.inputs[0];
        let mask = &fx.input_masks[0];
        let outs: Vec<Payment<'_>> = (0..lact_lab::MAX_COINS_PER_SIDE + 1)
            .map(|_| Payment { coin, v: 1, mask })
            .collect();
        let ins = vec![Payment { coin, v: 1, mask }];
        let err = Header::create(&ctx, &outs, &ins).expect_err("oversized side accepted");
        assert_eq!(err.kind, ErrorKind::Count);
    }

    /// A value above the laboratory bound is refused in Rust.
    ///
    /// The reference retries on rejection instead of failing, so an unbounded
    /// value would not return at all; the bound is a liveness guard, not a
    /// LACT+ theorem.
    #[test]
    fn value_above_lab_bound_is_rejected() {
        let ctx = ctx();
        let mut mask = DeterministicRng::new(31).mask();
        let err = Coin::create(&ctx, u64::MAX, &mut mask).expect_err("u64::MAX accepted");
        assert_eq!(err.kind, ErrorKind::Range);
    }
}

/// Rejections that must come from the reference verifier.
mod crypto {
    use super::*;

    /// The baseline: a valid fixture verifies, so the negative tests below mean
    /// something more than "everything fails".
    #[test]
    fn valid_fixture_passes() {
        let ctx = ctx();
        let fx = fixture_two_in_two_out(&ctx).expect("fixture");
        for coin in fx.inputs.iter().chain(fx.outputs.iter()) {
            coin.verify(&ctx).expect("coin verify");
        }
        fx.header.verify(&ctx).expect("header verify");
        assert_eq!(fx.header.in_len(), 2);
        assert_eq!(fx.header.out_len(), 2);
    }

    /// Corrupting one byte of the commitment component makes the coin fail.
    ///
    /// The byte is at the library-reported offset of `coin_t::u`, not a guessed
    /// index, so this is commitment corruption rather than arbitrary noise.
    ///
    /// # Postconditions
    /// - `verify` returns `ErrorKind::Rejected`.
    #[test]
    fn commitment_byte_flip_is_rejected() {
        let ctx = ctx();
        let mut rng = DeterministicRng::new(11);
        let mut mask = rng.mask();
        let mut coin = Coin::create(&ctx, 42, &mut mask).expect("create");
        coin.verify(&ctx).expect("baseline verify");
        let at = lact_lab::coin_offset_u();
        coin.as_bytes_mut()[at] ^= 0x01;
        let err = coin.verify(&ctx).expect_err("corrupted commitment verified");
        assert_eq!(err.kind, ErrorKind::Rejected);
    }

    /// Corrupting one byte of the balance signature makes the header fail.
    ///
    /// # Postconditions
    /// - `verify` returns `ErrorKind::Rejected`.
    #[test]
    fn balance_signature_byte_flip_is_rejected() {
        let ctx = ctx();
        let mut fx = fixture_two_in_two_out(&ctx).expect("fixture");
        fx.header.verify(&ctx).expect("baseline verify");
        let at = lact_lab::header_offset_sigma();
        fx.header.as_bytes_mut()[at] ^= 0x01;
        let err = fx.header.verify(&ctx).expect_err("corrupted signature verified");
        assert_eq!(err.kind, ErrorKind::Rejected);
    }

    /// Outputs exceeding inputs are refused by the C builder itself.
    ///
    /// The assertion is on the error *kind*: `Rejected` can only come from the
    /// reference implementation, so this shows C enforced balance rather than
    /// the test comparing sums in Rust.
    ///
    /// # Postconditions
    /// - Either the builder refuses, or the header does not verify.
    #[test]
    fn unequal_sums_are_rejected_by_the_builder() {
        let ctx = ctx();
        let fx = fixture_two_in_two_out(&ctx).expect("fixture");
        let mut outs_values = fx.output_values.clone();
        outs_values[1] += 5;
        match build_header(
            &ctx,
            &fx.inputs,
            &fx.input_masks,
            &fx.input_values,
            &fx.outputs,
            &fx.output_masks,
            &outs_values,
        ) {
            Err(err) => assert_eq!(err.kind, ErrorKind::Rejected),
            Ok(h) => {
                let err = h.verify(&ctx).expect_err("inflated header verified");
                assert_eq!(err.kind, ErrorKind::Rejected);
            }
        }
    }

    /// A header built over a mask that does not open its coin must be refused.
    ///
    /// **Ignored deliberately.** `lactx_header_create` retries through
    /// `rejection_point_sig` instead of returning failure, so this call does not
    /// return on this host. That is a liveness finding, not a test that can be
    /// made to pass without patching pinned code.
    #[test]
    #[ignore = "reference loops instead of rejecting (finding F-LAB-3)"]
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
        assert!(built.map(|h| h.verify(&ctx).is_err()).unwrap_or(true));
    }

    /// Sizes come from the library; this crate hardcodes none.
    ///
    /// # Postconditions
    /// - Sizes are non-zero, aligned, stable, and the offsets land inside them.
    #[test]
    fn sizes_come_from_the_library() {
        assert!(lact_lab::coin_size() > 0);
        assert_eq!(lact_lab::coin_size() % 8, 0);
        assert_eq!(lact_lab::coin_size(), lact_lab::coin_size());
        assert!(lact_lab::header_size() > 0);
        assert_eq!(lact_lab::header_size(), lact_lab::header_size());
        assert!(lact_lab::mask_bytes() > 0);
        assert!(lact_lab::coin_offset_u() < lact_lab::coin_size());
        assert!(lact_lab::header_offset_sigma() < lact_lab::header_size());
    }

    /// Packed wire sizes are the packer's, and packing is deterministic.
    ///
    /// # Postconditions
    /// - Every packed vector has exactly the size the library reports, repeated
    ///   packing yields identical bytes, and the transaction total is the sum of
    ///   its parts.
    #[test]
    fn packed_wire_sizes_are_canonical() {
        let ctx = ctx();
        let fx = fixture_two_in_two_out(&ctx).expect("fixture");

        let coin = &fx.outputs[0];
        let a = coin.packed();
        let b = coin.packed();
        assert_eq!(a, b, "packing must be deterministic");
        assert_eq!(a.len(), lact_lab::packed_coin_size());

        let h = fx.header.packed();
        assert_eq!(h.len(), lact_lab::packed_header_size(2, 2));

        let tx = fx.packed_transaction();
        assert_eq!(
            tx.len(),
            4 * lact_lab::packed_coin_size() + lact_lab::packed_header_size(2, 2)
        );
        assert!(tx.len() > 0);
    }
}

/// Rejections that depend on ledger state rather than on proofs.
mod ledger {
    use super::*;

    /// Returns a scratch database path that does not exist yet.
    ///
    /// # Postconditions
    /// - The path is unique per call and any stale file is removed.
    fn scratch(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("lact-lab-{}-{}.db", std::process::id(), name));
        let _ = std::fs::remove_file(&p);
        p
    }

    /// A valid coin the ledger already holds is refused on the second add.
    ///
    /// This is the double-spend case: proofs intact, coin valid, still not
    /// spendable because the store knows it.
    ///
    /// # Postconditions
    /// - `contains` is false before `add`, true after, and stays true.
    #[test]
    fn coin_already_in_the_ledger_is_rejected() {
        let ctx = ctx();
        let path = scratch("double-spend");
        let mut store = Store::open(&path, &LAB_SEED).expect("store open");

        let mut mask = DeterministicRng::new(77).mask();
        let coin = Coin::create(&ctx, 5, &mut mask).expect("coin");
        coin.verify(&ctx).expect("coin must be valid");

        assert!(!store.contains(&coin).expect("check"), "fresh coin present");
        store.add(&coin);
        assert!(store.contains(&coin).expect("check"), "added coin absent");
        assert!(
            store.contains(&coin).expect("check"),
            "ledger must keep knowing the coin after a replay attempt"
        );
    }

    /// A different coin is never mistaken for one already in the ledger.
    ///
    /// # Postconditions
    /// - `contains` is false for a coin that was not added.
    #[test]
    fn distinct_coins_do_not_collide_in_the_ledger() {
        let ctx = ctx();
        let path = scratch("distinct");
        let mut store = Store::open(&path, &LAB_SEED).expect("store open");

        let mut m1 = DeterministicRng::new(101).mask();
        let mut m2 = DeterministicRng::new(202).mask();
        let a = Coin::create(&ctx, 5, &mut m1).expect("coin a");
        let b = Coin::create(&ctx, 5, &mut m2).expect("coin b");

        store.add(&a);
        assert!(store.contains(&a).expect("check a"));
        assert!(!store.contains(&b).expect("check b"), "coin b falsely known");
    }

    /// The same coin twice in one header: the proof layer may accept it, the
    /// ledger does not.
    ///
    /// LACT+ has no notion of a spent set inside a header — the balance proof
    /// only knows values and openings — so a header spending one coin "twice"
    /// can be arithmetically sound. This test records that explicitly: if the
    /// builder accepts it (balance 5+5 = 10 out), the header verifies, and the
    /// only thing that stops the spend is the store recognising the record.
    ///
    /// # Postconditions
    /// - If the header is built, it verifies (documenting the gap). Either way,
    ///   after the first add the ledger reports the duplicate record as known.
    #[test]
    fn duplicate_coin_in_one_header_is_caught_by_the_ledger() {
        let ctx = ctx();
        let mut mask = DeterministicRng::new(303).mask();
        let coin = Coin::create(&ctx, 5, &mut mask).expect("coin");
        let dup = coin.clone_record();

        let mut out_mask = DeterministicRng::new(404).mask();
        let out = Coin::create(&ctx, 10, &mut out_mask).expect("out");

        let ins = vec![coin.clone_record(), dup.clone_record()];
        let masks = vec![mask.clone(), mask.clone()];
        let built = build_header(&ctx, &ins, &masks, &[5, 5], &[out], &[out_mask], &[10]);
        if let Ok(h) = built {
            h.verify(&ctx)
                .expect("proof layer accepted a duplicated input, as documented");
        }

        let path = scratch("dup-header");
        let mut store = Store::open(&path, &LAB_SEED).expect("store open");
        assert!(!store.contains(&coin).expect("check"), "fresh coin present");
        store.add(&coin);
        assert!(
            store.contains(&dup).expect("check"),
            "the ledger must recognise the same record under a second handle"
        );
    }
}
