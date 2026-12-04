//! Per-operation benchmark for the LACT+ demonstrator.
//!
//! Exists to measure the individual cryptographic operations — coin creation,
//! coin verification, header creation, header verification — rather than only
//! the reference `example`'s end-to-end cycle, so the cost of each step can be
//! attributed when comparing constructions.
//!
//! # Preconditions
//! - Built in release mode: `cargo run --release --bin lact-bench`.
//!
//! # Postconditions
//! - Prints one `key=value` line per measurement and exits 0; a failure to build
//!   a vector exits non-zero rather than printing a partial table.

use std::time::Instant;

use lact_lab::vectors::{fixture_two_in_two_out, DeterministicRng, LAB_SEED};
use lact_lab::{Coin, LactContext};

/// Number of repetitions per operation.
///
/// Exists because single-shot timings on a Raspberry Pi are dominated by noise
/// and scheduler jitter; 20 repetitions give a usable median at a runtime of
/// well under a minute for the cheap operations and a few minutes for headers.
const REPEATS: usize = 20;

/// Formats a duration in milliseconds with three decimals.
///
/// # Postconditions
/// - Returns a plain decimal string, no unit suffix.
fn ms(d: std::time::Duration) -> String {
    format!("{:.3}", d.as_secs_f64() * 1000.0)
}

/// Returns the median of a slice of durations in milliseconds.
///
/// # Preconditions
/// - `v` is non-empty.
///
/// # Postconditions
/// - Returns the middle element after sorting, so one outlier cannot dominate.
fn median_ms(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

/// Reads peak resident set size from `/proc/self/status`.
///
/// # Postconditions
/// - Returns the `VmHWM` value in MiB, or 0.0 when the field is absent.
fn peak_rss_mb() -> f64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0.0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kb: f64 = rest
                .trim()
                .trim_end_matches(" kB")
                .trim()
                .parse()
                .unwrap_or(0.0);
            return kb / 1024.0;
        }
    }
    0.0
}

fn main() {
    let t0 = Instant::now();
    let ctx = LactContext::init(&LAB_SEED).expect("context init");
    println!("ctx_init_ms={}", ms(t0.elapsed()));
    println!("ctx_bytes={}", lact_lab::ffi::ctx_size());

    let mut rng = DeterministicRng::new(0xB0B0_1234_5678_0001);

    // Coin creation.
    let mut create_ms = Vec::with_capacity(REPEATS);
    let mut coins = Vec::with_capacity(REPEATS);
    for i in 0..REPEATS {
        let mut mask = rng.mask();
        let t = Instant::now();
        let coin = Coin::create(&ctx, (i as u64 + 1) * 1_000, &mut mask).expect("coin create");
        create_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        coins.push(coin);
    }
    println!("coin_create_ms_median={:.3}", median_ms(create_ms));
    println!("coin_bytes={}", lact_lab::coin_size());

    // Coin verification.
    let mut verify_ms = Vec::with_capacity(REPEATS);
    for coin in coins.iter().take(REPEATS / 2) {
        let t = Instant::now();
        coin.verify(&ctx).expect("coin verify");
        verify_ms.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    println!("coin_verify_ms_median={:.3}", median_ms(verify_ms));

    // Header creation, 2-in/2-out. The fixture also creates four coins, so the
    // first number covers coin creation plus the header; the second isolates the
    // header call itself by reusing the fixture's coins and masks.
    let mut hcreate_ms = Vec::with_capacity(5);
    let mut honly_ms = Vec::with_capacity(5);
    let mut hverify_ms = Vec::with_capacity(5);
    let mut header_bytes = 0usize;
    for _ in 0..5 {
        let t = Instant::now();
        let fx = fixture_two_in_two_out(&ctx).expect("fixture");
        hcreate_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        header_bytes = fx.header.as_bytes().len();
        let t = Instant::now();
        fx.header.verify(&ctx).expect("header verify");
        hverify_ms.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    {
        let fx = fixture_two_in_two_out(&ctx).expect("fixture");
        for _ in 0..5 {
            let outs = fx.output_payments();
            let ins = fx.input_payments();
            let t = Instant::now();
            let h = lact_lab::Header::create(&ctx, &outs, &ins).expect("header only");
            honly_ms.push(t.elapsed().as_secs_f64() * 1000.0);
            drop(h);
        }
    }
    println!("fixture_create_ms_median={:.3}", median_ms(hcreate_ms));
    println!("header_create_only_ms_median={:.3}", median_ms(honly_ms));
    println!("header_verify_ms_median={:.3}", median_ms(hverify_ms));
    println!("header_bytes={header_bytes}");
    println!(
        "coin_packed_bytes={}",
        lact_lab::packed_coin_size()
    );
    println!(
        "header_packed_bytes={}",
        lact_lab::packed_header_size(2, 2)
    );
    {
        let fx = fixture_two_in_two_out(&ctx).expect("fixture");
        let tx = fx.packed_transaction();
        println!("tx_2in2out_wire_bytes={}", tx.len());
        assert_eq!(
            tx.len(),
            4 * lact_lab::packed_coin_size() + lact_lab::packed_header_size(2, 2)
        );
    }
    println!("tx_2in2out_memory_bytes={}", 4 * lact_lab::coin_size() + header_bytes);
    println!("peak_rss_mb={:.1}", peak_rss_mb());
}
