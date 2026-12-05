//! Produces the committed oracle coin from the pinned C reference.
//!
//! Why: the Rust verifier's acceptance of a stored coin is only meaningful if
//! that coin was produced by the reference under the same seed. This binary is
//! the documented procedure — run it, write the record to
//! `src/core/lact/testdata/oracle_coin.bin`, and the record's provenance is a C
//! `lactx_coin_create` call rather than an unexplained blob.
//!
//! Usage: `oracle-gen <coin-out.bin> <opening-out.bin> [value]`

use lact_lab::{Coin, LactContext, MAX_VALUE};
use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let coin_path = args.get(1).expect("usage: oracle-gen <coin.bin> <opening.bin> [value]");
    let open_path = args.get(2).expect("opening path");
    let value: u64 = args.get(3).map(|s| s.parse().expect("value")).unwrap_or(1_000_000);
    assert!(value <= MAX_VALUE);

    let ctx = LactContext::init(&lact_lab::vectors::LAB_SEED).expect("context");
    let mut mask = vec![0u8; lact_lab::mask_bytes()];
    let coin = Coin::create(&ctx, value, &mut mask).expect("coin create");
    assert!(coin.verify(&ctx).is_ok(), "reference must accept its own coin");

    let packed = coin.packed();
    std::fs::write(coin_path, &packed).expect("write coin");
    let mut f = std::fs::File::create(open_path).expect("create opening file");
    writeln!(f, "value {value}").unwrap();
    writeln!(f, "mask {}", mask.iter().map(|b| format!("{b:02x}")).collect::<String>()).unwrap();

    let again = Coin::from_packed(&packed).expect("re-unpack");
    println!("value: {value}");
    println!("packed bytes: {}", packed.len());
    println!("reference verify after repack: {}", again.verify(&ctx).is_ok());
    println!("x2: {}", packed[..48].iter().map(|b| format!("{b:02x}")).collect::<String>());
}
