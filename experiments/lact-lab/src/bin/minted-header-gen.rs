//! Produces a minted (coinbase) oracle header from the pinned C reference.
//!
//! Usage: `minted-header-gen <header-out.bin> [coinbase] [v_out]`
//!
//! Two shapes are recorded: `v_out < coinbase` (a partial mint, the fee-paying
//! case) and `v_out == coinbase` (the whole coinbase account minted, no change).
//! Every minted header carries both `v_in` and `v_out` in the clear, so "coinbase"
//! and "fee-paying" differ in the ratio, not in which field is non-zero.

use lact_lab::{Coin, Header, LactContext, Payment};
use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out = args
        .get(1)
        .expect("usage: minted-header-gen <header.bin> [coinbase] [v_out]");
    let coinbase: u64 = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(1_000_000);
    let v_out: u64 = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(250_000);

    let ctx = LactContext::init(&lact_lab::vectors::LAB_SEED).expect("context");
    let mask_bytes = lact_lab::mask_bytes();
    let mut mask = vec![0u8; mask_bytes];
    let coin = Coin::create(&ctx, v_out, &mut mask).expect("output coin");
    let pay = Payment { coin: &coin, v: v_out, mask: &mask };

    let header = Header::create_minted(&ctx, coinbase, &pay).expect("minted header create");
    let packed = header.packed();
    std::fs::write(&out, &packed).expect("write header");

    let again = Header::from_packed(&packed, header.in_len(), header.out_len()).expect("unpack");
    let mut f = std::fs::File::create(format!("{out}.txt")).expect("sidecar");
    writeln!(f, "minted in_len {} out_len {} bytes {}", header.in_len(), header.out_len(), packed.len()).unwrap();
    writeln!(f, "coinbase {coinbase} v_out {v_out} change {}", coinbase - v_out).unwrap();
    writeln!(f, "mask {}", mask.iter().map(|b| format!("{b:02x}")).collect::<String>()).unwrap();

    println!("packed bytes: {}", packed.len());
    println!("reference verify after repack: {}", again.verify(&ctx).is_ok());
    println!("x0: {}", packed[..48].iter().map(|b| format!("{b:02x}")).collect::<String>());
}
