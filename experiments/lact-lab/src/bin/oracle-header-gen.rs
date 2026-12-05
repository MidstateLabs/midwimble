//! Produces the committed oracle header from the pinned C reference.
//!
//! Usage: `oracle-header-gen <header-out.bin>`

use lact_lab::{Coin, Header, LactContext, Payment};
use std::io::Write;

fn main() {
    let out = std::env::args().nth(1).expect("usage: oracle-header-gen <header.bin>");
    let ctx = LactContext::init(&lact_lab::vectors::LAB_SEED).expect("context");
    let mask_bytes = lact_lab::mask_bytes();

    // Two inputs totalling 1,000,000 and two outputs splitting the same amount:
    // the reference refuses a header whose sides do not balance.
    let (v_in, v_out) = ([600_000u64, 400_000u64], [700_000u64, 300_000u64]);
    let mut in_coins = Vec::new();
    let mut in_masks = Vec::new();
    for (i, v) in v_in.iter().enumerate() {
        let mut mask = vec![0u8; mask_bytes];
        in_coins.push(Coin::create(&ctx, *v, &mut mask).expect("input coin"));
        in_masks.push(mask);
    }

    let out_masks = vec![vec![0u8; mask_bytes]; v_out.len()];
    let mut out_coins: Vec<Coin> = v_out
        .iter()
        .map(|_| Coin::create(&ctx, 1, &mut vec![0u8; mask_bytes]).expect("placeholder coin"))
        .collect();

    let out_pay: Vec<Payment> = out_coins
        .iter()
        .zip(v_out.iter())
        .zip(out_masks.iter())
        .map(|((c, v), m)| Payment { coin: c, v: *v, mask: m })
        .collect();
    let in_pay: Vec<Payment> = in_coins
        .iter()
        .zip(v_in.iter())
        .zip(in_masks.iter())
        .map(|((c, v), m)| Payment { coin: c, v: *v, mask: m })
        .collect();

    let header = Header::create(&ctx, &out_pay, &in_pay).expect("header create");
    let packed = header.packed();
    std::fs::write(&out, &packed).expect("write header");

    let again = Header::from_packed(&packed, header.in_len(), header.out_len()).expect("unpack");
    let mut f = std::fs::File::create(format!("{out}.txt")).expect("sidecar");
    writeln!(f, "in_len {} out_len {} bytes {}", header.in_len(), header.out_len(), packed.len()).unwrap();
    writeln!(f, "v_in {} {}", v_in[0], v_in[1]).unwrap();
    writeln!(f, "v_out {} {}", v_out[0], v_out[1]).unwrap();

    println!("packed bytes: {}", packed.len());
    println!("reference verify after repack: {}", again.verify(&ctx).is_ok());
    println!("x0: {}", packed[..48].iter().map(|b| format!("{b:02x}")).collect::<String>());
}
