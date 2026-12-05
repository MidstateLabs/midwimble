//! Verifies a recorded packed coin against the pinned C reference.
//!
//! Exists so "the Rust verifier accepts a C coin" has a C-side ground truth:
//! without it a failing Rust test says nothing about whether the saved record
//! is even valid under the reference that supposedly produced it.
//!
//! Usage: `oracle-check <packed-coin.bin> <fields-out.txt>`

use lact_lab::{Coin, LactContext};
use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).expect("usage: oracle-check <coin.bin> [fields.txt]");
    let seed = lact_lab::vectors::LAB_SEED;

    let ctx = LactContext::init(&seed).expect("context init");
    let bytes = std::fs::read(path).expect("read coin");
    println!("packed size: {} (reference reports {})", bytes.len(), lact_lab::packed_coin_size());

    let coin = Coin::from_packed(&bytes).expect("unpack");
    let ok = coin.verify(&ctx).is_ok();
    println!("reference verify: {}", if ok { "ACCEPT" } else { "REJECT" });
    println!("repack identical: {}", coin.packed() == bytes);

    let x2 = &bytes[..48];
    println!("x2: {}", x2.iter().map(|b| format!("{b:02x}")).collect::<String>());

    // Optional: `<fields.txt> <value> <mask-hex>` also exercises the reference's
    // `lactx_coin_open`, which is the only way to check that a mask produced by
    // the pure-Rust engine is interpreted identically by the reference.
    if let (Some(v), Some(hex)) = (args.get(3), args.get(4)) {
        let value: u64 = v.parse().expect("value");
        let mut mask = vec![0u8; lact_lab::mask_bytes()];
        assert_eq!(hex.len(), mask.len() * 2, "mask length");
        for (i, b) in mask.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex");
        }
        println!("reference open({value}): {}", coin.open(&ctx, value, &mask).is_ok());
    }

    if let Some(out_path) = args.get(2) {
        let fields = coin.fields();
        let mut f = std::fs::File::create(out_path).expect("create fields file");
        let names = ["u", "t1", "hints", "z", "R"];
        let counts = [6usize, 6, 6, 64, 1];
        let mut at = 0usize;
        for (name, count) in names.iter().zip(counts.iter()) {
            for i in 0..*count {
                write!(f, "{name}[{i}]").unwrap();
                for k in 0..256 {
                    write!(f, " {}", fields[at + i * 256 + k]).unwrap();
                }
                writeln!(f).unwrap();
            }
            at += count * 256;
        }
        println!("fields written to {out_path} ({} polynomials)", at / 256);
    }
}
