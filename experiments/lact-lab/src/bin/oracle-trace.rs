//! Writes the reference verifier's per-stage intermediates for a packed coin.

use lact_lab::{Coin, LactContext};
use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).expect("usage: oracle-trace <coin.bin> <out.txt>");
    let out_path = args.get(2).expect("out path");
    let ctx = LactContext::init(&lact_lab::vectors::LAB_SEED).expect("context");
    let bytes = std::fs::read(path).expect("read coin");
    let coin = Coin::from_packed(&bytes).expect("unpack");

    let (ok, trace, x1, x2) = coin.verify_trace(&ctx);
    println!("reference verdict: {ok}");
    println!("x1: {}", hex(&x1));
    println!("x2 recomputed: {}", hex(&x2));
    println!("x2 stored:     {}", hex(&bytes[..48]));

    let mut f = std::fs::File::create(out_path).expect("create");
    writeln!(f, "x1 {}", hex(&x1)).unwrap();
    writeln!(f, "x2_recomputed {}", hex(&x2)).unwrap();
    let names = ["x1", "x2_plain", "s0", "s1"];
    let mut at = 0usize;
    for n in &names {
        writeln!(f, "{n} {}", join(&trace[at..at + 256])).unwrap();
        at += 256;
    }
    for (tag, block) in [
        ("t2_highbits", 0usize),
        ("t2_makeup", 1usize),
        ("hs", 2usize),
        ("xt", 3usize),
        ("s_ntt", 4usize),
    ] {
        let rows = if block == 4 { 4 } else { 6 };
        for i in 0..rows {
            let s = at + (block * 6 + i) * 256;
            writeln!(f, "{tag}[{i}] {}", join(&trace[s..s + 256])).unwrap();
        }
    }
    println!("trace written to {out_path}");
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn join(v: &[i64]) -> String {
    v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" ")
}
