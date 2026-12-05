//! Writes the reference header verifier's per-stage intermediates.

use lact_lab::{Header, LactContext};
use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).expect("usage: oracle-header-trace <header.bin> <out.txt>");
    let out_path = args.get(2).expect("out path");
    let ctx = LactContext::init(&lact_lab::vectors::LAB_SEED).expect("context");
    let bytes = std::fs::read(path).expect("read header");
    let h = Header::from_packed(&bytes, 2, 2).expect("unpack");

    let (ok, trace, x0, x2) = h.verify_trace(&ctx);
    println!("reference verdict: {ok}");
    println!("x0 recomputed: {}", x0.iter().map(|b| format!("{b:02x}")).collect::<String>());
    println!("x2 recomputed: {}", x2.iter().map(|b| format!("{b:02x}")).collect::<String>());

    let mut f = std::fs::File::create(out_path).expect("create");
    let names = ["y", "s0", "s1", "s2", "t2"];
    let counts = [6usize, 1, 1, 1, 6];
    let mut at = 0usize;
    for (name, count) in names.iter().zip(counts.iter()) {
        for i in 0..*count {
            write!(f, "{name}[{i}]").unwrap();
            for k in 0..256 {
                write!(f, " {}", trace[at + i * 256 + k]).unwrap();
            }
            writeln!(f).unwrap();
        }
        at += count * 256;
    }
    println!("trace written to {out_path}");
}
