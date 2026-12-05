//! Verifies a recorded packed header against the pinned C reference.
//!
//! Usage: `oracle-header-check <header.bin> [in_len out_len]`

use lact_lab::{Header, LactContext};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).expect("usage: oracle-header-check <header.bin> [in out]");
    let in_len: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(2);
    let out_len: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(2);
    let ctx = LactContext::init(&lact_lab::vectors::LAB_SEED).expect("context");
    let bytes = std::fs::read(path).expect("read header");
    println!(
        "bytes {} (reference reports {})",
        bytes.len(),
        lact_lab::packed_header_size(in_len, out_len)
    );
    let h = Header::from_packed(&bytes, in_len, out_len).expect("unpack");
    println!("reference verify: {}", if h.verify(&ctx).is_ok() { "ACCEPT" } else { "REJECT" });
    println!("repack identical: {}", h.packed() == bytes);
}
