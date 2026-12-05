//! Measures reference `lactx_coin_create` cost against value popcount.

use lact_lab::{Coin, LactContext};
use std::time::Instant;

fn main() {
    let ctx = LactContext::init(&lact_lab::vectors::LAB_SEED).expect("ctx");
    let mut mask = vec![0u8; lact_lab::mask_bytes()];
    let trials: usize = std::env::args().nth(1).map(|s| s.parse().unwrap()).unwrap_or(5);
    // Values whose popcount grows: 1, 0b11, 0b1111, 0xff, 0xfff, 0xffff.
    for v in [1u64, 0b11, 0b1111, 0xff, 0xfff, 0xffff] {
        let start = Instant::now();
        let mut ok = 0;
        for _ in 0..trials {
            if Coin::create(&ctx, v, &mut mask).is_ok() {
                ok += 1;
            }
        }
        let ms = start.elapsed().as_secs_f64() * 1000.0 / trials as f64;
        println!("v={v:>6} popcount={:>2} {ok}/{trials} ok  {ms:8.2} ms each", v.count_ones());
    }
}
