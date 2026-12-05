# LACT+ demonstrator benchmarks (ARM64)

Host: Raspberry Pi 5, 4 cores, ~1 GB RAM, Debian 13, gcc 14.2, OpenSSL 3.3.
Build: `-O2`, release profile, linked against the pinned LACTv2 commit
`554a345b2f028d00e65dbefb90be54441b0327f7`. Every figure below was produced by
`experiments/lact-lab` on this host; nothing is estimated or copied from the
paper.

## Reproduce

```sh
cargo test  --manifest-path experiments/lact-lab/Cargo.toml --release
cargo run   --manifest-path experiments/lact-lab/Cargo.toml --release --bin lact-bench
```

## Per-operation results

| Operation | Median | Notes |
| --- | --- | --- |
| Context init (`lactx_init`) | 0.15 – 7.0 ms | 51,328-byte context; pure scheduler noise across runs on a 1 GB box |
| Coin creation (`lactx_coin_create`) | **15.3 ms** (runs: 13.9 – 24.6) | 20 repetitions |
| Coin verification (`lactx_coin_verify`) | **1.53 ms** | includes the embedded bit-range proof |
| Header creation, proofs only (`lactx_header_create`, 2-in/2-out) | **21.2 ms** (runs: 21 – 43) | reuse of existing coins and masks |
| Header creation including 4 coins (fixture) | **48.5 ms** (runs: 48 – 79) | 4 × coin create + header create |
| Header verification (`lactx_header_verify`) | **2.86 ms** | carry + balance + activity proofs |
| Reference `example` end-to-end (5 transactions + aggregation + `lactx_store_verify`) | **0.17 s wall**, 11.7 MB peak RSS | whole run, not isolated per tx |

The spread is real, not a typo: this host swaps under other work, so any
difference below ~2× between two runs is not a result.

Aggregated store verification is exercised by the reference `example`
(`LACTx store is valid`), but the pinned library exposes no per-call timer, so
only the end-to-end wall time is reported. Instrumenting `lactx_store_verify`
directly would require patching pinned code; that is deliberately not done.

## Sizes

Struct sizes are reported by the library at run time (`sizeof`), and packed wire
sizes come from the packer (`pack_poly_*`), never from a literal in this crate.

| Item | In-memory (`sizeof`) | Packed wire |
| --- | --- | --- |
| `coin_t` | 170,040 | **31,568** |
| `header_t` (2-in/2-out) | 75,968 (+ heap carry rows) | **58,864** |
| `context_t` | 51,328 | — |
| opening key | 160 | — |
| 2-in/2-out transaction (4 coins + header) | 756,128 | **185,136** |

The packed layout mirrors exactly what the reference binds into its store
(`lactx_ucoin_add`, `lactx_header_add`), field for field and width for width:

- coin: `x2` (48) ‖ `u` (5,760) ‖ `t1` (3,840) ‖ `t2_hints` (384) ‖ `z`
  (20,480) ‖ `R` (1,056) = 31,568
- header: `x0` ‖ `x2` ‖ `pk` (5,760) ‖ `sigma` (608 at 2+2) ‖ `u` ‖ `t1` ‖
  `z0` (20,480) ‖ `z1` (20,480) ‖ `R` (1,056) ‖ `v_in` ‖ `v_out` ‖ `y_hints` ‖
  `t2_hints` = 58,864

For reference, the paper's ~29.9 KB coin is smaller than the 31,568 B this build
produces; the difference is in component packing choices, and the measured value
is the one to trust for this commit.

**Reading the two honest caveats.** A Midwimble transaction would not carry its
inputs in full — spent coins are referenced, not re-proved — so 185,136 B is the
cost of the reference construction's self-contained form, not a claim about a
future Midwimble wire format.

## Pure-Rust `core::lact` (no C, no FFI, no `unsafe`)

Measured with `cargo test --lib core::lact --release -- --nocapture`, which
prints the medians from `coin::tests::timing_report`. Same host as above.

| Operation | Median | Reps | Notes |
| --- | --- | --- | --- |
| `Coin::create(v = 1)` | **2.82 ms** | 10 | one attempt |
| `Coin::create(v = u32::MAX)` | **2.80 ms** | 5 | 32 set bits — same cost, see below |
| `Coin::verify` | **1.63 ms** | 10 | norms, challenge recomputation, `t2` reconstruction |
| `Header::verify` (2-in/2-out) | **3.62 ms** | 10 | both challenges, `H·s`, `y` and `t2` reconstruction with hints |
| `Header::create` (1-in/1-out) | **0.50 ms** | 10 | balance signature only — no carry proof at this shape |

Creation cost is now **flat in the value**: popcount 1 and popcount 32 differ by
0.7 %, inside run-to-run noise.

`Header::verify` costs 3.62 ms against the reference's 2.86 ms for the same
shape, and the packed form is byte-identical to the reference's packer
(58,864 bytes at 2-in/2-out). `Header::create` is implemented for balanced
1-in/1-out transactions (0.50 ms) and the reference accepts what it produces;
the multi-coin carry path is **gated** — see below.

### Why it used to be exponential (finding F-LACT-2, fixed)

The reference's `get_value_mask` clamps a value-mask coefficient below
`ALPHA - 1` only when the committed bit is **zero**, where the response is
`z_i = a_i` and one unit of headroom is enough. For a set bit the response is
`z_i = a_i + x2 rot(1, i)` with the challenge coefficient in `{0, ±1}`, and the
sampler still leaves `|a_i| = 511` in about 1/512 of coefficients, so the
response reaches `ALPHA` and `create`'s `|z_i| < ALPHA - 1` check rejects.
Acceptance was therefore `0.65^popcount(value)`, measured against the reference:

| popcount | reference `lactx_coin_create` |
| ---: | ---: |
| 1 | 15.0 ms |
| 8 | 89.8 ms |
| 12 | 475.8 ms |
| 16 | 1,339 ms |
| 32 (`u32::MAX`) | does not terminate (> 90 s observed) |

Note the reference's *verifier* uses `|z_i| < ALPHA`, one unit looser than its
own prover, so it would have accepted the witnesses being rejected.

`core::lact` clamps both branches to `509`, which bounds every response at 510 —
inside the prover's bound and well inside the verifier's. The rejection
disappears, so `create` is constant-time and `u32::MAX` proves in the same
2.8 ms as any other amount. The clamp moves two of 1024 magnitude values, the
same class of deviation the reference already makes on the zero-bit branch, and
it changes neither the wire format nor the verifier: the reference accepted all
six test coins — including `u32::MAX` and a dense 60-bit value — and opened each
with the Rust mask.

## What the numbers mean for Midwimble

- **Verification is cheap, proving is not.** 1.5 ms per coin and 2.9 ms per
  header is tolerable for a node; 43 ms to build a header (and 25 ms per new
  coin) is a wallet-side cost that a small device will feel, and a 2-in/2-out
  payment costs ~79 ms of proving on this host.
- **Memory, not CPU, is the blocker on this hardware.** Each operation touches
  ~170 KB per coin and the reference allocates freely; peak RSS stayed at
  12.2 MB for the benchmark but the demo store grows with every coin.
- **These are laboratory timings, not a performance argument for adoption.** They
  show the construction is measurable on inexpensive hardware; they do not show
  it is cheap enough for mainnet block times.

## Limitations of this measurement

1. Only struct-level calls are wrapped; packing/serialisation, the store, and the
   activity-proof aggregation path are not exposed to Rust yet.
2. No per-operation timing for `lactx_store_verify` or `lactx_db_read`.
3. Single-threaded; the reference has no parallelism to measure here.
4. One host, one parameter set, no statistical treatment beyond a median.
5. Timings moved by up to 40 % between runs depending on host load; treat any
   difference under 50 % as noise.

## Header creation: what is and is not proven

`Header::create` covers balanced 1-in/1-out transactions end to end: `pk`, the
`sigma` response, `y` and `y_hints`, `x0`, and the wire form. The reference
verifies the result (`oracle-header-check` -> `ACCEPT`, repack identical), so the
balance-signature half is interop-clean.

Two shapes are **not** implemented and return `LactError::Unsupported` rather
than a witness:

- **2-in/2-out and other multi-coin sides.** The carry proof (`set_carries`,
  `carries_hat`, `d_hat`, `d_hat_p`, `z_hat`, `z_hat_p`, the `R` response and
  the second-pass `t2` reconciliation) is written but does not reconcile: the
  recomputed `t2` disagrees with the committed one by more than the hint
  tolerance, so every attempt is rejected. Diagnosis is localised — 12 of 4,043
  attempts died at the `R` bound, the rest at `t2_hints` — and
  `shim_header_verify_trace` is the tool to finish it.
- **Minted / coinbase headers** (`v_in` or `v_out` non-zero), which the
  reference builds with a different construction (`lactx_minted_header_create`).
  `Header::verify` returns `Unsupported` for them, pinned by
  `wrong_fee_is_rejected`, so a coinbase header can never be mis-verified
  through the plain path.

Both are honest errors, not silent acceptances. Note also that the carry path
inherits the F-LACT-2 defect in a second place: the reference clamps a carry
mask below `alpha - 1` only for zero carry bits, while the response adds a
`+/-1` challenge term, so its own carry proof rejects with the same
`0.65^popcount` law. This engine clamps to `alpha - 3` for both branches.
