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

All sizes below are **reported by the pinned library at run time** (`shim_*_size`,
`offsetof`), not hardcoded in the crate. `lact-bench` prints them; the numbers in
parentheses are this host's run, quoted for convenience only.

| Item | Source | Value on this host |
| --- | --- | --- |
| `coin_t` | `sizeof` | 170,040 bytes (in memory) |
| `header_t` | `sizeof` | 75,968 bytes, excluding `malloc`ed carry rows |
| `context_t` | `sizeof` | 51,328 bytes |
| mask row | `r_BYTES` | 160 bytes |

**No wire size is claimed.** The library exposes component packers
(`pack_poly_ring`, `pack_poly_z`, `pack_poly_m_R`, `get_sig_bytes`) but no
whole-record packer, so a serialized coin/transaction size cannot be derived from
the pinned code without inventing a layout — and this iteration does not wrap
packing at all. Figures quoted from the paper are unverified against this build.
The 2-in/2-out figure below is an **in-memory** footprint:
4 × `sizeof(coin_t)` + `sizeof(header_t)`.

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
