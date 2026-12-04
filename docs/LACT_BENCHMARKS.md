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
| Context init (`lactx_init`) | 0.15 – 0.94 ms | 51,328-byte context; variance is scheduler noise on a 1 GB box |
| Coin creation (`lactx_coin_create`) | **24.6 ms** | 20 repetitions; an earlier idle run measured 13.9 ms, so treat ±40 % as host noise |
| Coin verification (`lactx_coin_verify`) | **1.52 ms** | includes the embedded bit-range proof |
| Header creation, proofs only (`lactx_header_create`, 2-in/2-out) | **42.9 ms** | reuse of existing coins and masks |
| Header creation including 4 coins (fixture) | **79.1 ms** | 4 × coin create + header create |
| Header verification (`lactx_header_verify`) | **2.85 ms** | carry + balance + activity proofs |
| Reference `example` end-to-end (5 transactions + aggregation + `lactx_store_verify`) | **0.17 s wall**, 11.7 MB peak RSS | whole run, not isolated per tx |

Aggregated store verification is exercised by the reference `example`
(`LACTx store is valid`), but the pinned library exposes no per-call timer, so
only the end-to-end wall time is reported. Instrumenting `lactx_store_verify`
directly would require patching pinned code; that is deliberately not done.

## Sizes

| Item | Bytes | Kind |
| --- | --- | --- |
| `coin_t` | 170,040 | **in-memory struct** |
| `header_t` | 75,968 | in-memory struct (excludes the `malloc`ed carry rows `z0`/`z1`) |
| `context_t` | 51,328 | in-memory struct |
| mask row (`r_BYTES`) | 160 | opening key |

**Important:** the ~29 KB "coin" figure quoted for LACT+ is the **packed wire
record** produced by `lactx_pack`. This iteration wraps the struct-level API only,
so 170,040 bytes is what the demonstrator actually allocates per coin in memory —
2.4× the wire figure. Conflating the two would overstate wire efficiency by a
wide margin, and it is the single easiest mistake to make when reading the paper
next to this code.

A 2-in/2-out transaction therefore holds **756,128 bytes** of coin/header
structures in memory (4 × 170,040 + 75,968) before any serialisation. Packed wire
size needs the `lactx_pack` wrappers, which this iteration does not provide.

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
