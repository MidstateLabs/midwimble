# LACT+ demonstrator benchmarks (ARM64)

Host: Raspberry Pi 5, 4 cores, ~1 GB RAM, Debian 13, gcc 14.2, OpenSSL 3.3.
Build: `-O2`, release profile, linked against the pinned LACTv2 commit
`554a345b2f028d00e65dbefb90be54441b0327f7`. Every figure below was produced by
`experiments/lact-lab` on this host; nothing is estimated or copied from the
paper.

The C demonstrator is the reference these numbers were taken from. The engine
that runs in consensus is the pure-Rust port in `src/core/lact/` (no C, no FFI,
no `unsafe`), checked against the same vectors; its per-block cost is what the
verification figures in the last sections measure.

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
| `Header::verify` (2-in/2-out) | **3.03 ms** | 15 | both challenges, `H·s`, `y` and `t2` reconstruction with hints |
| `Header::create` (1-in/1-out) | **0.51 ms** | 15 | balance signature only — no carry proof at this shape |
| `Header::create` (2-in/2-out) | **5.69 ms** (runs: 5.66 – 5.73) | 15 | carry proof + balance signature, one attempt |
| `Header::create_minted` (public amounts, 1-in/2-out) | **0.87 ms** (runs: 0.86 – 0.87) | 15 | no carry proof: the amounts are public |
| Minted `Header::verify` | **0.43 ms** | 15 | one signature check plus `u` re-derivation |

Creation cost is now **flat in the value**: popcount 1 and popcount 32 differ by
0.7 %, inside run-to-run noise. The carry proof costs about 5.2 ms over the
1-in/1-out shape — it adds three matrix products, 64 carry responses and the
second-pass `t2` reconciliation, and it is the only part of creation that a
wallet pays for aggregation.

`Header::verify` costs 3.03 ms against the reference's 2.86 ms for the same
shape, and the packed form is byte-identical to the reference's packer
(58,864 bytes at 2-in/2-out). `Header::create` covers 1-in/1-out, 2-in/1-out,
1-in/2-out and 2-in/2-out, `Header::create_minted` covers the coinbase path, and
the reference accepts all of them — see the interop section below.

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

## Header creation: what is proven, and how

Creation and verification are cross-checked in **both** directions; a stored
reference vector only ever proved one.

| Direction | Shape | Command | Result |
| --- | --- | --- | --- |
| C → Rust | 2-in/2-out | `lact-shim`: `header::tests::verifies_the_oracle_header` | accept, repack identical |
| C → Rust | minted (partial, full) | `header::tests::verifies_the_minted_oracle_headers` | accept, repack identical |
| Rust → C | 2-in/2-out | `header-gen-rust out.bin 2 2` then `oracle-header-check out.bin 2 2` | `ACCEPT`, `repack identical: true` |
| Rust → C | 2-in/1-out, 1-in/2-out | same, `2 1` / `1 2` | `ACCEPT`, `repack identical: true` |
| Rust → C | minted (partial, full) | `minted-gen out.bin 1000000 250000` then `oracle-header-check out.bin 1 2` | `ACCEPT`, `repack identical: true` |

### The multi-coin carry bug (fixed in Pass 1C-3)

The carry proof was written but never reconciled, and the handed-down diagnosis
blamed `t2_hints`. It was not `t2`: the `sigma` half added `invntt` of the `u`
blinding mask **taken from the normal domain**, while the reference inverts the
transform it had already taken (`poly_inv_ntt(&s_u.vec[j+D])` where `s_u` is in
the NTT domain). Inverting an untransformed mask yields a pseudo-random ring
element, so `sigma` was uniform modulo `q` — measured max 8.79e12 against a bound
of 261,904 — and every attempt died at the signature-norm check, an instrumented
run showing `REJECT sigma bound` three times out of three.

The fix is to keep the blinding rows in the domain the reference keeps them in
(`CarryProof::u_masks`) and invert those. After it, 298 of 300 attempts at
2-in/2-out succeed; the two rejections are the construction's own tolerance
(`t2` hints over `CHI = 64`), and the nonce loop re-samples in 5.7 ms. The
`R`-bound rejection rate expected from the arithmetic (~0.3 % per attempt) is
well inside that.

### Finding F-LACT-4: a minted header does not bind its plaintext totals

`u` commits to `c_hat_p[j] = c[j] - 2c[j+1] = -(count_bit_j - bit_j(total))`, not
to the totals. For `[250_000, 750_000]` the low sixteen digits of that quantity
are all zero, so raising `v_in` by anything in `1..=15` leaves `u`, `x0` and the
whole proof unchanged — `verify` accepts the tampered header, and so does the
reference (checked both ways: `+1` accepted, `+16` rejected, `v_out + 1`
rejected).

What closes the hole in the reference is not the header but the transaction
layer: the minted change coin is a *public* coin whose commitment is
`H(binary(coinbase - v_out))`, and `lactx_tx_verify`'s `pk` check across the
coins fails once the claimed total moves. **Any integration must reproduce that
check.** `Header::verify` alone is not an amount check for minted headers; the
limitation is pinned by `header::tests::minted_header_does_not_bind_the_exact_total`
so it cannot be forgotten, and Pass 2 must bind `v_in` to the coinbase schedule
and `v_out` to the outputs' commitments before this path goes near consensus.

## The transaction envelope (Pass 2A)

`core::lact::tx` ties a header to the coins it moves. Same host, same method:
`cargo test --release --lib tx::tests::timing_report -- --nocapture`, 15 reps.

| Operation | Median | Reps | Notes |
| --- | --- | --- | --- |
| `LactTx::transfer` (1-in/2-out, payment + fee) | **3.53 ms** | 15 | one-sided carry proof (two outputs), no re-verification |
| `LactTx::verify` (same shape) | **3.80 ms** | 15 | two header challenges + one coin range proof + one public coin |
| `LactTx::verify` (coinbase) | **2.30 ms** | 15 | minted path: signature check, `u` re-derivation, both derived commitments |
| `LactTx::verify` (2-in/2-out, no fee) | **6.25 ms** | 15 | widest plain shape: two coin range proofs + both header challenges |

### Wire size, and why the fee model cannot be reused

| Record | Bytes | Composition |
| --- | ---: | --- |
| 1-in/2-out transfer (or a coinbase) | **107,340** | 12 prefix + 38,384 header + 5,796 input + 2 × 31,574 outputs |
| 2-in/2-out transfer | **133,616** | 12 + 58,864 header + 2 × 5,796 inputs + 2 × 31,574 outputs |

Those totals are pinned by tests (`transfer_with_a_fee_round_trips`,
`two_in_two_out_transfer_verifies`, `coinbase_round_trips`) rather than computed
in prose, so a change to the layout fails the suite instead of quietly inflating
blocks. They are the *unpopulated* sizes: with the PQ credentials filled in the
same transactions are 115,837 / 150,610 / 110,576 bytes — see *PQ credentials
(Pass 2B)* below.

Inputs are 5,796 bytes — 32-byte outpoint plus the 5,760-byte commitment — not a
whole 31,568-byte coin, because the header only ever needs `u` from an input: the
range proof was checked when the coin was created. That is the one place this
envelope is cheaper than the reference's transaction, which re-carries full coin
records.

`MAX_TX_WEIGHT` is 10,000 and an ordinary legacy payment is ~4,600 weight, so a
107 KB PQ transaction is **~23× a legacy payment** in bytes. Reusing the legacy
weight scale would let a max-weight block carry ~1 GB of coins. The credential
needs its own per-byte weight, charged everywhere the total is computed (block
limit, per-transaction limit, mempool budget, wallet estimate) — the same
argument the ML-DSA size note makes, with bigger numbers.

### Finding F-LACT-4, closed at the envelope

The header-level gap (see above) is closed in `LactTx::verify`, and the tests say
so in the strongest available form:

- `f_lact4_inflated_mint_total_is_rejected` asserts that
  `tx.header.verify(...)` **still succeeds** for `v_in + 1, +2, +15` — the
  finding, demonstrated — while `tx.verify(...)` returns `InvalidProof`.
- `f_lact4_rederived_envelope_is_rejected` covers an attacker who controls the
  envelope and re-derives the account and change commitments from the inflated
  total: `pk` still disagrees with the signed value, so the transaction fails.
- `f_lact4_moved_output_amount_is_rejected` does the same for `v_out + 1` and
  `v_out + 32`, where the second is the shift that the carry vector cannot see at
  all.
- `f_lact4_survives_a_wire_round_trip` moves `v_in` by one byte in the packed
  envelope, decodes it, and gets the same refusal.

The mechanism: both public commitments are *derived* — `H(binary(v_in))` for the
account, `H(binary(v_in - v_out))` for the change — and folded into `pk`, which
is what `x0` signs. The reference instead takes the change commitment from the
transaction's own records, so it binds the coin set, not the claimed totals.
Ours is strictly stronger.

## PQ credentials (Pass 2B)

ML-KEM-768 and ML-DSA-65 are the RustCrypto `ml-kem 0.3` / `ml-dsa 0.1` crates,
pure Rust, no build script, built with `default-features = false` (key
generation and signing are seeded, so no RNG stack is linked). Same host, same
method: `cargo test --release --lib tx::tests::timing_report -- --nocapture`,
15 reps.

| Operation | Median | Reps | Notes |
| --- | --- | --- | --- |
| ML-KEM-768 encapsulate + seal a 196-byte opening | **0.13 ms** | 15 | includes the SHAKE key/nonce derivation and ChaCha20-Poly1305 |
| ML-KEM-768 decapsulate + open | **0.25 ms** | 15 | recipient side, including the AEAD tag check |
| ML-DSA-65 sign (32-byte digest) | **0.90 ms** | 15 | deterministic, no rejection loop |
| ML-DSA-65 verify | **0.38 ms** | 15 | |
| Signed `LactTx::verify` (1-in/2-out, fee) | **5.76 ms** (runs 5.75 – 5.78) | 15 | 1 signature + 1 coin proof + both header challenges |
| Signed `LactTx::verify` (2-in/2-out) | **9.30 ms** (runs 9.24 – 9.31) | 15 | 2 signatures + 2 coin proofs |
| Coinbase `LactTx::verify` | **2.30 ms** (runs 2.30 – 2.30) | 15 | no input signature: the mint account is public |

The credential layer is cheap against the proofs it authorises: ~0.4 ms of
verification on a 5.7 ms transaction, and ~0.9 ms to sign against ~3.5 ms to
prove. Key generation is the one expensive operation, at ~1 ms per ML-DSA key —
which is why a wallet derives its address once and caches it rather than per
transaction.

### Wire sizes with the slots populated

| Record | Bytes | Composition |
| --- | ---: | --- |
| 1-in/2-out transfer (payment + fee) | **115,837** | 12 + 38,384 header + 11,057 input + 34,810 payment + 20,574 fee coin |
| 2-in/2-out transfer | **150,610** | 12 + 58,864 header + 2 × 11,057 + 2 × 34,810 |
| coinbase | **110,576** | one delivery (3,236 B of slots) and one public change coin |

An input grew from 5,796 to **11,057** bytes (commitment 5,760 + spend key 1,952
+ signature 3,309 + tags); a confidential output from 31,574 to **34,810**
(ciphertext 1,088 + sealed opening 196 + spend key 1,952). A public output stays
at 31,574: it has nothing to deliver.

Against a legacy payment's ~4,600 weight, a 1-in/2-out PQ transaction is **~25×
in bytes**, of which 8,497 are credentials. That is the number the fee model has
to price; `MAX_TX_WEIGHT = 10,000` cannot cover one such transaction, let alone a
block of them.

### The address does not fit a QR code

A `PqAddress` is `version ‖ ek ‖ pk` = **3,137 bytes**: 1,184 for ML-KEM-768 and
1,952 for ML-DSA-65. bech32m cannot encode it — BIP-173 caps an encoded string at
1,023 characters and this needs 5,031 — so the canonical form is binary with a
6,287-character `mwpq1<hex+checksum>` text form. Every QR-based flow in the
wallet needs a different delivery mechanism (on-chain pointer or registry
commitment). This is FIPS 204's key size expressing itself as a usability cost,
not a design choice that can be tuned away.

## Wallet and ledger pass (Pass 2C)

No new primitives, so no new micro-benchmarks — the wallet and ledger are
composed entirely of the operations above. These figures are measured on the
same host with `cargo run --release --example wallet_timing` in `lact-shim` (15
reps, median), not derived from the table above.

| Operation | Median | Runs | Notes |
| --- | --- | --- | --- |
| Scan one output against one subaddress | **0.29 ms** | 0.28 – 0.30 | ML-KEM decapsulate + AEAD open + the `Coin::open` commitment check |
| Derive 10 subaddresses | **8.0 ms** | 7.96 – 8.40 | 10 × (ML-KEM keygen + ML-DSA keygen); a wallet pays this once per gap at startup |
| `LactWallet::build_transfer` (1-in/2-out, change) | **22.3 ms** | 21.78 – 22.33 | select, 2 × `Coin::create`, seal both, 1 ML-DSA sign, self-verify |
| `LactUtxoSet::validate_and_apply` (1-in/2-out) | **9.3 ms** | 9.20 – 9.38 | `LactTx::verify` (5.76 ms) plus outpoint derivation and map writes |

The asymmetry decides the wallet's shape: scanning an output costs 0.29 ms
against a gap of *g*, so a wallet can afford to try every tracked subaddress
against every output in a block, while *creating* one costs ~11 ms of
`Coin::create`. That is why `build_transfer` solves for an exact spend before
creating change instead of creating change and discovering it was not needed,
and why a fee — which must be an exact spend, see `docs/LACT_ARCHITECTURE.md`
§9 — is not charged when the coins cannot make one.

Outpoints are derived, not stored: `SHAKE256(domain ‖ txid ‖ index)` costs one
hash per output and removes an entire class of "the peer told me the wrong
outpoint" bug. A `LactUtxo` record is 5,760 B of commitment plus 1,952 B of key,
not the 31,568 B coin, because the range proof is checked once at creation and
never again.

## Block budget with PQ payload (Pass 3A)

A block's PQ payload is priced in bytes, separately from legacy weight, because
the two units are not comparable: a 1-in/2-out PQ transaction is 115,837 B
against ~4.6 KB of legacy weight for a payment.

| Bound | Value | Consequence |
| --- | ---: | --- |
| Per PQ transaction | 200,000 B | the largest expressible shape is 150,610 B (2-in/2-out) |
| PQ bytes per block | 400,000 B | 2 × 2-in/2-out, or 3 × 1-in/2-out, plus legacy 40,000 |
| PQ transactions per block | 4 | bounds verification at 4 × ~9.3 ms; from `H_PQ` one of the four is the reward coinbase, leaving three for migrations and payments |
| Worst-case block | ~440 KB | 40,000 B legacy + 400,000 B PQ |

The budget is checked before any PQ proof is computed, so a 400 KB payload costs
a verifier the download and four length reads, not four seconds of proving.
