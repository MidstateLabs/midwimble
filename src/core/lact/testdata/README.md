# `core::lact` oracle vectors

`oracle_coin.bin` (31,568 bytes) and `oracle_coin_opening.txt` were produced by
the **pinned C reference**, not by the Rust implementation, so that
`verifies_the_oracle_coin` and `opens_the_oracle_coin` test the Rust code against
an independent implementation rather than against itself.

Procedure (run from the repository root):

```sh
cd experiments/lact-lab
CARGO_TARGET_DIR=$HOME/.cargo-target-lab cargo run --release --bin oracle-gen -- \
  ../../src/core/lact/testdata/oracle_coin.bin \
  ../../src/core/lact/testdata/oracle_coin_opening.txt 1000000
```

`oracle-gen` calls `lactx_coin_create` under `LAB_SEED`
(`MIDWIMBLE-LACT-LAB-SEED-000000000000000000000000`), packs the record with
`pack_poly_ring_custom` at the reference's own widths, re-unpacks it, and asserts
the reference verifier still accepts it.

The record is not reproducible byte for byte: the mask and the value-mask seeds
come from OpenSSL's `RAND_bytes`. It is a *recorded* witness, and it stays valid
because verification has no randomness. Regenerating it is safe — the tests read
whatever this file contains — but the pinned first coefficients in
`oracle_fields_match_reference` must be updated from the new record:

```sh
CARGO_TARGET_DIR=$HOME/.cargo-target-lab cargo run --release --bin oracle-check -- \
  ../../src/core/lact/testdata/oracle_coin.bin /tmp/fields.txt
```

`oracle_coin_opening.txt` holds `value <decimal>` and `mask <hex>` for the same
record. It exists so the mask-packing path (`set_mask` semantics) can be checked
against the reference's own mask bytes: the Rust `Coin::open` must reproduce `u`
from them.

## `oracle_header.bin` (58,864 bytes, 2-in/2-out)

Produced by the pinned C reference through `lactx_header_create`, packed with
`shim_header_pack`. The header is **self-contained**: `lactx_header_verify`
takes only `(ctx, header)`, so no coin records are needed to check it.

```sh
cd experiments/lact-lab
CARGO_TARGET_DIR=$HOME/.cargo-target-lab cargo run --release --bin oracle-header-gen -- \
  ../../src/core/lact/testdata/oracle_header.bin
```

Inputs are 600,000 + 400,000 and outputs 700,000 + 300,000: the reference
refuses a header whose two sides do not sum to the same total
(`lactx_header_create` returns 0 before proving anything). A sidecar
`oracle_header.bin.txt` records the shape and amounts.

Re-verify and localise a stage:

```sh
cargo run --release --bin oracle-header-check -- ../../src/core/lact/testdata/oracle_header.bin 2 2
cargo run --release --bin oracle-header-trace -- ../../src/core/lact/testdata/oracle_header.bin /tmp/h.txt
```

`oracle-header-trace` dumps `y`, `s0`, `s1`, `s2`, `t2` and both recomputed
challenge seeds from the reference, which is what a Rust mismatch is compared
against. Like the coin, the record is not reproducible byte for byte — the
masks and carry seeds come from `RAND_bytes` — and it stays valid because
verification has no randomness.

**Origami `delta` is not in this fixture** because it is not in the wire format:
`shim_header_pack` never writes it and `lactx_header_verify` never reads it.

## `oracle_minted.bin` / `oracle_minted_full.bin` (38,384 bytes, 1-in/2-out)

Minted (coinbase) headers produced by the pinned C reference through
`lactx_minted_header_create`, packed with `shim_header_pack`. Both carry
`v_in = 1,000,000`; the first pays 250,000 out confidentially and mints the
750,000 change back as a public coin, the second mints the whole coinbase
account (`v_out == v_in`, change zero). Every minted header carries both amounts
in the clear, so "coinbase" and "fee-paying" differ in the ratio, not in which
field is non-zero.

```sh
cd experiments/lact-lab
CARGO_TARGET_DIR=$HOME/.cargo-target-lab cargo run --release --bin minted-header-gen -- \
  ../../src/core/lact/testdata/oracle_minted.bin 1000000 250000
CARGO_TARGET_DIR=$HOME/.cargo-target-lab cargo run --release --bin minted-header-gen -- \
  ../../src/core/lact/testdata/oracle_minted_full.bin 1000000 1000000
```

`shim_minted_header_create` zeroes the header before `lactx_header_init` because
the minted prover never writes the carry rows it does not use (`z1`, `t1`,
`t2_hints`): without that, the packed bytes would carry heap garbage and differ
on every run. With it, the fixture is a function of the amounts and the masks
alone — the record still is not reproducible byte for byte (the output coin's
mask comes from `RAND_bytes`), and it stays valid because verification has no
randomness.

The other direction — the reference verifying a header **this** engine produced —
is what closes interop, and is a separate command per direction:

```sh
# rust -> C, plain: 2-in/2-out and both mixed shapes
cd ~/lact-shim
CARGO_TARGET_DIR=$HOME/.cargo-target-shim cargo run --release --bin header-gen-rust -- /tmp/h22.bin 2 2
CARGO_TARGET_DIR=$HOME/.cargo-target-shim cargo run --release --bin header-gen-rust -- /tmp/h21.bin 2 1
cd ~/midwimble-base/experiments/lact-lab
CARGO_TARGET_DIR=$HOME/.cargo-target-lab cargo run --release --bin oracle-header-check -- /tmp/h22.bin 2 2
CARGO_TARGET_DIR=$HOME/.cargo-target-lab cargo run --release --bin oracle-header-check -- /tmp/h21.bin 2 1

# rust -> C, minted
cd ~/lact-shim
CARGO_TARGET_DIR=$HOME/.cargo-target-shim cargo run --release --bin minted-gen -- /tmp/m.bin 1000000 250000
cd ~/midwimble-base/experiments/lact-lab
CARGO_TARGET_DIR=$HOME/.cargo-target-lab cargo run --release --bin oracle-header-check -- /tmp/m.bin 1 2

# C -> rust (the stored fixtures above)
cd ~/lact-shim
CARGO_TARGET_DIR=$HOME/.cargo-target-shim cargo run --release --bin minted-check -- /tmp/c_minted.bin
```

All six commands print `ACCEPT` (or `reference verify: ACCEPT`) with
`repack identical: true`. `oracle-header-check` takes the shape because the
packed length depends on it: a minted header is `Header::packed_len(1, 2)`, the
same 38,384 bytes as a plain 1-in/2-out header.
