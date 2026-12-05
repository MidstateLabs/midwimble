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
