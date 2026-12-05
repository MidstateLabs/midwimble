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
