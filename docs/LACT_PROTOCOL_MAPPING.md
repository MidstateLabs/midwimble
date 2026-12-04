# LACT+ → Midwimble component mapping

Reference: `jaymine/LACTv2` at `554a345b2f028d00e65dbefb90be54441b0327f7`
(`experiments/lact-lab/vendor/LACTv2`), paper MDPI Cryptography 7(2):24.

Proposed target: the phase-two design only. Nothing here is wired into the
`midwimble` crate; the column exists to show where each piece *would* sit if the
construction were adopted.

## 1. Type mapping

| LACT+ (`include/lactx_store.h`) | Midwimble today | Proposed phase-two role |
| --- | --- | --- |
| `context_t` (H, q, one_N, seed) | `types::consensus_params` | Deterministic public parameters, derived from a fixed seed in consensus, never from env |
| `coin_t` (`u`, `t1`, `t2_hints`, `z[]`, `R[]`, `s`, `x2`) | `Output { commitment, range_proof, pq_tag, policy }` | Commitment + range proof + receiver authority tag; `pq_tag` and `policy` are Midwimble-only fields with no LACT+ analogue |
| `header_t` (`pk`, `sigma[]`, `u`, `t1`, `z0`, `z1`, `R[]`, `y_hints`, `delta`, `s_hat_p`, `s0_hat`) | `Kernel` / `Header` | Balance, carry and activity proofs; replaces kernel excess *and* kernel signature |
| `store_t` (`supply`, `coinbase`, `ctx`, `u`) | `State` + UTXO set | Aggregate state: running supply, coinbase counter, aggregated `u`, spent set |
| `key` (`[LACTX_m - D][r_BYTES]`) | `(value, blinding)` pair | Opening secret; **not** sufficient for spend authority (see architecture doc §2) |

## 2. Function mapping

| LACT+ function | Midwimble call site | Notes |
| --- | --- | --- |
| `lactx_init(seed)` | node startup / consensus params | Seed must be a consensus constant per network, not a config knob |
| `lactx_coin_create(ctx, coin, mask, v)` | `builder` output construction, coinbase | Produces commitment + range proof; wallet keeps `(mask, v)` |
| `lactx_coin_verify(ctx, coin)` | `apply_body` output check, mempool admission | Cheap per-output sanity; does not prove balance |
| `lactx_coin_open(ctx, coin, mask, v)` | wallet scan / balance display | Receiver-side only; never a consensus call |
| `lactx_header_create(ctx, h, out…, in…)` | `builder::build_transaction` | Requires every input opening, so it runs in the spender's wallet, not a server |
| `lactx_header_verify(ctx, h)` | `apply_body` transaction check | Replaces kernel-excess + kernel-signature verification |
| `lactx_minted_header_create` | coinbase construction | Mint path; pairs with the emission schedule |
| `lactx_tx_init` / `lactx_tx_free` | transaction parse/serialize lifecycle | Rust ownership replaces manual init/free |
| `lactx_header_init` / `lactx_header_free` | header (de)serialization | Carry rows are `LACTX_L * get_carry_range(n)` polys; sizes vary with `n` |
| `get_carry_range(n)` / `set_carries` | weight and fee accounting | Carry proof size growth with input/output count must enter `WEIGHT` |
| `lactx_ucoin_add` | UTXO insert after block accept | Stores the coin record (or its hash) |
| `lactx_ucoin_check` | double-spend check in `apply_body` | The only real duplicate-spend defence |
| `lactx_ucoin_delete` | UTXO removal on spend | Pruning interacts with anchored recovery |
| `lactx_header_add` | header/anchor store | Feeds the MMR |
| `lactx_db_read` (aggr_pk, aggr_u) | chain tip state read | Aggregate commitments needed to validate the next header |
| `lactx_db_connect` / `lactx_db_close` | storage open/close | Reference uses SQLite; Midwimble would use its own store |

## 3. Where the two layers meet

The mapping is deliberately *not* one-to-one. Midwimble needs three things LACT+
does not have:

1. **`pq_tag` + `policy` on every output** — receiver-only spend authority, held
   separately from the opening (architecture doc §2). LACT+ has no owner key.
2. **A per-input signature over a canonical message** — the LACT+ balance
   signature covers values and blinds, not "this input, in this transaction,
   under this domain".
3. **A spent marker independent of the coin record** — LACT+ deletes spent coins
   from its store; Midwimble's pruning and anchored recovery need the marker to
   survive the record.

## 4. Size and weight consequences

Record sizes are **reported by the library, not assumed**. This iteration wraps
the struct-level API, so what it can state is the in-memory footprint:
`sizeof(coin_t)`, `sizeof(header_t)` and `sizeof(context_t)`, printed by
`lact-bench`. Those are large — the reference allocates one 256-coefficient
polynomial array per commitment component.

The library exposes **component** packers (`pack_poly_ring`, `pack_poly_z`,
`pack_poly_m_R`, `get_sig_bytes`) but no whole-record packer, so a wire size for
a coin or a transaction cannot be derived from the pinned code without inventing
a layout. This document therefore makes no wire-size claim; the benchmarks file
records the in-memory numbers and marks wire size as unmeasured. Any figure
quoted from the paper must be treated as unverified against this implementation.
