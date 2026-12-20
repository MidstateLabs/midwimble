# LACT+ → Midwimble component mapping

Reference: `jaymine/LACTv2` at `554a345b2f028d00e65dbefb90be54441b0327f7`
(`experiments/lact-lab/vendor/LACTv2`), paper MDPI Cryptography 7(2):24.

Status: the construction is **implemented** in `src/core/lact/` on the network
parameters, and this table is the provenance map between the reference and that
Rust code. The middle column names what the crate actually has; the right-hand
column says where the reference's piece landed. It was written as a proposal
before the port and is kept because the correspondence is not obvious from the
names.

What did **not** carry over: the reference's SQLite store (`lactx_db_*`) — the
crate keeps `LactUtxoSet` over redb via `storage.rs` — and its `delta` activity
proof, which is create-only and never verified, so it is not used.

## 1. Type mapping

| LACT+ (`include/lactx_store.h`) | Midwimble (`src/core/lact/`) | Where it lives |
| --- | --- | --- |
| `context_t` (H, q, one_N, seed) | `coin::LactContext` — matrix `H` expanded from `derive_seed(seed)`; `LactContext::network()` seeds it from `midstate.pq.params.v1` | `coin.rs`, `params.rs`; printed by `midwimble params`, never read from env |
| `coin_t` (`u`, `t1`, `t2_hints`, `z[]`, `R[]`, `s`, `x2`) | `coin::Coin` (packed 31,568 B) with its `coin::Opening { value, mask }`; the legacy `mw::Output` is untouched and shares no field with it | `coin.rs` (create/verify/open), `pack.rs` (wire form) |
| `header_t` (`pk`, `sigma[]`, `u`, `t1`, `z0`, `z1`, `R[]`, `y_hints`, `delta`, `s_hat_p`, `s0_hat`) | `header::Header` — balance and carry proofs over the coin set, with `create_minted` for the coinbase path | `header.rs`; wrapped by `tx::LactTx` |
| `store_t` (`supply`, `coinbase`, `ctx`, `u`) | `ledger::LactUtxoSet` — commitments, spend keys and optional value/height per outpoint | `ledger.rs` (`validate_and_apply_at`; one spend at block 91,495 is excepted, see `releases/v2.2.2.md`); the legacy supply stays in `State` |
| `key` (`[LACTX_m - D][r_BYTES]`) | `Opening { value, mask }` **plus** an ML-DSA-65 signature per input — the opening alone is not authority (architecture doc §2) | `coin.rs`, `tx.rs` (`tx::Input.spend_pk`, signature over the tx digest) |

## 2. Function mapping

| LACT+ function | Midwimble call site | Notes |
| --- | --- | --- |
| `lactx_init(seed)` | `LactContext::network()` / `init` / `resume` | One consensus constant per network (`midstate.pq.params.v1`); a snapshot's stored seed is checked against it on load |
| `lactx_coin_create(ctx, coin, mask, v)` | `Coin::create` (wallet, coinbase, mint) | Produces commitment + range proof; the wallet keeps the `Opening` |
| `lactx_coin_verify(ctx, coin)` | `Coin::verify`, inside `LactTx::verify` | Per-output proof check; the balance and the sums are checked above it |
| `lactx_coin_open(ctx, coin, mask, v)` | `Coin::open`, `wallet::LactWallet::scan_tx` | Receiver-side only; never consensus |
| `lactx_header_create(ctx, h, out…, in…)` | `header::Header::create` / `Header::create_minted`, via `tx::LactTx` | Runs in the spender's wallet, not a server |
| `lactx_header_verify(ctx, h)` | `Header::verify`, inside `LactTx::verify` | Replaces kernel-excess + kernel-signature verification for PQ value |
| `lactx_minted_header_create` | `LactTx::coinbase` (`template::pq_coinbase`) | Mints exactly `block_reward(height)`; the reward from `H_PQ`, refused before it |
| `lactx_tx_init` / `lactx_tx_free` | `LactTx::to_bytes` / `from_bytes` | Rust ownership replaces manual init/free |
| `lactx_header_init` / `lactx_header_free` | `Header::to_bytes` / `from_bytes` | Carry rows vary with the input/output count |
| `get_carry_range(n)` / `set_carries` | `header.rs` packing; `tx::LactTx::wire_len` | The payload budget is priced in bytes (`MAX_LACT_TX_BYTES`), not legacy weight |
| `lactx_ucoin_add` | `LactUtxoSet::validate_and_apply` | Stores the outpoint, commitment rows, spend key |
| `lactx_ucoin_check` | the same `validate_and_apply`, before any mutation | Duplicate-input and existence checks happen before the first write |
| `lactx_ucoin_delete` | spend inside `validate_and_apply`; undo in `storage::LactUndo` | Rollback is an explicit undo record; a set that does not match the chain is rebuilt from stored blocks (`node::rebuild_lact_set`) |
| `lactx_header_add` | block payload storage (`storage::save_lact_batch`) and the PQ root fold | Feeds `lact_root` and the block's midstate |
| `lactx_db_read` (aggr_pk, aggr_u) | not ported | `LactUtxoSet` keeps records directly; no aggregate-`u` read is needed |
| `lactx_db_connect` / `lactx_db_close` | `storage::Storage` (redb) | The reference's SQLite store is replaced, not wrapped |

## 3. Where the two layers meet

The mapping is deliberately *not* one-to-one. Midwimble adds authority and
spent-marking that LACT+ does not have, and keeps them outside the accounting:

1. **Receiver-only spend authority** — every PQ input carries the ML-DSA-65 key
   the output was paid to, and its signature over the transaction digest. The
   balance proof proves knowledge of the opening; it does not (and cannot)
   prove exclusive right to spend (architecture doc §2).
2. **A per-input signature over a canonical message** — the LACT+ balance
   signature covers values and blinds, not "this input, in this transaction,
   under this domain".
3. **Spent markers that survive pruning** — `LactUndo` records what a block
   removed, so a reorg can rewind the PQ set; the legacy side keeps its kernels
   for the same reason.

## 4. Size and weight consequences

Record sizes are **reported by the library**, and packed wire sizes come from the
packer that mirrors the reference's own store layout (`lactx_ucoin_add`,
`lactx_header_add`). Measured on this host: a coin packs to 31,568 B, a 2-in/2-out
header to 58,864 B, so a self-contained 2-in/2-out transaction is 185,136 B
against roughly 1.5 KB today. A Midwimble transaction references spent coins
rather than carrying them, so the comparable figure is the header plus the new
outputs: a 1-in/2-out PQ transfer is 115,837 B against about 4.6 KB of legacy
weight for a payment, and a 2-in/2-out one is 150,610 B. That is why PQ payload
is priced in bytes (`MAX_LACT_TX_BYTES = 200,000`, `MAX_LACT_BLOCK_BYTES =
400,000`) instead of legacy weight, and why a block carries at most four PQ
transactions.
