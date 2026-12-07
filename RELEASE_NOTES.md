# 2.0.0 — Post-quantum Midwimble (LACT+)

This release adds a post-quantum confidential transaction layer beside the legacy
chain, and a one-way turnstile that moves value into it. Everything legacy stays
byte-identical: no block, encoding or hash from earlier versions changes.

## What is new

- **LACT+ confidential transactions.** Lattice-based, confidential amounts,
  carried *beside* the legacy block in a `LactBatch` wrapper, committed into the
  block's midstate by `lact_root` so the proof of work covers them. A block with
  no PQ payload encodes exactly as before.
- **Exit-only legacy turnstile, activating at block `80,000` (`H_PQ`).** From
  activation the legacy pool accepts nothing but exits: no legacy payments, no
  legacy change, no legacy coinbase. Rewards are PQ-only from that height, and
  legacy issuance freezes.
- **30-day migration window, hard sunset at block `123,200` (`H_SUNSET`).** From
  the sunset no legacy spend of any kind is valid and the remaining pool is sealed
  for good.
- **Per-block velocity cap (`100 * COIN`)** on top of a hard supply cap: a block
  may burn at most that much, and never more than `legacy_pool_remaining`, so a
  curve break cannot drain the pool in one block.
- **Atomic `MigrationBundle`.** A migration is a legacy burn and a
  `LactKind::Mint` carried as one indivisible pair — admitted, queued, gossiped
  and mined together, or not at all. The burn is provably unspendable (an owner
  key nobody holds the discrete log of) and names, on chain, the key allowed to
  spend the mint.
- **`/midwimble/lact/1.0.0` P2P lane**, separate from the legacy protocol so a
  legacy peer is never sent a message it cannot decode; per-peer rate limiting
  under a PQ budget.
- **`/lact/migrate` RPC endpoint**, budget-checked before decode, alongside the
  existing `/lact/*` surface (`state`, `mempool`, `tx`, `utxo`, `block`,
  `template`, `submit`).
- **`midwimble params`** now prints the PQ schedule: activation height, sunset
  height and the per-block turnstile cap.
- **The standalone wallet speaks PQ.** The PQ wallet layer now lives in this crate
  as well as in `walletd`, deriving its identity from the same recovery phrase
  with the same derivation, so one phrase gives one `mwpq1…` address in both:
  - `midwimble wallet pq-address` — print this wallet's PQ receive address.
  - `midwimble wallet pq-balance` — sync the PQ set from `--rpc` and print the
    spendable balance, the pool's pending transaction count and the coin count.
  - `midwimble wallet pq-send <ADDRESS> <AMOUNT> [--fee <FEE>]` — sync, build,
    sign and submit a PQ transfer to a `mwpq1…` address.
  - `midwimble wallet migrate [--yes]` — sweep every spendable legacy MDW coin
    into this wallet's `mwpq1…` address as one atomic `MigrationBundle`: the
    legacy burn and the `LactKind::Mint` that receives it, submitted to
    `/lact/migrate` together. One-way, whole coins, no legacy change; it prints
    the amount and the destination and asks before it does it.
  PQ coins are kept in the wallet file alongside the legacy ones, and a file
  written before the PQ fields existed loads unchanged as "never scanned".

## Upgrade deadline

**Node operators and miners must upgrade before block `80,000`.** A node running
the previous rules rejects every block from `H_PQ` on (legacy coinbases and legacy
outputs), so it will stop following the chain at that height rather than warn.

## Known limitation

The built-in miner places queued migration bundles into the blocks it mines (both
halves, atomically). `/lact/template` does **not** yet do the same for external
miners: a template it returns is built from the legacy mempool alone, so an
external miner cannot include a migration until that is wired. Migrations are
still mined by any node running its own miner.
