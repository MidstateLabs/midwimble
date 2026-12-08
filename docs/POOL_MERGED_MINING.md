# Pool merged mining

A midstate pool mines midwimble at the same time, and pays its miners in both
coins. Miners change nothing: no bond, no midwimble software, no second wallet
unless they want the rewards.

This matters more than solo merged mining. Most hashrate mines through pools,
and midwimble's security rests on merged miners showing up. It also spares
miners the fractured wallet that importing mined coinbases produces.

## Who holds what

- **The pool operator** runs a midwimble node with a mining bond
  (`docs/BONDED_POW.md`). One bond lets a pool mine, but the per-bond cap
  decides how many of its blocks count in full. Once 360 or more bonds are
  active, each bond counts at full weight for at most 1/360 of the last 1,440
  blocks (four a day), so a pool with a share `s` of the hashrate needs about
  `360 × s` bonds: 108 at 30%. While fewer bonds are active, they share the
  window equally. Blocks past the cap stay valid and still pay, but add almost no
  weight, so they lose any fork race against a block from a bond under its
  quota.
- **Co-bonders** supply the extra bonds. A co-bonder locks their own MDS in a
  bond naming the pool's mining key and keeps the owner key, so only they can
  ever spend it. The node takes them while it runs (`POST /co-bonds`, which a
  `midstate pool` in front of it publishes), or at startup with `--co-bond
  <file>`, and signs every block with whichever bond has the most quota left
  (`docs/BONDED_POW.md`, "Co-bonding and the per-bond cap").
- **Miners** keep mining midstate shares exactly as now, and never need a
  bond. (Both chains switch from the BLAKE3 chain to Midstate Walk, each at
  its own height. A pool merges only jobs whose two blocks take the same
  proof of work: `/merge/job` says which in `pow`. Between the switches it
  mines midstate alone.) Below block 87,000 a miner who registers a midwimble
  address with the pool is paid directly in the midwimble coinbase, provably,
  the same way midwimble's own pool pays. From it the block pays one drawn PQ
  winner, so a miner also has to register an `mwpq1…` address to be in the draw
  at all.

## Why it works

Midstate's pool already plants its score-commitment root in the salt of a
coinbase output. Midwimble's merged-mining commitment goes in the salt of the
coinbase's last output. They simply live in different outputs of the same
coinbase, and neither knows about the other.

A share is a midstate header that met the pool's share target. If that same
header happens to clear midwimble's target, it is a valid midwimble block,
because the midstate coinbase commits to a midwimble block. One search, both
chains: exactly what a solo merged miner does, only the pool builds the
coinbase and so places the commitment.

## The protocol

Two endpoints on the midwimble node, and no new process:

**`POST /merge/job`** — the pool asks what to commit to.

```json
{ "payouts": [ { "address": "mw1…", "weight": 41 }, … ],
  "payout_pq": "mwpq1…" }
→ { "commitment": "<32 bytes hex>", "target": "<32 bytes hex>",
    "mining_hash": "<32 bytes hex>", "height": 1234,
    "prev_hash": "<32 bytes hex>", "orphans": 0,
    "reward": 23932616, "pow": "blake3-chain" }
```

The node builds a midwimble template paying those addresses in those
proportions, signs it with the bond that has the most quota left, caches it,
and returns the commitment to plant plus the target a share must beat to be a
midwimble block. `reward` is what that block mints, subsidy plus fees, in base
units; midstate's pool passes it on to browser miners, which estimate their
earnings with it. `pow` is the proof of work the block takes.

**`payout_pq` is required at or after block 87,000.** From activation the
block's whole reward is one PQ coinbase paying a single `mwpq1…` address, so
the request carries `"payouts": []` and `payout_pq`, and the node refuses a
template at that height without it. The pool picks that address with its own
single-winner draw over the same committed window — weight-proportional among
the owners that supplied a PQ address, seeded by the block the job builds on —
and asks the node to pay it. Below activation the field is ignored, the legacy
payouts are paid as before, and the commitment and the audit are the legacy
ones (`pool::audit_job`).

`prev_hash` is the block the template builds on, normally midwimble's tip.
While the tip is a run of other producers' over-cap blocks, the node builds
on the block before the run instead, if its bond counts in full there
(`docs/BONDED_POW.md`, orphaning over-cap blocks): the block outweighs the
whole run and replaces it. `orphans` says how many blocks it would replace,
0 on the tip. Nothing changes for the pool: `/merge/found` takes the block
just the same. `"orphan_over_cap": false` in the request keeps the template
on the tip.

**`POST /merge/found`** — the pool found one.

```json
{ "mining_hash": "…", "batch_template": { … midstate batch JSON … },
  "commit_index": 3, "nonce": 12345, "final_hash": "…" }
→ { "accepted": true, "height": 1234 }
```

The node rebuilds the parent proof from the midstate template, checks that it
really commits to that mining hash, seals the midwimble block with it, and
applies it.

## What the pool changes

1. **Configuration:** the midwimble node's address, and a midwimble payout
   address per miner (optional; miners without one simply aren't paid in
   midwimble).
2. **Building a job:** call `/merge/job` with the same score table the job's
   precommitment root is built from, put the returned commitment in the salt of
   the coinbase's **last** output, and remember that output's index. Keep the
   returned target in the job. Consensus accepts the commitment in the last
   output only: a commitment anywhere else would let one solved parent seal
   several conflicting midwimble blocks at the same height, so the node refuses
   it. The pool's own score root goes in any earlier output.
3. **Processing a share:** if the share's final hash also clears the job's
   midwimble target, call `/merge/found` with the job's batch template, the
   commitment output's index, and the share's nonce and final hash.

Everything else — share accounting, payouts, the provably-fair score tree —
stays as it is. A pool that doesn't configure a midwimble node behaves exactly
as before.

Both endpoints are exercised end to end by `tests/pool_merge.rs`, against a
stand-in midstate node: a pool asks for a commitment, plants it, searches once,
and hands back a nonce that becomes a merge-mined midwimble block signed by the
operator's bond. The test also checks the refusals that matter — a mining
hash the node never issued, a commitment claimed in the wrong coinbase output,
and a commitment that is not in the last output — because the node rebuilds
the proof itself rather than trusting the pool.

## Failure behaviour

- **The midwimble node is unreachable:** the pool builds jobs without a
  commitment and mines midstate alone. Merged mining is an extra, never a
  dependency.
- **Every bond lapses, or the node has none:** `/merge/job` fails, and the
  same thing happens. The pool keeps mining midstate.
- **The pool is short of bonds:** nothing fails at first. Its blocks past the
  cap are still valid, but add almost no weight, so a producer under its own
  cap replaces them with a single block (`docs/BONDED_POW.md`, orphaning
  over-cap blocks), and replaced blocks pay nothing. Add bonds or co-bonds.
- **A midwimble block is rejected:** the midstate block, if the share cleared
  midstate's target too, is unaffected. The two submissions are independent.
- **Refreshing jobs:** a commitment names one midwimble block, so a job's
  commitment goes stale when midwimble's tip moves. The pool should refresh
  jobs on midwimble's tip as well as midstate's. A stale commitment costs
  nothing; those shares simply don't yield midwimble blocks, unless every
  block since was over cap and the job's own counts in full: then the node
  still takes it, and it replaces them.

## Paying miners in midwimble

Below block 87,000 the payouts the pool sends with `/merge/job` become the
midwimble coinbase's outputs, so miners are paid directly by the block, with the
same receipts and audit midwimble's own pool provides (`pool::audit_job`). A
pool that would rather pay from its own wallet can send a single payout to
itself instead; the provable path is the default worth keeping.

From block 87,000 the reward is one PQ coinbase, so the pool announces
`"payouts": []` and `payout_pq`: one address, drawn from the committed window by
weight among the owners that supplied one. The block pays it with zero custody —
the pool never holds the coin — and any miner can recompute the winner from the
window the pool published. A pool that prefers to be paid itself sets
`payout_pq` to the operator's own address and pays its miners from its wallet,
trading the provable path for the old per-miner split it cannot have.

## Paying for bonds

A pool's bonds are capital locked so that its miners' blocks count in full.
How they are paid for is pool policy, not consensus: for example, a bond fee
taken from each midwimble coinbase and paid to the owner of the bond that
signed the block, whether that is the operator or a co-bonder. Paid in the
coinbase, it is as provable as the miners' payouts. `midstate pool` does this
evenly per bond: a co-bond handed in with a midwimble address shares in the
pool's fee and cuts that address's own fee (`--co-bond-reward`,
`--co-bond-fee-cut`). A rent for the bond that signed each block is not built:
`/merge/job` does not report which bond will sign.
