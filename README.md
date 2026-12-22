# midwimble

A privacy chain built from midstate's networking and consensus plus
MimbleWimble transactions, with receiver-only spend authority. It is
merge-mineable with midstate, and anchored to midstate for finality and
disaster recovery.

**It is post-quantum, and it shipped that way rather than promising it.** Beside
the MimbleWimble chain runs a lattice-based confidential transaction layer
(LACT+): hidden amounts, no elliptic curves anywhere in a PQ output, and its
payload folded into the block's midstate so the proof of work covers it. From
block **87,000** new value enters that layer and the legacy pool becomes
exit-only; from block **130,200** the legacy pool is sealed. What is left of the
old chain has a dormant hash-based recovery claim under it either way.

**Status:** Live since 16 October 2026 (03:41 UTC); full bond rules since
31 October 2026. Not audited.

The current release is **v2.2.3**. A v2.2.2 node following a heavier branch could
ban the honest peers it needed, and over a slow link could fetch the same PQ
payloads again and again without finishing a chunk; v2.2.3 fixes both. Replace
the binary and keep the database: no resync and no consensus change.

**v2.2.2**, which every node that has run v2.2.1 should have or go past: a
v2.2.1 sync longer than one chunk applied each chunk to the PQ set
the session started with, so the coins of the chunk before were lost. Such a
node later fails to follow a reorg ("PQ undo names output … the set does not
hold"), or refuses a valid block. v2.2.2 carries the set from chunk to chunk,
and on its first start checks the stored set against the chain's own blocks and
rebuilds it if it is wrong, fetching any payload an older version overwrote.
It also stops banning honest peers on a heavier branch when a sync resumes, and
asks every PQ peer for a payload the sync peer does not have.
Replace the binary and keep the database: no resync. One consensus exception:
block 91,495 spends a PQ coin no block created, which damaged nodes accepted and
built on, and v2.2.2 accepts that single transaction at that height; see the
notes.

**v2.2.1**: a sync that follows a reorg validates a
competing block against the PQ set at the fork point, not at the tip. The two
sets differ by exactly the coins the branch being replaced spent, so a competing
block that spends one of them — a relayed transaction both producers included —
was refused as "proof does not verify" and the honest peer that served it
banned. No consensus rule changes: the block was always valid. Two more faults
behind it are fixed: a fetched payload was written into the table the chain reads
from as it arrived, so a rejected branch left its blocks in rows the next rewind
replayed, and `/lact/block/{height}` served them to wallets; payloads are now
held on the sync session until a chunk commits, and a row that is not the block
the chain holds is refused (the RPC answers `409 Conflict`). A node that adopted
a competing branch without a collision under v2.2.0 has a PQ set that is quietly
wrong; v2.2.2 repairs it.

**v2.2.0** changed one rule: the per-block burn cap steps up to 1,000 MDW
at block **105,000**, and two wallet bugs that hid PQ coins are fixed. A legacy
output is burned whole — no change, no fee, and the pool is exit-only — so an
output worth more than 100 MDW could never be migrated at all; from 105,000 the
cap is 1,000 MDW and it can. The `prune` after every scan read `/lact/utxo`'s
`value`, which is published only for a *public* coin, so every confidential coin
— each payment, each mined reward, each migration mint — was read as spent and
dropped (`found: 13, pruned: 13` and a balance of zero); it reads `found` now.
And `midwimble wallet rescan` rewinds the PQ scan with the legacy chain, so a
rescan followed by `pq-balance` re-reads the coins the old rule had discarded.
**Every node, miner, pool and bond operator must run v2.2.0 before block
105,000** (scheduled for 28 December 2026, 01:41 UTC, if blocks arrive on time):
a node still judging burns at 100 MDW refuses the first block that burns more
and leaves the chain. The per-bond escalator at block **95,000** is unchanged
(scheduled for 21 December 2026, 03:01 UTC).
**Every node, follower, pool and bond operator must run v2.1.1 or later before
that block: it supersedes v2.1.0, whose `N` also counts idle bonds — so it
charges premium this release does not and refuses blocks this release accepts,
and a follower left on v2.1.0 stops at the first one.** From the height a valid
block must also beat a target its bond's recent cadence has hardened, and the
hard per-bond block cap is gone.
The escalator's `N` counts the bonds that are *in use* — those that signed the
trailing 1,440-block window — so an idle registered bond set cannot move the
schedule, and the built-in miner grinds the escalated target rather than the
one the header claims. Notes: `docs/releases/v2.2.3.md` (v2.2.2's
PQ set repair and block 91,495: `docs/releases/v2.2.2.md`; v2.2.1's fork-point fix:
`docs/releases/v2.2.1.md`; v2.2.0's burn cap and wallet fixes:
`docs/releases/v2.2.0.md`; v2.1.4's scan and
template fixes: `docs/releases/v2.1.4.md`; v2.1.3's sync and relay fixes:
`docs/releases/v2.1.3.md`; v2.1.2's storage repair: `docs/releases/v2.1.2.md`;
the escalator is v2.1.1's: `docs/releases/v2.1.1.md`).

A v2.0.0 database needs care as well, for the earlier switch at block 87,000:
v2.0.0 derived its PQ ledger from the laboratory seed (`LAB_SEED`), while
v2.0.1 and later derive every commitment from `midstate.pq.params.v1`, and a
v2.0.0 database is refused rather than loaded (`PQ snapshot was written under
the laboratory seed`). That refusal fires while the node opens its database,
before `--checkpoint` can run, so an operator upgrading a v2.0.0 data directory
must start with a fresh `--data-dir` and resync from a checkpoint (or from
peers); the old directory can stay on disk untouched.

`midwimble --version` prints the release; `midwimble params` prints the
schedule, including the activation height, the sunset height (block 130,200,
30 days later) and the per-block turnstile cap.

About 76,000 lines of Rust. The public explorer is
[mw.cypherpunk.gold](https://mw.cypherpunk.gold/), the browser wallet
[midwimble.xyz/wallet](https://midwimble.xyz/wallet/). See
`docs/ANCHORING.md` for the anchoring and recovery design.

## What came from where

| Area | Source | Notes |
|---|---|---|
| `core/finality.rs`, `core/extension.rs`, `core/wots_simd.rs` | midstate | verbatim |
| `core/mmr.rs`, `core/simd_mining.rs` | midstate | plus marked additions (MMR prefix truncation, multi-seed SIMD verification) |
| `core/wots.rs`, `core/mss.rs` | midstate | key-reuse punishment section dropped; MSS checkpoint file keyed by seed (see *Upstream bug*) |
| `core/gpu_mining.rs` | midstate | wgpu 30 fix and opt-in software adapters (for testing only) |
| `core/cuda_walk.rs`, `core/cuda/walk_miner.ptx` | midstate | CUDA miner for Midstate Walk; the PTX byte for byte |
| `network/amino.rs` | midstate | verbatim except the rendezvous label |
| `network/*`, `core/state.rs`, `core/types.rs`, `core/filter.rs` | midstate | MW payloads, `/midwimble/*` protocol ids |
| `sync.rs`, `node.rs`, `mempool.rs`, `storage.rs`, `miner.rs`, `pool.rs` | midstate (design) | re-implemented around the MW core |
| `core/mw/*` | mimblewimble | hardened, with the ownership fix |
| `core/auxpow.rs`, `merge_mine.rs` | new | merged mining with unmodified midstate nodes |
| `core/anchor.rs`, `core/recovery.rs`, `anchor.rs` | new | anchoring and dormant post-quantum recovery |
| `core/snapshot.rs`, `finality.rs` | new | anchored pruning: finalized checkpoints, snapshots, checkpoint sync |
| `wallet/`, `rpc.rs`, `bin/main.rs` | new | mimblewimble-style wallet, midstate-style RPC |

## Design summary

### Consensus (midstate)

- **Proof of work:** sequential BLAKE3 (`H^N(H(header ‖ nonce))`, N = 1,000,000)
  below `WALK_ACTIVATION_HEIGHT` (37,300), then **Midstate Walk**
  (`core/walk.rs`, shared with midstate), a CPU-friendly walk over a 256 KiB
  scratchpad, natively and merged. Relayed and anchored midstate headers
  follow midstate's own switch at its height 371,500
  (`MIDSTATE_WALK_ACTIVATION_HEIGHT`, which must match midstate's).
- **Difficulty and time:** ASERT with a 4-hour half-life and a 60-second target.
  Timestamps must beat the median of the last 11 blocks and may be at most 15
  minutes ahead.
- **Fork choice:** cumulative work, less what two caps withhold, tie-broken by
  the lower midstate. Each bond's blocks count in full up to its share of the
  day (four blocks once 360 bonds are eligible), and no block counts for more
  than a quarter above the lowest of the week before it (`docs/BONDED_POW.md`).
  Each header claims its chain's weight under its proof of work, so sync
  compares chains by it too. A block must be signed whenever a registered bond
  could sign it; while none can (before the first registration), an unsigned
  block counts for 1/1,024 of its work. From height 50,000 a signed over-cap
  block is invalid, so it is never weighed (`docs/OVER_CAP_INVALID.md`).
- **State root:** covers the UTXO set, the kernel set, the chain MMR, the
  running excess sum, the total offset, the supply, the bond set and the
  midstate relay.

### Emission (`core/types.rs`, `docs/LAUNCH.md`)

- **Supply:** at most 1,000,000.00000000 coins (8 decimals). The schedule
  reaches that exactly at about block 49.7 million (~95 years), but it is a
  ceiling rather than a promise: until height 50,000, a block whose signer
  is over its per-bond cap mints less than the schedule allows and the
  difference is burned, so the chain's supply parts from the curve (see
  **Over-cap taper**). From height 50,000 that burn stops: over-cap blocks
  are invalid, every valid block mints the full subsidy, and supply follows
  the schedule again from a total already behind by whatever was burned
  (see **Over-cap blocks invalid from height 50,000**).
- **Slow start:** the reward ramps linearly over the first 30 days, so the
  blocks mined while the network is small and least known are worth little.
- **Halvings:** 0.23932616 per block in era 0, halving every 2,100,000 blocks,
  the same wall-clock era as Bitcoin's. ASERT's genesis anchoring keeps the
  halving dates predictable to within a day or two.
- **Over-cap taper:** from the mainnet switch until height 50,000, a bond that
  has signed `n` of the last 1,440 blocks against a cap of `cap` mints only
  `reward x cap / n` of a block's subsidy, rounded down; fees are always paid
  in full. What the taper withholds is never minted by anyone -- it is a burn,
  not a redistribution -- so earning the whole reward means spreading hashrate
  over enough bonds, and the capital locked grows with the hashrate it covers.
  It is the same `n > cap` test that already drops an over-cap block's
  fork-choice weight to 1/1024 of its work, so pay and weight agree.
- **Over-cap blocks invalid from height 50,000:** from that height a signed
  block whose bond has signed more than its cap of its window
  (`n > cap`, the same test as the taper) is rejected, not tapered. From the
  same height the window ages: it is the last 1,440 blocks, less any stamped
  a day or more before the block being judged, so no stall lasts more than a
  day; and the cap is shared among the bonds in use, those that signed any
  other block of the window, so idle bonds no longer slow the chain. Below
  50,000, the taper above and the sliver weight still apply, on the last
  1,440 blocks and the cap of every eligible bond. That was a hard fork:
  every node, follower and miner had to run v1.4.1-DIMEBAG or later before
  height 50,000. From height **95,000** the cap is replaced by a per-bond
  difficulty escalator: a bond's blocks are never refused for signing too
  often, they pay a premium in proof of work instead, and the window's work
  is still credited in full. This is a hard fork too — every node, follower,
  pool and bond operator must run v2.1.1 before that block
  (`docs/releases/v2.1.1.md`).
- **Over-cap blocks are orphaned** (below height 50,000, local policy): one
  block that counts in full outweighs up to 1,023 over-cap ones, so while
  the tip is a run of other producers' over-cap blocks, a node can build on
  the block before the run and replace it (`--max-orphan-depth`, up to 100;
  `--no-orphan-over-cap` keeps a node on the tip). From height 50,000 this
  release has no valid over-cap blocks for that policy to replace. See
  `docs/BONDED_POW.md`.
- **Bond retarget:** from 30 November 2026, 00:00 UTC, what a *new* bond
  must lock follows midwimble's work, doubling once per four doublings of
  work since genesis (a 16-fold rise), from 128 gMDS to at most 512 gMDS.
  Bonds already registered keep the price they registered at.
  `midwimble bond register` and `GET /bonds` (`registration_min_bond`)
  report the current figure (`docs/BONDED_POW.md`).
- **Checkable anywhere:** the schedule is defined by its running total, so any
  node can check that a supply claimed at any height is one the schedule could
  have produced -- never above it, and below it by whatever has been burned;
  checkpoint-synced nodes check the snapshot they start from. The Pedersen
  audit ties the figure to the coins that actually exist.
- **After the cap:** a block pays only its fees, and a block with none carries
  no coinbase.

### Transactions (mimblewimble)

- **Commitments:** Pedersen commitments on Ristretto255 with aggregated
  Bulletproofs, padded to a power of two and bound to their outputs' metadata.
- **Stealth outputs:** each carries a one-time owner key
  `Ko = H(t)·G + B`, so only the recipient can spend.
- **Balance rules:**

  ```text
  Pedersen:  Σ C_out − Σ C_in + fee·G = Σ E + o·H
  Owner:     Σ Ko_in              = Σ E' + x·G
  Coinbase:  Σ C_cb − (subsidy + fees)·G = E_cb
  ```

- **Further rules:**
  - Kernel ids are unique across the chain (replay protection).
  - Coinbase outputs mature after 100 blocks.
  - Blocks list everything in canonical order.
  - A supply audit is available on any node.

### Merged mining with midstate (`core/auxpow.rs`)

- **Commitment:** a miner puts `H(NETWORK_MAGIC, midwimble mining hash)` in the
  salt of the last output of a midstate coinbase. Midstate's own
  `/block_template` computes the state root, so midstate needs no change.
- **Acceptance:** a midwimble block whose work is in such a midstate block is
  valid when the midstate block meets midwimble's target.
- **Proof size:** usually about 220 bytes. Proofs are checked during header
  sync in the same SIMD batches as native blocks.
- **Safety check:** the miner refuses to hash unless its reconstruction of
  midstate's fold reproduces the midstate node's mining hash exactly.

### Pool (`pool.rs`, after midstate's provably fair design)

The pool pays miners in the coinbase for as long as the chain pays a legacy
coinbase. From block 87,000 the block reward is a single PQ coinbase that pays
one address, so the pool draws **one winner per block** instead.

**Below `H_PQ` (legacy coinbase).**

- **Payouts (PPLNS):** every block pays the newest shares worth two blocks,
  directly in its coinbase. The pool's coinbase pays at most 31 addresses;
  owners entitled to at least 1/31 of the block are paid exactly, and smaller
  ones share the remaining outputs by systematic sampling, so everyone's
  *expected* payout is exactly their share and splitting work across addresses
  gains nothing. Nothing is deducted, so there is nothing to settle or restore
  after a reorganisation.
- **Commitment:** every job commits the window it pays and the window it
  freezes for the next tip (in the coinbase `extra` field). The sampling is
  seeded by the block the job builds on, and a job on a new tip must pay the
  window miners saw frozen on the previous one, so the pool cannot steer it,
  short of holding a new tip back until it has seen the next block. A miner
  run with `--node <own node's RPC>` refuses jobs for a height its own node
  passed more than 15 s earlier, which is how such a delay shows.
- **Ownership:** each miner hashes its own copy of the job, whose `extra`
  binds the commitment to the miner's address and which the node re-signs
  under the pool's bond (`/mining/bind`). Work found on one miner's copy is
  worthless to anyone else, so a share cannot be replayed onto another miner's
  address. A block with nothing to pay (no reward and no fees, after issuance
  ends) has no coinbase to bind, so work on it is credited to nobody.

**From `H_PQ` (one PQ coinbase, one winner).**

- **One address is paid, and it is drawn.** The reward is a single PQ
  coinbase, so there is no per-miner split to make. The pool draws one owner
  by weight from the same window, restricted to owners that supplied an
  `mwpq1…` address (the operator's own `--pq-address` is in the window too,
  with its fee weight). The draw is seeded by
  `hash_domain("midwimble.pool.draw.v1", prev_header_hash ‖ paying window
  root)`, and the winner is the owner whose weight covers one point in the
  eligible total derived from that seed, so it is fixed by the tip the job
  builds on and by the window the pool committed to; any miner can recompute
  it from the published window. The pool then asks the node's
  `/mining/template` for that single address (`payouts: []`, `payout_pq`), and
  the block pays it with zero custody: the pool never holds a coin.
- **What that costs.** One winner per block means a miner's expected payout is
  still proportional to its weight over many blocks, but the variance is high:
  a small miner can wait a long time between wins. There are no per-miner
  coinbase outputs, so every miner's copy of a job is the same header (nothing
  to bind), and a nonce is credited to whoever submits it first. The draw, the
  committed window and the spot checks still decide and prove the payout.
- **No legacy-only miners.** `mining.authorize` with no `mwpq1…` address is
  refused once the pool's chain is at `H_PQ`, with an error naming
  `--pq-address <mwpq1…>`: without one no share can ever be in the draw. Below
  activation the parameter is optional.
- **Miner audit:** before hashing, a miner checks the template hash, that the
  job is bound to its own address (legacy jobs) or pays exactly the owner the
  committed window draws (PQ jobs), that every share the pool accepted from it
  is counted, and, with its wallet's **view key** on a legacy job, that the
  coinbase pays it exactly what the rule gives it.
- **Privacy:** the window names owners by a hash of their address, and the
  pool publishes nothing that links a coinbase output to anyone. The view key
  stays with the miner; it sees payments but cannot spend them.
- **Spot checks:** every window commits to each share, ordered by its proof
  of work's output. Each miner picks random points of each window it is paid
  from (four by default, `--spot-checks`), weighted by weight, and has the
  pool prove the share covering each and the job it was mined on, then
  recomputes that share's proof of work on its owner's own copy of the job.
  Weight nobody mined, or real work counted twice, fails a check that lands
  on it.
- **TLS:** `pool --stratum-tls 0.0.0.0:3334 --tls-cert cert.pem --tls-key
  key.pem` adds a TLS listener and prints the certificate's SHA-256; miners
  connect to `stratum+tls://host:3334`, pinning a self-signed certificate
  with `--tls-pin <sha256>` or relying on a web root authority otherwise.
- **Verification:** each connection's difficulty aims at one share per 15 s,
  with shares weighted by difficulty. Shares queue rather than being dropped;
  connections that have proven work are verified first, in SIMD batches; an
  invalid share bans its sender's address; connections and message sizes are
  capped.

### Co-bonds (`co_bonds.rs`, `docs/BONDED_POW.md`)

A pool's midwimble blocks count in full only while enough bonds stand behind
its hashrate. A node started with `--mining-bond` takes co-bonds while it
runs: `GET /co-bonds` returns its mining key and its co-bonds, and
`POST /co-bonds` hands one in (`{script, value, salt}`). The node takes only
a bond on its own key whose coin is on midstate, registers it through
`--midstate-rpc` as `midwimble bond register` would, and signs with it once
it is ready, keeping them in `co-bonds.json` in its data directory.
`--co-bond` files work as before. The RPC stays loopback-only; `midstate
pool` publishes the key and takes hand-ins at `/pool/api/co-bonds`.

### Anchoring and post-quantum recovery (`docs/ANCHORING.md`)

**Anchoring.** A checkpoint (height, header, state root, work, previous
checkpoint) is anchored in midstate without changing midstate, in one of two
ways:

- as an ordinary **Commit transaction**, with midstate's commit proof of work;
- **for free**, through a merged-mined parent block.

Evidence (the fold proof plus confirmations) is verified SPV-style and stored
on the midwimble side.

**Recovery commitments.** Every output carries

```text
rc = H(R, value, blinding, salt)
```

- `R` is the recipient's midstate-style MSS key, which is part of the v1
  address.
- `salt` comes from the stealth shared secret.
- Because `rc` fixes the commitment's opening while the commitment is still
  binding, a later recovery can pin the value even after a discrete-log break.

**Recovery epoch (dormant).** A future hard fork activates it at an anchored
checkpoint.

- **Claims:** accepted only with an SMT proof of the UTXO leaf, the frozen
  opening, and an MSS signature.
- **Limits:** each MSS leaf is used once, each output is claimed once, and the
  total is capped at the checkpoint's supply.
- **No elliptic curves:** elliptic-curve keys are never consulted.

### Anchored pruning (`docs/PRUNING.md`)

MimbleWimble cut-through cannot coexist with one-sided ownership: removing a
spent output would remove the owner key and signature the rules depend on.
Midstate anchors serve as the horizon instead.

- **Finalized checkpoints.** A checkpoint counts once its Midstate evidence is
  deep enough, it describes this node's chain, the tip is far enough past it,
  and no conflicting anchored checkpoint is known.
- **Floor.** No reorg below it, whatever the competing chain's work.
- **Pruning.** Block bodies below the floor can be deleted. Headers, kernels
  (with signatures), UTXO records and range proofs stay.
- **Grouped proofs keep aggregation.** A spent output shrinks to its
  commitment and metadata hash, which is all its group's Bulletproof needs. A
  group is deleted once all its outputs are spent.
- **UTXO records commit to their whole output,** so a snapshot cannot alter
  scanning data.
- **Wallets** restoring from a pruned node scan the unspent-output set
  (`GET /utxos`) instead of block bodies.

### Networking (midstate)

- **Transports:** TCP and QUIC (WebRTC-direct for browser wallets behind a
  feature), with Noise and Yamux. Bootstrap addresses may use `/dns4/`; the
  node resolves them through Cloudflare's resolvers.
- **Discovery and reachability:** Kademlia on a private protocol id, identify,
  relay, DCUtR hole punching, AutoNAT, peer exchange, and the IPFS-DHT
  rendezvous.
- **Limits:** connection caps per /24 subnet, on inbound peers, and on the
  swarm overall (`MAX_PENDING_INCOMING`, `MAX_INBOUND_ESTABLISHED`,
  `MAX_OUTBOUND_ESTABLISHED`, `MAX_CONNECTIONS_PER_PEER`), sized against the
  process's descriptor budget: every connection holds a socket and a WebRTC one
  holds a second for webrtc-ice's mDNS listener. A node that accepts browser
  wallets wants `LimitNOFILE=4096`, not the 1,024 default — at 1,024 a
  connection flood can exhaust descriptors before the swarm's own limits
  refuse anything.
- **Address book:** an address is saved only once this node has dialled it
  and the peer there has identified itself as a midwimble node. Midstate's nodes share our transports
  and often our machines; one is dropped as soon as it identifies, forgotten,
  and not dialled or let in for a day. Addresses heard in peer exchange are
  tried and dropped at their first failure; saved ones survive a few; the
  operator's `--peer`s are redialled whenever they are not connected.
  `--connect-only` makes those the only peers: the book is neither loaded nor
  saved, `GetAddr`/`Addr` is neither asked for nor acted on, Kademlia is not
  joined, the amino DHT is not asked to discover peers, and sync sessions start
  from a pinned peer.
- **Bans end:** an hour at first, twice as long for each further ban of the
  same peer, up to a day. `/state` lists the peers banned now, and why.
- **Light clients:** a light-client protocol with a reputation-based rate
  limiter. Wallets read each block's scan data (`src/core/scan.rs`: its
  outputs' ephemeral keys and view tags and its inputs' prefixes, about 100
  bytes) rather than the block, fetch the few blocks that concern them from
  any node, checked against it, and learn from a node the WebRTC addresses of
  the nodes connected to it.
- **Dandelion++:** expired stem transactions are aggregated before fluffing.
- **Sync:**
  - headers first, with SIMD proof-of-work checks, comparing chains by the
    weight fork choice uses;
  - while a session is only fetching and checking a peer's headers, the node
    keeps taking blocks and mining; it stops only to download a chain whose
    verified headers outweigh its own;
  - a claimed heavier chain has to be backed: a peer whose headers fall short
    of its claim, or that goes quiet before they reach it, is struck and
    barred for a while (longer each time) and banned at the third strike, and
    one that answers a sync request with anything else is banned at once. A
    peer that goes quiet after its headers have backed its claim is only
    paused: a slow seed is not a liar. Peers this node dialed are preferred
    to peers that dialed it;
  - blocks downloaded from several peers at once, with resume from verified
    headers after a restart;
  - reorgs committed atomically;
  - fork states rebuilt from on-disk undo records.
- **Storage:** incremental redb tables, with group and kernel bookkeeping for
  pruning. The state is checked against the tip header on load.
- **Sync modes:** full verification from genesis (default), or checkpoint
  verification from a trusted checkpoint id (`--checkpoint`), which verifies a
  snapshot and its Midstate anchor before validating everything after it in
  full.

## Build and test

```sh
cargo build --release                                  # node, wallet, pool, merged miner, anchoring
cargo build --release --features gpu                   # + midstate's GPU miners (wgpu, CUDA for the walk)
cargo test --lib                                       # 564 passed, 1 ignored (production constants)
cargo test --features fast-mining --lib                # 646 passed, 1 ignored (fast-mining constants)
cargo test --features fast-mining                      # those, plus the integration tests below (38; two more need `gpu`)
```

`fast-mining` makes proof of work trivial, moves genesis to 2023, sets
coinbase maturity to 3 and skips the slow start. Never ship a binary built with
it. `midwimble params` prints a build's launch parameters, emission calendar and
genesis block id; a build whose launch parameters are still placeholders says
so there and at node startup.

The integration tests run real nodes on localhost:

| Test | What it shows |
|---|---|
| `network` (16; 18 with `webrtc`) | gossip sync and a Dandelion++ payment; shallow and deep reorgs; late-joiner sync with restart; resumed sync; multi-peer download; forged-block and lying peers banned; bans that end and grow; a slow seed waited for, not banned; midstate-style foreign peers kept out; `--peer`s redialled until they are back |
| `lighter_chain` (1) | a peer announcing a deeper but lighter chain is never fetched; it moves onto ours |
| `bonded_mining` (5) | a bonded producer registers its own bond in its first block, every block is signed, a second node syncs it |
| `orphan_over_cap` (3) | a node builds on the block before a run of over-cap blocks and replaces the run (local policy below height 50,000) |
| `merge_mining` (1) | one search mines both chains against a midstate stand-in built from midstate's own types; merged-mining anchors recorded and verified; a second node syncs the merged-mined chain |
| `activation_mining` (1) | at `H_PQ`, `/mining/template` and `/merge/job` carry a queued migration's burn in the legacy body and its mint in the payload, applying both; a legacy payment is purged at the crossing and refused afterwards |
| `pool` (2) | two auditing miners paid in coinbases; fee to the operator; supply audit holds; a pool pays a drawn PQ winner from `H_PQ` |
| `pool_merge` (2) | a pool merge-mines midwimble through `/merge/job` and `/merge/found`, on the tip and from `H_PQ` with `payout_pq` |
| `co_bonds` (1) | a running producer takes a co-bond through `/co-bonds` and registers it |
| `quantum_recovery` (3) | an attacker holding every elliptic-curve secret cannot claim anchored coins while owners can; a genuinely broken commitment binding still cannot inflate a claim; anchoring round trip with chained checkpoints and tamper detection |
| `pruning` (3) | an anchored checkpoint finalizes, bodies are pruned and a new node bootstraps from the snapshot to the same state root; a heavier chain cannot reorganise below the floor; a wallet restores from a pruned node |
| `cuda_walk_search` (1, `gpu`) | the CUDA walk search with stand-in GPUs: CPU, GPU and both; a pool's next share from the same job; a GPU's wrong answers discarded; cancel; no GPU falls back to the CPU; each height's proof of work goes to the right miner across 37,300 and 371,500 |
| `cuda_walk_merge` (1, `gpu`) | merged mining across both switches: merged on the BLAKE3 chain, paused while only midwimble has switched, resumed on the (stand-in) GPUs once midstate has |

**GPU.** `midwimble gpu-info` runs midstate's shader self-test. The wgpu
path was verified on Mesa llvmpipe (software Vulkan), including chains split
across many dispatches, via `MIDWIMBLE_GPU_ALLOW_SOFTWARE=1`. NVIDIA cards
mine the Walk through CUDA, as below; a Quadro M6000 has run it at 819
attempts/s since the v1.3.2-DIMEBAG PTX fix.

**Midstate Walk on NVIDIA GPUs.** From block 37,300 (and for a merged-mined
midstate parent, from midstate's 371,500), a `--features gpu` build mines the
walk through CUDA as well: midstate's kernels, loaded through the NVIDIA
driver when mining starts, so neither building nor running needs a CUDA
toolkit, and a machine without the driver mines on its CPU as before.
`gpu-info` lists the CUDA GPUs and runs the walk's known answers on each;
a GPU that gets one wrong is not used, and every hash a GPU reports is
recomputed on the CPU before it becomes a share or a block. Every mining
command takes the same settings:

| Setting | Effect on the walk |
|---|---|
| `--backend auto` (default) | CUDA GPUs and `--threads` CPU threads together |
| `--backend gpu` | CUDA GPUs only (the CPU if there are none) |
| `--backend cpu` | CPU threads only |
| `MINER_DISABLE_GPU=1` | no GPU at all, whatever `--backend` says |
| `MINER_CUDA_DEVICES=0,2` | only these CUDA devices (default: every one) |
| `MINER_CUDA_WALKS=n` | walks per batch on each GPU (default: sized to the card) |
| `MINER_WALKS_PER_THREAD=1`..`4` | walks each CPU thread steps in turn (default: measured) |

The CPU and the GPUs never try the same nonce, and a stale job stops within
tens of milliseconds. The BLAKE3 chain below the switches is mined as before.
The CUDA path is also tested with CPU stand-ins for GPUs. v1.3.1-DIMEBAG's
PTX computed every walk wrong; the fix is in v1.3.2-DIMEBAG.

A Walk step waits on its load from the pad, so a CPU thread can step several
walks of other nonces in turn and fill those waits, as long as their pads
still fit the core's caches. Before its first Walk job, the CPU miner times 1
to 4 walks per thread on all its threads (about 6 s, once per process),
checks the known answers that way, mines with the fastest, and logs the
rates. On a Pi 5 that is one; on a 2-core Xeon with 2 MiB of L2 a core,
three did 78% more than one walk per thread with midstate v6.4.0's loop.
Each hash is exactly its nonce's walk (`core/walk.rs`, midstate's, whole).

## Usage

```sh
midwimble --version                               # 2.2.3
midwimble params                                  # launch parameters, emission, activation height, turnstile cap
export MIDWIMBLE_PASSWORD=...
midwimble wallet --wallet w.mww create            # prints a v1 address + 24 words (recovery key: ~seconds to a minute)
midwimble wallet --wallet w.mww phrase            # prints the 24 words again
midwimble node --data-dir ./node \
    --peer /dns4/rpc.cypherpunk.gold/tcp/9433/p2p/12D3KooWCvjd2SBokjWMH712NXNFWHKr7kJAeBsUQ447LHk7wrzu \
    --mine-to <address> --mine-to-pq <mwpq1…> [--backend gpu] [--prune]
midwimble node --data-dir ./node --peer <seed> --connect-only   # only that seed, no discovery
midwimble node --data-dir ./node --checkpoint <checkpoint id>   # checkpoint verification
midwimble wallet --wallet w.mww balance           # incoming: payments to it still waiting for a block
midwimble wallet --wallet w.mww sync              # what changed: payments received and confirmed, reorgs
midwimble wallet --wallet w.mww send --to <address> --amount 0.25   # amounts in coins
midwimble wallet --wallet w.mww cancel --tx <hash>                  # release a payment that will never confirm
midwimble wallet --wallet w.mww rescan [--from <height>]            # scan again from a height
midwimble bond new --file bond.json              # mining requires a bond: docs/BONDED_POW.md
midwimble node --mining-bond bond.json --mine-to <address> [--co-bond cobond.json]
python3 scripts/join_testnet.py [--mine]                    # join mainnet: docs/TESTNET.md

# merged mining against a midstate node
midwimble merge-mine --midstate-rpc 127.0.0.1:8545 --midstate-address <hex> \
    --midwimble-address <address> --mine-to-pq <mwpq1…> --anchor-store anchors.jsonl

# pool and pool miners
midwimble pool --address <operator address> --pq-address <mwpq1…> \
    --stratum 0.0.0.0:3333 --api 0.0.0.0:8081
MIDWIMBLE_VIEW_KEY="$(midwimble wallet view-key)" \
    midwimble pool-mine --pool stratum+tcp://host:3333 --pq-address <mwpq1…>   # the view key never leaves the miner
midwimble pool-mine --pool stratum+tls://host:3334 --tls-pin <sha256> --node 127.0.0.1:9434

# anchoring checkpoints in midstate
midwimble anchor --midstate-rpc 127.0.0.1:8545 --depth 6
midwimble anchor-verify --depth 6
```

`--mine-to-pq <mwpq1…>` is the address rewards pay from `H_PQ` on, on both
`midwimble node` and `midwimble merge-mine`. With `--mine-to` (or
`--midwimble-address`) set too, the producer pays a legacy coinbase below
`87,000` and a PQ coinbase from it on, and keeps mining across the activation
with no restart; with only `--mine-to-pq` it mines from activation. Without it,
mining stops at `87,000` with a startup warning, because a legacy coinbase is
invalid from there.

`--pq-address <mwpq1…>` is the pool side of the same rule, on both
`midwimble pool` and `midwimble pool-mine`. A pool without one cannot mine from
`87,000` (the block reward is a PQ coinbase it has no address for), and a miner
without one is refused at `mining.authorize` once the pool's chain is there.

**Browser wallet.** The public wallet is at
[midwimble.xyz/wallet](https://midwimble.xyz/wallet/). `web-wallet/` is that
wallet compiled to WebAssembly, with a page in the explorer's style: create,
restore or open a `.mww` file, send, receive, history. It reaches nodes built
with `--features webrtc` through the light protocol, three at a time, follows
the chain by its scan data, and shares the CLI's phrases, addresses and
wallet file format. It can use the public node at
[mw.cypherpunk.gold](https://mw.cypherpunk.gold/). See `web-wallet/README.md`.

**The browser wallet is legacy-only.** It has no LACT+ support: it cannot show
a `mwpq1…` address, scan the PQ set, send PQ funds or migrate. From `87,000` a
legacy payment or change output is invalid, so the browser wallet can no longer
send or receive MDW either; use the command-line wallet (`midwimble wallet
pq-address` / `pq-balance` / `pq-send` / `migrate`) or `midstate-desktop` to
migrate legacy MDW before block `130,200`. The PQ half of the browser wallet is
not scheduled yet.

**RPC.** The node serves these endpoints on loopback, with no authentication:

- `GET /state`
- `GET /blocks/{start}/{count}`
- `GET /headers/{start}/{count}`
- `GET /utxo/{commitment}`
- `GET /bonds` (cap, eligibility, `over_cap_invalid_from`, `registration_min_bond`)
- `GET /co-bonds`, `POST /co-bonds` (hand in a co-bond to a running node)
- `GET /mempool`
- `POST /mempool/txs` (those transactions, for wallets to see payments before a block confirms them)
- `POST /tx`
- `POST /mining`
- `POST /mining/template` (weighted payouts, `extra`, receipts; `payout_pq` is required at or after `87,000` and the reply carries a `lact_template` envelope to submit at `/lact/submit`; `prev_hash` and `orphans` say whether it builds past over-cap blocks)
- `POST /mining/bind` (copies of a template with their own `extra`, re-signed, one per pool miner)
- `POST /mining/submit`
- `POST /merge/job` (takes `payout_pq` from `87,000`; the node keeps the template and its PQ payload), `POST /merge/found` (seals the job the node kept and submits it)
- `POST /peers`
- `GET /utxos` (unspent outputs, for wallets on pruned nodes)
- `GET /anchors`, `POST /anchors`
- `GET /finality`

The PQ lane, served beside it:

- `GET /lact/state`, `GET /lact/mempool`, `POST /lact/mempool/txs`
- `GET /lact/utxo/{outpoint}`, `GET /lact/block/{height}`
- `POST /lact/tx` (a PQ transfer), `POST /lact/migrate` (`{bundle_hex}`: a burn and its mint as one pair)
- `POST /lact/template`, `POST /lact/submit` (a template with its payload, sealed)

It also serves the block explorer (`/`, `/explorer/...`) for the machine it
runs on. A public one is at [mw.cypherpunk.gold](https://mw.cypherpunk.gold/),
including a burn tracker (`/#/burn`, `GET /explorer/burn`): what the
over-cap taper has withheld since the mainnet switch, in total, per day and
per bond, checked against the chain's supply. From height 50,000 the taper
no longer runs, so that total stops growing. It marks over-cap blocks, and
gives each block's, kernel's and output's *full-weight confirmations*: the
confirmations that would take bonds to undo. The turnstile tab (`/#/turnstile`,
`GET /explorer/turnstile`) tracks the migration window from the other side: one
row per block from `H_PQ`, the 24-hour burn rate with a drain estimate and a
series to `H_SUNSET`, and the two numbers that share the word "legacy" kept
apart — the coins still in legacy outputs (`supply - burned`) and the
consensus burn cap `issued_before(H_PQ)`, which runs a few thousand MDW above
what the per-bond taper ever minted. The RPC answers only requests
addressed to an IP address, `localhost`, or a name given with
`--rpc-allow-host` (a proxy's or container network's name for the node), so a
web page cannot reach it by pointing a domain of its own at 127.0.0.1. To
publish the explorer, serve it on a listener of its own, which has nothing on
it that changes the node: `--explorer 0.0.0.0:9435`. Never publish the RPC
port: anyone who can reach it can redirect the node's mining rewards.

Post-quantum wallet (since v2.0.0):

```bash
# the wallet's mwpq1… receive address (same phrase, same address as the desktop)
midwimble wallet pq-address --wallet ~/.midwimble/wallet.mww --rpc 127.0.0.1:9434

# scan the PQ set and print the balance
midwimble wallet pq-balance --wallet ~/.midwimble/wallet.mww --rpc 127.0.0.1:9434

# pay a mwpq1… address
midwimble wallet pq-send mwpq1… 0.25 --wallet ~/.midwimble/wallet.mww

# sweep every spendable legacy coin into this wallet's PQ address (one-way)
midwimble wallet migrate --yes --wallet ~/.midwimble/wallet.mww
```

`migrate` packs the wallet's spendable coins into bundles of at most that
block's **per-block turnstile cap** — 100 MDW below block `105,000`, 1,000 MDW
from it until the seal — and submits one `MigrationBundle` per bundle. A block
carries at most one migration, so a wallet moving more than one cap's worth
needs one block per bundle. Size binds as well as value: a pair has to fit the
block envelope beside a full midstate relay run and the reward coinbase, which
is at most 74 coins at the current block shape, so a wallet of many small coins
is split by size too — 1,078 coins of 0.07 MDW is 15 bundles, not one. A single
legacy output worth more than the cap in
force cannot be burned at all — a migration spends whole coins and keeps no
legacy change — so `migrate` refuses it up front and names the one way out that
exists at the chain's height: before block `87,000`, split it with a legacy
send-to-self into outputs at or under the cap and let that split confirm (a coin
still unconfirmed cannot be spent, by the split's outputs, by a migration, or by
anything else); from `87,000` to `105,000` there is no split, because nothing
legacy may be created but a burn, so an output above 100 MDW and at most 1,000
MDW waits for the raise at block `105,000`; above 1,000 MDW it is stranded.

`midwimble params` prints the schedule these commands operate under: activation
and sunset heights and dates, the migration window, and the per-block turnstile
cap.

## Upstream bug found in midstate

`mss::keygen` resumes from `mss_h{height}.checkpoint` whatever seed wrote it.
If a generation is interrupted and a different seed later generates a key of
the same height in that directory, the new key loads the old leaves. Its tree
then no longer matches its seed, and signatures from those leaves fail to
verify. The vendored copy keys the file by a seed fingerprint.

## Post-quantum (LACT+)

A lattice-based confidential transaction layer runs *beside* the legacy chain
rather than inside it: `LactBatch` wraps a block with its PQ payload, `lact_root`
folds that payload into the midstate, and the proof of work therefore covers it.
A block with no PQ transactions encodes and hashes exactly as before, which is
what keeps every existing vector, encoding and stored block valid
(`docs/LACT_ARCHITECTURE.md`).

Value moves into it through a **one-way turnstile**: a legacy transaction pays
whole coins into an output nobody can spend — its owner key is a point with no
known discrete log — and a `LactKind::Mint` in the same block receives them at a
`mwpq1…` address. The pair is submitted, gossiped and mined as one indivisible
`MigrationBundle`, so neither half can land alone.

From **block 87,000** (`H_PQ`, scheduled 15 December 2026, 13:41 UTC) the
legacy pool becomes exit-only: no legacy payments, no legacy change, no legacy
coinbase, and rewards are PQ-only. The legacy mempool closes at the height —
every transaction waiting is purged at the crossing and nothing new is accepted
after it, so it cannot fill with work that can never be mined — and migrations
enter only through `/lact/migrate`, as a burn and its mint drawn together. A
burn is never relayed as a standalone legacy transaction, at any height: only a
block whose PQ payload mints it may carry one. From **block 130,200**
(`H_SUNSET`, 30 days later) it is sealed: no legacy spend of any kind is valid.
A per-block velocity cap bounds how much one block may burn, on top of a hard
supply cap, so a curve break cannot drain the pool in a block. The cap is
**100 MDW** until block 105,000 and **1,000 MDW** from it on: an output is
burned whole and keeps no change, so without the step-up a single UTXO above
100 MDW could never be migrated at all. Every block below 105,000 is still
validated at 100 MDW. The pool holds at most about **15,650 MDW** at
activation (what the emission schedule issued before `87,000`; the per-bond
taper withheld some, so the real figure is lower), which makes a full drain at
the first cap at least ~156 blocks, about 2.6 hours — long enough to see it
happen on chain, and short enough that the hard pool cap, not the velocity cap,
is what bounds the loss.

What a block may carry is fixed:

- **At most four PQ transactions**, of which the reward coinbase is the first
  at or after `87,000` — leaving **three slots** for migrations and payments.
  A block's PQ payload is also bounded by 400,000 bytes, and one transaction by
  200,000.
- **At most one migration per block.** Every burn carries the turnstile's single
  unspendable owner key, and a transaction body may not hold two outputs with
  the same owner key, so two burns in one block are invalid by construction.
  Bundles are selected in burn order, so two nodes pick the same one, and a
  block that carried one drops it from the pool.
- **The burn and the mint travel together.** `build_mining_template` draws both
  halves in one call, so `/mining/template`, `/lact/template` and `/merge/job`
  produce a body whose burns are exactly the ones the payload's mints name.
  Below `87,000` a legacy body is still selected from the mempool as always.

The wallet speaks PQ directly — `midwimble wallet pq-address`, `pq-balance`,
`pq-send` and `migrate [--yes]` — and `midwimble params` prints the schedule
with the dates above.

## Launch and upcoming consensus

The network launched on 16 October 2026 and became mainnet on 31 October
2026 at 00:00 UTC, in place, with the same chain and the same coins. Midstate
Walk has been the proof of work from block 37,300, and midstate's from its
block 371,500. Launch parameters, encodings, anchor evidence and finality
depth are set (`docs/LAUNCH.md`, `docs/TESTNET.md`).

Upcoming:

- **Height 50,000** (around 18 November 2026 UTC): over-cap blocks become
  invalid, a signature leaves its bond's window a day after its block, and
  the cap is shared among the bonds in use. Every node must run
  v1.4.1-DIMEBAG or later (`docs/OVER_CAP_INVALID.md`).
- **30 November 2026, 00:00 UTC:** new bond registrations follow the
  retarget described under **Bond retarget** above.
- **Block 87,000 (`H_PQ`, scheduled 15 December 2026, 13:41 UTC):** the legacy
  pool becomes exit-only and rewards are PQ-only. **Every node, miner and pool
  must run v2.0.3 or later before this height.** A v2.0.0 node builds its PQ
  ledger from `LAB_SEED` instead of `midstate.pq.params.v1`, so it rejects every
  v2.0.1+ block at this height and leaves the network; v2.0.3 also refuses to
  load a v2.0.0 database's PQ set rather than run on the wrong parameters, and
  that refusal happens at startup, so the upgrade path is a fresh `--data-dir`
  resynced from a checkpoint (`docs/releases/v2.0.4.md`).
- **Block 105,000 (scheduled 28 December 2026, 01:41 UTC):** the per-block burn
  cap steps up from 100 MDW to 1,000 MDW, so a single legacy output worth more
  than 100 MDW — which cannot be split once the pool is exit-only — can
  migrate. Every block below 105,000 keeps the 100 MDW rule, and nothing else
  moves: legacy change is still refused, a legacy fee is still refused, and
  the hard pool cap is unchanged. **Every node must run v2.2.0 before this
  height** (`docs/releases/v2.2.0.md`): a node still judging burns at 100 MDW
  refuses the first block that burns more and leaves the chain.
- **Block 130,200 (`H_SUNSET`, 14 January 2027, 13:41 UTC):** the legacy pool is
  sealed for good. Any legacy value not migrated by then is unspendable.

Still open: a cryptographic review of the ownership scheme, the
merged-mining proof, and the recovery commitments.

## Known limitations

- **Legacy outputs are still elliptic-curve.** The LACT+ layer is lattice
  based and carries new value from block 87,000, but coins that stay in the
  legacy pool are Curve25519 until they are migrated, and after block 130,200
  they cannot move at all. Anchoring plus recovery
  commitments make a *recovery* possible after a curve break, but the recovery
  epoch is a future hard fork and is not wired into the node.
- **Recovery commitments are written by senders.** Wallets flag bad ones
  (`unrecoverable_coins`); consensus cannot check them without heavy
  zero-knowledge proofs.
- **Anchor verification is SPV-level.** Cross-check with a trusted midstate
  node where that matters. The merge-mining and anchoring tests use a
  stand-in built from midstate's source; the live network merge-mines
  against midstate mainnet.
- **Pruned nodes cannot serve history.** A network needs archive nodes for
  new full-verification peers; checkpoint-synced nodes also cannot serve
  headers below their snapshot.
- **Conflicting anchors stop finalization** rather than resolving by
  "earliest anchored wins".
- **Full verification does not use snapshots yet**; it downloads every block.
- **Wallets restored from a pruned node lose outgoing history** (they see
  only unspent outputs).
- **Staged reorgs are held in memory** (at most 1,000 blocks), and startup
  scans the UTXO set once.
- **Linked outputs:** outputs in one range-proof group are visibly linked (the
  cost of keeping aggregation; one proof per output would remove it).
- **Pool, below `87,000`:** a legacy coinbase pays at most 31 addresses, so
  miners with less than 1/31 of a block are paid by sampling: exactly their
  share on average, but in fewer, larger payouts. The WebRTC browser pool from
  midstate is not ported.
- **Pool, from `87,000`:** the reward is one PQ coinbase paid to one drawn
  winner, so a small miner's payout is proportional over many blocks but highly
  variable block to block, and there is no per-miner coinbase output to bind a
  job copy to: a nonce is credited to whoever submits it first. A pool with no
  `--pq-address` cannot mine from that height at all.
- **Browser wallet:** legacy-only. It cannot migrate to LACT+, hold PQ coins or
  pay a `mwpq1…` address, and from `87,000` it can no longer send or receive
  MDW; use the CLI wallet or `midstate-desktop` for the PQ side.
- **Wallet:** the CLI records its payments (and keeps the browser wallet's)
  but has no history command (the browser wallet shows them), and the
  password prompt echoes (use `MIDWIMBLE_PASSWORD`).

## Licence

GPL-3.0-or-later (see `LICENSE`)
