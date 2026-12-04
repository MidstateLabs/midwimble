# Provenance of the vendored LACT+ reference implementation

This directory contains a pinned copy of the published reference implementation of
LACT+ (Lattice-based Aggregable Confidential Transactions), used **only** by the
isolated `lact-lab` experimental crate. It is not a dependency of the root
`midwimble` crate and is never linked into a node build.

## Upstream

- Repository: https://github.com/jaymine/LACTv2
- Pinned commit: `554a345b2f028d00e65dbefb90be54441b0327f7`
- Vendored at: `experiments/lact-lab/vendor/LACTv2`
- Retrieved: 2026-12-04 (AEST)

The tree is vendored verbatim (minus the upstream `build/` directory). Reproduce
with:

```sh
git clone https://github.com/jaymine/LACTv2 experiments/lact-lab/vendor/LACTv2
git -C experiments/lact-lab/vendor/LACTv2 checkout 554a345b2f028d00e65dbefb90be54441b0327f7
```

## Licence

LACTv2 is distributed under the **GNU General Public License, version 3**
(GPL-3.0). The upstream `LICENSE` file is retained at
`vendor/LACTv2/LICENSE`.

Consequences that this crate respects:

- `lact-lab` is licensed GPL-3.0-only and marked `publish = false`. It is an
  experimental, local-only demonstrator.
- Because GPL-3.0 is copyleft, **nothing from this directory may be linked into
  the `midwimble` binary** unless Midwimble itself adopts a GPL-3.0-compatible
  licence. The root workspace does not reference this crate.
- Any future Rust reimplementation of LACT+ intended for Midwimble must be
  written from the published paper, not derived from this C source, precisely to
  keep licensing separable.

## Local modifications to the vendored tree

Exactly one, and it is a declaration only:

- `src/lattice256/poly.h` — added the missing prototype for `poly_uniform`
  (defined in `uniform.c`, called from `polyvec.c`). Upstream relies on an
  implicit declaration, which gcc 14 rejects. No code or behaviour changed; the
  build no longer suppresses `-Wimplicit-function-declaration` for anyone.

Everything else is byte-identical to the pinned commit.

## Paper

- LACT+: *Lattice-based Aggregable Confidential Transactions*, MDPI
  Cryptography 7(2):24. The C implementation is the reference artefact that
  accompanies it; parameter choices in `src/lattice256/params.h` follow the
  paper's published set and are used unmodified.
