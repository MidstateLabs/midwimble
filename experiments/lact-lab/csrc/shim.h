//! Bounded C shim over the pinned LACTv2 reference library.
//!
//! Exists so the Rust side never needs the layout of `context_t`, `coin_t` or
//! `header_t`. Every struct is passed as an opaque, caller-allocated blob whose
//! size the shim reports; all field access, allocation and freeing happens here.
//!
//! # Preconditions
//! - Every non-null pointer argument refers to a buffer of at least the size
//!   reported by the matching `shim_*_size()` call.
//! - `shim_ctx_init` has succeeded before any other call that takes a context.
//!
//! # Postconditions
//! - All functions return 0 on success and a negative value on failure.
//! - No function frees a caller-owned buffer except the matching `*_free`.

#ifndef LACT_LAB_SHIM_H
#define LACT_LAB_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

size_t shim_ctx_size(void);
size_t shim_coin_size(void);
size_t shim_header_size(void);
size_t shim_mask_bytes(void);

int shim_ctx_init(void *ctx, const uint8_t seed[48]);
void shim_ctx_free(void *ctx);

int shim_coin_create(void *ctx, void *coin, uint8_t *mask, uint64_t v);
int shim_coin_verify(void *ctx, void *coin);
int shim_coin_open(void *ctx, void *coin, const uint8_t *mask, uint64_t v);

int shim_header_create(void *ctx,
                       void *header,
                       unsigned int out_len,
                       void *out_coins,
                       const uint8_t *out_masks,
                       const uint64_t *v_out,
                       unsigned int in_len,
                       void *in_coins,
                       const uint8_t *in_masks,
                       const uint64_t *v_in);
int shim_header_verify(void *ctx, void *header);
void shim_header_free(void *header);

/* Creates a minted header: one public coin holding `coinbase`, one
 * confidential output of `v_out`, and a public change coin of
 * `coinbase - v_out`. `out_coins` receives two records (the confidential output
 * and the change), `in_coins` one (filled here by `lactx_mint_coin_create`), and
 * `out_mask` is one coin's opening, overwritten by the reference's sampler.
 *
 * The header blob is zeroed first because the reference never writes the carry
 * rows a minted header does not use, which would make a stored oracle vector
 * differ on every run.
 *
 * Returns 1 on success (the reference's own convention for this call), 0 when
 * `v_out > coinbase`, -1 on header-init failure, -2 on a null pointer. */
int shim_minted_header_create(void *ctx,
                              void *header,
                              void *out_coins,
                              uint8_t *out_mask,
                              uint64_t v_out,
                              void *in_coins,
                              uint64_t coinbase);

size_t shim_store_size(void);
void shim_store_open(void *store, const uint8_t seed[48], const char *path);
void shim_store_close(void *store);
int shim_store_verify(void *store);
int shim_ucoin_check(void *store, const void *coin);
void shim_ucoin_add(void *store, const void *coin);

size_t shim_coin_offset_u(void);
size_t shim_header_offset_sigma(void);

size_t shim_coin_packed_size(void);
size_t shim_header_packed_size(unsigned int in_len, unsigned int out_len);
int shim_coin_pack(const void *coin, uint8_t *out, size_t cap);
int shim_header_pack(const void *header, uint8_t *out, size_t cap);

/* Reverse of `shim_coin_pack`: fills a caller-owned coin blob from canonical
 * bytes. Exists so a recorded oracle coin can be verified by the reference
 * instead of only produced by it. Returns 0 on success, -2 on a null pointer,
 * -3 on a wrong length. */
int shim_coin_unpack(void *coin, const uint8_t *in, size_t len);

/* Copies the decoded fields of a coin into a flat i64 buffer, for differential
 * comparison with the pure-Rust decoder. Layout: x2 bytes are not included;
 * the buffer receives u (6*256), t1 (6*256), t2_hints (6*256), z (64*256),
 * R (1*256), in that order. Returns the number of i64 written, or -3 if `cap`
 * is too small. */
int shim_coin_fields(const void *coin, int64_t *out, size_t cap);

/* Reverse of `shim_header_pack`: fills a caller-owned header blob from the
 * canonical bytes. Calls `lactx_header_init` first because the carry rows are
 * heap-allocated. Returns 0 on success, -1 on init failure, -2 null pointer,
 * -3 wrong length. */
int shim_header_unpack(void *header, const uint8_t *in, size_t len,
                       unsigned int in_len, unsigned int out_len);

/* Header verifier trace, defined in csrc/trace.c. Writes 15 polynomials in the
 * order y, s0, s1, s2, t2 and the two recomputed challenge seeds; returns the
 * reference verdict. */
int shim_header_verify_trace(void *ctx, void *header, int64_t *out, size_t cap,
                             uint8_t *x0_out, uint8_t *x2_out);

/* Verifier trace, defined in csrc/trace.c. Writes 4096 i64 in the order
 * x1, x2(plain), s0, s1, t2(highbits), t2(after makeup); returns the C
 * verifier's verdict. */
int shim_coin_verify_trace(void *ctx, void *coin, int64_t *out, size_t cap,
                           uint8_t *x1_out, uint8_t *x2_out);

/* Copies H[i][j] (256 coefficients) into `out`. */
int shim_ctx_h(const void *ctx, int i, int j, int64_t *out);

#ifdef __cplusplus
}
#endif

#endif
