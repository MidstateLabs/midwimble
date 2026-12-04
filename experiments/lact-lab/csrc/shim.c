/* Bounded C shim over the pinned LACTv2 reference library.
 *
 * Why: keeps every LACT+ type private to C. Rust allocates opaque blobs sized
 * by the shim and never reinterprets a struct, so a layout change upstream
 * cannot corrupt Rust memory.
 *
 * Preconditions: all pointers are non-null and sized as documented in shim.h;
 * header blobs must come from shim_header_* calls because header_init mallocs
 * the z0/z1 rows behind them.
 *
 * Postconditions: returns 0 on success, -1 on a rejected proof or allocation
 * failure, -2 on a Rust-side contract violation detectable here. No buffer is
 * freed except by shim_ctx_free / shim_header_free.
 */

#include "shim.h"
#include "lactx_store.h"

#include <string.h>

size_t shim_ctx_size(void) { return sizeof(context_t); }
size_t shim_coin_size(void) { return sizeof(coin_t); }
size_t shim_header_size(void) { return sizeof(header_t); }
size_t shim_mask_bytes(void) { return (size_t)r_BYTES; }

int shim_ctx_init(void *ctx, const uint8_t seed[48]) {
    if (ctx == NULL || seed == NULL) {
        return -2;
    }
    context_t c = lactx_init((uint8_t *)seed);
    memcpy(ctx, &c, sizeof c);
    return 0;
}

void shim_ctx_free(void *ctx) {
    if (ctx != NULL) {
        lactx_ctx_free((context_t *)ctx);
    }
}

int shim_coin_create(void *ctx, void *coin, uint8_t *mask, uint64_t v) {
    if (ctx == NULL || coin == NULL || mask == NULL) {
        return -2;
    }
    /* The reference types this parameter as a pointer to a row array; the
     * caller supplies exactly `mask_bytes()` contiguous bytes for one row. */
    uint8_t(*rows)[r_BYTES] = (uint8_t(*)[r_BYTES])(void *)mask;
    return lactx_coin_create((context_t *)ctx, (coin_t *)coin, rows, v);
}

int shim_coin_verify(void *ctx, void *coin) {
    if (ctx == NULL || coin == NULL) {
        return -2;
    }
    return lactx_coin_verify((context_t *)ctx, (coin_t *)coin);
}

int shim_coin_open(void *ctx, void *coin, const uint8_t *mask, uint64_t v) {
    if (ctx == NULL || coin == NULL || mask == NULL) {
        return -2;
    }
    uint8_t(*rows)[r_BYTES] = (uint8_t(*)[r_BYTES])(void *)mask;
    return lactx_coin_open((context_t *)ctx, (coin_t *)coin, rows, v);
}

int shim_header_create(void *ctx,
                       void *header,
                       unsigned int out_len,
                       void *out_coins,
                       const uint8_t *out_masks,
                       const uint64_t *v_out,
                       unsigned int in_len,
                       void *in_coins,
                       const uint8_t *in_masks,
                       const uint64_t *v_in) {
    if (ctx == NULL || header == NULL || out_coins == NULL || out_masks == NULL ||
        v_out == NULL || in_coins == NULL || in_masks == NULL || v_in == NULL) {
        return -2;
    }
    if (out_len == 0 || in_len == 0) {
        return -2;
    }
    /* header_init allocates the carry rows and returns 1 on success (the
     * reference is inconsistent: coin_create returns 0, everything else 1). */
    if (lactx_header_init((header_t *)header, out_len, in_len) != 1) {
        return -1;
    }
    return lactx_header_create((context_t *)ctx, (header_t *)header, out_len,
                               (coin_t *)out_coins,
                               (uint8_t(*)[LACTX_m - D][r_BYTES]) out_masks,
                               (uint64_t *)v_out, in_len, (coin_t *)in_coins,
                               (uint8_t(*)[LACTX_m - D][r_BYTES]) in_masks,
                               (uint64_t *)v_in);
}

int shim_header_verify(void *ctx, void *header) {
    if (ctx == NULL || header == NULL) {
        return -2;
    }
    return lactx_header_verify((context_t *)ctx, (header_t *)header);
}

void shim_header_free(void *header) {
    if (header != NULL) {
        lactx_header_free((header_t *)header);
    }
}

size_t shim_store_size(void) { return sizeof(store_t); }

/* The reference returns store_t by value; copying it into caller storage keeps
 * the sqlite handle and context pointers valid because nothing here reallocs. */
void shim_store_open(void *store, const uint8_t seed[48], const char *path) {
    store_t s = lactx_get_store((uint8_t *)seed, (char *)path);
    memcpy(store, &s, sizeof s);
}

void shim_store_close(void *store) {
    if (store != NULL) {
        lactx_db_close((store_t *)store);
        /* `lactx_get_store` initialises an embedded context; free its BIGNUMs
         * so a long-lived test process does not leak them. */
        lactx_ctx_free(&((store_t *)store)->ctx);
    }
}

int shim_store_verify(void *store) {
    if (store == NULL) {
        return -2;
    }
    return lactx_store_verify((store_t *)store);
}

int shim_ucoin_check(void *store, const void *coin) {
    if (store == NULL || coin == NULL) {
        return -2;
    }
    return lactx_ucoin_check((store_t *)store, (coin_t *)coin);
}

void shim_ucoin_add(void *store, const void *coin) {
    if (store != NULL && coin != NULL) {
        lactx_ucoin_add((store_t *)store, (coin_t *)coin);
    }
}

size_t shim_coin_offset_u(void) { return offsetof(coin_t, u); }
size_t shim_header_offset_sigma(void) { return offsetof(header_t, sigma); }
