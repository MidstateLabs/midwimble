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

#include <math.h>
#include <string.h>

size_t shim_ctx_size(void) { return sizeof(context_t); }
size_t shim_coin_size(void) { return sizeof(coin_t); }
size_t shim_header_size(void) { return sizeof(header_t); }
/* The opening is a `key`: (LACTX_m - D) rows of r_BYTES, not a single row. */
size_t shim_mask_bytes(void) { return sizeof(key); }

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

int shim_minted_header_create(void *ctx,
                              void *header,
                              void *out_coins,
                              uint8_t *out_mask,
                              uint64_t v_out,
                              void *in_coins,
                              uint64_t coinbase) {
    if (ctx == NULL || header == NULL || out_coins == NULL || out_mask == NULL ||
        in_coins == NULL) {
        return -2;
    }
    header_t *h = (header_t *)header;
    /* Zero first: `lactx_header_init` only mallocs, and the minted prover never
     * touches the rows it does not use (`z1`, `t1`, `t2_hints`), so without this
     * the packed bytes carry heap garbage. */
    memset(h, 0, sizeof *h);
    if (lactx_header_init(h, 2, 1) != 1) {
        return -1;
    }
    memset(h->z1, 0, (size_t)LACTX_L * get_carry_range(2) * sizeof(poly));
    lactx_mint_coin_create((context_t *)ctx, &((coin_t *)in_coins)[0], coinbase);
    return lactx_minted_header_create((context_t *)ctx, h, (coin_t *)out_coins,
                                      (uint8_t(*)[r_BYTES])(void *)out_mask, v_out,
                                      (coin_t *)in_coins, coinbase);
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


/* ------------------------------------------------------------------ packing */

/* Canonical packed sizes, computed from the library's own constants rather than
 * hardcoded. The layout mirrors exactly what `lactx_ucoin_add` and
 * `lactx_header_add` bind into sqlite, field for field and width for width. */

size_t shim_coin_packed_size(void) {
    return SEED_BYTES + u_HIGHBITS + t1_HIGHBITS + HINTBYTES + z_BYTES + R_BYTES;
}

static int carry_bits(unsigned int len) {
    if (len < 2) {
        return ALPHA_BITS;
    }
    return ALPHA_BITS + (int)ceil(log2((double)(len - 1)) / 2.0);
}

size_t shim_header_packed_size(unsigned int in_len, unsigned int out_len) {
    int z0 = (LACTX_L * LACTX_N * (carry_bits(in_len) + 1)) / 8 * get_carry_range(in_len);
    int z1 = (LACTX_L * LACTX_N * (carry_bits(out_len) + 1)) / 8 * get_carry_range(out_len);
    return 2 * SEED_BYTES + pk_HIGHBITS + get_sig_bytes(in_len, out_len) +
           u_HIGHBITS + t1_HIGHBITS + z0 + z1 + R_BYTES + 2 * sizeof(uint64_t) +
           2 * HINTBYTES;
}

int shim_coin_pack(const void *coin, uint8_t *out, size_t cap) {
    if (coin == NULL || out == NULL) {
        return -2;
    }
    if (cap < shim_coin_packed_size()) {
        return -3;
    }
    const coin_t *c = (const coin_t *)coin;
    size_t at = 0;
    memcpy(out + at, c->x2, SEED_BYTES);
    at += SEED_BYTES;
    pack_poly_ring_custom(out + at, (poly_n *)&c->u, K1 - u_ERROR);
    at += u_HIGHBITS;
    pack_poly_ring_custom(out + at, (poly_n *)&c->t1, K1 - t1_ERROR);
    at += t1_HIGHBITS;
    pack_poly_ring_custom(out + at, (poly_n *)&c->t2_hints, HINTBITS);
    at += HINTBYTES;
    pack_poly_z(out + at, (poly *)c->z);
    at += z_BYTES;
    pack_poly_m_R(out + at, (poly *)c->R);
    at += R_BYTES;
    return (int)at;
}

int shim_header_pack(const void *header, uint8_t *out, size_t cap) {
    if (header == NULL || out == NULL) {
        return -2;
    }
    const header_t *h = (const header_t *)header;
    unsigned in_len = h->in_len, out_len = h->out_len;
    size_t need = shim_header_packed_size(in_len, out_len);
    if (cap < need) {
        return -3;
    }
    int in_carries = get_carry_range(in_len);
    int out_carries = get_carry_range(out_len);
    int z0l = (LACTX_L * LACTX_N * (carry_bits(in_len) + 1)) / 8;
    int z1l = (LACTX_L * LACTX_N * (carry_bits(out_len) + 1)) / 8;

    size_t at = 0;
    memcpy(out + at, h->x0, SEED_BYTES);
    at += SEED_BYTES;
    memcpy(out + at, h->x2, SEED_BYTES);
    at += SEED_BYTES;
    pack_poly_ring_custom(out + at, (poly_n *)&h->pk, K1 - pk_ERROR);
    at += pk_HIGHBITS;
    pack_poly_sig(out + at, (poly *)h->sigma, (int)(in_len + out_len));
    at += (size_t)get_sig_bytes(in_len, out_len);
    pack_poly_ring_custom(out + at, (poly_n *)&h->u, K1 - u_ERROR);
    at += u_HIGHBITS;
    pack_poly_ring_custom(out + at, (poly_n *)&h->t1, K1 - t1_ERROR);
    at += t1_HIGHBITS;
    for (int l = 0; l < in_carries; l++) {
        pack_poly_z_custom(out + at + (size_t)z0l * l, h->z0 + LACTX_L * l, carry_bits(in_len));
    }
    at += (size_t)z0l * in_carries;
    for (int l = 0; l < out_carries; l++) {
        pack_poly_z_custom(out + at + (size_t)z1l * l, h->z1 + LACTX_L * l, carry_bits(out_len));
    }
    at += (size_t)z1l * out_carries;
    pack_poly_m_R(out + at, (poly *)h->R);
    at += R_BYTES;
    memcpy(out + at, &h->v_in, sizeof(uint64_t));
    at += sizeof(uint64_t);
    memcpy(out + at, &h->v_out, sizeof(uint64_t));
    at += sizeof(uint64_t);
    pack_poly_ring_custom(out + at, (poly_n *)&h->y_hints, HINTBITS);
    at += HINTBYTES;
    pack_poly_ring_custom(out + at, (poly_n *)&h->t2_hints, HINTBITS);
    at += HINTBYTES;
    return (int)at;
}

/* ---------------------------------------------------------------- unpacking */

int shim_coin_unpack(void *coin, const uint8_t *in, size_t len) {
    if (coin == NULL || in == NULL) {
        return -2;
    }
    if (len != shim_coin_packed_size()) {
        return -3;
    }
    coin_t *c = (coin_t *)coin;
    memset(c, 0, sizeof *c);
    size_t at = 0;
    memcpy(c->x2, in + at, SEED_BYTES);
    at += SEED_BYTES;
    unpack_poly_ring_custom((poly_n *)&c->u, in + at, K1 - u_ERROR);
    at += u_HIGHBITS;
    unpack_poly_ring_custom((poly_n *)&c->t1, in + at, K1 - t1_ERROR);
    at += t1_HIGHBITS;
    unpack_poly_ring_custom((poly_n *)&c->t2_hints, in + at, HINTBITS);
    at += HINTBYTES;
    unpack_poly_z((poly *)c->z, in + at);
    at += z_BYTES;
    unpack_poly_m_R((poly *)c->R, in + at);
    at += R_BYTES;
    /* `s` marks a minted coin; a packed confidential record never carries it. */
    c->s = 0;
    return (int)at;
}

int shim_coin_fields(const void *coin, int64_t *out, size_t cap) {
    if (coin == NULL || out == NULL) {
        return -2;
    }
    size_t need = (size_t)(LACTX_n * LACTX_N * 3 + LACTX_L * LACTX_N + (LACTX_m - D) * LACTX_N);
    if (cap < need) {
        return -3;
    }
    const coin_t *c = (const coin_t *)coin;
    size_t at = 0;
    for (int i = 0; i < LACTX_n; i++) {
        for (int k = 0; k < LACTX_N; k++) out[at++] = c->u.vec[i].coef[k];
    }
    for (int i = 0; i < LACTX_n; i++) {
        for (int k = 0; k < LACTX_N; k++) out[at++] = c->t1.vec[i].coef[k];
    }
    for (int i = 0; i < LACTX_n; i++) {
        for (int k = 0; k < LACTX_N; k++) out[at++] = c->t2_hints.vec[i].coef[k];
    }
    for (int i = 0; i < LACTX_L; i++) {
        for (int k = 0; k < LACTX_N; k++) out[at++] = c->z[i].coef[k];
    }
    for (int i = 0; i < LACTX_m - D; i++) {
        for (int k = 0; k < LACTX_N; k++) out[at++] = c->R[i].coef[k];
    }
    return (int)at;
}

/* ------------------------------------------------------------ matrix access */

int shim_ctx_h(const void *ctx, int i, int j, int64_t *out) {
    if (ctx == NULL || out == NULL) {
        return -2;
    }
    if (i < 0 || i >= LACTX_n || j < 0 || j >= LACTX_m) {
        return -3;
    }
    const context_t *c = (const context_t *)ctx;
    for (int k = 0; k < LACTX_N; k++) {
        out[k] = c->H[i].vec[j].coef[k];
    }
    return 0;
}

/* -------------------------------------------------------------- header I/O */

int shim_header_unpack(void *header, const uint8_t *in, size_t len,
                       unsigned int in_len, unsigned int out_len) {
    if (header == NULL || in == NULL) {
        return -2;
    }
    if (len != shim_header_packed_size(in_len, out_len)) {
        return -3;
    }
    header_t *h = (header_t *)header;
    if (lactx_header_init(h, out_len, in_len) != 1) {
        return -1;
    }
    int in_carries = get_carry_range(in_len);
    int out_carries = get_carry_range(out_len);
    int z0l = (LACTX_L * LACTX_N * (carry_bits(in_len) + 1)) / 8;
    int z1l = (LACTX_L * LACTX_N * (carry_bits(out_len) + 1)) / 8;

    size_t at = 0;
    memcpy(h->x0, in + at, SEED_BYTES);
    at += SEED_BYTES;
    memcpy(h->x2, in + at, SEED_BYTES);
    at += SEED_BYTES;
    unpack_poly_ring_custom(&h->pk, in + at, K1 - pk_ERROR);
    at += pk_HIGHBITS;
    unpack_poly_sig(h->sigma, (uint8_t *)(in + at), (int)(in_len + out_len));
    at += (size_t)get_sig_bytes(in_len, out_len);
    unpack_poly_ring_custom(&h->u, in + at, K1 - u_ERROR);
    at += u_HIGHBITS;
    unpack_poly_ring_custom(&h->t1, in + at, K1 - t1_ERROR);
    at += t1_HIGHBITS;
    for (int l = 0; l < in_carries; l++) {
        unpack_poly_z_custom(h->z0 + LACTX_L * l, in + at + (size_t)z0l * l, carry_bits(in_len));
    }
    at += (size_t)z0l * in_carries;
    for (int l = 0; l < out_carries; l++) {
        unpack_poly_z_custom(h->z1 + LACTX_L * l, in + at + (size_t)z1l * l, carry_bits(out_len));
    }
    at += (size_t)z1l * out_carries;
    unpack_poly_m_R((poly *)h->R, in + at);
    at += R_BYTES;
    memcpy(&h->v_in, in + at, sizeof(uint64_t));
    at += sizeof(uint64_t);
    memcpy(&h->v_out, in + at, sizeof(uint64_t));
    at += sizeof(uint64_t);
    unpack_poly_ring_custom(&h->y_hints, in + at, HINTBITS);
    at += HINTBYTES;
    unpack_poly_ring_custom(&h->t2_hints, in + at, HINTBITS);
    at += HINTBYTES;

    h->in_len = in_len;
    h->out_len = out_len;
    return 0;
}
