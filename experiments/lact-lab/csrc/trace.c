/* Differential trace of the reference coin verifier.
 *
 * Why: the pure-Rust verifier recomputes the same chain as `lactx_coin_verify`,
 * and a mismatch has to be localised to a stage (x1, x2, s0, s1, t2) rather than
 * guessed at from a final accept/reject. This file is a line-for-line copy of
 * the verification body from the vendored `lactx_coin.c` with dump statements
 * inserted; no arithmetic is changed.
 *
 * Preconditions: `ctx` and `coin` come from shim_ctx_init / shim_coin_unpack.
 *
 * Postconditions: returns the C verifier's own verdict (1/0) and, when `out` is
 * non-null, writes 4096 i64 values in the order x1, x2(plain), s0, s1,
 * t2(highbits), t2(after makeup), Hs, x2(x1u+t1). `x1_bytes`/`x2_bytes` receive the raw 48-byte
 * challenges when non-null.
 */

#include "shim.h"
#include "lactx_store.h"
#include "lactx_pack.h"

#include <string.h>

#define TRACE_POLYS (1 + 1 + 1 + 1 + 6 + 6 + 6 + 6 + 4)

static void dump_poly(int64_t *out, size_t *at, size_t cap, const poly *p) {
    if (out == NULL || *at + 256 > cap) {
        return;
    }
    for (int i = 0; i < LACTX_N; i++) {
        out[(*at)++] = p->coef[i];
    }
}

static void dump_poly_n(int64_t *out, size_t *at, size_t cap, const poly_n *p) {
    if (out == NULL) {
        return;
    }
    for (int i = 0; i < LACTX_n; i++) {
        dump_poly(out, at, cap, &p->vec[i]);
    }
}

int shim_coin_verify_trace(void *ctx, void *coinp, int64_t *out, size_t cap,
                           uint8_t *x1_out, uint8_t *x2_out) {
    if (ctx == NULL || coinp == NULL) {
        return -2;
    }
    context_t *context = (context_t *)ctx;
    coin_t *coin = (coin_t *)coinp;

    keccak_state state;
    uint8_t u_bytes[u_HIGHBITS];
    uint8_t t1_bytes[t1_HIGHBITS];
    uint8_t t2_bytes[t2_HIGHBITS];
    uint8_t x1_bytes[SEED_BYTES];
    uint8_t x2_bytes[SEED_BYTES];

    poly x1_ntt;
    poly x2;
    poly x2_ntt;
    poly z;
    poly z_1;
    poly_m s;
    poly_n coin_t2;
    poly_n tmp;
    poly_n tmp1;

    size_t at = 0;

    for (int i = 0; i < LACTX_L; i++) {
        if (poly_chknorm(&coin->z[i], ALPHA)) {
            return 0;
        }
    }
    for (int j = 0; j < LACTX_m - D; j++) {
        if (poly_chknorm(&coin->R[j], TAU2)) {
            return 0;
        }
    }

    pack_poly_ring_custom(u_bytes, &coin->u, K1 - u_ERROR);
    pack_poly_ring_custom(t1_bytes, &coin->t1, K1 - t1_ERROR);

    shake256_init(&state);
    shake256_absorb(&state, u_bytes, u_HIGHBITS);
    shake256_absorb(&state, t1_bytes, t1_HIGHBITS);
    shake256_finalize(&state);
    shake256_squeeze(x1_bytes, SEED_BYTES, &state);
    poly_challenge(&x1_ntt, x1_bytes);
    poly_ntt(&x1_ntt);

    poly_challenge(&x2, coin->x2);
    poly_set(&x2_ntt, &x2);
    poly_ntt(&x2_ntt);

    dump_poly(out, &at, cap, &x1_ntt);
    dump_poly(out, &at, cap, &x2);

    poly_m_set_zero(&s, 0, LACTX_N);
    for (int i = 0; i < LACTX_L; i++) {
        poly_add(&s.vec[0], &s.vec[0], &coin->z[i]);

        poly_easy_mul(&z, &x2, i, 1);
        poly_sub(&z, &coin->z[i], &z);
        poly_ntt(&z);
        poly_set(&z_1, &coin->z[i]);
        poly_ntt(&z_1);
        poly_pointwise_montgomery(&z, &z, &z_1);
        poly_add(&s.vec[1], &s.vec[1], &z);
    }
    poly_inv_ntt_to_mont(&s.vec[1]);
    poly_reduce_exact(&s.vec[1]);

    poly_ntt(&s.vec[0]);
    poly_pointwise_montgomery(&s.vec[0], &s.vec[0], &x1_ntt);
    poly_inv_ntt_to_mont(&s.vec[0]);
    poly_reduce_exact(&s.vec[0]);

    dump_poly(out, &at, cap, &s.vec[0]);
    dump_poly(out, &at, cap, &s.vec[1]);

    for (int j = 0; j < LACTX_m - D; j++) {
        poly_set(&s.vec[j + D], &coin->R[j]);
    }

    poly_m trace_sntt;
    poly_m_set(&trace_sntt, &s);
    poly_m_ntt(&trace_sntt);
    poly_m_ntt(&s);
    poly_matrix_mul(&coin_t2, context->H, &s);
    poly_n_inv_ntt_to_mont(&coin_t2);
    poly_n_reduce(&coin_t2);
    poly_n trace_hs;
    poly_n_set(&trace_hs, &coin_t2);

    poly_n_set(&tmp, &coin->u);
    poly_n_roundup(&tmp, &tmp, u_ERROR);
    poly_n_ntt(&tmp);
    poly_n_pointwise_montgomery(&tmp, &tmp, &x1_ntt);
    poly_n_inv_ntt_to_mont(&tmp);
    poly_n_reduce(&tmp);
    poly_n_set(&tmp1, &coin->t1);
    poly_n_roundup(&tmp1, &tmp1, t1_ERROR);
    poly_n_add(&tmp, &tmp, &tmp1);
    poly_n_reduce(&tmp);
    poly_n_ntt(&tmp);
    poly_n_pointwise_montgomery(&tmp, &tmp, &x2_ntt);
    poly_n_inv_ntt_to_mont(&tmp);
    poly_n_reduce(&tmp);

    poly_n trace_tmp;
    poly_n_set(&trace_tmp, &tmp);
    poly_n_sub(&coin_t2, &coin_t2, &tmp);
    poly_n_reduce(&coin_t2);

    poly_n_highbits(&coin_t2, &coin_t2, t2_ERROR);
    dump_poly_n(out, &at, cap, &coin_t2);

    poly_n_makeup(&coin_t2, &coin->t2_hints);
    dump_poly_n(out, &at, cap, &coin_t2);
    dump_poly_n(out, &at, cap, &trace_hs);
    dump_poly_n(out, &at, cap, &trace_tmp);
    for (int i = 0; i < LACTX_m; i++) {
        dump_poly(out, &at, cap, &trace_sntt.vec[i]);
    }

    pack_poly_ring_custom(t2_bytes, &coin_t2, K1 - t2_ERROR);

    shake256_init(&state);
    shake256_absorb(&state, u_bytes, u_HIGHBITS);
    shake256_absorb(&state, t1_bytes, t1_HIGHBITS);
    shake256_absorb(&state, t2_bytes, t2_HIGHBITS);
    shake256_finalize(&state);
    shake256_squeeze(x2_bytes, SEED_BYTES, &state);

    if (x1_out != NULL) {
        memcpy(x1_out, x1_bytes, SEED_BYTES);
    }
    if (x2_out != NULL) {
        memcpy(x2_out, x2_bytes, SEED_BYTES);
    }

    (void)TRACE_POLYS;
    return memcmp(x2_bytes, coin->x2, SEED_BYTES) == 0;
}

/* ------------------------------------------------------- header trace */

/* `set_z_hat` and `set_z_hat_p` live in lactx_header.c and are not exported by
 * any header the reference ships; declaring them here is what keeps this file a
 * verbatim copy rather than a reimplementation. */
void set_z_hat(poly *z_hat, poly z[], poly z_ntt[][LACTX_L + 1], poly *x2,
               unsigned int carry_range);
void set_z_hat_p(poly *z_hat_p, poly z[], unsigned int carry_range);

/* Line-for-line copy of `lactx_header_verify`'s plain path with dump
 * statements inserted; no arithmetic is changed. Writes 15 polynomials in the
 * order y (after makeup), s0, s1, s2, t2 (after makeup), plus the recomputed
 * challenge seeds. */
int shim_header_verify_trace(void *ctx, void *headerp, int64_t *out, size_t cap,
                             uint8_t *x0_out, uint8_t *x2_out) {
    if (ctx == NULL || headerp == NULL) {
        return -2;
    }
    context_t *context = (context_t *)ctx;
    header_t *header = (header_t *)headerp;
    if (header->v_in != 0 || header->v_out != 0) {
        return 0;
    }

    uint8_t pk_bytes[pk_HIGHBITS];
    uint8_t y_bytes[y_HIGHBITS];
    uint8_t u_bytes[u_HIGHBITS];
    uint8_t t1_bytes[t1_HIGHBITS];
    uint8_t t2_bytes[t2_HIGHBITS];
    uint8_t x0_bytes[SEED_BYTES];
    uint8_t x1_bytes[SEED_BYTES];
    uint8_t x2_bytes[SEED_BYTES];

    poly x0_ntt, x1_ntt, x2, x2_ntt;
    poly_n header_y, header_t2, pk_ntt;
    poly z;
    poly_n tmp;
    poly_m s;
    poly_n tmp1;
    keccak_state state;
    size_t at = 0;

    unsigned int in_carries = get_carry_range(header->in_len);
    unsigned int out_carries = get_carry_range(header->out_len);
    unsigned int j, l;

    poly_challenge(&x0_ntt, header->x0);
    poly_ntt(&x0_ntt);

    poly_m_set_zero(&s, 0, LACTX_N);
    for (j = 0; j < LACTX_m - D; j++) {
        poly_set(&s.vec[j + D], &header->sigma[j]);
        poly_ntt(&s.vec[j + D]);
    }
    poly_matrix_mul(&header_y, context->H, &s);
    poly_n_inv_ntt_to_mont(&header_y);
    poly_n_reduce_exact(&header_y);

    poly_n_set(&pk_ntt, &header->pk);
    poly_n_roundup(&pk_ntt, &pk_ntt, pk_ERROR);
    poly_n_ntt(&pk_ntt);
    poly_n_pointwise_montgomery(&tmp, &pk_ntt, &x0_ntt);
    poly_n_inv_ntt_to_mont(&tmp);
    poly_n_sub(&header_y, &header_y, &tmp);
    poly_n_reduce(&header_y);
    poly_n_highbits(&header_y, &header_y, y_ERROR);
    poly_n_makeup(&header_y, &header->y_hints);
    dump_poly_n(out, &at, cap, &header_y);

    pack_poly_ring_custom(pk_bytes, &header->pk, K1 - pk_ERROR);
    pack_poly_ring_custom(y_bytes, &header_y, K1 - y_ERROR);
    shake256_init(&state);
    shake256_absorb(&state, pk_bytes, pk_HIGHBITS);
    shake256_absorb(&state, y_bytes, y_HIGHBITS);
    shake256_finalize(&state);
    shake256_squeeze(x0_bytes, SEED_BYTES, &state);
    if (x0_out) memcpy(x0_out, x0_bytes, SEED_BYTES);

    if (header->in_len < 2 && header->out_len < 2) {
        return memcmp(x0_bytes, header->x0, SEED_BYTES) == 0;
    }

    pack_poly_ring_custom(u_bytes, &header->u, K1 - u_ERROR);
    pack_poly_ring_custom(t1_bytes, &header->t1, K1 - t1_ERROR);
    shake256_init(&state);
    shake256_absorb(&state, u_bytes, u_HIGHBITS);
    shake256_absorb(&state, t1_bytes, t1_HIGHBITS);
    shake256_finalize(&state);
    shake256_squeeze(x1_bytes, SEED_BYTES, &state);
    poly_challenge(&x1_ntt, x1_bytes);
    poly_ntt(&x1_ntt);
    poly_challenge(&x2, header->x2);
    poly_set(&x2_ntt, &x2);
    poly_ntt(&x2_ntt);

    poly_m_set_zero(&s, 0, LACTX_N);
    if (header->in_len >= 2) {
        poly header_z0_ntt[in_carries][LACTX_L + 1];
        for (l = 0; l < in_carries; l++) {
            poly_set_zero(&header_z0_ntt[l][0], 0, LACTX_N);
            poly_set_zero(&header_z0_ntt[l][LACTX_L], 0, LACTX_N);
            for (j = 0; j < LACTX_L; j++) {
                poly_set(&header_z0_ntt[l][j], &header->z0[j * in_carries + l]);
                poly_ntt(&header_z0_ntt[l][j]);
            }
        }
        set_z_hat_p(&z, header->z0, in_carries);
        poly_sub(&s.vec[0], &s.vec[0], &z);
        set_z_hat(&z, header->z0, header_z0_ntt, &x2, in_carries);
        poly_add(&s.vec[2], &s.vec[2], &z);
    }
    if (header->out_len >= 2) {
        poly header_z1_ntt[out_carries][LACTX_L + 1];
        for (l = 0; l < out_carries; l++) {
            poly_set_zero(&header_z1_ntt[l][0], 0, LACTX_N);
            poly_set_zero(&header_z1_ntt[l][LACTX_L], 0, LACTX_N);
            for (j = 0; j < LACTX_L; j++) {
                poly_set(&header_z1_ntt[l][j], &header->z1[j * out_carries + l]);
                poly_ntt(&header_z1_ntt[l][j]);
            }
        }
        set_z_hat_p(&z, header->z1, out_carries);
        poly_add(&s.vec[0], &s.vec[0], &z);
        set_z_hat(&z, header->z1, header_z1_ntt, &x2, out_carries);
        poly_add(&s.vec[1], &s.vec[1], &z);
    }

    poly_ntt(&s.vec[0]);
    poly_pointwise_montgomery(&s.vec[0], &s.vec[0], &x1_ntt);
    poly_inv_ntt_to_mont(&s.vec[0]);
    dump_poly(out, &at, cap, &s.vec[0]);
    dump_poly(out, &at, cap, &s.vec[1]);
    dump_poly(out, &at, cap, &s.vec[2]);

    for (j = 0; j < LACTX_m - D; j++) {
        poly_set(&s.vec[j + D], &header->R[j]);
    }
    poly_m_ntt(&s);
    poly_matrix_mul(&header_t2, context->H, &s);
    poly_n_roundup(&tmp, &header->u, u_ERROR);
    poly_n_ntt(&tmp);
    poly_n_pointwise_montgomery(&tmp, &tmp, &x1_ntt);
    poly_n_inv_ntt_to_mont(&tmp);
    poly_n_roundup(&tmp1, &header->t1, t1_ERROR);
    poly_n_add(&tmp, &tmp, &tmp1);
    poly_n_reduce(&tmp);
    poly_n_ntt(&tmp);
    poly_n_pointwise_montgomery(&tmp, &tmp, &x2_ntt);
    poly_n_sub(&header_t2, &header_t2, &tmp);
    poly_n_inv_ntt_to_mont(&header_t2);
    poly_n_reduce(&header_t2);
    poly_n_highbits(&header_t2, &header_t2, t2_ERROR);
    poly_n_makeup(&header_t2, &header->t2_hints);
    dump_poly_n(out, &at, cap, &header_t2);

    pack_poly_ring_custom(t2_bytes, &header_t2, K1 - t2_ERROR);
    shake256_init(&state);
    shake256_absorb(&state, u_bytes, u_HIGHBITS);
    shake256_absorb(&state, t1_bytes, t1_HIGHBITS);
    shake256_absorb(&state, t2_bytes, t2_HIGHBITS);
    shake256_finalize(&state);
    shake256_squeeze(x2_bytes, SEED_BYTES, &state);
    if (x2_out) memcpy(x2_out, x2_bytes, SEED_BYTES);

    return memcmp(x2_bytes, header->x2, SEED_BYTES) == 0;
}
