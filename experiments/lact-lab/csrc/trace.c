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
