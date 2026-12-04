// Timing harness for the LACT+ reference implementation: confidential coin
// creation (commitment + range proof), verification, header proving and
// verification for a 2-in/2-out payment. Not part of the reference repo.
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include "lactx_store.h"

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

int main(void) {
    uint8_t seed[48];
    memset(seed, 7, 48);
    remove("/tmp/lact_bench.db");
    store_t store = lactx_get_store(seed, "/tmp/lact_bench.db");
    context_t *ctx = &store.ctx;

    const int REPS = 20;
    coin_t in[2], out[2];
    uint8_t in_mask[2][LACTX_m - 3][r_BYTES];
    uint8_t out_mask[2][LACTX_m - 3][r_BYTES];
    uint8_t in_hdr_mask[2][LACTX_m - D][r_BYTES];
    uint8_t out_hdr_mask[2][LACTX_m - D][r_BYTES];
    uint64_t vin[2] = {300, 300};
    uint64_t vout[2] = {250, 300};

    for (int i = 0; i < 2; i++) {
        memset(in_mask[i], i + 1, sizeof(in_mask[i]));
        memset(out_mask[i], i + 3, sizeof(out_mask[i]));
        memset(in_hdr_mask[i], i + 5, sizeof(in_hdr_mask[i]));
        memset(out_hdr_mask[i], i + 7, sizeof(out_hdr_mask[i]));
    }

    double t0 = now();
    for (int i = 0; i < 2; i++) {
        if (!lactx_coin_create(ctx, &in[i], in_mask[i], vin[i])) {
            printf("in coin create failed\n");
            return 1;
        }
        if (!lactx_coin_create(ctx, &out[i], out_mask[i], vout[i])) {
            printf("out coin create failed\n");
            return 1;
        }
    }
    double t_create = (now() - t0) / 4.0;

    t0 = now();
    for (int r = 0; r < REPS; r++) {
        for (int i = 0; i < 2; i++) {
            if (!lactx_coin_verify(ctx, &out[r & 1])) {
                printf("coin verify failed\n");
                return 1;
            }
        }
    }
    double t_verify_coin = (now() - t0) / (2.0 * REPS);

    header_t header;
    lactx_header_init(&header, 2, 2);
    t0 = now();
    if (!lactx_header_create(ctx, &header, 2, out, out_hdr_mask, vout, 2, in, in_hdr_mask, vin)) {
        printf("header create failed\n");
        return 1;
    }
    double t_header = now() - t0;

    t0 = now();
    if (!lactx_header_verify(ctx, &header)) {
        printf("header verify failed\n");
        return 1;
    }
    double t_header_verify = now() - t0;

    printf("lact: coin_create %.1f ms, coin_verify %.1f ms, header_create %.1f ms, header_verify %.1f ms\n",
           t_create * 1e3, t_verify_coin * 1e3, t_header * 1e3, t_header_verify * 1e3);
    printf("lact: sizeof(coin_t) %zu B, sizeof(header_t) %zu B\n", sizeof(coin_t), sizeof(header_t));
    return 0;
}
