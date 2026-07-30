/**
 * bench_main.c — Performance benchmark runner
 *
 * Measures cycles-per-byte and estimated MB/s for each cipher+mode
 * combination.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "common.h"
#include "sm4.h"
#include "aes.h"
#include "gift.h"
#include "twine.h"
#include "sm3.h"
#include "modes.h"
#include "cpu_features.h"

/* ── benchmark helper ───────────────────────────────────────────────── */
#define BENCH_ITERATIONS 101
#define BENCH_WARMUP     5
#define BENCH_DATA_SIZE  (1024 * 1024)  /* 1 MB */

typedef void (*bench_fn)(void *ctx, const uint8_t *in, uint8_t *out, size_t n);

static double bench_cpb(const char *algo, const char *variant,
                         bench_fn fn, void *ctx, size_t block_size)
{
    size_t nblocks = BENCH_DATA_SIZE / block_size;
    if (nblocks == 0) nblocks = 1;

    uint8_t *in  = (uint8_t*)calloc(nblocks, block_size);
    uint8_t *out = (uint8_t*)calloc(nblocks, block_size);

    /* Fill input with non-repeating data (to avoid shortcut optimizations) */
    for (size_t i = 0; i < nblocks * block_size; i++)
        in[i] = (uint8_t)(i * 7 + 13);

    /* Warm-up */
    for (int i = 0; i < BENCH_WARMUP; i++)
        fn(ctx, in, out, nblocks);

    /* Measure */
    uint64_t cycles[BENCH_ITERATIONS];
    for (int i = 0; i < BENCH_ITERATIONS; i++) {
        uint64_t t0 = cpu_cycles();
        fn(ctx, in, out, nblocks);
        uint64_t t1 = cpu_cycles();
        cycles[i] = t1 - t0;
    }

    /* Simple median (avoid outlier noise) */
    /* Insertion sort */
    for (int i = 1; i < BENCH_ITERATIONS; i++) {
        uint64_t key = cycles[i];
        int j = i - 1;
        while (j >= 0 && cycles[j] > key) {
            cycles[j + 1] = cycles[j];
            j--;
        }
        cycles[j + 1] = key;
    }

    uint64_t median_cycles = cycles[BENCH_ITERATIONS / 2];
    double total_bytes = (double)(nblocks * block_size);
    double cpb = (double)median_cycles / total_bytes;

    double ghz = cpu_ghz_estimate();
    double mbps = (total_bytes / (1024.0 * 1024.0)) /
                  ((double)median_cycles / (ghz * 1e9));

    printf("  %-12s %-12s  %8.1f cpb  %10.1f MB/s (@%.2f GHz)\n",
           algo, variant, cpb, mbps, ghz);

    free(in);
    free(out);
    return cpb;
}

/* ── wrapper adapters ───────────────────────────────────────────────── */

static void bench_sm4_ref(void *ctx, const uint8_t *in, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++)
        sm4_ref_encrypt((const sm4_ctx_t*)ctx, in + i * 16, out + i * 16);
}

static void bench_sm4_ttable(void *ctx, const uint8_t *in, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++)
        sm4_ttable_encrypt((const sm4_ctx_t*)ctx, in + i * 16, out + i * 16);
}

static void bench_aes_ref(void *ctx, const uint8_t *in, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++)
        aes_ref_encrypt((const aes_ctx_t*)ctx, in + i * 16, out + i * 16);
}

static void bench_aes_ttable(void *ctx, const uint8_t *in, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++)
        aes_ttable_encrypt((const aes_ctx_t*)ctx, in + i * 16, out + i * 16);
}

static void bench_sm3_ref(void *ctx, const uint8_t *in, uint8_t *out, size_t n)
{
    (void)out;
    sm3_ctx_t sctx;
    for (size_t i = 0; i < n; i++) {
        sm3_init(&sctx);
        sm3_update(&sctx, in + i * SM3_BLOCK_SIZE, SM3_BLOCK_SIZE);
        uint8_t digest[32];
        sm3_final(&sctx, digest);
    }
}

/* ── main ──────────────────────────────────────────────────────────── */
int main(void)
{
    printf("═══════════════════════════════════════════════════════\n");
    printf("  Cryptographic Algorithm Performance Benchmark\n");
    printf("  Data size: %d KB\n", BENCH_DATA_SIZE / 1024);
    printf("═══════════════════════════════════════════════════════\n\n");

    cpu_features_print();
    printf("\n");

    printf("  %-12s %-12s  %8s  %12s\n", "Algorithm", "Variant", "cpb", "MB/s");
    printf("  ──────────────────────────────────────────\n");

    /* SM4 */
    {
        sm4_ctx_t ctx;
        uint8_t key[16] = {0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
                           0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10};
        sm4_key_schedule(&ctx, key);
        bench_cpb("SM4", "ref", bench_sm4_ref, &ctx, 16);
        bench_cpb("SM4", "ttable", bench_sm4_ttable, &ctx, 16);
    }

    /* AES-128 */
    {
        aes_ctx_t ctx;
        uint8_t key[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
                           0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};
        aes_key_schedule(&ctx, key, 128);
        bench_cpb("AES-128", "ref", bench_aes_ref, &ctx, 16);
        bench_cpb("AES-128", "ttable", bench_aes_ttable, &ctx, 16);
    }

    /* SM3 */
    bench_cpb("SM3", "ref", bench_sm3_ref, NULL, SM3_BLOCK_SIZE);

    printf("\n✅ Benchmark complete.\n");
    return 0;
}
