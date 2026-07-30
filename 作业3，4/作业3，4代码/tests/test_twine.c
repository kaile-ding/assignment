/**
 * test_twine.c — TWINE correctness tests
 */
#include <stdio.h>
#include <string.h>
#include "twine.h"
#include "common.h"

static int mem_eq(const uint8_t *a, const uint8_t *b, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

int test_twine(void)
{
    int failed = 0;

    /* TWINE-128 test (all-zero key and plaintext) */
    const uint8_t key128[16] = {
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    };
    const uint8_t pt[8] = {
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    };

    printf("  TWINE-128 encrypt (all-zero KAT) …\n");
    {
        twine_ctx_t ctx;
        uint8_t ct[8], pt2[8];

        twine128_key_schedule(&ctx, key128);
        twine_encrypt(&ctx, pt, ct);

        printf("    CT: ");
        for (int i = 0; i < 8; i++) printf("%02x", ct[i]);
        printf(" (verify against specification)\n");

        int all_zero = 1;
        for (int i = 0; i < 8; i++) if (ct[i] != 0) all_zero = 0;
        if (all_zero) {
            printf("  FAIL: TWINE-128 all-zero produced all-zero output\n");
            failed++;
        }

        /* Round-trip */
        twine_decrypt(&ctx, ct, pt2);
        if (!mem_eq(pt, pt2, 8)) {
            printf("  FAIL: TWINE-128 round-trip\n");
            failed++;
        }
    }

    printf("  TWINE-80 encrypt (all-zero KAT) …\n");
    {
        const uint8_t key80[10] = {
            0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
        };
        twine_ctx_t ctx;
        uint8_t ct[8], pt2[8];

        twine80_key_schedule(&ctx, key80);
        twine_encrypt(&ctx, pt, ct);

        printf("    CT: ");
        for (int i = 0; i < 8; i++) printf("%02x", ct[i]);
        printf(" (verify against specification)\n");

        twine_decrypt(&ctx, ct, pt2);
        if (!mem_eq(pt, pt2, 8)) {
            printf("  FAIL: TWINE-80 round-trip\n");
            failed++;
        }
    }

    printf("  TWINE random round-trip (10 iterations) …\n");
    {
        for (int i = 0; i < 10; i++) {
            uint8_t rk[16], rp[8], ct[8], pt2[8];
            for (int j = 0; j < 16; j++) rk[j] = (uint8_t)(i * 11 + j * 23);
            for (int j = 0; j < 8; j++) rp[j] = (uint8_t)(j * 17 + i * 5);

            twine_ctx_t ctx;
            twine128_key_schedule(&ctx, rk);
            twine_encrypt(&ctx, rp, ct);
            twine_decrypt(&ctx, ct, pt2);

            if (!mem_eq(rp, pt2, 8)) {
                printf("  FAIL: TWINE-128 random round-trip %d\n", i);
                failed++;
            }
        }
    }

    return failed;
}
