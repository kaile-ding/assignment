/**
 * test_sm4.c — SM4 correctness tests (GB/T 32907-2016 KAT)
 */
#include <stdio.h>
#include <string.h>
#include "sm4.h"
#include "common.h"

/* ── helper ─────────────────────────────────────────────────────────── */
static int mem_eq(const uint8_t *a, const uint8_t *b, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

#define ASSERT_EQ_STR(label, got, expected, len) do {          \
    if (!mem_eq((got), (expected), (len))) {                    \
        printf("  FAIL: %s\n", (label));                        \
        printf("    got      : ");                              \
        for (size_t _i = 0; _i < (len); _i++)                  \
            printf("%02x", (got)[_i]);                          \
        printf("\n    expected : ");                            \
        for (size_t _i = 0; _i < (len); _i++)                  \
            printf("%02x", (expected)[_i]);                     \
        printf("\n");                                           \
        failed++;                                               \
    }                                                           \
} while(0)

int test_sm4(void)
{
    int failed = 0;

    /* GB/T 32907-2016 test vectors */
    const uint8_t key[16] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
        0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
    };
    const uint8_t plaintext[16] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
        0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
    };
    const uint8_t expected[16] = {
        0x68,0x1e,0xdf,0x34,0xd2,0x06,0x96,0x5e,
        0x86,0xb3,0xe9,0x4f,0x53,0x6e,0x42,0x46
    };

    /* ── Test reference implementation ───────────────────────────── */
    printf("  SM4 reference encrypt …\n");
    {
        sm4_ctx_t ctx;
        uint8_t ct[16], pt[16];

        sm4_ref_key_schedule(&ctx, key);
        sm4_ref_encrypt(&ctx, plaintext, ct);
        ASSERT_EQ_STR("SM4 ref encrypt", ct, expected, 16);

        sm4_decrypt_block(&ctx, ct, pt);
        ASSERT_EQ_STR("SM4 ref decrypt", pt, plaintext, 16);
    }

    /* ── Test T-table implementation ─────────────────────────────── */
    printf("  SM4 T-table encrypt …\n");
    {
        sm4_ctx_t ctx;
        uint8_t ct[16], pt[16];

        sm4_ttable_key_schedule(&ctx, key);
        sm4_ttable_encrypt(&ctx, plaintext, ct);
        ASSERT_EQ_STR("SM4 ttable encrypt", ct, expected, 16);

        sm4_decrypt_block(&ctx, ct, pt);
        ASSERT_EQ_STR("SM4 ttable decrypt", pt, plaintext, 16);
    }

    /* ── Test API entry points ──────────────────────────────────── */
    printf("  SM4 API entry points …\n");
    {
        sm4_ctx_t ctx;
        uint8_t ct[16], pt[16];

        sm4_key_schedule(&ctx, key);
        sm4_encrypt_block(&ctx, plaintext, ct);
        ASSERT_EQ_STR("SM4 API encrypt", ct, expected, 16);

        sm4_decrypt_block(&ctx, ct, pt);
        ASSERT_EQ_STR("SM4 API decrypt", pt, plaintext, 16);
    }

    /* ── Test round-trip for random keys ────────────────────────── */
    printf("  SM4 random round-trip (10 iterations) …\n");
    {
        for (int i = 0; i < 10; i++) {
            uint8_t rk[16], rp[16], ct[16], pt[16];
            for (int j = 0; j < 16; j++) {
                rk[j] = (uint8_t)(i * 17 + j * 31);
                rp[j] = (uint8_t)(j * 13 + i * 7);
            }

            sm4_ctx_t ctx;
            sm4_key_schedule(&ctx, rk);
            sm4_encrypt_block(&ctx, rp, ct);
            sm4_decrypt_block(&ctx, ct, pt);

            if (!mem_eq(rp, pt, 16)) {
                printf("  FAIL: SM4 round-trip iteration %d\n", i);
                failed++;
            }
        }
    }

    return failed;
}
