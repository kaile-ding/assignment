/**
 * test_aes.c — AES correctness tests (FIPS 197 KAT)
 */
#include <stdio.h>
#include <string.h>
#include "aes.h"
#include "common.h"

static int mem_eq(const uint8_t *a, const uint8_t *b, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

#define ASSERT_EQ(label, got, expected, len) do {              \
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

int test_aes(void)
{
    int failed = 0;

    /* FIPS 197 Appendix C.1 — AES-128 */
    const uint8_t key128[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    const uint8_t pt128[16] = {
        0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,
        0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
    };
    const uint8_t ct128[16] = {
        0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,
        0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
    };

    /* FIPS 197 Appendix C.2 — AES-192 */
    const uint8_t key192[24] = {
        0x8e,0x73,0xb0,0xf7,0xda,0x0e,0x64,0x52,
        0xc8,0x10,0xf3,0x2b,0x80,0x90,0x79,0xe5,
        0x62,0xf8,0xea,0xd2,0x52,0x2c,0x6b,0x7b
    };
    const uint8_t pt192[16] = {
        0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
        0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
    };
    const uint8_t ct192[16] = {
        0xbd,0x33,0x4f,0x1d,0x6e,0x45,0xf2,0x5f,
        0xf7,0x12,0xa2,0x14,0x57,0x1f,0xa5,0xcc
    };

    /* FIPS 197 Appendix C.3 — AES-256 */
    const uint8_t key256[32] = {
        0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,
        0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,
        0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,
        0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4
    };
    const uint8_t pt256[16] = {
        0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
        0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
    };
    const uint8_t ct256[16] = {
        0xf3,0xee,0xd1,0xbd,0xb5,0xd2,0xa0,0x3c,
        0x06,0x4b,0x5a,0x7e,0x3d,0xb1,0x81,0xf8
    };

    printf("  AES-128 reference …\n");
    {
        aes_ctx_t ctx;
        uint8_t ct[16], pt[16];
        aes_ref_key_schedule(&ctx, key128, 128);
        aes_ref_encrypt(&ctx, pt128, ct);
        ASSERT_EQ("AES-128 ref encrypt", ct, ct128, 16);
        aes_ref_decrypt(&ctx, ct, pt);
        ASSERT_EQ("AES-128 ref decrypt", pt, pt128, 16);
    }

    printf("  AES-192 reference …\n");
    {
        aes_ctx_t ctx;
        uint8_t ct[16];
        aes_ref_key_schedule(&ctx, key192, 192);
        aes_ref_encrypt(&ctx, pt192, ct);
        ASSERT_EQ("AES-192 ref encrypt", ct, ct192, 16);
    }

    printf("  AES-256 reference …\n");
    {
        aes_ctx_t ctx;
        uint8_t ct[16];
        aes_ref_key_schedule(&ctx, key256, 256);
        aes_ref_encrypt(&ctx, pt256, ct);
        ASSERT_EQ("AES-256 ref encrypt", ct, ct256, 16);
    }

    printf("  AES-128 T-table …\n");
    {
        aes_ctx_t ctx;
        uint8_t ct[16], pt[16];
        aes_ttable_key_schedule(&ctx, key128, 128);
        aes_ttable_encrypt(&ctx, pt128, ct);
        ASSERT_EQ("AES-128 ttable encrypt", ct, ct128, 16);
        aes_ttable_decrypt(&ctx, ct, pt);
        ASSERT_EQ("AES-128 ttable decrypt", pt, pt128, 16);
    }

    printf("  AES random round-trip …\n");
    {
        for (int kbits = 128; kbits <= 256; kbits += 64) {
            aes_ctx_t ctx;
            uint8_t rk[32], rp[16], ct[16], pt[16];
            for (int j = 0; j < kbits / 8; j++) rk[j] = (uint8_t)(j * 7 + 3);
            for (int j = 0; j < 16; j++) rp[j] = (uint8_t)(j * 13 + 5);

            aes_key_schedule(&ctx, rk, kbits);
            aes_encrypt_block(&ctx, rp, ct);
            aes_decrypt_block(&ctx, ct, pt);

            if (!mem_eq(rp, pt, 16)) {
                printf("  FAIL: AES-%d round-trip\n", kbits);
                failed++;
            }
        }
    }

    return failed;
}
