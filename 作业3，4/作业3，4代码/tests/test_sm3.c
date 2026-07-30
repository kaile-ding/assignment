/**
 * test_sm3.c — SM3 hash correctness tests (GB/T 32905-2016 KAT)
 */
#include <stdio.h>
#include <string.h>
#include "sm3.h"
#include "common.h"

static int mem_eq(const uint8_t *a, const uint8_t *b, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

int test_sm3(void)
{
    int failed = 0;

    /* GB/T 32905-2016 — Appendix A.1: hash of "abc" */
    const uint8_t msg_abc[] = "abc";
    const uint8_t hash_abc[32] = {
        0x66,0xc7,0xf0,0xf4,0x62,0xee,0xed,0xd9,
        0xd1,0xf2,0xd4,0x6b,0xdc,0x10,0xe4,0xe2,
        0x41,0x67,0xc4,0x87,0x5c,0xf2,0xf7,0xa2,
        0x29,0x7d,0xa0,0x2b,0x8f,0x4b,0xa8,0xe0
    };

    /* GB/T 32905-2016 — Appendix A.2: hash of "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd" */
    const uint8_t msg_64[] = "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd";
    const uint8_t hash_64[32] = {
        0xde,0xbe,0x9f,0xf9,0x22,0x75,0xb8,0xa1,
        0x38,0x60,0x48,0x89,0xc1,0x8e,0x5a,0x4d,
        0x6f,0xdb,0x70,0xe5,0x38,0x7e,0x57,0x65,
        0x29,0x3d,0xcb,0xa3,0x9c,0x0c,0x57,0x32
    };

    printf("  SM3(\"abc\") …\n");
    {
        uint8_t digest[32];
        sm3_hash(msg_abc, 3, digest);

        if (!mem_eq(digest, hash_abc, 32)) {
            printf("  FAIL: SM3(\"abc\")\n");
            printf("    got      : ");
            for (int i = 0; i < 32; i++) printf("%02x", digest[i]);
            printf("\n    expected : ");
            for (int i = 0; i < 32; i++) printf("%02x", hash_abc[i]);
            printf("\n");
            failed++;
        }
    }

    printf("  SM3(64-byte message) …\n");
    {
        uint8_t digest[32];
        sm3_hash(msg_64, 64, digest);

        if (!mem_eq(digest, hash_64, 32)) {
            printf("  FAIL: SM3(64-byte)\n");
            printf("    got      : ");
            for (int i = 0; i < 32; i++) printf("%02x", digest[i]);
            printf("\n    expected : ");
            for (int i = 0; i < 32; i++) printf("%02x", hash_64[i]);
            printf("\n");
            failed++;
        }
    }

    printf("  SM3 streaming API …\n");
    {
        sm3_ctx_t ctx;
        uint8_t digest[32];

        sm3_init(&ctx);
        sm3_update(&ctx, (const uint8_t*)"ab", 2);
        sm3_update(&ctx, (const uint8_t*)"c", 1);
        sm3_final(&ctx, digest);

        if (!mem_eq(digest, hash_abc, 32)) {
            printf("  FAIL: SM3 streaming\n");
            failed++;
        }
    }

    printf("  SM3 one-shot convenient API …\n");
    {
        uint8_t digest[32];
        sm3_hash(NULL, 0, digest);
        /* Empty message hash is defined */
        printf("    SM3(\"\") = ");
        for (int i = 0; i < 32; i++) printf("%02x", digest[i]);
        printf("\n");
    }

    return failed;
}
