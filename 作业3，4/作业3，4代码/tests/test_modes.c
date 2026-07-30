/**
 * test_modes.c — CTR, GCM, XTS mode tests
 */
#include <stdio.h>
#include <string.h>
#include "modes.h"
#include "common.h"

static int mem_eq(const uint8_t *a, const uint8_t *b, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

int test_modes(void)
{
    int failed = 0;

    /* ── CTR mode test ──────────────────────────────────────────── */
    printf("  CTR mode (AES-128) …\n");
    {
        cipher_ctx_t cipher;
        uint8_t key[16] = {
            0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
            0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
        };
        uint8_t nonce[16] = {
            0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,
            0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff
        };
        uint8_t pt[64] = {0};  /* all zero plaintext */
        uint8_t ct[64], recovered[64];

        cipher_init(&cipher, "AES-128", key, 128);
        ctr_crypt(&cipher, nonce, 0, pt, ct, 64);
        ctr_crypt(&cipher, nonce, 0, ct, recovered, 64);

        if (!mem_eq(pt, recovered, 64)) {
            printf("  FAIL: CTR encrypt/decrypt round-trip\n");
            failed++;
        } else {
            printf("    CTR round-trip OK\n");
        }

        /* Verify keystream is not all zeros */
        int all_zero = 1;
        for (int i = 0; i < 64; i++) if (ct[i] != 0) all_zero = 0;
        if (all_zero) {
            printf("  FAIL: CTR produced all-zero keystream\n");
            failed++;
        }

        cipher_free(&cipher);
    }

    /* ── GCM mode test ──────────────────────────────────────────── */
    printf("  GCM mode (AES-128) …\n");
    {
        cipher_ctx_t cipher;
        uint8_t key[16] = {
            0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
            0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
        };
        uint8_t nonce[12] = {0};
        uint8_t pt[16] = {0};
        uint8_t aad[] = {0x01,0x02};
        uint8_t ct[16], tag[16];

        cipher_init(&cipher, "AES-128", key, 128);

        gcm_context_t *gcm = gcm_init(&cipher, nonce, 12);
        gcm_update_aad(gcm, aad, sizeof(aad));
        gcm_encrypt_update(gcm, pt, ct, sizeof(pt));
        gcm_finalize(gcm, tag);

        printf("    GCM tag: ");
        for (int i = 0; i < 16; i++) printf("%02x", tag[i]);
        printf("\n");

        gcm_free(gcm);
        cipher_free(&cipher);
    }

    /* ── XTS mode test ──────────────────────────────────────────── */
    printf("  XTS mode (AES-128) …\n");
    {
        cipher_ctx_t cipher;
        uint8_t double_key[32] = {
            0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
            0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
            0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
            0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
        };
        uint8_t tweak[16] = {0x01};
        uint8_t pt[32] = {0};
        uint8_t ct[32], recovered[32];

        /* XTS requires AES as the cipher */
        cipher_init(&cipher, "AES-128", double_key, 128);

        xts_encrypt(&cipher, double_key, tweak, pt, ct, 32);
        xts_decrypt(&cipher, double_key, tweak, ct, recovered, 32);

        if (!mem_eq(pt, recovered, 32)) {
            printf("  FAIL: XTS encrypt/decrypt round-trip\n");
            failed++;
        } else {
            printf("    XTS round-trip OK\n");
        }

        cipher_free(&cipher);
    }

    return failed;
}
