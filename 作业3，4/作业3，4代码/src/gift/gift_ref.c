/**
 * gift_ref.c — GIFT reference implementation (nibble-wise, portable C)
 *
 * GIFT-64 and GIFT-128 with standard bit permutation (PermBits).
 */
#include "gift.h"
#include "common.h"

/* ── 4-bit S-box ───────────────────────────────────────────────────── */
const uint8_t GIFT_SBOX[16] = {
    0x1, 0xa, 0x4, 0xc, 0x6, 0xf, 0x3, 0x9,
    0x2, 0xd, 0xb, 0x7, 0x5, 0x0, 0x8, 0xe
};
const uint8_t GIFT_SBOX_INV[16] = {
    0xd, 0x0, 0x8, 0x6, 0x2, 0xc, 0x4, 0xb,
    0xe, 0x7, 0x1, 0xa, 0x3, 0x9, 0xf, 0x5
};

/* ── round constants ───────────────────────────────────────────────── */
static const uint8_t RC[40] = {
     1,  3,  7, 15, 31, 62, 124, 125, 251, 243,
    215, 147,  33, 66, 132,  12,  24,  48,  96, 192,
    133,  11,  22,  44,  88, 176, 101, 202, 153,  55,
    110, 220, 189, 127, 254, 249, 239, 219, 187, 123
};

/* ── GIFT-64 PermBits ──────────────────────────────────────────────── */
static uint64_t gift64_permbits(uint64_t x)
{
    /*
     * Bit permutation P64:
     * bit i → bit P64[i] for i = 0..63
     */
    static const int P64[64] = {
         0, 17, 34, 51, 48,  1, 18, 35,
        32, 49,  2, 19, 16, 33, 50,  3,
         4, 21, 38, 55, 52,  5, 22, 39,
        36, 53,  6, 23, 20, 37, 54,  7,
         8, 25, 42, 59, 56,  9, 26, 43,
        40, 57, 10, 27, 24, 41, 58, 11,
        12, 29, 46, 63, 60, 13, 30, 47,
        44, 61, 14, 31, 28, 45, 62, 15
    };

    uint64_t y = 0;
    for (int i = 0; i < 64; i++) {
        if (x & (1ULL << i))
            y |= (1ULL << P64[i]);
    }
    return y;
}

/* ── GIFT-128 PermBits ─────────────────────────────────────────────── */
/*
 * For GIFT-128, the state is 32 nibbles (128 bits).
 * PermBits is applied to each of the 4 32-bit words independently.
 */
static uint32_t gift128_perm_word(uint32_t x)
{
    static const int P128[32] = {
         0, 5, 10, 15, 16, 21, 26, 31,
        24, 29,  2,  7,  8, 13, 18, 23,
         4,  9, 14, 19, 20, 25, 30,  3,
        28,  1,  6, 11, 12, 17, 22, 27
    };

    uint32_t y = 0;
    for (int i = 0; i < 32; i++) {
        if (x & (1U << i))
            y |= (1U << P128[i]);
    }
    return y;
}

/* ── key schedule ──────────────────────────────────────────────────── */

void gift64_key_schedule(gift_ctx_t *ctx, const uint8_t key[16])
{
    ctx->rounds     = GIFT64_ROUNDS;
    ctx->block_bits = 64;

    uint16_t *rk = (uint16_t*)ctx->rk;
    uint32_t k[4];

    for (int i = 0; i < 4; i++)
        k[i] = LOAD32_BE(key + 4 * i);

    for (int r = 0; r < GIFT64_ROUNDS; r++) {
        /* Round key = top 32 bits of key state */
        rk[2 * r]     = (uint16_t)(k[0] >> 16);
        rk[2 * r + 1] = (uint16_t)(k[0] & 0xFFFF);

        /* Key update */
        uint32_t t  = k[0];
        k[0] = ((k[1] >> 18) | (k[1] << 14)) & 0xFFFFFFFF;
        k[1] = ((k[2] >> 18) | (k[2] << 14)) & 0xFFFFFFFF;
        k[2] = ((k[3] >> 18) | (k[3] << 14)) & 0xFFFFFFFF;
        k[3] = ((t >> 18) | (t << 14)) & 0xFFFFFFFF;

        /* Extract 2-bit round constant */
        uint8_t rc = RC[r] & 0x3F;
        k[3] = (k[3] & 0xFFFFC000) | ((uint32_t)(k[3] & 0x3F) << 3) | rc;
    }
}

void gift128_key_schedule(gift_ctx_t *ctx, const uint8_t key[16])
{
    ctx->rounds     = GIFT128_ROUNDS;
    ctx->block_bits = 128;

    uint32_t *rk = ctx->rk;
    uint32_t k[4];

    for (int i = 0; i < 4; i++)
        k[i] = LOAD32_BE(key + 4 * i);

    for (int r = 0; r < GIFT128_ROUNDS; r++) {
        /* Round key = first two 32-bit words */
        rk[2 * r]     = k[0];
        rk[2 * r + 1] = k[1];

        /* Key update */
        uint32_t t0 = k[0], t1 = k[1];
        k[0] = ((k[2] >> 16) | (k[2] << 16));
        k[1] = ((k[3] >> 16) | (k[3] << 16));
        k[2] = ((t0 >> 12) | (t0 << 20));
        k[3] = ((t1 >> 12) | (t1 << 20));

        /* Round constant */
        uint8_t rc = RC[r] & 0x3F;
        k[3] = (k[3] & 0xFFFFFFC0) | rc;
    }
}

/* ── GIFT-64 encrypt ───────────────────────────────────────────────── */
void gift64_encrypt(const gift_ctx_t *ctx, const uint8_t in[8], uint8_t out[8])
{
    uint16_t s[4];  /* state as 4 × 16-bit (each = 4 nibbles) */
    uint64_t bits;

    /* Load state as bits */
    bits = LOAD64_BE(in);

    for (int r = 0; r < GIFT64_ROUNDS; r++) {
        /* SubCells: apply 4-bit S-box to each of 16 nibbles */
        uint64_t subs = 0;
        for (int n = 0; n < 16; n++) {
            uint8_t nib = (bits >> (4 * (15 - n))) & 0xF;
            uint8_t sn  = GIFT_SBOX[nib];
            subs |= ((uint64_t)sn) << (4 * (15 - n));
        }

        /* PermBits */
        bits = gift64_permbits(subs);

        /* AddRoundKey */
        bits ^= ((uint64_t)ctx->rk[2 * r] << 48)
              | ((uint64_t)ctx->rk[2 * r + 1] << 32);

        /* AddRoundConstants */
        bits ^= ((uint64_t)(RC[r] & 0x3F) << 3);
    }

    STORE64_BE(out, bits);
}

/* ── GIFT-128 encrypt ──────────────────────────────────────────────── */
void gift128_encrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    uint32_t s[4];

    for (int i = 0; i < 4; i++)
        s[i] = LOAD32_BE(in + 4 * i);

    for (int r = 0; r < GIFT128_ROUNDS; r++) {
        /* SubCells per word */
        for (int w = 0; w < 4; w++) {
            uint32_t x = s[w];
            uint32_t y = 0;
            for (int n = 0; n < 8; n++) {
                uint8_t nib = (x >> (4 * (7 - n))) & 0xF;
                y |= ((uint32_t)GIFT_SBOX[nib]) << (4 * (7 - n));
            }
            s[w] = y;
        }

        /* PermBits per word */
        for (int w = 0; w < 4; w++)
            s[w] = gift128_perm_word(s[w]);

        /* AddRoundKey */
        s[0] ^= ctx->rk[2 * r];
        s[1] ^= ctx->rk[2 * r + 1];

        /* AddRoundConstants */
        s[3] ^= (uint32_t)(RC[r] & 0x3F) << 26;
    }

    for (int i = 0; i < 4; i++)
        STORE32_BE(out + 4 * i, s[i]);
}
