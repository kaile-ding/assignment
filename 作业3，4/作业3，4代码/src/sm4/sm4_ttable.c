/**
 * sm4_ttable.c — SM4 T-table optimisation
 *
 * Precomputes 4 × 256-entry × 4-byte tables so that each round becomes
 * 4 table lookups + 4 XORs, eliminating the explicit S-box and L-transform.
 *
 * T_i[x] = L(SBOX[x] << (24 - 8*i))   for i = 0,1,2,3
 *
 * Each round:
 *   R = X[1] ^ X[2] ^ X[3] ^ rk[r]
 *   X[0] ^= T0[(R>>24)&0xff] ^ T1[(R>>16)&0xff] ^ T2[(R>>8)&0xff] ^ T3[R&0xff]
 *   rotate X[0..3]
 */
#include "sm4.h"
#include "common.h"
#include <stdlib.h>

/* ── T-tables ──────────────────────────────────────────────────────── */
static uint32_t T0[256], T1[256], T2[256], T3[256];
static int tables_initialised = 0;

CRYPTO_INLINE void init_ttables(void)
{
    if (tables_initialised) return;
    tables_initialised = 1;

    for (int i = 0; i < 256; i++) {
        uint32_t s = (uint32_t)SM4_SBOX[i];

        /* L-transform: B ^ (B<<<2) ^ (B<<<10) ^ (B<<<18) ^ (B<<<24) */
        uint32_t L_s = s
            ^ ROTL32(s,  2)
            ^ ROTL32(s, 10)
            ^ ROTL32(s, 18)
            ^ ROTL32(s, 24);

        T0[i] = ROTL32(L_s, 24);   /* L(S-box) << (3*8) → byte 3 position */
        T1[i] = ROTL32(L_s, 16);   /* L(S-box) << (2*8) → byte 2 position */
        T2[i] = ROTL32(L_s,  8);   /* L(S-box) << (1*8) → byte 1 position */
        T3[i] = L_s;               /* L(S-box) << (0*8) → byte 0 position */
    }
}

/* ── key schedule (re-uses reference) ───────────────────────────────── */
void sm4_ttable_key_schedule(sm4_ctx_t *ctx, const uint8_t key[16])
{
    init_ttables();

    const uint32_t FK[4] = {
        0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc
    };
    const uint32_t CK[32] = {
        0x00070e15,0x1c232a31,0x383f464d,0x545b6269,
        0x70777e85,0x8c939aa1,0xa8afb6bd,0xc4cbd2d9,
        0xe0e7eef5,0xfc030a11,0x181f262d,0x343b4249,
        0x50575e65,0x6c737a81,0x888f969d,0xa4abb2b9,
        0xc0c7ced5,0xdce3eaf1,0xf8ff060d,0x141b2229,
        0x30373e45,0x4c535a61,0x686f767d,0x848b9299,
        0xa0a7aeb5,0xbcc3cad1,0xd8dfe6ed,0xf4fb0209,
        0x10171e25,0x2c333a41,0x484f565d,0x646b7279
    };

    uint32_t MK[4], K[36];
    for (int i = 0; i < 4; i++) {
        MK[i] = LOAD32_BE(key + 4 * i);
        K[i]  = MK[i] ^ FK[i];
    }

    for (int r = 0; r < 32; r++) {
        uint32_t x = K[r + 1] ^ K[r + 2] ^ K[r + 3] ^ CK[r];

        /* T' = L'(τ(x)) where L'(B) = B ^ (B<<<13) ^ (B<<<23) */
        uint32_t tau = ((uint32_t)SM4_SBOX[(x >> 24) & 0xFF] << 24)
                     | ((uint32_t)SM4_SBOX[(x >> 16) & 0xFF] << 16)
                     | ((uint32_t)SM4_SBOX[(x >>  8) & 0xFF] <<  8)
                     | ((uint32_t)SM4_SBOX[(x      ) & 0xFF]);
        uint32_t Lp  = tau ^ ROTL32(tau, 13) ^ ROTL32(tau, 23);

        K[r + 4] = K[r] ^ Lp;
        ctx->rk[r] = K[r + 4];
    }
}

/* ── encrypt ────────────────────────────────────────────────────────── */
void sm4_ttable_encrypt(const sm4_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    init_ttables();

    uint32_t x0 = LOAD32_BE(in + 0);
    uint32_t x1 = LOAD32_BE(in + 4);
    uint32_t x2 = LOAD32_BE(in + 8);
    uint32_t x3 = LOAD32_BE(in + 12);
    uint32_t t;

    /* Unrolled 32 rounds — 4 rounds per unroll block */
#define SM4_TTABLE_ROUND(r) do {                                       \
        t  = x1 ^ x2 ^ x3 ^ ctx->rk[r];                                \
        x0 ^= T0[(t >> 24) & 0xFF] ^ T1[(t >> 16) & 0xFF]              \
            ^ T2[(t >>  8) & 0xFF] ^ T3[ t        & 0xFF];             \
        t  = x2 ^ x3 ^ x0 ^ ctx->rk[r+1];                              \
        x1 ^= T0[(t >> 24) & 0xFF] ^ T1[(t >> 16) & 0xFF]              \
            ^ T2[(t >>  8) & 0xFF] ^ T3[ t        & 0xFF];             \
        t  = x3 ^ x0 ^ x1 ^ ctx->rk[r+2];                              \
        x2 ^= T0[(t >> 24) & 0xFF] ^ T1[(t >> 16) & 0xFF]              \
            ^ T2[(t >>  8) & 0xFF] ^ T3[ t        & 0xFF];             \
        t  = x0 ^ x1 ^ x2 ^ ctx->rk[r+3];                              \
        x3 ^= T0[(t >> 24) & 0xFF] ^ T1[(t >> 16) & 0xFF]              \
            ^ T2[(t >>  8) & 0xFF] ^ T3[ t        & 0xFF];             \
    } while (0)

    SM4_TTABLE_ROUND(0);
    SM4_TTABLE_ROUND(4);
    SM4_TTABLE_ROUND(8);
    SM4_TTABLE_ROUND(12);
    SM4_TTABLE_ROUND(16);
    SM4_TTABLE_ROUND(20);
    SM4_TTABLE_ROUND(24);
    SM4_TTABLE_ROUND(28);

#undef SM4_TTABLE_ROUND

    /* output in reverse order */
    STORE32_BE(out + 0, x3);
    STORE32_BE(out + 4, x2);
    STORE32_BE(out + 8, x1);
    STORE32_BE(out + 12, x0);
}
