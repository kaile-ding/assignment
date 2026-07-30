/**
 * aes_ttable.c — AES T-table optimisation
 *
 * Precomputes 4 encryption tables (Te0-Te3) and 4 decryption tables
 * (Td0-Td3), each 256×uint32_t.
 *
 * Each encrypt round becomes:
 *   s0 = Te0[a0] ^ Te1[a1] ^ Te2[a2] ^ Te3[a3] ^ rk
 *
 * T-table size: 8 × 256 × 4 = 8 KB total.
 */
#include "aes.h"
#include "common.h"

static uint32_t Te0[256], Te1[256], Te2[256], Te3[256];
static uint32_t Td0[256], Td1[256], Td2[256], Td3[256];
static int tables_ok = 0;

/* GF(2^8) multiplication helpers */
static uint8_t gf_mul(uint8_t a, uint8_t b)
{
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        uint8_t hi = a & 0x80;
        a <<= 1;
        if (hi) a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

static void build_tables(void)
{
    if (tables_ok) return;
    tables_ok = 1;

    for (int i = 0; i < 256; i++) {
        uint8_t s  = AES_SBOX[i];
        uint8_t si = AES_INV_SBOX[i];

        /* Encrypt tables: MixColumns applied to S-box output */
        Te0[i] = ((uint32_t)gf_mul(s, 2) << 24)
               | ((uint32_t)s             << 16)
               | ((uint32_t)s             <<  8)
               | ((uint32_t)gf_mul(s, 3));

        Te1[i] = ((uint32_t)gf_mul(s, 3) << 24)
               | ((uint32_t)gf_mul(s, 2) << 16)
               | ((uint32_t)s             <<  8)
               | ((uint32_t)s);

        Te2[i] = ((uint32_t)s             << 24)
               | ((uint32_t)gf_mul(s, 3) << 16)
               | ((uint32_t)gf_mul(s, 2) <<  8)
               | ((uint32_t)s);

        Te3[i] = ((uint32_t)s             << 24)
               | ((uint32_t)s             << 16)
               | ((uint32_t)gf_mul(s, 3) <<  8)
               | ((uint32_t)gf_mul(s, 2));

        /* Decrypt tables: InvMixColumns applied to InvS-box output */
        uint8_t d = gf_mul(si, 0x0e);
        uint8_t b = gf_mul(si, 0x09);
        uint8_t e = gf_mul(si, 0x0d);
        uint8_t f = gf_mul(si, 0x0b);

        Td0[i] = ((uint32_t)d << 24) | ((uint32_t)f << 16)
               | ((uint32_t)b <<  8) | ((uint32_t)e);
        Td1[i] = ((uint32_t)e << 24) | ((uint32_t)d << 16)
               | ((uint32_t)f <<  8) | ((uint32_t)b);
        Td2[i] = ((uint32_t)b << 24) | ((uint32_t)e << 16)
               | ((uint32_t)d <<  8) | ((uint32_t)f);
        Td3[i] = ((uint32_t)f << 24) | ((uint32_t)b << 16)
               | ((uint32_t)e <<  8) | ((uint32_t)d);
    }
}

/* ── key schedule (same as reference) ──────────────────────────────── */
void aes_ttable_key_schedule(aes_ctx_t *ctx, const uint8_t *key, int key_bits)
{
    build_tables();
    aes_ref_key_schedule(ctx, key, key_bits);
}

/* ── T-table encrypt ────────────────────────────────────────────────── */
#define AES_TTABLE_ENC_ROUND(s0,s1,s2,s3, rk_off) do {          \
    uint32_t t0, t1, t2, t3;                                     \
    t0 = Te0[(s0 >> 24)       ] ^ Te1[(s1 >> 16) & 0xFF]        \
       ^ Te2[(s2 >>  8) & 0xFF] ^ Te3[ s3        & 0xFF]        \
       ^ ctx->rk_enc[rk_off];                                    \
    t1 = Te0[(s1 >> 24)       ] ^ Te1[(s2 >> 16) & 0xFF]        \
       ^ Te2[(s3 >>  8) & 0xFF] ^ Te3[ s0        & 0xFF]        \
       ^ ctx->rk_enc[rk_off + 1];                                \
    t2 = Te0[(s2 >> 24)       ] ^ Te1[(s3 >> 16) & 0xFF]        \
       ^ Te2[(s0 >>  8) & 0xFF] ^ Te3[ s1        & 0xFF]        \
       ^ ctx->rk_enc[rk_off + 2];                                \
    t3 = Te0[(s3 >> 24)       ] ^ Te1[(s0 >> 16) & 0xFF]        \
       ^ Te2[(s1 >>  8) & 0xFF] ^ Te3[ s2        & 0xFF]        \
       ^ ctx->rk_enc[rk_off + 3];                                \
    s0 = t0; s1 = t1; s2 = t2; s3 = t3;                        \
} while(0)

void aes_ttable_encrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    build_tables();

    /* Load state as 4 big-endian words */
    uint32_t s0 = LOAD32_BE(in + 0);
    uint32_t s1 = LOAD32_BE(in + 4);
    uint32_t s2 = LOAD32_BE(in + 8);
    uint32_t s3 = LOAD32_BE(in + 12);

    /* Initial AddRoundKey */
    s0 ^= ctx->rk_enc[0];
    s1 ^= ctx->rk_enc[1];
    s2 ^= ctx->rk_enc[2];
    s3 ^= ctx->rk_enc[3];

    int Nr = ctx->rounds;

    /* Round 1 to Nr-1 */
    for (int r = 1; r < Nr; r++)
        AES_TTABLE_ENC_ROUND(s0, s1, s2, s3, 4 * r);

    /* Final round: S-box only (no MixColumns) */
    {
        uint32_t t0 = ((uint32_t)AES_SBOX[(s0 >> 24)       ] << 24)
                    | ((uint32_t)AES_SBOX[(s1 >> 16) & 0xFF] << 16)
                    | ((uint32_t)AES_SBOX[(s2 >>  8) & 0xFF] <<  8)
                    | ((uint32_t)AES_SBOX[ s3        & 0xFF]);
        uint32_t t1 = ((uint32_t)AES_SBOX[(s1 >> 24)       ] << 24)
                    | ((uint32_t)AES_SBOX[(s2 >> 16) & 0xFF] << 16)
                    | ((uint32_t)AES_SBOX[(s3 >>  8) & 0xFF] <<  8)
                    | ((uint32_t)AES_SBOX[ s0        & 0xFF]);
        uint32_t t2 = ((uint32_t)AES_SBOX[(s2 >> 24)       ] << 24)
                    | ((uint32_t)AES_SBOX[(s3 >> 16) & 0xFF] << 16)
                    | ((uint32_t)AES_SBOX[(s0 >>  8) & 0xFF] <<  8)
                    | ((uint32_t)AES_SBOX[ s1        & 0xFF]);
        uint32_t t3 = ((uint32_t)AES_SBOX[(s3 >> 24)       ] << 24)
                    | ((uint32_t)AES_SBOX[(s0 >> 16) & 0xFF] << 16)
                    | ((uint32_t)AES_SBOX[(s1 >>  8) & 0xFF] <<  8)
                    | ((uint32_t)AES_SBOX[ s2        & 0xFF]);

        s0 = t0 ^ ctx->rk_enc[4 * Nr + 0];
        s1 = t1 ^ ctx->rk_enc[4 * Nr + 1];
        s2 = t2 ^ ctx->rk_enc[4 * Nr + 2];
        s3 = t3 ^ ctx->rk_enc[4 * Nr + 3];
    }

    STORE32_BE(out + 0,  s0);
    STORE32_BE(out + 4,  s1);
    STORE32_BE(out + 8,  s2);
    STORE32_BE(out + 12, s3);
}

/* ── T-table decrypt ────────────────────────────────────────────────── */
#define AES_TTABLE_DEC_ROUND(s0,s1,s2,s3, rk_off) do {          \
    uint32_t t0, t1, t2, t3;                                     \
    t0 = Td0[(s0 >> 24)       ] ^ Td1[(s3 >> 16) & 0xFF]        \
       ^ Td2[(s2 >>  8) & 0xFF] ^ Td3[ s1        & 0xFF]        \
       ^ ctx->rk_dec[rk_off];                                    \
    t1 = Td0[(s1 >> 24)       ] ^ Td1[(s0 >> 16) & 0xFF]        \
       ^ Td2[(s3 >>  8) & 0xFF] ^ Td3[ s2        & 0xFF]        \
       ^ ctx->rk_dec[rk_off + 1];                                \
    t2 = Td0[(s2 >> 24)       ] ^ Td1[(s1 >> 16) & 0xFF]        \
       ^ Td2[(s0 >>  8) & 0xFF] ^ Td3[ s3        & 0xFF]        \
       ^ ctx->rk_dec[rk_off + 2];                                \
    t3 = Td0[(s3 >> 24)       ] ^ Td1[(s2 >> 16) & 0xFF]        \
       ^ Td2[(s1 >>  8) & 0xFF] ^ Td3[ s0        & 0xFF]        \
       ^ ctx->rk_dec[rk_off + 3];                                \
    s0 = t0; s1 = t1; s2 = t2; s3 = t3;                        \
} while(0)

void aes_ttable_decrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    build_tables();

    uint32_t s0 = LOAD32_BE(in + 0);
    uint32_t s1 = LOAD32_BE(in + 4);
    uint32_t s2 = LOAD32_BE(in + 8);
    uint32_t s3 = LOAD32_BE(in + 12);

    s0 ^= ctx->rk_dec[0];
    s1 ^= ctx->rk_dec[1];
    s2 ^= ctx->rk_dec[2];
    s3 ^= ctx->rk_dec[3];

    int Nr = ctx->rounds;
    for (int r = 1; r < Nr; r++)
        AES_TTABLE_DEC_ROUND(s0, s1, s2, s3, 4 * r);

    /* Final round */
    {
        uint32_t t0 = ((uint32_t)AES_INV_SBOX[(s0 >> 24)       ] << 24)
                    | ((uint32_t)AES_INV_SBOX[(s3 >> 16) & 0xFF] << 16)
                    | ((uint32_t)AES_INV_SBOX[(s2 >>  8) & 0xFF] <<  8)
                    | ((uint32_t)AES_INV_SBOX[ s1        & 0xFF]);
        uint32_t t1 = ((uint32_t)AES_INV_SBOX[(s1 >> 24)       ] << 24)
                    | ((uint32_t)AES_INV_SBOX[(s0 >> 16) & 0xFF] << 16)
                    | ((uint32_t)AES_INV_SBOX[(s3 >>  8) & 0xFF] <<  8)
                    | ((uint32_t)AES_INV_SBOX[ s2        & 0xFF]);
        uint32_t t2 = ((uint32_t)AES_INV_SBOX[(s2 >> 24)       ] << 24)
                    | ((uint32_t)AES_INV_SBOX[(s1 >> 16) & 0xFF] << 16)
                    | ((uint32_t)AES_INV_SBOX[(s0 >>  8) & 0xFF] <<  8)
                    | ((uint32_t)AES_INV_SBOX[ s3        & 0xFF]);
        uint32_t t3 = ((uint32_t)AES_INV_SBOX[(s3 >> 24)       ] << 24)
                    | ((uint32_t)AES_INV_SBOX[(s2 >> 16) & 0xFF] << 16)
                    | ((uint32_t)AES_INV_SBOX[(s1 >>  8) & 0xFF] <<  8)
                    | ((uint32_t)AES_INV_SBOX[ s0        & 0xFF]);

        s0 = t0 ^ ctx->rk_dec[4 * Nr + 0];
        s1 = t1 ^ ctx->rk_dec[4 * Nr + 1];
        s2 = t2 ^ ctx->rk_dec[4 * Nr + 2];
        s3 = t3 ^ ctx->rk_dec[4 * Nr + 3];
    }

    STORE32_BE(out + 0,  s0);
    STORE32_BE(out + 4,  s1);
    STORE32_BE(out + 8,  s2);
    STORE32_BE(out + 12, s3);
}
