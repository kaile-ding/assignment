/**
 * sm3_ref.c — SM3 reference implementation (GB/T 32905-2016)
 *
 * SM3 produces a 256-bit hash from an arbitrary-length message.
 * Compression function has 64 rounds using 8×32-bit state words,
 * message expansion to 132 words (W[0..67], W'[0..63]).
 */
#include "sm3.h"
#include "common.h"
#include <string.h>

/* ── initial hash value ─────────────────────────────────────────────── */
static const uint32_t SM3_IV[8] = {
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
    0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
};

/* ── round constants ───────────────────────────────────────────────── */
static const uint32_t SM3_T[64] = {
    0x79cc4519, 0xf3988a32, 0xe7311465, 0xce6228cb,
    0x9cc45197, 0x3988a32f, 0x7311465e, 0xe6228cbc,
    0xcc451979, 0x988a32f3, 0x311465e7, 0x6228cbce,
    0xc451979c, 0x88a32f39, 0x11465e73, 0x228cbce6,
    0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c,
    0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce,
    0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec,
    0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5,
    0x7a879d8a, 0xf50f3b14, 0xea1e7629, 0xd43cec53,
    0xa879d8a7, 0x50f3b14f, 0xa1e7629e, 0x43cec53d,
    0x879d8a7a, 0x0f3b14f5, 0x1e7629ea, 0x3cec53d4,
    0x79d8a7a8, 0xf3b14f50, 0xe7629ea1, 0xcec53d43,
    0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c,
    0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce,
    0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec,
    0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5
};

/* ── Boolean functions ─────────────────────────────────────────────── */

/* FF_j(x, y, z) */
CRYPTO_INLINE uint32_t SM3_FF0(uint32_t x, uint32_t y, uint32_t z)
{
    return x ^ y ^ z;
}

CRYPTO_INLINE uint32_t SM3_FF1(uint32_t x, uint32_t y, uint32_t z)
{
    return (x & y) | (x & z) | (y & z);
}

/* GG_j(x, y, z) */
CRYPTO_INLINE uint32_t SM3_GG0(uint32_t x, uint32_t y, uint32_t z)
{
    return x ^ y ^ z;
}

CRYPTO_INLINE uint32_t SM3_GG1(uint32_t x, uint32_t y, uint32_t z)
{
    return (x & y) | ((~x) & z);
}

/* ── P0 permutation ────────────────────────────────────────────────── */
CRYPTO_INLINE uint32_t SM3_P0(uint32_t x)
{
    return x ^ ROTL32(x, 9) ^ ROTL32(x, 17);
}

/* ── P1 permutation ────────────────────────────────────────────────── */
CRYPTO_INLINE uint32_t SM3_P1(uint32_t x)
{
    return x ^ ROTL32(x, 15) ^ ROTL32(x, 23);
}

/* ── compression function ──────────────────────────────────────────── */
void sm3_ref_compress(uint32_t V[8], const uint8_t block[SM3_BLOCK_SIZE])
{
    uint32_t W[68], Wprime[64];

    /* Message expansion */
    for (int j = 0; j < 16; j++)
        W[j] = LOAD32_BE(block + 4 * j);

    for (int j = 16; j < 68; j++) {
        W[j] = SM3_P1(W[j - 16] ^ W[j - 9] ^ ROTL32(W[j - 3], 15))
             ^ ROTL32(W[j - 13], 7) ^ W[j - 6];
    }

    for (int j = 0; j < 64; j++)
        Wprime[j] = W[j] ^ W[j + 4];

    /* Compression */
    uint32_t A = V[0], B = V[1], C = V[2], D = V[3];
    uint32_t E = V[4], F = V[5], G = V[6], H = V[7];
    uint32_t SS1, SS2, TT1, TT2;

    for (int j = 0; j < 64; j++) {
        SS1 = ROTL32(ROTL32(A, 12) + E + ROTL32(SM3_T[j], j % 32), 7);

        SS2 = SS1 ^ ROTL32(A, 12);

        TT1 = (j < 16 ? SM3_FF0(A, B, C) : SM3_FF1(A, B, C))
            + D + SS2 + Wprime[j];

        TT2 = (j < 16 ? SM3_GG0(E, F, G) : SM3_GG1(E, F, G))
            + H + SS1 + W[j];

        D = C;
        C = ROTL32(B, 9);
        B = A;
        A = TT1;
        H = G;
        G = ROTL32(F, 19);
        F = E;
        E = SM3_P0(TT2);
    }

    V[0] ^= A; V[1] ^= B; V[2] ^= C; V[3] ^= D;
    V[4] ^= E; V[5] ^= F; V[6] ^= G; V[7] ^= H;
}

/* ── API ────────────────────────────────────────────────────────────── */

void sm3_init(sm3_ctx_t *ctx)
{
    memcpy(ctx->state, SM3_IV, sizeof(SM3_IV));
    ctx->total_bits = 0;
    ctx->buf_len = 0;
    memset(ctx->buffer, 0, SM3_BLOCK_SIZE);
}

void sm3_update(sm3_ctx_t *ctx, const uint8_t *data, size_t len)
{
    ctx->total_bits += len * 8;

    /* Process any buffered data first */
    if (ctx->buf_len > 0) {
        size_t n = SM3_BLOCK_SIZE - ctx->buf_len;
        if (len < n) {
            memcpy(ctx->buffer + ctx->buf_len, data, len);
            ctx->buf_len += len;
            return;
        }
        memcpy(ctx->buffer + ctx->buf_len, data, n);
        sm3_ref_compress(ctx->state, ctx->buffer);
        data += n;
        len  -= n;
        ctx->buf_len = 0;
    }

    /* Process full blocks */
    while (len >= SM3_BLOCK_SIZE) {
        sm3_ref_compress(ctx->state, data);
        data += SM3_BLOCK_SIZE;
        len  -= SM3_BLOCK_SIZE;
    }

    /* Buffer remaining */
    if (len > 0) {
        memcpy(ctx->buffer, data, len);
        ctx->buf_len = len;
    }
}

void sm3_final(sm3_ctx_t *ctx, uint8_t digest[SM3_DIGEST_SIZE])
{
    /* Padding: append 1 bit, then 0 bits, then 64-bit length */
    ctx->total_bits += ctx->buf_len * 8;
    ctx->buffer[ctx->buf_len++] = 0x80;

    if (ctx->buf_len > 56) {
        memset(ctx->buffer + ctx->buf_len, 0, SM3_BLOCK_SIZE - ctx->buf_len);
        sm3_ref_compress(ctx->state, ctx->buffer);
        ctx->buf_len = 0;
    }

    memset(ctx->buffer + ctx->buf_len, 0, SM3_BLOCK_SIZE - ctx->buf_len - 8);
    STORE64_BE(ctx->buffer + 56, ctx->total_bits);
    sm3_ref_compress(ctx->state, ctx->buffer);

    /* Output hash */
    for (int i = 0; i < 8; i++)
        STORE32_BE(digest + 4 * i, ctx->state[i]);
}

void sm3_hash(const uint8_t *data, size_t len, uint8_t digest[SM3_DIGEST_SIZE])
{
    sm3_ctx_t ctx;
    sm3_init(&ctx);
    sm3_update(&ctx, data, len);
    sm3_final(&ctx, digest);
}
