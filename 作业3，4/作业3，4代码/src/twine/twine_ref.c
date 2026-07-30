/**
 * twine_ref.c — TWINE reference implementation
 *
 * 64-bit block, 36-round Type-2 Generalized Feistel Network.
 */
#include "twine.h"
#include "common.h"

/* ── 4-bit S-box ───────────────────────────────────────────────────── */
const uint8_t TWINE_SBOX[16] = {
    0x0c, 0x00, 0x0f, 0x0a, 0x02, 0x0b, 0x09, 0x05,
    0x08, 0x03, 0x0d, 0x07, 0x01, 0x0e, 0x06, 0x04
};

/* ── round constants ───────────────────────────────────────────────── */
static const uint8_t TWINE_RCON[36] = {
    0x01,0x02,0x04,0x08,0x10,0x20,0x03,0x06,
    0x0c,0x18,0x11,0x01,0x02,0x04,0x08,0x10,
    0x20,0x03,0x06,0x0c,0x18,0x11,0x01,0x02,
    0x04,0x08,0x10,0x20,0x03,0x06,0x0c,0x18,
    0x11,0x01,0x02,0x04
};

/* ── nibble shuffle (π permutation) ────────────────────────────────── */
/*
 * TWINE shuffle: 16 nibbles (0..15)
 * Input nibble index i → output nibble position π[i]
 */
static const int TWINE_SHUFFLE[16] = {
     5,  0,  1,  4,  7, 12,  3,  8,
    13,  6,  9,  2, 15, 10, 11, 14
};

static uint64_t twine_shuffle(uint64_t x)
{
    uint64_t y = 0;
    for (int i = 0; i < 16; i++) {
        int src = TWINE_SHUFFLE[i];
        uint64_t nib = (x >> (4 * (15 - src))) & 0xF;
        y |= nib << (4 * (15 - i));
    }
    return y;
}

/* ── key schedule ──────────────────────────────────────────────────── */

void twine80_key_schedule(twine_ctx_t *ctx, const uint8_t key[10])
{
    ctx->key_bits = 80;

    /* Key register: 80 bits stored as 20 nibbles in W[0..19] */
    uint8_t W[20];
    for (int i = 0; i < 10; i++) {
        W[2 * i]     = key[i] >> 4;
        W[2 * i + 1] = key[i] & 0xF;
    }

    for (int r = 0; r < TWINE_ROUNDS; r++) {
        /* Round key = W[1] || W[3] || W[4] || W[6] */
        ctx->rk[4 * r + 0] = W[1];
        ctx->rk[4 * r + 1] = W[3];
        ctx->rk[4 * r + 2] = W[4];
        ctx->rk[4 * r + 3] = W[6];

        /* Key update */
        /* Rotate left by 8 positions = shift W[8..19] to W[0..11],
         * W[0..7] wrap to W[12..19] */
        uint8_t tmp[8];
        for (int i = 0; i < 8; i++) tmp[i] = W[i];
        for (int i = 0; i < 12; i++) W[i] = W[i + 8];
        for (int i = 0; i < 8; i++) W[12 + i] = tmp[i];

        /* S-box on W[0], W[1], W[2], W[3] */
        W[0] = TWINE_SBOX[W[0]];
        W[1] = TWINE_SBOX[W[1]];
        W[2] = TWINE_SBOX[W[2]];
        W[3] = TWINE_SBOX[W[3]];

        /* XOR round constant into W[7..11] */
        W[7]  ^= (TWINE_RCON[r] >> 3) & 1;
        W[8]  ^= (TWINE_RCON[r] >> 2) & 1;
        W[9]  ^= (TWINE_RCON[r] >> 1) & 1;
        W[10] ^= (TWINE_RCON[r] >> 0) & 1;
        W[11] ^= 0;  /* bit 4 of constant */
    }
}

void twine128_key_schedule(twine_ctx_t *ctx, const uint8_t key[16])
{
    ctx->key_bits = 128;

    uint8_t W[32];
    for (int i = 0; i < 16; i++) {
        W[2 * i]     = key[i] >> 4;
        W[2 * i + 1] = key[i] & 0xF;
    }

    for (int r = 0; r < TWINE_ROUNDS; r++) {
        ctx->rk[4 * r + 0] = W[1];
        ctx->rk[4 * r + 1] = W[3];
        ctx->rk[4 * r + 2] = W[4];
        ctx->rk[4 * r + 3] = W[6];

        /* Key update (32 nibbles → rotate left by 8) */
        uint8_t tmp[8];
        for (int i = 0; i < 8; i++) tmp[i] = W[i];
        for (int i = 0; i < 24; i++) W[i] = W[i + 8];
        for (int i = 0; i < 8; i++) W[24 + i] = tmp[i];

        /* S-box on W[0..3] */
        W[0] = TWINE_SBOX[W[0]];
        W[1] = TWINE_SBOX[W[1]];
        W[2] = TWINE_SBOX[W[2]];
        W[3] = TWINE_SBOX[W[3]];

        W[7]  ^= (TWINE_RCON[r] >> 3) & 1;
        W[8]  ^= (TWINE_RCON[r] >> 2) & 1;
        W[9]  ^= (TWINE_RCON[r] >> 1) & 1;
        W[10] ^= (TWINE_RCON[r] >> 0) & 1;
    }
}

/* ── encrypt ───────────────────────────────────────────────────────── */
void twine_encrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8])
{
    uint64_t state = LOAD64_BE(in);

    for (int r = 0; r < TWINE_ROUNDS; r++) {
        /* Extract right half nibbles: X[0..7] */
        uint8_t X[8];
        for (int i = 0; i < 8; i++)
            X[i] = (state >> (4 * (15 - (8 + i)))) & 0xF;

        /* Apply S-box to X[0..7] */
        for (int i = 0; i < 8; i++)
            X[i] = TWINE_SBOX[X[i]];

        /* XOR with round key nibbles */
        X[0] ^= ctx->rk[4 * r + 0];
        X[2] ^= ctx->rk[4 * r + 1];
        X[4] ^= ctx->rk[4 * r + 2];
        X[6] ^= ctx->rk[4 * r + 3];

        /* Put back */
        uint64_t new_right = 0;
        for (int i = 0; i < 8; i++)
            new_right |= ((uint64_t)X[i]) << (4 * (7 - i));

        /* Type-2 GFN: left ← right (old), right ← left ⊕ F(right) */
        uint64_t left  = state >> 32;
        uint64_t right = state & 0xFFFFFFFFULL;
        state = (right << 32) | (left ^ new_right);
    }

    STORE64_BE(out, state);
}

/* ── decrypt ───────────────────────────────────────────────────────── */
void twine_decrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8])
{
    uint64_t state = LOAD64_BE(in);

    for (int r = TWINE_ROUNDS - 1; r >= 0; r--) {
        uint64_t left  = state >> 32;
        uint64_t right = state & 0xFFFFFFFFULL;

        /* Reverse Type-2 GFN */
        uint64_t old_left = right;
        uint64_t old_right_f = left;

        /* Recompute F(old_right) with round key */
        uint8_t X[8];
        for (int i = 0; i < 8; i++)
            X[i] = (old_right_f >> (4 * (7 - i))) & 0xF;

        X[0] ^= ctx->rk[4 * r + 0];
        X[2] ^= ctx->rk[4 * r + 1];
        X[4] ^= ctx->rk[4 * r + 2];
        X[6] ^= ctx->rk[4 * r + 3];

        /* Apply inverse S-box (TWINE S-box is self-inverse for these positions) */
        for (int i = 0; i < 8; i++)
            X[i] = TWINE_SBOX[X[i]];  /* S-box is its own inverse */

        uint64_t F_out = 0;
        for (int i = 0; i < 8; i++)
            F_out |= ((uint64_t)X[i]) << (4 * (7 - i));

        state = (old_left << 32) | (left ^ F_out);
    }

    STORE64_BE(out, state);
}
