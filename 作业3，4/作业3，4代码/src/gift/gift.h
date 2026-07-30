/**
 * gift.h — GIFT lightweight block cipher API
 *
 * GIFT-64:  64-bit block, 128-bit key, 28 rounds
 * GIFT-128: 128-bit block, 128-bit key, 40 rounds
 *
 * Banik et al., "GIFT: A Small Present", CHES 2017
 */
#ifndef GIFT_H
#define GIFT_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GIFT64_BLOCK_SIZE   8
#define GIFT128_BLOCK_SIZE  16
#define GIFT_KEY_SIZE       16

#define GIFT64_ROUNDS  28
#define GIFT128_ROUNDS 40

/* ── key schedule context ──────────────────────────────────────────── */
typedef struct {
    uint32_t rk[GIFT128_ROUNDS * 2];  /* round keys (2 words per round) */
    int      rounds;
    int      block_bits;
} gift_ctx_t;

/* ── API ───────────────────────────────────────────────────────────── */
void gift64_key_schedule(gift_ctx_t *ctx, const uint8_t key[16]);
void gift128_key_schedule(gift_ctx_t *ctx, const uint8_t key[16]);

void gift64_encrypt(const gift_ctx_t *ctx, const uint8_t in[8], uint8_t out[8]);
void gift128_encrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);

/* ── bitsliced variants ────────────────────────────────────────────── */
void gift64_bitslice_encrypt(const gift_ctx_t *ctx,
                              const uint8_t *in, uint8_t *out, size_t nblocks);
void gift128_bitslice_encrypt(const gift_ctx_t *ctx,
                               const uint8_t *in, uint8_t *out, size_t nblocks);

/* ── S-box ─────────────────────────────────────────────────────────── */
extern const uint8_t GIFT_SBOX[16];       /* 4-bit S-box */
extern const uint8_t GIFT_SBOX_INV[16];

#ifdef __cplusplus
}
#endif

#endif /* GIFT_H */
