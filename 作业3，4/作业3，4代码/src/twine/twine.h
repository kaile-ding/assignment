/**
 * twine.h — TWINE lightweight block cipher API
 *
 * 64-bit block, 80-bit or 128-bit key, 36 rounds.
 * Type-2 Generalized Feistel Network with 4-bit S-box.
 *
 * Suzaki et al., "TWINE: A Lightweight Block Cipher", SAC 2012
 */
#ifndef TWINE_H
#define TWINE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TWINE_BLOCK_SIZE    8
#define TWINE80_KEY_SIZE   10
#define TWINE128_KEY_SIZE  16
#define TWINE_ROUNDS       36

typedef struct {
    uint8_t  rk[TWINE_ROUNDS * 4];  /* 4 nibbles of round key per round */
    int      key_bits;
} twine_ctx_t;

/* ── API ───────────────────────────────────────────────────────────── */
void twine80_key_schedule(twine_ctx_t *ctx, const uint8_t key[10]);
void twine128_key_schedule(twine_ctx_t *ctx, const uint8_t key[16]);

void twine_encrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8]);
void twine_decrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8]);

/* ── bitsliced ─────────────────────────────────────────────────────── */
void twine_bitslice_encrypt(const twine_ctx_t *ctx,
                             const uint8_t *in, uint8_t *out, size_t nblocks);

/* ── S-box ─────────────────────────────────────────────────────────── */
extern const uint8_t TWINE_SBOX[16];

#ifdef __cplusplus
}
#endif

#endif /* TWINE_H */
