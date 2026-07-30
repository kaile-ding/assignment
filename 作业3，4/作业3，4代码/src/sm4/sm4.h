/**
 * sm4.h — SM4 block cipher API (GB/T 32907-2016)
 *
 * 128-bit block, 128-bit key, 32 rounds.
 *
 * Optimisation variants:
 *  - sm4_ref     : portable C with S-box LUT
 *  - sm4_ttable  : 4×256-entry T-table (combines S-box + L-transform)
 *  - sm4_shuffle : AVX2 8-way parallel using vpshufb
 *  - sm4_arm     : ARMv8.4 SM4E instruction or NEON TBL
 */
#ifndef SM4_H
#define SM4_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── key schedule context ──────────────────────────────────────────── */
#define SM4_BLOCK_SIZE  16
#define SM4_KEY_SIZE    16
#define SM4_ROUNDS      32
#define SM4_RK_WORDS    32

typedef struct {
    uint32_t rk[SM4_RK_WORDS];   /* round keys */
} sm4_ctx_t;

/* ── API ───────────────────────────────────────────────────────────── */

/** Set up encryption round keys from a 16-byte master key. */
void sm4_key_schedule(sm4_ctx_t *ctx, const uint8_t key[SM4_KEY_SIZE]);

/** Encrypt one 16-byte block. */
void sm4_encrypt_block(const sm4_ctx_t *ctx,
                       const uint8_t plaintext[SM4_BLOCK_SIZE],
                       uint8_t ciphertext[SM4_BLOCK_SIZE]);

/** Decrypt one 16-byte block. */
void sm4_decrypt_block(const sm4_ctx_t *ctx,
                       const uint8_t ciphertext[SM4_BLOCK_SIZE],
                       uint8_t plaintext[SM4_BLOCK_SIZE]);

/* ── multi-block (optional, may be NULL in dispatch) ───────────────── */
typedef void (*sm4_encrypt_blocks_fn)(const sm4_ctx_t *ctx,
                                      const uint8_t *in, uint8_t *out,
                                      size_t nblocks);

/* ── optimisation variants (exposed for benchmarking) ──────────────── */
void sm4_ref_encrypt(const sm4_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void sm4_ref_key_schedule(sm4_ctx_t *ctx, const uint8_t key[16]);

void sm4_ttable_encrypt(const sm4_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void sm4_ttable_key_schedule(sm4_ctx_t *ctx, const uint8_t key[16]);

void sm4_shuffle_encrypt_blocks(const sm4_ctx_t *ctx,
                                const uint8_t *in, uint8_t *out, size_t nblocks);

void sm4_arm_encrypt(const sm4_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void sm4_arm_encrypt_blocks(const sm4_ctx_t *ctx,
                             const uint8_t *in, uint8_t *out, size_t nblocks);

/* ── S-box ─────────────────────────────────────────────────────────── */
extern const uint8_t SM4_SBOX[256];

#ifdef __cplusplus
}
#endif

#endif /* SM4_H */
