/**
 * sm3.h — SM3 cryptographic hash algorithm (GB/T 32905-2016)
 *
 * 256-bit output, 512-bit message blocks, 64 rounds.
 *
 * Optimisation variants:
 *  - sm3_ref    : portable C reference
 *  - sm3_avx2   : x86 AVX2 8-way multi-block
 *  - sm3_avx512 : x86 AVX-512 16-way multi-block
 *  - sm3_arm    : ARM64 NEON 4-way multi-block
 */
#ifndef SM3_H
#define SM3_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SM3_BLOCK_SIZE   64
#define SM3_DIGEST_SIZE  32
#define SM3_HASH_SIZE    32

/* ── context ───────────────────────────────────────────────────────── */
typedef struct {
    uint32_t state[8];           /* 256-bit hash state (A-H) */
    uint64_t total_bits;         /* total message length in bits */
    uint8_t  buffer[SM3_BLOCK_SIZE]; /* partial block buffer */
    size_t   buf_len;            /* bytes currently in buffer */
} sm3_ctx_t;

/* ── API ───────────────────────────────────────────────────────────── */
void sm3_init(sm3_ctx_t *ctx);
void sm3_update(sm3_ctx_t *ctx, const uint8_t *data, size_t len);
void sm3_final(sm3_ctx_t *ctx, uint8_t digest[SM3_DIGEST_SIZE]);

/** One-shot hash. */
void sm3_hash(const uint8_t *data, size_t len, uint8_t digest[SM3_DIGEST_SIZE]);

/* ── optimisation variants ─────────────────────────────────────────── */
void sm3_ref_compress(uint32_t state[8], const uint8_t block[SM3_BLOCK_SIZE]);
void sm3_avx2_compress_blocks(uint32_t state[8], const uint8_t blocks[][SM3_BLOCK_SIZE], size_t n);
void sm3_avx512_compress_blocks(uint32_t state[8], const uint8_t blocks[][SM3_BLOCK_SIZE], size_t n);
void sm3_arm_compress_blocks(uint32_t state[8], const uint8_t blocks[][SM3_BLOCK_SIZE], size_t n);

#ifdef __cplusplus
}
#endif

#endif /* SM3_H */
