/**
 * cipher_api.h — Common block-cipher abstraction
 *
 * Each cipher (SM4, AES, GIFT, TWINE) exposes a vtable-style context so
 * higher-level modes (CTR, GCM, XTS) can operate without knowing the
 * concrete cipher.
 */
#ifndef CRYPTO_CIPHER_API_H
#define CRYPTO_CIPHER_API_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── opaque context ─────────────────────────────────────────────────── */
typedef struct cipher_ctx {
    /* key schedule (opaque; owned by the concrete implementation) */
    void        *key_schedule;
    size_t       key_schedule_size;
    int          key_bits;          /* 128, 192, 256 */
    int          block_bytes;       /* 16 (AES/SM4/GIFT-128) or 8 (TWINE/GIFT-64) */
    int          rounds;            /* total rounds */

    /* ── vtable ──────────────────────────────────────────────────── */
    /** Encrypt a single block.  in/out must be at least block_bytes long. */
    void (*encrypt_block)(struct cipher_ctx *ctx,
                          const uint8_t *in, uint8_t *out);

    /** Decrypt a single block. */
    void (*decrypt_block)(struct cipher_ctx *ctx,
                          const uint8_t *in, uint8_t *out);

    /** Optional: multi-block encrypt (may be NULL — caller falls back to
     *  looping over encrypt_block).  nblocks is number of blocks, NOT bytes. */
    void (*encrypt_blocks)(struct cipher_ctx *ctx,
                           const uint8_t *in, uint8_t *out, size_t nblocks);
} cipher_ctx_t;

/* ── lifecycle ──────────────────────────────────────────────────────── */

/**
 * Allocate and initialise a cipher context for a named algorithm.
 *
 * @param algo  "SM4", "AES-128", "AES-192", "AES-256",
 *              "GIFT-64", "GIFT-128", "TWINE-80", "TWINE-128"
 * @param key   pointer to raw key bytes (must be key_bits/8 bytes)
 * @return 0 on success, non-zero on failure (unknown algo, bad key size, …)
 */
int  cipher_init(cipher_ctx_t *ctx, const char *algo,
                 const uint8_t *key, int key_bits);

/** Release all resources owned by ctx. */
void cipher_free(cipher_ctx_t *ctx);

/* ── single-block convenience ───────────────────────────────────────── */
void cipher_encrypt_block(cipher_ctx_t *ctx, const uint8_t *in, uint8_t *out);
void cipher_decrypt_block(cipher_ctx_t *ctx, const uint8_t *in, uint8_t *out);

/**
 * Encrypt nblocks blocks.  Uses encrypt_blocks vtable entry when available,
 * otherwise loops over encrypt_block.
 */
void cipher_encrypt_nblocks(cipher_ctx_t *ctx, const uint8_t *in,
                             uint8_t *out, size_t nblocks);

#ifdef __cplusplus
}
#endif

#endif /* CRYPTO_CIPHER_API_H */
