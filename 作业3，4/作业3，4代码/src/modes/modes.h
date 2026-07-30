/**
 * modes.h — Block cipher mode API (CTR, GCM, XTS)
 */
#ifndef MODES_H
#define MODES_H

#include "cipher_api.h"
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ═════════════════════════════════════════════════════════════════════
 *  CTR — Counter mode
 * ═════════════════════════════════════════════════════════════════════ */
void ctr_crypt(cipher_ctx_t *cipher,
               const uint8_t nonce[16],      /* upper bits of initial counter */
               uint32_t counter_start,       /* initial counter value */
               const uint8_t *input,
               uint8_t *output,
               size_t byte_length);

/* ═════════════════════════════════════════════════════════════════════
 *  GCM — Galois/Counter Mode
 * ═════════════════════════════════════════════════════════════════════ */
#define GCM_TAG_SIZE 16

typedef struct gcm_context gcm_context_t;

gcm_context_t *gcm_init(cipher_ctx_t *cipher,
                        const uint8_t *nonce, size_t nonce_len);

void gcm_update_aad(gcm_context_t *ctx, const uint8_t *aad, size_t len);

void gcm_encrypt_update(gcm_context_t *ctx,
                        const uint8_t *plaintext, uint8_t *ciphertext, size_t len);

void gcm_decrypt_update(gcm_context_t *ctx,
                        const uint8_t *ciphertext, uint8_t *plaintext, size_t len);

void gcm_finalize(gcm_context_t *ctx, uint8_t tag[GCM_TAG_SIZE]);
void gcm_free(gcm_context_t *ctx);

/* ═════════════════════════════════════════════════════════════════════
 *  GHASH — GF(2^128) multiplication used by GCM
 * ═════════════════════════════════════════════════════════════════════ */
typedef struct ghash_context ghash_context_t;

ghash_context_t *ghash_init(const uint8_t H[16]);
void ghash_update(ghash_context_t *ctx, const uint8_t *data, size_t len);
void ghash_finalize(ghash_context_t *ctx, uint8_t tag[16]);
void ghash_free(ghash_context_t *ctx);

/* ═════════════════════════════════════════════════════════════════════
 *  XTS — XEX-based tweaked-codebook mode with ciphertext stealing
 * ═════════════════════════════════════════════════════════════════════ */
void xts_encrypt(cipher_ctx_t *cipher,
                 const uint8_t *key,          /* double-length: key1||key2 */
                 const uint8_t tweak[16],     /* sector number */
                 const uint8_t *input,
                 uint8_t *output,
                 size_t byte_length);         /* must be ≥ 16 */

void xts_decrypt(cipher_ctx_t *cipher,
                 const uint8_t *key,
                 const uint8_t tweak[16],
                 const uint8_t *input,
                 uint8_t *output,
                 size_t byte_length);

#ifdef __cplusplus
}
#endif

#endif /* MODES_H */
