/**
 * aes.h — AES block cipher API (FIPS 197)
 *
 * 128-bit block, 128/192/256-bit key.
 *
 * Optimisation variants:
 *  - aes_ref    : portable C with S-box + xtime MixColumns
 *  - aes_ttable : 4×256-entry T-table (Te0-Te3, Td0-Td3)
 *  - aes_aesni  : x86 AES-NI intrinsics
 *  - aes_arm    : ARM AESE/AESMC crypto extensions
 */
#ifndef AES_H
#define AES_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AES_BLOCK_SIZE  16
#define AES128_KEY_SIZE 16
#define AES192_KEY_SIZE 24
#define AES256_KEY_SIZE 32

#define AES128_ROUNDS 10
#define AES192_ROUNDS 12
#define AES256_ROUNDS 14
#define AES_MAX_ROUNDS 14
#define AES_MAX_RK     ((AES_MAX_ROUNDS + 1) * 4)  /* 60 words */

typedef struct {
    uint32_t rk_enc[AES_MAX_RK];   /* encryption round keys */
    uint32_t rk_dec[AES_MAX_RK];   /* decryption round keys */
    int      rounds;
} aes_ctx_t;

/* ── API ───────────────────────────────────────────────────────────── */

void aes_key_schedule(aes_ctx_t *ctx, const uint8_t *key, int key_bits);
void aes_encrypt_block(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void aes_decrypt_block(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);

/* ── optimisation variants ─────────────────────────────────────────── */
void aes_ref_encrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void aes_ref_decrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void aes_ref_key_schedule(aes_ctx_t *ctx, const uint8_t *key, int key_bits);

void aes_ttable_encrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void aes_ttable_decrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void aes_ttable_key_schedule(aes_ctx_t *ctx, const uint8_t *key, int key_bits);

void aes_aesni_encrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void aes_aesni_decrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void aes_aesni_key_schedule(aes_ctx_t *ctx, const uint8_t *key, int key_bits);

void aes_arm_encrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void aes_arm_decrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);

/* ── S-boxes ───────────────────────────────────────────────────────── */
extern const uint8_t AES_SBOX[256];
extern const uint8_t AES_INV_SBOX[256];

#ifdef __cplusplus
}
#endif

#endif /* AES_H */
