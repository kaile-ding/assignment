/**
 * aes_dispatch.c — AES runtime dispatch
 */
#include "aes.h"
#include "cipher_api.h"
#include "cpu_features.h"
#include <stdlib.h>
#include <string.h>

int aes_cipher_init(cipher_ctx_t *ctx, const uint8_t *key, int key_bits)
{
    memset(ctx, 0, sizeof(*ctx));

    if (key_bits != 128 && key_bits != 192 && key_bits != 256)
        return -1;

    aes_ctx_t *ks = (aes_ctx_t*)calloc(1, sizeof(aes_ctx_t));
    if (!ks) return -1;

    ctx->key_schedule      = ks;
    ctx->key_schedule_size = sizeof(aes_ctx_t);
    ctx->key_bits          = key_bits;
    ctx->block_bytes       = 16;
    ctx->rounds            = key_bits / 32 + 6;

    uint64_t features = cpu_features_detect();

#if defined(__ARM_FEATURE_CRYPTO)
    if (features & CPU_FEAT_ARM_AES) {
        aes_ref_key_schedule(ks, key, key_bits);
        ctx->encrypt_block = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*))aes_arm_encrypt;
        ctx->decrypt_block = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*))aes_arm_decrypt;
        ctx->encrypt_blocks = NULL;
        return 0;
    }
#endif

#if defined(__AES__)
    if (features & CPU_FEAT_X86_AESNI) {
        aes_aesni_key_schedule(ks, key, key_bits);
        ctx->encrypt_block = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*))aes_aesni_encrypt;
        ctx->decrypt_block = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*))aes_aesni_decrypt;
        ctx->encrypt_blocks = NULL;
        return 0;
    }
#endif

    /* Default: T-table */
    aes_ttable_key_schedule(ks, key, key_bits);
    ctx->encrypt_block = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*))aes_ttable_encrypt;
    ctx->decrypt_block = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*))aes_ttable_decrypt;
    ctx->encrypt_blocks = NULL;
    return 0;
}
