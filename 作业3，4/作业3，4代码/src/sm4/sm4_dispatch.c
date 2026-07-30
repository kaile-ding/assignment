/**
 * sm4_dispatch.c — SM4 runtime dispatch
 *
 * Selects the fastest available SM4 implementation at runtime based on
 * detected CPU features.
 */
#include "sm4.h"
#include "cipher_api.h"
#include "cpu_features.h"
#include <stdlib.h>
#include <string.h>

int sm4_cipher_init(cipher_ctx_t *ctx, const uint8_t *key, int key_bits)
{
    (void)key_bits;  /* SM4 is always 128-bit key */
    memset(ctx, 0, sizeof(*ctx));

    sm4_ctx_t *ks = (sm4_ctx_t*)calloc(1, sizeof(sm4_ctx_t));
    if (!ks) return -1;

    ctx->key_schedule     = ks;
    ctx->key_schedule_size = sizeof(sm4_ctx_t);
    ctx->key_bits         = 128;
    ctx->block_bytes      = 16;
    ctx->rounds           = 32;

    uint64_t features = cpu_features_detect();

    /* Prefer hardware-accelerated implementations */
#if defined(__ARM_FEATURE_SM4)
    if (features & CPU_FEAT_ARM_SM4) {
        sm4_ref_key_schedule(ks, key);  /* key schedule is same for all */
        ctx->encrypt_block = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*))sm4_arm_encrypt;
        ctx->decrypt_block = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*))sm4_arm_encrypt; /* same round func */
        ctx->encrypt_blocks = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*,size_t))sm4_arm_encrypt_blocks;
        return 0;
    }
#endif

#if defined(__AVX2__)
    if (features & CPU_FEAT_X86_AVX2) {
        sm4_ref_key_schedule(ks, key);
        ctx->encrypt_block = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*))sm4_ttable_encrypt;
        ctx->decrypt_block = NULL; /* t-table decrypt not implemented, use ref */
        ctx->encrypt_blocks = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*,size_t))sm4_shuffle_encrypt_blocks;
        return 0;
    }
#endif

    /* Default: T-table (always compiled, fast portable) */
    sm4_ttable_key_schedule(ks, key);
    ctx->encrypt_block = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*))sm4_ttable_encrypt;
    ctx->decrypt_block = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*))sm4_decrypt_block;
    ctx->encrypt_blocks = NULL;
    return 0;
}
