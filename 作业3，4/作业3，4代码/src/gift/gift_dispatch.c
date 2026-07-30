/**
 * gift_dispatch.c — GIFT runtime dispatch
 */
#include "gift.h"
#include "cipher_api.h"
#include "cpu_features.h"
#include <stdlib.h>
#include <string.h>

int gift_cipher_init(cipher_ctx_t *ctx, const uint8_t *key, int key_bits)
{
    memset(ctx, 0, sizeof(*ctx));

    gift_ctx_t *ks = (gift_ctx_t*)calloc(1, sizeof(gift_ctx_t));
    if (!ks) return -1;

    ctx->key_schedule       = ks;
    ctx->key_schedule_size  = sizeof(gift_ctx_t);
    ctx->key_bits           = key_bits;

    if (key_bits == 64) {
        ctx->block_bytes = 8;
        gift64_key_schedule(ks, key);
        ctx->encrypt_block  = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*))gift64_encrypt;
        ctx->decrypt_block  = NULL;
        ctx->encrypt_blocks = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*,size_t))gift64_bitslice_encrypt;
    } else {
        ctx->block_bytes = 16;
        gift128_key_schedule(ks, key);
        ctx->encrypt_block  = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*))gift128_encrypt;
        ctx->decrypt_block  = NULL;
        ctx->encrypt_blocks = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*,size_t))gift128_bitslice_encrypt;
    }

    ctx->rounds = ks->rounds;
    return 0;
}
