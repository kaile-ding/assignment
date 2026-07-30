/**
 * twine_dispatch.c — TWINE runtime dispatch
 */
#include "twine.h"
#include "cipher_api.h"
#include "cpu_features.h"
#include <stdlib.h>
#include <string.h>

int twine_cipher_init(cipher_ctx_t *ctx, const uint8_t *key, int key_bits)
{
    memset(ctx, 0, sizeof(*ctx));

    if (key_bits != 80 && key_bits != 128)
        return -1;

    twine_ctx_t *ks = (twine_ctx_t*)calloc(1, sizeof(twine_ctx_t));
    if (!ks) return -1;

    ctx->key_schedule       = ks;
    ctx->key_schedule_size  = sizeof(twine_ctx_t);
    ctx->key_bits           = key_bits;
    ctx->block_bytes        = 8;
    ctx->rounds             = TWINE_ROUNDS;

    if (key_bits == 80)
        twine80_key_schedule(ks, key);
    else
        twine128_key_schedule(ks, key);

    ctx->encrypt_block  = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*))twine_encrypt;
    ctx->decrypt_block  = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*))twine_decrypt;
    ctx->encrypt_blocks = (void(*)(cipher_ctx_t*,const uint8_t*,uint8_t*,size_t))twine_bitslice_encrypt;

    return 0;
}
