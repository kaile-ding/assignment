/**
 * cipher_dispatch.c — Central dispatch for cipher_init / cipher_free
 *
 * This is a small shim; each cipher's own _dispatch.c handles the
 * per-cipher runtime selection.  This file just maps the algo string
 * to the right per-cipher init function.
 */
#include "cipher_api.h"
#include <stdlib.h>
#include <string.h>

/* Forward declarations — each cipher's dispatch provides these */
extern int sm4_cipher_init(cipher_ctx_t *ctx, const uint8_t *key, int key_bits);
extern int aes_cipher_init(cipher_ctx_t *ctx, const uint8_t *key, int key_bits);
extern int gift_cipher_init(cipher_ctx_t *ctx, const uint8_t *key, int key_bits);
extern int twine_cipher_init(cipher_ctx_t *ctx, const uint8_t *key, int key_bits);

int cipher_init(cipher_ctx_t *ctx, const char *algo,
                const uint8_t *key, int key_bits)
{
    memset(ctx, 0, sizeof(*ctx));

    if (strncmp(algo, "SM4", 3) == 0) {
        return sm4_cipher_init(ctx, key, 128);
    }
    if (strncmp(algo, "AES", 3) == 0) {
        return aes_cipher_init(ctx, key, key_bits);
    }
    if (strncmp(algo, "GIFT", 4) == 0) {
        int bits = (strstr(algo, "64") ? 64 : 128);
        return gift_cipher_init(ctx, key, bits);
    }
    if (strncmp(algo, "TWINE", 5) == 0) {
        int bits = (strstr(algo, "80") ? 80 : 128);
        return twine_cipher_init(ctx, key, bits);
    }

    return -1; /* unknown algorithm */
}

void cipher_free(cipher_ctx_t *ctx)
{
    if (ctx && ctx->key_schedule) {
        free(ctx->key_schedule);
        ctx->key_schedule = NULL;
    }
}

void cipher_encrypt_block(cipher_ctx_t *ctx, const uint8_t *in, uint8_t *out)
{
    ctx->encrypt_block(ctx, in, out);
}

void cipher_decrypt_block(cipher_ctx_t *ctx, const uint8_t *in, uint8_t *out)
{
    ctx->decrypt_block(ctx, in, out);
}

void cipher_encrypt_nblocks(cipher_ctx_t *ctx, const uint8_t *in,
                             uint8_t *out, size_t nblocks)
{
    if (ctx->encrypt_blocks) {
        ctx->encrypt_blocks(ctx, in, out, nblocks);
    } else {
        size_t bs = (size_t)ctx->block_bytes;
        for (size_t i = 0; i < nblocks; i++) {
            ctx->encrypt_block(ctx, in + i * bs, out + i * bs);
        }
    }
}
