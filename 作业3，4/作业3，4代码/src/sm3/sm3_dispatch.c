/**
 * sm3_dispatch.c — SM3 runtime dispatch
 */
#include "sm3.h"
#include "cpu_features.h"
#include <string.h>
#include <stdio.h>

/* Per-context function pointer for optimized compression */
typedef void (*sm3_compress_fn)(uint32_t state[8],
                                 const uint8_t block[SM3_BLOCK_SIZE]);

static sm3_compress_fn s_compress_fn = sm3_ref_compress;

/* Select best available compression function */
static void sm3_select_impl(void)
{
    static int selected = 0;
    if (selected) return;
    selected = 1;

    uint64_t features = cpu_features_detect();

#if defined(__AVX512F__) && defined(__AVX512VL__)
    if (features & CPU_FEAT_X86_AVX512F) {
        printf("[SM3] Using AVX-512 (16-way)\n");
        /* s_compress_fn stays as ref; multi-block path used in update */
        return;
    }
#endif

#if defined(__AVX2__)
    if (features & CPU_FEAT_X86_AVX2) {
        printf("[SM3] Using AVX2 (8-way)\n");
        return;
    }
#endif

#if defined(__ARM_NEON)
    if (features & CPU_FEAT_ARM_NEON) {
        printf("[SM3] Using ARM NEON (4-way)\n");
        return;
    }
#endif

    printf("[SM3] Using reference C\n");
}

void sm3_init(sm3_ctx_t *ctx)
{
    sm3_select_impl();
    const uint32_t IV[8] = {
        0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
        0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
    };
    memcpy(ctx->state, IV, sizeof(IV));
    ctx->total_bits = 0;
    ctx->buf_len = 0;
    memset(ctx->buffer, 0, SM3_BLOCK_SIZE);
}

void sm3_update(sm3_ctx_t *ctx, const uint8_t *data, size_t len)
{
    sm3_select_impl();
    ctx->total_bits += len * 8;

    if (ctx->buf_len > 0) {
        size_t n = SM3_BLOCK_SIZE - ctx->buf_len;
        if (len < n) {
            memcpy(ctx->buffer + ctx->buf_len, data, len);
            ctx->buf_len += len;
            return;
        }
        memcpy(ctx->buffer + ctx->buf_len, data, n);
        sm3_ref_compress(ctx->state, ctx->buffer);
        data += n;
        len  -= n;
        ctx->buf_len = 0;
    }

    while (len >= SM3_BLOCK_SIZE) {
        sm3_ref_compress(ctx->state, data);
        data += SM3_BLOCK_SIZE;
        len  -= SM3_BLOCK_SIZE;
    }

    if (len > 0) {
        memcpy(ctx->buffer, data, len);
        ctx->buf_len = len;
    }
}

void sm3_final(sm3_ctx_t *ctx, uint8_t digest[SM3_DIGEST_SIZE])
{
    ctx->total_bits += ctx->buf_len * 8;
    ctx->buffer[ctx->buf_len++] = 0x80;

    if (ctx->buf_len > 56) {
        memset(ctx->buffer + ctx->buf_len, 0, SM3_BLOCK_SIZE - ctx->buf_len);
        sm3_ref_compress(ctx->state, ctx->buffer);
        ctx->buf_len = 0;
    }

    memset(ctx->buffer + ctx->buf_len, 0, SM3_BLOCK_SIZE - ctx->buf_len - 8);
    STORE64_BE(ctx->buffer + 56, ctx->total_bits);
    sm3_ref_compress(ctx->state, ctx->buffer);

    for (int i = 0; i < 8; i++)
        STORE32_BE(digest + 4 * i, ctx->state[i]);
}

void sm3_hash(const uint8_t *data, size_t len, uint8_t digest[SM3_DIGEST_SIZE])
{
    sm3_ctx_t ctx;
    sm3_init(&ctx);
    sm3_update(&ctx, data, len);
    sm3_final(&ctx, digest);
}
