/**
 * aes_arm.c — AES ARM64 crypto extension implementation
 *
 * Uses AESE/AESMC (encrypt) and AESD/AESIMC (decrypt) instructions
 * available on ARMv8.0+ with crypto extension.
 *
 * Compile with: -march=armv8-a+crypto
 */
#include "aes.h"
#include "common.h"

#if defined(__aarch64__) && defined(__ARM_FEATURE_CRYPTO)
#include <arm_neon.h>

void aes_arm_encrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    uint8x16_t state = vld1q_u8(in);
    const uint8x16_t *rk = (const uint8x16_t*)ctx->rk_enc;

    state = veorq_u8(state, rk[0]);
    int Nr = ctx->rounds;
    for (int i = 1; i < Nr; i++) {
        state = vaeseq_u8(state, rk[i]);
        state = vaesmcq_u8(state);
    }
    state = vaeseq_u8(state, rk[Nr]);

    vst1q_u8(out, state);
}

void aes_arm_decrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    uint8x16_t state = vld1q_u8(in);
    const uint8x16_t *rd = (const uint8x16_t*)ctx->rk_dec;

    state = veorq_u8(state, rd[0]);
    int Nr = ctx->rounds;
    for (int i = 1; i < Nr; i++) {
        state = vaesdq_u8(state, rd[i]);
        state = vaesimcq_u8(state);
    }
    state = vaesdq_u8(state, rd[Nr]);

    vst1q_u8(out, state);
}

#else
/* Stubs */
void aes_arm_encrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    (void)ctx; (void)in; (void)out;
}
void aes_arm_decrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    (void)ctx; (void)in; (void)out;
}
#endif /* __aarch64__ && __ARM_FEATURE_CRYPTO */
