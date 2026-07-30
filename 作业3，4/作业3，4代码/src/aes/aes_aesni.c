/**
 * aes_aesni.c — AES implementation using x86 AES-NI intrinsics
 *
 * Uses _mm_aesenc_si128 / _mm_aesdec_si128 for single-round AES operations
 * and _mm_aeskeygenassist_si128 for accelerated key expansion.
 *
 * Compile with: -maes -mpclmul
 */
#include "aes.h"
#include "common.h"

#if defined(__AES__) || defined(_MSC_VER)
#include <wmmintrin.h>
#include <emmintrin.h>

/* ── key schedule using AES-NI ──────────────────────────────────────── */
void aes_aesni_key_schedule(aes_ctx_t *ctx, const uint8_t *key, int key_bits)
{
    int Nk = key_bits / 32;
    int Nr = Nk + 6;
    ctx->rounds = Nr;

    __m128i *rk = (__m128i*)ctx->rk_enc;
    __m128i temp;

    /* First Nk words directly from key */
    if (Nk == 4) {
        /* AES-128 */
        rk[0] = _mm_loadu_si128((const __m128i*)key);
        for (int i = 1; i <= Nr; i++) {
            temp = _mm_aeskeygenassist_si128(rk[i - 1], (i - 1));
            temp = _mm_shuffle_epi32(temp, _MM_SHUFFLE(3, 3, 3, 3));
            rk[i] = _mm_xor_si128(rk[i - 1], _mm_slli_si128(rk[i - 1], 4));
            rk[i] = _mm_xor_si128(rk[i], _mm_slli_si128(rk[i], 4));
            rk[i] = _mm_xor_si128(rk[i], _mm_slli_si128(rk[i], 4));
            rk[i] = _mm_xor_si128(rk[i], temp);
        }
    } else if (Nk == 6) {
        /* AES-192 */
        __m128i k0 = _mm_loadu_si128((const __m128i*)(key));
        __m128i k1 = _mm_loadu_si128((const __m128i*)(key + 8));
        rk[0] = k0;
        /* Store k1 as 2nd round key (partial) */
        for (int i = 1; i <= Nr; i++) {
            temp = _mm_aeskeygenassist_si128(k1, (i - 1) * 6 / 4);
            temp = _mm_shuffle_epi32(temp, _MM_SHUFFLE(3, 3, 3, 3));
            __m128i t = _mm_xor_si128(k0, _mm_slli_si128(k0, 4));
            t = _mm_xor_si128(t, _mm_slli_si128(t, 4));
            t = _mm_xor_si128(t, _mm_slli_si128(t, 4));
            t = _mm_xor_si128(t, temp);
            k0 = k1;
            k1 = t;
            rk[i] = k0;
        }
    } else {
        /* AES-256 */
        rk[0] = _mm_loadu_si128((const __m128i*)(key));
        rk[1] = _mm_loadu_si128((const __m128i*)(key + 16));
        for (int i = 2; i <= Nr + 1; i++) {
            temp = _mm_aeskeygenassist_si128(rk[i - 1], (i - 2) / 2 * 8);
            temp = _mm_shuffle_epi32(temp, _MM_SHUFFLE(3, 3, 3, 3));
            __m128i t = _mm_xor_si128(rk[i - 2], _mm_slli_si128(rk[i - 2], 4));
            t = _mm_xor_si128(t, _mm_slli_si128(t, 4));
            t = _mm_xor_si128(t, _mm_slli_si128(t, 4));
            t = _mm_xor_si128(t, temp);
            if (i % 2 == 0) {
                rk[i] = t;
            } else {
                /* Extra SubWord for AES-256 */
                temp = _mm_aeskeygenassist_si128(t, 0);
                temp = _mm_shuffle_epi32(temp, _MM_SHUFFLE(3, 3, 3, 3));
                __m128i u = _mm_xor_si128(rk[i - 2], _mm_slli_si128(rk[i - 2], 4));
                u = _mm_xor_si128(u, _mm_slli_si128(u, 4));
                u = _mm_xor_si128(u, _mm_slli_si128(u, 4));
                u = _mm_xor_si128(u, temp);
                rk[i] = u;
            }
        }
    }

    /* Build decryption round keys using AESIMC */
    __m128i *rd = (__m128i*)ctx->rk_dec;
    rd[0]  = rk[Nr];
    rd[Nr] = rk[0];
    for (int i = 1; i < Nr; i++) {
        rd[i] = _mm_aesimc_si128(rk[Nr - i]);
    }
}

/* ── AES-NI encrypt ────────────────────────────────────────────────── */
void aes_aesni_encrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    __m128i state = _mm_loadu_si128((const __m128i*)in);
    const __m128i *rk = (const __m128i*)ctx->rk_enc;

    state = _mm_xor_si128(state, rk[0]);
    int Nr = ctx->rounds;
    for (int i = 1; i < Nr; i++)
        state = _mm_aesenc_si128(state, rk[i]);
    state = _mm_aesenclast_si128(state, rk[Nr]);

    _mm_storeu_si128((__m128i*)out, state);
}

/* ── AES-NI decrypt ────────────────────────────────────────────────── */
void aes_aesni_decrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    __m128i state = _mm_loadu_si128((const __m128i*)in);
    const __m128i *rd = (const __m128i*)ctx->rk_dec;

    state = _mm_xor_si128(state, rd[0]);
    int Nr = ctx->rounds;
    for (int i = 1; i < Nr; i++)
        state = _mm_aesdec_si128(state, rd[i]);
    state = _mm_aesdeclast_si128(state, rd[Nr]);

    _mm_storeu_si128((__m128i*)out, state);
}

#else
/* Stubs */
void aes_aesni_encrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    (void)ctx; (void)in; (void)out;
}
void aes_aesni_decrypt(const aes_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    (void)ctx; (void)in; (void)out;
}
void aes_aesni_key_schedule(aes_ctx_t *ctx, const uint8_t *key, int key_bits)
{
    (void)ctx; (void)key; (void)key_bits;
}
#endif /* __AES__ */
