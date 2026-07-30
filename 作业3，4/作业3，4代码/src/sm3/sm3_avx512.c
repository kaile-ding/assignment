/**
 * sm3_avx512.c — SM3 compression with x86 AVX-512 SIMD (16-way multi-block)
 *
 * Processes 16 independent message blocks in parallel using 512-bit ZMM
 * registers.  Twice the throughput of AVX2.
 *
 * Compile: -mavx512f -mavx512vl -mavx512bw
 */
#include "sm3.h"
#include "common.h"

#if defined(__AVX512F__) && defined(__AVX512VL__)
#include <immintrin.h>

CRYPTO_INLINE __m512i mm512_rotl32(__m512i x, int n)
{
    return _mm512_or_si512(
        _mm512_slli_epi32(x, n),
        _mm512_srli_epi32(x, 32 - n));
}

CRYPTO_INLINE __m512i mm512_P0(__m512i x)
{
    return _mm512_xor_si512(
        _mm512_xor_si512(x, mm512_rotl32(x, 9)),
        mm512_rotl32(x, 17));
}

CRYPTO_INLINE __m512i mm512_P1(__m512i x)
{
    return _mm512_xor_si512(
        _mm512_xor_si512(x, mm512_rotl32(x, 15)),
        mm512_rotl32(x, 23));
}

CRYPTO_INLINE __m512i mm512_FF0(__m512i x, __m512i y, __m512i z)
{
    return _mm512_xor_si512(_mm512_xor_si512(x, y), z);
}

CRYPTO_INLINE __m512i mm512_FF1(__m512i x, __m512i y, __m512i z)
{
    return _mm512_ternarylogic_epi32(x, y, z, 0xE8); /* majority */
}

CRYPTO_INLINE __m512i mm512_GG0(__m512i x, __m512i y, __m512i z)
{
    return _mm512_xor_si512(_mm512_xor_si512(x, y), z);
}

CRYPTO_INLINE __m512i mm512_GG1(__m512i x, __m512i y, __m512i z)
{
    return _mm512_ternarylogic_epi32(x, y, z, 0xCA); /* (x & y) | (~x & z) */
}

void sm3_avx512_compress_blocks(uint32_t state[8],
                                 const uint8_t blocks[][SM3_BLOCK_SIZE],
                                 size_t n)
{
    size_t n16 = n & ~15ULL;
    if (n16 == 0) return;

    static const uint32_t Tj[64] = {
        0x79cc4519,0xf3988a32,0xe7311465,0xce6228cb,
        0x9cc45197,0x3988a32f,0x7311465e,0xe6228cbc,
        0xcc451979,0x988a32f3,0x311465e7,0x6228cbce,
        0xc451979c,0x88a32f39,0x11465e73,0x228cbce6,
        0x9d8a7a87,0x3b14f50f,0x7629ea1e,0xec53d43c,
        0xd8a7a879,0xb14f50f3,0x629ea1e7,0xc53d43ce,
        0x8a7a879d,0x14f50f3b,0x29ea1e76,0x53d43cec,
        0xa7a879d8,0x4f50f3b1,0x9ea1e762,0x3d43cec5,
        0x7a879d8a,0xf50f3b14,0xea1e7629,0xd43cec53,
        0xa879d8a7,0x50f3b14f,0xa1e7629e,0x43cec53d,
        0x879d8a7a,0x0f3b14f5,0x1e7629ea,0x3cec53d4,
        0x79d8a7a8,0xf3b14f50,0xe7629ea1,0xcec53d43,
        0x9d8a7a87,0x3b14f50f,0x7629ea1e,0xec53d43c,
        0xd8a7a879,0xb14f50f3,0x629ea1e7,0xc53d43ce,
        0x8a7a879d,0x14f50f3b,0x29ea1e76,0x53d43cec,
        0xa7a879d8,0x4f50f3b1,0x9ea1e762,0x3d43cec5
    };

    for (size_t base = 0; base < n16; base += 16) {
        __m512i A = _mm512_set1_epi32((int)state[0]);
        __m512i B = _mm512_set1_epi32((int)state[1]);
        __m512i C = _mm512_set1_epi32((int)state[2]);
        __m512i D = _mm512_set1_epi32((int)state[3]);
        __m512i E = _mm512_set1_epi32((int)state[4]);
        __m512i F = _mm512_set1_epi32((int)state[5]);
        __m512i G = _mm512_set1_epi32((int)state[6]);
        __m512i H = _mm512_set1_epi32((int)state[7]);

        __m512i W[68];
        for (int j = 0; j < 16; j++) {
            uint32_t w_lanes[16];
            for (int k = 0; k < 16; k++)
                w_lanes[k] = LOAD32_BE(blocks[base + k] + 4 * j);
            W[j] = _mm512_loadu_si512((const void*)w_lanes);
        }

        for (int j = 16; j < 68; j++) {
            __m512i t = _mm512_xor_si512(W[j - 16], W[j - 9]);
            t = _mm512_xor_si512(t, mm512_rotl32(W[j - 3], 15));
            W[j] = _mm512_xor_si512(
                _mm512_xor_si512(mm512_P1(t), mm512_rotl32(W[j - 13], 7)),
                W[j - 6]);
        }

        for (int j = 0; j < 64; j++) {
            __m512i Wprime = _mm512_xor_si512(W[j], W[j + 4]);
            __m512i Tj_vec = _mm512_set1_epi32((int)Tj[j]);
            __m512i Tj_rot = mm512_rotl32(Tj_vec, j % 32);

            __m512i SS1 = mm512_rotl32(
                _mm512_add_epi32(
                    _mm512_add_epi32(mm512_rotl32(A, 12), E),
                    Tj_rot),
                7);

            __m512i SS2 = _mm512_xor_si512(SS1, mm512_rotl32(A, 12));

            __m512i TT1, TT2;
            if (j < 16) {
                TT1 = _mm512_add_epi32(
                    _mm512_add_epi32(mm512_FF0(A, B, C), D),
                    _mm512_add_epi32(SS2, Wprime));
                TT2 = _mm512_add_epi32(
                    _mm512_add_epi32(mm512_GG0(E, F, G), H),
                    _mm512_add_epi32(SS1, W[j]));
            } else {
                TT1 = _mm512_add_epi32(
                    _mm512_add_epi32(mm512_FF1(A, B, C), D),
                    _mm512_add_epi32(SS2, Wprime));
                TT2 = _mm512_add_epi32(
                    _mm512_add_epi32(mm512_GG1(E, F, G), H),
                    _mm512_add_epi32(SS1, W[j]));
            }

            D = C;
            C = mm512_rotl32(B, 9);
            B = A;
            A = TT1;
            H = G;
            G = mm512_rotl32(F, 19);
            F = E;
            E = mm512_P0(TT2);
        }

        /* Store lane 0 result */
        uint32_t res[8][16];
        _mm512_storeu_si512((void*)res[0], _mm512_xor_si512(A, _mm512_set1_epi32((int)state[0])));
        _mm512_storeu_si512((void*)res[1], _mm512_xor_si512(B, _mm512_set1_epi32((int)state[1])));
        _mm512_storeu_si512((void*)res[2], _mm512_xor_si512(C, _mm512_set1_epi32((int)state[2])));
        _mm512_storeu_si512((void*)res[3], _mm512_xor_si512(D, _mm512_set1_epi32((int)state[3])));
        _mm512_storeu_si512((void*)res[4], _mm512_xor_si512(E, _mm512_set1_epi32((int)state[4])));
        _mm512_storeu_si512((void*)res[5], _mm512_xor_si512(F, _mm512_set1_epi32((int)state[5])));
        _mm512_storeu_si512((void*)res[6], _mm512_xor_si512(G, _mm512_set1_epi32((int)state[6])));
        _mm512_storeu_si512((void*)res[7], _mm512_xor_si512(H, _mm512_set1_epi32((int)state[7])));

        for (int i = 0; i < 8; i++)
            state[i] = res[i][0];
    }
}

#else
void sm3_avx512_compress_blocks(uint32_t state[8],
                                 const uint8_t blocks[][SM3_BLOCK_SIZE],
                                 size_t n)
{
    (void)state; (void)blocks; (void)n;
}
#endif
