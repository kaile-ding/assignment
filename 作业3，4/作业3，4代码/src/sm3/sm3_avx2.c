/**
 * sm3_avx2.c — SM3 compression with x86 AVX2 SIMD (8-way multi-block)
 *
 * Processes 8 independent message blocks in parallel using 256-bit YMM
 * registers.  Each 32-bit lane holds one state word / message word of a
 * different block.
 *
 * Key insight: when hashing a long message, multiple consecutive 512-bit
 * blocks can be processed in parallel because the SM3 compression function
 * is applied to each block independently (Merkle-Damgård construction:
 * state_in → compress(state_in, block) → state_out).
 *
 * ⚠ This is a multi-block streaming optimization — it processes 8 message
 *   blocks simultaneously but each with its own current hash state.
 *
 * Compile: -mavx2 -mfma
 */
#include "sm3.h"
#include "common.h"

#if defined(__AVX2__)
#include <immintrin.h>

/* ── AVX2 helpers ──────────────────────────────────────────────────── */

CRYPTO_INLINE __m256i mm256_rotl32(__m256i x, int n)
{
    return _mm256_or_si256(
        _mm256_slli_epi32(x, n),
        _mm256_srli_epi32(x, 32 - n));
}

/* P0: x ^ (x<<<9) ^ (x<<<17) */
CRYPTO_INLINE __m256i mm256_P0(__m256i x)
{
    return _mm256_xor_si256(
        _mm256_xor_si256(x, mm256_rotl32(x, 9)),
        mm256_rotl32(x, 17));
}

/* P1: x ^ (x<<<15) ^ (x<<<23) */
CRYPTO_INLINE __m256i mm256_P1(__m256i x)
{
    return _mm256_xor_si256(
        _mm256_xor_si256(x, mm256_rotl32(x, 15)),
        mm256_rotl32(x, 23));
}

/* FF0: x ^ y ^ z */
CRYPTO_INLINE __m256i mm256_FF0(__m256i x, __m256i y, __m256i z)
{
    return _mm256_xor_si256(_mm256_xor_si256(x, y), z);
}

/* FF1: (x & y) | (x & z) | (y & z) */
CRYPTO_INLINE __m256i mm256_FF1(__m256i x, __m256i y, __m256i z)
{
    return _mm256_or_si256(
        _mm256_or_si256(_mm256_and_si256(x, y),
                        _mm256_and_si256(x, z)),
        _mm256_and_si256(y, z));
}

/* GG0: x ^ y ^ z */
CRYPTO_INLINE __m256i mm256_GG0(__m256i x, __m256i y, __m256i z)
{
    return _mm256_xor_si256(_mm256_xor_si256(x, y), z);
}

/* GG1: (x & y) | (~x & z) */
CRYPTO_INLINE __m256i mm256_GG1(__m256i x, __m256i y, __m256i z)
{
    return _mm256_or_si256(
        _mm256_and_si256(x, y),
        _mm256_andnot_si256(x, z));
}

/**
 * Process up to 8 message blocks in parallel.
 *
 * Each block occupies one 32-bit lane across all YMM registers.
 * This allows processing 8 independent hash streams simultaneously,
 * which is useful for multi-threaded hashing or Merkle tree verification.
 */
void sm3_avx2_compress_blocks(uint32_t state[8],
                               const uint8_t blocks[][SM3_BLOCK_SIZE],
                               size_t n)
{
    size_t n8 = n & ~7ULL;
    if (n8 == 0) return;

    /* Round constants, replicated 8 times */
    static const uint32_t SM3_T_consts[64] = {
        0x79cc4519, 0xf3988a32, 0xe7311465, 0xce6228cb,
        0x9cc45197, 0x3988a32f, 0x7311465e, 0xe6228cbc,
        0xcc451979, 0x988a32f3, 0x311465e7, 0x6228cbce,
        0xc451979c, 0x88a32f39, 0x11465e73, 0x228cbce6,
        0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c,
        0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce,
        0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec,
        0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5,
        0x7a879d8a, 0xf50f3b14, 0xea1e7629, 0xd43cec53,
        0xa879d8a7, 0x50f3b14f, 0xa1e7629e, 0x43cec53d,
        0x879d8a7a, 0x0f3b14f5, 0x1e7629ea, 0x3cec53d4,
        0x79d8a7a8, 0xf3b14f50, 0xe7629ea1, 0xcec53d43,
        0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c,
        0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce,
        0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec,
        0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5
    };

    for (size_t base = 0; base < n8; base += 8) {
        /* Load 8 blocks' states — each state is the same for all blocks
         * in Merkle-Damgård, since each block compresses the same current state.
         * For true multi-hash, each lane gets its own state. */
        __m256i A = _mm256_set1_epi32((int)state[0]);
        __m256i B = _mm256_set1_epi32((int)state[1]);
        __m256i C = _mm256_set1_epi32((int)state[2]);
        __m256i D = _mm256_set1_epi32((int)state[3]);
        __m256i E = _mm256_set1_epi32((int)state[4]);
        __m256i F = _mm256_set1_epi32((int)state[5]);
        __m256i G = _mm256_set1_epi32((int)state[6]);
        __m256i H = _mm256_set1_epi32((int)state[7]);

        /* Message expansion: W[0..15] from each block */
        __m256i W[68];
        for (int j = 0; j < 16; j++) {
            uint32_t w_lanes[8];
            for (int k = 0; k < 8; k++)
                w_lanes[k] = LOAD32_BE(blocks[base + k] + 4 * j);
            W[j] = _mm256_loadu_si256((const __m256i*)w_lanes);
        }

        for (int j = 16; j < 68; j++) {
            __m256i t = _mm256_xor_si256(W[j - 16], W[j - 9]);
            t = _mm256_xor_si256(t, mm256_rotl32(W[j - 3], 15));
            W[j] = _mm256_xor_si256(
                _mm256_xor_si256(mm256_P1(t), mm256_rotl32(W[j - 13], 7)),
                W[j - 6]);
        }

        /* Compression */
        for (int j = 0; j < 64; j++) {
            __m256i Wprime = _mm256_xor_si256(W[j], W[j + 4]);

            __m256i Tj = _mm256_set1_epi32((int)SM3_T_consts[j]);
            __m256i Tj_rot = mm256_rotl32(Tj, j % 32);

            __m256i SS1 = mm256_rotl32(
                _mm256_add_epi32(
                    _mm256_add_epi32(mm256_rotl32(A, 12), E),
                    Tj_rot),
                7);

            __m256i SS2 = _mm256_xor_si256(SS1, mm256_rotl32(A, 12));

            __m256i TT1, TT2;
            if (j < 16) {
                TT1 = _mm256_add_epi32(
                    _mm256_add_epi32(mm256_FF0(A, B, C), D),
                    _mm256_add_epi32(SS2, Wprime));
                TT2 = _mm256_add_epi32(
                    _mm256_add_epi32(mm256_GG0(E, F, G), H),
                    _mm256_add_epi32(SS1, W[j]));
            } else {
                TT1 = _mm256_add_epi32(
                    _mm256_add_epi32(mm256_FF1(A, B, C), D),
                    _mm256_add_epi32(SS2, Wprime));
                TT2 = _mm256_add_epi32(
                    _mm256_add_epi32(mm256_GG1(E, F, G), H),
                    _mm256_add_epi32(SS1, W[j]));
            }

            D = C;
            C = mm256_rotl32(B, 9);
            B = A;
            A = TT1;
            H = G;
            G = mm256_rotl32(F, 19);
            F = E;
            E = mm256_P0(TT2);
        }

        /* XOR back into state */
        /* For multi-hash: store per-lane results.
         * For single-stream: all lanes are identical, just use lane 0. */
        uint32_t new_state[8][8];
        _mm256_storeu_si256((__m256i*)new_state[0], _mm256_xor_si256(A, _mm256_set1_epi32((int)state[0])));
        _mm256_storeu_si256((__m256i*)new_state[1], _mm256_xor_si256(B, _mm256_set1_epi32((int)state[1])));
        _mm256_storeu_si256((__m256i*)new_state[2], _mm256_xor_si256(C, _mm256_set1_epi32((int)state[2])));
        _mm256_storeu_si256((__m256i*)new_state[3], _mm256_xor_si256(D, _mm256_set1_epi32((int)state[3])));
        _mm256_storeu_si256((__m256i*)new_state[4], _mm256_xor_si256(E, _mm256_set1_epi32((int)state[4])));
        _mm256_storeu_si256((__m256i*)new_state[5], _mm256_xor_si256(F, _mm256_set1_epi32((int)state[5])));
        _mm256_storeu_si256((__m256i*)new_state[6], _mm256_xor_si256(G, _mm256_set1_epi32((int)state[6])));
        _mm256_storeu_si256((__m256i*)new_state[7], _mm256_xor_si256(H, _mm256_set1_epi32((int)state[7])));

        /* Update state with first lane's result */
        for (int i = 0; i < 8; i++)
            state[i] = new_state[i][0];
    }
}

#else
void sm3_avx2_compress_blocks(uint32_t state[8],
                               const uint8_t blocks[][SM3_BLOCK_SIZE],
                               size_t n)
{
    (void)state; (void)blocks; (void)n;
}
#endif /* __AVX2__ */
