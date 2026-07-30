/**
 * sm3_arm.c — SM3 compression with ARM64 NEON SIMD (4-way multi-block)
 *
 * Processes 4 independent message blocks in parallel using 128-bit NEON
 * registers.  Each uint32x4_t holds one state/message word across 4 blocks.
 *
 * ARMv8 NEON has 32 × 128-bit registers — more than enough for SM3 state.
 *
 * Compile: -march=armv8-a+simd
 */
#include "sm3.h"
#include "common.h"

#if defined(__aarch64__) && defined(__ARM_NEON)
#include <arm_neon.h>

CRYPTO_INLINE uint32x4_t neon_rotl32(uint32x4_t x, int n)
{
    return vorrq_u32(vshlq_n_u32(x, n), vshrq_n_u32(x, 32 - n));
}

CRYPTO_INLINE uint32x4_t neon_P0(uint32x4_t x)
{
    uint32x4_t t = veorq_u32(x, neon_rotl32(x, 9));
    return veorq_u32(t, neon_rotl32(x, 17));
}

CRYPTO_INLINE uint32x4_t neon_P1(uint32x4_t x)
{
    uint32x4_t t = veorq_u32(x, neon_rotl32(x, 15));
    return veorq_u32(t, neon_rotl32(x, 23));
}

CRYPTO_INLINE uint32x4_t neon_FF0(uint32x4_t x, uint32x4_t y, uint32x4_t z)
{
    return veorq_u32(veorq_u32(x, y), z);
}

CRYPTO_INLINE uint32x4_t neon_FF1(uint32x4_t x, uint32x4_t y, uint32x4_t z)
{
    /* (x & y) | (x & z) | (y & z) */
    uint32x4_t xy = vandq_u32(x, y);
    uint32x4_t xz = vandq_u32(x, z);
    uint32x4_t yz = vandq_u32(y, z);
    return vorrq_u32(vorrq_u32(xy, xz), yz);
}

CRYPTO_INLINE uint32x4_t neon_GG1(uint32x4_t x, uint32x4_t y, uint32x4_t z)
{
    /* (x & y) | (~x & z) */
    return vorrq_u32(vandq_u32(x, y), vbicq_u32(z, x));
}

void sm3_arm_compress_blocks(uint32_t state[8],
                              const uint8_t blocks[][SM3_BLOCK_SIZE],
                              size_t n)
{
    size_t n4 = n & ~3ULL;
    if (n4 == 0) return;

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

    for (size_t base = 0; base < n4; base += 4) {
        uint32x4_t A = vdupq_n_u32(state[0]);
        uint32x4_t B = vdupq_n_u32(state[1]);
        uint32x4_t C = vdupq_n_u32(state[2]);
        uint32x4_t D = vdupq_n_u32(state[3]);
        uint32x4_t E = vdupq_n_u32(state[4]);
        uint32x4_t F = vdupq_n_u32(state[5]);
        uint32x4_t G = vdupq_n_u32(state[6]);
        uint32x4_t H = vdupq_n_u32(state[7]);

        uint32x4_t W[68];
        for (int j = 0; j < 16; j++) {
            uint32_t w_lanes[4];
            for (int k = 0; k < 4; k++)
                w_lanes[k] = LOAD32_BE(blocks[base + k] + 4 * j);
            W[j] = vld1q_u32(w_lanes);
        }

        for (int j = 16; j < 68; j++) {
            uint32x4_t t = veorq_u32(W[j - 16], W[j - 9]);
            t = veorq_u32(t, neon_rotl32(W[j - 3], 15));
            W[j] = veorq_u32(
                veorq_u32(neon_P1(t), neon_rotl32(W[j - 13], 7)),
                W[j - 6]);
        }

        for (int j = 0; j < 64; j++) {
            uint32x4_t Wprime = veorq_u32(W[j], W[j + 4]);
            uint32x4_t Tj_vec = vdupq_n_u32(Tj[j]);
            uint32x4_t Tj_rot = neon_rotl32(Tj_vec, j % 32);

            uint32x4_t SS1 = neon_rotl32(
                vaddq_u32(vaddq_u32(neon_rotl32(A, 12), E), Tj_rot), 7);

            uint32x4_t SS2 = veorq_u32(SS1, neon_rotl32(A, 12));

            uint32x4_t TT1, TT2;
            if (j < 16) {
                TT1 = vaddq_u32(vaddq_u32(neon_FF0(A, B, C), D),
                                vaddq_u32(SS2, Wprime));
                TT2 = vaddq_u32(vaddq_u32(neon_FF0(E, F, G), H),
                                vaddq_u32(SS1, W[j]));
            } else {
                TT1 = vaddq_u32(vaddq_u32(neon_FF1(A, B, C), D),
                                vaddq_u32(SS2, Wprime));
                TT2 = vaddq_u32(vaddq_u32(neon_GG1(E, F, G), H),
                                vaddq_u32(SS1, W[j]));
            }

            D = C;
            C = neon_rotl32(B, 9);
            B = A;
            A = TT1;
            H = G;
            G = neon_rotl32(F, 19);
            F = E;
            E = neon_P0(TT2);
        }

        uint32_t res[8][4];
        vst1q_u32(res[0], veorq_u32(A, vdupq_n_u32(state[0])));
        vst1q_u32(res[1], veorq_u32(B, vdupq_n_u32(state[1])));
        vst1q_u32(res[2], veorq_u32(C, vdupq_n_u32(state[2])));
        vst1q_u32(res[3], veorq_u32(D, vdupq_n_u32(state[3])));
        vst1q_u32(res[4], veorq_u32(E, vdupq_n_u32(state[4])));
        vst1q_u32(res[5], veorq_u32(F, vdupq_n_u32(state[5])));
        vst1q_u32(res[6], veorq_u32(G, vdupq_n_u32(state[6])));
        vst1q_u32(res[7], veorq_u32(H, vdupq_n_u32(state[7])));

        for (int i = 0; i < 8; i++)
            state[i] = res[i][0];
    }
}

#else
void sm3_arm_compress_blocks(uint32_t state[8],
                              const uint8_t blocks[][SM3_BLOCK_SIZE],
                              size_t n)
{
    (void)state; (void)blocks; (void)n;
}
#endif
