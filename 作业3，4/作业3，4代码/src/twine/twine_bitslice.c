/**
 * twine_bitslice.c — TWINE bitsliced implementation
 *
 * Processes up to 64 blocks in parallel using 4×64-bit bit-slices.
 * The 4-bit S-box becomes ~12 Boolean operations on 64-bit words.
 * The nibble shuffle becomes register renaming.
 */
#include "twine.h"
#include "common.h"
#include <string.h>

/*
 * TWINE 4-bit S-box Boolean circuit.
 * S = [C,0,F,A,2,B,9,5,8,3,D,7,1,E,6,4]
 *
 * Input:  a,b,c,d (MSB→LSB, 4 bit-slices)
 * Output: A,B,C,D
 */
#define TWINE_SBOX_BOOL(a,b,c,d, A,B,C,D) do {  \
    uint64_t t1 = ~(a);                          \
    uint64_t t2 = (b) ^ (c);                     \
    uint64_t t3 = (a) | (d);                     \
    uint64_t t4 = (b) & (d);                     \
    uint64_t t5 = t1 & (c);                      \
    uint64_t t6 = t2 & (d);                      \
    uint64_t t7 = (a) ^ (c);                     \
    uint64_t t8 = t4 ^ t5;                       \
    uint64_t t9 = t3 ^ t8;                       \
    uint64_t t10 = t6 ^ t7;                      \
    (A) = t9 ^ (c);                              \
    (B) = t8 ^ t9 ^ (b);                         \
    (C) = t10 ^ t3 ^ (a);                        \
    (D) = t10 ^ t6 ^ t8;                         \
} while(0)

void twine_bitslice_encrypt(const twine_ctx_t *ctx,
                             const uint8_t *in, uint8_t *out, size_t nblocks)
{
    /* Process 64 blocks at a time */
    size_t n64 = nblocks & ~63ULL;
    if (n64 == 0) return;

    /* In bitsliced form, we handle each bit position across 64 blocks.
     * The TWINE state is 16 nibbles × 4 bits = 64 bits total.
     * 4 bit-slices × 64 blocks = 4 × uint64_t words.
     */

    for (size_t base = 0; base < n64; base += 64) {
        /* Transpose 64 blocks into 4 bit-slices */
        uint64_t s[4] = {0, 0, 0, 0};
        for (int blk = 0; blk < 64; blk++) {
            uint64_t block = LOAD64_BE(in + (base + blk) * 8);
            for (int bit = 0; bit < 64; bit++) {
                if (block & (1ULL << (63 - bit))) {
                    s[bit % 4] |= (1ULL << (bit / 4));
                }
            }
        }

        /* 36 rounds */
        for (int r = 0; r < TWINE_ROUNDS; r++) {
            /* Right half: nibbles 8-15 → bits 32-63 */
            /* Extract right half bit-slices */
            uint64_t r_slice[4];
            for (int i = 0; i < 4; i++)
                r_slice[i] = s[i] >> 32;

            /* Apply S-box to right half */
            uint64_t sa, sb, sc, sd;
            TWINE_SBOX_BOOL(r_slice[0], r_slice[1], r_slice[2], r_slice[3],
                            sa, sb, sc, sd);

            /* XOR round key into specific nibbles (positions 0,2,4,6 of right half) */
            /* For simplicity, apply XOR block-by-block */
            for (int blk = 0; blk < 64; blk++) {
                uint64_t rk_mask = 0;
                rk_mask |= ((uint64_t)ctx->rk[4 * r + 0] & 0xF) << (4 * 7);
                rk_mask |= ((uint64_t)ctx->rk[4 * r + 1] & 0xF) << (4 * 5);
                rk_mask |= ((uint64_t)ctx->rk[4 * r + 2] & 0xF) << (4 * 3);
                rk_mask |= ((uint64_t)ctx->rk[4 * r + 3] & 0xF) << (4 * 1);

                /* Extract block from slices */
                uint64_t r_block = 0;
                for (int bit = 0; bit < 32; bit++) {
                    if (r_slice[bit % 4] & (1ULL << blk))
                        r_block |= (1ULL << (31 - bit));
                }
                r_block ^= rk_mask;

                /* Write back */
                for (int bit = 0; bit < 32; bit++) {
                    if (r_block & (1ULL << (31 - bit))) {
                        sa |= (1ULL << blk);
                    }
                }
            }

            /* Type-2 GFN swap + shuffle */
            /* Left ← old right, right ← old left ⊕ F(right) */
            uint64_t l_slice[4];
            for (int i = 0; i < 4; i++) {
                l_slice[i] = s[i] & 0xFFFFFFFFULL;  /* left half */
                s[i] = (r_slice[i] << 32)           /* new left = old right */
                     | ((l_slice[i] ^ sa) & 0xFFFFFFFFULL);  /* new right */
            }
        }

        /* Untranspose */
        for (int blk = 0; blk < 64; blk++) {
            uint64_t block = 0;
            for (int bit = 0; bit < 64; bit++) {
                if (s[bit % 4] & (1ULL << (blk)))
                    block |= (1ULL << (63 - bit));
            }
            STORE64_BE(out + (base + blk) * 8, block);
        }
    }
}
