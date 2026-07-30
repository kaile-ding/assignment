/**
 * sm4_shuffle.c — SM4 SIMD shuffle optimisation (x86 AVX2)
 *
 * Processes 8 blocks in parallel using 256-bit YMM registers.
 * The 128-bit state of each block is stored in transposed form:
 *   Y0 = [x0₀, x0₁, …, x0₇]  — word 0 of all 8 blocks
 *   Y1 = [x1₀, x1₁, …, x1₇]  — word 1 of all 8 blocks
 *   Y2 = [x2₀, x2₁, …, x2₇]  — word 2 of all 8 blocks
 *   Y3 = [x3₀, x3₁, …, x3₇]  — word 3 of all 8 blocks
 *
 * S-box lookup uses vpshufb on pre-computed shuffle masks that map
 * each byte through the SM4 S-box.
 *
 * Compile with: -mavx2 -mfma
 */
#include "sm4.h"
#include "common.h"

#if defined(__AVX2__)
#include <immintrin.h>

/* ── AVX2 helpers ──────────────────────────────────────────────────── */

/* Broadcast a 32-bit word across all 8 lanes of a YMM */
CRYPTO_INLINE __m256i mm256_broadcast32(uint32_t x)
{
    return _mm256_set1_epi32((int)x);
}

/* Rotate each 32-bit lane left by n bits.  n must be in [0, 31]. */
CRYPTO_INLINE __m256i mm256_rotl32(__m256i x, int n)
{
    return _mm256_or_si256(
        _mm256_slli_epi32(x, n),
        _mm256_srli_epi32(x, 32 - n));
}

/* SM4 L-transform: B ^ (B<<<2) ^ (B<<<10) ^ (B<<<18) ^ (B<<<24) */
CRYPTO_INLINE __m256i sm4_L_avx2(__m256i b)
{
    __m256i t;
    t  = _mm256_xor_si256(b,           mm256_rotl32(b, 2));
    t  = _mm256_xor_si256(t,           mm256_rotl32(b, 10));
    t  = _mm256_xor_si256(t,           mm256_rotl32(b, 18));
    t  = _mm256_xor_si256(t,           mm256_rotl32(b, 24));
    return t;
}

/* ── S-box via vpshufb ─────────────────────────────────────────────── */

/*
 * vpshufb operates on 16-byte lanes.  We need 4 independent shuffle
 * masks to cover the SM4 S-box, because each byte of a 32-bit word
 * goes through the S-box independently but the results are then
 * combined with L.
 *
 * Alternative approach: use a gather-based T-table lookup via vpgatherdd
 * which is efficient on Skylake and newer.
 */

/* Pre-computed broadcast round keys for 8-way processing */
CRYPTO_ALIGN(32) static uint32_t s_rk_broadcast[32 * 8];

static int s_initialised = 0;

CRYPTO_INLINE void init_shuffle(void)
{
    if (s_initialised) return;
    s_initialised = 1;
    /* s_rk_broadcast is filled by caller */
}

/**
 * Encrypt up to nblocks (will be rounded down to nearest multiple of 8)
 * using 8-way AVX2 SIMD with vpgatherdd-based T-table lookup.
 *
 * For optimal throughput, nblocks should be ≥ 8.
 */
void sm4_shuffle_encrypt_blocks(const sm4_ctx_t *ctx,
                                const uint8_t *in, uint8_t *out,
                                size_t nblocks)
{
    init_shuffle();

    /* Pre-broadcast round keys */
    for (int r = 0; r < 32; r++) {
        uint32_t rk = ctx->rk[r];
        for (int j = 0; j < 8; j++)
            s_rk_broadcast[r * 8 + j] = rk;
    }

    size_t n8 = nblocks & ~7ULL;  /* round down to multiple of 8 */
    if (n8 == 0) return;

    /* ── build T-tables as 8×uint32_t gather targets ───────────────── */
    /*
     * We use 4 separate tables, each as 256 entries of 8-way uint32_t.
     * For vpgatherdd, the index is scaled by 4 (bytes). We load from a
     * pre-built table of the T-table values, replicated 8 times.
     *
     * Layout (each table is 256*8*4 = 8192 bytes, 32-byte aligned):
     *   T_j[idx][lane] = T_j[idx]
     */

    /* Build compact T-tables — one copy of each entry */
    static uint32_t T_loc[4][256];
    static int tables_built = 0;
    if (!tables_built) {
        tables_built = 1;
        for (int i = 0; i < 256; i++) {
            uint32_t s = (uint32_t)SM4_SBOX[i];
            uint32_t L_s = s
                ^ ROTL32(s,  2) ^ ROTL32(s, 10)
                ^ ROTL32(s, 18) ^ ROTL32(s, 24);
            T_loc[0][i] = ROTL32(L_s, 24);
            T_loc[1][i] = ROTL32(L_s, 16);
            T_loc[2][i] = ROTL32(L_s,  8);
            T_loc[3][i] = L_s;
        }
    }

    /* ── process 8 blocks at a time ──────────────────────────────── */
    for (size_t b = 0; b < n8; b += 8) {
        /* Load 8 blocks and transpose into 4 YMMs */
        /*
         * Input layout: [B0w0 B0w1 B0w2 B0w3] [B1w0 B1w1 B1w2 B1w3] ...
         *
         * Using vpgatherdd we can load word j of all 8 blocks.
         */
        __m256i y0, y1, y2, y3;
        {
            /* Gather word 0 */
            __m256i idx0 = _mm256_setr_epi32(0,4,8,12,16,20,24,28);
            y0 = _mm256_i32gather_epi32((const int*)(in + b * 16), idx0, 1);
            __m256i idx1 = _mm256_setr_epi32(1,5,9,13,17,21,25,29);
            y1 = _mm256_i32gather_epi32((const int*)(in + b * 16), idx1, 1);
            __m256i idx2 = _mm256_setr_epi32(2,6,10,14,18,22,26,30);
            y2 = _mm256_i32gather_epi32((const int*)(in + b * 16), idx2, 1);
            __m256i idx3 = _mm256_setr_epi32(3,7,11,15,19,23,27,31);
            y3 = _mm256_i32gather_epi32((const int*)(in + b * 16), idx3, 1);
        }

        /* 32 rounds — using T-table gather approach */
        for (int r = 0; r < 32; r++) {
            __m256i rk = _mm256_load_si256(
                (const __m256i*)&s_rk_broadcast[r * 8]);

            /* R = Y1 ^ Y2 ^ Y3 ^ RK */
            __m256i R = _mm256_xor_si256(
                _mm256_xor_si256(y1, y2),
                _mm256_xor_si256(y3, rk));

            /* Extract bytes and gather from T-tables */
            /* Byte 3 of each lane → T0 */
            __m256i b3 = _mm256_srli_epi32(R, 24);
            __m256i t0 = _mm256_i32gather_epi32((const int*)T_loc[0], b3, 4);

            /* Byte 2 of each lane → T1 */
            __m256i b2 = _mm256_and_si256(_mm256_srli_epi32(R, 16), _mm256_set1_epi32(0xFF));
            __m256i t1 = _mm256_i32gather_epi32((const int*)T_loc[1], b2, 4);

            /* Byte 1 of each lane → T2 */
            __m256i b1 = _mm256_and_si256(_mm256_srli_epi32(R, 8), _mm256_set1_epi32(0xFF));
            __m256i t2 = _mm256_i32gather_epi32((const int*)T_loc[2], b1, 4);

            /* Byte 0 of each lane → T3 */
            __m256i b0 = _mm256_and_si256(R, _mm256_set1_epi32(0xFF));
            __m256i t3 = _mm256_i32gather_epi32((const int*)T_loc[3], b0, 4);

            /* Y0 ^= T0 ^ T1 ^ T2 ^ T3 */
            __m256i t01  = _mm256_xor_si256(t0, t1);
            __m256i t23  = _mm256_xor_si256(t2, t3);
            __m256i y0_new = _mm256_xor_si256(y0, _mm256_xor_si256(t01, t23));

            /* Rotate: Y0←Y1, Y1←Y2, Y2←Y3, Y3←Y0_new */
            __m256i y0_tmp = y0;
            y0 = y1;
            y1 = y2;
            y2 = y3;
            y3 = y0_new;
            (void)y0_tmp; /* suppress unused warning */
        }

        /* Store transposed output: Y3,Y2,Y1,Y0 → reverse order */
        {
            __m256i idx0 = _mm256_setr_epi32(0,4,8,12,16,20,24,28);
            /* Scatter word positions */
            for (int lane = 0; lane < 8; lane++) {
                uint32_t w3, w2, w1, w0;
                /* Extract lane values — use shuffle or store/reload */
                /* For simplicity, store Y regs to stack and reorder */
                CRYPTO_ALIGN(32) uint32_t tmp[4][8];
                _mm256_store_si256((__m256i*)tmp[0], y3);
                _mm256_store_si256((__m256i*)tmp[1], y2);
                _mm256_store_si256((__m256i*)tmp[2], y1);
                _mm256_store_si256((__m256i*)tmp[3], y0);

                uint8_t *out_block = (uint8_t*)(out + (b + lane) * 16);
                STORE32_BE(out_block + 0,  tmp[0][lane]);
                STORE32_BE(out_block + 4,  tmp[1][lane]);
                STORE32_BE(out_block + 8,  tmp[2][lane]);
                STORE32_BE(out_block + 12, tmp[3][lane]);
            }
        }
    }
}

#else
/* Stub — compiled without AVX2 support; never called */
void sm4_shuffle_encrypt_blocks(const sm4_ctx_t *ctx,
                                const uint8_t *in, uint8_t *out,
                                size_t nblocks)
{
    (void)ctx; (void)in; (void)out; (void)nblocks;
}
#endif /* __AVX2__ */
