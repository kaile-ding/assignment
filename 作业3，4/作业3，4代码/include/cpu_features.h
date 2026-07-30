/**
 * cpu_features.h — Runtime CPU feature detection API
 *
 * Detection is split into compile-time guard (which features were compiled in)
 * and runtime query (are those features available on this CPU).
 */
#ifndef CRYPTO_CPU_FEATURES_H
#define CRYPTO_CPU_FEATURES_H

#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── feature flags ──────────────────────────────────────────────────── */
typedef enum {
    /* x86 features */
    CPU_FEAT_X86_SSE2      = 1ULL << 0,
    CPU_FEAT_X86_SSSE3     = 1ULL << 1,
    CPU_FEAT_X86_SSE4_1    = 1ULL << 2,
    CPU_FEAT_X86_AVX       = 1ULL << 3,
    CPU_FEAT_X86_AVX2      = 1ULL << 4,
    CPU_FEAT_X86_AVX512F   = 1ULL << 5,
    CPU_FEAT_X86_AVX512VL  = 1ULL << 6,
    CPU_FEAT_X86_AVX512BW  = 1ULL << 7,
    CPU_FEAT_X86_AESNI     = 1ULL << 8,
    CPU_FEAT_X86_PCLMUL    = 1ULL << 9,
    CPU_FEAT_X86_GFNI      = 1ULL << 10,
    CPU_FEAT_X86_SHA       = 1ULL << 11,
    CPU_FEAT_X86_SSE41     = 1ULL << 12,

    /* ARM features */
    CPU_FEAT_ARM_NEON      = 1ULL << 16,
    CPU_FEAT_ARM_AES       = 1ULL << 17,
    CPU_FEAT_ARM_PMULL     = 1ULL << 18,
    CPU_FEAT_ARM_SHA1      = 1ULL << 19,
    CPU_FEAT_ARM_SHA2      = 1ULL << 20,
    CPU_FEAT_ARM_SM3       = 1ULL << 21,
    CPU_FEAT_ARM_SM4       = 1ULL << 22,
} cpu_feature_t;

/* ── API ─────────────────────────────────────────────────────────────── */

/** Detect available CPU features at runtime. Returns a bitmask of cpu_feature_t. */
uint64_t cpu_features_detect(void);

/** Print detected features to stdout (for diagnostics). */
void     cpu_features_print(void);

/** Return 1 if *all* given features are available, 0 otherwise. */
int      cpu_has_features(uint64_t mask);

#ifdef __cplusplus
}
#endif

#endif /* CRYPTO_CPU_FEATURES_H */
