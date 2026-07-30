/**
 * cpu_features_x86.c — x86 CPU feature detection via CPUID
 *
 * Compiled only on x86/x86-64 targets (guarded by CMake).
 */
#include "cpu_features.h"

#if defined(_MSC_VER)
#include <intrin.h>
#define cpuid(func, eax, ebx, ecx, edx) \
    do { int _info[4]; __cpuid(_info, (func)); \
         *eax = _info[0]; *ebx = _info[1]; *ecx = _info[2]; *edx = _info[3]; } while(0)
#elif defined(__GNUC__) || defined(__clang__)
#include <cpuid.h>
#define cpuid(func, eax, ebx, ecx, edx) \
    __get_cpuid((func), (unsigned int*)(eax), (unsigned int*)(ebx), \
                (unsigned int*)(ecx), (unsigned int*)(edx))
#endif

uint64_t cpu_features_detect(void)
{
    uint64_t features = 0;
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;

    /* CPUID leaf 1 — SSE family, AES, PCLMUL, AVX */
    if (cpuid(1, &eax, &ebx, &ecx, &edx)) {
        if (edx & (1 << 26)) features |= CPU_FEAT_X86_SSE2;
        if (ecx & (1 <<  0)) features |= CPU_FEAT_X86_SSSE3;
        if (ecx & (1 << 19)) features |= CPU_FEAT_X86_SSE41;
        if (ecx & (1 << 25)) features |= CPU_FEAT_X86_AESNI;
        if (ecx & (1 <<  1)) features |= CPU_FEAT_X86_PCLMUL;
        if (ecx & (1 << 28)) features |= CPU_FEAT_X86_AVX;
    }

    /* CPUID leaf 7, subleaf 0 — AVX2, AVX-512, GFNI, SHA */
    if (cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
        if (ebx & (1 <<  5)) features |= CPU_FEAT_X86_AVX2;
        if (ebx & (1 << 16)) features |= CPU_FEAT_X86_AVX512F;
        if (ebx & (1 << 31)) features |= CPU_FEAT_X86_AVX512VL;
        if (ebx & (1 << 30)) features |= CPU_FEAT_X86_AVX512BW;
        if (ebx & (1 <<  8)) features |= CPU_FEAT_X86_GFNI;
        if (ebx & (1 << 29)) features |= CPU_FEAT_X86_SHA;
    }

    return features;
}

/* cpuid_count wrapper for older compilers */
#if !defined(_MSC_VER) && !defined(__GNUC__) && !defined(__clang__)
static int cpuid_count(unsigned int leaf, unsigned int subleaf,
                       unsigned int *eax, unsigned int *ebx,
                       unsigned int *ecx, unsigned int *edx)
{
    (void)leaf; (void)subleaf; (void)eax; (void)ebx; (void)ecx; (void)edx;
    return 0;
}
#endif

int cpu_has_features(uint64_t mask)
{
    return (cpu_features_detect() & mask) == mask;
}

void cpu_features_print(void)
{
    uint64_t f = cpu_features_detect();
    printf("CPU features detected:\n");
    if (f & CPU_FEAT_X86_SSE2)    printf("  SSE2\n");
    if (f & CPU_FEAT_X86_SSSE3)   printf("  SSSE3\n");
    if (f & CPU_FEAT_X86_SSE41)   printf("  SSE4.1\n");
    if (f & CPU_FEAT_X86_AVX)     printf("  AVX\n");
    if (f & CPU_FEAT_X86_AVX2)    printf("  AVX2\n");
    if (f & CPU_FEAT_X86_AVX512F) printf("  AVX-512F\n");
    if (f & CPU_FEAT_X86_AVX512VL)printf("  AVX-512VL\n");
    if (f & CPU_FEAT_X86_AVX512BW)printf("  AVX-512BW\n");
    if (f & CPU_FEAT_X86_AESNI)   printf("  AES-NI\n");
    if (f & CPU_FEAT_X86_PCLMUL)  printf("  PCLMULQDQ\n");
    if (f & CPU_FEAT_X86_GFNI)    printf("  GFNI\n");
    if (f & CPU_FEAT_X86_SHA)     printf("  SHA-NI\n");
    if (f & CPU_FEAT_ARM_NEON)    printf("  ARM NEON\n");
    if (f & CPU_FEAT_ARM_AES)     printf("  ARM AES\n");
    if (f & CPU_FEAT_ARM_PMULL)   printf("  ARM PMULL\n");
    if (f & CPU_FEAT_ARM_SHA2)    printf("  ARM SHA-2\n");
    if (f & CPU_FEAT_ARM_SM3)     printf("  ARM SM3\n");
    if (f & CPU_FEAT_ARM_SM4)     printf("  ARM SM4\n");
}
