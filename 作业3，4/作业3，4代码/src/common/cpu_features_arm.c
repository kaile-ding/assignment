/**
 * cpu_features_arm.c — ARM CPU feature detection via getauxval / /proc/self/auxv
 *
 * Compiled only on ARM/AArch64 targets (guarded by CMake).
 */
#include "cpu_features.h"

#if defined(__linux__) || defined(__ANDROID__)
#include <sys/auxv.h>
#endif

uint64_t cpu_features_detect(void)
{
    uint64_t features = 0;

#if defined(__linux__) || defined(__ANDROID__)
    unsigned long hwcap  = getauxval(AT_HWCAP);
    unsigned long hwcap2 = getauxval(AT_HWCAP2);

    (void)hwcap;  /* may be unused on pure aarch64 builds */

    if (hwcap & (1UL << 1))   features |= CPU_FEAT_ARM_NEON;   /* HWCAP_ASIMD */
#ifdef HWCAP_AES
    if (hwcap & (1UL << 3))   features |= CPU_FEAT_ARM_AES;    /* HWCAP_AES */
#endif
#ifdef HWCAP_PMULL
    if (hwcap & (1UL << 4))   features |= CPU_FEAT_ARM_PMULL;  /* HWCAP_PMULL */
#endif
#ifdef HWCAP_SHA1
    if (hwcap & (1UL << 5))   features |= CPU_FEAT_ARM_SHA1;   /* HWCAP_SHA1 */
#endif
#ifdef HWCAP_SHA2
    if (hwcap & (1UL << 6))   features |= CPU_FEAT_ARM_SHA2;   /* HWCAP_SHA2 */
#endif
#ifdef HWCAP2_SM3
    if (hwcap2 & (1UL << 0))  features |= CPU_FEAT_ARM_SM3;    /* HWCAP2_SM3 */
#endif
#ifdef HWCAP2_SM4
    if (hwcap2 & (1UL << 1))  features |= CPU_FEAT_ARM_SM4;    /* HWCAP2_SM4 */
#endif
#endif /* __linux__ */

    /* Apple ARM (M1/M2/M3…) always has NEON + crypto */
#if defined(__APPLE__) && defined(__aarch64__)
    features |= CPU_FEAT_ARM_NEON | CPU_FEAT_ARM_AES
             |  CPU_FEAT_ARM_PMULL | CPU_FEAT_ARM_SHA2;
#endif

    return features;
}

int cpu_has_features(uint64_t mask)
{
    return (cpu_features_detect() & mask) == mask;
}

void cpu_features_print(void)
{
    uint64_t f = cpu_features_detect();
    printf("CPU features detected:\n");
    if (f & CPU_FEAT_ARM_NEON)  printf("  ARM NEON (ASIMD)\n");
    if (f & CPU_FEAT_ARM_AES)   printf("  ARM AES\n");
    if (f & CPU_FEAT_ARM_PMULL) printf("  ARM PMULL\n");
    if (f & CPU_FEAT_ARM_SHA1)  printf("  ARM SHA-1\n");
    if (f & CPU_FEAT_ARM_SHA2)  printf("  ARM SHA-2\n");
    if (f & CPU_FEAT_ARM_SM3)   printf("  ARM SM3\n");
    if (f & CPU_FEAT_ARM_SM4)   printf("  ARM SM4\n");
}
