/**
 * cpu_features_stub.c — Stub implementation for unknown platforms
 */
#include "cpu_features.h"

uint64_t cpu_features_detect(void)
{
    return 0;  /* No features detected on unknown platform */
}

int cpu_has_features(uint64_t mask)
{
    (void)mask;
    return 0;
}

void cpu_features_print(void)
{
    printf("CPU features: unknown platform, no detection available\n");
}
