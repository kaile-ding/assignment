/**
 * common.c — Shared utility implementations
 */
#include "common.h"
#include <stdio.h>
#include <time.h>

void hex_print(const char *label, const uint8_t *data, size_t len)
{
    if (label) printf("%s [%zu bytes]:\n", label, len);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", data[i]);
        if ((i + 1) % 16 == 0 || i + 1 == len) printf("\n");
        else if ((i + 1) % 2 == 0) printf(" ");
    }
}

/* ── cycle counter ──────────────────────────────────────────────────── */
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#include <x86intrin.h>
uint64_t cpu_cycles(void)
{
    return __rdtsc();
}
#elif defined(__aarch64__) || defined(_M_ARM64)
uint64_t cpu_cycles(void)
{
    uint64_t val;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(val));
    return val;
}
#else
uint64_t cpu_cycles(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

double cpu_ghz_estimate(void)
{
    /* Simple one-shot calibration: measure how many cycles pass in ~10 ms.
     * Not production quality but good enough for rough Mbps numbers. */
    uint64_t t0, t1;
    struct timespec ts0, ts1;

    clock_gettime(CLOCK_MONOTONIC, &ts0);
    t0 = cpu_cycles();

    /* busy-wait ~10 ms */
    do {
        clock_gettime(CLOCK_MONOTONIC, &ts1);
    } while ((ts1.tv_sec - ts0.tv_sec) * 1000000000LL
              + (ts1.tv_nsec - ts0.tv_nsec) < 10000000LL);

    t1 = cpu_cycles();
    double elapsed_ns = (ts1.tv_sec - ts0.tv_sec) * 1e9
                       + (ts1.tv_nsec - ts0.tv_nsec);
    double cycles = (double)(t1 - t0);
    return cycles / elapsed_ns; /* GHz */
}
