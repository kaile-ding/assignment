/**
 * common.h — Shared types, macros, and utilities for cryptographic implementations
 *
 * Provides portable rotation, endian conversion, and basic types used by all
 * cipher and mode implementations.
 */
#ifndef CRYPTO_COMMON_H
#define CRYPTO_COMMON_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── portable inline / alignment hints ─────────────────────────────── */
#if defined(_MSC_VER)
#define CRYPTO_INLINE static __forceinline
#define CRYPTO_ALIGN(n) __declspec(align(n))
#else
#define CRYPTO_INLINE static inline __attribute__((always_inline))
#define CRYPTO_ALIGN(n) __attribute__((aligned(n)))
#endif

/* ── rotation (32-bit) ─────────────────────────────────────────────── */
CRYPTO_INLINE uint32_t ROTL32(uint32_t x, int n)
{
    return (x << n) | (x >> (32 - n));
}

CRYPTO_INLINE uint32_t ROTR32(uint32_t x, int n)
{
    return (x >> n) | (x << (32 - n));
}

/* ── rotation (64-bit) ─────────────────────────────────────────────── */
CRYPTO_INLINE uint64_t ROTL64(uint64_t x, int n)
{
    return (x << n) | (x >> (64 - n));
}

CRYPTO_INLINE uint64_t ROTR64(uint64_t x, int n)
{
    return (x >> n) | (x << (64 - n));
}

/* ── endian helpers ─────────────────────────────────────────────────── */
CRYPTO_INLINE uint32_t LOAD32_BE(const uint8_t p[4])
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] <<  8) |  (uint32_t)p[3];
}

CRYPTO_INLINE void STORE32_BE(uint8_t p[4], uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >>  8);
    p[3] = (uint8_t)(v);
}

CRYPTO_INLINE uint32_t LOAD32_LE(const uint8_t p[4])
{
    return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[1] <<  8) |  (uint32_t)p[0];
}

CRYPTO_INLINE void STORE32_LE(uint8_t p[4], uint32_t v)
{
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >>  8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

CRYPTO_INLINE uint64_t LOAD64_BE(const uint8_t p[8])
{
    return ((uint64_t)LOAD32_BE(p) << 32) | LOAD32_BE(p + 4);
}

CRYPTO_INLINE void STORE64_BE(uint8_t p[8], uint64_t v)
{
    STORE32_BE(p,     (uint32_t)(v >> 32));
    STORE32_BE(p + 4, (uint32_t)(v));
}

/* ── memory helpers ──────────────────────────────────────────────────── */
CRYPTO_INLINE void crypto_memzero(void *dst, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)dst;
    while (len--) *p++ = 0;
}

/* ── hex dump (debug / test) ─────────────────────────────────────────── */
void hex_print(const char *label, const uint8_t *data, size_t len);

/* ── timing / benchmarking ───────────────────────────────────────────── */
uint64_t cpu_cycles(void);         /* best-effort cycle counter */
double   cpu_ghz_estimate(void);   /* estimate CPU frequency for Mbps calc */

#ifdef __cplusplus
}
#endif

#endif /* CRYPTO_COMMON_H */
