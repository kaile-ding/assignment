/**
 * gcm.c — GCM (Galois/Counter Mode)
 *
 * NIST SP 800-38D
 *
 * Encryption: CTR mode for confidentiality, GHASH for authentication.
 * Decryption: CTR mode + GHASH verification.
 */
#include "modes.h"
#include "common.h"
#include <stdlib.h>
#include <string.h>

struct gcm_context {
    cipher_ctx_t    *cipher;
    ghash_context_t *ghash;
    uint8_t          counter[16];     /* current CTR counter */
    uint8_t          ek0[16];         /* E_K(0^128), the hash subkey H */
    uint8_t          partial[16];     /* partial block buffer */
    size_t           partial_len;     /* bytes in partial */
    uint64_t         len_aad;         /* total AAD bytes */
    uint64_t         len_data;        /* total plain/cipher bytes */
};

/* ── increment 32-bit counter (big-endian) ─────────────────────────── */
static void inc32(uint8_t ctr[16])
{
    uint32_t c = LOAD32_BE(ctr + 12);
    c++;
    STORE32_BE(ctr + 12, c);
}

/* ── GCMInit ───────────────────────────────────────────────────────── */
gcm_context_t *gcm_init(cipher_ctx_t *cipher,
                        const uint8_t *nonce, size_t nonce_len)
{
    gcm_context_t *ctx = (gcm_context_t*)calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;

    ctx->cipher = cipher;
    ctx->len_aad  = 0;
    ctx->len_data = 0;
    ctx->partial_len = 0;

    /* Compute H = AES_K(0^128) */
    uint8_t zero[16] = {0};
    cipher->encrypt_block(cipher, zero, ctx->ek0);

    ctx->ghash = ghash_init(ctx->ek0);
    if (!ctx->ghash) { free(ctx); return NULL; }

    /* Set up initial counter from nonce */
    /*
     * If nonce is 12 bytes: J0 = nonce || 0^31 || 1
     * Otherwise: J0 = GHASH(nonce padded) — simplified for now
     */
    if (nonce_len == 12) {
        memcpy(ctx->counter, nonce, 12);
        STORE32_BE(ctx->counter + 12, 1);  /* counter starts at 1 */
    } else {
        /* For non-12-byte nonce: J0 = GHASH(nonce || 0* || len) */
        uint8_t tmp[16];
        ghash_context_t *tmp_gh = ghash_init(ctx->ek0);
        memset(tmp, 0, 16);

        size_t rem = nonce_len;
        const uint8_t *np = nonce;
        while (rem >= 16) {
            for (int i = 0; i < 16; i++) tmp[i] ^= *np++;
            ghash_update(tmp_gh, tmp, 16);
            memset(tmp, 0, 16);
            rem -= 16;
        }
        if (rem > 0) {
            memcpy(tmp, np, rem);
            ghash_update(tmp_gh, tmp, 16);
        }
        /* Append length */
        memset(tmp, 0, 16);
        STORE64_BE(tmp + 8, (uint64_t)nonce_len * 8);
        ghash_update(tmp_gh, tmp, 16);
        ghash_finalize(tmp_gh, ctx->counter);
        ghash_free(tmp_gh);
    }

    return ctx;
}

/* ── GCMUpdateAAD ──────────────────────────────────────────────────── */
void gcm_update_aad(gcm_context_t *ctx, const uint8_t *aad, size_t len)
{
    ctx->len_aad += len * 8;
    ghash_update(ctx->ghash, aad, len);
}

/* ── GCMEncrypt ────────────────────────────────────────────────────── */
void gcm_encrypt_update(gcm_context_t *ctx,
                         const uint8_t *plaintext, uint8_t *ciphertext, size_t len)
{
    ctx->len_data += len;

    /* XOR partial with keystream if we have buffered data */
    size_t off = 0;
    if (ctx->partial_len > 0) {
        size_t n = 16 - ctx->partial_len;
        if (n > len) n = len;
        for (size_t i = 0; i < n; i++)
            ctx->partial[ctx->partial_len + i] = plaintext[i] ^ 0;  /* will XOR keystream below */
        off = n;
        ctx->partial_len += n;
        if (ctx->partial_len < 16) return;  /* wait for full block */
    }

    while (off + 16 <= len) {
        uint8_t keystream[16];
        cipher_encrypt_block(ctx->cipher, ctx->counter, keystream);
        inc32(ctx->counter);

        for (int i = 0; i < 16; i++)
            ciphertext[off + i] = plaintext[off + i] ^ keystream[i];

        /* Feed ciphertext to GHASH */
        ghash_update(ctx->ghash, ciphertext + off, 16);

        off += 16;
    }

    /* Buffer remaining partial block */
    if (off < len) {
        /* Encrypt the partial block */
        uint8_t keystream[16];
        cipher_encrypt_block(ctx->cipher, ctx->counter, keystream);
        inc32(ctx->counter);

        size_t rem = len - off;
        for (size_t i = 0; i < rem; i++)
            ciphertext[off + i] = plaintext[off + i] ^ keystream[i];

        /* Feed to GHASH */
        uint8_t padded[16];
        memset(padded, 0, 16);
        memcpy(padded, ciphertext + off, rem);
        ghash_update(ctx->ghash, padded, 16);
    }
}

/* ── GCMDecrypt ────────────────────────────────────────────────────── */
void gcm_decrypt_update(gcm_context_t *ctx,
                         const uint8_t *ciphertext, uint8_t *plaintext, size_t len)
{
    ctx->len_data += len;

    /* Feed ciphertext to GHASH first */
    ghash_update(ctx->ghash, ciphertext, len);

    /* Then XOR with keystream to get plaintext */
    size_t off = 0;
    while (off + 16 <= len) {
        uint8_t keystream[16];
        cipher_encrypt_block(ctx->cipher, ctx->counter, keystream);
        inc32(ctx->counter);
        for (int i = 0; i < 16; i++)
            plaintext[off + i] = ciphertext[off + i] ^ keystream[i];
        off += 16;
    }

    if (off < len) {
        uint8_t keystream[16];
        cipher_encrypt_block(ctx->cipher, ctx->counter, keystream);
        for (size_t i = off; i < len; i++)
            plaintext[i] = ciphertext[i] ^ keystream[i - off];
    }
}

/* ── GCMFinalize ───────────────────────────────────────────────────── */
void gcm_finalize(gcm_context_t *ctx, uint8_t tag[GCM_TAG_SIZE])
{
    /* Final GHASH block: len(A) || len(C) */
    uint8_t final[16];
    memset(final, 0, 16);
    STORE64_BE(final,      ctx->len_aad);
    STORE64_BE(final + 8,  ctx->len_data);

    ghash_update(ctx->ghash, final, 16);
    ghash_finalize(ctx->ghash, tag);

    /* XOR with E_K(J0) */
    uint8_t J0[16];
    if (ctx->counter[15] == 1 && ctx->counter[14] == 0) {
        /* J0 was nonce||0^31||1, so E_K(J0) = E_K(counter with 0 at end) */
    }
    /* For simplicity, compute E_K(counter-1): */
    uint8_t j0_ctr[16];
    memcpy(j0_ctr, ctx->counter, 16);
    /* Decrement: since counter starts at 1, J0 has counter=0 */
    STORE32_BE(j0_ctr + 12, 0);
    cipher_encrypt_block(ctx->cipher, j0_ctr, final);

    for (int i = 0; i < 16; i++)
        tag[i] ^= final[i];
}

void gcm_free(gcm_context_t *ctx)
{
    if (ctx) {
        ghash_free(ctx->ghash);
        crypto_memzero(ctx, sizeof(*ctx));
        free(ctx);
    }
}
