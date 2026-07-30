/**
 * ctr.c — CTR (Counter) mode
 *
 * C_i = P_i ⊕ E_K(counter_i)
 * counter_i = nonce (upper bits) || counter (lower bits, incremented)
 *
 * NIST SP 800-38A
 */
#include "modes.h"
#include "common.h"
#include <string.h>

void ctr_crypt(cipher_ctx_t *cipher,
               const uint8_t nonce[16],
               uint32_t counter_start,
               const uint8_t *input,
               uint8_t *output,
               size_t byte_length)
{
    int bs = cipher->block_bytes;
    uint8_t ctr[16];
    uint8_t keystream[16];

    memcpy(ctr, nonce, bs);

    size_t nblocks = (byte_length + bs - 1) / bs;
    uint32_t ctr_val = counter_start;

    /* If multi-block supported, batch process */
    if (cipher->encrypt_blocks && nblocks >= 8) {
        /* Generate counter blocks */
        size_t n_batch = nblocks & ~7ULL;
        for (size_t i = 0; i < n_batch; i += 8) {
            uint8_t ctr_blocks[8 * 16];
            for (int j = 0; j < 8; j++) {
                memcpy(ctr_blocks + j * bs, ctr, bs);
                /* Increment counter (big-endian) */
                for (int k = bs - 1; k >= 0; k--) {
                    if (++ctr_blocks[j * bs + k] != 0) break;
                }
                ctr_val++;
            }

            /* Encrypt counter blocks */
            uint8_t enc_ctr[8 * 16];
            cipher->encrypt_blocks(cipher, ctr_blocks, enc_ctr, 8);

            /* XOR with plaintext */
            size_t remaining = byte_length - i * bs;
            size_t xor_len = (remaining < 8 * bs) ? remaining : 8 * bs;
            for (size_t j = 0; j < xor_len; j++)
                output[i * bs + j] = input[i * bs + j] ^ enc_ctr[j];
        }
    } else {
        /* Single-block fallback */
        for (size_t i = 0; i < nblocks; i++) {
            /* Build counter block */
            memcpy(ctr, nonce, bs);
            uint32_t be_ctr = ctr_val;
            STORE32_BE(ctr + bs - 4, be_ctr);
            ctr_val++;

            /* Encrypt */
            cipher->encrypt_block(cipher, ctr, keystream);

            /* XOR */
            size_t remaining = byte_length - i * bs;
            size_t xor_len = (remaining < (size_t)bs) ? remaining : (size_t)bs;
            for (size_t j = 0; j < xor_len; j++)
                output[i * bs + j] = input[i * bs + j] ^ keystream[j];
        }
    }
}
