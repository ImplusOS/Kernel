#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint32_t h[5];
    uint64_t total_len;
    uint8_t  block[64];
    uint32_t block_len;
} aic_sha1_ctx_t;

void aic_sha1_init(aic_sha1_ctx_t *ctx);
void aic_sha1_update(aic_sha1_ctx_t *ctx, const uint8_t *data, uint32_t len);
void aic_sha1_final(aic_sha1_ctx_t *ctx, uint8_t out[20]);

void aic_hmac_sha1(const uint8_t *key, uint32_t key_len,
                   const uint8_t *data, uint32_t data_len,
                   uint8_t out[20]);

void aic_pbkdf2_sha1(const uint8_t *pass, uint32_t pass_len,
                     const uint8_t *salt, uint32_t salt_len,
                     uint32_t iterations,
                     uint8_t *out, uint32_t out_len);

typedef struct {
    uint8_t round_keys[176];
} aic_aes128_ctx_t;

void aic_aes128_init(aic_aes128_ctx_t *ctx, const uint8_t key[16]);
void aic_aes128_encrypt(const aic_aes128_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void aic_aes128_decrypt(const aic_aes128_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);

#define AIC_AES_KW_MAX_BLOCKS 32u

bool aic_aes128_kw_unwrap(const uint8_t kek[16],
                          const uint8_t *wrapped, uint32_t wrapped_len,
                          uint8_t *out, uint32_t out_cap, uint32_t *out_len);

void aic_aes128_cmac(const uint8_t key[16], const uint8_t *data, uint32_t len, uint8_t out[16]);

#define AIC_SHA256_SIZE 32u

typedef struct {
    uint32_t h[8];
    uint64_t total;
    uint8_t  block[64];
    uint32_t used;
} aic_sha256_t;

typedef struct {
    aic_sha256_t inner, outer;
} aic_hmac_sha256_t;

void aic_hmac_sha256_begin(aic_hmac_sha256_t *hmac, const uint8_t *key, uint32_t key_len);
void aic_hmac_sha256_add(aic_hmac_sha256_t *hmac, const void *data, uint32_t len);
void aic_hmac_sha256_end(aic_hmac_sha256_t *hmac, uint8_t out[AIC_SHA256_SIZE]);

void aic_kdf_sha256(const uint8_t *key, uint32_t key_len, const char *label,
                    const uint8_t *context, uint32_t context_len, uint8_t *out, uint32_t out_len);

void aic_wipe(void *secret, uint32_t len);
bool aic_same_secret(const uint8_t *a, const uint8_t *b, uint32_t len);

void aic_random_bytes(uint8_t *out, uint32_t len);
