#pragma once

#include <stdbool.h>
#include <stdint.h>

#define AES_ROUND_KEYS_BYTES 240u
#define AES_XTS_KEY_MAX      64u
#define AES_XTS_UNIT_MAX     4096u

typedef struct {
    uint32_t rounds;
    bool hardware;
    uint8_t encrypt[AES_ROUND_KEYS_BYTES];
    uint8_t decrypt[AES_ROUND_KEYS_BYTES];
    uint8_t tweak[AES_ROUND_KEYS_BYTES];
} aes_xts_key_t;

bool aes_xts_prepare(aes_xts_key_t *out, const uint8_t *key, uint32_t key_bytes);
void aes_xts_encrypt(const aes_xts_key_t *key, uint64_t number, uint8_t *unit, uint32_t bytes);
void aes_xts_decrypt(const aes_xts_key_t *key, uint64_t number, uint8_t *unit, uint32_t bytes);
