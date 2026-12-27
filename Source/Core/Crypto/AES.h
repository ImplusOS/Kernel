#pragma once

#include <stdbool.h>
#include <stdint.h>

#define AES_ROUND_KEYS_BYTES 240u

typedef struct {
    uint32_t rounds;
    bool hardware;
    uint8_t encrypt[AES_ROUND_KEYS_BYTES];
    uint8_t decrypt[AES_ROUND_KEYS_BYTES];
} aes_key_t;

bool aes_prepare(aes_key_t *out, const uint8_t *key, uint32_t key_bytes);
void aes_encrypt_blocks(const aes_key_t *key, uint8_t *data, uint32_t blocks);
void aes_decrypt_blocks(const aes_key_t *key, uint8_t *data, uint32_t blocks);
