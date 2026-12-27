#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Core/Crypto/AES.h"

#define DISK_CIPHER_KEY_MAX  64u
#define DISK_CIPHER_UNIT_MAX 4096u

typedef enum {
    DISK_CIPHER_XTS = 0,
    DISK_CIPHER_CBC = 1,
    DISK_CIPHER_CBC_DIFFUSER = 2,
} disk_cipher_kind_t;

typedef struct {
    disk_cipher_kind_t kind;
    aes_key_t data;
    aes_key_t tweak;
} disk_cipher_key_t;

bool disk_cipher_prepare(disk_cipher_key_t *out, uint32_t kind, const uint8_t *key,
                         uint32_t key_bytes);
void disk_cipher_run(const disk_cipher_key_t *key, uint64_t number, uint8_t *unit,
                     uint32_t bytes, bool encrypt);
