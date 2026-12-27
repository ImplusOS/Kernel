#pragma once

#include <stdbool.h>
#include <stdint.h>

#define AES_BLOCK_BYTES 16u

bool arch_aes_available(void);
void arch_aes_encrypt(const uint8_t *round_keys, uint32_t rounds, uint8_t *data, uint32_t blocks);
void arch_aes_decrypt(const uint8_t *round_keys, uint32_t rounds, uint8_t *data, uint32_t blocks);
