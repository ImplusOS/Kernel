#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TPM_DIGEST_BYTES 32u

bool tpm_is_present(void);
bool tpm_is_open(void);
bool tpm_open(void);
void tpm_close(void);
int64_t tpm_write(const uint8_t *command, uint64_t length);
int64_t tpm_read(uint8_t *out, uint64_t length);
uint32_t tpm_poll(uint32_t events);
bool tpm_extend(uint32_t pcr, const uint8_t digest[TPM_DIGEST_BYTES]);
void tpm_forbid(void);
