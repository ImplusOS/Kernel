#pragma once

#include "Drivers/Module/DriverBinary.h"

#define TPM_SHORT_MS 750u
#define TPM_LONG_MS  120000u

typedef struct {
    bool    (*start)(volatile uint8_t *registers);
    int32_t (*transmit)(uint8_t *buffer, uint32_t command_bytes, uint32_t capacity);
} tpm_port_t;

extern const driver_binary_t *g_api;
extern const tpm_port_t g_tis_port;
extern const tpm_port_t g_crb_port;

bool tpm_wait(const volatile uint8_t *address, uint32_t mask, uint32_t wanted, uint32_t limit_ms);
uint32_t tpm_answer_length(const uint8_t *header);
