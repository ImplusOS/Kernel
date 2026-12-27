#pragma once

#include <stdbool.h>
#include <stdint.h>

#define AIC_SAE_KEY 32u

typedef enum {
    AIC_SAE_IDLE = 0,
    AIC_SAE_PREPARED,
    AIC_SAE_COMMITTED,
    AIC_SAE_CONFIRMED,
    AIC_SAE_ACCEPTED,
    AIC_SAE_FAILED,
} aic_sae_state_t;

typedef struct {
    const char    *password;
    const uint8_t *ssid;
    uint32_t       ssid_len;
    const uint8_t *bssid;
    const uint8_t *own_mac;
    bool           hash_to_element;
} aic_sae_network_t;

bool aic_sae_prepare(const aic_sae_network_t *network);
void aic_sae_begin(void);
void aic_sae_recv(const uint8_t *frame, uint32_t len);
void aic_sae_tick(void);
void aic_sae_stop(void);

aic_sae_state_t aic_sae_state(void);
const uint8_t *aic_sae_master_key(void);
