#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    AIC_WPA_IDLE = 0,
    AIC_WPA_WAIT_M1,
    AIC_WPA_WAIT_M3,
    AIC_WPA_DONE,
    AIC_WPA_FAILED,
} aic_wpa_state_t;

#define AIC_RSN_GROUP_NONE  0u
#define AIC_RSN_GROUP_CCMP  4u
#define AIC_RSN_GROUP_TKIP  2u

#define AIC_KEYS_PSK        2u
#define AIC_KEYS_PSK_SHA256 6u
#define AIC_KEYS_SAE        8u

#define AIC_AP_ELEMENTS_MAX 144u

typedef struct {
    uint8_t group;
    uint8_t keys;
    bool    protects_management;
    bool    hash_to_element;
    uint8_t elements_len;
    uint8_t elements[AIC_AP_ELEMENTS_MAX];
} aic_wpa_choice_t;

bool aic_wpa_choose(const uint8_t *rsn_ie, uint32_t rsn_len, const uint8_t *rsnx_ie,
                    uint32_t rsnx_len, aic_wpa_choice_t *out);

void aic_wpa_set_choice(const aic_wpa_choice_t *choice);

bool aic_wpa_start(const char *psk, const uint8_t *master_key,
                   const uint8_t *ssid, uint32_t ssid_len,
                   const uint8_t *bssid, const uint8_t *own_mac);

void aic_wpa_stop(void);
aic_wpa_state_t aic_wpa_state(void);

bool aic_wpa_recv(const uint8_t *eth_frame, uint16_t frame_len);

void aic_wpa_tick(void);

const uint8_t *aic_wpa_elements(uint32_t *out_len);
