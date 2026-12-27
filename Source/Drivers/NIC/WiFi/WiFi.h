#pragma once

#include <stdbool.h>
#include <stdint.h>

#define WIFI_MAX_SSID_LEN     32u
#define WIFI_MAX_PSK_LEN      64u
#define WIFI_MAX_SCAN_RESULTS 32u

typedef enum {
    WIFI_LINK_DOWN = 0,
    WIFI_LINK_SCANNING,
    WIFI_LINK_AUTHENTICATING,
    WIFI_LINK_ASSOCIATING,
    WIFI_LINK_ASSOCIATED,
    WIFI_LINK_DISCONNECTING,
} wifi_link_state_t;

typedef enum {
    WIFI_SECURITY_OPEN = 0,
    WIFI_SECURITY_WEP,
    WIFI_SECURITY_WPA_PSK,
    WIFI_SECURITY_WPA2_PSK,
    WIFI_SECURITY_WPA3_SAE,
    WIFI_SECURITY_UNKNOWN,
} wifi_security_t;

typedef struct {
    uint8_t         bssid[6];
    char            ssid[WIFI_MAX_SSID_LEN + 1u];
    uint8_t         ssid_len;
    uint8_t         channel;
    int8_t          rssi_dbm;
    wifi_security_t security;
} wifi_scan_result_t;

typedef void (*wifi_rx_callback_t)(uint32_t card, const uint8_t *frame, uint16_t frame_len);

bool wifi_init(void);
bool wifi_is_ready(uint32_t card);
uint16_t wifi_mtu(uint32_t card);
void wifi_get_mac(uint32_t card, uint8_t mac_out[6]);
bool wifi_send(uint32_t card, const uint8_t *frame, uint16_t frame_len);
void wifi_poll(void);
void wifi_set_rx_callback(wifi_rx_callback_t cb, uint32_t first_card);

bool wifi_scan_start(void);
bool wifi_scan_is_active(void);
uint32_t wifi_scan_get_results(wifi_scan_result_t *out_results, uint32_t max_results);

bool wifi_connect(const char *ssid, const char *psk);
void wifi_disconnect(void);

wifi_link_state_t wifi_get_link_state(void);
int8_t wifi_get_rssi(void);
bool wifi_get_ssid(char *out_ssid, uint8_t *out_len);
