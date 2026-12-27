#pragma once

#include "Drivers/Module/DriverBinary.h"

#include <stdbool.h>
#include <stdint.h>

#define NIC_CARDS_MAX 8u

bool nic_init(void);
uint32_t nic_count(void);
bool nic_is_wireless(uint32_t card);
bool nic_is_ready(uint32_t card);
uint16_t nic_mtu(uint32_t card);
void nic_get_mac(uint32_t card, uint8_t mac_out[6]);

bool nic_send_frame(uint32_t card, const uint8_t *frame, uint16_t frame_len);
void nic_poll(void);

void nic_set_rx_callback(driver_nic_rx_callback_t cb);

void nic_schedule_poll(void);
bool nic_check_poll(void);

bool nic_wifi_scan_start(void);
uint32_t nic_wifi_get_scan_results(driver_wifi_scan_result_t *out, uint32_t max_count);
bool nic_wifi_connect(const char *ssid, const char *psk);
void nic_wifi_disconnect(void);
void nic_wifi_get_status(driver_wifi_status_t *out_status);
