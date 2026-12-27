#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Kernel/Interfaces/Device.h"
#include "DriverBinary.h"
#include "Core/VFS/VFS.h"
#include "Drivers/Module/PCI.h"

typedef device_type_t driver_manager_kind_t;

void driver_manager_init(void);
void driver_manager_schedule_hotplug_poll(void);
bool driver_manager_check_hotplug_poll(void);
void driver_manager_hotplug_poll(void);

bool driver_manager_attach(const char *module_name,
                           driver_manager_kind_t kind,
                           const void *driver_api);
bool driver_manager_detach(const char *module_name);
void driver_manager_detach_all(void);

const void *driver_manager_get_by_module_name(const char *module_name);
const void *driver_manager_get_by_kind(driver_manager_kind_t kind);
const void *driver_manager_get_named(driver_manager_kind_t kind,
                                     const char *module_name);
const device_t *driver_manager_find(driver_manager_kind_t kind,
                                    const char *module_name);
const device_t *device_manager_find(device_type_t type,
                                   const char *module_name);

const pci_driver_t *driver_manager_get_pci_driver(void);
const usb_master_vtable_t *driver_manager_get_usb_driver(void);
const driver_display_t *driver_manager_get_display_driver(const char *module_name);
const driver_nic_t *driver_manager_get_nic_driver(void);
const driver_serial_t *driver_manager_get_serial_driver(void);

bool driver_manager_display_init(void);
bool driver_manager_display_is_ready(void);
uint32_t driver_manager_display_width(void);
uint32_t driver_manager_display_height(void);
void driver_manager_display_draw_pixel(uint32_t x, uint32_t y, uint32_t color);
uint32_t driver_manager_display_get_pixel(uint32_t x, uint32_t y);
void driver_manager_display_fill_rect(uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t color);
void driver_manager_display_present(void);
void driver_manager_display_present_rects(const display_rect_t *rects, uint32_t count);
void *driver_manager_display_get_framebuffer(void);
uint32_t driver_manager_display_generation(void);
bool driver_manager_display_poll_config(void);
bool driver_manager_display_get_topology(display_topology_t *out_topology);
bool driver_manager_display_get_monitor_info(uint32_t monitor_index,
                                             display_monitor_info_t *out_info);
bool driver_manager_display_get_monitor_mode_info(uint32_t monitor_index,
                                                  uint32_t mode_index,
                                                  display_mode_info_t *out_info);
bool driver_manager_display_set_monitor_mode(uint32_t monitor_index,
                                             uint32_t mode_index);

bool driver_manager_nic_init(void);
uint32_t driver_manager_nic_count(void);
bool driver_manager_nic_is_wireless(uint32_t card);
bool driver_manager_nic_is_ready(uint32_t card);
uint16_t driver_manager_nic_mtu(uint32_t card);
void driver_manager_nic_get_mac(uint32_t card, uint8_t mac_out[6]);
bool driver_manager_nic_send_frame(uint32_t card, const uint8_t *frame, uint16_t frame_len);
void driver_manager_nic_poll(void);
void driver_manager_nic_set_rx_callback(driver_nic_rx_callback_t cb);
void driver_manager_nic_schedule_poll(void);
bool driver_manager_nic_check_poll(void);

bool driver_manager_nic_wifi_scan_start(void);
uint32_t driver_manager_nic_wifi_get_scan_results(driver_wifi_scan_result_t *out, uint32_t max_count);
bool driver_manager_nic_wifi_connect(const char *ssid, const char *psk);
void driver_manager_nic_wifi_disconnect(void);
void driver_manager_nic_wifi_get_status(driver_wifi_status_t *out_status);
