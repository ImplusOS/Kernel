#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Network/Interface.h"

#define ETHERNET_ADDR_LEN 6u
#define ETHERNET_HEADER_BYTES 14u
#define ETHERNET_PAYLOAD_MAX 1500u

#define ETHERNET_TYPE_IPV4 0x0800u
#define ETHERNET_TYPE_ARP  0x0806u

typedef void (*ethernet_type_handler_t)(uint32_t interface,
                                        const uint8_t src_mac[ETHERNET_ADDR_LEN],
                                        const uint8_t dst_mac[ETHERNET_ADDR_LEN],
                                        const uint8_t *payload,
                                        uint16_t payload_len);

typedef bool (*ethernet_transmit_t)(void *context, const uint8_t *frame, uint16_t length);

bool ethernet_init(void);
bool ethernet_is_ready(void);
void ethernet_poll(void);
void ethernet_drain(void);
bool ethernet_pending(void);

bool ethernet_has(uint32_t interface);
uint32_t ethernet_main(void);
uint32_t ethernet_card_interface(uint32_t card);
bool ethernet_get_mac(uint32_t interface, uint8_t mac_out[ETHERNET_ADDR_LEN]);
int32_t ethernet_set_mac(uint32_t interface, const uint8_t mac[ETHERNET_ADDR_LEN]);

int32_t ethernet_attach(const char *name_pattern, ethernet_transmit_t transmit, void *context,
                        char name_out[INTERFACE_NAME_BYTES]);
void ethernet_detach(uint32_t interface);
bool ethernet_receive(uint32_t interface, const uint8_t *frame, uint16_t length);

int32_t ethernet_bridge_add(const char *name_pattern, char name_out[INTERFACE_NAME_BYTES]);
bool ethernet_is_bridge(uint32_t interface);
int32_t ethernet_set_master(uint32_t interface, uint32_t bridge);
uint32_t ethernet_master(uint32_t interface);

bool ethernet_send(uint32_t interface,
                   uint16_t ether_type,
                   const uint8_t dst_mac[ETHERNET_ADDR_LEN],
                   const void *payload,
                   uint16_t payload_len);

bool ethernet_send_frame(uint32_t interface, const uint8_t *frame, uint16_t frame_len);

bool ethernet_register_handler(uint16_t ether_type, ethernet_type_handler_t handler);
