#pragma once

#include <stdbool.h>
#include <stdint.h>

#define ARP_TABLE_MAX_ENTRIES 64u

void arp_init(void);

bool arp_lookup(uint32_t interface, uint32_t ipv4_addr, uint8_t mac_out[6]);
void arp_forget(uint32_t interface);

bool arp_send_packet(uint32_t interface, uint32_t next_hop, const void *packet, uint16_t length);

bool arp_send_request(uint32_t interface, uint32_t target_ipv4_addr);
bool arp_send_reply(uint32_t interface, const uint8_t target_mac[6], uint32_t target_ipv4_addr);

void arp_process_timer(void);
