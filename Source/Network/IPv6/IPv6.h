#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Network/IPv4.h"
#include "Network/IPv6/NetAddress.h"

#define IPV6_ETHERNET_TYPE  0x86DDu
#define IPV6_HEADER_BYTES   40u
#define IPV6_MTU_MIN        1280u
#define IPV6_ADDRESSES_MAX  8u
#define ICMPV6_PROTOCOL     58u

typedef struct {
    uint8_t  bytes[NET_ADDRESS_BYTES];
    uint8_t  prefix;
    uint8_t  tentative;
    uint8_t  deprecated;
    uint8_t  link_local;
    uint32_t valid_seconds;
    uint32_t preferred_seconds;
} ipv6_address_info_t;

void ipv6_init(void);
void ipv6_link_up(void);
void ipv6_process_timer(void);

bool ipv6_is_own_address(uint32_t address);
uint32_t ipv6_source_for(uint32_t target);
uint16_t ipv6_path_mtu(uint32_t target);

int32_t ipv6_send_packet(uint64_t source, uint32_t target, uint8_t protocol,
                         const ipv4_send_options_t *options, const void *payload,
                         uint32_t length);

int32_t ipv6_multicast_join(uint32_t group);
void ipv6_multicast_leave(uint32_t group);
bool ipv6_multicast_joined(uint32_t group);

void icmpv6_send_port_unreachable(const ipv4_packet_info_t *info, const uint8_t *payload,
                                  uint16_t payload_length);

uint32_t ipv6_list_addresses(ipv6_address_info_t *out, uint32_t capacity);
bool ipv6_is_on_link(const uint8_t *address);
bool ipv6_default_router(uint8_t out[NET_ADDRESS_BYTES]);
uint32_t ipv6_dns_servers(uint8_t (*out)[NET_ADDRESS_BYTES], uint32_t capacity);
