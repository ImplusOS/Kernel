#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Network/IPv4.h"
#include "Network/IPv6/NetAddress.h"

#define IPV6_ETHERNET_TYPE  0x86DDu
#define IPV6_HEADER_BYTES   40u
#define IPV6_MTU_MIN        1280u
#define IPV6_ADDRESSES_MAX  32u
#define IPV6_ROUTES_MAX     64u
#define IPV6_ROUTES_LISTED  96u
#define IPV6_METRIC_LINK    256u
#define IPV6_METRIC_DEFAULT 1024u
#define ICMPV6_PROTOCOL     58u

typedef struct {
    uint8_t  bytes[NET_ADDRESS_BYTES];
    uint8_t  prefix;
    uint8_t  tentative;
    uint8_t  deprecated;
    uint8_t  link_local;
    uint32_t interface;
    uint32_t valid_seconds;
    uint32_t preferred_seconds;
} ipv6_address_info_t;

typedef enum {
    IPV6_ROUTE_ADDRESS,
    IPV6_ROUTE_ADVERTISED,
    IPV6_ROUTE_USER,
} ipv6_route_origin_t;

typedef struct {
    uint8_t  target[NET_ADDRESS_BYTES];
    uint8_t  gateway[NET_ADDRESS_BYTES];
    uint8_t  bits;
    bool     has_gateway;
    uint32_t interface;
    uint32_t metric;
    ipv6_route_origin_t origin;
} ipv6_route_t;

void ipv6_init(void);
void ipv6_follow(uint32_t interface);
void ipv6_restart(uint32_t interface);
void ipv6_process_timer(void);

bool ipv6_is_own_address(uint32_t address);
uint32_t ipv6_interface_of(uint32_t address);
uint32_t ipv6_source_on(uint32_t target, uint32_t interface);
uint16_t ipv6_path_mtu(uint32_t target, uint32_t interface);
void ipv6_receive(uint32_t interface, const uint8_t *packet, uint32_t length);

int32_t ipv6_send_packet(uint64_t source, uint32_t target, uint8_t protocol,
                         const ipv4_send_options_t *options, const void *payload,
                         uint32_t length);

int32_t ipv6_multicast_join(uint32_t group);
void ipv6_multicast_leave(uint32_t group);
bool ipv6_multicast_joined(uint32_t group);

void icmpv6_send_port_unreachable(const ipv4_packet_info_t *info, const uint8_t *payload,
                                  uint16_t payload_length);

int32_t ipv6_add_address(uint32_t interface, const uint8_t bytes[NET_ADDRESS_BYTES],
                         uint8_t prefix, bool unchecked);
int32_t ipv6_remove_address(uint32_t interface, const uint8_t bytes[NET_ADDRESS_BYTES]);
uint32_t ipv6_list_addresses(ipv6_address_info_t *out, uint32_t capacity);

int32_t ipv6_route_add(const ipv6_route_t *route, bool replace);
int32_t ipv6_route_remove(const ipv6_route_t *route);
bool ipv6_route_find(const uint8_t target[NET_ADDRESS_BYTES], uint32_t interface,
                     ipv6_route_t *out);
uint32_t ipv6_route_list(ipv6_route_t *out, uint32_t capacity);
uint32_t ipv6_dns_servers(uint8_t (*out)[NET_ADDRESS_BYTES], uint32_t capacity);
