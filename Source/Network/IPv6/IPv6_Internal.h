#pragma once

#include "Network/IPv6/IPv6.h"

#define IPV6_NEXT_HOP_BY_HOP 0u
#define IPV6_NEXT_ROUTING    43u
#define IPV6_NEXT_FRAGMENT   44u
#define IPV6_NEXT_OPTIONS    60u
#define IPV6_NEXT_NOTHING    59u
#define IPV6_HOP_LIMIT       64u
#define IPV6_ND_HOP_LIMIT    255u

typedef struct {
    const uint8_t *source;
    const uint8_t *target;
    uint8_t        hop_limit;
    uint8_t        next;
    const uint8_t *payload;
    uint32_t       length;
    uint32_t       interface;
} ipv6_packet_t;

typedef struct {
    uint32_t interface;
    uint32_t mtu;
    uint8_t  hop[NET_ADDRESS_BYTES];
} ipv6_way_t;

bool ipv6_is_link_local(const uint8_t *bytes);
bool ipv6_prefix_covers(const uint8_t *prefix, uint32_t bits, const uint8_t *address);
void ipv6_solicited_group(const uint8_t *address, uint32_t interface,
                          uint8_t out[NET_ADDRESS_BYTES]);
bool ipv6_owns(const uint8_t *bytes, uint32_t interface, bool include_tentative);
bool ipv6_pick_source(const uint8_t *target, uint32_t interface, uint8_t out[NET_ADDRESS_BYTES]);
uint16_t ipv6_link_mtu(uint32_t interface);
bool ipv6_find_way(const uint8_t *target, uint32_t only, ipv6_way_t *way);

int32_t ipv6_output(const ipv6_packet_t *packet, const ipv6_way_t *way, uint8_t traffic_class,
                    uint32_t mtu, bool may_fragment);
bool ipv6_joined_bytes(const uint8_t *group);
void ipv6_report_all_groups(uint32_t interface);

void icmpv6_receive(const ipv6_packet_t *packet);
void icmpv6_send(uint32_t interface, const uint8_t *source, const uint8_t *target,
                 uint8_t hop_limit, uint8_t *message, uint32_t length);
void icmpv6_init(void);
void icmpv6_report_group(const uint8_t *group, bool joined);

void ndp_reset(uint32_t interface);
void ndp_receive(const ipv6_packet_t *packet);
void ndp_timer(uint64_t now_ms);
void ndp_solicit_routers(uint32_t interface);
void ndp_probe_own(uint32_t interface, const uint8_t *address);
int32_t ndp_transmit(const ipv6_way_t *way, const uint8_t *packet, uint16_t length);

void ipv6_autoconfigure(uint32_t interface, const uint8_t *prefix, uint32_t valid_s,
                        uint32_t preferred_s);
void ipv6_on_duplicate(uint32_t interface, const uint8_t *address);
void ipv6_set_link_mtu(uint32_t interface, uint32_t mtu);

void ipv6_route_consider(const ipv6_route_t *route, ipv6_route_t *best);
void ipv6_route_forget(uint32_t interface);
void ipv6_address_route(const uint8_t *target, uint32_t only, ipv6_route_t *best);
void ndp_route(const uint8_t *target, uint32_t only, ipv6_route_t *best);
uint32_t ipv6_list_address_routes(ipv6_route_t *out, uint32_t capacity);
uint32_t ndp_list_routes(ipv6_route_t *out, uint32_t capacity);
