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
} ipv6_packet_t;

bool ipv6_is_link_local(const uint8_t *bytes);
bool ipv6_owns(const uint8_t *bytes, bool include_tentative);
bool ipv6_pick_source(const uint8_t *target, uint8_t out[NET_ADDRESS_BYTES]);
uint16_t ipv6_link_mtu(void);

int32_t ipv6_output(const ipv6_packet_t *packet, uint8_t traffic_class, uint16_t mtu,
                    bool may_fragment);
bool ipv6_joined_bytes(const uint8_t *group);
void ipv6_report_all_groups(void);

void icmpv6_receive(const ipv6_packet_t *packet, const uint8_t mac[6]);
void icmpv6_send(const uint8_t *source, const uint8_t *target, uint8_t hop_limit,
                 uint8_t *message, uint32_t length);
void icmpv6_init(void);
void icmpv6_report_group(const uint8_t *group, bool joined);

void ndp_reset(void);
void ndp_receive(const ipv6_packet_t *packet, const uint8_t mac[6]);
void ndp_timer(uint64_t now_ms);
void ndp_solicit_routers(void);
void ndp_probe_own(const uint8_t *address);
int32_t ndp_transmit(const uint8_t *target, const uint8_t *packet, uint16_t length);

void ipv6_autoconfigure(const uint8_t *prefix, uint32_t valid_s, uint32_t preferred_s);
void ipv6_on_duplicate(const uint8_t *address);
void ipv6_set_link_mtu(uint32_t mtu);
bool ndp_router(uint8_t out[NET_ADDRESS_BYTES]);
bool ndp_is_on_link(const uint8_t *address);
