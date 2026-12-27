#pragma once

#include <stdbool.h>
#include <stdint.h>

#define NET_ADDRESS_BYTES     16u
#define NET_ADDRESS_V6_BASE   0xF0000000u
#define NET_ADDRESS_MULTICAST 0x08000000u
#define NET_ANY_V6            0xF0000000u
#define NET_ANY_DUAL          0xF0000001u
#define NET_LOOPBACK_V6       0xF0000002u
#define NET_LOOPBACK_V4       0x7F000001u

static inline bool net_address_is_v6(uint32_t address)
{
    return (address & NET_ADDRESS_V6_BASE) == NET_ADDRESS_V6_BASE && address != 0xFFFFFFFFu;
}

static inline bool net_address_is_v6_multicast(uint32_t address)
{
    return net_address_is_v6(address) && (address & NET_ADDRESS_MULTICAST) != 0u;
}

static inline bool net_address_is_any(uint32_t address)
{
    return address == 0u || address == NET_ANY_V6 || address == NET_ANY_DUAL;
}

#define NET_PRIVATE_LOOPBACK      0x7FF00000u
#define NET_PRIVATE_LOOPBACK_MASK 0xFFF00000u

static inline bool net_address_is_private_loopback(uint32_t address)
{
    return (address & NET_PRIVATE_LOOPBACK_MASK) == NET_PRIVATE_LOOPBACK;
}

bool net_address_accepts(uint32_t bound, uint32_t actual);
bool net_address_overlaps(uint32_t first, uint32_t second);

uint32_t net_address_scope(const uint8_t bytes[NET_ADDRESS_BYTES]);
void net_address_set_scope(uint8_t bytes[NET_ADDRESS_BYTES], uint32_t interface);

uint32_t net_address_intern_scoped(const uint8_t bytes[NET_ADDRESS_BYTES]);
uint32_t net_address_intern_on(const uint8_t bytes[NET_ADDRESS_BYTES], uint32_t interface);
bool net_address_get_scoped(uint32_t address, uint8_t bytes[NET_ADDRESS_BYTES]);
bool net_address_get(uint32_t address, uint8_t bytes[NET_ADDRESS_BYTES]);
uint32_t net_address_interface(uint32_t address);
void net_address_pin(uint32_t address);

uint16_t net_address_path_mtu(uint32_t address);
void net_address_set_path_mtu(uint32_t address, uint16_t mtu);

uint32_t net_sum_bytes(uint32_t sum, const uint8_t *data, uint32_t length);
uint16_t net_sum_finish(uint32_t sum);
uint32_t net_sum_pseudo_v6(const uint8_t source[NET_ADDRESS_BYTES],
                           const uint8_t target[NET_ADDRESS_BYTES],
                           uint8_t protocol, uint32_t length);
uint32_t net_sum_pseudo(uint32_t source, uint32_t target, uint8_t protocol, uint32_t length);
