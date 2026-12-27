#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Kernel/Status.h"
#include "Network/Interface.h"
#include "Network/IPv4.h"
#include "Network/IPv6/NetAddress.h"

#define FIREWALL_RULES_MAX 64u

typedef struct {
    uint8_t  allow;
    uint8_t  outgoing;
    uint8_t  protocol;
    uint8_t  prefix;
    uint16_t first_port;
    uint16_t last_port;
    uint8_t  address[NET_ADDRESS_BYTES];
} firewall_rule_t;

typedef struct {
    uint32_t enabled;
    uint32_t rule_count;
    uint64_t blocked;
    firewall_rule_t rules[FIREWALL_RULES_MAX];
    char shared[INTERFACE_NAME_BYTES];
} firewall_state_t;
_Static_assert(sizeof(firewall_state_t) == 1568u, "firewall_state_t is shared with userland");

void firewall_get(firewall_state_t *out);
os_status_t firewall_set(const firewall_state_t *state);

bool firewall_allows_incoming(const ipv4_packet_info_t *info, const uint8_t *payload,
                              uint16_t length);
bool firewall_is_on(void);
bool firewall_allows_forwarded(uint8_t protocol, uint32_t from, uint32_t to, uint16_t port,
                               bool from_outside);
bool firewall_allows_outgoing(uint8_t protocol, uint32_t remote, uint16_t remote_port);
void firewall_note_datagram(uint32_t remote, uint16_t remote_port, uint16_t local_port);
