#include "Network/Firewall.h"

#include <string.h>

#include "Core/Sync/Spinlock.h"
#include "Core/Timer/Timer.h"
#include "Network/Forward.h"
#include "Network/ICMP/ICMP.h"
#include "Network/TCP/TCP.h"
#include "Network/UDP/UDP.h"

#define FLOWS_MAX        1024u
#define FLOW_TRIES       8u
#define FLOW_LIFETIME_MS 180000u
#define PREFIX_MAX       128u
#define TCP_FLAGS_AT     13u
#define TCP_FLAG_SYN_    0x02u
#define TCP_FLAG_ACK_    0x10u
#define ANY_REMOTE       0u

typedef struct {
    uint32_t remote;
    uint16_t remote_port;
    uint16_t local_port;
    uint64_t used_ms;
} flow_t;

static spinlock_t       g_firewall_lock;
static firewall_state_t g_state = { .enabled = 1u };
static flow_t           g_flows[FLOWS_MAX];

static uint64_t now_ms(void)
{
    return timer_monotonic_ns() / 1000000ull;
}

static uint64_t lock_firewall(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_firewall_lock);
    return flags;
}

static void unlock_firewall(uint64_t flags)
{
    spinlock_unlock(&g_firewall_lock);
    irq_restore(flags);
}

static uint16_t be16_at(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t flow_start(uint32_t remote, uint16_t remote_port, uint16_t local_port)
{
    const uint32_t ports = ((uint32_t)remote_port << 16) | local_port;
    return ((remote * 2654435761u) ^ (ports * 40503u)) >> 8;
}

static flow_t *flow_locked(uint32_t remote, uint16_t remote_port, uint16_t local_port,
                           uint64_t now)
{
    const uint32_t start = flow_start(remote, remote_port, local_port);
    for (uint32_t i = 0u; i < FLOW_TRIES; ++i) {
        flow_t *flow = &g_flows[(start + i) % FLOWS_MAX];
        if (flow->used_ms != 0u && now - flow->used_ms < FLOW_LIFETIME_MS &&
            flow->remote == remote && flow->remote_port == remote_port &&
            flow->local_port == local_port) {
            return flow;
        }
    }
    return NULL;
}

void firewall_note_datagram(uint32_t remote, uint16_t remote_port, uint16_t local_port)
{
    if (ipv4_is_multicast(remote) || ipv4_is_broadcast(remote)) {
        remote = ANY_REMOTE;
    }
    const uint64_t now = now_ms();
    const uint64_t flags = lock_firewall();
    flow_t *flow = flow_locked(remote, remote_port, local_port, now);
    if (flow == NULL) {
        const uint32_t start = flow_start(remote, remote_port, local_port);
        flow = &g_flows[start % FLOWS_MAX];
        for (uint32_t i = 1u; i < FLOW_TRIES; ++i) {
            flow_t *other = &g_flows[(start + i) % FLOWS_MAX];
            if (other->used_ms < flow->used_ms) {
                flow = other;
            }
        }
        *flow = (flow_t){ .remote = remote, .remote_port = remote_port, .local_port = local_port };
    }
    flow->used_ms = now;
    unlock_firewall(flags);
}

static bool expected_datagram(uint32_t remote, uint16_t remote_port, uint16_t local_port)
{
    const uint64_t now = now_ms();
    const uint64_t flags = lock_firewall();
    flow_t *flow = flow_locked(remote, remote_port, local_port, now);
    if (flow == NULL) {
        flow = flow_locked(ANY_REMOTE, remote_port, local_port, now);
    }
    if (flow != NULL) {
        flow->used_ms = now;
    }
    unlock_firewall(flags);
    return flow != NULL;
}

static bool covers(const firewall_rule_t *rule, const uint8_t *address)
{
    const uint32_t whole = rule->prefix / 8u;
    const uint32_t rest = rule->prefix % 8u;
    return memcmp(rule->address, address, whole) == 0 &&
           (rest == 0u || ((rule->address[whole] ^ address[whole]) >> (8u - rest)) == 0u);
}

static bool decide(bool outgoing, uint8_t protocol, uint32_t remote, uint16_t port)
{
    uint8_t address[NET_ADDRESS_BYTES];
    (void)net_address_get(remote, address);
    const uint64_t flags = lock_firewall();
    bool allow = outgoing || g_state.enabled == 0u;
    for (uint32_t i = 0u; g_state.enabled != 0u && i < g_state.rule_count; ++i) {
        const firewall_rule_t *rule = &g_state.rules[i];
        if ((rule->outgoing != 0u) == outgoing &&
            (rule->protocol == 0u || rule->protocol == protocol) &&
            port >= rule->first_port && port <= rule->last_port && covers(rule, address)) {
            allow = rule->allow != 0u;
            break;
        }
    }
    if (!allow) {
        ++g_state.blocked;
    }
    unlock_firewall(flags);
    return allow;
}

bool firewall_allows_incoming(const ipv4_packet_info_t *info, const uint8_t *payload,
                              uint16_t length)
{
    if (info->protocol == TCP_PROTOCOL_NUMBER && length > TCP_FLAGS_AT) {
        const uint8_t tcp_flags = payload[TCP_FLAGS_AT] & (TCP_FLAG_SYN_ | TCP_FLAG_ACK_);
        return tcp_flags != TCP_FLAG_SYN_ ||
               decide(false, info->protocol, info->src, be16_at(payload + 2));
    }
    if (info->protocol == UDP_PROTOCOL_NUMBER && length >= UDP_USER_HEADER_BYTES) {
        const uint16_t local_port = be16_at(payload + 2);
        return expected_datagram(info->src, be16_at(payload), local_port) ||
               decide(false, info->protocol, info->src, local_port);
    }
    return true;
}

bool firewall_allows_outgoing(uint8_t protocol, uint32_t remote, uint16_t remote_port)
{
    return ipv4_is_loopback(remote) || decide(true, protocol, remote, remote_port);
}

bool firewall_is_on(void)
{
    return __atomic_load_n(&g_state.enabled, __ATOMIC_RELAXED) != 0u;
}

bool firewall_allows_forwarded(uint8_t protocol, uint32_t from, uint32_t to, uint16_t port,
                               bool from_outside)
{
    if (protocol == ICMP_PROTOCOL_NUMBER) {
        return true;
    }
    return from_outside ? decide(false, protocol, from, port) : decide(true, protocol, to, port);
}

void firewall_get(firewall_state_t *out)
{
    const uint64_t flags = lock_firewall();
    *out = g_state;
    unlock_firewall(flags);
}

os_status_t firewall_set(const firewall_state_t *state)
{
    if (state->rule_count > FIREWALL_RULES_MAX || state->shared[INTERFACE_NAME_BYTES - 1u] != '\0') {
        return OS_STATUS_INVALID_ARG;
    }
    for (uint32_t i = 0u; i < state->rule_count; ++i) {
        const firewall_rule_t *rule = &state->rules[i];
        if (rule->prefix > PREFIX_MAX || rule->first_port > rule->last_port ||
            (rule->protocol != 0u && rule->protocol != TCP_PROTOCOL_NUMBER &&
             rule->protocol != UDP_PROTOCOL_NUMBER)) {
            return OS_STATUS_INVALID_ARG;
        }
    }
    const uint64_t flags = lock_firewall();
    const uint64_t blocked = g_state.blocked;
    g_state = *state;
    g_state.blocked = blocked;
    unlock_firewall(flags);
    forward_share(state->shared);
    return OS_STATUS_OK;
}
