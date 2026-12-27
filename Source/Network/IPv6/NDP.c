#include "Network/IPv6/IPv6_Internal.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Sync/Spinlock.h"
#include "Core/Timer/Timer.h"
#include "Network/Ethernet/Ethernet.h"
#include "Network/NetworkErrors.h"
#include "Network/TCP/TCP.h"
#include "Network/UDP/UDP.h"

#define TYPE_ROUTER_SOLICIT     133u
#define TYPE_ROUTER_ADVERT      134u
#define TYPE_NEIGHBOUR_SOLICIT  135u
#define TYPE_NEIGHBOUR_ADVERT   136u

#define OPTION_SOURCE_MAC       1u
#define OPTION_TARGET_MAC       2u
#define OPTION_PREFIX           3u
#define OPTION_MTU              5u
#define OPTION_DNS              25u

#define ADVERT_SOLICITED        0x40u
#define ADVERT_OVERRIDE         0x20u
#define PREFIX_ON_LINK          0x80u
#define PREFIX_AUTONOMOUS       0x40u

#define NEIGHBOURS_MAX          128u
#define ROUTERS_MAX             4u
#define PREFIXES_MAX            8u
#define DNS_MAX                 3u
#define WAITING_MAX       48u
#define PROBES_MAX              3u
#define REACHABLE_MS            30000u
#define DELAY_MS                5000u
#define SOLICIT_INTERVAL_MS     4000u
#define SOLICITS_MAX            3u
#define SOLICIT_BYTES           24u
#define FOREVER                 UINT64_MAX

typedef enum {
    NEIGHBOUR_FREE = 0,
    NEIGHBOUR_INCOMPLETE,
    NEIGHBOUR_REACHABLE,
    NEIGHBOUR_STALE,
    NEIGHBOUR_PROBE,
} neighbour_state_t;

typedef struct waiting_packet {
    struct waiting_packet *next;
    uint16_t length;
    uint8_t  data[];
} waiting_packet_t;

typedef struct {
    neighbour_state_t state;
    uint8_t  bytes[NET_ADDRESS_BYTES];
    uint8_t  mac[ETHERNET_ADDR_LEN];
    uint8_t  probes;
    uint8_t  waiting_count;
    uint64_t due_ms;
    uint64_t used_ms;
    waiting_packet_t *waiting;
} neighbour_t;

typedef struct {
    uint8_t  bytes[NET_ADDRESS_BYTES];
    uint64_t until_ms;
} timed_address_t;

typedef struct {
    uint8_t  bytes[NET_ADDRESS_BYTES];
    uint8_t  bits;
    uint64_t until_ms;
} on_link_prefix_t;

static spinlock_t       g_ndp_lock;
static neighbour_t      g_neighbours[NEIGHBOURS_MAX];
static timed_address_t  g_routers[ROUTERS_MAX];
static timed_address_t  g_dns[DNS_MAX];
static on_link_prefix_t g_prefixes[PREFIXES_MAX];
static uint32_t         g_solicits_left;
static uint64_t         g_solicit_due_ms;

static uint64_t now_ms(void)
{
    return timer_monotonic_ns() / 1000000ull;
}

static uint64_t lock_ndp(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_ndp_lock);
    return flags;
}

static void unlock_ndp(uint64_t flags)
{
    spinlock_unlock(&g_ndp_lock);
    irq_restore(flags);
}

static uint32_t be32_at(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static bool same(const uint8_t *a, const uint8_t *b)
{
    return memcmp(a, b, NET_ADDRESS_BYTES) == 0;
}

static bool prefix_covers(const uint8_t *prefix, uint32_t bits, const uint8_t *address)
{
    const uint32_t whole = bits / 8u;
    if (memcmp(prefix, address, whole) != 0) {
        return false;
    }
    const uint32_t rest = bits % 8u;
    return rest == 0u || ((prefix[whole] ^ address[whole]) >> (8u - rest)) == 0u;
}

static neighbour_t *neighbour_locked(const uint8_t *bytes)
{
    for (uint32_t i = 0u; i < NEIGHBOURS_MAX; ++i) {
        if (g_neighbours[i].state != NEIGHBOUR_FREE && same(g_neighbours[i].bytes, bytes)) {
            return &g_neighbours[i];
        }
    }
    return NULL;
}

static void free_waiting(waiting_packet_t *packet)
{
    while (packet != NULL) {
        waiting_packet_t *next = packet->next;
        free(packet);
        packet = next;
    }
}

static neighbour_t *new_neighbour_locked(const uint8_t *bytes, waiting_packet_t **dropped)
{
    neighbour_t *pick = &g_neighbours[0];
    for (uint32_t i = 0u; i < NEIGHBOURS_MAX; ++i) {
        neighbour_t *n = &g_neighbours[i];
        if (n->state == NEIGHBOUR_FREE) {
            pick = n;
            break;
        }
        if (n->used_ms < pick->used_ms) {
            pick = n;
        }
    }
    *dropped = pick->waiting;
    memset(pick, 0, sizeof(*pick));
    memcpy(pick->bytes, bytes, NET_ADDRESS_BYTES);
    return pick;
}

static void put_mac_option(uint8_t *option, uint8_t type)
{
    option[0] = type;
    option[1] = 1u;
    (void)ethernet_get_mac(ethernet_main(), option + 2);
}

static void solicited_group(const uint8_t *address, uint8_t out[NET_ADDRESS_BYTES])
{
    static const uint8_t start[13] = { 0xFFu, 0x02u, [11] = 1u, [12] = 0xFFu };
    memcpy(out, start, sizeof(start));
    memcpy(out + 13, address + 13, 3u);
}

static void solicit(const uint8_t *address, bool unicast)
{
    uint8_t source[NET_ADDRESS_BYTES];
    uint8_t group[NET_ADDRESS_BYTES];
    uint8_t message[SOLICIT_BYTES + 8u];
    if (!ipv6_pick_source(address, source)) {
        return;
    }
    memset(message, 0, sizeof(message));
    message[0] = TYPE_NEIGHBOUR_SOLICIT;
    memcpy(message + 8, address, NET_ADDRESS_BYTES);
    put_mac_option(message + SOLICIT_BYTES, OPTION_SOURCE_MAC);
    solicited_group(address, group);
    icmpv6_send(source, unicast ? address : group, IPV6_ND_HOP_LIMIT, message, sizeof(message));
}

void ndp_probe_own(const uint8_t *address)
{
    static const uint8_t none[NET_ADDRESS_BYTES];
    uint8_t group[NET_ADDRESS_BYTES];
    uint8_t message[SOLICIT_BYTES];
    memset(message, 0, sizeof(message));
    message[0] = TYPE_NEIGHBOUR_SOLICIT;
    memcpy(message + 8, address, NET_ADDRESS_BYTES);
    solicited_group(address, group);
    icmpv6_send(none, group, IPV6_ND_HOP_LIMIT, message, sizeof(message));
}

static void send_router_solicit(void)
{
    static const uint8_t all_routers[NET_ADDRESS_BYTES] = { 0xFFu, 0x02u, [15] = 2u };
    uint8_t source[NET_ADDRESS_BYTES];
    uint8_t message[16];
    if (!ipv6_pick_source(all_routers, source)) {
        return;
    }
    memset(message, 0, sizeof(message));
    message[0] = TYPE_ROUTER_SOLICIT;
    put_mac_option(message + 8, OPTION_SOURCE_MAC);
    icmpv6_send(source, all_routers, IPV6_ND_HOP_LIMIT, message, sizeof(message));
}

void ndp_solicit_routers(void)
{
    const uint64_t flags = lock_ndp();
    g_solicits_left = SOLICITS_MAX;
    g_solicit_due_ms = 0u;
    unlock_ndp(flags);
}

void ndp_reset(void)
{
    const uint64_t flags = lock_ndp();
    for (uint32_t i = 0u; i < NEIGHBOURS_MAX; ++i) {
        free_waiting(g_neighbours[i].waiting);
    }
    memset(g_neighbours, 0, sizeof(g_neighbours));
    memset(g_routers, 0, sizeof(g_routers));
    memset(g_prefixes, 0, sizeof(g_prefixes));
    memset(g_dns, 0, sizeof(g_dns));
    g_solicits_left = 0u;
    unlock_ndp(flags);
}

static bool router_locked(uint8_t out[NET_ADDRESS_BYTES])
{
    const uint64_t now = now_ms();
    const timed_address_t *pick = NULL;
    for (uint32_t i = 0u; i < ROUTERS_MAX; ++i) {
        if (g_routers[i].until_ms <= now) {
            continue;
        }
        const neighbour_t *n = neighbour_locked(g_routers[i].bytes);
        if (n != NULL && n->state != NEIGHBOUR_INCOMPLETE) {
            pick = &g_routers[i];
            break;
        }
        if (pick == NULL) {
            pick = &g_routers[i];
        }
    }
    if (pick != NULL) {
        memcpy(out, pick->bytes, NET_ADDRESS_BYTES);
    }
    return pick != NULL;
}

bool ndp_router(uint8_t out[NET_ADDRESS_BYTES])
{
    const uint64_t flags = lock_ndp();
    const bool found = router_locked(out);
    unlock_ndp(flags);
    return found;
}

static bool on_link_locked(const uint8_t *address)
{
    if (ipv6_is_link_local(address)) {
        return true;
    }
    const uint64_t now = now_ms();
    for (uint32_t i = 0u; i < PREFIXES_MAX; ++i) {
        if (g_prefixes[i].until_ms > now &&
            prefix_covers(g_prefixes[i].bytes, g_prefixes[i].bits, address)) {
            return true;
        }
    }
    return false;
}

bool ndp_is_on_link(const uint8_t *address)
{
    const uint64_t flags = lock_ndp();
    const bool result = on_link_locked(address);
    unlock_ndp(flags);
    return result;
}

static void queue_locked(neighbour_t *n, waiting_packet_t *packet, waiting_packet_t **dropped)
{
    waiting_packet_t **link = &n->waiting;
    while (*link != NULL) {
        link = &(*link)->next;
    }
    *link = packet;
    if (++n->waiting_count > WAITING_MAX) {
        waiting_packet_t *oldest = n->waiting;
        n->waiting = oldest->next;
        --n->waiting_count;
        oldest->next = *dropped;
        *dropped = oldest;
    }
}

static int32_t transmit_unicast(const uint8_t *target, const uint8_t *packet, uint16_t length)
{
    waiting_packet_t *copy = NULL;
    for (;;) {
        uint8_t hop[NET_ADDRESS_BYTES];
        uint8_t mac[ETHERNET_ADDR_LEN];
        waiting_packet_t *dropped = NULL;
        bool ready = false;
        bool ask = false;
        const uint64_t now = now_ms();
        const uint64_t flags = lock_ndp();
        if (on_link_locked(target)) {
            memcpy(hop, target, NET_ADDRESS_BYTES);
        } else if (!router_locked(hop)) {
            unlock_ndp(flags);
            free(copy);
            return -NET_ENETUNREACH;
        }
        neighbour_t *n = neighbour_locked(hop);
        ready = n != NULL && n->state != NEIGHBOUR_INCOMPLETE;
        if (ready) {
            n->used_ms = now;
            if (n->state == NEIGHBOUR_STALE) {
                n->state = NEIGHBOUR_PROBE;
                n->probes = 0u;
                n->due_ms = now + DELAY_MS;
            }
            memcpy(mac, n->mac, sizeof(mac));
        } else if (copy != NULL) {
            if (n == NULL) {
                n = new_neighbour_locked(hop, &dropped);
                n->state = NEIGHBOUR_INCOMPLETE;
                n->probes = 1u;
                n->due_ms = now + 1000u;
                ask = true;
            }
            n->used_ms = now;
            queue_locked(n, copy, &dropped);
        }
        unlock_ndp(flags);
        free_waiting(dropped);
        if (ask) {
            solicit(hop, false);
        }
        if (ready) {
            free(copy);
            return ethernet_send(ethernet_main(), IPV6_ETHERNET_TYPE, mac, packet, length) ? 0 : -NET_ENOBUFS;
        }
        if (copy != NULL) {
            return 0;
        }
        copy = (waiting_packet_t *)malloc(sizeof(*copy) + length);
        if (copy == NULL) {
            return -NET_ENOBUFS;
        }
        copy->next = NULL;
        copy->length = length;
        memcpy(copy->data, packet, length);
    }
}

int32_t ndp_transmit(const uint8_t *target, const uint8_t *packet, uint16_t length)
{
    if (target[0] != 0xFFu) {
        return transmit_unicast(target, packet, length);
    }
    const uint8_t mac[ETHERNET_ADDR_LEN] = {
        0x33u, 0x33u, target[12], target[13], target[14], target[15],
    };
    return ethernet_send(ethernet_main(), IPV6_ETHERNET_TYPE, mac, packet, length) ? 0 : -NET_ENOBUFS;
}

static void send_waiting(waiting_packet_t *packet, const uint8_t mac[ETHERNET_ADDR_LEN])
{
    for (waiting_packet_t *p = packet; p != NULL; p = p->next) {
        (void)ethernet_send(ethernet_main(), IPV6_ETHERNET_TYPE, mac, p->data, p->length);
    }
    free_waiting(packet);
}

static waiting_packet_t *take_waiting_locked(neighbour_t *n)
{
    waiting_packet_t *waiting = n->waiting;
    n->waiting = NULL;
    n->waiting_count = 0u;
    return waiting;
}

static void learn(const uint8_t *address, const uint8_t mac[ETHERNET_ADDR_LEN])
{
    static const uint8_t none[NET_ADDRESS_BYTES];
    if (same(address, none) || address[0] == 0xFFu || (mac[0] & 1u) != 0u) {
        return;
    }
    waiting_packet_t *dropped = NULL;
    const uint64_t flags = lock_ndp();
    neighbour_t *n = neighbour_locked(address);
    if (n == NULL) {
        n = new_neighbour_locked(address, &dropped);
        n->used_ms = now_ms();
    }
    if (n->state == NEIGHBOUR_FREE || n->state == NEIGHBOUR_INCOMPLETE ||
        memcmp(n->mac, mac, ETHERNET_ADDR_LEN) != 0) {
        memcpy(n->mac, mac, ETHERNET_ADDR_LEN);
        n->state = NEIGHBOUR_STALE;
    }
    waiting_packet_t *waiting = take_waiting_locked(n);
    unlock_ndp(flags);
    free_waiting(dropped);
    send_waiting(waiting, mac);
}

static const uint8_t *next_option(const uint8_t *options, uint32_t length, uint32_t *at)
{
    if (*at + 8u > length) {
        return NULL;
    }
    const uint8_t *option = options + *at;
    const uint32_t bytes = (uint32_t)option[1] * 8u;
    if (bytes == 0u || bytes > length - *at) {
        return NULL;
    }
    *at += bytes;
    return option;
}

static const uint8_t *mac_option(const uint8_t *options, uint32_t length, uint8_t type)
{
    uint32_t at = 0u;
    const uint8_t *option;
    while ((option = next_option(options, length, &at)) != NULL) {
        if (option[0] == type) {
            return option + 2;
        }
    }
    return NULL;
}

static void advertise(const uint8_t *address, const uint8_t *to, bool solicited)
{
    uint8_t message[SOLICIT_BYTES + 8u];
    memset(message, 0, sizeof(message));
    message[0] = TYPE_NEIGHBOUR_ADVERT;
    message[4] = (uint8_t)(ADVERT_OVERRIDE | (solicited ? ADVERT_SOLICITED : 0u));
    memcpy(message + 8, address, NET_ADDRESS_BYTES);
    put_mac_option(message + SOLICIT_BYTES, OPTION_TARGET_MAC);
    icmpv6_send(address, to, IPV6_ND_HOP_LIMIT, message, sizeof(message));
}

static void on_solicit(const ipv6_packet_t *p)
{
    static const uint8_t none[NET_ADDRESS_BYTES];
    static const uint8_t all_nodes[NET_ADDRESS_BYTES] = { 0xFFu, 0x02u, [15] = 1u };
    const uint8_t *wanted = p->payload + 8;
    const bool probing = same(p->source, none);
    if (!ipv6_owns(wanted, false)) {
        if (probing) {
            ipv6_on_duplicate(wanted);
        }
        return;
    }
    if (probing) {
        advertise(wanted, all_nodes, false);
        return;
    }
    const uint8_t *mac = mac_option(p->payload + SOLICIT_BYTES, p->length - SOLICIT_BYTES,
                                    OPTION_SOURCE_MAC);
    if (mac != NULL) {
        learn(p->source, mac);
    }
    advertise(wanted, p->source, true);
}

static void on_advert(const ipv6_packet_t *p)
{
    const uint8_t *address = p->payload + 8;
    const uint8_t advert_flags = p->payload[4];
    if (ipv6_owns(address, true)) {
        ipv6_on_duplicate(address);
        return;
    }
    const uint8_t *mac = mac_option(p->payload + SOLICIT_BYTES, p->length - SOLICIT_BYTES,
                                    OPTION_TARGET_MAC);
    uint8_t known[ETHERNET_ADDR_LEN];
    waiting_packet_t *waiting = NULL;
    const uint64_t flags = lock_ndp();
    neighbour_t *n = neighbour_locked(address);
    if (n != NULL && (mac != NULL || n->state != NEIGHBOUR_INCOMPLETE)) {
        const bool differs = mac != NULL && memcmp(n->mac, mac, ETHERNET_ADDR_LEN) != 0;
        const bool accept = n->state == NEIGHBOUR_INCOMPLETE || !differs ||
                            (advert_flags & ADVERT_OVERRIDE) != 0u;
        if (accept && mac != NULL) {
            memcpy(n->mac, mac, ETHERNET_ADDR_LEN);
        }
        if (!accept) {
            n->state = n->state == NEIGHBOUR_REACHABLE ? NEIGHBOUR_STALE : n->state;
        } else if ((advert_flags & ADVERT_SOLICITED) != 0u) {
            n->state = NEIGHBOUR_REACHABLE;
            n->due_ms = now_ms() + REACHABLE_MS;
        } else if (n->state == NEIGHBOUR_INCOMPLETE || differs) {
            n->state = NEIGHBOUR_STALE;
        }
        memcpy(known, n->mac, sizeof(known));
        waiting = take_waiting_locked(n);
    }
    unlock_ndp(flags);
    if (waiting != NULL) {
        send_waiting(waiting, known);
    }
}

static uint64_t until(uint32_t seconds)
{
    return seconds == UINT32_MAX ? FOREVER : now_ms() + (uint64_t)seconds * 1000u;
}

static void keep_timed(timed_address_t *list, uint32_t count, const uint8_t *bytes,
                       uint32_t seconds)
{
    const uint64_t now = now_ms();
    const uint64_t flags = lock_ndp();
    timed_address_t *slot = NULL;
    for (uint32_t i = 0u; i < count; ++i) {
        if (same(list[i].bytes, bytes)) {
            slot = &list[i];
            break;
        }
        if (slot == NULL && list[i].until_ms <= now) {
            slot = &list[i];
        }
    }
    if (slot != NULL) {
        memcpy(slot->bytes, bytes, NET_ADDRESS_BYTES);
        slot->until_ms = seconds != 0u ? until(seconds) : 0u;
    }
    unlock_ndp(flags);
}

static void on_prefix(const uint8_t *option)
{
    const uint8_t bits = option[2];
    const uint32_t valid = be32_at(option + 4);
    const uint32_t preferred = be32_at(option + 8);
    const uint8_t *prefix = option + 16;
    if (bits > 128u || ipv6_is_link_local(prefix) || prefix[0] == 0xFFu || preferred > valid) {
        return;
    }
    if ((option[3] & PREFIX_ON_LINK) != 0u) {
        const uint64_t now = now_ms();
        const uint64_t flags = lock_ndp();
        on_link_prefix_t *slot = NULL;
        for (uint32_t i = 0u; i < PREFIXES_MAX; ++i) {
            if (g_prefixes[i].bits == bits && same(g_prefixes[i].bytes, prefix)) {
                slot = &g_prefixes[i];
                break;
            }
            if (slot == NULL && g_prefixes[i].until_ms <= now) {
                slot = &g_prefixes[i];
            }
        }
        if (slot != NULL) {
            memcpy(slot->bytes, prefix, NET_ADDRESS_BYTES);
            slot->bits = bits;
            slot->until_ms = valid != 0u ? until(valid) : 0u;
        }
        unlock_ndp(flags);
    }
    if ((option[3] & PREFIX_AUTONOMOUS) != 0u && bits == 64u) {
        ipv6_autoconfigure(prefix, valid, preferred);
    }
}

static void on_router(const ipv6_packet_t *p)
{
    if (!ipv6_is_link_local(p->source) || p->length < 16u) {
        return;
    }
    const uint32_t lifetime = ((uint32_t)p->payload[6] << 8) | p->payload[7];
    const uint8_t *options = p->payload + 16;
    const uint32_t length = p->length - 16u;
    const uint8_t *mac = mac_option(options, length, OPTION_SOURCE_MAC);
    if (mac != NULL) {
        learn(p->source, mac);
    }
    keep_timed(g_routers, ROUTERS_MAX, p->source, lifetime);
    uint32_t at = 0u;
    const uint8_t *option;
    while ((option = next_option(options, length, &at)) != NULL) {
        if (option[0] == OPTION_PREFIX && option[1] == 4u) {
            on_prefix(option);
        } else if (option[0] == OPTION_MTU) {
            ipv6_set_link_mtu(be32_at(option + 4));
        } else if (option[0] == OPTION_DNS) {
            for (uint32_t i = 1u; i + 2u <= option[1]; i += 2u) {
                keep_timed(g_dns, DNS_MAX, option + i * 8u, be32_at(option + 4));
            }
        }
    }
    const uint64_t flags = lock_ndp();
    g_solicits_left = 0u;
    unlock_ndp(flags);
}

void ndp_receive(const ipv6_packet_t *p, const uint8_t mac[6])
{
    (void)mac;
    const uint8_t type = p->payload[0];
    if (type == TYPE_ROUTER_ADVERT) {
        on_router(p);
    } else if (p->length >= SOLICIT_BYTES && p->payload[8] != 0xFFu) {
        if (type == TYPE_NEIGHBOUR_SOLICIT) {
            on_solicit(p);
        } else if (type == TYPE_NEIGHBOUR_ADVERT) {
            on_advert(p);
        }
    }
}

static void report_lost(waiting_packet_t *waiting)
{
    for (waiting_packet_t *w = waiting; w != NULL; w = w->next) {
        const uint8_t *p = w->data;
        if (w->length < IPV6_HEADER_BYTES + 4u) {
            continue;
        }
        const uint32_t remote = net_address_intern(p + 24);
        const uint16_t local_port = (uint16_t)(((uint16_t)p[40] << 8) | p[41]);
        const uint16_t remote_port = (uint16_t)(((uint16_t)p[42] << 8) | p[43]);
        if (p[6] == TCP_PROTOCOL_NUMBER) {
            tcp_on_unreachable(remote, remote_port, local_port, NET_EHOSTUNREACH, 0u);
        } else if (p[6] == UDP_PROTOCOL_NUMBER) {
            udp_on_unreachable(remote, remote_port, local_port, NET_EHOSTUNREACH);
        }
    }
    free_waiting(waiting);
}

static void neighbour_timer(neighbour_t *n, uint64_t now)
{
    uint8_t address[NET_ADDRESS_BYTES];
    waiting_packet_t *lost = NULL;
    bool ask = false;
    bool unicast = false;
    const uint64_t flags = lock_ndp();
    if (n->state == NEIGHBOUR_REACHABLE && now >= n->due_ms) {
        n->state = NEIGHBOUR_STALE;
    } else if ((n->state == NEIGHBOUR_INCOMPLETE || n->state == NEIGHBOUR_PROBE) &&
               now >= n->due_ms) {
        if (n->probes >= PROBES_MAX) {
            lost = n->waiting;
            memset(n, 0, sizeof(*n));
        } else {
            ++n->probes;
            n->due_ms = now + 1000u;
            memcpy(address, n->bytes, NET_ADDRESS_BYTES);
            unicast = n->state == NEIGHBOUR_PROBE;
            ask = true;
        }
    }
    unlock_ndp(flags);
    if (ask) {
        solicit(address, unicast);
    }
    report_lost(lost);
}

void ndp_timer(uint64_t now)
{
    for (uint32_t i = 0u; i < NEIGHBOURS_MAX; ++i) {
        if (__atomic_load_n(&g_neighbours[i].state, __ATOMIC_RELAXED) != NEIGHBOUR_FREE) {
            neighbour_timer(&g_neighbours[i], now);
        }
    }
    const uint64_t flags = lock_ndp();
    const bool ask = g_solicits_left != 0u && now >= g_solicit_due_ms;
    if (ask) {
        --g_solicits_left;
        g_solicit_due_ms = now + SOLICIT_INTERVAL_MS;
    }
    unlock_ndp(flags);
    if (ask) {
        send_router_solicit();
    }
}

uint32_t ipv6_dns_servers(uint8_t (*out)[NET_ADDRESS_BYTES], uint32_t capacity)
{
    const uint64_t now = now_ms();
    uint32_t count = 0u;
    const uint64_t flags = lock_ndp();
    for (uint32_t i = 0u; i < DNS_MAX && count < capacity; ++i) {
        if (g_dns[i].until_ms > now) {
            memcpy(out[count++], g_dns[i].bytes, NET_ADDRESS_BYTES);
        }
    }
    unlock_ndp(flags);
    return count;
}
