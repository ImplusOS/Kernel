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
#define ROUTERS_MAX             16u
#define PREFIXES_MAX            32u
#define DNS_MAX                 6u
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
    uint32_t interface;
    uint8_t  bytes[NET_ADDRESS_BYTES];
    uint8_t  mac[ETHERNET_ADDR_LEN];
    uint8_t  probes;
    uint8_t  waiting_count;
    uint64_t due_ms;
    uint64_t used_ms;
    waiting_packet_t *waiting;
} neighbour_t;

typedef struct {
    uint32_t interface;
    uint8_t  bytes[NET_ADDRESS_BYTES];
    uint64_t until_ms;
} timed_address_t;

typedef struct {
    uint32_t interface;
    uint8_t  bytes[NET_ADDRESS_BYTES];
    uint8_t  bits;
    uint64_t until_ms;
} on_link_prefix_t;

static spinlock_t       g_ndp_lock;
static neighbour_t      g_neighbours[NEIGHBOURS_MAX];
static timed_address_t  g_routers[ROUTERS_MAX];
static timed_address_t  g_dns[DNS_MAX];
static on_link_prefix_t g_prefixes[PREFIXES_MAX];
static uint32_t         g_solicits_left[INTERFACE_MAX];
static uint64_t         g_solicit_due_ms[INTERFACE_MAX];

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

static neighbour_t *neighbour_locked(uint32_t interface, const uint8_t *bytes)
{
    for (uint32_t i = 0u; i < NEIGHBOURS_MAX; ++i) {
        if (g_neighbours[i].state != NEIGHBOUR_FREE && g_neighbours[i].interface == interface &&
            same(g_neighbours[i].bytes, bytes)) {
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

static neighbour_t *new_neighbour_locked(uint32_t interface, const uint8_t *bytes,
                                         waiting_packet_t **dropped)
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
    pick->interface = interface;
    memcpy(pick->bytes, bytes, NET_ADDRESS_BYTES);
    return pick;
}

static void put_mac_option(uint32_t interface, uint8_t *option, uint8_t type)
{
    option[0] = type;
    option[1] = 1u;
    (void)ethernet_get_mac(interface, option + 2);
}

static void put_address(uint8_t *field, const uint8_t *address)
{
    memcpy(field, address, NET_ADDRESS_BYTES);
    net_address_set_scope(field, 0u);
}

static void solicit(uint32_t interface, const uint8_t *address, bool unicast)
{
    uint8_t source[NET_ADDRESS_BYTES];
    uint8_t group[NET_ADDRESS_BYTES];
    uint8_t message[SOLICIT_BYTES + 8u];
    if (!ipv6_pick_source(address, interface, source)) {
        return;
    }
    memset(message, 0, sizeof(message));
    message[0] = TYPE_NEIGHBOUR_SOLICIT;
    put_address(message + 8, address);
    put_mac_option(interface, message + SOLICIT_BYTES, OPTION_SOURCE_MAC);
    ipv6_solicited_group(address, interface, group);
    icmpv6_send(interface, source, unicast ? address : group, IPV6_ND_HOP_LIMIT, message,
                sizeof(message));
}

void ndp_probe_own(uint32_t interface, const uint8_t *address)
{
    static const uint8_t none[NET_ADDRESS_BYTES];
    uint8_t group[NET_ADDRESS_BYTES];
    uint8_t message[SOLICIT_BYTES];
    memset(message, 0, sizeof(message));
    message[0] = TYPE_NEIGHBOUR_SOLICIT;
    put_address(message + 8, address);
    ipv6_solicited_group(address, interface, group);
    icmpv6_send(interface, none, group, IPV6_ND_HOP_LIMIT, message, sizeof(message));
}

static void send_router_solicit(uint32_t interface)
{
    uint8_t all_routers[NET_ADDRESS_BYTES] = { 0xFFu, 0x02u, [15] = 2u };
    uint8_t source[NET_ADDRESS_BYTES];
    uint8_t message[16];
    net_address_set_scope(all_routers, interface);
    if (!ipv6_pick_source(all_routers, interface, source)) {
        return;
    }
    memset(message, 0, sizeof(message));
    message[0] = TYPE_ROUTER_SOLICIT;
    put_mac_option(interface, message + 8, OPTION_SOURCE_MAC);
    icmpv6_send(interface, source, all_routers, IPV6_ND_HOP_LIMIT, message, sizeof(message));
}

void ndp_solicit_routers(uint32_t interface)
{
    const uint64_t flags = lock_ndp();
    g_solicits_left[interface] = SOLICITS_MAX;
    g_solicit_due_ms[interface] = 0u;
    unlock_ndp(flags);
}

static void forget_timed_locked(timed_address_t *list, uint32_t count, uint32_t interface)
{
    for (uint32_t i = 0u; i < count; ++i) {
        if (list[i].interface == interface) {
            memset(&list[i], 0, sizeof(list[i]));
        }
    }
}

void ndp_reset(uint32_t interface)
{
    const uint64_t flags = lock_ndp();
    for (uint32_t i = 0u; i < NEIGHBOURS_MAX; ++i) {
        if (g_neighbours[i].interface == interface) {
            free_waiting(g_neighbours[i].waiting);
            memset(&g_neighbours[i], 0, sizeof(g_neighbours[i]));
        }
    }
    for (uint32_t i = 0u; i < PREFIXES_MAX; ++i) {
        if (g_prefixes[i].interface == interface) {
            memset(&g_prefixes[i], 0, sizeof(g_prefixes[i]));
        }
    }
    forget_timed_locked(g_routers, ROUTERS_MAX, interface);
    forget_timed_locked(g_dns, DNS_MAX, interface);
    g_solicits_left[interface] = 0u;
    unlock_ndp(flags);
}

static uint32_t metric_on(uint32_t interface, uint32_t metric)
{
    return metric + (interface != ethernet_main() ? interface : 0u);
}

static ipv6_route_t prefix_route(const on_link_prefix_t *prefix)
{
    ipv6_route_t route = {
        .bits = prefix->bits, .interface = prefix->interface,
        .metric = metric_on(prefix->interface, IPV6_METRIC_LINK),
        .origin = IPV6_ROUTE_ADVERTISED,
    };
    memcpy(route.target, prefix->bytes, NET_ADDRESS_BYTES);
    return route;
}

static ipv6_route_t router_route(const timed_address_t *router)
{
    ipv6_route_t route = {
        .has_gateway = true, .interface = router->interface,
        .metric = metric_on(router->interface, IPV6_METRIC_DEFAULT),
        .origin = IPV6_ROUTE_ADVERTISED,
    };
    memcpy(route.gateway, router->bytes, NET_ADDRESS_BYTES);
    return route;
}

static bool answers_locked(const timed_address_t *router)
{
    const neighbour_t *n = neighbour_locked(router->interface, router->bytes);
    return n != NULL && n->state != NEIGHBOUR_INCOMPLETE;
}

static void router_locked(uint64_t now, uint32_t only, ipv6_route_t *best)
{
    ipv6_route_t silent = { .interface = INTERFACE_NONE };
    ipv6_route_t good = { .interface = INTERFACE_NONE };
    for (uint32_t i = 0u; i < ROUTERS_MAX; ++i) {
        if (g_routers[i].until_ms > now &&
            (only == INTERFACE_NONE || only == g_routers[i].interface)) {
            const ipv6_route_t route = router_route(&g_routers[i]);
            ipv6_route_consider(&route, answers_locked(&g_routers[i]) ? &good : &silent);
        }
    }
    if (good.interface != INTERFACE_NONE) {
        ipv6_route_consider(&good, best);
    } else if (silent.interface != INTERFACE_NONE) {
        ipv6_route_consider(&silent, best);
    }
}

void ndp_route(const uint8_t *target, uint32_t only, ipv6_route_t *best)
{
    const uint64_t now = now_ms();
    const uint64_t flags = lock_ndp();
    for (uint32_t i = 0u; i < PREFIXES_MAX; ++i) {
        const on_link_prefix_t *prefix = &g_prefixes[i];
        if (prefix->until_ms > now && (only == INTERFACE_NONE || only == prefix->interface) &&
            ipv6_prefix_covers(prefix->bytes, prefix->bits, target)) {
            const ipv6_route_t route = prefix_route(prefix);
            ipv6_route_consider(&route, best);
        }
    }
    if (best->interface == INTERFACE_NONE || best->bits == 0u) {
        router_locked(now, only, best);
    }
    unlock_ndp(flags);
}

uint32_t ndp_list_routes(ipv6_route_t *out, uint32_t capacity)
{
    const uint64_t now = now_ms();
    uint32_t count = 0u;
    const uint64_t flags = lock_ndp();
    for (uint32_t i = 0u; i < PREFIXES_MAX && count < capacity; ++i) {
        if (g_prefixes[i].until_ms > now) {
            out[count++] = prefix_route(&g_prefixes[i]);
        }
    }
    for (uint32_t i = 0u; i < ROUTERS_MAX && count < capacity; ++i) {
        if (g_routers[i].until_ms > now) {
            out[count++] = router_route(&g_routers[i]);
        }
    }
    unlock_ndp(flags);
    return count;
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

static int32_t transmit_unicast(const ipv6_way_t *way, const uint8_t *packet, uint16_t length)
{
    waiting_packet_t *copy = NULL;
    for (;;) {
        uint8_t mac[ETHERNET_ADDR_LEN];
        waiting_packet_t *dropped = NULL;
        bool ready = false;
        bool ask = false;
        const uint64_t now = now_ms();
        const uint64_t flags = lock_ndp();
        neighbour_t *n = neighbour_locked(way->interface, way->hop);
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
                n = new_neighbour_locked(way->interface, way->hop, &dropped);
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
            solicit(way->interface, way->hop, false);
        }
        if (ready) {
            free(copy);
            return ethernet_send(way->interface, IPV6_ETHERNET_TYPE, mac, packet, length)
                       ? 0 : -NET_ENOBUFS;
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

int32_t ndp_transmit(const ipv6_way_t *way, const uint8_t *packet, uint16_t length)
{
    if (!ethernet_has(way->interface)) {
        return interface_send(way->interface, packet, length) ? 0 : -NET_ENOBUFS;
    }
    if (way->hop[0] != 0xFFu) {
        return transmit_unicast(way, packet, length);
    }
    const uint8_t mac[ETHERNET_ADDR_LEN] = {
        0x33u, 0x33u, way->hop[12], way->hop[13], way->hop[14], way->hop[15],
    };
    return ethernet_send(way->interface, IPV6_ETHERNET_TYPE, mac, packet, length)
               ? 0 : -NET_ENOBUFS;
}

static void send_waiting(uint32_t interface, waiting_packet_t *packet,
                         const uint8_t mac[ETHERNET_ADDR_LEN])
{
    for (waiting_packet_t *p = packet; p != NULL; p = p->next) {
        (void)ethernet_send(interface, IPV6_ETHERNET_TYPE, mac, p->data, p->length);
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

static void learn(uint32_t interface, const uint8_t *address,
                  const uint8_t mac[ETHERNET_ADDR_LEN])
{
    static const uint8_t none[NET_ADDRESS_BYTES];
    if (same(address, none) || address[0] == 0xFFu || (mac[0] & 1u) != 0u) {
        return;
    }
    waiting_packet_t *dropped = NULL;
    const uint64_t flags = lock_ndp();
    neighbour_t *n = neighbour_locked(interface, address);
    if (n == NULL) {
        n = new_neighbour_locked(interface, address, &dropped);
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
    send_waiting(interface, waiting, mac);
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

static void advertise(uint32_t interface, const uint8_t *address, const uint8_t *to,
                      bool solicited)
{
    uint8_t message[SOLICIT_BYTES + 8u];
    memset(message, 0, sizeof(message));
    message[0] = TYPE_NEIGHBOUR_ADVERT;
    message[4] = (uint8_t)(ADVERT_OVERRIDE | (solicited ? ADVERT_SOLICITED : 0u));
    put_address(message + 8, address);
    put_mac_option(interface, message + SOLICIT_BYTES, OPTION_TARGET_MAC);
    icmpv6_send(interface, address, to, IPV6_ND_HOP_LIMIT, message, sizeof(message));
}

static void on_solicit(const ipv6_packet_t *p)
{
    static const uint8_t none[NET_ADDRESS_BYTES];
    uint8_t all_nodes[NET_ADDRESS_BYTES] = { 0xFFu, 0x02u, [15] = 1u };
    uint8_t wanted[NET_ADDRESS_BYTES];
    net_address_set_scope(all_nodes, p->interface);
    memcpy(wanted, p->payload + 8, sizeof(wanted));
    net_address_set_scope(wanted, p->interface);
    const bool probing = same(p->source, none);
    if (!ipv6_owns(wanted, p->interface, false)) {
        if (probing) {
            ipv6_on_duplicate(p->interface, wanted);
        }
        return;
    }
    if (probing) {
        advertise(p->interface, wanted, all_nodes, false);
        return;
    }
    const uint8_t *mac = mac_option(p->payload + SOLICIT_BYTES, p->length - SOLICIT_BYTES,
                                    OPTION_SOURCE_MAC);
    if (mac != NULL) {
        learn(p->interface, p->source, mac);
    }
    advertise(p->interface, wanted, p->source, true);
}

static void on_advert(const ipv6_packet_t *p)
{
    uint8_t address[NET_ADDRESS_BYTES];
    memcpy(address, p->payload + 8, sizeof(address));
    net_address_set_scope(address, p->interface);
    const uint8_t advert_flags = p->payload[4];
    if (ipv6_owns(address, p->interface, true)) {
        ipv6_on_duplicate(p->interface, address);
        return;
    }
    const uint8_t *mac = mac_option(p->payload + SOLICIT_BYTES, p->length - SOLICIT_BYTES,
                                    OPTION_TARGET_MAC);
    uint8_t known[ETHERNET_ADDR_LEN];
    waiting_packet_t *waiting = NULL;
    const uint64_t flags = lock_ndp();
    neighbour_t *n = neighbour_locked(p->interface, address);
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
        send_waiting(p->interface, waiting, known);
    }
}

static uint64_t until(uint32_t seconds)
{
    return seconds == UINT32_MAX ? FOREVER : now_ms() + (uint64_t)seconds * 1000u;
}

static void keep_timed(timed_address_t *list, uint32_t count, uint32_t interface,
                       const uint8_t *bytes, uint32_t seconds)
{
    const uint64_t now = now_ms();
    const uint64_t flags = lock_ndp();
    timed_address_t *slot = NULL;
    for (uint32_t i = 0u; i < count; ++i) {
        if (list[i].interface == interface && same(list[i].bytes, bytes)) {
            slot = &list[i];
            break;
        }
        if (slot == NULL && list[i].until_ms <= now) {
            slot = &list[i];
        }
    }
    if (slot != NULL) {
        slot->interface = interface;
        memcpy(slot->bytes, bytes, NET_ADDRESS_BYTES);
        slot->until_ms = seconds != 0u ? until(seconds) : 0u;
    }
    unlock_ndp(flags);
}

static void on_prefix(uint32_t interface, const uint8_t *option)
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
            if (g_prefixes[i].interface == interface && g_prefixes[i].bits == bits &&
                same(g_prefixes[i].bytes, prefix)) {
                slot = &g_prefixes[i];
                break;
            }
            if (slot == NULL && g_prefixes[i].until_ms <= now) {
                slot = &g_prefixes[i];
            }
        }
        if (slot != NULL) {
            slot->interface = interface;
            memcpy(slot->bytes, prefix, NET_ADDRESS_BYTES);
            slot->bits = bits;
            slot->until_ms = valid != 0u ? until(valid) : 0u;
        }
        unlock_ndp(flags);
    }
    if ((option[3] & PREFIX_AUTONOMOUS) != 0u && bits == 64u) {
        ipv6_autoconfigure(interface, prefix, valid, preferred);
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
        learn(p->interface, p->source, mac);
    }
    keep_timed(g_routers, ROUTERS_MAX, p->interface, p->source, lifetime);
    uint32_t at = 0u;
    const uint8_t *option;
    while ((option = next_option(options, length, &at)) != NULL) {
        if (option[0] == OPTION_PREFIX && option[1] == 4u) {
            on_prefix(p->interface, option);
        } else if (option[0] == OPTION_MTU) {
            ipv6_set_link_mtu(p->interface, be32_at(option + 4));
        } else if (option[0] == OPTION_DNS) {
            for (uint32_t i = 1u; i + 2u <= option[1]; i += 2u) {
                keep_timed(g_dns, DNS_MAX, p->interface, option + i * 8u, be32_at(option + 4));
            }
        }
    }
    const uint64_t flags = lock_ndp();
    g_solicits_left[p->interface] = 0u;
    unlock_ndp(flags);
}

void ndp_receive(const ipv6_packet_t *p)
{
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

static void report_lost(uint32_t interface, waiting_packet_t *waiting)
{
    for (waiting_packet_t *w = waiting; w != NULL; w = w->next) {
        const uint8_t *p = w->data;
        if (w->length < IPV6_HEADER_BYTES + 4u) {
            continue;
        }
        const uint32_t remote = net_address_intern_on(p + 24, interface);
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
    const uint32_t interface = n->interface;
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
        solicit(interface, address, unicast);
    }
    report_lost(interface, lost);
}

void ndp_timer(uint64_t now)
{
    for (uint32_t i = 0u; i < NEIGHBOURS_MAX; ++i) {
        if (__atomic_load_n(&g_neighbours[i].state, __ATOMIC_RELAXED) != NEIGHBOUR_FREE) {
            neighbour_timer(&g_neighbours[i], now);
        }
    }
    for (uint32_t i = INTERFACE_ETHERNET; i < INTERFACE_MAX; ++i) {
        const uint64_t flags = lock_ndp();
        const bool ask = g_solicits_left[i] != 0u && now >= g_solicit_due_ms[i];
        if (ask) {
            --g_solicits_left[i];
            g_solicit_due_ms[i] = now + SOLICIT_INTERVAL_MS;
        }
        unlock_ndp(flags);
        if (ask) {
            send_router_solicit(i);
        }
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
