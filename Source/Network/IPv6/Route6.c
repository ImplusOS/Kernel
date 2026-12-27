#include "Network/IPv6/IPv6_Internal.h"

#include <string.h>

#include "Core/Sync/Spinlock.h"
#include "Network/Ethernet/Ethernet.h"
#include "Network/NetworkErrors.h"

static spinlock_t   g_route_lock;
static ipv6_route_t g_routes[IPV6_ROUTES_MAX];
static uint32_t     g_route_count;

static uint64_t lock_routes(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_route_lock);
    return flags;
}

static void unlock_routes(uint64_t flags)
{
    spinlock_unlock(&g_route_lock);
    irq_restore(flags);
}

bool ipv6_prefix_covers(const uint8_t *prefix, uint32_t bits, const uint8_t *address)
{
    const uint32_t whole = bits / 8u;
    if (memcmp(prefix, address, whole) != 0) {
        return false;
    }
    const uint32_t rest = bits % 8u;
    return rest == 0u || ((prefix[whole] ^ address[whole]) >> (8u - rest)) == 0u;
}

void ipv6_route_consider(const ipv6_route_t *route, ipv6_route_t *best)
{
    if (best->interface == INTERFACE_NONE || route->bits > best->bits ||
        (route->bits == best->bits && route->metric < best->metric)) {
        *best = *route;
    }
}

static bool same_target(const ipv6_route_t *a, const ipv6_route_t *b)
{
    return a->bits == b->bits && memcmp(a->target, b->target, NET_ADDRESS_BYTES) == 0;
}

static bool same_gateway(const ipv6_route_t *a, const ipv6_route_t *b)
{
    return a->has_gateway == b->has_gateway &&
           memcmp(a->gateway, b->gateway, NET_ADDRESS_BYTES) == 0;
}

static bool gateway_is_near(const ipv6_route_t *route)
{
    ipv6_route_t towards;
    const uint32_t scope = net_address_scope(route->gateway);
    if (route->gateway[0] == 0xFFu) {
        return false;
    }
    return scope != 0u ? scope == route->interface
                       : ipv6_route_find(route->gateway, route->interface, &towards) &&
                             !towards.has_gateway;
}

int32_t ipv6_route_add(const ipv6_route_t *route, bool replace)
{
    if (route->bits > 128u || route->target[0] == 0xFFu || net_address_scope(route->target) != 0u) {
        return -NET_EINVAL;
    }
    if (ipv6_link_mtu(route->interface) == 0u) {
        return -NET_ENODEV;
    }
    if (route->has_gateway && ethernet_has(route->interface) && !gateway_is_near(route)) {
        return -NET_EHOSTUNREACH;
    }
    int32_t result = -NET_ENOBUFS;
    const uint64_t flags = lock_routes();
    ipv6_route_t *slot = NULL;
    for (uint32_t i = 0u; i < g_route_count && slot == NULL; ++i) {
        if (same_target(&g_routes[i], route) && g_routes[i].metric == route->metric) {
            slot = &g_routes[i];
        }
    }
    if (slot != NULL && !replace) {
        result = -NET_EEXIST;
    } else if (slot != NULL || g_route_count < IPV6_ROUTES_MAX) {
        slot = slot != NULL ? slot : &g_routes[g_route_count++];
        *slot = *route;
        result = 0;
    }
    unlock_routes(flags);
    return result;
}

static void take_out_locked(uint32_t at)
{
    --g_route_count;
    memmove(&g_routes[at], &g_routes[at + 1u], (g_route_count - at) * sizeof(g_routes[0]));
}

int32_t ipv6_route_remove(const ipv6_route_t *route)
{
    int32_t result = -NET_ESRCH;
    const uint64_t flags = lock_routes();
    for (uint32_t i = 0u; i < g_route_count && result != 0; ++i) {
        const ipv6_route_t *own = &g_routes[i];
        if (same_target(own, route) &&
            (route->metric == 0u || route->metric == own->metric) &&
            (!route->has_gateway || same_gateway(route, own)) &&
            (route->interface == INTERFACE_NONE || route->interface == own->interface)) {
            take_out_locked(i);
            result = 0;
        }
    }
    unlock_routes(flags);
    return result;
}

void ipv6_route_forget(uint32_t interface)
{
    const uint64_t flags = lock_routes();
    for (uint32_t i = 0u; i < g_route_count;) {
        if (g_routes[i].interface == interface) {
            take_out_locked(i);
        } else {
            ++i;
        }
    }
    unlock_routes(flags);
}

bool ipv6_route_find(const uint8_t target[NET_ADDRESS_BYTES], uint32_t interface,
                     ipv6_route_t *out)
{
    memset(out, 0, sizeof(*out));
    const uint64_t flags = lock_routes();
    for (uint32_t i = 0u; i < g_route_count; ++i) {
        const ipv6_route_t *route = &g_routes[i];
        if ((interface == INTERFACE_NONE || interface == route->interface) &&
            ipv6_prefix_covers(route->target, route->bits, target)) {
            ipv6_route_consider(route, out);
        }
    }
    unlock_routes(flags);
    ipv6_address_route(target, interface, out);
    ndp_route(target, interface, out);
    return out->interface != INTERFACE_NONE;
}

uint32_t ipv6_route_list(ipv6_route_t *out, uint32_t capacity)
{
    uint32_t count = ipv6_list_address_routes(out, capacity);
    count += ndp_list_routes(out + count, capacity - count);
    const uint64_t flags = lock_routes();
    for (uint32_t i = 0u; i < g_route_count && count < capacity; ++i) {
        out[count++] = g_routes[i];
    }
    unlock_routes(flags);
    return count;
}

bool ipv6_find_way(const uint8_t *target, uint32_t only, ipv6_way_t *way)
{
    ipv6_route_t route;
    const uint32_t scope = net_address_scope(target);
    memcpy(way->hop, target, NET_ADDRESS_BYTES);
    if (scope != 0u) {
        if (only != INTERFACE_NONE && only != scope) {
            return false;
        }
        way->interface = scope;
    } else if (target[0] == 0xFFu) {
        way->interface = only != INTERFACE_NONE ? only : ethernet_main();
    } else {
        if (!ipv6_route_find(target, only, &route)) {
            return false;
        }
        way->interface = route.interface;
        if (route.has_gateway) {
            memcpy(way->hop, route.gateway, NET_ADDRESS_BYTES);
        }
    }
    way->mtu = ipv6_link_mtu(way->interface);
    return way->mtu != 0u;
}
