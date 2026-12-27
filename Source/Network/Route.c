#include "Network/Route.h"

#include "Core/Sync/Spinlock.h"
#include "Network/NetworkErrors.h"

#include <stddef.h>
#include <string.h>

static spinlock_t g_route_lock;
static route_t g_routes[ROUTES_MAX];
static uint32_t g_route_count;

static uint64_t enter(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_route_lock);
    return flags;
}

static void leave(uint64_t flags)
{
    spinlock_unlock(&g_route_lock);
    irq_restore(flags);
}

static bool goes_first(const route_t *a, const route_t *b)
{
    return a->mask != b->mask ? a->mask > b->mask : a->metric < b->metric;
}

static void take_out_locked(uint32_t at)
{
    --g_route_count;
    memmove(&g_routes[at], &g_routes[at + 1u], (g_route_count - at) * sizeof(g_routes[0]));
}

static bool same_place(const route_t *a, const route_t *b)
{
    return a->target == b->target && a->mask == b->mask && a->metric == b->metric;
}

int32_t route_add(const route_t *route, bool replace)
{
    if ((route->target & ~route->mask) != 0u || (~route->mask & (~route->mask + 1u)) != 0u) {
        return -NET_EINVAL;
    }
    int32_t result = 0;
    const uint64_t flags = enter();
    for (uint32_t i = 0; i < g_route_count; ++i) {
        if (same_place(&g_routes[i], route)) {
            if (!replace) {
                result = -NET_EEXIST;
            } else {
                take_out_locked(i);
            }
            break;
        }
    }
    if (result == 0 && g_route_count == ROUTES_MAX) {
        result = -NET_ENOBUFS;
    }
    if (result == 0) {
        uint32_t at = 0;
        while (at < g_route_count && !goes_first(route, &g_routes[at])) {
            ++at;
        }
        memmove(&g_routes[at + 1u], &g_routes[at], (g_route_count - at) * sizeof(g_routes[0]));
        g_routes[at] = *route;
        ++g_route_count;
    }
    leave(flags);
    return result;
}

int32_t route_remove(const route_t *route)
{
    int32_t result = -NET_ESRCH;
    const uint64_t flags = enter();
    for (uint32_t i = 0; i < g_route_count && result != 0; ++i) {
        const route_t *own = &g_routes[i];
        if (own->target == route->target && own->mask == route->mask &&
            (route->metric == 0u || route->metric == own->metric) &&
            (route->gateway == 0u || route->gateway == own->gateway) &&
            (route->index == 0u || route->index == own->index)) {
            take_out_locked(i);
            result = 0;
        }
    }
    leave(flags);
    return result;
}

static void forget(uint32_t index, bool any_origin, route_origin_t origin)
{
    const uint64_t flags = enter();
    for (uint32_t i = 0; i < g_route_count;) {
        if (g_routes[i].index == index && (any_origin || g_routes[i].origin == origin)) {
            take_out_locked(i);
        } else {
            ++i;
        }
    }
    leave(flags);
}

void route_forget_interface(uint32_t index)
{
    forget(index, true, ROUTE_USER);
}

void route_forget_origin(uint32_t index, route_origin_t origin)
{
    forget(index, false, origin);
}

bool route_find(uint32_t destination, uint32_t only_index, route_t *out)
{
    bool found = false;
    const uint64_t flags = enter();
    for (uint32_t i = 0; i < g_route_count && !found; ++i) {
        const route_t *route = &g_routes[i];
        if ((destination & route->mask) == route->target &&
            (only_index == 0u || only_index == route->index)) {
            *out = *route;
            found = true;
        }
    }
    leave(flags);
    return found;
}

uint32_t route_list(route_t *out, uint32_t capacity)
{
    const uint64_t flags = enter();
    const uint32_t count = g_route_count < capacity ? g_route_count : capacity;
    memcpy(out, g_routes, count * sizeof(*out));
    leave(flags);
    return count;
}
