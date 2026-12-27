#include "Network/IPv6/IPv6_Internal.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Random/Random.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Timer/Timer.h"
#include "Network/Ethernet/Ethernet.h"
#include "Network/NetworkErrors.h"

#define GROUPS_MAX          64u
#define EXTENSIONS_MAX      8u
#define FRAGMENT_HEADER     8u
#define PACKET_MAX          1500u
#define LIFETIME_FOREVER    UINT32_MAX
#define NEVER               UINT64_MAX
#define TWO_HOURS_S         7200u
#define PREFIX_BYTES        8u

typedef struct {
    bool     used;
    bool     tentative;
    bool     manual;
    uint8_t  prefix;
    uint32_t interface;
    uint8_t  bytes[NET_ADDRESS_BYTES];
    uint32_t token;
    uint64_t probed_ms;
    uint64_t valid_until_ms;
    uint64_t preferred_until_ms;
} own_address_t;

typedef struct {
    uint8_t  bytes[NET_ADDRESS_BYTES];
    uint32_t users;
} group_t;

typedef struct {
    bool     up;
    bool     ready;
    uint8_t  hardware_id[PREFIX_BYTES];
    uint8_t  private_id[PREFIX_BYTES];
    uint16_t advertised_mtu;
} link_t;

static spinlock_t    g_ipv6_lock;
static own_address_t g_own[IPV6_ADDRESSES_MAX];
static group_t       g_groups[GROUPS_MAX];
static link_t        g_links[INTERFACE_MAX];
static uint32_t      g_fragment_ident;

static uint64_t now_ms(void)
{
    return timer_monotonic_ns() / 1000000ull;
}

static uint64_t lock_ipv6(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_ipv6_lock);
    return flags;
}

static void unlock_ipv6(uint64_t flags)
{
    spinlock_unlock(&g_ipv6_lock);
    irq_restore(flags);
}

bool ipv6_is_link_local(const uint8_t *bytes)
{
    return bytes[0] == 0xFEu && (bytes[1] & 0xC0u) == 0x80u;
}

static uint32_t scope_of(const uint8_t *bytes)
{
    if (bytes[0] == 0xFFu) {
        return bytes[1] & 0x0Fu;
    }
    if (ipv6_is_link_local(bytes)) {
        return 2u;
    }
    return bytes[0] == 0xFEu && (bytes[1] & 0xC0u) == 0xC0u ? 5u : 14u;
}

uint16_t ipv6_link_mtu(uint32_t interface)
{
    interface_t about;
    if (interface >= INTERFACE_MAX || !interface_get(interface, &about) || !about.up ||
        about.mtu < IPV6_MTU_MIN) {
        return 0u;
    }
    const uint16_t advertised = __atomic_load_n(&g_links[interface].advertised_mtu,
                                                __ATOMIC_RELAXED);
    return advertised != 0u && advertised < about.mtu ? advertised : (uint16_t)about.mtu;
}

void ipv6_set_link_mtu(uint32_t interface, uint32_t mtu)
{
    if (interface < INTERFACE_MAX && mtu >= IPV6_MTU_MIN && mtu <= IPV4_MTU) {
        __atomic_store_n(&g_links[interface].advertised_mtu, (uint16_t)mtu, __ATOMIC_RELAXED);
    }
}

static own_address_t *own_locked(uint32_t interface, const uint8_t *bytes)
{
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX; ++i) {
        if (g_own[i].used && g_own[i].interface == interface &&
            memcmp(g_own[i].bytes, bytes, NET_ADDRESS_BYTES) == 0) {
            return &g_own[i];
        }
    }
    return NULL;
}

bool ipv6_owns(const uint8_t *bytes, uint32_t interface, bool include_tentative)
{
    const uint64_t flags = lock_ipv6();
    const own_address_t *own = own_locked(interface, bytes);
    const bool found = own != NULL && (include_tentative || !own->tentative);
    unlock_ipv6(flags);
    return found;
}

bool ipv6_is_own_address(uint32_t address)
{
    if (address == NET_LOOPBACK_V6) {
        return true;
    }
    bool found = false;
    const uint64_t flags = lock_ipv6();
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX && !found; ++i) {
        found = g_own[i].used && !g_own[i].tentative && g_own[i].token == address;
    }
    unlock_ipv6(flags);
    return found;
}

uint32_t ipv6_interface_of(uint32_t address)
{
    uint32_t interface = net_address_interface(address);
    const uint64_t flags = lock_ipv6();
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX && interface == INTERFACE_NONE; ++i) {
        interface = g_own[i].used && g_own[i].token == address ? g_own[i].interface : interface;
    }
    unlock_ipv6(flags);
    return interface;
}

static uint32_t common_bits(const uint8_t *a, const uint8_t *b)
{
    uint32_t bits = 0u;
    while (bits < 128u &&
           ((a[bits / 8u] ^ b[bits / 8u]) & (0x80u >> (bits % 8u))) == 0u) {
        ++bits;
    }
    return bits;
}

static uint32_t source_score(const own_address_t *own, const uint8_t *target,
                             uint32_t interface, uint64_t now)
{
    const uint32_t have = scope_of(own->bytes);
    const uint32_t want = scope_of(target);
    uint32_t score = common_bits(own->bytes, target) + 1u;
    score += own->preferred_until_ms > now ? 1000u : 0u;
    score += own->interface == interface ? 500u : 0u;
    if (have == want) {
        score += 4000u;
    } else if (have > want) {
        score += 2000u;
    }
    return score;
}

static const own_address_t *best_source_locked(const uint8_t *target, uint32_t interface)
{
    const uint64_t now = now_ms();
    const bool link_only = scope_of(target) <= 2u;
    const own_address_t *best = NULL;
    uint32_t best_score = 0u;
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX; ++i) {
        const own_address_t *own = &g_own[i];
        if (!own->used || own->tentative || (link_only && own->interface != interface) ||
            (!link_only && ipv6_is_link_local(own->bytes))) {
            continue;
        }
        const uint32_t score = source_score(own, target, interface, now);
        if (score > best_score) {
            best = own;
            best_score = score;
        }
    }
    return best;
}

bool ipv6_pick_source(const uint8_t *target, uint32_t interface, uint8_t out[NET_ADDRESS_BYTES])
{
    const uint64_t flags = lock_ipv6();
    const own_address_t *own = best_source_locked(target, interface);
    if (own != NULL) {
        memcpy(out, own->bytes, NET_ADDRESS_BYTES);
    }
    unlock_ipv6(flags);
    return own != NULL;
}

static uint32_t source_token(const uint8_t *target, uint32_t interface)
{
    const uint64_t flags = lock_ipv6();
    const own_address_t *own = best_source_locked(target, interface);
    const uint32_t token = own != NULL ? own->token : 0u;
    unlock_ipv6(flags);
    return token;
}

static bool stays_here(uint32_t target, uint32_t interface)
{
    const uint32_t scope = net_address_interface(target);
    return net_address_is_v6_multicast(target) &&
           (scope != INTERFACE_NONE ? scope : interface) == INTERFACE_LOOPBACK;
}

uint32_t ipv6_source_on(uint32_t target, uint32_t interface)
{
    uint8_t bytes[NET_ADDRESS_BYTES];
    ipv6_way_t way;
    if (ipv6_is_own_address(target)) {
        return target;
    }
    if (stays_here(target, interface)) {
        return NET_LOOPBACK_V6;
    }
    return net_address_get_scoped(target, bytes) && ipv6_find_way(bytes, interface, &way)
               ? source_token(bytes, way.interface) : 0u;
}

static uint32_t path_mtu(uint32_t target, uint32_t link)
{
    const uint32_t path = net_address_path_mtu(target);
    return path != 0u && path < link ? path : link;
}

uint16_t ipv6_path_mtu(uint32_t target, uint32_t interface)
{
    uint8_t bytes[NET_ADDRESS_BYTES];
    ipv6_way_t way;
    return !ipv6_is_own_address(target) && net_address_get_scoped(target, bytes) &&
                   ipv6_find_way(bytes, interface, &way)
               ? (uint16_t)path_mtu(target, way.mtu) : IPV4_MTU;
}

static group_t *group_locked(const uint8_t *bytes)
{
    for (uint32_t i = 0u; i < GROUPS_MAX; ++i) {
        if (g_groups[i].users != 0u &&
            memcmp(g_groups[i].bytes, bytes, NET_ADDRESS_BYTES) == 0) {
            return &g_groups[i];
        }
    }
    return NULL;
}

static int32_t join_bytes(const uint8_t *bytes)
{
    bool first = false;
    const uint64_t flags = lock_ipv6();
    group_t *group = group_locked(bytes);
    for (uint32_t i = 0u; group == NULL && i < GROUPS_MAX; ++i) {
        if (g_groups[i].users == 0u) {
            group = &g_groups[i];
            memcpy(group->bytes, bytes, NET_ADDRESS_BYTES);
            first = true;
        }
    }
    if (group != NULL) {
        ++group->users;
    }
    unlock_ipv6(flags);
    if (first) {
        icmpv6_report_group(bytes, true);
    }
    return group != NULL ? 0 : -NET_ENOBUFS;
}

static void leave_bytes(const uint8_t *bytes)
{
    const uint64_t flags = lock_ipv6();
    group_t *group = group_locked(bytes);
    const bool last = group != NULL && --group->users == 0u;
    unlock_ipv6(flags);
    if (last) {
        icmpv6_report_group(bytes, false);
    }
}

bool ipv6_joined_bytes(const uint8_t *group)
{
    static const uint8_t all_nodes[NET_ADDRESS_BYTES] = { 0xFFu, 0x02u, [15] = 1u };
    uint8_t plain[NET_ADDRESS_BYTES];
    memcpy(plain, group, sizeof(plain));
    net_address_set_scope(plain, 0u);
    if (memcmp(plain, all_nodes, sizeof(all_nodes)) == 0) {
        return true;
    }
    const uint64_t flags = lock_ipv6();
    const bool joined = group_locked(group) != NULL;
    unlock_ipv6(flags);
    return joined;
}

static uint32_t group_interface(const uint8_t *group)
{
    const uint32_t scope = net_address_scope(group);
    return scope != 0u ? scope : ethernet_main();
}

void ipv6_report_all_groups(uint32_t interface)
{
    for (uint32_t i = 0u; i < GROUPS_MAX; ++i) {
        uint8_t bytes[NET_ADDRESS_BYTES];
        const uint64_t flags = lock_ipv6();
        const bool used = g_groups[i].users != 0u;
        memcpy(bytes, g_groups[i].bytes, NET_ADDRESS_BYTES);
        unlock_ipv6(flags);
        if (used && group_interface(bytes) == interface) {
            icmpv6_report_group(bytes, true);
        }
    }
}

int32_t ipv6_multicast_join(uint32_t group)
{
    uint8_t bytes[NET_ADDRESS_BYTES];
    return net_address_get_scoped(group, bytes) && bytes[0] == 0xFFu ? join_bytes(bytes) : -NET_EINVAL;
}

void ipv6_multicast_leave(uint32_t group)
{
    uint8_t bytes[NET_ADDRESS_BYTES];
    if (net_address_get_scoped(group, bytes)) {
        leave_bytes(bytes);
    }
}

bool ipv6_multicast_joined(uint32_t group)
{
    uint8_t bytes[NET_ADDRESS_BYTES];
    return net_address_get_scoped(group, bytes) && ipv6_joined_bytes(bytes);
}

void ipv6_solicited_group(const uint8_t *address, uint32_t interface,
                          uint8_t out[NET_ADDRESS_BYTES])
{
    static const uint8_t start[13] = { 0xFFu, 0x02u, [11] = 1u, [12] = 0xFFu };
    memcpy(out, start, sizeof(start));
    memcpy(out + 13, address + 13, 3u);
    net_address_set_scope(out, interface);
}

static uint64_t until(uint32_t seconds, uint64_t now)
{
    return seconds == LIFETIME_FOREVER ? NEVER : now + (uint64_t)seconds * 1000u;
}

typedef struct {
    uint32_t interface;
    const uint8_t *bytes;
    uint8_t  prefix;
    bool     manual;
    bool     unchecked;
    uint32_t valid_s;
    uint32_t preferred_s;
} new_address_t;

static int32_t add_address(const new_address_t *wanted)
{
    const uint32_t token = net_address_intern_scoped(wanted->bytes);
    if (token == 0u) {
        return -NET_ENOBUFS;
    }
    net_address_pin(token);
    const uint64_t now = now_ms();
    int32_t result = -NET_ENOBUFS;
    const uint64_t flags = lock_ipv6();
    if (own_locked(wanted->interface, wanted->bytes) != NULL) {
        result = -NET_EEXIST;
    }
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX && result == -NET_ENOBUFS; ++i) {
        own_address_t *own = &g_own[i];
        if (!own->used) {
            *own = (own_address_t){
                .used = true, .tentative = !wanted->unchecked, .manual = wanted->manual,
                .prefix = wanted->prefix, .interface = wanted->interface, .token = token,
                .probed_ms = now, .valid_until_ms = until(wanted->valid_s, now),
                .preferred_until_ms = until(wanted->preferred_s, now),
            };
            memcpy(own->bytes, wanted->bytes, NET_ADDRESS_BYTES);
            result = 0;
        }
    }
    unlock_ipv6(flags);
    if (result == 0 && ethernet_has(wanted->interface)) {
        uint8_t group[NET_ADDRESS_BYTES];
        ipv6_solicited_group(wanted->bytes, wanted->interface, group);
        (void)join_bytes(group);
        if (!wanted->unchecked) {
            ndp_probe_own(wanted->interface, wanted->bytes);
        }
    }
    return result;
}

void ipv6_autoconfigure(uint32_t interface, const uint8_t *prefix, uint32_t valid_s,
                        uint32_t preferred_s)
{
    uint8_t bytes[NET_ADDRESS_BYTES];
    const uint64_t now = now_ms();
    memcpy(bytes, prefix, PREFIX_BYTES);
    const uint64_t flags = lock_ipv6();
    const link_t *link = &g_links[interface];
    memcpy(bytes + PREFIX_BYTES,
           ipv6_is_link_local(prefix) ? link->hardware_id : link->private_id, PREFIX_BYTES);
    net_address_set_scope(bytes, interface);
    own_address_t *own = own_locked(interface, bytes);
    if (own != NULL && !own->manual) {
        const uint64_t left_ms = own->valid_until_ms > now ? own->valid_until_ms - now : 0u;
        own->preferred_until_ms = until(preferred_s, now);
        if (valid_s > TWO_HOURS_S || (uint64_t)valid_s * 1000u > left_ms) {
            own->valid_until_ms = until(valid_s, now);
        } else if (left_ms > TWO_HOURS_S * 1000u) {
            own->valid_until_ms = until(TWO_HOURS_S, now);
        }
    }
    unlock_ipv6(flags);
    if (own == NULL && valid_s != 0u) {
        const new_address_t wanted = {
            .interface = interface, .bytes = bytes, .prefix = PREFIX_BYTES * 8u,
            .valid_s = valid_s, .preferred_s = preferred_s,
        };
        (void)add_address(&wanted);
    }
}

int32_t ipv6_add_address(uint32_t interface, const uint8_t bytes[NET_ADDRESS_BYTES],
                         uint8_t prefix, bool unchecked)
{
    static const uint8_t none[NET_ADDRESS_BYTES];
    static const uint8_t loopback[NET_ADDRESS_BYTES] = { [15] = 1u };
    uint8_t scoped[NET_ADDRESS_BYTES];
    interface_t about;
    if (prefix > 128u) {
        return -NET_EINVAL;
    }
    if (bytes[0] == 0xFFu || memcmp(bytes, none, sizeof(none)) == 0 ||
        memcmp(bytes, loopback, sizeof(loopback)) == 0) {
        return -NET_EADDRNOTAVAIL;
    }
    if (!interface_get(interface, &about)) {
        return -NET_ENODEV;
    }
    memcpy(scoped, bytes, sizeof(scoped));
    net_address_set_scope(scoped, interface);
    if (!net_address_is_v6(net_address_intern_scoped(scoped))) {
        return -NET_EINVAL;
    }
    const new_address_t wanted = {
        .interface = interface, .bytes = scoped, .prefix = prefix, .manual = true,
        .unchecked = unchecked || !ethernet_has(interface),
        .valid_s = LIFETIME_FOREVER, .preferred_s = LIFETIME_FOREVER,
    };
    return add_address(&wanted);
}

static void drop_address_locked(own_address_t *own, uint8_t group[NET_ADDRESS_BYTES])
{
    ipv6_solicited_group(own->bytes, own->interface, group);
    memset(own, 0, sizeof(*own));
}

int32_t ipv6_remove_address(uint32_t interface, const uint8_t bytes[NET_ADDRESS_BYTES])
{
    uint8_t scoped[NET_ADDRESS_BYTES];
    uint8_t group[NET_ADDRESS_BYTES];
    memcpy(scoped, bytes, sizeof(scoped));
    net_address_set_scope(scoped, interface);
    const uint64_t flags = lock_ipv6();
    own_address_t *own = own_locked(interface, scoped);
    if (own != NULL) {
        drop_address_locked(own, group);
    }
    unlock_ipv6(flags);
    if (own == NULL) {
        return -NET_EADDRNOTAVAIL;
    }
    leave_bytes(group);
    return 0;
}

static void drop_addresses(uint32_t interface, bool manual_too)
{
    uint8_t groups[IPV6_ADDRESSES_MAX][NET_ADDRESS_BYTES];
    uint32_t count = 0u;
    const uint64_t flags = lock_ipv6();
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX; ++i) {
        if (g_own[i].used && g_own[i].interface == interface && (manual_too || !g_own[i].manual)) {
            drop_address_locked(&g_own[i], groups[count++]);
        }
    }
    unlock_ipv6(flags);
    for (uint32_t i = 0u; i < count; ++i) {
        leave_bytes(groups[i]);
    }
}

static void new_private_id_locked(link_t *link)
{
    kernel_random_bytes(link->private_id, sizeof(link->private_id));
    link->private_id[0] &= 0xFDu;
}

void ipv6_on_duplicate(uint32_t interface, const uint8_t *address)
{
    uint8_t group[NET_ADDRESS_BYTES];
    const uint64_t flags = lock_ipv6();
    own_address_t *own = own_locked(interface, address);
    const bool dropped = own != NULL && own->tentative;
    const bool automatic = dropped && !own->manual;
    if (dropped) {
        drop_address_locked(own, group);
    }
    if (automatic && !ipv6_is_link_local(address)) {
        new_private_id_locked(&g_links[interface]);
    }
    unlock_ipv6(flags);
    if (dropped) {
        leave_bytes(group);
    }
    if (automatic) {
        ndp_solicit_routers(interface);
    }
}

static void start_link(uint32_t interface)
{
    static const uint8_t link_local[NET_ADDRESS_BYTES] = { 0xFEu, 0x80u };
    uint8_t mac[ETHERNET_ADDR_LEN] = { 0 };
    (void)ethernet_get_mac(interface, mac);
    drop_addresses(interface, false);
    const uint64_t flags = lock_ipv6();
    link_t *link = &g_links[interface];
    new_private_id_locked(link);
    link->hardware_id[0] = mac[0] ^ 0x02u;
    link->hardware_id[1] = mac[1];
    link->hardware_id[2] = mac[2];
    link->hardware_id[3] = 0xFFu;
    link->hardware_id[4] = 0xFEu;
    memcpy(&link->hardware_id[5], &mac[3], 3u);
    unlock_ipv6(flags);
    __atomic_store_n(&link->advertised_mtu, 0u, __ATOMIC_RELAXED);
    ndp_reset(interface);
    ipv6_autoconfigure(interface, link_local, LIFETIME_FOREVER, LIFETIME_FOREVER);
}

void ipv6_follow(uint32_t interface)
{
    interface_t about;
    if (interface <= INTERFACE_LOOPBACK || interface >= INTERFACE_MAX) {
        return;
    }
    const bool up = interface_get(interface, &about) && about.up &&
                    ethernet_master(interface) == INTERFACE_NONE;
    const bool ready = up && about.carrier;
    const uint64_t flags = lock_ipv6();
    link_t *link = &g_links[interface];
    const bool ends = link->up && !up;
    const bool starts = ready && !link->ready;
    link->up = up;
    link->ready = ready;
    unlock_ipv6(flags);
    if (ends) {
        drop_addresses(interface, true);
        ipv6_route_forget(interface);
        ndp_reset(interface);
    }
    if (starts && ethernet_has(interface)) {
        start_link(interface);
    }
}

void ipv6_restart(uint32_t interface)
{
    if (interface < INTERFACE_MAX) {
        const uint64_t flags = lock_ipv6();
        g_links[interface].ready = false;
        unlock_ipv6(flags);
        ipv6_follow(interface);
    }
}

void ipv6_process_timer(void)
{
    const uint64_t now = now_ms();
    uint8_t expired[IPV6_ADDRESSES_MAX][NET_ADDRESS_BYTES];
    uint32_t count = 0u;
    uint32_t link_local_ready = 0u;
    for (uint32_t i = INTERFACE_ETHERNET; i < INTERFACE_MAX; ++i) {
        ipv6_follow(i);
    }
    const uint64_t flags = lock_ipv6();
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX; ++i) {
        own_address_t *own = &g_own[i];
        if (own->used && own->tentative && now - own->probed_ms >= 1000u) {
            own->tentative = false;
            link_local_ready |= ipv6_is_link_local(own->bytes) ? 1u << own->interface : 0u;
        }
        if (own->used && own->valid_until_ms <= now) {
            drop_address_locked(own, expired[count++]);
        }
    }
    unlock_ipv6(flags);
    for (uint32_t i = 0u; i < count; ++i) {
        leave_bytes(expired[i]);
    }
    for (uint32_t i = INTERFACE_ETHERNET; i < INTERFACE_MAX; ++i) {
        if ((link_local_ready & (1u << i)) != 0u) {
            ndp_solicit_routers(i);
        }
    }
    ndp_timer(now);
}

static ipv6_route_t route_of(const own_address_t *own)
{
    ipv6_route_t route = {
        .bits = own->prefix, .interface = own->interface, .metric = IPV6_METRIC_LINK,
        .origin = IPV6_ROUTE_ADDRESS,
    };
    memcpy(route.target, own->bytes, own->prefix / 8u);
    if (own->prefix % 8u != 0u) {
        const uint32_t at = own->prefix / 8u;
        route.target[at] = (uint8_t)(own->bytes[at] & (0xFF00u >> (own->prefix % 8u)));
    }
    return route;
}

static bool gives_route(const own_address_t *own)
{
    return own->used && own->manual && !ipv6_is_link_local(own->bytes);
}

void ipv6_address_route(const uint8_t *target, uint32_t only, ipv6_route_t *best)
{
    const uint64_t flags = lock_ipv6();
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX; ++i) {
        const own_address_t *own = &g_own[i];
        if (gives_route(own) && (only == INTERFACE_NONE || only == own->interface) &&
            ipv6_prefix_covers(own->bytes, own->prefix, target)) {
            const ipv6_route_t route = route_of(own);
            ipv6_route_consider(&route, best);
        }
    }
    unlock_ipv6(flags);
}

uint32_t ipv6_list_address_routes(ipv6_route_t *out, uint32_t capacity)
{
    uint32_t count = 0u;
    const uint64_t flags = lock_ipv6();
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX && count < capacity; ++i) {
        if (gives_route(&g_own[i]) || (g_own[i].used && ipv6_is_link_local(g_own[i].bytes))) {
            out[count++] = route_of(&g_own[i]);
        }
    }
    unlock_ipv6(flags);
    return count;
}

uint32_t ipv6_list_addresses(ipv6_address_info_t *out, uint32_t capacity)
{
    const uint64_t now = now_ms();
    uint32_t count = 0u;
    const uint64_t flags = lock_ipv6();
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX && count < capacity; ++i) {
        const own_address_t *own = &g_own[i];
        if (!own->used) {
            continue;
        }
        ipv6_address_info_t *info = &out[count++];
        memset(info, 0, sizeof(*info));
        memcpy(info->bytes, own->bytes, NET_ADDRESS_BYTES);
        net_address_set_scope(info->bytes, 0u);
        info->interface = own->interface;
        info->prefix = own->prefix;
        info->tentative = own->tentative ? 1u : 0u;
        info->deprecated = own->preferred_until_ms <= now ? 1u : 0u;
        info->link_local = ipv6_is_link_local(own->bytes) ? 1u : 0u;
        info->valid_seconds = own->valid_until_ms == NEVER
            ? LIFETIME_FOREVER : (uint32_t)((own->valid_until_ms - now) / 1000u);
        info->preferred_seconds = own->preferred_until_ms == NEVER ? LIFETIME_FOREVER
            : info->deprecated != 0u ? 0u
            : (uint32_t)((own->preferred_until_ms - now) / 1000u);
    }
    unlock_ipv6(flags);
    return count;
}

static void write_header(uint8_t *out, const ipv6_packet_t *p, uint8_t traffic_class,
                         uint8_t next, uint32_t length)
{
    out[0] = (uint8_t)(0x60u | (traffic_class >> 4));
    out[1] = (uint8_t)(traffic_class << 4);
    out[2] = 0u;
    out[3] = 0u;
    out[4] = (uint8_t)(length >> 8);
    out[5] = (uint8_t)length;
    out[6] = next;
    out[7] = p->hop_limit;
    memcpy(out + 8, p->source, NET_ADDRESS_BYTES);
    memcpy(out + 24, p->target, NET_ADDRESS_BYTES);
    net_address_set_scope(out + 8, 0u);
    net_address_set_scope(out + 24, 0u);
}

int32_t ipv6_output(const ipv6_packet_t *p, const ipv6_way_t *way, uint8_t traffic_class,
                    uint32_t mtu, bool may_fragment)
{
    uint8_t packet[PACKET_MAX];
    if (p->length + IPV6_HEADER_BYTES <= mtu) {
        write_header(packet, p, traffic_class, p->next, p->length);
        memcpy(packet + IPV6_HEADER_BYTES, p->payload, p->length);
        return ndp_transmit(way, packet, (uint16_t)(IPV6_HEADER_BYTES + p->length));
    }
    if (!may_fragment) {
        return -NET_EMSGSIZE;
    }
    const uint32_t ident = __atomic_add_fetch(&g_fragment_ident, 1u, __ATOMIC_RELAXED);
    const uint32_t room = (mtu - IPV6_HEADER_BYTES - FRAGMENT_HEADER) & ~7u;
    for (uint32_t offset = 0u; offset < p->length; offset += room) {
        const uint32_t left = p->length - offset;
        const uint32_t piece = left < room ? left : room;
        uint8_t *fragment = packet + IPV6_HEADER_BYTES;
        write_header(packet, p, traffic_class, IPV6_NEXT_FRAGMENT, FRAGMENT_HEADER + piece);
        fragment[0] = p->next;
        fragment[1] = 0u;
        fragment[2] = (uint8_t)(offset >> 8);
        fragment[3] = (uint8_t)((offset & 0xF8u) | (piece < left ? 1u : 0u));
        for (uint32_t i = 0u; i < 4u; ++i) {
            fragment[4u + i] = (uint8_t)(ident >> (24u - 8u * i));
        }
        memcpy(fragment + FRAGMENT_HEADER, p->payload + offset, piece);
        const int32_t rc = ndp_transmit(
            way, packet, (uint16_t)(IPV6_HEADER_BYTES + FRAGMENT_HEADER + piece));
        if (rc != 0) {
            return rc;
        }
    }
    return 0;
}

int32_t ipv6_send_packet(uint64_t source, uint32_t target, uint8_t protocol,
                         const ipv4_send_options_t *options, const void *payload,
                         uint32_t length)
{
    const uint8_t hop_limit = options != NULL && options->ttl != 0u ? options->ttl
                                                                    : IPV6_HOP_LIMIT;
    const uint8_t traffic_class = options != NULL ? options->tos : 0u;
    const uint32_t only = options != NULL ? options->interface : INTERFACE_NONE;
    uint32_t from = (uint32_t)source;
    if (source == IPV4_SRC_LOCAL) {
        from = ipv6_source_on(target, only);
        if (from == 0u) {
            return -NET_ENETUNREACH;
        }
    } else if (!ipv6_is_own_address(from)) {
        return -NET_EADDRNOTAVAIL;
    }
    if (ipv6_is_own_address(target)) {
        return ip_loopback_queue(from, target, protocol, hop_limit, traffic_class, payload,
                                 (uint16_t)length) ? 0 : -NET_ENOBUFS;
    }
    if (net_address_is_v6_multicast(target) &&
        (options == NULL || options->multicast_silent == 0u) && ipv6_multicast_joined(target)) {
        (void)ip_loopback_queue(from, target, protocol, hop_limit, traffic_class, payload,
                                (uint16_t)length);
    }
    if ((options != NULL && options->host_only != 0u) || stays_here(target, only)) {
        return 0;
    }
    uint8_t from_bytes[NET_ADDRESS_BYTES];
    uint8_t to_bytes[NET_ADDRESS_BYTES];
    ipv6_way_t way;
    if (!net_address_get_scoped(from, from_bytes) || !net_address_get_scoped(target, to_bytes)) {
        return -NET_EHOSTUNREACH;
    }
    if (!ipv6_find_way(to_bytes, only, &way)) {
        return -NET_ENETUNREACH;
    }
    const ipv6_packet_t packet = {
        .source = from_bytes, .target = to_bytes, .hop_limit = hop_limit, .next = protocol,
        .payload = payload, .length = length,
    };
    return ipv6_output(&packet, &way, traffic_class, path_mtu(target, way.mtu),
                       options != NULL && options->dont_fragment == 0u);
}

static void deliver(const ipv6_packet_t *p, uint8_t traffic_class, const uint8_t *fragment)
{
    ipv4_packet_info_t info;
    memset(&info, 0, sizeof(info));
    info.src = net_address_intern_scoped(p->source);
    info.dst = net_address_intern_scoped(p->target);
    info.interface = (uint8_t)p->interface;
    info.protocol = p->next;
    info.ttl = p->hop_limit;
    info.tos = traffic_class;
    if (!net_address_is_v6(info.src) || !net_address_is_v6(info.dst) ||
        p->length > IPV4_MAX_PAYLOAD) {
        return;
    }
    if (fragment == NULL) {
        ip_dispatch(&info, p->payload, (uint16_t)p->length);
        return;
    }
    const uint32_t ident = ((uint32_t)fragment[4] << 24) | ((uint32_t)fragment[5] << 16) |
                           ((uint32_t)fragment[6] << 8) | fragment[7];
    const uint32_t offset = (((uint32_t)fragment[2] << 8) | fragment[3]) & 0xFFF8u;
    ip_reassemble(&info, ident, offset, (fragment[3] & 1u) != 0u, p->payload,
                  (uint16_t)p->length);
}

static bool skip_extensions(ipv6_packet_t *p, const uint8_t **fragment)
{
    for (uint32_t i = 0u; i < EXTENSIONS_MAX; ++i) {
        const bool is_fragment = p->next == IPV6_NEXT_FRAGMENT;
        if (!is_fragment && p->next != IPV6_NEXT_HOP_BY_HOP && p->next != IPV6_NEXT_ROUTING &&
            p->next != IPV6_NEXT_OPTIONS) {
            return p->next != IPV6_NEXT_NOTHING;
        }
        if (p->length < 8u) {
            return false;
        }
        const uint8_t *header = p->payload;
        const uint32_t bytes = is_fragment ? FRAGMENT_HEADER : ((uint32_t)header[1] + 1u) * 8u;
        if (bytes > p->length || (p->next == IPV6_NEXT_ROUTING && header[3] != 0u)) {
            return false;
        }
        p->next = header[0];
        p->payload += bytes;
        p->length -= bytes;
        if (is_fragment && ((header[2] | (header[3] & 0xF9u)) != 0u)) {
            *fragment = header;
            return true;
        }
    }
    return false;
}

void ipv6_receive(uint32_t interface, const uint8_t *packet, uint32_t length)
{
    uint8_t source[NET_ADDRESS_BYTES];
    uint8_t target[NET_ADDRESS_BYTES];
    if (packet == NULL || length < IPV6_HEADER_BYTES || (packet[0] >> 4) != 6u ||
        ipv6_link_mtu(interface) == 0u) {
        return;
    }
    memcpy(source, packet + 8, sizeof(source));
    memcpy(target, packet + 24, sizeof(target));
    net_address_set_scope(source, interface);
    net_address_set_scope(target, interface);
    ipv6_packet_t p = {
        .source = source, .target = target, .hop_limit = packet[7],
        .next = packet[6], .payload = packet + IPV6_HEADER_BYTES,
        .length = ((uint32_t)packet[4] << 8) | packet[5], .interface = interface,
    };
    if (p.length > length - IPV6_HEADER_BYTES || source[0] == 0xFFu ||
        net_address_intern_scoped(source) == NET_LOOPBACK_V6) {
        return;
    }
    const bool to_group = target[0] == 0xFFu;
    const bool mine = to_group ? ipv6_joined_bytes(target) : ipv6_owns(target, interface, true);
    const uint8_t *fragment = NULL;
    if (!mine || !skip_extensions(&p, &fragment)) {
        return;
    }
    if (p.next == ICMPV6_PROTOCOL && fragment == NULL) {
        icmpv6_receive(&p);
        return;
    }
    if (to_group || ipv6_owns(target, interface, false)) {
        deliver(&p, (uint8_t)((packet[0] << 4) | (packet[1] >> 4)), fragment);
    }
}

static void on_ethernet(uint32_t interface, const uint8_t source_mac[6],
                        const uint8_t target_mac[6],
                        const uint8_t *payload, uint16_t payload_length)
{
    (void)source_mac;
    (void)target_mac;
    ipv6_receive(interface, payload, payload_length);
}

void ipv6_init(void)
{
    icmpv6_init();
    (void)ethernet_register_handler(IPV6_ETHERNET_TYPE, on_ethernet);
}
