#include "Network/IPv6/NetAddress.h"

#include <stddef.h>
#include <string.h>

#include "Core/Sync/Spinlock.h"
#include "Network/Ethernet/Ethernet.h"
#include "Network/Interface.h"
#include "Network/RawSocket.h"
#include "Network/TCP/TCP.h"
#include "Network/UDP/UDP.h"

#define SCOPE_AT        2u
#define ADDRESS_MAX     8192u
#define ADDRESS_BUCKETS 1024u
#define ADDRESS_FIRST   8u
#define ADDRESS_INDEX   0x0000FFFFu
#define EVICTION_TRIES  16u

typedef struct {
    uint8_t  bytes[NET_ADDRESS_BYTES];
    uint32_t used_at;
    uint16_t next;
    uint16_t path_mtu;
    uint8_t  used;
    uint8_t  pinned;
} address_entry_t;

static const uint8_t g_loopback_bytes[NET_ADDRESS_BYTES] = { [15] = 1u };

static spinlock_t      g_address_lock;
static address_entry_t g_addresses[ADDRESS_MAX];
static uint16_t        g_buckets[ADDRESS_BUCKETS];
static uint32_t        g_address_clock;
static uint32_t        g_address_cursor = ADDRESS_FIRST;

bool net_address_accepts(uint32_t bound, uint32_t actual)
{
    if (net_address_is_private_loopback(actual)) {
        return bound == actual;
    }
    switch (bound) {
        case 0u:           return !net_address_is_v6(actual);
        case NET_ANY_V6:   return net_address_is_v6(actual);
        case NET_ANY_DUAL: return true;
        default:           return bound == actual;
    }
}

bool net_address_overlaps(uint32_t first, uint32_t second)
{
    if (net_address_is_any(first) && net_address_is_any(second)) {
        return first == second || first == NET_ANY_DUAL || second == NET_ANY_DUAL;
    }
    return net_address_accepts(first, second) || net_address_accepts(second, first);
}

static bool has_scope(const uint8_t *bytes)
{
    const uint8_t range = bytes[1] & 0x0Fu;
    return (bytes[0] == 0xFEu && (bytes[1] & 0xC0u) == 0x80u) ||
           (bytes[0] == 0xFFu && (range == 1u || range == 2u));
}

uint32_t net_address_scope(const uint8_t bytes[NET_ADDRESS_BYTES])
{
    return has_scope(bytes) ? ((uint32_t)bytes[SCOPE_AT] << 8) | bytes[SCOPE_AT + 1u] : 0u;
}

void net_address_set_scope(uint8_t bytes[NET_ADDRESS_BYTES], uint32_t interface)
{
    if (has_scope(bytes)) {
        bytes[SCOPE_AT] = (uint8_t)(interface >> 8);
        bytes[SCOPE_AT + 1u] = (uint8_t)interface;
    }
}

static uint32_t bucket_of(const uint8_t *bytes)
{
    uint32_t hash = 2166136261u;
    for (uint32_t i = 0u; i < NET_ADDRESS_BYTES; ++i) {
        hash = (hash ^ bytes[i]) * 16777619u;
    }
    return (hash ^ (hash >> 16)) % ADDRESS_BUCKETS;
}

static uint32_t token_of(uint32_t index)
{
    return NET_ADDRESS_V6_BASE | index |
           (g_addresses[index].bytes[0] == 0xFFu ? NET_ADDRESS_MULTICAST : 0u);
}

static uint32_t lookup_locked(const uint8_t *bytes, uint32_t bucket)
{
    for (uint32_t i = g_buckets[bucket]; i != 0u; i = g_addresses[i].next) {
        if (memcmp(g_addresses[i].bytes, bytes, NET_ADDRESS_BYTES) == 0) {
            g_addresses[i].used_at = ++g_address_clock;
            return i;
        }
    }
    return 0u;
}

static uint32_t free_index_locked(void)
{
    for (uint32_t n = 0u; n < ADDRESS_MAX - ADDRESS_FIRST; ++n) {
        const uint32_t index = g_address_cursor;
        g_address_cursor = index + 1u < ADDRESS_MAX ? index + 1u : ADDRESS_FIRST;
        if (g_addresses[index].used == 0u) {
            return index;
        }
    }
    return 0u;
}

static uint32_t oldest_locked(uint32_t older_than, uint32_t *used_at)
{
    uint32_t oldest = 0u;
    for (uint32_t i = ADDRESS_FIRST; i < ADDRESS_MAX; ++i) {
        const address_entry_t *e = &g_addresses[i];
        if (e->used != 0u && e->pinned == 0u && e->used_at > older_than &&
            (oldest == 0u || e->used_at < g_addresses[oldest].used_at)) {
            oldest = i;
        }
    }
    *used_at = oldest != 0u ? g_addresses[oldest].used_at : 0u;
    return oldest;
}

static void remove_locked(uint32_t index)
{
    uint16_t *link = &g_buckets[bucket_of(g_addresses[index].bytes)];
    while (*link != 0u && *link != index) {
        link = &g_addresses[*link].next;
    }
    if (*link == index) {
        *link = g_addresses[index].next;
    }
    memset(&g_addresses[index], 0, sizeof(g_addresses[index]));
}

static uint64_t lock_addresses(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_address_lock);
    return flags;
}

static void unlock_addresses(uint64_t flags)
{
    spinlock_unlock(&g_address_lock);
    irq_restore(flags);
}

static bool make_room(void)
{
    uint32_t used_at = 0u;
    for (uint32_t attempt = 0u; attempt < EVICTION_TRIES; ++attempt) {
        const uint32_t skip = used_at;
        uint64_t flags = lock_addresses();
        const uint32_t index = oldest_locked(skip, &used_at);
        const uint32_t token = index != 0u ? token_of(index) : 0u;
        unlock_addresses(flags);
        if (index == 0u) {
            return false;
        }
        if (tcp_uses_address(token) || udp_uses_address(token) || raw_uses_address(token)) {
            continue;
        }
        flags = lock_addresses();
        const bool same = g_addresses[index].used_at == used_at;
        if (same) {
            remove_locked(index);
        }
        unlock_addresses(flags);
        if (same) {
            return true;
        }
    }
    return false;
}

static uint32_t insert_locked(const uint8_t *bytes, uint32_t bucket)
{
    const uint32_t index = free_index_locked();
    if (index != 0u) {
        address_entry_t *e = &g_addresses[index];
        memcpy(e->bytes, bytes, NET_ADDRESS_BYTES);
        e->used = 1u;
        e->used_at = ++g_address_clock;
        e->next = g_buckets[bucket];
        g_buckets[bucket] = (uint16_t)index;
    }
    return index;
}

uint32_t net_address_intern_scoped(const uint8_t bytes[NET_ADDRESS_BYTES])
{
    static const uint8_t mapped[12] = { [10] = 0xFFu, [11] = 0xFFu };
    static const uint8_t none[NET_ADDRESS_BYTES];
    if (memcmp(bytes, mapped, sizeof(mapped)) == 0) {
        return ((uint32_t)bytes[12] << 24) | ((uint32_t)bytes[13] << 16) |
               ((uint32_t)bytes[14] << 8) | bytes[15];
    }
    if (memcmp(bytes, none, sizeof(none)) == 0) {
        return NET_ANY_V6;
    }
    if (memcmp(bytes, g_loopback_bytes, sizeof(g_loopback_bytes)) == 0) {
        return NET_LOOPBACK_V6;
    }
    const uint32_t bucket = bucket_of(bytes);
    for (uint32_t attempt = 0u; attempt < 2u; ++attempt) {
        const uint64_t flags = lock_addresses();
        uint32_t index = lookup_locked(bytes, bucket);
        if (index == 0u) {
            index = insert_locked(bytes, bucket);
        }
        const uint32_t token = index != 0u ? token_of(index) : 0u;
        unlock_addresses(flags);
        if (token != 0u || !make_room()) {
            return token;
        }
    }
    return 0u;
}

static address_entry_t *entry_of(uint32_t address)
{
    const uint32_t index = address & ADDRESS_INDEX;
    return net_address_is_v6(address) && index >= ADDRESS_FIRST && index < ADDRESS_MAX &&
           g_addresses[index].used != 0u ? &g_addresses[index] : NULL;
}

bool net_address_get_scoped(uint32_t address, uint8_t bytes[NET_ADDRESS_BYTES])
{
    memset(bytes, 0, NET_ADDRESS_BYTES);
    if (address == NET_LOOPBACK_V6) {
        bytes[15] = 1u;
        return true;
    }
    if (address == NET_ANY_V6 || address == NET_ANY_DUAL) {
        return true;
    }
    if (!net_address_is_v6(address)) {
        if (address != 0u) {
            bytes[10] = 0xFFu;
            bytes[11] = 0xFFu;
            for (uint32_t i = 0u; i < 4u; ++i) {
                bytes[12u + i] = (uint8_t)(address >> (24u - 8u * i));
            }
        }
        return true;
    }
    const uint64_t flags = lock_addresses();
    address_entry_t *e = entry_of(address);
    if (e != NULL) {
        e->used_at = ++g_address_clock;
        memcpy(bytes, e->bytes, NET_ADDRESS_BYTES);
    }
    unlock_addresses(flags);
    return e != NULL;
}

uint32_t net_address_intern_on(const uint8_t bytes[NET_ADDRESS_BYTES], uint32_t interface)
{
    uint8_t scoped[NET_ADDRESS_BYTES];
    memcpy(scoped, bytes, sizeof(scoped));
    net_address_set_scope(scoped, interface != INTERFACE_NONE ? interface : ethernet_main());
    return net_address_intern_scoped(scoped);
}

bool net_address_get(uint32_t address, uint8_t bytes[NET_ADDRESS_BYTES])
{
    const bool found = net_address_get_scoped(address, bytes);
    net_address_set_scope(bytes, 0u);
    return found;
}

uint32_t net_address_interface(uint32_t address)
{
    uint8_t bytes[NET_ADDRESS_BYTES];
    return net_address_is_v6(address) && net_address_get_scoped(address, bytes)
               ? net_address_scope(bytes) : INTERFACE_NONE;
}

void net_address_pin(uint32_t address)
{
    const uint64_t flags = lock_addresses();
    address_entry_t *e = entry_of(address);
    if (e != NULL) {
        e->pinned = 1u;
    }
    unlock_addresses(flags);
}

uint16_t net_address_path_mtu(uint32_t address)
{
    const uint64_t flags = lock_addresses();
    const address_entry_t *e = entry_of(address);
    const uint16_t mtu = e != NULL ? e->path_mtu : 0u;
    unlock_addresses(flags);
    return mtu;
}

void net_address_set_path_mtu(uint32_t address, uint16_t mtu)
{
    const uint64_t flags = lock_addresses();
    address_entry_t *e = entry_of(address);
    if (e != NULL) {
        e->path_mtu = mtu;
    }
    unlock_addresses(flags);
}

uint32_t net_sum_bytes(uint32_t sum, const uint8_t *data, uint32_t length)
{
    uint64_t total = sum;
    uint32_t i = 0u;
    for (; i + 1u < length; i += 2u) {
        total += ((uint32_t)data[i] << 8) | data[i + 1u];
    }
    if (i < length) {
        total += (uint32_t)data[i] << 8;
    }
    while ((total >> 16) != 0u) {
        total = (total & 0xFFFFu) + (total >> 16);
    }
    return (uint32_t)total;
}

uint16_t net_sum_finish(uint32_t sum)
{
    while ((sum >> 16) != 0u) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

uint32_t net_sum_pseudo_v6(const uint8_t source[NET_ADDRESS_BYTES],
                           const uint8_t target[NET_ADDRESS_BYTES],
                           uint8_t protocol, uint32_t length)
{
    uint8_t plain[2u * NET_ADDRESS_BYTES];
    memcpy(plain, source, NET_ADDRESS_BYTES);
    memcpy(plain + NET_ADDRESS_BYTES, target, NET_ADDRESS_BYTES);
    net_address_set_scope(plain, 0u);
    net_address_set_scope(plain + NET_ADDRESS_BYTES, 0u);
    const uint32_t sum = net_sum_bytes(0u, plain, sizeof(plain));
    return sum + (length >> 16) + (length & 0xFFFFu) + protocol;
}

uint32_t net_sum_pseudo(uint32_t source, uint32_t target, uint8_t protocol, uint32_t length)
{
    if (net_address_is_v6(source) || net_address_is_v6(target)) {
        uint8_t from[NET_ADDRESS_BYTES];
        uint8_t to[NET_ADDRESS_BYTES];
        (void)net_address_get(source, from);
        (void)net_address_get(target, to);
        return net_sum_pseudo_v6(from, to, protocol, length);
    }
    return (source >> 16) + (source & 0xFFFFu) + (target >> 16) + (target & 0xFFFFu) +
           protocol + length;
}
