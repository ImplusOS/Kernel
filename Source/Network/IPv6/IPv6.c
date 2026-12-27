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

static spinlock_t    g_ipv6_lock;
static own_address_t g_own[IPV6_ADDRESSES_MAX];
static group_t       g_groups[GROUPS_MAX];
static uint8_t       g_hardware_id[PREFIX_BYTES];
static uint8_t       g_private_id[PREFIX_BYTES];
static uint16_t      g_link_mtu = IPV4_MTU;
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

uint16_t ipv6_link_mtu(void)
{
    return __atomic_load_n(&g_link_mtu, __ATOMIC_RELAXED);
}

void ipv6_set_link_mtu(uint32_t mtu)
{
    if (mtu >= IPV6_MTU_MIN && mtu <= IPV4_MTU) {
        __atomic_store_n(&g_link_mtu, (uint16_t)mtu, __ATOMIC_RELAXED);
    }
}

bool ipv6_owns(const uint8_t *bytes, bool include_tentative)
{
    bool found = false;
    const uint64_t flags = lock_ipv6();
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX && !found; ++i) {
        found = g_own[i].used && (include_tentative || !g_own[i].tentative) &&
                memcmp(g_own[i].bytes, bytes, NET_ADDRESS_BYTES) == 0;
    }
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

static uint32_t common_bits(const uint8_t *a, const uint8_t *b)
{
    uint32_t bits = 0u;
    while (bits < 128u &&
           ((a[bits / 8u] ^ b[bits / 8u]) & (0x80u >> (bits % 8u))) == 0u) {
        ++bits;
    }
    return bits;
}

static uint32_t source_score(const own_address_t *own, const uint8_t *target, uint64_t now)
{
    const uint32_t have = scope_of(own->bytes);
    const uint32_t want = scope_of(target);
    uint32_t score = common_bits(own->bytes, target) + 1u;
    score += own->preferred_until_ms > now ? 1000u : 0u;
    if (have == want) {
        score += 4000u;
    } else if (have > want) {
        score += 2000u;
    }
    return score;
}

static const own_address_t *best_source_locked(const uint8_t *target)
{
    const uint64_t now = now_ms();
    const bool link_only = scope_of(target) <= 2u;
    const own_address_t *best = NULL;
    uint32_t best_score = 0u;
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX; ++i) {
        const own_address_t *own = &g_own[i];
        if (!own->used || own->tentative || (!link_only && ipv6_is_link_local(own->bytes))) {
            continue;
        }
        const uint32_t score = source_score(own, target, now);
        if (score > best_score) {
            best = own;
            best_score = score;
        }
    }
    return best;
}

bool ipv6_pick_source(const uint8_t *target, uint8_t out[NET_ADDRESS_BYTES])
{
    const uint64_t flags = lock_ipv6();
    const own_address_t *own = best_source_locked(target);
    if (own != NULL) {
        memcpy(out, own->bytes, NET_ADDRESS_BYTES);
    }
    unlock_ipv6(flags);
    return own != NULL;
}

uint32_t ipv6_source_for(uint32_t target)
{
    if (ipv6_is_own_address(target)) {
        return target;
    }
    uint8_t bytes[NET_ADDRESS_BYTES];
    uint8_t router[NET_ADDRESS_BYTES];
    if (!net_address_get(target, bytes) ||
        (bytes[0] != 0xFFu && !ndp_is_on_link(bytes) && !ndp_router(router))) {
        return 0u;
    }
    const uint64_t flags = lock_ipv6();
    const own_address_t *own = best_source_locked(bytes);
    const uint32_t token = own != NULL ? own->token : 0u;
    unlock_ipv6(flags);
    return token;
}

uint16_t ipv6_path_mtu(uint32_t target)
{
    const uint16_t link = ipv6_link_mtu();
    const uint16_t path = net_address_path_mtu(target);
    return path != 0u && path < link ? path : link;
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
    if (memcmp(group, all_nodes, sizeof(all_nodes)) == 0) {
        return true;
    }
    const uint64_t flags = lock_ipv6();
    const bool joined = group_locked(group) != NULL;
    unlock_ipv6(flags);
    return joined;
}

void ipv6_report_all_groups(void)
{
    for (uint32_t i = 0u; i < GROUPS_MAX; ++i) {
        uint8_t bytes[NET_ADDRESS_BYTES];
        const uint64_t flags = lock_ipv6();
        const bool used = g_groups[i].users != 0u;
        memcpy(bytes, g_groups[i].bytes, NET_ADDRESS_BYTES);
        unlock_ipv6(flags);
        if (used) {
            icmpv6_report_group(bytes, true);
        }
    }
}

int32_t ipv6_multicast_join(uint32_t group)
{
    uint8_t bytes[NET_ADDRESS_BYTES];
    return net_address_get(group, bytes) && bytes[0] == 0xFFu ? join_bytes(bytes) : -NET_EINVAL;
}

void ipv6_multicast_leave(uint32_t group)
{
    uint8_t bytes[NET_ADDRESS_BYTES];
    if (net_address_get(group, bytes)) {
        leave_bytes(bytes);
    }
}

bool ipv6_multicast_joined(uint32_t group)
{
    uint8_t bytes[NET_ADDRESS_BYTES];
    return net_address_get(group, bytes) && ipv6_joined_bytes(bytes);
}

static void solicited_group(const uint8_t *address, uint8_t out[NET_ADDRESS_BYTES])
{
    static const uint8_t start[13] = { 0xFFu, 0x02u, [11] = 1u, [12] = 0xFFu };
    memcpy(out, start, sizeof(start));
    memcpy(out + 13, address + 13, 3u);
}

static uint64_t until(uint32_t seconds, uint64_t now)
{
    return seconds == LIFETIME_FOREVER ? NEVER : now + (uint64_t)seconds * 1000u;
}

static void add_address(const uint8_t *bytes, uint32_t valid_s, uint32_t preferred_s)
{
    const uint32_t token = net_address_intern(bytes);
    if (token == 0u) {
        return;
    }
    net_address_pin(token);
    const uint64_t now = now_ms();
    bool added = false;
    const uint64_t flags = lock_ipv6();
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX && !added; ++i) {
        own_address_t *own = &g_own[i];
        if (!own->used) {
            *own = (own_address_t){
                .used = true, .tentative = true, .token = token, .probed_ms = now,
                .valid_until_ms = until(valid_s, now),
                .preferred_until_ms = until(preferred_s, now),
            };
            memcpy(own->bytes, bytes, NET_ADDRESS_BYTES);
            added = true;
        }
    }
    unlock_ipv6(flags);
    if (added) {
        uint8_t group[NET_ADDRESS_BYTES];
        solicited_group(bytes, group);
        (void)join_bytes(group);
        ndp_probe_own(bytes);
    }
}

void ipv6_autoconfigure(const uint8_t *prefix, uint32_t valid_s, uint32_t preferred_s)
{
    uint8_t bytes[NET_ADDRESS_BYTES];
    memcpy(bytes, prefix, PREFIX_BYTES);
    memcpy(bytes + PREFIX_BYTES, ipv6_is_link_local(prefix) ? g_hardware_id : g_private_id,
           PREFIX_BYTES);
    const uint64_t now = now_ms();
    bool known = false;
    const uint64_t flags = lock_ipv6();
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX && !known; ++i) {
        own_address_t *own = &g_own[i];
        if (!own->used || memcmp(own->bytes, bytes, NET_ADDRESS_BYTES) != 0) {
            continue;
        }
        known = true;
        const uint64_t left_ms = own->valid_until_ms > now ? own->valid_until_ms - now : 0u;
        own->preferred_until_ms = until(preferred_s, now);
        if (valid_s > TWO_HOURS_S || (uint64_t)valid_s * 1000u > left_ms) {
            own->valid_until_ms = until(valid_s, now);
        } else if (left_ms > TWO_HOURS_S * 1000u) {
            own->valid_until_ms = until(TWO_HOURS_S, now);
        }
    }
    unlock_ipv6(flags);
    if (!known && valid_s != 0u) {
        add_address(bytes, valid_s, preferred_s);
    }
}

static void new_private_id_locked(void)
{
    kernel_random_bytes(g_private_id, sizeof(g_private_id));
    g_private_id[0] &= 0xFDu;
}

static void drop_address_locked(own_address_t *own, uint8_t group[NET_ADDRESS_BYTES])
{
    solicited_group(own->bytes, group);
    memset(own, 0, sizeof(*own));
}

void ipv6_on_duplicate(const uint8_t *address)
{
    uint8_t group[NET_ADDRESS_BYTES];
    bool dropped = false;
    const uint64_t flags = lock_ipv6();
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX; ++i) {
        if (g_own[i].used && g_own[i].tentative &&
            memcmp(g_own[i].bytes, address, NET_ADDRESS_BYTES) == 0) {
            drop_address_locked(&g_own[i], group);
            dropped = true;
            if (!ipv6_is_link_local(address)) {
                new_private_id_locked();
            }
        }
    }
    unlock_ipv6(flags);
    if (dropped) {
        leave_bytes(group);
        ndp_solicit_routers();
    }
}

void ipv6_link_up(void)
{
    uint8_t mac[ETHERNET_ADDR_LEN] = { 0 };
    (void)ethernet_get_mac(ethernet_main(), mac);
    const uint64_t flags = lock_ipv6();
    memset(g_own, 0, sizeof(g_own));
    new_private_id_locked();
    g_hardware_id[0] = mac[0] ^ 0x02u;
    g_hardware_id[1] = mac[1];
    g_hardware_id[2] = mac[2];
    g_hardware_id[3] = 0xFFu;
    g_hardware_id[4] = 0xFEu;
    memcpy(&g_hardware_id[5], &mac[3], 3u);
    unlock_ipv6(flags);
    __atomic_store_n(&g_link_mtu, (uint16_t)IPV4_MTU, __ATOMIC_RELAXED);
    ndp_reset();
    static const uint8_t link_local[NET_ADDRESS_BYTES] = { 0xFEu, 0x80u };
    ipv6_autoconfigure(link_local, LIFETIME_FOREVER, LIFETIME_FOREVER);
}

void ipv6_process_timer(void)
{
    const uint64_t now = now_ms();
    uint8_t expired[IPV6_ADDRESSES_MAX][NET_ADDRESS_BYTES];
    uint32_t count = 0u;
    bool link_local_ready = false;
    const uint64_t flags = lock_ipv6();
    for (uint32_t i = 0u; i < IPV6_ADDRESSES_MAX; ++i) {
        own_address_t *own = &g_own[i];
        if (own->used && own->tentative && now - own->probed_ms >= 1000u) {
            own->tentative = false;
            link_local_ready = link_local_ready || ipv6_is_link_local(own->bytes);
        }
        if (own->used && own->valid_until_ms <= now) {
            drop_address_locked(own, expired[count++]);
        }
    }
    unlock_ipv6(flags);
    for (uint32_t i = 0u; i < count; ++i) {
        leave_bytes(expired[i]);
    }
    if (link_local_ready) {
        ndp_solicit_routers();
    }
    ndp_timer(now);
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
        info->prefix = PREFIX_BYTES * 8u;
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

bool ipv6_is_on_link(const uint8_t *address)
{
    return ndp_is_on_link(address);
}

bool ipv6_default_router(uint8_t out[NET_ADDRESS_BYTES])
{
    return ndp_router(out);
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
}

int32_t ipv6_output(const ipv6_packet_t *p, uint8_t traffic_class, uint16_t mtu,
                    bool may_fragment)
{
    uint8_t packet[PACKET_MAX];
    if (p->length + IPV6_HEADER_BYTES <= mtu) {
        write_header(packet, p, traffic_class, p->next, p->length);
        memcpy(packet + IPV6_HEADER_BYTES, p->payload, p->length);
        return ndp_transmit(p->target, packet, (uint16_t)(IPV6_HEADER_BYTES + p->length));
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
            p->target, packet, (uint16_t)(IPV6_HEADER_BYTES + FRAGMENT_HEADER + piece));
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
    uint32_t from = (uint32_t)source;
    if (source == IPV4_SRC_LOCAL) {
        from = ipv6_source_for(target);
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
    if (options != NULL && options->host_only != 0u) {
        return 0;
    }
    uint8_t from_bytes[NET_ADDRESS_BYTES];
    uint8_t to_bytes[NET_ADDRESS_BYTES];
    if (!net_address_get(from, from_bytes) || !net_address_get(target, to_bytes)) {
        return -NET_EHOSTUNREACH;
    }
    const ipv6_packet_t packet = {
        .source = from_bytes, .target = to_bytes, .hop_limit = hop_limit, .next = protocol,
        .payload = payload, .length = length,
    };
    return ipv6_output(&packet, traffic_class, ipv6_path_mtu(target),
                       options != NULL && options->dont_fragment == 0u);
}

static void deliver(const ipv6_packet_t *p, uint8_t traffic_class, const uint8_t *fragment)
{
    ipv4_packet_info_t info;
    memset(&info, 0, sizeof(info));
    info.src = net_address_intern(p->source);
    info.dst = net_address_intern(p->target);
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

static void on_ethernet(uint32_t interface, const uint8_t source_mac[6],
                        const uint8_t target_mac[6],
                        const uint8_t *payload, uint16_t payload_length)
{
    (void)target_mac;
    if (interface != ethernet_main() || payload == NULL ||
        payload_length < IPV6_HEADER_BYTES || (payload[0] >> 4) != 6u) {
        return;
    }
    ipv6_packet_t p = {
        .source = payload + 8, .target = payload + 24, .hop_limit = payload[7],
        .next = payload[6], .payload = payload + IPV6_HEADER_BYTES,
        .length = ((uint32_t)payload[4] << 8) | payload[5],
    };
    if (p.length > (uint32_t)payload_length - IPV6_HEADER_BYTES || p.source[0] == 0xFFu ||
        net_address_intern(p.source) == NET_LOOPBACK_V6) {
        return;
    }
    const bool mine = p.target[0] == 0xFFu ? ipv6_joined_bytes(p.target)
                                           : ipv6_owns(p.target, true);
    const uint8_t *fragment = NULL;
    if (!mine || !skip_extensions(&p, &fragment)) {
        return;
    }
    if (p.next == ICMPV6_PROTOCOL && fragment == NULL) {
        icmpv6_receive(&p, source_mac);
        return;
    }
    if (p.target[0] == 0xFFu || ipv6_owns(p.target, false)) {
        deliver(&p, (uint8_t)((payload[0] << 4) | (payload[1] >> 4)), fragment);
    }
}

void ipv6_init(void)
{
    icmpv6_init();
    (void)ethernet_register_handler(IPV6_ETHERNET_TYPE, on_ethernet);
}
