#include "IPv4.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "Network/ARP/ARP.h"
#include "Network/Ethernet/Ethernet.h"
#include "NetworkUtils.h"
#include "Network/IGMP/IGMP.h"
#include "Network/Interface.h"
#include "Network/Route.h"
#include "Network/Firewall.h"
#include "Network/Forward.h"
#include "Network/RawSocket.h"
#include "Network/IPv6/IPv6.h"
#include "NetworkErrors.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Timer/Timer.h"

#define IPV4_HEADER_BYTES_MIN 20u
#define IPV4_VERSION 4u
#define IPV4_DEFAULT_TTL 64u
#define IPV4_MAX_HANDLERS 16u
#define IPV4_LOOPBACK_ADDR 0x7F000001u

#define IPV4_DONT_FRAGMENT 0x4000u
#define IPV4_MORE_FRAGMENTS 0x2000u
#define IPV4_OFFSET_MASK 0x1FFFu

#define IPV4_MULTICAST_GROUPS 64u
#define IPV4_ALL_HOSTS 0xE0000001u
#define IPV4_CONFIGURED_METRIC 100u

#define IPV4_REASSEMBLY_SLOTS 16u
#define IPV4_REASSEMBLY_NS 30000000000ull
#define IPV4_REASSEMBLY_BLOCKS 8192u

#define IPV4_LOOP_MAX_QUEUED 2048u

typedef struct {
    uint8_t protocol;
    ipv4_protocol_handler_t handler;
} ipv4_handler_entry_t;

static spinlock_t g_ipv4_lock = {0};
static uint16_t g_ipv4_next_ident = 1u;
static ipv4_handler_entry_t g_ipv4_handlers[IPV4_MAX_HANDLERS];

typedef struct ipv4_loop_packet {
    struct ipv4_loop_packet *next;
    uint32_t src;
    uint32_t dst;
    uint16_t len;
    uint8_t  protocol;
    uint8_t  ttl;
    uint8_t  tos;
    uint8_t  interface;
    uint8_t  payload[];
} ipv4_loop_packet_t;

typedef struct {
    uint32_t group;
    uint32_t users;
} ipv4_group_t;

static ipv4_group_t g_ipv4_groups[IPV4_MULTICAST_GROUPS];

typedef struct {
    ipv4_packet_info_t info;
    uint32_t ident;
    uint8_t  used;
    uint32_t total;
    uint32_t blocks;
    uint64_t started_ns;
    uint8_t *data;
    uint8_t  have[IPV4_REASSEMBLY_BLOCKS / 8u];
} ipv4_reassembly_t;

static ipv4_reassembly_t g_reassembly[IPV4_REASSEMBLY_SLOTS];

static spinlock_t g_loop_lock = {0};
static ipv4_loop_packet_t *g_loop_head;
static ipv4_loop_packet_t *g_loop_tail;
static volatile uint32_t g_loop_count;

static inline uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static inline void write_be16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)((value >> 8) & 0xFFu);
    p[1] = (uint8_t)(value & 0xFFu);
}

static inline void write_be32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)((value >> 24) & 0xFFu);
    p[1] = (uint8_t)((value >> 16) & 0xFFu);
    p[2] = (uint8_t)((value >> 8) & 0xFFu);
    p[3] = (uint8_t)(value & 0xFFu);
}

bool ipv4_is_multicast(uint32_t ipv4_addr)
{
    return (ipv4_addr >> 28) == 0xEu || net_address_is_v6_multicast(ipv4_addr);
}

bool ipv4_is_broadcast(uint32_t ipv4_addr)
{
    return ipv4_addr == IPV4_EVERYONE || interface_is_broadcast(ipv4_addr);
}

bool ipv4_is_own_address(uint32_t ipv4_addr)
{
    return ipv4_is_loopback(ipv4_addr);
}

static ipv4_group_t *ipv4_group_find_locked(uint32_t group)
{
    for (uint32_t i = 0; i < IPV4_MULTICAST_GROUPS; ++i) {
        if (g_ipv4_groups[i].users != 0u && g_ipv4_groups[i].group == group) {
            return &g_ipv4_groups[i];
        }
    }
    return NULL;
}

bool ipv4_multicast_joined(uint32_t group)
{
    if (net_address_is_v6(group)) {
        return ipv6_multicast_joined(group);
    }
    if (group == IPV4_ALL_HOSTS) {
        return true;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);
    const bool joined = ipv4_group_find_locked(group) != NULL;
    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);
    return joined;
}

int32_t ipv4_multicast_join(uint32_t group)
{
    if (!ipv4_is_multicast(group)) {
        return -NET_EINVAL;
    }
    if (net_address_is_v6(group)) {
        return ipv6_multicast_join(group);
    }
    int32_t result = -NET_ENOBUFS;
    int first = 0;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);
    ipv4_group_t *entry = ipv4_group_find_locked(group);
    if (entry != NULL) {
        ++entry->users;
        result = 0;
    } else {
        for (uint32_t i = 0; i < IPV4_MULTICAST_GROUPS; ++i) {
            if (g_ipv4_groups[i].users == 0u) {
                g_ipv4_groups[i].group = group;
                g_ipv4_groups[i].users = 1u;
                result = 0;
                first = 1;
                break;
            }
        }
    }
    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);
    if (first) {
        igmp_group_joined(group);
    }
    return result;
}

void ipv4_multicast_leave(uint32_t group)
{
    if (net_address_is_v6(group)) {
        ipv6_multicast_leave(group);
        return;
    }
    int last = 0;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);
    ipv4_group_t *entry = ipv4_group_find_locked(group);
    if (entry != NULL && --entry->users == 0u) {
        last = 1;
    }
    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);
    if (last) {
        igmp_group_left(group);
    }
}

uint32_t ipv4_multicast_list(uint32_t *groups, uint32_t capacity)
{
    uint32_t count = 0u;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);
    for (uint32_t i = 0; i < IPV4_MULTICAST_GROUPS && count < capacity; ++i) {
        if (g_ipv4_groups[i].users != 0u) {
            groups[count++] = g_ipv4_groups[i].group;
        }
    }
    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);
    return count;
}

static bool ipv4_is_for_interface(uint32_t dst_ipv4_addr, const interface_t *about)
{
    if (ipv4_is_multicast(dst_ipv4_addr)) {
        return ipv4_multicast_joined(dst_ipv4_addr);
    }
    if (dst_ipv4_addr == IPV4_EVERYONE) {
        return true;
    }
    return about->address != 0u &&
           (dst_ipv4_addr == about->address ||
            (about->mask < 0xFFFFFFFEu && dst_ipv4_addr == (about->address | ~about->mask)));
}

static void ipv4_arrived(const ipv4_packet_info_t *info, const uint8_t *payload, uint16_t length)
{
    if (net_address_is_v6(info->dst) || !forward_takes(info, payload, length)) {
        ip_dispatch(info, payload, length);
    }
}

static void ipv4_reassembly_drop(ipv4_reassembly_t *slot)
{
    free(slot->data);
    slot->data = NULL;
    slot->used = 0u;
}

static ipv4_reassembly_t *ipv4_reassembly_slot(const ipv4_packet_info_t *info,
                                               uint32_t ident)
{
    const uint64_t now = timer_monotonic_ns();
    ipv4_reassembly_t *pick = NULL;
    for (uint32_t i = 0; i < IPV4_REASSEMBLY_SLOTS; ++i) {
        ipv4_reassembly_t *slot = &g_reassembly[i];
        if (slot->used != 0u && now - slot->started_ns > IPV4_REASSEMBLY_NS) {
            ipv4_reassembly_drop(slot);
        }
        if (slot->used != 0u && slot->ident == ident &&
            slot->info.src == info->src && slot->info.dst == info->dst &&
            slot->info.protocol == info->protocol) {
            return slot;
        }
        if (pick == NULL || (pick->used != 0u &&
                             (slot->used == 0u ||
                              slot->started_ns < pick->started_ns))) {
            pick = slot;
        }
    }
    if (pick->used != 0u) {
        ipv4_reassembly_drop(pick);
    }
    memset(pick, 0, sizeof(*pick));
    pick->data = (uint8_t *)malloc(IPV4_REASSEMBLY_BLOCKS * 8u);
    if (pick->data == NULL) {
        return NULL;
    }
    pick->used = 1u;
    pick->info = *info;
    pick->ident = ident;
    pick->started_ns = now;
    return pick;
}

void ip_reassemble(const ipv4_packet_info_t *info, uint32_t ident,
                   uint32_t offset, bool more, const uint8_t *data,
                   uint16_t len)
{
    const uint32_t end = offset + len;
    if (len == 0u || end > IPV4_MAX_PAYLOAD || (more && (len & 7u) != 0u)) {
        return;
    }
    ipv4_reassembly_t *slot = ipv4_reassembly_slot(info, ident);
    if (slot == NULL) {
        return;
    }
    if ((slot->total != 0u && end > slot->total) ||
        (!more && slot->total != 0u && end != slot->total)) {
        ipv4_reassembly_drop(slot);
        return;
    }
    const uint32_t first = offset / 8u;
    const uint32_t last = (end + 7u) / 8u;
    uint32_t known = 0u;
    for (uint32_t block = first; block < last; ++block) {
        known += (slot->have[block / 8u] >> (block & 7u)) & 1u;
    }
    if (known == last - first) {
        return;
    }
    if (known != 0u) {
        ipv4_reassembly_drop(slot);
        return;
    }
    for (uint32_t block = first; block < last; ++block) {
        slot->have[block / 8u] |= (uint8_t)(1u << (block & 7u));
    }
    slot->blocks += last - first;
    memcpy(slot->data + offset, data, len);
    if (!more) {
        slot->total = end;
    }
    if (slot->total != 0u && slot->blocks == (slot->total + 7u) / 8u) {
        uint8_t *whole = slot->data;
        const ipv4_packet_info_t whole_info = slot->info;
        const uint16_t whole_len = (uint16_t)slot->total;
        slot->data = NULL;
        slot->used = 0u;
        ipv4_arrived(&whole_info, whole, whole_len);
        free(whole);
    }
}

static void ipv4_on_ethernet(uint32_t interface,
                             const uint8_t src_mac[6],
                             const uint8_t dst_mac[6],
                             const uint8_t *payload,
                             uint16_t payload_len)
{
    (void)src_mac;
    (void)dst_mac;
    ipv4_receive(interface, payload, payload_len);
}

void ipv4_receive(uint32_t interface, const uint8_t *payload, uint32_t payload_len)
{
    interface_t about;
    if (payload == NULL || payload_len < IPV4_HEADER_BYTES_MIN ||
        !interface_get(interface, &about)) {
        return;
    }

    uint8_t version = (uint8_t)((payload[0] >> 4) & 0x0Fu);
    uint8_t ihl_words = (uint8_t)(payload[0] & 0x0Fu);
    uint16_t header_bytes = (uint16_t)ihl_words * 4u;

    if (version != IPV4_VERSION || ihl_words < 5u || header_bytes > payload_len) {
        return;
    }

    uint16_t total_len = read_be16(payload + 2u);
    if (total_len < header_bytes || total_len > payload_len) {
        return;
    }

    if (net_checksum16(payload, header_bytes) != 0u) {
        return;
    }

    ipv4_packet_info_t info;
    memset(&info, 0, sizeof(info));
    info.src = read_be32(payload + 12u);
    info.dst = read_be32(payload + 16u);
    info.protocol = payload[9];
    info.ttl = payload[8];
    info.tos = payload[1];
    info.interface = (uint8_t)interface;

    if ((info.src >> 24) == 127u || net_address_is_v6(info.src) || net_address_is_v6(info.dst) ||
        (!ipv4_is_for_interface(info.dst, &about) &&
         (!forward_enabled() || ipv4_is_multicast(info.dst) || ipv4_is_broadcast(info.dst)))) {
        return;
    }

    const uint16_t frag_field = read_be16(payload + 6u);
    info.dont_fragment = (frag_field & IPV4_DONT_FRAGMENT) != 0u ? 1u : 0u;
    const uint16_t l4_len = (uint16_t)(total_len - header_bytes);
    if ((frag_field & (IPV4_OFFSET_MASK | IPV4_MORE_FRAGMENTS)) != 0u) {
        ip_reassemble(&info, read_be16(payload + 4u),
                      (uint32_t)(frag_field & IPV4_OFFSET_MASK) * 8u,
                      (frag_field & IPV4_MORE_FRAGMENTS) != 0u,
                      payload + header_bytes, l4_len);
        return;
    }
    ipv4_arrived(&info, payload + header_bytes, l4_len);
}

void ip_dispatch(const ipv4_packet_info_t *info,
                          const uint8_t *l4_payload, uint16_t l4_len)
{
    if (info->loopback == 0u && !firewall_allows_incoming(info, l4_payload, l4_len)) {
        return;
    }
    raw_deliver(info, l4_payload, l4_len);
    ipv4_protocol_handler_t handler = NULL;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);

    for (uint32_t i = 0; i < IPV4_MAX_HANDLERS; ++i) {
        if (g_ipv4_handlers[i].handler != NULL &&
            g_ipv4_handlers[i].protocol == info->protocol) {
            handler = g_ipv4_handlers[i].handler;
            break;
        }
    }

    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);

    if (handler != NULL) {
        handler(info, l4_payload, l4_len);
    }
}

void ipv4_init(uint32_t local_ipv4_addr,
               uint32_t subnet_mask,
               uint32_t gateway_ipv4_addr)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);

    memset(g_ipv4_handlers, 0, sizeof(g_ipv4_handlers));
    g_ipv4_next_ident = 1u;

    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);

    (void)ethernet_register_handler(ETHERNET_TYPE_IPV4, ipv4_on_ethernet);
    ipv4_set_address(INTERFACE_ETHERNET, local_ipv4_addr, subnet_mask, gateway_ipv4_addr);
}

void ipv4_set_address(uint32_t interface,
                      uint32_t local_ipv4_addr,
                      uint32_t subnet_mask,
                      uint32_t gateway_ipv4_addr)
{
    (void)interface_set_address(interface, local_ipv4_addr, subnet_mask, 0u);
    route_forget_origin(interface, ROUTE_CONFIGURED);
    if (local_ipv4_addr != 0u && gateway_ipv4_addr != 0u) {
        const route_t route = {
            .gateway = gateway_ipv4_addr,
            .index = interface,
            .metric = IPV4_CONFIGURED_METRIC +
                      (interface != ethernet_main() ? interface : 0u),
            .origin = ROUTE_CONFIGURED,
        };
        (void)route_add(&route, true);
    }
}

static interface_t ipv4_ethernet(void)
{
    interface_t about = { 0 };
    (void)interface_get(ethernet_main(), &about);
    return about;
}

uint32_t ipv4_subnet_mask(void)
{
    return ipv4_ethernet().mask;
}

uint32_t ipv4_gateway(void)
{
    route_t route;
    return route_find(IPV4_EVERYONE, ethernet_main(), &route) ? route.gateway : 0u;
}

uint32_t ipv4_local_address(void)
{
    return ipv4_ethernet().address;
}

bool ipv4_is_loopback(uint32_t dst_ipv4_addr)
{
    if (net_address_is_v6(dst_ipv4_addr)) {
        return ipv6_is_own_address(dst_ipv4_addr);
    }
    if ((dst_ipv4_addr >> 24) == 127u) {
        return true;
    }
    return interface_owns(dst_ipv4_addr);
}

typedef struct {
    uint32_t index;
    uint32_t next_hop;
    uint32_t source;
    uint32_t mtu;
} ipv4_way_t;

static bool ipv4_find_way(uint32_t dst, uint32_t only, ipv4_way_t *way)
{
    route_t route = { .index = only };
    interface_t about;
    const bool to_group = ipv4_is_multicast(dst) || dst == IPV4_EVERYONE;
    if (dst == IPV4_EVERYONE || !route_find(dst, only, &route)) {
        if (!to_group && only == INTERFACE_NONE) {
            return false;
        }
        route.index = only != INTERFACE_NONE ? only : ethernet_main();
    }
    if (!interface_get(route.index, &about) || !about.up) {
        return false;
    }
    const bool to_all = to_group || (about.mask != 0u && about.mask < 0xFFFFFFFEu &&
                                     dst == (about.address | ~about.mask));
    *way = (ipv4_way_t){
        .index = route.index,
        .next_hop = to_all ? 0u : route.gateway != 0u ? route.gateway : dst,
        .source = interface_owns(route.source) ? route.source : about.address,
        .mtu = about.mtu,
    };
    return true;
}

uint32_t ipv4_source_on(uint32_t dst_ipv4_addr, uint32_t interface)
{
    ipv4_way_t way;
    if (net_address_is_v6(dst_ipv4_addr)) {
        return ipv6_source_on(dst_ipv4_addr, interface);
    }
    if ((dst_ipv4_addr >> 24) == 127u) {
        return IPV4_LOOPBACK_ADDR;
    }
    if (interface_owns(dst_ipv4_addr)) {
        return dst_ipv4_addr;
    }
    return ipv4_find_way(dst_ipv4_addr, interface, &way) ? way.source : 0u;
}

uint32_t ipv4_source_for(uint32_t dst_ipv4_addr)
{
    return ipv4_source_on(dst_ipv4_addr, INTERFACE_NONE);
}

uint32_t ipv4_mtu_to(uint32_t dst_ipv4_addr, uint32_t interface)
{
    ipv4_way_t way;
    if (net_address_is_v6(dst_ipv4_addr)) {
        return ipv6_path_mtu(dst_ipv4_addr, interface);
    }
    return !ipv4_is_loopback(dst_ipv4_addr) && ipv4_find_way(dst_ipv4_addr, interface, &way)
               ? way.mtu : IPV4_MTU;
}

static bool ipv4_queue(const ipv4_loop_packet_t *about, const void *payload)
{
    if (__atomic_load_n(&g_loop_count, __ATOMIC_RELAXED) >= IPV4_LOOP_MAX_QUEUED) {
        return false;
    }
    ipv4_loop_packet_t *p = malloc(sizeof(*p) + about->len);
    if (p == NULL) {
        return false;
    }
    *p = *about;
    if (p->len != 0u) {
        memcpy(p->payload, payload, p->len);
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_loop_lock);
    if (g_loop_tail != NULL) {
        g_loop_tail->next = p;
    } else {
        g_loop_head = p;
    }
    g_loop_tail = p;
    __atomic_add_fetch(&g_loop_count, 1u, __ATOMIC_RELEASE);
    spinlock_unlock(&g_loop_lock);
    irq_restore(irq_flags);
    return true;
}

bool ip_loopback_queue(uint32_t src_ip, uint32_t dst_ip,
                                uint8_t protocol, uint8_t ttl, uint8_t tos,
                                const void *payload, uint16_t payload_len)
{
    const ipv4_loop_packet_t about = {
        .src = src_ip,
        .dst = dst_ip,
        .len = payload_len,
        .protocol = protocol,
        .ttl = ttl,
        .tos = tos,
        .interface = INTERFACE_LOOPBACK,
    };
    return payload_len <= IPV4_MAX_PAYLOAD && ipv4_queue(&about, payload);
}

bool ipv4_receive_later(uint32_t interface, const uint8_t *packet, uint32_t length)
{
    const ipv4_loop_packet_t about = {
        .len = (uint16_t)length,
        .interface = (uint8_t)interface,
    };
    return length <= IPV4_MTU && ipv4_queue(&about, packet);
}

bool ipv4_loopback_pending(void)
{
    return __atomic_load_n(&g_loop_count, __ATOMIC_ACQUIRE) != 0u;
}

void ipv4_loopback_deliver(void)
{

    for (uint32_t n = 0; n < IPV4_LOOP_MAX_QUEUED; ++n) {
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&g_loop_lock);
        ipv4_loop_packet_t *p = g_loop_head;
        if (p != NULL) {
            g_loop_head = p->next;
            if (g_loop_head == NULL) {
                g_loop_tail = NULL;
            }
            __atomic_sub_fetch(&g_loop_count, 1u, __ATOMIC_RELEASE);
        }
        spinlock_unlock(&g_loop_lock);
        irq_restore(irq_flags);
        if (p == NULL) {
            return;
        }
        const ipv4_packet_info_t info = {
            .src = p->src, .dst = p->dst, .protocol = p->protocol, .ttl = p->ttl,
            .tos = p->tos, .loopback = 1u, .interface = INTERFACE_LOOPBACK,
        };
        if (p->interface == INTERFACE_LOOPBACK) {
            ip_dispatch(&info, p->payload, p->len);
        } else if (interface_count_received(p->interface, p->len)) {
            if (p->len != 0u && (p->payload[0] >> 4) == 6u) {
                ipv6_receive(p->interface, p->payload, p->len);
            } else {
                ipv4_receive(p->interface, p->payload, p->len);
            }
        }
        free(p);
    }
}

bool ipv4_register_protocol(uint8_t protocol, ipv4_protocol_handler_t handler)
{
    if (handler == NULL) {
        return false;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);

    for (uint32_t i = 0; i < IPV4_MAX_HANDLERS; ++i) {
        if (g_ipv4_handlers[i].handler == handler && g_ipv4_handlers[i].protocol == protocol) {
            spinlock_unlock(&g_ipv4_lock);
            irq_restore(irq_flags);
            return true;
        }
    }

    for (uint32_t i = 0; i < IPV4_MAX_HANDLERS; ++i) {
        if (g_ipv4_handlers[i].handler == NULL) {
            g_ipv4_handlers[i].protocol = protocol;
            g_ipv4_handlers[i].handler = handler;
            spinlock_unlock(&g_ipv4_lock);
            irq_restore(irq_flags);
            return true;
        }
    }

    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);
    return false;
}

bool ipv4_send(uint32_t dst_ipv4_addr,
               uint8_t protocol,
               const void *payload,
               uint16_t payload_len)
{
    return ipv4_send_from(IPV4_SRC_LOCAL, dst_ipv4_addr, protocol,
                          payload, payload_len);
}

bool ipv4_send_from(uint64_t src_ipv4_addr,
                    uint32_t dst_ipv4_addr,
                    uint8_t protocol,
                    const void *payload,
                    uint16_t payload_len)
{
    return ipv4_send_packet(src_ipv4_addr, dst_ipv4_addr, protocol, NULL,
                            payload, payload_len) == 0;
}

static void ipv4_group_mac(uint32_t dst, uint8_t mac[6])
{
    if (!ipv4_is_multicast(dst)) {
        memset(mac, 0xFF, 6u);
        return;
    }
    mac[0] = 0x01u;
    mac[1] = 0x00u;
    mac[2] = 0x5Eu;
    mac[3] = (uint8_t)((dst >> 16) & 0x7Fu);
    mac[4] = (uint8_t)((dst >> 8) & 0xFFu);
    mac[5] = (uint8_t)(dst & 0xFFu);
}

static bool ipv4_transmit(const ipv4_way_t *way, uint32_t dst, const uint8_t *packet,
                          uint16_t length)
{
    if (!ethernet_has(way->index)) {
        return interface_send(way->index, packet, length);
    }
    uint8_t mac[6];
    ipv4_group_mac(dst, mac);
    return way->next_hop != 0u
               ? arp_send_packet(way->index, way->next_hop, packet, length)
               : ethernet_send(way->index, ETHERNET_TYPE_IPV4, mac, packet, length);
}

static int32_t ipv4_emit(const ipv4_way_t *way, const ipv4_packet_info_t *about,
                         const void *payload, uint32_t payload_len)
{
    const uint16_t ident = __atomic_fetch_add(&g_ipv4_next_ident, 1u, __ATOMIC_RELAXED);
    const uint32_t room = way->mtu - IPV4_HEADER_BYTES_MIN;
    uint32_t offset = 0u;
    do {
        uint32_t piece = payload_len - offset;
        if (piece > room) {
            piece = room & ~7u;
        }
        const int last = offset + piece == payload_len;
        uint16_t frag_field = (uint16_t)(offset / 8u);
        if (!last) {
            frag_field |= IPV4_MORE_FRAGMENTS;
        }
        if (about->dont_fragment != 0u) {
            frag_field |= IPV4_DONT_FRAGMENT;
        }

        uint8_t packet[IPV4_MTU];
        packet[0] = (uint8_t)((IPV4_VERSION << 4) | 5u);
        packet[1] = about->tos;
        write_be16(packet + 2u, (uint16_t)(IPV4_HEADER_BYTES_MIN + piece));
        write_be16(packet + 4u, ident);
        write_be16(packet + 6u, frag_field);
        packet[8] = about->ttl;
        packet[9] = about->protocol;
        write_be16(packet + 10u, 0u);
        write_be32(packet + 12u, about->src);
        write_be32(packet + 16u, about->dst);
        write_be16(packet + 10u, net_checksum16(packet, IPV4_HEADER_BYTES_MIN));
        if (piece != 0u) {
            memcpy(packet + IPV4_HEADER_BYTES_MIN,
                   (const uint8_t *)payload + offset, piece);
        }
        const uint16_t bytes = (uint16_t)(IPV4_HEADER_BYTES_MIN + piece);
        if (!ipv4_transmit(way, about->dst, packet, bytes)) {
            return -NET_ENOBUFS;
        }
        offset += piece;
    } while (offset < payload_len);
    return 0;
}

int32_t ipv4_send_packet(uint64_t src_ipv4_addr,
                         uint32_t dst_ipv4_addr,
                         uint8_t protocol,
                         const ipv4_send_options_t *options,
                         const void *payload,
                         uint32_t payload_len)
{
    if ((payload == NULL && payload_len != 0u) || dst_ipv4_addr == 0u) {
        return -NET_EINVAL;
    }
    if (payload_len > IPV4_MAX_PAYLOAD) {
        return -NET_EMSGSIZE;
    }
    if (net_address_is_v6(dst_ipv4_addr)) {
        return ipv6_send_packet(src_ipv4_addr, dst_ipv4_addr, protocol, options,
                                payload, payload_len);
    }
    const uint8_t ttl = options != NULL && options->ttl != 0u
                            ? options->ttl : IPV4_DEFAULT_TTL;
    const uint8_t tos = options != NULL ? options->tos : 0u;

    if (ipv4_is_loopback(dst_ipv4_addr)) {
        const uint32_t from = src_ipv4_addr == IPV4_SRC_LOCAL
                                  ? ipv4_source_for(dst_ipv4_addr)
                                  : (uint32_t)src_ipv4_addr;
        return ip_loopback_queue(from, dst_ipv4_addr, protocol, ttl, tos,
                                   payload, (uint16_t)payload_len)
                   ? 0 : -NET_ENOBUFS;
    }

    ipv4_way_t way;
    const uint32_t only = options != NULL ? options->interface : INTERFACE_NONE;
    if (!ipv4_find_way(dst_ipv4_addr, only, &way)) {
        return -NET_ENETUNREACH;
    }
    uint32_t src_ip = way.source;
    if (src_ipv4_addr != IPV4_SRC_LOCAL) {
        src_ip = (uint32_t)src_ipv4_addr;
        if (dst_ipv4_addr != IPV4_EVERYONE && !interface_owns(src_ip)) {
            return -NET_EADDRNOTAVAIL;
        }
    } else if (src_ip == 0u) {
        return -NET_ENETUNREACH;
    }

    const uint32_t room = way.mtu - IPV4_HEADER_BYTES_MIN;
    const int whole = payload_len <= room;
    if (!whole && options != NULL && options->dont_fragment != 0u) {
        return -NET_EMSGSIZE;
    }

    if (ipv4_is_multicast(dst_ipv4_addr) &&
        (options == NULL || options->multicast_silent == 0u) &&
        ipv4_multicast_joined(dst_ipv4_addr)) {
        (void)ip_loopback_queue(src_ip, dst_ipv4_addr, protocol, ttl, tos,
                                  payload, (uint16_t)payload_len);
    }
    if (options != NULL && options->host_only != 0u) {
        return 0;
    }

    const ipv4_packet_info_t about = {
        .src = src_ip,
        .dst = dst_ipv4_addr,
        .protocol = protocol,
        .ttl = ttl,
        .tos = tos,
        .dont_fragment = whole && (options == NULL || options->dont_fragment != 0u) ? 1u : 0u,
    };
    return ipv4_emit(&way, &about, payload, payload_len);
}

int32_t ipv4_pass_on(const ipv4_packet_info_t *about, const void *payload, uint32_t payload_len,
                     uint32_t *mtu)
{
    ipv4_way_t way;
    if (!ipv4_find_way(about->dst, INTERFACE_NONE, &way)) {
        return -NET_ENETUNREACH;
    }
    *mtu = way.mtu;
    if (about->dont_fragment != 0u && payload_len + IPV4_HEADER_BYTES_MIN > way.mtu) {
        return -NET_EMSGSIZE;
    }
    return ipv4_emit(&way, about, payload, payload_len);
}

void ipv4_process_timer(void)
{
    arp_process_timer();
    forward_process_timer();
    ipv6_process_timer();
}
