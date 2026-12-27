#include "UDP.h"
#include "Core/Syscall/Poll_Wait.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#include "Network/Firewall.h"
#include "Network/ICMP/ICMP.h"
#include "Network/IPv4.h"
#include "Network/IPv6/NetAddress.h"
#include "Network/NetworkErrors.h"
#include "Network/NetworkUtils.h"
#include "Core/Sync/Spinlock.h"

#define UDP_HEADER_BYTES 8u
#define UDP_MAX_BINDINGS 64u
#define UDP_USER_MAX_BINDINGS 1024u
#define UDP_USER_GROUPS 20u
#define UDP_STACK_DATAGRAM 1480u

typedef struct udp_packet {
    struct udp_packet *next;
    udp_datagram_t info;
    uint8_t data[];
} udp_packet_t;

typedef struct {
    uint8_t  used;
    uint8_t  reuse_address;
    uint8_t  reuse_port;
    uint8_t  interface;
    int32_t  owner_pid;
    uint32_t local_ip;
    uint32_t peer_ip;
    uint16_t peer_port;
    uint16_t port;
    int32_t  error;
    uint32_t count;
    uint32_t bytes;
    uint32_t limit;
    uint32_t arrivals;
    uint32_t groups[UDP_USER_GROUPS];
    udp_packet_t *head;
    udp_packet_t *tail;
} udp_user_binding_t;

static spinlock_t g_udp_user_lock = {0};
static udp_user_binding_t g_udp_user_bindings[UDP_USER_MAX_BINDINGS];

typedef struct {
    uint8_t used;
    uint16_t port;
    udp_rx_handler_t handler;
} udp_binding_entry_t;

static spinlock_t g_udp_lock = {0};
static udp_binding_entry_t g_udp_bindings[UDP_MAX_BINDINGS];

static inline uint16_t udp_read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline void udp_write_be16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)((value >> 8) & 0xFFu);
    p[1] = (uint8_t)(value & 0xFFu);
}

static uint16_t udp_checksum(uint32_t src_ip,
                             uint32_t dst_ip,
                             const uint8_t *udp_datagram,
                             uint16_t udp_len)
{
    const uint32_t pseudo = net_sum_pseudo(src_ip, dst_ip, UDP_PROTOCOL_NUMBER,
                                           udp_len);
    return net_sum_finish(net_sum_bytes(pseudo, udp_datagram, udp_len));
}

static void udp_user_queue_locked(udp_user_binding_t *b,
                                  const ipv4_packet_info_t *info,
                                  uint16_t src_port, const uint8_t *payload,
                                  uint16_t len)
{
    const uint32_t cost = (uint32_t)sizeof(udp_packet_t) + len;
    if (b->bytes + cost > b->limit && b->count != 0u) {
        return;
    }
    udp_packet_t *packet = (udp_packet_t *)malloc(cost);
    if (packet == NULL) {
        return;
    }
    packet->next = NULL;
    packet->info = (udp_datagram_t){
        .src_ip = info->src, .dst_ip = info->dst, .src_port = src_port,
        .length = len, .ttl = info->ttl, .tos = info->tos,
    };
    memcpy(packet->data, payload, len);
    if (b->tail != NULL) {
        b->tail->next = packet;
    } else {
        b->head = packet;
    }
    b->tail = packet;
    b->bytes += cost;
    ++b->count;
    ++b->arrivals;
}

static int udp_user_in_group(const udp_user_binding_t *b, uint32_t group)
{
    for (uint32_t i = 0; i < UDP_USER_GROUPS; ++i) {
        if (b->groups[i] == group) {
            return 1;
        }
    }
    return 0;
}

static int udp_user_accepts(const udp_user_binding_t *b, uint16_t port,
                            const ipv4_packet_info_t *info, uint16_t src_port)
{
    return b->used != 0u && b->port == port &&
           (b->interface == 0u || b->interface == info->interface) &&
           net_address_accepts(b->local_ip, info->dst) &&
           (b->peer_ip == 0u || b->peer_ip == info->src) &&
           (b->peer_port == 0u || b->peer_port == src_port);
}

static int udp_user_deliver(const ipv4_packet_info_t *info, uint16_t src_port,
                            uint16_t dst_port, const uint8_t *payload,
                            uint16_t len)
{
    const int group = ipv4_is_multicast(info->dst);
    const int everyone = group || ipv4_is_broadcast(info->dst);
    udp_user_binding_t *best = NULL;
    uint32_t best_score = 0u;
    uint32_t equals = 0u;
    int delivered = 0;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_udp_user_lock);
    for (uint32_t i = 0; i < UDP_USER_MAX_BINDINGS; ++i) {
        udp_user_binding_t *b = &g_udp_user_bindings[i];
        if (!udp_user_accepts(b, dst_port, info, src_port)) {
            continue;
        }
        if (everyone) {
            if (!group || udp_user_in_group(b, info->dst)) {
                udp_user_queue_locked(b, info, src_port, payload, len);
                delivered = 1;
            }
            continue;
        }
        const uint32_t score = 1u + (net_address_is_any(b->local_ip) ? 0u : 1u) +
                               (b->peer_ip != 0u ? 2u : 0u);
        if (score > best_score) {
            best = b;
            best_score = score;
            equals = 1u;
        } else if (score == best_score) {
            ++equals;
            const uint32_t mixed = (info->src * 2654435761u) ^
                                   ((uint32_t)src_port * 40503u);
            if (b->reuse_port == 0u || (mixed >> 8) % equals == 0u) {
                best = b;
            }
        }
    }
    if (best != NULL) {
        udp_user_queue_locked(best, info, src_port, payload, len);
        delivered = 1;
    }
    spinlock_unlock(&g_udp_user_lock);
    irq_restore(irq_flags);
    return delivered;
}

static udp_rx_handler_t udp_kernel_handler(uint16_t port)
{
    udp_rx_handler_t handler = NULL;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_udp_lock);
    for (uint32_t i = 0; i < UDP_MAX_BINDINGS; ++i) {
        if (g_udp_bindings[i].used != 0u && g_udp_bindings[i].port == port) {
            handler = g_udp_bindings[i].handler;
            break;
        }
    }
    spinlock_unlock(&g_udp_lock);
    irq_restore(irq_flags);
    return handler;
}

static void udp_on_ipv4(const ipv4_packet_info_t *info,
                        const uint8_t *payload,
                        uint16_t payload_len)
{
    if (payload == NULL || payload_len < UDP_HEADER_BYTES) {
        return;
    }

    uint16_t src_port = udp_read_be16(payload + 0u);
    uint16_t dst_port = udp_read_be16(payload + 2u);
    uint16_t udp_len = udp_read_be16(payload + 4u);
    uint16_t checksum = udp_read_be16(payload + 6u);

    if (udp_len < UDP_HEADER_BYTES || udp_len > payload_len) {
        return;
    }

    if (checksum == 0u ? net_address_is_v6(info->src) :
        udp_checksum(info->src, info->dst, payload, udp_len) != 0u) {
        return;
    }

    const uint8_t *udp_payload = payload + UDP_HEADER_BYTES;
    uint16_t udp_payload_len = (uint16_t)(udp_len - UDP_HEADER_BYTES);

    udp_rx_handler_t handler = udp_kernel_handler(dst_port);
    if (handler != NULL) {
        handler(info->src, src_port, info->dst, dst_port, udp_payload,
                udp_payload_len);
    } else if (!udp_user_deliver(info, src_port, dst_port, udp_payload,
                                 udp_payload_len)) {
        icmp_send_port_unreachable(info, payload, payload_len);
        return;
    }

    poll_wait_notify();
}

void udp_init(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_udp_lock);
    memset(g_udp_bindings, 0, sizeof(g_udp_bindings));
    spinlock_unlock(&g_udp_lock);
    irq_restore(irq_flags);

    (void)ipv4_register_protocol(UDP_PROTOCOL_NUMBER, udp_on_ipv4);
}

bool udp_bind(uint16_t port, udp_rx_handler_t handler)
{
    if (port == 0u || handler == NULL) {
        return false;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_udp_lock);

    for (uint32_t i = 0; i < UDP_MAX_BINDINGS; ++i) {
        if (g_udp_bindings[i].used != 0u && g_udp_bindings[i].port == port) {
            if (g_udp_bindings[i].handler == handler) {
                spinlock_unlock(&g_udp_lock);
                irq_restore(irq_flags);
                return true;
            }
            spinlock_unlock(&g_udp_lock);
            irq_restore(irq_flags);
            return false;
        }
    }

    for (uint32_t i = 0; i < UDP_MAX_BINDINGS; ++i) {
        if (g_udp_bindings[i].used == 0u) {
            g_udp_bindings[i].used = 1u;
            g_udp_bindings[i].port = port;
            g_udp_bindings[i].handler = handler;
            spinlock_unlock(&g_udp_lock);
            irq_restore(irq_flags);
            return true;
        }
    }

    spinlock_unlock(&g_udp_lock);
    irq_restore(irq_flags);
    return false;
}

void udp_unbind(uint16_t port)
{
    if (port == 0u) {
        return;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_udp_lock);

    for (uint32_t i = 0; i < UDP_MAX_BINDINGS; ++i) {
        if (g_udp_bindings[i].used != 0u && g_udp_bindings[i].port == port) {
            g_udp_bindings[i].used = 0u;
            g_udp_bindings[i].port = 0u;
            g_udp_bindings[i].handler = NULL;
            break;
        }
    }

    spinlock_unlock(&g_udp_lock);
    irq_restore(irq_flags);
}

bool udp_send(uint32_t dst_ipv4_addr,
              uint16_t src_port,
              uint16_t dst_port,
              const void *payload,
              uint16_t payload_len)
{
    return udp_send_from(IPV4_SRC_LOCAL, dst_ipv4_addr, src_port, dst_port,
                         payload, payload_len);
}

bool udp_send_from(uint64_t src_ipv4_addr,
                   uint32_t dst_ipv4_addr,
                   uint16_t src_port,
                   uint16_t dst_port,
                   const void *payload,
                   uint16_t payload_len)
{
    return udp_send_packet(src_ipv4_addr, dst_ipv4_addr, src_port, dst_port,
                           NULL, payload, payload_len) == 0;
}

int32_t udp_send_packet(uint64_t src_ipv4_addr,
                        uint32_t dst_ipv4_addr,
                        uint16_t src_port,
                        uint16_t dst_port,
                        const ipv4_send_options_t *options,
                        const void *payload,
                        uint32_t payload_len)
{
    if (dst_ipv4_addr == 0u || src_port == 0u || dst_port == 0u ||
        (payload == NULL && payload_len != 0u)) {
        return -NET_EINVAL;
    }
    if (payload_len > UDP_MAX_PAYLOAD) {
        return -NET_EMSGSIZE;
    }

    if (!firewall_allows_outgoing(UDP_PROTOCOL_NUMBER, dst_ipv4_addr, dst_port)) {
        return -NET_EPERM;
    }
    firewall_note_datagram(dst_ipv4_addr, dst_port, src_port);

    uint32_t src_ip = (uint32_t)src_ipv4_addr;
    if (src_ipv4_addr == IPV4_SRC_LOCAL) {
        src_ip = ipv4_source_on(dst_ipv4_addr, options != NULL ? options->interface : 0u);
        if (src_ip == 0u) {
            return -NET_ENETUNREACH;
        }
    }

    const uint16_t udp_len = (uint16_t)(UDP_HEADER_BYTES + payload_len);
    uint8_t small[UDP_STACK_DATAGRAM];
    uint8_t *datagram = small;
    if (udp_len > sizeof(small)) {
        datagram = (uint8_t *)malloc(udp_len);
        if (datagram == NULL) {
            return -NET_ENOBUFS;
        }
    }

    udp_write_be16(datagram + 0u, src_port);
    udp_write_be16(datagram + 2u, dst_port);
    udp_write_be16(datagram + 4u, udp_len);
    udp_write_be16(datagram + 6u, 0u);
    if (payload_len > 0u) {
        memcpy(datagram + UDP_HEADER_BYTES, payload, payload_len);
    }
    uint16_t checksum = udp_checksum(src_ip, dst_ipv4_addr, datagram, udp_len);
    udp_write_be16(datagram + 6u, checksum == 0u ? 0xFFFFu : checksum);

    const ipv4_send_options_t plain = { 0 };
    const int32_t result = ipv4_send_packet(src_ip, dst_ipv4_addr,
                                            UDP_PROTOCOL_NUMBER,
                                            options != NULL ? options : &plain,
                                            datagram, udp_len);
    if (datagram != small) {
        free(datagram);
    }
    return result;
}

static udp_user_binding_t *udp_user_enter(int32_t owner_pid, uint16_t port,
                                          uint64_t *irq_flags)
{
    *irq_flags = irq_save_disable();
    spinlock_lock(&g_udp_user_lock);
    if (port != 0u) {
        for (uint32_t i = 0; i < UDP_USER_MAX_BINDINGS; ++i) {
            udp_user_binding_t *b = &g_udp_user_bindings[i];
            if (b->used != 0u && b->port == port && b->owner_pid == owner_pid) {
                return b;
            }
        }
    }
    spinlock_unlock(&g_udp_user_lock);
    irq_restore(*irq_flags);
    return NULL;
}

void udp_user_set_interface(int32_t owner_pid, uint16_t port, uint8_t interface)
{
    uint64_t irq_flags = 0u;
    udp_user_binding_t *b = udp_user_enter(owner_pid, port, &irq_flags);
    if (b != NULL) {
        b->interface = interface;
        spinlock_unlock(&g_udp_user_lock);
        irq_restore(irq_flags);
    }
}

static int udp_user_uses_locked(const udp_user_binding_t *b, uint32_t address)
{
    if (b->local_ip == address || b->peer_ip == address ||
        udp_user_in_group(b, address)) {
        return 1;
    }
    for (const udp_packet_t *p = b->head; p != NULL; p = p->next) {
        if (p->info.src_ip == address || p->info.dst_ip == address) {
            return 1;
        }
    }
    return 0;
}

bool udp_uses_address(uint32_t address)
{
    bool found = false;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_udp_user_lock);
    for (uint32_t i = 0; i < UDP_USER_MAX_BINDINGS && !found; ++i) {
        found = g_udp_user_bindings[i].used != 0u &&
                udp_user_uses_locked(&g_udp_user_bindings[i], address);
    }
    spinlock_unlock(&g_udp_user_lock);
    irq_restore(irq_flags);
    return found;
}

static void udp_user_leave(uint64_t irq_flags)
{
    spinlock_unlock(&g_udp_user_lock);
    irq_restore(irq_flags);
}

void udp_on_unreachable(uint32_t remote_ip, uint16_t remote_port,
                        uint16_t local_port, int32_t error)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_udp_user_lock);
    for (uint32_t i = 0; i < UDP_USER_MAX_BINDINGS; ++i) {
        udp_user_binding_t *b = &g_udp_user_bindings[i];
        if (b->used != 0u && b->port == local_port &&
            b->peer_ip == remote_ip && b->peer_port == remote_port) {
            b->error = error;
            ++b->arrivals;
        }
    }
    udp_user_leave(irq_flags);
    poll_wait_notify();
}

int32_t udp_user_bind(int32_t owner_pid, uint16_t port)
{
    const udp_bind_options_t options = { 0 };
    return udp_user_bind_with(owner_pid, port, &options);
}

int32_t udp_user_bind_with(int32_t owner_pid, uint16_t port,
                           const udp_bind_options_t *options)
{
    if (port == 0u || udp_kernel_handler(port) != NULL) {
        return -1;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_udp_user_lock);
    udp_user_binding_t *slot = NULL;
    for (uint32_t i = 0; i < UDP_USER_MAX_BINDINGS; ++i) {
        udp_user_binding_t *b = &g_udp_user_bindings[i];
        if (b->used == 0u) {
            if (slot == NULL) {
                slot = b;
            }
            continue;
        }
        if (b->port != port ||
            (b->interface != 0u && options->interface != 0u &&
             b->interface != options->interface) ||
            !net_address_overlaps(b->local_ip, options->local_ip)) {
            continue;
        }
        if ((b->reuse_address != 0u && options->reuse_address != 0u) ||
            (b->reuse_port != 0u && options->reuse_port != 0u)) {
            continue;
        }
        udp_user_leave(irq_flags);
        return -1;
    }
    if (slot == NULL) {
        udp_user_leave(irq_flags);
        return -1;
    }
    memset(slot, 0, sizeof(*slot));
    slot->used = 1u;
    slot->owner_pid = owner_pid;
    slot->port = port;
    slot->local_ip = options->local_ip;
    slot->reuse_address = options->reuse_address;
    slot->reuse_port = options->reuse_port;
    slot->interface = options->interface;
    slot->limit = UDP_USER_BUFFER_DEFAULT;
    udp_user_leave(irq_flags);
    return 0;
}

static void udp_user_discard(const udp_user_binding_t *old)
{
    udp_packet_t *packet = old->head;
    while (packet != NULL) {
        udp_packet_t *next = packet->next;
        free(packet);
        packet = next;
    }
    for (uint32_t i = 0; i < UDP_USER_GROUPS; ++i) {
        if (old->groups[i] != 0u) {
            ipv4_multicast_leave(old->groups[i]);
        }
    }
}

int32_t udp_user_unbind(int32_t owner_pid, uint16_t port)
{
    uint64_t irq_flags;
    udp_user_binding_t *b = udp_user_enter(owner_pid, port, &irq_flags);
    if (b == NULL) {
        return -1;
    }
    const udp_user_binding_t old = *b;
    memset(b, 0, sizeof(*b));
    udp_user_leave(irq_flags);
    udp_user_discard(&old);
    return 0;
}

int32_t udp_user_connect(int32_t owner_pid, uint16_t port,
                         uint32_t peer_ip, uint16_t peer_port)
{
    uint64_t irq_flags;
    udp_user_binding_t *b = udp_user_enter(owner_pid, port, &irq_flags);
    if (b == NULL) {
        return -1;
    }
    b->peer_ip = peer_ip;
    b->peer_port = peer_port;
    b->error = 0;
    udp_user_leave(irq_flags);
    return 0;
}

int32_t udp_user_set_buffer(int32_t owner_pid, uint16_t port, uint32_t bytes)
{
    uint64_t irq_flags;
    udp_user_binding_t *b = udp_user_enter(owner_pid, port, &irq_flags);
    if (b == NULL) {
        return -1;
    }
    b->limit = bytes;
    udp_user_leave(irq_flags);
    return 0;
}

int32_t udp_user_membership(int32_t owner_pid, uint16_t port,
                            uint32_t group, int join)
{
    if (!ipv4_is_multicast(group)) {
        return -NET_EINVAL;
    }
    if (join) {
        const int32_t rc = ipv4_multicast_join(group);
        if (rc != 0) {
            return rc;
        }
    }
    int32_t result = join ? -NET_ENOBUFS : -NET_EADDRNOTAVAIL;
    uint64_t irq_flags;
    udp_user_binding_t *b = udp_user_enter(owner_pid, port, &irq_flags);
    if (b != NULL) {
        if (join && udp_user_in_group(b, group)) {
            result = -NET_EADDRINUSE;
        } else {
            for (uint32_t i = 0; i < UDP_USER_GROUPS; ++i) {
                if (b->groups[i] == (join ? 0u : group)) {
                    b->groups[i] = join ? group : 0u;
                    result = 0;
                    break;
                }
            }
        }
        udp_user_leave(irq_flags);
    } else {
        result = -NET_EINVAL;
    }
    if ((join && result != 0) || (!join && result == 0)) {
        ipv4_multicast_leave(group);
    }
    return result;
}

int32_t udp_user_take(int32_t owner_pid, uint16_t port, void *out,
                      uint32_t capacity, int peek, udp_datagram_t *info)
{
    uint64_t irq_flags;
    udp_user_binding_t *b = udp_user_enter(owner_pid, port, &irq_flags);
    if (b == NULL) {
        return -NET_EINVAL;
    }
    if (b->error != 0) {
        const int32_t error = b->error;
        b->error = 0;
        udp_user_leave(irq_flags);
        return -error;
    }
    udp_packet_t *packet = b->head;
    if (packet == NULL) {
        udp_user_leave(irq_flags);
        return -NET_EAGAIN;
    }
    const uint32_t length = packet->info.length;
    const uint32_t copied = length < capacity ? length : capacity;
    if (info != NULL) {
        *info = packet->info;
    }
    if (peek) {
        memcpy(out, packet->data, copied);
        udp_user_leave(irq_flags);
        return (int32_t)copied;
    }
    b->head = packet->next;
    if (b->head == NULL) {
        b->tail = NULL;
    }
    --b->count;
    b->bytes -= (uint32_t)sizeof(*packet) + length;
    udp_user_leave(irq_flags);
    memcpy(out, packet->data, copied);
    free(packet);
    return (int32_t)copied;
}

int32_t udp_user_take_error(int32_t owner_pid, uint16_t port)
{
    uint64_t irq_flags;
    udp_user_binding_t *b = udp_user_enter(owner_pid, port, &irq_flags);
    if (b == NULL) {
        return 0;
    }
    const int32_t error = b->error;
    b->error = 0;
    udp_user_leave(irq_flags);
    return error;
}

int32_t udp_user_has_error(int32_t owner_pid, uint16_t port)
{
    uint64_t irq_flags;
    const udp_user_binding_t *b = udp_user_enter(owner_pid, port, &irq_flags);
    if (b == NULL) {
        return 0;
    }
    const int32_t failed = b->error != 0;
    udp_user_leave(irq_flags);
    return failed;
}

int32_t udp_user_next_length(int32_t owner_pid, uint16_t port)
{
    uint64_t irq_flags;
    const udp_user_binding_t *b = udp_user_enter(owner_pid, port, &irq_flags);
    if (b == NULL) {
        return -1;
    }
    const int32_t length = b->head != NULL ? (int32_t)b->head->info.length : -1;
    udp_user_leave(irq_flags);
    return length;
}

int32_t udp_user_recv(int32_t owner_pid,
                      uint16_t port,
                      uint8_t *out_buf,
                      uint32_t out_buf_len)
{
    if (out_buf == NULL || out_buf_len < UDP_USER_HEADER_BYTES) {
        return -1;
    }
    udp_datagram_t info;
    const int32_t got = udp_user_take(owner_pid, port,
                                      out_buf + UDP_USER_HEADER_BYTES,
                                      out_buf_len - UDP_USER_HEADER_BYTES,
                                      0, &info);
    if (got == -NET_EAGAIN) {
        return 0;
    }
    if (got < 0) {
        return -1;
    }
    const uint16_t length = (uint16_t)got;
    memcpy(out_buf, &info.src_ip, sizeof(info.src_ip));
    memcpy(out_buf + 4u, &info.src_port, sizeof(info.src_port));
    memcpy(out_buf + 6u, &length, sizeof(length));
    return (int32_t)UDP_USER_HEADER_BYTES + got;
}

int32_t udp_user_available(int32_t owner_pid, uint16_t port)
{
    uint64_t irq_flags;
    const udp_user_binding_t *b = udp_user_enter(owner_pid, port, &irq_flags);
    if (b == NULL) {
        return -1;
    }
    const int32_t count = (int32_t)b->count;
    udp_user_leave(irq_flags);
    return count;
}

uint32_t udp_user_rx_seq(int32_t owner_pid, uint16_t port)
{
    uint64_t irq_flags;
    const udp_user_binding_t *b = udp_user_enter(owner_pid, port, &irq_flags);
    if (b == NULL) {
        return 0u;
    }
    const uint32_t seq = b->arrivals;
    udp_user_leave(irq_flags);
    return seq;
}

void udp_user_release_all(int32_t owner_pid)
{
    for (;;) {
        udp_user_binding_t old;
        old.used = 0u;
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&g_udp_user_lock);
        for (uint32_t i = 0; i < UDP_USER_MAX_BINDINGS; ++i) {
            udp_user_binding_t *b = &g_udp_user_bindings[i];
            if (b->used != 0u && b->owner_pid == owner_pid) {
                old = *b;
                memset(b, 0, sizeof(*b));
                break;
            }
        }
        udp_user_leave(irq_flags);
        if (old.used == 0u) {
            return;
        }
        udp_user_discard(&old);
    }
}
