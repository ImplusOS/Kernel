#include "Network/RawSocket.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Ebpf/EbpfProgram.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Syscall/Poll_Wait.h"
#include "Core/Timer/Timer.h"
#include "Network/Ethernet/Ethernet.h"
#include "Network/ICMP/ICMP.h"
#include "Network/IPv6/IPv6.h"
#include "Network/NetworkErrors.h"
#include "Network/NetworkUtils.h"

#define BUFFER_DEFAULT   212992u
#define GROUPS_MAX       8u
#define V4_HEADER_BYTES  20u
#define ICMP_HEADER_BYTES 8u
#define ICMPV6_ECHO_REQUEST 128u
#define ICMPV6_ECHO_REPLY   129u
#define FILTER_PACKET_MAX 65556u
#define PACKET_VIEW_WORDS 48u
#define NO_CHECKSUM      (-1)
#define NOBODY           0

#define FILTER_ANCILLARY 0xFFFFF000u
#define FILTER_ANCILLARY_PROTOCOL  0u
#define FILTER_ANCILLARY_DIRECTION 4u
#define FILTER_ANCILLARY_INTERFACE 8u

typedef struct raw_packet {
    struct raw_packet *next;
    raw_message_t message;
    uint8_t data[];
} raw_packet_t;

typedef struct raw_endpoint {
    struct raw_endpoint *next;
    int32_t      key;
    raw_kind_t   kind;
    bool         v6;
    bool         header_included;
    uint16_t     protocol;
    uint16_t     ident;
    int32_t      checksum_at;
    uint32_t     interface;
    uint32_t     address;
    uint32_t     peer;
    uint32_t     room;
    uint32_t     bytes;
    uint32_t     arrivals;
    uint32_t     icmp_blocked[RAW_ICMP_FILTER_WORDS];
    uint32_t     groups[GROUPS_MAX];
    bpf_insn_t  *program;
    uint32_t     program_count;
    ebpf_program_t *extended;
    uint8_t     *scratch;
    raw_packet_t *head;
    raw_packet_t *tail;
} raw_endpoint_t;

typedef struct {
    const uint8_t *header;
    uint32_t       header_bytes;
    const uint8_t *data;
    uint32_t       length;
    const raw_message_t *message;
} raw_view_t;

static spinlock_t      g_raw_lock;
static raw_endpoint_t *g_endpoints;
static uint32_t        g_ip_endpoints;
static uint32_t        g_frame_endpoints;

static uint64_t raw_lock(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_raw_lock);
    return flags;
}

static void raw_unlock(uint64_t flags)
{
    spinlock_unlock(&g_raw_lock);
    irq_restore(flags);
}

static bool takes_frames(const raw_endpoint_t *e)
{
    return e->kind == RAW_FRAME || e->kind == RAW_FRAME_COOKED;
}

static uint32_t *counter_for(const raw_endpoint_t *e)
{
    return takes_frames(e) ? &g_frame_endpoints : &g_ip_endpoints;
}

static raw_endpoint_t *find_locked(int32_t key)
{
    raw_endpoint_t *e = g_endpoints;
    while (e != NULL && e->key != key) {
        e = e->next;
    }
    return e;
}

int32_t raw_open(int32_t key, raw_kind_t kind, bool v6, uint16_t protocol)
{
    raw_endpoint_t *e = malloc(sizeof(*e));
    if (e == NULL) {
        return -NET_ENOBUFS;
    }
    *e = (raw_endpoint_t){
        .key = key, .kind = kind, .v6 = v6, .protocol = protocol, .room = BUFFER_DEFAULT,
        .header_included = kind == RAW_IP && !v6 && protocol == RAW_PROTOCOL_HEADER,
        .checksum_at = v6 && protocol == ICMPV6_PROTOCOL ? 2 : NO_CHECKSUM,
    };
    const uint64_t flags = raw_lock();
    e->next = g_endpoints;
    g_endpoints = e;
    (void)__atomic_add_fetch(counter_for(e), 1u, __ATOMIC_RELEASE);
    raw_unlock(flags);
    return 0;
}

static void leave_group(uint32_t group)
{
    if (net_address_is_v6(group)) {
        ipv6_multicast_leave(group);
    } else {
        ipv4_multicast_leave(group);
    }
}

void raw_close(int32_t key)
{
    const uint64_t flags = raw_lock();
    raw_endpoint_t **link = &g_endpoints;
    while (*link != NULL && (*link)->key != key) {
        link = &(*link)->next;
    }
    raw_endpoint_t *e = *link;
    if (e != NULL) {
        *link = e->next;
        (void)__atomic_sub_fetch(counter_for(e), 1u, __ATOMIC_RELEASE);
    }
    raw_unlock(flags);
    if (e == NULL) {
        return;
    }
    for (uint32_t i = 0u; i < GROUPS_MAX; ++i) {
        if (e->groups[i] != 0u) {
            leave_group(e->groups[i]);
        }
    }
    while (e->head != NULL) {
        raw_packet_t *packet = e->head;
        e->head = packet->next;
        free(packet);
    }
    if (e->extended != NULL) {
        ebpf_object_drop(&e->extended->object, false);
    }
    free(e->scratch);
    free(e->program);
    free(e);
}

int32_t raw_bind_address(int32_t key, uint32_t address)
{
    const uint64_t flags = raw_lock();
    raw_endpoint_t *e = find_locked(key);
    if (e != NULL) {
        e->address = net_address_is_any(address) ? 0u : address;
    }
    raw_unlock(flags);
    return e != NULL ? 0 : -NET_EINVAL;
}

static bool ident_is_taken_locked(const raw_endpoint_t *self, uint16_t ident)
{
    for (const raw_endpoint_t *e = g_endpoints; e != NULL; e = e->next) {
        if (e != self && e->kind == RAW_PING && e->v6 == self->v6 && e->ident == ident) {
            return true;
        }
    }
    return false;
}

int32_t raw_bind_ident(int32_t key, uint16_t *ident)
{
    const uint64_t flags = raw_lock();
    raw_endpoint_t *e = find_locked(key);
    int32_t rc = e != NULL ? 0 : -NET_EINVAL;
    if (e != NULL && *ident == 0u) {
        uint16_t candidate = (uint16_t)timer_ticks();
        while (candidate == 0u || ident_is_taken_locked(e, candidate)) {
            ++candidate;
        }
        *ident = candidate;
    } else if (e != NULL && ident_is_taken_locked(e, *ident)) {
        rc = -NET_EADDRINUSE;
    }
    if (rc == 0) {
        e->ident = *ident;
    }
    raw_unlock(flags);
    return rc;
}

int32_t raw_bind_link(int32_t key, uint32_t interface, uint16_t type)
{
    const uint64_t flags = raw_lock();
    raw_endpoint_t *e = find_locked(key);
    if (e != NULL) {
        e->interface = interface;
        e->protocol = type != 0u ? type : e->protocol;
    }
    raw_unlock(flags);
    return e != NULL ? 0 : -NET_EINVAL;
}

uint32_t raw_bound_interface(int32_t key)
{
    const uint64_t flags = raw_lock();
    const raw_endpoint_t *e = find_locked(key);
    const uint32_t interface = e != NULL ? e->interface : INTERFACE_NONE;
    raw_unlock(flags);
    return interface;
}

void raw_set_peer(int32_t key, uint32_t peer)
{
    const uint64_t flags = raw_lock();
    raw_endpoint_t *e = find_locked(key);
    if (e != NULL) {
        e->peer = peer;
    }
    raw_unlock(flags);
}

void raw_set_buffer(int32_t key, uint32_t bytes)
{
    const uint64_t flags = raw_lock();
    raw_endpoint_t *e = find_locked(key);
    if (e != NULL) {
        e->room = bytes;
    }
    raw_unlock(flags);
}

void raw_set_header_included(int32_t key, bool included)
{
    const uint64_t flags = raw_lock();
    raw_endpoint_t *e = find_locked(key);
    if (e != NULL) {
        e->header_included = included;
    }
    raw_unlock(flags);
}

int32_t raw_set_checksum_offset(int32_t key, int32_t offset)
{
    if (offset >= 0 && (offset & 1) != 0) {
        return -NET_EINVAL;
    }
    const uint64_t flags = raw_lock();
    raw_endpoint_t *e = find_locked(key);
    const bool allowed = e != NULL && e->kind == RAW_IP && e->v6 &&
                         e->protocol != ICMPV6_PROTOCOL;
    if (allowed) {
        e->checksum_at = offset < 0 ? NO_CHECKSUM : offset;
    }
    raw_unlock(flags);
    return allowed ? 0 : -NET_EINVAL;
}

void raw_set_icmp_filter(int32_t key, const uint32_t blocked[RAW_ICMP_FILTER_WORDS])
{
    const uint64_t flags = raw_lock();
    raw_endpoint_t *e = find_locked(key);
    if (e != NULL) {
        memcpy(e->icmp_blocked, blocked, sizeof(e->icmp_blocked));
    }
    raw_unlock(flags);
}

int32_t raw_set_program(int32_t key, const bpf_insn_t *program, uint32_t count)
{
    bpf_insn_t *copy = NULL;
    if (count != 0u) {
        if (!bpf_program_is_valid(program, count, 0u)) {
            return -NET_EINVAL;
        }
        copy = malloc((size_t)count * sizeof(*copy));
        if (copy == NULL) {
            return -NET_ENOBUFS;
        }
        memcpy(copy, program, (size_t)count * sizeof(*copy));
    }
    const uint64_t flags = raw_lock();
    raw_endpoint_t *e = find_locked(key);
    bpf_insn_t *old = copy;
    ebpf_program_t *extended = NULL;
    if (e != NULL) {
        old = e->program;
        extended = e->extended;
        e->extended = NULL;
        e->program = copy;
        e->program_count = count;
    }
    raw_unlock(flags);
    free(old);
    if (extended != NULL) {
        ebpf_object_drop(&extended->object, false);
    }
    return e != NULL ? 0 : -NET_EINVAL;
}

int32_t raw_set_extended_program(int32_t key, ebpf_program_t *program)
{
    uint8_t *scratch = malloc(FILTER_PACKET_MAX);
    if (scratch == NULL) {
        return -NET_ENOBUFS;
    }
    ebpf_object_hold(&program->object, false);
    ebpf_program_t *dropped = program;
    bpf_insn_t *old = NULL;
    const uint64_t flags = raw_lock();
    raw_endpoint_t *e = find_locked(key);
    if (e != NULL) {
        dropped = e->extended;
        old = e->program;
        e->program = NULL;
        e->program_count = 0u;
        e->extended = program;
        if (e->scratch == NULL) {
            e->scratch = scratch;
            scratch = NULL;
        }
    }
    raw_unlock(flags);
    free(scratch);
    free(old);
    if (dropped != NULL) {
        ebpf_object_drop(&dropped->object, false);
    }
    return e != NULL ? 0 : -NET_EINVAL;
}

int32_t raw_set_membership(int32_t key, uint32_t group, bool join)
{
    if (join) {
        const int32_t rc = net_address_is_v6(group) ? ipv6_multicast_join(group)
                                                    : ipv4_multicast_join(group);
        if (rc != 0) {
            return rc;
        }
    }
    const uint32_t wanted = join ? 0u : group;
    bool stored = false;
    const uint64_t flags = raw_lock();
    raw_endpoint_t *e = find_locked(key);
    for (uint32_t i = 0u; e != NULL && i < GROUPS_MAX && !stored; ++i) {
        if (e->groups[i] == wanted) {
            e->groups[i] = join ? group : 0u;
            stored = true;
        }
    }
    raw_unlock(flags);
    if (stored != join) {
        leave_group(group);
    }
    return stored ? 0 : join ? -NET_ENOBUFS : -NET_EADDRNOTAVAIL;
}

static bool load_packet(const void *context, uint32_t offset, uint32_t bytes, uint32_t *out)
{
    const raw_view_t *view = context;
    if (offset >= FILTER_ANCILLARY) {
        switch (offset - FILTER_ANCILLARY) {
        case FILTER_ANCILLARY_PROTOCOL:  *out = view->message->link.type; return true;
        case FILTER_ANCILLARY_DIRECTION: *out = view->message->link.direction; return true;
        case FILTER_ANCILLARY_INTERFACE: *out = view->message->link.interface; return true;
        default:                         return false;
        }
    }
    const uint32_t whole = view->header_bytes + view->length;
    if (offset >= whole || bytes > whole - offset) {
        return false;
    }
    uint32_t value = 0u;
    for (uint32_t i = 0u; i < bytes; ++i) {
        const uint32_t at = offset + i;
        value = (value << 8) | (at < view->header_bytes ? view->header[at]
                                                        : view->data[at - view->header_bytes]);
    }
    *out = value;
    return true;
}

static uint32_t run_extended(const raw_endpoint_t *e, const raw_view_t *view, uint32_t whole)
{
    enum { LENGTH = 0, KIND = 1, PROTOCOL = 4, ARRIVED = 9, INTERFACE = 10, DATA = 19, DATA_END = 20 };
    uint32_t context[PACKET_VIEW_WORDS] __attribute__((aligned(8))) = { 0u };
    if (whole > FILTER_PACKET_MAX) {
        return 0u;
    }
    if (view->header_bytes != 0u) {
        memcpy(e->scratch, view->header, view->header_bytes);
    }
    memcpy(e->scratch + view->header_bytes, view->data, view->length);
    context[LENGTH] = whole;
    context[KIND] = view->message->link.direction;
    context[PROTOCOL] = net_htons((uint16_t)view->message->link.type);
    context[ARRIVED] = view->message->link.interface;
    context[INTERFACE] = view->message->link.interface;
    context[DATA] = (uint32_t)EBPF_ADDRESS_PACKET;
    context[DATA_END] = (uint32_t)EBPF_ADDRESS_PACKET + whole;
    const ebpf_input_t input = {
        .context = (uint8_t *)context, .context_size = sizeof(context),
        .packet = e->scratch, .packet_size = whole, .cookie = (uint32_t)e->key,
    };
    return (uint32_t)ebpf_program_run(e->extended, &input).value;
}

static void queue_locked(raw_endpoint_t *e, const raw_view_t *view)
{
    uint32_t whole = view->header_bytes + view->length;
    if (e->program != NULL) {
        const bpf_input_t input = { view, whole, load_packet };
        const uint32_t kept = bpf_run(e->program, e->program_count, &input);
        whole = kept < whole ? kept : whole;
    }
    if (e->extended != NULL) {
        const uint32_t kept = run_extended(e, view, whole);
        whole = kept < whole ? kept : whole;
    }
    const uint32_t cost = (uint32_t)sizeof(raw_packet_t) + whole;
    if (whole == 0u || e->bytes + cost > e->room) {
        return;
    }
    raw_packet_t *packet = malloc(cost);
    if (packet == NULL) {
        return;
    }
    packet->next = NULL;
    packet->message = *view->message;
    packet->message.length = whole;
    const uint32_t head = whole < view->header_bytes ? whole : view->header_bytes;
    if (head != 0u) {
        memcpy(packet->data, view->header, head);
    }
    memcpy(packet->data + head, view->data, whole - head);
    if (e->tail != NULL) {
        e->tail->next = packet;
    } else {
        e->head = packet;
    }
    e->tail = packet;
    e->bytes += cost;
    ++e->arrivals;
}

static bool wants_packet(const raw_endpoint_t *e, const ipv4_packet_info_t *info,
                         const uint8_t *payload, uint16_t length)
{
    const bool v6 = net_address_is_v6(info->src);
    const uint8_t icmp = v6 ? ICMPV6_PROTOCOL : ICMP_PROTOCOL_NUMBER;
    if (takes_frames(e) || e->v6 != v6 || (e->address != 0u && e->address != info->dst) ||
        (e->peer != 0u && e->peer != info->src)) {
        return false;
    }
    if (e->kind == RAW_PING) {
        const uint8_t reply = v6 ? ICMPV6_ECHO_REPLY : (uint8_t)ICMP_TYPE_ECHO_REPLY;
        return info->protocol == icmp && length >= ICMP_HEADER_BYTES && payload[0] == reply &&
               e->ident != 0u &&
               e->ident == (uint16_t)(((uint16_t)payload[4] << 8) | payload[5]);
    }
    if (e->protocol != info->protocol || e->protocol == RAW_PROTOCOL_HEADER) {
        return false;
    }
    if (info->protocol != icmp || length == 0u) {
        return true;
    }
    const uint32_t type = payload[0];
    return (e->icmp_blocked[type / 32u] & (1u << (type % 32u))) == 0u;
}

static void put_be16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static void build_v4_header(uint8_t header[V4_HEADER_BYTES], const ipv4_packet_info_t *info,
                            uint16_t length)
{
    memset(header, 0, V4_HEADER_BYTES);
    header[0] = 0x45u;
    header[1] = info->tos;
    put_be16(header + 2, (uint16_t)(V4_HEADER_BYTES + length));
    header[8] = info->ttl;
    header[9] = info->protocol;
    for (uint32_t i = 0u; i < 4u; ++i) {
        header[12u + i] = (uint8_t)(info->src >> (24u - 8u * i));
        header[16u + i] = (uint8_t)(info->dst >> (24u - 8u * i));
    }
    put_be16(header + 10, net_checksum16(header, V4_HEADER_BYTES));
}

void raw_deliver(const ipv4_packet_info_t *info, const uint8_t *payload, uint16_t length)
{
    if (__atomic_load_n(&g_ip_endpoints, __ATOMIC_ACQUIRE) == 0u) {
        return;
    }
    const raw_message_t message = {
        .source = info->src, .target = info->dst, .ttl = info->ttl, .tos = info->tos,
    };
    uint8_t header[V4_HEADER_BYTES];
    build_v4_header(header, info, length);
    bool queued = false;
    const uint64_t flags = raw_lock();
    for (raw_endpoint_t *e = g_endpoints; e != NULL; e = e->next) {
        if (wants_packet(e, info, payload, length)) {
            const raw_view_t view = {
                .header = header, .data = payload, .length = length, .message = &message,
                .header_bytes = e->kind == RAW_IP && !e->v6 ? V4_HEADER_BYTES : 0u,
            };
            queue_locked(e, &view);
            queued = true;
        }
    }
    raw_unlock(flags);
    if (queued) {
        poll_wait_notify();
    }
}

static uint8_t frame_direction(uint32_t interface, const uint8_t *target)
{
    static const uint8_t everyone[6] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu };
    uint8_t own[6];
    if (ethernet_get_mac(interface, own) && memcmp(target, own, sizeof(own)) == 0) {
        return RAW_TO_HOST;
    }
    if (memcmp(target, everyone, sizeof(everyone)) == 0) {
        return RAW_TO_ALL;
    }
    return (target[0] & 1u) != 0u ? RAW_TO_GROUP : RAW_TO_OTHER;
}

static void deliver_frame(uint32_t interface, const uint8_t *frame, uint32_t length,
                          bool outgoing, int32_t sender)
{
    if (__atomic_load_n(&g_frame_endpoints, __ATOMIC_ACQUIRE) == 0u ||
        length < ETHERNET_HEADER_BYTES) {
        return;
    }
    raw_message_t message = {
        .link = {
            .type = (uint16_t)(((uint16_t)frame[12] << 8) | frame[13]),
            .direction = outgoing ? RAW_OUTGOING : frame_direction(interface, frame),
            .interface = interface,
        },
    };
    memcpy(message.link.address, frame + 6, sizeof(message.link.address));
    bool queued = false;
    const uint64_t flags = raw_lock();
    for (raw_endpoint_t *e = g_endpoints; e != NULL; e = e->next) {
        if (!takes_frames(e) || e->key == sender ||
            (e->interface != INTERFACE_NONE && e->interface != interface) ||
            (e->protocol != RAW_LINK_ALL && (outgoing || e->protocol != message.link.type))) {
            continue;
        }
        const uint32_t skipped = e->kind == RAW_FRAME_COOKED ? ETHERNET_HEADER_BYTES : 0u;
        const raw_view_t view = {
            .data = frame + skipped, .length = length - skipped, .message = &message,
        };
        queue_locked(e, &view);
        queued = true;
    }
    raw_unlock(flags);
    if (queued) {
        poll_wait_notify();
    }
}

void raw_deliver_frame(uint32_t interface, const uint8_t *frame, uint32_t length, bool outgoing)
{
    deliver_frame(interface, frame, length, outgoing, NOBODY);
}

static int32_t send_frame(int32_t key, const raw_endpoint_t *e, const raw_link_t *link,
                          const void *data, uint32_t length)
{
    uint8_t frame[RAW_FRAME_MAX];
    const uint32_t header = e->kind == RAW_FRAME_COOKED ? ETHERNET_HEADER_BYTES : 0u;
    const uint32_t interface = link != NULL && link->interface != INTERFACE_NONE
                                   ? link->interface : e->interface;
    if (length > RAW_FRAME_MAX - header) {
        return -NET_EMSGSIZE;
    }
    if (!ethernet_has(interface)) {
        return -NET_ENXIO;
    }
    if (header != 0u) {
        if (link == NULL) {
            return -NET_EDESTADDRREQ;
        }
        memcpy(frame, link->address, sizeof(link->address));
        (void)ethernet_get_mac(interface, frame + 6);
        put_be16(frame + 12, link->type != 0u ? link->type : e->protocol);
    } else if (length < ETHERNET_HEADER_BYTES) {
        return -NET_EINVAL;
    }
    memcpy(frame + header, data, length);
    if (!ethernet_send_frame(interface, frame, (uint16_t)(header + length))) {
        return -NET_ENOBUFS;
    }
    deliver_frame(interface, frame, header + length, true, key);
    return 0;
}

static int32_t send_with_header(const ipv4_send_options_t *options, uint32_t target,
                                const uint8_t *packet, uint32_t length)
{
    const uint32_t header = length != 0u ? (uint32_t)(packet[0] & 0x0Fu) * 4u : 0u;
    if (header < V4_HEADER_BYTES || header > length || (packet[0] >> 4) != 4u) {
        return -NET_EINVAL;
    }
    if (header != V4_HEADER_BYTES || (packet[6] & 0x3Fu) != 0u || packet[7] != 0u) {
        return -NET_EOPNOTSUPP;
    }
    ipv4_send_options_t own = *options;
    own.tos = packet[1];
    own.ttl = packet[8];
    own.dont_fragment = (packet[6] & 0x40u) != 0u ? 1u : 0u;
    const uint32_t source = ((uint32_t)packet[12] << 24) | ((uint32_t)packet[13] << 16) |
                            ((uint32_t)packet[14] << 8) | packet[15];
    return ipv4_send_packet(source != 0u ? source : IPV4_SRC_LOCAL, target, packet[9], &own,
                            packet + header, length - header);
}

static int32_t send_summed(const raw_endpoint_t *e, uint32_t target, uint64_t source,
                           const ipv4_send_options_t *options, const uint8_t *data,
                           uint32_t length)
{
    const uint8_t protocol = (uint8_t)e->protocol;
    const uint32_t at = e->kind == RAW_PING ? 2u : (uint32_t)e->checksum_at;
    if (length < 2u || at > length - 2u) {
        return -NET_EINVAL;
    }
    uint8_t *copy = malloc(length);
    if (copy == NULL) {
        return -NET_ENOBUFS;
    }
    memcpy(copy, data, length);
    if (e->kind == RAW_PING) {
        put_be16(copy + 4, e->ident);
    }
    put_be16(copy + at, 0u);
    uint32_t sum = 0u;
    if (e->v6) {
        const uint32_t from = source == IPV4_SRC_LOCAL
                                  ? ipv4_source_on(target, options->interface)
                                  : (uint32_t)source;
        sum = net_sum_pseudo(from, target, protocol, length);
        source = from;
    }
    put_be16(copy + at, net_sum_finish(net_sum_bytes(sum, copy, length)));
    const int32_t rc = ipv4_send_packet(source, target, protocol, options, copy, length);
    free(copy);
    return rc;
}

int32_t raw_send(int32_t key, uint32_t target, uint32_t source, const raw_link_t *link,
                 const ipv4_send_options_t *options, const void *data, uint32_t length)
{
    const uint64_t flags = raw_lock();
    const raw_endpoint_t *found = find_locked(key);
    raw_endpoint_t e = { .kind = RAW_PING };
    if (found != NULL) {
        e = *found;
    }
    raw_unlock(flags);
    if (found == NULL) {
        return -NET_EINVAL;
    }
    if (takes_frames(&e)) {
        return send_frame(key, &e, link, data, length);
    }
    if (e.v6 != net_address_is_v6(target)) {
        return -NET_EINVAL;
    }
    if (e.header_included) {
        return send_with_header(options, target, data, length);
    }
    const uint32_t bound = source != 0u ? source : e.address;
    const uint64_t from = bound != 0u && !net_address_is_any(bound) && !ipv4_is_multicast(bound) &&
                                  !ipv4_is_broadcast(bound) ? bound : IPV4_SRC_LOCAL;
    if (e.kind == RAW_PING) {
        const uint8_t request = e.v6 ? ICMPV6_ECHO_REQUEST : (uint8_t)ICMP_TYPE_ECHO_REQUEST;
        const uint8_t *bytes = data;
        if (length < ICMP_HEADER_BYTES || bytes[0] != request || bytes[1] != 0u) {
            return -NET_EINVAL;
        }
    }
    if (e.kind == RAW_PING || e.checksum_at != NO_CHECKSUM) {
        return send_summed(&e, target, from, options, data, length);
    }
    return ipv4_send_packet(from, target, (uint8_t)e.protocol, options, data, length);
}

int32_t raw_take(int32_t key, void *out, uint32_t capacity, bool peek, raw_message_t *message)
{
    const uint64_t flags = raw_lock();
    raw_endpoint_t *e = find_locked(key);
    raw_packet_t *packet = e != NULL ? e->head : NULL;
    if (packet == NULL) {
        raw_unlock(flags);
        return e != NULL ? -NET_EAGAIN : -NET_EINVAL;
    }
    const uint32_t length = packet->message.length;
    const uint32_t copied = length < capacity ? length : capacity;
    *message = packet->message;
    memcpy(out, packet->data, copied);
    if (!peek) {
        e->head = packet->next;
        if (e->head == NULL) {
            e->tail = NULL;
        }
        e->bytes -= (uint32_t)sizeof(*packet) + length;
    }
    raw_unlock(flags);
    if (!peek) {
        free(packet);
    }
    return (int32_t)copied;
}

int32_t raw_next_length(int32_t key)
{
    const uint64_t flags = raw_lock();
    const raw_endpoint_t *e = find_locked(key);
    const int32_t length = e != NULL && e->head != NULL ? (int32_t)e->head->message.length : -1;
    raw_unlock(flags);
    return length;
}

uint32_t raw_arrivals(int32_t key)
{
    const uint64_t flags = raw_lock();
    const raw_endpoint_t *e = find_locked(key);
    const uint32_t arrivals = e != NULL ? e->arrivals : 0u;
    raw_unlock(flags);
    return arrivals;
}

bool raw_uses_address(uint32_t address)
{
    bool used = false;
    const uint64_t flags = raw_lock();
    for (const raw_endpoint_t *e = g_endpoints; e != NULL && !used; e = e->next) {
        used = e->address == address || e->peer == address;
        for (uint32_t i = 0u; i < GROUPS_MAX && !used; ++i) {
            used = e->groups[i] == address;
        }
        for (const raw_packet_t *p = e->head; p != NULL && !used; p = p->next) {
            used = p->message.source == address || p->message.target == address;
        }
    }
    raw_unlock(flags);
    return used;
}
