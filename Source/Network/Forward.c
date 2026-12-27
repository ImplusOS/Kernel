#include "Network/Forward.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "Core/Sync/Spinlock.h"
#include "Core/Timer/Timer.h"
#include "Network/Ethernet/Ethernet.h"
#include "Network/Firewall.h"
#include "Network/ICMP/ICMP.h"
#include "Network/IPv6/NetAddress.h"
#include "Network/NetworkErrors.h"
#include "Network/NetworkUtils.h"
#include "Network/Route.h"
#include "Network/TCP/TCP.h"
#include "Network/UDP/UDP.h"

#define FLOWS_MAX     8192u
#define BUCKETS       4096u
#define NO_FLOW       0xFFFFu
#define SWEEP_MS      5000u

#define PUBLIC_PORT_FIRST 16384u
#define PUBLIC_PORT_COUNT 16384u
#define PUBLIC_PORT_TRIES 128u

#define LIFE_TCP_OPENING_MS 120000u
#define LIFE_TCP_OPEN_MS    7440000u
#define LIFE_TCP_CLOSING_MS 120000u
#define LIFE_UDP_MS         180000u
#define LIFE_ICMP_MS        60000u
#define LIFE_OTHER_MS       600000u

#define TCP_HEADER_BYTES 20u
#define TCP_SUM_AT       16u
#define TCP_FLAGS_AT     13u
#define TCP_FIN          0x01u
#define TCP_SYN          0x02u
#define TCP_RST          0x04u
#define TCP_ACK          0x10u
#define UDP_HEADER_BYTES 8u
#define UDP_SUM_AT       6u
#define ICMP_HEADER_BYTES 8u
#define ICMP_SUM_AT      2u
#define ICMP_ID_AT       4u
#define IP_HEADER_BYTES  20u
#define IP_SUM_AT        10u
#define IP_FROM_AT       12u
#define IP_TO_AT         16u
#define QUOTED_L4_BYTES  8u

typedef enum {
    STAGE_OPENING = 0,
    STAGE_OPEN,
    STAGE_CLOSING,
} stage_t;

typedef struct {
    uint64_t used_ms;
    uint32_t near;
    uint32_t far;
    uint32_t shown;
    uint16_t near_port;
    uint16_t far_port;
    uint16_t shown_port;
    uint16_t next_by_start;
    uint16_t next_by_answer;
    uint8_t  protocol;
    uint8_t  stage;
    bool     used;
} flow_t;

typedef struct {
    uint32_t from;
    uint32_t to;
    uint16_t from_port;
    uint16_t to_port;
    uint8_t  protocol;
} ends_t;

typedef enum {
    PATH_LOCAL,
    PATH_ON,
    PATH_DROP,
} path_t;

static spinlock_t g_lock;
static flow_t    *g_flows;
static uint8_t   *g_copy;
static uint16_t   g_by_start[BUCKETS];
static uint16_t   g_by_answer[BUCKETS];
static uint16_t   g_free;
static uint32_t   g_next_port;
static uint64_t   g_swept_ms;
static bool       g_asked;
static char       g_shared[INTERFACE_NAME_BYTES];
static volatile uint32_t g_on;

static uint64_t now_ms(void)
{
    return timer_monotonic_ns() / 1000000ull;
}

static uint64_t lock_flows(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    return flags;
}

static void unlock_flows(uint64_t flags)
{
    spinlock_unlock(&g_lock);
    irq_restore(flags);
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)get16(p) << 16) | get16(p + 2);
}

static void put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static void change16(uint8_t *field, uint16_t value, uint8_t *sum)
{
    uint32_t total = (uint32_t)(uint16_t)~get16(sum) + (uint16_t)~get16(field) + value;
    total = (total & 0xFFFFu) + (total >> 16);
    total = (total & 0xFFFFu) + (total >> 16);
    put16(sum, (uint16_t)~total);
    put16(field, value);
}

static void change_address_sum(uint32_t before, uint32_t after, uint8_t *sum)
{
    uint8_t field[4];
    put16(field, (uint16_t)(before >> 16));
    put16(field + 2, (uint16_t)before);
    change16(field, (uint16_t)(after >> 16), sum);
    change16(field + 2, (uint16_t)after, sum);
}

static uint32_t bucket_of(const ends_t *ends)
{
    const uint32_t ports = ((uint32_t)ends->from_port << 16) | ends->to_port;
    uint32_t mix = (ends->from * 2654435761u) ^ (ends->to * 2246822519u) ^
                   (ports * 3266489917u) ^ ends->protocol;
    mix ^= mix >> 15;
    return (mix * 2654435761u >> 16) % BUCKETS;
}

static ends_t start_ends(const flow_t *flow)
{
    return (ends_t){ flow->near, flow->far, flow->near_port, flow->far_port, flow->protocol };
}

static ends_t answer_ends(const flow_t *flow)
{
    return (ends_t){ flow->far, flow->shown, flow->far_port, flow->shown_port, flow->protocol };
}

static bool same_ends(const ends_t *a, const ends_t *b)
{
    return a->from == b->from && a->to == b->to && a->from_port == b->from_port &&
           a->to_port == b->to_port && a->protocol == b->protocol;
}

static uint64_t life_of(const flow_t *flow)
{
    switch (flow->protocol) {
    case TCP_PROTOCOL_NUMBER:
        return flow->stage == STAGE_OPEN      ? LIFE_TCP_OPEN_MS
               : flow->stage == STAGE_CLOSING ? LIFE_TCP_CLOSING_MS : LIFE_TCP_OPENING_MS;
    case UDP_PROTOCOL_NUMBER:
        return LIFE_UDP_MS;
    case ICMP_PROTOCOL_NUMBER:
        return LIFE_ICMP_MS;
    default:
        return LIFE_OTHER_MS;
    }
}

static flow_t *find_start_locked(const ends_t *ends)
{
    for (uint16_t i = g_by_start[bucket_of(ends)]; i != NO_FLOW; i = g_flows[i].next_by_start) {
        const ends_t have = start_ends(&g_flows[i]);
        if (same_ends(&have, ends)) {
            return &g_flows[i];
        }
    }
    return NULL;
}

static flow_t *find_answer_locked(const ends_t *ends)
{
    for (uint16_t i = g_by_answer[bucket_of(ends)]; i != NO_FLOW; i = g_flows[i].next_by_answer) {
        const ends_t have = answer_ends(&g_flows[i]);
        if (same_ends(&have, ends)) {
            return &g_flows[i];
        }
    }
    return NULL;
}

static void forget_flow_locked(flow_t *flow)
{
    const uint16_t index = (uint16_t)(flow - g_flows);
    const ends_t start = start_ends(flow);
    const ends_t answer = answer_ends(flow);
    uint16_t *at = &g_by_start[bucket_of(&start)];
    while (*at != index) {
        at = &g_flows[*at].next_by_start;
    }
    *at = flow->next_by_start;
    at = &g_by_answer[bucket_of(&answer)];
    while (*at != index) {
        at = &g_flows[*at].next_by_answer;
    }
    *at = flow->next_by_answer;
    flow->used = false;
    flow->next_by_start = g_free;
    g_free = index;
}

static void forget_all_locked(void)
{
    memset(g_by_start, 0xFF, sizeof(g_by_start));
    memset(g_by_answer, 0xFF, sizeof(g_by_answer));
    g_free = NO_FLOW;
    if (g_flows == NULL) {
        return;
    }
    for (uint32_t i = FLOWS_MAX; i > 0u; --i) {
        g_flows[i - 1u].used = false;
        g_flows[i - 1u].next_by_start = g_free;
        g_free = (uint16_t)(i - 1u);
    }
}

static void sweep_locked(uint64_t now, bool make_room)
{
    flow_t *oldest = NULL;
    g_swept_ms = now;
    for (uint32_t i = 0u; i < FLOWS_MAX; ++i) {
        flow_t *flow = &g_flows[i];
        if (!flow->used) {
            continue;
        }
        if (now - flow->used_ms >= life_of(flow)) {
            forget_flow_locked(flow);
        } else if ((flow->protocol != TCP_PROTOCOL_NUMBER || flow->stage != STAGE_OPEN) &&
                   (oldest == NULL || flow->used_ms < oldest->used_ms)) {
            oldest = flow;
        }
    }
    if (make_room && g_free == NO_FLOW && oldest != NULL) {
        forget_flow_locked(oldest);
    }
}

static bool choose_port_locked(flow_t *flow)
{
    if (flow->protocol != TCP_PROTOCOL_NUMBER && flow->protocol != UDP_PROTOCOL_NUMBER &&
        flow->protocol != ICMP_PROTOCOL_NUMBER) {
        const ends_t answer = answer_ends(flow);
        return find_answer_locked(&answer) == NULL;
    }
    for (uint32_t i = 0u; i < PUBLIC_PORT_TRIES; ++i) {
        flow->shown_port = (uint16_t)(PUBLIC_PORT_FIRST + g_next_port++ % PUBLIC_PORT_COUNT);
        const ends_t answer = answer_ends(flow);
        if (find_answer_locked(&answer) == NULL) {
            return true;
        }
    }
    return false;
}

static flow_t *new_flow_locked(const ends_t *ends, uint32_t shown, uint64_t now)
{
    if (g_free == NO_FLOW) {
        sweep_locked(now, true);
    }
    if (g_free == NO_FLOW) {
        return NULL;
    }
    flow_t fresh = {
        .used_ms = now,
        .near = ends->from,
        .far = ends->to,
        .shown = shown != 0u ? shown : ends->from,
        .near_port = ends->from_port,
        .far_port = ends->to_port,
        .shown_port = ends->from_port,
        .protocol = ends->protocol,
        .used = true,
    };
    if (shown != 0u && !choose_port_locked(&fresh)) {
        return NULL;
    }
    const uint16_t index = g_free;
    flow_t *flow = &g_flows[index];
    g_free = flow->next_by_start;
    *flow = fresh;
    const ends_t start = start_ends(flow);
    const ends_t answer = answer_ends(flow);
    uint16_t *first = &g_by_start[bucket_of(&start)];
    flow->next_by_start = *first;
    *first = index;
    first = &g_by_answer[bucket_of(&answer)];
    flow->next_by_answer = *first;
    *first = index;
    return flow;
}

static void note_tcp(flow_t *flow, uint8_t flags, bool answer)
{
    if ((flags & (TCP_FIN | TCP_RST)) != 0u) {
        flow->stage = STAGE_CLOSING;
    } else if (flow->stage == STAGE_OPENING && (answer || (flags & TCP_SYN) == 0u)) {
        flow->stage = STAGE_OPEN;
    } else if (flow->stage == STAGE_CLOSING && (flags & (TCP_SYN | TCP_ACK)) == TCP_SYN) {
        flow->stage = STAGE_OPENING;
    }
}

static bool icmp_is_echo(const uint8_t *payload)
{
    return payload[0] == ICMP_TYPE_ECHO_REPLY || payload[0] == ICMP_TYPE_ECHO_REQUEST;
}

static bool icmp_is_error(const uint8_t *payload)
{
    return payload[0] == ICMP_TYPE_DEST_UNREACH || payload[0] == ICMP_TYPE_TIME_EXCEEDED ||
           payload[0] == ICMP_TYPE_BAD_HEADER;
}

static bool read_ends(uint32_t from, uint32_t to, uint8_t protocol, const uint8_t *payload,
                      uint32_t length, ends_t *out)
{
    *out = (ends_t){ .from = from, .to = to, .protocol = protocol };
    if (protocol == ICMP_PROTOCOL_NUMBER) {
        if (length < ICMP_HEADER_BYTES || !icmp_is_echo(payload)) {
            return false;
        }
        const uint16_t id = get16(payload + ICMP_ID_AT);
        const bool request = payload[0] == ICMP_TYPE_ECHO_REQUEST;
        out->from_port = request ? id : 0u;
        out->to_port = request ? 0u : id;
        return true;
    }
    if (protocol == TCP_PROTOCOL_NUMBER || protocol == UDP_PROTOCOL_NUMBER) {
        if (length < UDP_HEADER_BYTES) {
            return false;
        }
        out->from_port = get16(payload);
        out->to_port = get16(payload + 2);
    }
    return true;
}

static void rewrite(uint8_t *payload, uint32_t length, uint8_t protocol, bool from_side,
                    uint32_t before, uint32_t after, uint16_t port)
{
    if (protocol == ICMP_PROTOCOL_NUMBER) {
        change16(payload + ICMP_ID_AT, port, payload + ICMP_SUM_AT);
        return;
    }
    const bool tcp = protocol == TCP_PROTOCOL_NUMBER;
    if (!tcp && protocol != UDP_PROTOCOL_NUMBER) {
        return;
    }
    uint8_t *port_at = payload + (from_side ? 0u : 2u);
    if (length < (tcp ? TCP_HEADER_BYTES : UDP_HEADER_BYTES)) {
        put16(port_at, port);
        return;
    }
    uint8_t *sum = payload + (tcp ? TCP_SUM_AT : UDP_SUM_AT);
    if (!tcp && get16(sum) == 0u) {
        put16(port_at, port);
        return;
    }
    change_address_sum(before, after, sum);
    change16(port_at, port, sum);
    if (!tcp && get16(sum) == 0u) {
        put16(sum, 0xFFFFu);
    }
}

static void rewrite_quoted(uint8_t *message, uint32_t length, bool from_side, uint32_t address,
                           uint16_t port)
{
    uint8_t *quoted = message + ICMP_HEADER_BYTES;
    uint8_t *address_at = quoted + (from_side ? IP_FROM_AT : IP_TO_AT);
    const uint8_t protocol = quoted[9];
    uint8_t *inner = quoted + (uint32_t)(quoted[0] & 0x0Fu) * 4u;
    change_address_sum(get32(address_at), address, quoted + IP_SUM_AT);
    put16(address_at, (uint16_t)(address >> 16));
    put16(address_at + 2, (uint16_t)address);
    if (protocol == ICMP_PROTOCOL_NUMBER) {
        put16(inner + ICMP_ID_AT, port);
    } else if (protocol == TCP_PROTOCOL_NUMBER || protocol == UDP_PROTOCOL_NUMBER) {
        put16(inner + (from_side ? 0u : 2u), port);
    }
    put16(message + ICMP_SUM_AT, 0u);
    put16(message + ICMP_SUM_AT, net_checksum16(message, length));
}

static bool read_quoted(const uint8_t *message, uint32_t length, ends_t *out)
{
    if (length < ICMP_HEADER_BYTES + IP_HEADER_BYTES + QUOTED_L4_BYTES) {
        return false;
    }
    const uint8_t *quoted = message + ICMP_HEADER_BYTES;
    const uint32_t header = (uint32_t)(quoted[0] & 0x0Fu) * 4u;
    if ((quoted[0] >> 4) != 4u || header < IP_HEADER_BYTES ||
        length < ICMP_HEADER_BYTES + header + QUOTED_L4_BYTES) {
        return false;
    }
    return read_ends(get32(quoted + IP_FROM_AT), get32(quoted + IP_TO_AT), quoted[9],
                     quoted + header, QUOTED_L4_BYTES, out);
}

static bool from_outside(uint32_t interface)
{
    return interface == ethernet_main() ||
           (g_shared[0] != '\0' && interface == interface_find(g_shared));
}

static path_t route_error(ipv4_packet_info_t *info, uint8_t *payload, uint16_t length)
{
    ends_t sent;
    const bool own = interface_owns(info->dst);
    if (!read_quoted(payload, length, &sent)) {
        return own ? PATH_LOCAL : PATH_DROP;
    }
    const ends_t back = { sent.to, sent.from, sent.to_port, sent.from_port, sent.protocol };
    const uint64_t flags = lock_flows();
    const flow_t *found = find_answer_locked(&back);
    const bool of_start = found != NULL;
    if (found == NULL) {
        found = find_start_locked(&back);
    }
    const flow_t flow = found != NULL ? *found : (flow_t){ .used = false };
    unlock_flows(flags);
    if (!flow.used) {
        return own ? PATH_LOCAL : PATH_DROP;
    }
    if (flow.shown == flow.near && flow.shown_port == flow.near_port) {
        return PATH_ON;
    }
    if (of_start) {
        rewrite_quoted(payload, length, true, flow.near, flow.near_port);
        info->dst = flow.near;
    } else {
        rewrite_quoted(payload, length, false, flow.shown, flow.shown_port);
        info->src = flow.shown;
    }
    return PATH_ON;
}

static path_t route_new(const ipv4_packet_info_t *info, const uint8_t *payload, uint16_t length,
                        const ends_t *ends, uint8_t tcp_flags, uint32_t *shown)
{
    route_t way;
    if (!route_find(info->dst, INTERFACE_NONE, &way)) {
        icmp_send_error(info, payload, length, ICMP_TYPE_DEST_UNREACH, ICMP_CODE_NET_UNREACH, 0u);
        return PATH_DROP;
    }
    const bool outside = from_outside(info->interface);
    if (!firewall_allows_forwarded(ends->protocol, info->src, info->dst, ends->to_port, outside) ||
        (outside && ends->protocol == TCP_PROTOCOL_NUMBER && firewall_is_on() &&
         (tcp_flags & (TCP_SYN | TCP_ACK)) != TCP_SYN)) {
        return PATH_DROP;
    }
    *shown = 0u;
    if (g_shared[0] != '\0' && way.index != info->interface &&
        way.index == interface_find(g_shared)) {
        *shown = ipv4_source_on(info->dst, way.index);
        if (*shown == 0u) {
            return PATH_DROP;
        }
    }
    return PATH_ON;
}

static path_t route_packet(ipv4_packet_info_t *info, uint8_t *payload, uint16_t length)
{
    ends_t ends;
    const bool own = interface_owns(info->dst);
    if (info->protocol == ICMP_PROTOCOL_NUMBER && length >= ICMP_HEADER_BYTES &&
        icmp_is_error(payload)) {
        return route_error(info, payload, length);
    }
    if (!read_ends(info->src, info->dst, info->protocol, payload, length, &ends)) {
        return own ? PATH_LOCAL : PATH_DROP;
    }
    const uint8_t tcp_flags = info->protocol == TCP_PROTOCOL_NUMBER && length >= TCP_HEADER_BYTES
                                  ? payload[TCP_FLAGS_AT] : 0u;
    const uint64_t now = now_ms();
    uint64_t flags = lock_flows();
    flow_t *found = find_answer_locked(&ends);
    const bool answer = found != NULL;
    if (found == NULL) {
        found = find_start_locked(&ends);
    }
    if (found != NULL && now - found->used_ms >= life_of(found)) {
        forget_flow_locked(found);
        found = NULL;
    }
    if (found == NULL) {
        unlock_flows(flags);
        if (own) {
            return PATH_LOCAL;
        }
        uint32_t shown = 0u;
        const path_t path = route_new(info, payload, length, &ends, tcp_flags, &shown);
        if (path != PATH_ON) {
            return path;
        }
        flags = lock_flows();
        found = new_flow_locked(&ends, shown, now);
        if (found == NULL) {
            unlock_flows(flags);
            return PATH_DROP;
        }
    }
    found->used_ms = now;
    if (info->protocol == TCP_PROTOCOL_NUMBER) {
        note_tcp(found, tcp_flags, answer);
    }
    const flow_t flow = *found;
    unlock_flows(flags);
    if (flow.shown == flow.near && flow.shown_port == flow.near_port) {
        return PATH_ON;
    }
    if (answer) {
        rewrite(payload, length, info->protocol, false, info->dst, flow.near, flow.near_port);
        info->dst = flow.near;
    } else {
        rewrite(payload, length, info->protocol, true, info->src, flow.shown, flow.shown_port);
        info->src = flow.shown;
    }
    return PATH_ON;
}

static bool source_is_plausible(const ipv4_packet_info_t *info)
{
    route_t back;
    return info->src != 0u && !ipv4_is_multicast(info->src) && !interface_owns(info->src) &&
           route_find(info->src, INTERFACE_NONE, &back) && back.index == info->interface;
}

bool forward_takes(const ipv4_packet_info_t *info, const uint8_t *payload, uint16_t length)
{
    if (!forward_enabled() || net_address_is_v6(info->dst) || ipv4_is_multicast(info->dst) ||
        ipv4_is_broadcast(info->dst) || info->dst == 0u || (info->dst >> 24) == 127u) {
        return false;
    }
    const bool own = interface_owns(info->dst);
    if (!own && !source_is_plausible(info)) {
        return true;
    }
    ipv4_packet_info_t onward = *info;
    memcpy(g_copy, payload, length);
    const path_t path = route_packet(&onward, g_copy, length);
    if (path != PATH_ON) {
        return path == PATH_DROP;
    }
    if (info->ttl <= 1u) {
        icmp_send_error(info, payload, length, ICMP_TYPE_TIME_EXCEEDED, 0u, 0u);
        return true;
    }
    --onward.ttl;
    uint32_t mtu = 0u;
    const int32_t rc = ipv4_pass_on(&onward, g_copy, length, &mtu);
    if (rc == -NET_EMSGSIZE) {
        icmp_send_error(info, payload, length, ICMP_TYPE_DEST_UNREACH, ICMP_CODE_FRAG_NEEDED,
                        (uint16_t)mtu);
    } else if (rc == -NET_ENETUNREACH) {
        icmp_send_error(info, payload, length, ICMP_TYPE_DEST_UNREACH, ICMP_CODE_NET_UNREACH, 0u);
    }
    return true;
}

bool forward_enabled(void)
{
    return __atomic_load_n(&g_on, __ATOMIC_ACQUIRE) != 0u;
}

static void apply(void)
{
    const bool wanted = g_asked || g_shared[0] != '\0';
    if (wanted && g_flows == NULL) {
        flow_t *flows = calloc(FLOWS_MAX, sizeof(*flows));
        uint8_t *copy = malloc(IPV4_MAX_PAYLOAD);
        if (flows == NULL || copy == NULL) {
            free(flows);
            free(copy);
            return;
        }
        const uint64_t flags = lock_flows();
        if (g_flows == NULL) {
            g_flows = flows;
            g_copy = copy;
            flows = NULL;
            copy = NULL;
        }
        unlock_flows(flags);
        free(flows);
        free(copy);
    }
    const uint64_t flags = lock_flows();
    forget_all_locked();
    unlock_flows(flags);
    __atomic_store_n(&g_on, wanted ? 1u : 0u, __ATOMIC_RELEASE);
}

void forward_set_enabled(bool enabled)
{
    if (g_asked != enabled) {
        g_asked = enabled;
        apply();
    }
}

void forward_share(const char name[INTERFACE_NAME_BYTES])
{
    if (strncmp(g_shared, name, INTERFACE_NAME_BYTES) == 0) {
        return;
    }
    const uint64_t flags = lock_flows();
    strncpy(g_shared, name, INTERFACE_NAME_BYTES - 1u);
    unlock_flows(flags);
    apply();
}

void forward_process_timer(void)
{
    if (!forward_enabled()) {
        return;
    }
    const uint64_t now = now_ms();
    const uint64_t flags = lock_flows();
    if (now - g_swept_ms >= SWEEP_MS) {
        sweep_locked(now, false);
    }
    unlock_flows(flags);
}
