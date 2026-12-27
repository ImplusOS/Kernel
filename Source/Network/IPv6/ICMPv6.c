#include "Network/IPv6/IPv6_Internal.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Timer/Timer.h"
#include "Network/Ethernet/Ethernet.h"
#include "Network/NetworkErrors.h"
#include "Network/RawSocket.h"
#include "Network/TCP/TCP.h"
#include "Network/UDP/UDP.h"

#define TYPE_UNREACHABLE   1u
#define TYPE_TOO_BIG       2u
#define TYPE_ECHO_REQUEST  128u
#define TYPE_ECHO_REPLY    129u
#define TYPE_GROUP_QUERY   130u
#define TYPE_ND_FIRST      133u
#define TYPE_ND_LAST       137u
#define TYPE_GROUP_REPORT  143u
#define CODE_PORT          4u
#define HEADER_BYTES       8u
#define ERROR_BYTES        (IPV6_MTU_MIN - IPV6_HEADER_BYTES)
#define ERROR_INTERVAL_MS  5u
#define REPORT_JOIN        4u
#define REPORT_LEAVE       3u

static uint16_t be16_at(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t be32_at(const uint8_t *p)
{
    return ((uint32_t)be16_at(p) << 16) | be16_at(p + 2);
}

static void put_checksum(uint8_t *message, uint32_t length, uint32_t pseudo)
{
    message[2] = 0u;
    message[3] = 0u;
    const uint16_t sum = net_sum_finish(net_sum_bytes(pseudo, message, length));
    message[2] = (uint8_t)(sum >> 8);
    message[3] = (uint8_t)sum;
}

static void send_from(uint32_t interface, const ipv6_packet_t *packet)
{
    ipv6_way_t way = { .interface = interface, .mtu = ipv6_link_mtu(interface) };
    memcpy(way.hop, packet->target, NET_ADDRESS_BYTES);
    if (way.mtu != 0u) {
        (void)ipv6_output(packet, &way, 0u, way.mtu, false);
    }
}

void icmpv6_send(uint32_t interface, const uint8_t *source, const uint8_t *target,
                 uint8_t hop_limit, uint8_t *message, uint32_t length)
{
    put_checksum(message, length, net_sum_pseudo_v6(source, target, ICMPV6_PROTOCOL, length));
    const ipv6_packet_t packet = {
        .source = source, .target = target, .hop_limit = hop_limit, .next = ICMPV6_PROTOCOL,
        .payload = message, .length = length,
    };
    send_from(interface, &packet);
}

static void send_message(uint32_t source, uint32_t target, const ipv4_send_options_t *options,
                         uint8_t *message, uint32_t length)
{
    put_checksum(message, length, net_sum_pseudo(source, target, ICMPV6_PROTOCOL, length));
    (void)ipv6_send_packet(source, target, ICMPV6_PROTOCOL, options, message, length);
}

static int32_t unreachable_error(uint8_t code)
{
    switch (code) {
        case 0u:        return NET_ENETUNREACH;
        case 1u:        return NET_EACCES;
        case CODE_PORT: return NET_ECONNREFUSED;
        default:        return NET_EHOSTUNREACH;
    }
}

static void on_error(uint32_t interface, const uint8_t *message, uint32_t length)
{
    const uint8_t *quoted = message + HEADER_BYTES;
    if (length < HEADER_BYTES + IPV6_HEADER_BYTES + 8u || (quoted[0] >> 4) != 6u) {
        return;
    }
    const uint32_t local = net_address_intern_on(quoted + 8, interface);
    const uint32_t remote = net_address_intern_on(quoted + 24, interface);
    if (!net_address_is_v6(remote) || !ipv6_is_own_address(local)) {
        return;
    }
    int32_t error = unreachable_error(message[1]);
    uint32_t mtu = 0u;
    if (message[0] == TYPE_TOO_BIG) {
        mtu = be32_at(message + 4);
        mtu = mtu < IPV6_MTU_MIN ? IPV6_MTU_MIN : mtu;
        if (mtu >= ipv6_path_mtu(remote, INTERFACE_NONE)) {
            return;
        }
        net_address_set_path_mtu(remote, (uint16_t)mtu);
        error = NET_EMSGSIZE;
    }
    const uint8_t *ports = quoted + IPV6_HEADER_BYTES;
    if (quoted[6] == TCP_PROTOCOL_NUMBER) {
        tcp_on_unreachable(remote, be16_at(ports + 2), be16_at(ports), error, mtu);
    } else if (quoted[6] == UDP_PROTOCOL_NUMBER) {
        udp_on_unreachable(remote, be16_at(ports + 2), be16_at(ports), error);
    }
}

static void on_info(const ipv4_packet_info_t *info, const uint8_t *payload, uint16_t length)
{
    if (payload == NULL || length < HEADER_BYTES || !net_address_is_v6(info->src)) {
        return;
    }
    if (payload[0] == TYPE_UNREACHABLE || payload[0] == TYPE_TOO_BIG) {
        on_error(info->interface, payload, length);
        return;
    }
    uint8_t *reply = payload[0] == TYPE_ECHO_REQUEST ? malloc(length) : NULL;
    if (reply == NULL) {
        return;
    }
    memcpy(reply, payload, length);
    reply[0] = TYPE_ECHO_REPLY;
    const uint32_t from = net_address_is_v6_multicast(info->dst) ? ipv6_source_on(info->src, info->interface)
                                                                 : info->dst;
    if (from != 0u) {
        const ipv4_send_options_t options = { .ttl = 0u };
        send_message(from, info->src, &options, reply, length);
    }
    free(reply);
}

void icmpv6_receive(const ipv6_packet_t *p)
{
    const uint32_t pseudo = net_sum_pseudo_v6(p->source, p->target, ICMPV6_PROTOCOL, p->length);
    if (p->length < 4u || net_sum_finish(net_sum_bytes(pseudo, p->payload, p->length)) != 0u) {
        return;
    }
    const uint8_t type = p->payload[0];
    const ipv4_packet_info_t info = {
        .src = net_address_intern_scoped(p->source),
        .dst = net_address_intern_scoped(p->target),
        .protocol = ICMPV6_PROTOCOL, .ttl = p->hop_limit, .interface = (uint8_t)p->interface,
    };
    if (type == TYPE_GROUP_QUERY || (type >= TYPE_ND_FIRST && type <= TYPE_ND_LAST)) {
        raw_deliver(&info, p->payload, (uint16_t)p->length);
    }
    if (type >= TYPE_ND_FIRST && type <= TYPE_ND_LAST) {
        if (p->hop_limit == IPV6_ND_HOP_LIMIT && p->payload[1] == 0u &&
            ethernet_has(p->interface)) {
            ndp_receive(p);
        }
        return;
    }
    if (type == TYPE_GROUP_QUERY) {
        ipv6_report_all_groups(p->interface);
        return;
    }
    ip_dispatch(&info, p->payload, (uint16_t)p->length);
}

void icmpv6_init(void)
{
    (void)ipv4_register_protocol(ICMPV6_PROTOCOL, on_info);
}

void icmpv6_send_port_unreachable(const ipv4_packet_info_t *info, const uint8_t *payload,
                                  uint16_t payload_length)
{
    static uint64_t last_ms;
    const uint64_t now = timer_monotonic_ns() / 1000000ull;
    if (net_address_is_v6_multicast(info->dst) || net_address_is_any(info->src) ||
        (info->loopback == 0u && now - last_ms < ERROR_INTERVAL_MS)) {
        return;
    }
    last_ms = now;
    uint8_t message[ERROR_BYTES];
    uint8_t *quoted = message + HEADER_BYTES;
    const uint32_t room = ERROR_BYTES - HEADER_BYTES - IPV6_HEADER_BYTES;
    const uint32_t kept = payload_length < room ? payload_length : room;
    memset(message, 0, HEADER_BYTES + IPV6_HEADER_BYTES);
    message[0] = TYPE_UNREACHABLE;
    message[1] = CODE_PORT;
    quoted[0] = 0x60u;
    quoted[4] = (uint8_t)(payload_length >> 8);
    quoted[5] = (uint8_t)payload_length;
    quoted[6] = info->protocol;
    quoted[7] = info->ttl;
    (void)net_address_get(info->src, quoted + 8);
    (void)net_address_get(info->dst, quoted + 24);
    memcpy(quoted + IPV6_HEADER_BYTES, payload, kept);
    send_message(info->dst, info->src, NULL, message, HEADER_BYTES + IPV6_HEADER_BYTES + kept);
}

void icmpv6_report_group(const uint8_t *group, bool joined)
{
    static const uint8_t reports_to[NET_ADDRESS_BYTES] = { 0xFFu, 0x02u, [15] = 0x16u };
    static const uint8_t router_alert[8] = { ICMPV6_PROTOCOL, 0u, 5u, 2u, 0u, 0u, 1u, 0u };
    const uint32_t scope = net_address_scope(group);
    const uint32_t interface = scope != 0u ? scope : ethernet_main();
    uint8_t source[NET_ADDRESS_BYTES];
    if (!ethernet_has(interface)) {
        return;
    }
    if (!ipv6_pick_source(reports_to, interface, source)) {
        memset(source, 0, sizeof(source));
    }
    uint8_t packet[sizeof(router_alert) + 28u];
    uint8_t *message = packet + sizeof(router_alert);
    memset(packet, 0, sizeof(packet));
    memcpy(packet, router_alert, sizeof(router_alert));
    message[0] = TYPE_GROUP_REPORT;
    message[7] = 1u;
    message[8] = joined ? REPORT_JOIN : REPORT_LEAVE;
    memcpy(message + 12, group, NET_ADDRESS_BYTES);
    net_address_set_scope(message + 12, 0u);
    put_checksum(message, 28u, net_sum_pseudo_v6(source, reports_to, ICMPV6_PROTOCOL, 28u));
    const ipv6_packet_t p = {
        .source = source, .target = reports_to, .hop_limit = 1u, .next = IPV6_NEXT_HOP_BY_HOP,
        .payload = packet, .length = sizeof(packet),
    };
    send_from(interface, &p);
}
