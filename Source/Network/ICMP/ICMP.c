#include "ICMP.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "Core/Timer/Timer.h"
#include "Network/IPv4.h"
#include "Network/IPv6/IPv6.h"
#include "Network/NetworkErrors.h"
#include "Network/NetworkUtils.h"
#include "Network/TCP/TCP.h"
#include "Network/UDP/UDP.h"

typedef struct __attribute__((packed)) {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    uint16_t id;
    uint16_t sequence;
} icmp_header_t;

#define ICMP_MAX_PAYLOAD 1472u

static uint16_t icmp_checksum(const uint8_t *data, uint16_t len)
{
    uint32_t sum = 0;
    uint16_t i = 0;
    while ((uint16_t)(i + 1u) < len) {
        uint16_t word = (uint16_t)(((uint16_t)data[i] << 8) | (uint16_t)data[i + 1u]);
        sum += (uint32_t)word;
        i = (uint16_t)(i + 2u);
    }
    if ((len & 1u) != 0u) {
        sum += (uint32_t)((uint16_t)data[len - 1u] << 8);
    }
    while ((sum >> 16) != 0u) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)~(sum & 0xFFFFu);
}

#define ICMP_QUOTE_BYTES 28u
#define ICMP_ERROR_INTERVAL_MS 5u

static uint16_t icmp_read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t icmp_read_be32(const uint8_t *p)
{
    return ((uint32_t)icmp_read_be16(p) << 16) | icmp_read_be16(p + 2u);
}

static int32_t icmp_unreachable_error(uint8_t code)
{
    switch (code) {
    case 0u: case 6u: case 9u: case 11u:
        return NET_ENETUNREACH;
    case ICMP_CODE_PORT_UNREACH: case 2u:
        return NET_ECONNREFUSED;
    default:
        return NET_EHOSTUNREACH;
    }
}

static void icmp_on_unreachable(const uint8_t *payload, uint16_t payload_len)
{
    if (payload_len < sizeof(icmp_header_t) + ICMP_QUOTE_BYTES ||
        icmp_checksum(payload, payload_len) != 0u) {
        return;
    }
    const uint8_t code = payload[1];
    const uint8_t *quoted = payload + sizeof(icmp_header_t);
    const uint32_t header = (uint32_t)(quoted[0] & 0x0Fu) * 4u;
    if ((quoted[0] >> 4) != 4u || header < 20u ||
        payload_len < sizeof(icmp_header_t) + header + 8u) {
        return;
    }
    if (!ipv4_is_own_address(icmp_read_be32(quoted + 12u))) {
        return;
    }
    const uint32_t remote_ip = icmp_read_be32(quoted + 16u);
    const uint16_t local_port = icmp_read_be16(quoted + header);
    const uint16_t remote_port = icmp_read_be16(quoted + header + 2u);
    uint32_t mtu = 0u;
    int32_t error = icmp_unreachable_error(code);
    if (code == ICMP_CODE_FRAG_NEEDED) {
        mtu = icmp_read_be16(payload + 6u);
        if (mtu < 576u) mtu = 576u;
        error = NET_EMSGSIZE;
    }
    if (quoted[9] == TCP_PROTOCOL_NUMBER) {
        tcp_on_unreachable(remote_ip, remote_port, local_port, error, mtu);
    } else if (quoted[9] == UDP_PROTOCOL_NUMBER) {
        udp_on_unreachable(remote_ip, remote_port, local_port, error);
    }
}

static void icmp_send_error_from(uint32_t from, const ipv4_packet_info_t *info,
                                 const uint8_t *payload, uint16_t payload_len,
                                 uint8_t type, uint8_t code, uint16_t mtu)
{
    static uint64_t last_ms;
    const uint64_t now_ms = timer_monotonic_ns() / 1000000ull;
    if (payload_len < 8u || ipv4_is_multicast(info->dst) ||
        ipv4_is_broadcast(info->dst) || info->src == 0u) {
        return;
    }
    if (info->loopback == 0u && now_ms - last_ms < ICMP_ERROR_INTERVAL_MS) {
        return;
    }
    last_ms = now_ms;

    uint8_t message[sizeof(icmp_header_t) + ICMP_QUOTE_BYTES];
    memset(message, 0, sizeof(message));
    message[0] = type;
    message[1] = code;
    message[6] = (uint8_t)(mtu >> 8);
    message[7] = (uint8_t)mtu;
    uint8_t *quoted = message + sizeof(icmp_header_t);
    const uint16_t total = (uint16_t)(20u + payload_len);
    quoted[0] = 0x45u;
    quoted[1] = info->tos;
    quoted[2] = (uint8_t)(total >> 8);
    quoted[3] = (uint8_t)total;
    quoted[8] = info->ttl;
    quoted[9] = info->protocol;
    for (uint32_t i = 0; i < 4u; ++i) {
        quoted[12u + i] = (uint8_t)(info->src >> (24u - 8u * i));
        quoted[16u + i] = (uint8_t)(info->dst >> (24u - 8u * i));
    }
    const uint16_t header_sum = net_checksum16(quoted, 20u);
    quoted[10] = (uint8_t)(header_sum >> 8);
    quoted[11] = (uint8_t)header_sum;
    memcpy(quoted + 20u, payload, 8u);
    const uint16_t sum = icmp_checksum(message, (uint16_t)sizeof(message));
    message[2] = (uint8_t)(sum >> 8);
    message[3] = (uint8_t)sum;
    (void)ipv4_send_from(from, info->src, ICMP_PROTOCOL_NUMBER,
                         message, (uint16_t)sizeof(message));
}

void icmp_send_port_unreachable(const ipv4_packet_info_t *info,
                                const uint8_t *payload, uint16_t payload_len)
{
    if (net_address_is_v6(info->src)) {
        icmpv6_send_port_unreachable(info, payload, payload_len);
        return;
    }
    icmp_send_error_from(info->dst, info, payload, payload_len, ICMP_TYPE_DEST_UNREACH,
                         ICMP_CODE_PORT_UNREACH, 0u);
}

void icmp_send_error(const ipv4_packet_info_t *info, const uint8_t *payload,
                     uint16_t payload_len, uint8_t type, uint8_t code, uint16_t mtu)
{
    if (info->protocol == ICMP_PROTOCOL_NUMBER &&
        (payload_len == 0u || (payload[0] != ICMP_TYPE_ECHO_REQUEST &&
                               payload[0] != ICMP_TYPE_ECHO_REPLY))) {
        return;
    }
    const uint32_t from = ipv4_source_on(info->src, info->interface);
    if (from != 0u) {
        icmp_send_error_from(from, info, payload, payload_len, type, code, mtu);
    }
}

static void icmp_on_ipv4(const ipv4_packet_info_t *info,
                         const uint8_t *payload, uint16_t payload_len)
{
    const uint32_t src_ip = info->src;
    if (payload == NULL || payload_len < sizeof(icmp_header_t)) return;

    const icmp_header_t *hdr = (const icmp_header_t *)payload;

    if (hdr->type == ICMP_TYPE_DEST_UNREACH) {
        icmp_on_unreachable(payload, payload_len);
        return;
    }

    if (hdr->type == ICMP_TYPE_ECHO_REQUEST && hdr->code == 0u &&
        ipv4_is_own_address(info->dst)) {
        const uint16_t data_len = (uint16_t)(payload_len - sizeof(icmp_header_t));
        uint8_t *reply = malloc(payload_len);
        if (reply == NULL) {
            return;
        }

        icmp_header_t *rhdr = (icmp_header_t *)reply;
        rhdr->type = ICMP_TYPE_ECHO_REPLY;
        rhdr->code = 0;
        rhdr->checksum = 0;
        rhdr->id = hdr->id;
        rhdr->sequence = hdr->sequence;

        if (data_len > 0) {
            memcpy(reply + sizeof(icmp_header_t),
                   payload + sizeof(icmp_header_t), data_len);
        }

        uint16_t total = (uint16_t)(sizeof(icmp_header_t) + data_len);
        rhdr->checksum = net_htons(icmp_checksum(reply, total));

        const ipv4_send_options_t options = { .ttl = 0u };
        (void)ipv4_send_packet(info->dst, src_ip, ICMP_PROTOCOL_NUMBER, &options, reply, total);
        free(reply);
    }
}

void icmp_init(void)
{
    (void)ipv4_register_protocol(ICMP_PROTOCOL_NUMBER, icmp_on_ipv4);
}

bool icmp_send_echo_request(uint32_t dst_ip, uint16_t id, uint16_t seq,
                            const void *data, uint16_t data_len)
{
    uint8_t packet[sizeof(icmp_header_t) + ICMP_MAX_PAYLOAD];
    if (data_len > ICMP_MAX_PAYLOAD) data_len = ICMP_MAX_PAYLOAD;

    icmp_header_t *hdr = (icmp_header_t *)packet;
    hdr->type = ICMP_TYPE_ECHO_REQUEST;
    hdr->code = 0;
    hdr->checksum = 0;
    hdr->id = net_htons(id);
    hdr->sequence = net_htons(seq);

    if (data_len > 0 && data != NULL) {
        memcpy(packet + sizeof(icmp_header_t), data, data_len);
    }

    uint16_t total = (uint16_t)(sizeof(icmp_header_t) + data_len);
    hdr->checksum = net_htons(icmp_checksum(packet, total));

    return ipv4_send(dst_ip, ICMP_PROTOCOL_NUMBER, packet, total);
}
