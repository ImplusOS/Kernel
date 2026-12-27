#include "IGMP.h"

#include <stddef.h>
#include <string.h>

#include "Network/Ethernet/Ethernet.h"
#include "Network/IPv4.h"
#include "Network/Interface.h"
#include "Network/NetworkUtils.h"

#define IGMP_MESSAGE_BYTES 8u
#define IGMP_TYPE_QUERY 0x11u
#define IGMP_TYPE_V2_REPORT 0x16u
#define IGMP_TYPE_LEAVE 0x17u
#define IGMP_ALL_ROUTERS 0xE0000002u
#define IGMP_ALL_HOSTS 0xE0000001u
#define IGMP_REPORT_MAX 64u

static void igmp_send(uint8_t type, uint32_t group, uint32_t destination)
{
    uint8_t message[IGMP_MESSAGE_BYTES];
    memset(message, 0, sizeof(message));
    message[0] = type;
    message[4] = (uint8_t)(group >> 24);
    message[5] = (uint8_t)(group >> 16);
    message[6] = (uint8_t)(group >> 8);
    message[7] = (uint8_t)group;
    const uint16_t checksum = net_checksum16(message, sizeof(message));
    message[2] = (uint8_t)(checksum >> 8);
    message[3] = (uint8_t)checksum;

    const ipv4_send_options_t options = {
        .ttl = 1u, .tos = 0xC0u, .multicast_silent = 1u, .interface = (uint8_t)ethernet_main(),
    };
    (void)ipv4_send_packet(IPV4_SRC_LOCAL, destination, IGMP_PROTOCOL_NUMBER,
                           &options, message, sizeof(message));
}

void igmp_group_joined(uint32_t group)
{
    if (group != IGMP_ALL_HOSTS) {
        igmp_send(IGMP_TYPE_V2_REPORT, group, group);
    }
}

void igmp_group_left(uint32_t group)
{
    if (group != IGMP_ALL_HOSTS) {
        igmp_send(IGMP_TYPE_LEAVE, group, IGMP_ALL_ROUTERS);
    }
}

static void igmp_on_ipv4(const ipv4_packet_info_t *info,
                         const uint8_t *payload, uint16_t payload_len)
{
    if (info->loopback != 0u || payload_len < IGMP_MESSAGE_BYTES ||
        payload[0] != IGMP_TYPE_QUERY ||
        net_checksum16(payload, payload_len) != 0u) {
        return;
    }
    const uint32_t asked = ((uint32_t)payload[4] << 24) |
                           ((uint32_t)payload[5] << 16) |
                           ((uint32_t)payload[6] << 8) | (uint32_t)payload[7];
    uint32_t groups[IGMP_REPORT_MAX];
    const uint32_t count = ipv4_multicast_list(groups, IGMP_REPORT_MAX);
    for (uint32_t i = 0; i < count; ++i) {
        if (asked == 0u || asked == groups[i]) {
            igmp_group_joined(groups[i]);
        }
    }
}

void igmp_init(void)
{
    (void)ipv4_register_protocol(IGMP_PROTOCOL_NUMBER, igmp_on_ipv4);
}
