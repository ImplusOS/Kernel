#pragma once

#include <stdint.h>
#include <stdbool.h>

#include "Network/IPv4.h"

#define ICMP_PROTOCOL_NUMBER 1u

#define ICMP_TYPE_ECHO_REPLY    0u
#define ICMP_TYPE_ECHO_REQUEST  8u
#define ICMP_TYPE_DEST_UNREACH  3u
#define ICMP_TYPE_TIME_EXCEEDED 11u
#define ICMP_TYPE_BAD_HEADER    12u

#define ICMP_CODE_NET_UNREACH    0u
#define ICMP_CODE_PORT_UNREACH   3u
#define ICMP_CODE_FRAG_NEEDED    4u

void icmp_init(void);
void icmp_send_port_unreachable(const ipv4_packet_info_t *info,
                                const uint8_t *payload, uint16_t payload_len);
void icmp_send_error(const ipv4_packet_info_t *info, const uint8_t *payload,
                     uint16_t payload_len, uint8_t type, uint8_t code, uint16_t mtu);
bool icmp_send_echo_request(uint32_t dst_ip, uint16_t id, uint16_t seq,
                            const void *data, uint16_t data_len);
