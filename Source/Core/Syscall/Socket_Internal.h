#pragma once

#include "Core/Sync/Spinlock.h"
#include "Kernel/Config.h"
#include "Network/IPv6/NetAddress.h"
#include "Network/RawSocket.h"
#include "Network/TCP/TCP.h"

#include <stdint.h>

#define SOCKET_TYPE_STREAM 1
#define SOCKET_TYPE_DGRAM  2
#define SOCKET_TYPE_RAW    3

#define SOCKET_HOLDER_BYTES ((OS_CONFIG_PROCESS_MAX_COUNT + 7u) / 8u)

typedef struct {
    uint8_t  type_of_service;
    uint8_t  time_to_live;
    uint8_t  multicast_ttl;
    uint8_t  multicast_quiet;
    uint8_t  mtu_discover;
    uint8_t  want_packet_info;
    uint8_t  want_ttl;
    uint8_t  want_tos;
    uint8_t  want_errors;
    uint32_t multicast_interface;
    uint32_t multicast_index;
} socket_ip_options_t;

typedef struct {
    uint8_t used;
    uint8_t type;
    uint8_t family;
    uint8_t only_v6;
    uint8_t raw_kind;
    uint16_t raw_protocol;
    uint32_t private_loopback;

    uint8_t holders[SOCKET_HOLDER_BYTES];

    uint16_t inflight;
    int32_t connection_id;
    uint32_t bound_ip;
    uint16_t bound_port;
    uint16_t backlog;
    uint8_t reuse_address;
    uint8_t reuse_port;
    uint8_t broadcast;
    uint8_t urgent_inline;
    uint8_t listening;
    uint8_t connecting;
    uint8_t shutdown_read;
    uint8_t shutdown_write;
    int32_t last_error;

    uint32_t udp_peer_ip;
    uint16_t udp_peer_port;
    uint8_t udp_connected;

    uint8_t nonblocking;

    uint8_t linger_on;
    uint32_t linger_s;
    uint32_t receive_timeout_ms;
    uint32_t send_timeout_ms;
    uint32_t receive_buffer;
    uint32_t send_buffer;
    int32_t priority;
    uint32_t mark;

    socket_ip_options_t ip;
    tcp_options_t tcp;
} kernel_socket_t;

kernel_socket_t *socket_enter(int32_t fd);
void socket_leave(void);
int32_t socket_udp_key(const kernel_socket_t *s);
uint32_t socket_any_address(const kernel_socket_t *s);
