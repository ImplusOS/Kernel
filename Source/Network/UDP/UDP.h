#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Network/IPv4.h"

#define UDP_PROTOCOL_NUMBER 17u
#define UDP_MAX_PAYLOAD 65507u

typedef void (*udp_rx_handler_t)(uint32_t src_ipv4_addr,
                                 uint16_t src_port,
                                 uint32_t dst_ipv4_addr,
                                 uint16_t dst_port,
                                 const uint8_t *payload,
                                 uint16_t payload_len);

void udp_init(void);

bool udp_bind(uint16_t port, udp_rx_handler_t handler);
void udp_unbind(uint16_t port);

bool udp_send(uint32_t dst_ipv4_addr,
              uint16_t src_port,
              uint16_t dst_port,
              const void *payload,
              uint16_t payload_len);

bool udp_send_from(uint64_t src_ipv4_addr,
                   uint32_t dst_ipv4_addr,
                   uint16_t src_port,
                   uint16_t dst_port,
                   const void *payload,
                   uint16_t payload_len);

int32_t udp_send_packet(uint64_t src_ipv4_addr,
                        uint32_t dst_ipv4_addr,
                        uint16_t src_port,
                        uint16_t dst_port,
                        const ipv4_send_options_t *options,
                        const void *payload,
                        uint32_t payload_len);

void udp_on_unreachable(uint32_t remote_ip, uint16_t remote_port,
                        uint16_t local_port, int32_t error);

bool udp_uses_address(uint32_t address);

#define UDP_USER_HEADER_BYTES 8u
#define UDP_USER_NATIVE_PAYLOAD 1472u
#define UDP_USER_BUFFER_DEFAULT 212992u

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t length;
    uint8_t  ttl;
    uint8_t  tos;
} udp_datagram_t;

typedef struct {
    uint32_t local_ip;
    uint8_t  reuse_address;
    uint8_t  reuse_port;
    uint8_t  interface;
} udp_bind_options_t;

int32_t udp_user_bind(int32_t owner_pid, uint16_t port);
int32_t udp_user_bind_with(int32_t owner_pid, uint16_t port,
                           const udp_bind_options_t *options);
int32_t udp_user_unbind(int32_t owner_pid, uint16_t port);

int32_t udp_user_connect(int32_t owner_pid, uint16_t port,
                         uint32_t peer_ip, uint16_t peer_port);
int32_t udp_user_set_buffer(int32_t owner_pid, uint16_t port, uint32_t bytes);
void udp_user_set_interface(int32_t owner_pid, uint16_t port, uint8_t interface);
int32_t udp_user_membership(int32_t owner_pid, uint16_t port,
                            uint32_t group, int join);

int32_t udp_user_take(int32_t owner_pid, uint16_t port, void *out,
                      uint32_t capacity, int peek, udp_datagram_t *info);
int32_t udp_user_take_error(int32_t owner_pid, uint16_t port);
int32_t udp_user_has_error(int32_t owner_pid, uint16_t port);
int32_t udp_user_next_length(int32_t owner_pid, uint16_t port);

int32_t udp_user_recv(int32_t owner_pid,
                      uint16_t port,
                      uint8_t *out_buf,
                      uint32_t out_buf_len);

int32_t udp_user_available(int32_t owner_pid, uint16_t port);

uint32_t udp_user_rx_seq(int32_t owner_pid, uint16_t port);
void    udp_user_release_all(int32_t owner_pid);
