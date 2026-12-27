#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint32_t src;
    uint32_t dst;
    uint8_t  protocol;
    uint8_t  ttl;
    uint8_t  tos;
    uint8_t  loopback;
    uint8_t  interface;
    uint8_t  dont_fragment;
} ipv4_packet_info_t;

typedef void (*ipv4_protocol_handler_t)(const ipv4_packet_info_t *info,
                                        const uint8_t *payload,
                                        uint16_t payload_len);

typedef struct {
    uint8_t ttl;
    uint8_t tos;
    uint8_t dont_fragment;
    uint8_t multicast_silent;
    uint8_t host_only;
    uint8_t interface;
} ipv4_send_options_t;

#define IPV4_MTU 1500u
#define IPV4_EVERYONE 0xFFFFFFFFu
#define IPV4_MAX_PAYLOAD 65515u

void ipv4_init(uint32_t local_ipv4_addr,
               uint32_t subnet_mask,
               uint32_t gateway_ipv4_addr);

void ipv4_set_address(uint32_t interface,
                      uint32_t local_ipv4_addr,
                      uint32_t subnet_mask,
                      uint32_t gateway_ipv4_addr);

uint32_t ipv4_local_address(void);

uint32_t ipv4_subnet_mask(void);

uint32_t ipv4_gateway(void);

bool ipv4_is_loopback(uint32_t dst_ipv4_addr);

uint32_t ipv4_source_for(uint32_t dst_ipv4_addr);
uint32_t ipv4_source_on(uint32_t dst_ipv4_addr, uint32_t interface);
uint32_t ipv4_mtu_to(uint32_t dst_ipv4_addr, uint32_t interface);

void ipv4_receive(uint32_t interface, const uint8_t *packet, uint32_t length);
bool ipv4_receive_later(uint32_t interface, const uint8_t *packet, uint32_t length);

void ipv4_loopback_deliver(void);
bool ipv4_loopback_pending(void);

bool ipv4_register_protocol(uint8_t protocol, ipv4_protocol_handler_t handler);

bool ipv4_send(uint32_t dst_ipv4_addr,
               uint8_t protocol,
               const void *payload,
               uint16_t payload_len);

#define IPV4_SRC_LOCAL 0x100000000ull
bool ipv4_send_from(uint64_t src_ipv4_addr,
                    uint32_t dst_ipv4_addr,
                    uint8_t protocol,
                    const void *payload,
                    uint16_t payload_len);

int32_t ipv4_send_packet(uint64_t src_ipv4_addr,
                         uint32_t dst_ipv4_addr,
                         uint8_t protocol,
                         const ipv4_send_options_t *options,
                         const void *payload,
                         uint32_t payload_len);

int32_t ipv4_pass_on(const ipv4_packet_info_t *about, const void *payload, uint32_t payload_len,
                     uint32_t *mtu);

bool ipv4_is_multicast(uint32_t ipv4_addr);
bool ipv4_is_broadcast(uint32_t ipv4_addr);
bool ipv4_is_own_address(uint32_t ipv4_addr);

int32_t ipv4_multicast_join(uint32_t group);
void ipv4_multicast_leave(uint32_t group);
bool ipv4_multicast_joined(uint32_t group);
uint32_t ipv4_multicast_list(uint32_t *groups, uint32_t capacity);

void ipv4_process_timer(void);

bool ip_loopback_queue(uint32_t src_ip, uint32_t dst_ip, uint8_t protocol,
                       uint8_t ttl, uint8_t tos, const void *payload,
                       uint16_t payload_len);
void ip_dispatch(const ipv4_packet_info_t *info, const uint8_t *l4_payload,
                 uint16_t l4_len);
void ip_reassemble(const ipv4_packet_info_t *info, uint32_t ident,
                   uint32_t offset, bool more, const uint8_t *data,
                   uint16_t len);
