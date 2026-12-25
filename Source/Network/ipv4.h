#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef void (*ipv4_protocol_handler_t)(uint32_t src_ipv4_addr,
                                        uint32_t dst_ipv4_addr,
                                        const uint8_t *payload,
                                        uint16_t payload_len);

void ipv4_init(uint32_t local_ipv4_addr,
               uint32_t subnet_mask,
               uint32_t gateway_ipv4_addr);

 

void ipv4_set_address(uint32_t local_ipv4_addr,
                      uint32_t subnet_mask,
                      uint32_t gateway_ipv4_addr);

uint32_t ipv4_local_address(void);
 
uint32_t ipv4_subnet_mask(void);
 
uint32_t ipv4_gateway(void);

 

bool ipv4_is_loopback(uint32_t dst_ipv4_addr);
 

uint32_t ipv4_source_for(uint32_t dst_ipv4_addr);

 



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

void ipv4_process_timer(void);
