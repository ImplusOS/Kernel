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

/* Change the local address, mask and gateway without touching the protocol
 * handlers registered since ipv4_init() (use this for DHCP). */
void ipv4_set_address(uint32_t local_ipv4_addr,
                      uint32_t subnet_mask,
                      uint32_t gateway_ipv4_addr);

uint32_t ipv4_local_address(void);
/* Host byte order, like the address; 0 before an address is set. */
uint32_t ipv4_subnet_mask(void);
/* The default gateway, host byte order; 0 when there is none. */
uint32_t ipv4_gateway(void);

/* Is dst this machine: 127.0.0.0/8 or the configured address? What is sent
 * there never reaches the NIC (ipv4_loopback_deliver()). */
bool ipv4_is_loopback(uint32_t dst_ipv4_addr);
/* The source address a packet to dst gets: 127.0.0.1 for 127.0.0.0/8, the
 * configured address (0 when there is none) for everything else. */
uint32_t ipv4_source_for(uint32_t dst_ipv4_addr);

/* Hand the packets this machine has sent to itself to their protocols.
 * network_stack_poll() calls it, one CPU at a time; the senders only queue,
 * because TCP sends with its table locked and would have to take the same
 * lock again to receive. */
void ipv4_loopback_deliver(void);
bool ipv4_loopback_pending(void);

bool ipv4_register_protocol(uint8_t protocol, ipv4_protocol_handler_t handler);

bool ipv4_send(uint32_t dst_ipv4_addr,
               uint8_t protocol,
               const void *payload,
               uint16_t payload_len);

/* ipv4_send() with the source address chosen by the caller: IPV4_SRC_LOCAL
 * for the one ipv4_source_for() gives, or any value (0.0.0.0 for DHCP before a
 * lease) when dst is the limited broadcast 255.255.255.255 or this machine. */
#define IPV4_SRC_LOCAL 0x100000000ull
bool ipv4_send_from(uint64_t src_ipv4_addr,
                    uint32_t dst_ipv4_addr,
                    uint8_t protocol,
                    const void *payload,
                    uint16_t payload_len);

void ipv4_process_timer(void);
