#pragma once

#include <stdbool.h>
#include <stdint.h>

bool network_stack_init(void);
bool network_stack_is_ready(void);

void network_stack_poll(void);
/* Deliver what this machine has sent to itself (ipv4_loopback_deliver()), if
 * there is any. For the end of a socket call that may have sent something, so
 * that the other program does not wait for the next poll. Not with a socket
 * or TCP lock held. */
void network_stack_deliver_loopback(void);
void network_stack_schedule_poll(void);
bool network_stack_check_poll(void);
/* True when the last network_stack_poll() started long enough ago that a
 * system call should poll again (see NETWORK_SYSCALL_POLL_NS). */
bool network_stack_poll_due(void);

void network_stack_on_timer_tick(void);

uint32_t network_stack_local_ipv4(void);

/* SYSCALL_NET_GET_LINK's result. Addresses in host byte order. */
typedef struct {
    uint32_t generation; /* bumped on every link-up transition */
    uint8_t  up;         /* the active NIC has link (and, Wi-Fi, keys) */
    uint8_t  mac[6];
    uint8_t  reserved;
    uint32_t ipv4;       /* configured address, mask and gateway */
    uint32_t netmask;
    uint32_t gateway;
} network_link_info_t;

void network_stack_get_link(network_link_info_t *out);
/* The address configuration a DHCP client (or an administrator) chose. */
bool network_stack_set_ipv4(uint32_t address, uint32_t netmask,
                            uint32_t gateway);
