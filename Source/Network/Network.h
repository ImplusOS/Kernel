#pragma once

#include <stdbool.h>
#include <stdint.h>

bool network_stack_init(void);
bool network_stack_is_ready(void);

void network_stack_poll(void);

void network_stack_deliver_loopback(void);
void network_stack_schedule_poll(void);
bool network_stack_check_poll(void);

bool network_stack_poll_due(void);

void network_stack_on_timer_tick(void);

uint32_t network_stack_local_ipv4(void);

typedef struct {
    uint32_t generation;
    uint8_t  up;
    uint8_t  mac[6];
    uint8_t  wireless;
    uint32_t ipv4;
    uint32_t netmask;
    uint32_t gateway;
    uint32_t interface;
    char     name[16];
} network_link_info_t;

bool network_stack_get_link(uint32_t card, network_link_info_t *out);

bool network_stack_set_ipv4(uint32_t interface, uint32_t address, uint32_t netmask,
                            uint32_t gateway);
