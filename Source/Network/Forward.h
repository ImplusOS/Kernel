#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Network/Interface.h"
#include "Network/IPv4.h"

void forward_set_enabled(bool enabled);
void forward_share(const char name[INTERFACE_NAME_BYTES]);
bool forward_enabled(void);
bool forward_takes(const ipv4_packet_info_t *info, const uint8_t *payload, uint16_t length);
void forward_process_timer(void);
