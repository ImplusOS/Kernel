#pragma once

#include <stdint.h>

#define IGMP_PROTOCOL_NUMBER 2u

void igmp_init(void);
void igmp_group_joined(uint32_t group);
void igmp_group_left(uint32_t group);
