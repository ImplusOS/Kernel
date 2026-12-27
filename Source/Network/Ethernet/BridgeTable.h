#pragma once

#include <stdbool.h>
#include <stdint.h>

void bridge_table_learn(uint32_t bridge, const uint8_t mac[6], uint32_t port, uint64_t now_ms);
uint32_t bridge_table_find(uint32_t bridge, const uint8_t mac[6], uint64_t now_ms);
void bridge_table_forget(uint32_t interface);
