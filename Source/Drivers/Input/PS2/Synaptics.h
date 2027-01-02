#pragma once

#include "../Touch/PointerQueue.h"

#include <stdbool.h>
#include <stdint.h>

#define SYNAPTICS_PACKET 6u

bool synaptics_start(pointer_queue_t *queue);
bool synaptics_byte_fits(uint32_t index, uint8_t value);
bool synaptics_take(const uint8_t packet[SYNAPTICS_PACKET], uint64_t now_ms, uint8_t stick[3]);
void synaptics_tick(uint64_t now_ms);
