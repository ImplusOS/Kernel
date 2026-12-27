#pragma once

#include <stdbool.h>
#include <stdint.h>

uint64_t numa_move_frames(int32_t pid, const uint64_t *frames, uint32_t count, uint8_t node,
                          bool shared_too);
uint64_t numa_move_process(int32_t pid, uint8_t from, uint8_t to, bool shared_too);
