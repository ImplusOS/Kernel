#pragma once

#include <stdbool.h>
#include <stdint.h>

uint64_t process_memory_read(int32_t pid, uint64_t address, void *buffer, uint64_t length);
uint64_t process_memory_write(int32_t pid, uint64_t address, const void *buffer,
                              uint64_t length, bool ignore_protection);
uint64_t process_memory_read_ended(int32_t pid, uint64_t space, uint64_t address, void *buffer,
                                   uint64_t length);
bool process_may_inspect(int32_t pid);
void process_heap_range(int32_t pid, uint64_t *start, uint64_t *end);
void process_stack_range(int32_t pid, uint64_t *start, uint64_t *end);
