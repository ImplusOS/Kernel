#pragma once
/* Shared-memory objects for the tmpfs harness: one heap buffer per handle. */
#include <stdint.h>
int32_t shared_memory_create(uint32_t size);
int32_t shared_memory_release(int32_t handle);
int32_t shared_memory_set_public(int32_t handle);
int32_t shared_memory_copy_in(int32_t handle, uint32_t offset, const uint8_t *data, uint32_t len);
int32_t shared_memory_copy_out(int32_t handle, uint32_t offset, uint8_t *out, uint32_t len);
