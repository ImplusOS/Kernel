#pragma once
#include <stdint.h>

void linux_compat_layer_register(void);

#define LINUX_DIRECT_FILES  1u
#define LINUX_DIRECT_RESULT 2u

int64_t linux_direct_call(uint32_t how, uint64_t num, const uint64_t args[6]);
void linux_close_number(int32_t number);
void linux_exit_number(int32_t number);
uint64_t linux_open_flags_in(uint64_t flags);

int64_t linux_executable_path(char *path, uint64_t capacity);

void linux_compat_mshared_release_pid(int32_t pid);

void linux_mmap_debug_eager_stats(uint32_t *count_out, uint64_t *bytes_out);
