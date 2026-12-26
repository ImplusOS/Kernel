#pragma once
#include <stdint.h>

void linux_compat_layer_register(void);

int64_t linux_executable_path(char *path, uint64_t capacity);

void linux_compat_mshared_release_pid(int32_t pid);

void linux_mmap_debug_eager_stats(uint32_t *count_out, uint64_t *bytes_out);
