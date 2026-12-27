#pragma once

#include <stdint.h>

int64_t linux_uring_setup(uint64_t entries, uint64_t params);
int64_t linux_uring_enter(uint64_t fd, uint64_t to_submit, uint64_t min_complete, uint64_t flags,
                          uint64_t argument, uint64_t argument_size);
int64_t linux_uring_register(uint64_t fd, uint64_t operation, uint64_t argument, uint64_t count);
void linux_uring_process_gone(int32_t pid);
void linux_uring_reap(void);
