#pragma once

#include <stdbool.h>
#include <stdint.h>

bool linux_seccomp_allows(uint64_t saved_rsp, uint8_t abi, uint64_t number,
                          const uint64_t args[6]);
int64_t linux_seccomp(uint64_t operation, uint64_t flags, uint64_t argument);
int64_t linux_seccomp_mode(void);
int64_t linux_no_new_privs(uint64_t option, uint64_t arg2, uint64_t arg3, uint64_t arg4,
                           uint64_t arg5);
