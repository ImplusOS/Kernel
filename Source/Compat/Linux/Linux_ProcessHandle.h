#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Core/Process/ProcessHandle.h"

#define LINUX_PIDFD_SELF_THREAD  (-10000)
#define LINUX_PIDFD_SELF_PROCESS (-10001)

int64_t linux_pidfd_give(int32_t handle, bool thread);
int64_t linux_pidfd_open(uint64_t pid, uint64_t flags);
int64_t linux_pidfd_send_signal(uint64_t fd, uint64_t signum, uint64_t info_ptr, uint64_t flags,
                                int32_t *target_out);
int64_t linux_pidfd_getfd(uint64_t fd, uint64_t number, uint64_t flags);
int64_t linux_pidfd_ioctl(int32_t fd, uint64_t request, uint64_t arg);
int64_t linux_pidfd_reserve(uint64_t number_ptr);
int64_t linux_pidfd_give_child(int32_t pid, bool thread, uint64_t number_ptr);
