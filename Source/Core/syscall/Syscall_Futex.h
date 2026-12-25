#pragma once
#include <stdint.h>

int64_t syscall_futex(uint64_t uaddr, uint64_t op, uint64_t val,
                      uint64_t timeout_or_val2, uint64_t uaddr2,
                      uint64_t val3);
void syscall_futex_on_timer_tick(void);

 

int64_t syscall_futex_wait_linux(uint64_t uaddr, int32_t expected,
                                 uint64_t timeout_ns, uint32_t bitset,
                                 int *restart_out, int shared);
int syscall_futex_linux_resume(uint64_t uaddr, int64_t *result_out,
                               int *restart_out);

 

int64_t syscall_futex_lock_pi_linux(uint64_t uaddr, int try_only,
                                    int *restart_out);
