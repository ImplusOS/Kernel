#pragma once
#include <stdint.h>

typedef struct {
    uint8_t  abi;
    uint64_t orig_num;
    int      restarted;
    int64_t  result;
} linux_call_t;

uint64_t linux_syscall_core(uint64_t saved_rsp, linux_call_t *call,
                            uint64_t num,
                            uint64_t arg1, uint64_t arg2, uint64_t arg3,
                            uint64_t arg4, uint64_t arg5, uint64_t arg6);

void linux_frame_set_result(uint64_t saved_rsp, uint8_t abi, int64_t value);
void linux_frame_restart(uint64_t saved_rsp, uint64_t num);
void linux_frame_wait_key(uint64_t saved_rsp, uint64_t *num, uint64_t *pc);

int64_t syscall_arch_prctl(uint64_t code, uint64_t addr);
int64_t linux_x64_clone_thread(uint64_t saved_rsp, uint64_t flags,
                               uint64_t stack, uint64_t parent_tid,
                               uint64_t child_tid, uint64_t tls,
                               uint64_t child_arg3, uint64_t child_arg4);

void linux_x64_compat_layer_register(void);
void linux_i386_compat_layer_register(void);
void linux_arm64_compat_layer_register(void);
