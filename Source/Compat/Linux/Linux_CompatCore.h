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

 
void linux_i386_compat_layer_register(void);
void linux_arm64_compat_layer_register(void);
