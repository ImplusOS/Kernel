#pragma once
#include <stdint.h>

 

















typedef uint8_t process_abi_t;

 







typedef uint64_t (*compat_dispatch_fn_t)(uint64_t saved_rsp, uint64_t num,
                                         uint64_t arg1, uint64_t arg2,
                                         uint64_t arg3, uint64_t arg4,
                                         uint64_t arg5, uint64_t arg6);

typedef struct {
    process_abi_t abi;
    const char *name;
    compat_dispatch_fn_t dispatch;
} compat_layer_t;
