#pragma once
#include <stdint.h>
#include "Compat/compat_types.h"

 





uint64_t linux_syscall_dispatch(uint64_t saved_rsp,
                                uint64_t num,
                                uint64_t arg1,
                                uint64_t arg2,
                                uint64_t arg3,
                                uint64_t arg4,
                                uint64_t arg5,
                                uint64_t arg6);

 

void linux_compat_layer_register(void);

 


void linux_compat_mshared_release_pid(int32_t pid);

 


void linux_mmap_debug_eager_stats(uint32_t *count_out, uint64_t *bytes_out);
