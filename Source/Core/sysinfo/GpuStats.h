#pragma once

 





















#include <stdbool.h>
#include <stdint.h>

#include "kernel/status.h"
#include "kernel/system_info.h"

 
void gpu_stats_note_present(int32_t pid, uint64_t start_ns, uint64_t end_ns,
                            uint64_t bytes);

 

void gpu_stats_note_submit(int32_t pid, uint64_t fence);

 
void gpu_stats_note_sync(int32_t pid, uint64_t busy_ns);

 
void gpu_stats_note_retired(uint64_t done_fence);

 
void gpu_stats_note_memory(int64_t delta_bytes);

os_status_t sysinfo_get_gpu_usage(system_gpu_usage_t *out_usage);
