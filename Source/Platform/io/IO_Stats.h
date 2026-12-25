#pragma once

 



















#include <stdbool.h>
#include <stdint.h>

#include "kernel/system_info.h"

 
typedef uint64_t io_stats_token_t;

io_stats_token_t io_stats_begin(const void *device, uint32_t unit);

 
void io_stats_end(const void *device, uint32_t unit, io_stats_token_t token,
                  bool write, uint32_t sectors, bool ok);

 



void io_stats_get(const void *device, uint32_t unit,
                  system_disk_stats_t *out_stats);
