#pragma once

#include <stdint.h>

#include "Kernel/Status.h"

void        system_root_open_logs(void);
void        system_root_close_logs(void);
os_status_t system_root_move(uint32_t disk, uint64_t first_sector);
