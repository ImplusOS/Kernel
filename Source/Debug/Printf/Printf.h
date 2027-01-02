#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Kernel/BootInfo.h"

void debugger_init(const BOOT_INFO *boot_info);
bool debugger_start(void);
bool debugger_display_init(void);
void debugger_stop(void);
