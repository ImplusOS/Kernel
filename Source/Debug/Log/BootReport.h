#pragma once

#include "Kernel/BootInfo.h"

void boot_report_firmware(const BOOT_INFO *boot_info);
void boot_report_memory(void);
void boot_report_processors(void);
void boot_report_display(void);
