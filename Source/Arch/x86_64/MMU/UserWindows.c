#include "MMU/UserWindows.h"

#include "MMU/Paging_Main.h"
#include "MemoryManagement/Memory_Main.h"
#include "Debug/Serial/Serial.h"
#include "Kernel/config.h"

/* Low fixed addresses that programs may map: executables linked there, i386
   programs, and data at agreed places just below 2 GiB. The RAM with the same
   physical addresses becomes the pool for user pages. */
void x86_64_reserve_user_windows(void)
{
    physical_memory_add_user_pool(PAGING_LEGACY_ET_EXEC_BASE,
                                  PAGING_LEGACY_ET_EXEC_SIZE);

    if (physical_memory_region_is_free(PAGING_LOW_ET_EXEC_BASE,
                                       PAGING_LOW_ET_EXEC_SIZE)) {
        physical_memory_add_user_pool(PAGING_LOW_ET_EXEC_BASE,
                                      PAGING_LOW_ET_EXEC_SIZE);
        paging_low_et_exec_window_set_available(1);
    } else {
        serial_write_string("[OS] 0x200000 ET_EXEC window not free RAM; "
                            "programs linked there load only while it is\n");
    }

    physical_memory_add_user_pool(PAGING_TOP_2G_WINDOW_BASE,
                                  PAGING_TOP_2G_WINDOW_SIZE);
#if OS_CONFIG_LINUX_I386_WINDOW_SIZE != 0

    if (physical_memory_region_is_free(OS_CONFIG_LINUX_I386_WINDOW_BASE,
                                       OS_CONFIG_LINUX_I386_WINDOW_SIZE)) {
        physical_memory_add_user_pool(OS_CONFIG_LINUX_I386_WINDOW_BASE,
                                      OS_CONFIG_LINUX_I386_WINDOW_SIZE);
        paging_compat32_window_set_available(1);
    } else {
        serial_write_string("[OS] [i386] address window not free RAM; "
                            "Linux i386 programs disabled\n");
    }
#endif
}
