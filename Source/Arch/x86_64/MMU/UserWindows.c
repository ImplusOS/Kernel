#include "MMU/UserWindows.h"

#include "MMU/Paging.h"
#include "MemoryManagement/Memory.h"
#include "Debug/Serial/Serial.h"
#include "Kernel/Config.h"

#define LARGE_WINDOW_ALIGN      0x00200000ULL
#define LARGE_WINDOW_RAM_SHARE  16u

static void extend_program_window(void)
{
    const uint64_t share = get_total_memory_pages() / LARGE_WINDOW_RAM_SHARE *
                           PAGE_SIZE;
    uint64_t limit = PAGING_LEGACY_ET_EXEC_LIMIT + share;
    if (limit > PAGING_LARGE_ET_EXEC_LIMIT) {
        limit = PAGING_LARGE_ET_EXEC_LIMIT;
    }
    limit = physical_memory_unused_by_kernel_until(PAGING_LEGACY_ET_EXEC_LIMIT, limit) &
            ~(LARGE_WINDOW_ALIGN - 1ULL);
    if (limit <= PAGING_LEGACY_ET_EXEC_LIMIT) {
        serial_write_string("[OS] programs at a fixed address are limited to 4 MiB\n");
        return;
    }
    physical_memory_add_user_pool(PAGING_LEGACY_ET_EXEC_LIMIT,
                                  limit - PAGING_LEGACY_ET_EXEC_LIMIT);
    paging_et_exec_window_set_limit(limit);
}

void x86_64_reserve_user_windows(void)
{
    physical_memory_add_user_pool(PAGING_LEGACY_ET_EXEC_BASE,
                                  PAGING_LEGACY_ET_EXEC_SIZE);
    extend_program_window();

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
