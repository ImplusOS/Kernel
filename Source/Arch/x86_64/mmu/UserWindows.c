/*
 * User address windows of the x86_64 paging layout.
 *
 * A process's page tables can map private frames over the low identity map
 * the kernel keeps of physical memory, at the fixed addresses some foreign
 * executables need. The physical frames behind such a range must never hold
 * a kernel object, so they are withheld from the PMM in the "pmm" boot
 * phase, before the kernel heap exists (arch_ops_t.reserve_user_windows,
 * called from kernel_main.c). The windows themselves are described in
 * mmu/Paging_Main.h.
 */
#include "mmu/UserWindows.h"

#include "mmu/Paging_Main.h"
#include "MemoryManagement/Memory_Main.h"
#include "Debug/serial/Serial.h"
#include "kernel/config.h"

void x86_64_reserve_user_windows(void)
{
    /* Static Linux ET_EXEC programs (notably BusyBox) are linked at
     * 0x00400000. Their process page tables need to map that virtual range
     * to private frames, shadowing the low identity map. Keep the matching
     * physical range out of the kernel heap and page allocator first, so no
     * kernel object can be reached through a virtual address the process
     * will later replace. The kernel image itself starts at 0x01800000. */
    physical_memory_reserve_region(PAGING_LEGACY_ET_EXEC_BASE,
                                   PAGING_LEGACY_ET_EXEC_SIZE);
    /* And the lld default image base below it (Firefox's launcher stub),
     * when that RAM is still free -- see Paging_Main.h. */
    if (physical_memory_region_is_free(PAGING_LOW_ET_EXEC_BASE,
                                       PAGING_LOW_ET_EXEC_SIZE)) {
        physical_memory_reserve_region(PAGING_LOW_ET_EXEC_BASE,
                                       PAGING_LOW_ET_EXEC_SIZE);
        paging_low_et_exec_window_set_available(1);
    } else {
        serial_write_string("[OS] 0x200000 ET_EXEC window not free RAM; "
                            "programs linked there load only while it is\n");
    }
    /* Same for Windows' fixed KUSER_SHARED_DATA page, which Wine maps at
     * 0x7FFE0000 in every Windows process (see Paging_Main.h). */
    physical_memory_reserve_region(PAGING_WIN_SHARED_DATA_BASE,
                                   PAGING_WIN_SHARED_DATA_SIZE);
#if OS_CONFIG_LINUX_I386_WINDOW_SIZE != 0
    /* The Linux i386 window (kernel/config.h, OS_CONFIG_LINUX_I386_WINDOW_*):
     * withheld like the two above, before the heap exists. Only when every
     * frame of it is still free RAM -- frames the firmware or the boot
     * manager already hold are reached by the kernel through their identity
     * addresses, which an i386 process's page tables no longer have. Without
     * the window, 32-bit programs are refused by the ELF loader. */
    if (physical_memory_region_is_free(OS_CONFIG_LINUX_I386_WINDOW_BASE,
                                       OS_CONFIG_LINUX_I386_WINDOW_SIZE)) {
        physical_memory_reserve_region(OS_CONFIG_LINUX_I386_WINDOW_BASE,
                                       OS_CONFIG_LINUX_I386_WINDOW_SIZE);
        paging_compat32_window_set_available(1);
    } else {
        serial_write_string("[OS] [i386] address window not free RAM; "
                            "Linux i386 programs disabled\n");
    }
#endif
}
