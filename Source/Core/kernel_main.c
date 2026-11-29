#include "kernel/boot_info.h"
#include "kernel/platform.h"
#include "MemoryManagement/Memory_Main.h"
#include "mmu/Paging_Main.h"
#include "smp/SMP_Main.h"
#ifdef PLATFORM_X86_64
#include "cpu/IDT_Main.h"
#include "cpu/GDT_Main.h"
#include "virt/VMX.h"
#endif
#include "Platform/io/IO_Main.h"
#include "Drivers/Module/DriverModule.h"
#include "Drivers/Module/BlockManager.h"
#include "Drivers/Module/AudioManager.h"
#include "Drivers/Module/InputManager.h"
#include "Drivers/Module/DriverManager.h"
#include "Drivers/Module/DriverSelect.h"
#include "Drivers/Module/BusRegistry.h"
#include "Drivers/Module/PCI_Main.h"
#include "Drivers/Module/PlatformBuiltinDrivers.h"
#include "Core/elf/ELF_Loader.h"
#include "Core/syscall/Syscall_Main.h"
#include "Core/syscall/Syscall_File.h"
#include "Core/process/ProcessManager.h"
#include "kernel/config.h"
#include "Core/sync/Spinlock.h"
#include "Core/timer/Timer.h"
#include "Core/random/Random.h"
#include "Core/hardening/StackProtector.h"
#include "Boot/LoadBar.h"
#include "Boot/BootAnim.h"
#include "Platform/acpi/ACPI.h"
#include "Platform/interrupt/Interrupts.h"
#include "Core/vfs/VFS.h"
#include "Core/vfs/VFS_Pseudo.h"
#include "Drivers/Module/FS_VFS_Bridge.h"
#include <string.h>
#include "IPC/IPC_Main.h"
#include "Debug/printf/printf.h"
#include "Debug/panic/Panic.h"
#include "Network/network_main.h"
#include "Debug/serial/Serial.h"
#include <stdio.h>
#include "interfaces/arch_ops.h"
#include "interfaces/timer_hal.h"
#include "Core/debug/FlightRec.h"

static BOOT_INFO g_boot_info_copy;

static uint64_t g_boot_framebuffer_phys_base = 0;
static uint64_t g_boot_framebuffer_phys_size = 0;

#define KERNEL_BOOT_PROFILE_MAX 64u
static boot_profile_entry_t g_boot_profile[KERNEL_BOOT_PROFILE_MAX];
static uint32_t g_boot_profile_count = 0;

__attribute__((aligned(16))) static uint8_t kernel_stack[0x20000];

static uint64_t user_entry = 0;
extern const arch_ops_t *arch_ops_get(void);

static const char *kernel_boot_drive_type_name(uint32_t type)
{
    switch (type) {
        case BOOT_DRIVE_TYPE_IDE:
            return "IDE";
        case BOOT_DRIVE_TYPE_USB:
            return "USB";
        case BOOT_DRIVE_TYPE_AHCI:
            return "AHCI";
        case BOOT_DRIVE_TYPE_NVME:
            return "NVMe";
        case BOOT_DRIVE_TYPE_VIRTIO:
            return "VirtIO";
        case BOOT_DRIVE_TYPE_UNKNOWN:
        default:
            return "unknown";
    }
}

const BOOT_INFO *kernel_get_boot_info(void)
{
    return &g_boot_info_copy;
}

uint64_t kernel_get_boot_fb_phys_base(void)
{
    return g_boot_framebuffer_phys_base;
}

uint64_t kernel_get_boot_fb_phys_size(void)
{
    return g_boot_framebuffer_phys_size;
}

#ifdef PLATFORM_ARM64
/* The PCIe MMIO window for Wine (arm64 Paging_Main.h): the largest stretch
 * of the 32-bit aperture no BAR can reach. A BAR's own register is enough to
 * bound it without sizing it (sizing turns decoding off on a device that
 * may already be running): memory BARs are aligned to their size, so one at
 * A ends at most at A + (A & -A). Bridges' base/limit registers read through
 * the same array can only make the bound more conservative. */
static void arm64_win_hole_setup(void)
{
    enum { MAX_RANGES = 96 };
    uint64_t lo[MAX_RANGES], hi[MAX_RANGES];
    uint32_t n = 0;
    const uint32_t count = pci_get_device_count();
    if (count == 0u) {
        serial_write_string("[OS] [arm64] no PCI scan: no MMIO window for Wine\n");
        return;
    }
    for (uint32_t d = 0; d < count; ++d) {
        const pci_device_t *dev = pci_get_device(d);
        if (dev == NULL) continue;
        for (uint32_t i = 0; i < 6u; ++i) {
            const uint32_t raw = dev->bar[i];
            if ((raw & 1u) != 0u) continue; /* I/O */
            uint64_t addr = raw & ~0xFull;
            if (((raw >> 1) & 3u) == 2u && i + 1u < 6u) {
                addr |= (uint64_t)dev->bar[i + 1u] << 32;
                ++i;
            }
            if (addr == 0u || addr >= PAGING_WIN_HOLE_LIMIT ||
                addr + 0x1000u <= PAGING_WIN_HOLE_FIRST) {
                continue;
            }
            if (n == MAX_RANGES) {
                serial_write_string("[OS] [arm64] too many BARs: no MMIO window for Wine\n");
                return;
            }
            uint64_t end = addr + (addr & (0u - addr));
            /* keep the ranges sorted by start */
            uint32_t k = n++;
            while (k > 0u && lo[k - 1u] > addr) {
                lo[k] = lo[k - 1u];
                hi[k] = hi[k - 1u];
                --k;
            }
            lo[k] = addr;
            hi[k] = end;
        }
    }
    const uint64_t align = 0x1000000ull; /* 16 MiB */
    uint64_t best_lo = 0, best_hi = 0, cur = PAGING_WIN_HOLE_FIRST;
    for (uint32_t k = 0; k <= n; ++k) {
        const uint64_t next = k < n ? lo[k] : PAGING_WIN_HOLE_LIMIT;
        const uint64_t a = (cur + align - 1u) & ~(align - 1u);
        const uint64_t b = next >= PAGING_WIN_HOLE_LIMIT ? PAGING_WIN_HOLE_LIMIT
                                                         : next & ~(align - 1u);
        if (b > a && b - a > best_hi - best_lo) {
            best_lo = a;
            best_hi = b;
        }
        if (k < n && hi[k] > cur) cur = hi[k];
    }
    if (best_hi - best_lo < 0x4000000ull) { /* less than 64 MiB: not worth it */
        serial_write_string("[OS] [arm64] PCIe aperture full: no MMIO window for Wine\n");
        return;
    }
    paging_win_hole_window_set(best_lo, best_hi);
    char line[96];
    snprintf(line, sizeof(line), "[OS] [arm64] MMIO window for Wine at 0x%llx..0x%llx\n",
             (unsigned long long)best_lo, (unsigned long long)best_hi);
    serial_write_string(line);
}
#endif

static uint64_t boot_profile_begin(void)
{
    return timer_monotonic_ns();
}

static void boot_profile_end(const char *name, uint64_t start_ns)
{
    if (name == NULL || g_boot_profile_count >= KERNEL_BOOT_PROFILE_MAX) {
        return;
    }
    uint64_t end_ns = timer_monotonic_ns();
    boot_profile_entry_t *entry = &g_boot_profile[g_boot_profile_count++];
    memset(entry, 0, sizeof(*entry));
    strncpy(entry->name, name, sizeof(entry->name) - 1u);
    entry->start_ns = start_ns;
    entry->duration_ns = end_ns >= start_ns ? end_ns - start_ns : 0u;
}

int32_t kernel_boot_profile_count(void)
{
    return (int32_t)g_boot_profile_count;
}

int32_t kernel_boot_profile_get(int32_t index, boot_profile_entry_t *entry_out)
{
    if (entry_out == NULL || index < 0 ||
        (uint32_t)index >= g_boot_profile_count) {
        return -1;
    }
    *entry_out = g_boot_profile[index];
    return 0;
}


static inline void kernel_arch_halt(void)
{
    hal_cpu_halt();
}

static inline void kernel_arch_switch_stack(uintptr_t sp)
{
    hal_arch_switch_stack(sp);
}

#define BOOT_FRAMEBUFFER_MAP_GRANULE (2ULL * 1024ULL * 1024ULL)

static uint64_t kernel_map_boot_framebuffer_range(uint64_t phys_base,
                                                  uint64_t size)
{
    if (phys_base == 0 || size == 0) {
        return phys_base;
    }

    uint64_t base = phys_base & ~(BOOT_FRAMEBUFFER_MAP_GRANULE - 1ULL);
    uint64_t offset = phys_base - base;
    uint64_t span = offset + size;
    if (span < offset) {
        return 0;
    }

    uint64_t chunks = (span + BOOT_FRAMEBUFFER_MAP_GRANULE - 1ULL) /
                      BOOT_FRAMEBUFFER_MAP_GRANULE;
    uint64_t first_virt = 0;

    for (uint64_t i = 0; i < chunks; ++i) {
        uint64_t chunk_phys = base + (i * BOOT_FRAMEBUFFER_MAP_GRANULE);
        void *mapped = map_mmio_virt(chunk_phys);
        if (mapped == NULL) {
            return 0;
        }

        uint64_t chunk_virt = (uint64_t)(uintptr_t)mapped;
        if (i == 0) {
            first_virt = chunk_virt;
        } else if (chunk_virt !=
                   first_virt + (i * BOOT_FRAMEBUFFER_MAP_GRANULE)) {
            return 0;
        }
    }

    return first_virt + offset;
}

static void kernel_rebind_boot_framebuffer_after_paging(BOOT_INFO *boot_info)
{
    if (boot_info == NULL ||
        g_boot_framebuffer_phys_base == 0 ||
        g_boot_framebuffer_phys_size == 0) {
        return;
    }

    uint64_t virt_base = kernel_map_boot_framebuffer_range(
        g_boot_framebuffer_phys_base,
        g_boot_framebuffer_phys_size
    );
    if (virt_base == 0) {
        return;
    }

    boot_info->FrameBufferBase = virt_base;
    g_boot_info_copy.FrameBufferBase = virt_base;

    debugger_init(boot_info);
    kernel_panic_init(boot_info);
    load_bar_init(boot_info);
    serial_set_screen_mirror(debug_putchar);
}

bool all_fs_initialize(void)
{
    if (!vfs_init()) {
        return false;
    }

    /* Real (media-backed) filesystems: every driver that registered itself
     * as DEVICE_TYPE_FILESYSTEM is discovered, mounted and ranked by media
     * kind inside FS_VFS_Bridge -- the boot path names no filesystem and
     * knows no filesystem module. */
    if (!fs_bridge_mount_all()) {
        return false;
    }

    /* In-kernel pseudo filesystems (devfs / tmpfs / procfs / etcfs) and the
     * DRM/KMS shim. The list and its mount points live in the VFS layer
     * (Kernel/Core/vfs/VFS_Pseudo.c), not here. */
    vfs_mount_pseudo_filesystems();

    return true;
}

static void load_spinner_timer(uint64_t tick)
{
    load_bar_tick(tick);
    load_bar_update();
}

static void kernel_main_after_stack_switch(BOOT_INFO *boot_info)
{
    uint64_t phase_ns = 0;

    /* Best-effort re-seed of the stack-protector canary (see
     * Kernel/Core/hardening/StackProtector.c) as early as possible with
     * whatever entropy is on hand -- the boot_info pointer's address is
     * not itself secret, but its low bits vary with the bootloader's
     * memory-map/ASLR-ish placement decisions in a way an attacker
     * targeting this specific build/boot can't fully predict in advance.
     * Reseeded again once the timer subsystem is up (see the "timer" boot
     * phase below) for a second, independent entropy source. */
    stack_protector_reseed((uint64_t)(uintptr_t)boot_info);

    load_bar_init(boot_info);
    timer_set_callback(load_spinner_timer);

    phase_ns = boot_profile_begin();
    {
        /* Every arch_ops_t implementation sets init_cpu_tables (see
         * Kernel/Arch/{x86_64,arm64}/arch_ops.c) -- the old x86_64-only
         * "else { init_gdt(); init_idt(); }" fallback here was dead code
         * once that became true and has been removed (Docs/Others/
         * TODO_OS_Refactor.md phase P4, 8.1 item 2). */
        const arch_ops_t *ops = arch_ops_get();
        if (ops && ops->init_cpu_tables) {
            ops->init_cpu_tables();
        }
    }
    boot_profile_end("cpu_tables", phase_ns);

    phase_ns = boot_profile_begin();
    init_physical_memory(
        (void *)boot_info->MemoryMap,
        boot_info->MemoryMapSize,
        boot_info->MemoryMapDescriptorSize,
        0
    );
    physical_memory_reserve_region(
        boot_info->FrameBufferBase,
        boot_info->FrameBufferSize
    );
    /* Reserve the low 1 MiB. The PMM builds its free list straight from the
     * UEFI memory map, which reports this region as ordinary conventional
     * RAM, and the page-allocator hint starts at frame 0 -- so the very
     * first allocations (the kernel heap in the "heap" phase below) land
     * here by default. The x86_64 SMP bring-up trampoline and its shared
     * hand-off struct are copied to fixed physical addresses in this range
     * (SMP_TRAMPOLINE_PHYS 0x8000 / SMP_SHARED_PHYS 0x9000, see
     * Kernel/Arch/x86_64/smp/SMP_Main.c). Without this reservation the heap
     * and a still-booting AP alias the same frames: an AP that is slow to
     * leave the real-mode trampoline executes whatever the heap has since
     * written there, which shows up as a rare triple-fault reboot late in
     * boot (kernel init done, screen already cleared, userland not yet up).
     * The legacy IVT/BDA/EBDA live down here too, so keep the whole 1 MiB. */
    physical_memory_reserve_region(0x0ULL, 0x100000ULL);
#ifdef PLATFORM_X86_64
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
#endif
#ifdef PLATFORM_ARM64
    /* Low memory for Windows programs under Wine (arm64 Paging_Main.h):
     * withhold the frames behind the window -- only when they are free RAM
     * -- so a process may shadow that range of the identity map with its
     * own pages. The whole window if possible, else the user-shared-data
     * tail alone. */
    if (physical_memory_region_is_free(PAGING_WIN_LOW_BASE,
                                       PAGING_WIN_LOW_LIMIT - PAGING_WIN_LOW_BASE)) {
        physical_memory_reserve_region(PAGING_WIN_LOW_BASE,
                                       PAGING_WIN_LOW_LIMIT - PAGING_WIN_LOW_BASE);
        paging_win_low_window_set(PAGING_WIN_LOW_BASE);
    } else if (physical_memory_region_is_free(PAGING_WIN_SHARED_DATA_BASE,
                                              PAGING_WIN_LOW_LIMIT - PAGING_WIN_SHARED_DATA_BASE)) {
        physical_memory_reserve_region(PAGING_WIN_SHARED_DATA_BASE,
                                       PAGING_WIN_LOW_LIMIT - PAGING_WIN_SHARED_DATA_BASE);
        paging_win_low_window_set(PAGING_WIN_SHARED_DATA_BASE);
        serial_write_string("[OS] [arm64] low window for Wine not free RAM; "
                            "only the user shared data page\n");
    } else {
        serial_write_string("[OS] [arm64] no low window for Wine\n");
    }
    /* ... RAM above 2 GiB for 32-bit programs marked large address aware
     * (OS_CONFIG_ARM64_WOW64_HIGH_WINDOW_MB): the longest run of free RAM
     * there, in 16 MiB steps, up to that size -- the boot manager may have
     * put the kernel or a module in the middle of it. */
#if OS_CONFIG_ARM64_WOW64_HIGH_WINDOW_MB != 0
    if (get_total_memory_pages() * PAGE_SIZE >=
        (uint64_t)OS_CONFIG_ARM64_WOW64_HIGH_WINDOW_MIN_RAM_MB * 1024u * 1024u) {
        const uint64_t step = 16ULL * 1024u * 1024u;
        const uint64_t want = (uint64_t)OS_CONFIG_ARM64_WOW64_HIGH_WINDOW_MB * 1024u * 1024u;
        uint64_t best_lo = 0, best_len = 0, run_lo = PAGING_WIN_HIGH_FIRST;
        for (uint64_t a = PAGING_WIN_HIGH_FIRST; a <= PAGING_WIN_HIGH_LIMIT; a += step) {
            const int ok = a < PAGING_WIN_HIGH_LIMIT && physical_memory_region_is_free(a, step);
            if (!ok) {
                if (a - run_lo > best_len) {
                    best_lo = run_lo;
                    best_len = a - run_lo;
                }
                run_lo = a + step;
            }
        }
        if (best_len > want) {
            best_len = want;
        }
        if (best_len >= 256ULL * 1024u * 1024u) {
            physical_memory_reserve_region(best_lo, best_len);
            paging_win_high_window_set(best_lo, best_lo + best_len);
            char line[128];
            snprintf(line, sizeof(line), "[OS] [arm64] high window for Wine at %#llx..%#llx\n",
                     (unsigned long long)best_lo, (unsigned long long)(best_lo + best_len));
            serial_write_string(line);
        } else {
            serial_write_string("[OS] [arm64] no high window for Wine (no free RAM run)\n");
        }
    }
#endif
    /* ... RAM from exactly 4 GiB for 64-bit Windows programs
     * (OS_CONFIG_ARM64_WIN64_4G_WINDOW_MB): Wine's upward searches start
     * there, so a window anywhere else would not be found. */
#if OS_CONFIG_ARM64_WIN64_4G_WINDOW_MB != 0
    if (get_total_memory_pages() * PAGE_SIZE >=
        (uint64_t)OS_CONFIG_ARM64_WOW64_HIGH_WINDOW_MIN_RAM_MB * 1024u * 1024u) {
        const uint64_t size = (uint64_t)OS_CONFIG_ARM64_WIN64_4G_WINDOW_MB * 1024u * 1024u;
        if (physical_memory_region_is_free(PAGING_WIN_4G_BASE, size)) {
            physical_memory_reserve_region(PAGING_WIN_4G_BASE, size);
            paging_win_4g_window_set(PAGING_WIN_4G_BASE + size);
            char line[96];
            snprintf(line, sizeof(line), "[OS] [arm64] 4 GiB window for Wine at 0x100000000..%#llx\n",
                     (unsigned long long)(PAGING_WIN_4G_BASE + size));
            serial_write_string(line);
        } else {
            serial_write_string("[OS] [arm64] no 4 GiB window for Wine (RAM there in use)\n");
        }
    }
#endif
    /* ... and the executable window at 0x10000..0x08000000: the load
     * address of 32-bit Windows programs without relocations. It relies on
     * the QEMU virt memory map -- only flash there, no RAM to withhold and no
     * device the kernel uses -- the one machine this port runs on. */
    paging_win_exe_window_set(1);
    serial_write_string("[OS] [arm64] executable window for Wine at 0x10000..0x8000000\n");
#endif
    boot_profile_end("pmm", phase_ns);

    serial_set_screen_mirror(debug_putchar);
    phase_ns = boot_profile_begin();
    init_paging();
    kernel_rebind_boot_framebuffer_after_paging(boot_info);
    boot_profile_end("paging", phase_ns);

    phase_ns = boot_profile_begin();
    memory_init();
#if KERNEL_COW_FORK
    /* Arm the physical-page refcount table now that the heap/PMM are up, so
     * copy-on-write fork can share frames between address spaces. */
    memory_init_page_refcounts();
#endif
    boot_profile_end("heap", phase_ns);

    phase_ns = boot_profile_begin();
    acpi_init(boot_info);
    platform_interrupts_configure(acpi_get_info());
    boot_profile_end("acpi_interrupts", phase_ns);

    /* arch_ops_t.get_timer_hal replaces the old "#ifdef PLATFORM_X86_64
     * timer = &lapic_timer_hal; #elif PLATFORM_ARM64 timer =
     * &generic_timer_hal" selection (Docs/Others/TODO_OS_Refactor.md
     * phase P4, 8.1 item 1). */
    const arch_ops_t *timer_ops = arch_ops_get();
    const timer_hal_t *timer = (timer_ops && timer_ops->get_timer_hal)
                                    ? timer_ops->get_timer_hal()
                                    : NULL;
    phase_ns = boot_profile_begin();
    timer_init(timer);
    boot_profile_end("timer", phase_ns);
    /* Seed before starting Linux userland: glibc and Chromium obtain TLS,
     * cookie and process state from getrandom()/AT_RANDOM immediately. */
    kernel_random_init();
    stack_protector_reseed(timer_ticks());

    phase_ns = boot_profile_begin();
    syscall_init();
    boot_profile_end("syscall", phase_ns);

    phase_ns = boot_profile_begin();
    smp_init();
    boot_profile_end("smp", phase_ns);

    {
        /* arm64's arch_ops_t.virtualization_init is an explicit "not
         * supported here" stub (returns -1, see Kernel/Arch/arm64/
         * arch_ops.c) rather than NULL, so the NULL check below is
         * sufficient on both arches and the old "#ifdef PLATFORM_X86_64"
         * around this whole block was dead weight (Docs/Others/
         * TODO_OS_Refactor.md phase P4, 8.1 item 3). */
        const arch_ops_t *ops = arch_ops_get();
        if (ops && ops->virtualization_init) {
            (void)ops->virtualization_init();
        }
    }

    {
        const arch_ops_t *ops = arch_ops_get();
        if (ops && ops->enable_interrupts) {
            ops->enable_interrupts();
        }
    }
    /* timer_switch_lapic() is itself a no-op when the active timer_hal_t
     * has no switch_to_local (see Kernel/Core/timer/Timer.c), so the old
     * "#if defined(PLATFORM_X86_64) || defined(PLATFORM_ARM64)" guard here
     * was a tautology (every supported ARCH build defines one or the
     * other) -- removed per 8.1 item 4. */
    timer_switch_lapic();
    timer_start_clock();
    phase_ns = boot_profile_begin();
    driver_module_manager_init(boot_info);
    boot_profile_end("driver_module_load", phase_ns);

    /* DeviceRegistry now exists (driver_module_manager_init() ->
     * driver_manager_init() -> device_registry_init() just ran) -- give
     * ACPI/Timer/LAPIC/IOAPIC (already initialized earlier in this very
     * function, at the same points as always) their DeviceRegistry
     * entries. See Kernel/Drivers/Module/PlatformBuiltinDrivers.c. */
    platform_builtin_drivers_register();

    phase_ns = boot_profile_begin();
    uint64_t driver_init_irq_flags = irq_save_disable();
    driver_module_init_critical();
    irq_restore(driver_init_irq_flags);
    boot_profile_end("driver_module_critical", phase_ns);

    driver_boot_framebuffer_t boot_fb = {
        .addr = (void *)(uintptr_t)g_boot_framebuffer_phys_base,
        .size_bytes = (uint32_t)g_boot_framebuffer_phys_size,
        .width = boot_info->HorizontalResolution,
        .height = boot_info->VerticalResolution,
        .pixels_per_scan_line = boot_info->PixelsPerScanLine,
        .bytes_per_pixel = 4
    };
    driver_select_set_boot_framebuffer(&boot_fb);
    phase_ns = boot_profile_begin();
    input_manager_init();
    boot_profile_end("input_init", phase_ns);

    block_manager_set_boot_identity(boot_info);
    phase_ns = boot_profile_begin();
    bool disk_ok = disk_io_init(boot_info->PartitionStartLBA, boot_info->BootDriveType);
    boot_profile_end("disk_io_init", phase_ns);
    if (!disk_ok) {
        kernel_panic("Disk Protocol initialization failed", "kernel_main");
    }

    bool fs_ready = false;
    phase_ns = boot_profile_begin();
    if (all_fs_initialize()) {
        fs_ready = true;
    }
    boot_profile_end("fs_init", phase_ns);

    if (!fs_ready) {
        kernel_panic("Filesystem initialization failed and diskless boot not enabled", "kernel_main");
    }

    /* /tmp is tmpfs and disappears on reboot. Keep the boot log on the
     * writable root filesystem so it can be read from the FAT32 boot medium
     * after a failed hardware bring-up. */
    serial_enable_file_logging("/Kernel.log");
    phase_ns = boot_profile_begin();
    bool display_ready = driver_manager_display_init();
    bool debug_display_ready = debugger_display_init();
    serial_set_screen_mirror(debug_putchar);
    boot_profile_end("display_init", phase_ns);

#ifdef PLATFORM_ARM64
    arm64_win_hole_setup();
#endif
    phase_ns = boot_profile_begin();
    process_manager_init();
    boot_profile_end("process_manager", phase_ns);

    phase_ns = boot_profile_begin();
    ipc_init();
    syscall_file_init();
    boot_profile_end("kernel_services", phase_ns);

    /* Kernel init is done with the screen. Freeze the spinner (leaving its
     * last frame on the panel so it goes out with the rest of the boot
     * screen rather than blinking away first), then play the hand-off
     * transition: the captured screen scales to 150% while it dissolves to
     * black. The init process resumes the same motion from 50% on its own
     * first screen. If the transition cannot run -- no framebuffer, or no
     * room on the heap for the snapshot -- the load_bar_finish() below just
     * erases the spinner, which is what this used to do unconditionally; it
     * is also what clears the spinner's region once the transition has run
     * (onto an already black panel, so nothing shows). */
    phase_ns = boot_profile_begin();
#if OS_CONFIG_BOOT_FADE
    load_bar_stop();
    (void)boot_anim_play_handoff(boot_info);
#endif
    load_bar_finish();
    boot_profile_end("boot_handoff_anim", phase_ns);

    if (fs_ready) {
        phase_ns = boot_profile_begin();
        static const uint8_t userland_elf_magic[4] = {0x7Fu, 'E', 'L', 'F'};
        if (!vfs_set_default_fs_for_file(OS_CONFIG_USERLAND_INIT_PATH,
                                         64u,
                                         userland_elf_magic,
                                         sizeof(userland_elf_magic))) {
            vfs_init();
            if (!all_fs_initialize() ||
                !vfs_set_default_fs_for_file(OS_CONFIG_USERLAND_INIT_PATH,
                                            64u,
                                            userland_elf_magic,
                                            sizeof(userland_elf_magic))) {
                kernel_panic("Userland ELF not found or unreadable.", "kernel_main");
            }
        }

        if (process_register_boot_process(OS_CONFIG_USERLAND_INIT_PATH, &user_entry) < 0) {
            const char *elf_err = elf_loader_last_error();
            char panic_msg[128];
            if (elf_err) {
                snprintf(panic_msg, sizeof(panic_msg),
                         "Failed to start Userland (ELF: %s)", elf_err);
            } else {
                snprintf(panic_msg, sizeof(panic_msg),
                         "Failed to start Userland.");
            }
            kernel_panic(panic_msg, "kernel_main");
        }
        boot_profile_end("userland_elf", phase_ns);
    }

    phase_ns = boot_profile_begin();
    /* Devices the bus drivers enumerated back in driver_module_critical --
     * before disk_io_init/fs_init, so before the on-demand driver manifest
     * could be read -- get their one replay here. Outside the irq_save below
     * on purpose: this reads the boot medium. */
    bus_registry_retry_unclaimed();
    uint64_t deferred_irq_flags = irq_save_disable();
    driver_module_init_deferred();
    irq_restore(deferred_irq_flags);
    boot_profile_end("driver_module_deferred", phase_ns);

    phase_ns = boot_profile_begin();
    audio_manager_init();
    /* network_stack_init() -> network_builtin_drivers_init_all() both
     * registers the DEVICE_TYPE_NET_PROTOCOL layers and brings them up in
     * dependency order; no separate registration call is needed here. */
    network_stack_init();
    boot_profile_end("audio_network_init", phase_ns);

    timer_start_services();
    serial_set_screen_mirror(NULL);

    uint64_t user_rsp = process_get_current_user_rsp();
    uint64_t saved_rsp = process_get_current_saved_rsp();
    uint64_t user_cr3 = process_get_current_cr3();

    if (user_rsp == 0 || saved_rsp == 0 || user_cr3 == 0 || user_entry == 0) {
        const arch_ops_t *ops = arch_ops_get();
        if (ops && ops->disable_interrupts) {
            ops->disable_interrupts();
        }
        kernel_panic("Failed get RSP and CR3", "kernel_main");
    }

    {
        const arch_ops_t *ops = arch_ops_get();
        if (ops) {
            ops->enter_user_mode(saved_rsp, user_rsp, user_cr3);
        }
    }

    for (;;) { kernel_arch_halt(); }
}

__attribute__((noreturn))
void kernel_main(BOOT_INFO *boot_info)
{
    const arch_ops_t *ops = arch_ops_get();
    if (ops && ops->disable_interrupts) {
        ops->disable_interrupts();
    }
    if (ops && ops->early_init) {
        ops->early_init();
    }

    debugger_init(boot_info);

    serial_init();
    /* Straight after the serial port is usable: prints whatever the previous
     * boot recorded before it died, which for a triple fault is the only
     * evidence there is. Compiled out unless -DFLIGHT_REC=1. */
    flight_rec_init();

    if (boot_info != NULL) {
        memcpy(&g_boot_info_copy, boot_info, sizeof(BOOT_INFO));
        boot_info = &g_boot_info_copy;
        g_boot_framebuffer_phys_base = boot_info->FrameBufferBase;
        g_boot_framebuffer_phys_size = boot_info->FrameBufferSize;
    }

    kernel_panic_init(boot_info);

    uintptr_t sp = (uintptr_t)(kernel_stack + sizeof(kernel_stack));
    sp &= ~0xFULL;

    #ifdef PLATFORM_X86_64
    {
        hal_arch_switch_stack_and_jump(sp, kernel_main_after_stack_switch, boot_info);
    }
    #elif defined(PLATFORM_ARM64)
        {
            hal_arch_switch_stack_and_jump(sp, kernel_main_after_stack_switch, boot_info);
        }
    #endif

    __builtin_unreachable();
}
