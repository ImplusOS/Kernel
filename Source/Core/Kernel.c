#include "Kernel/BootInfo.h"
#include "Kernel/Platform.h"
#include "MemoryManagement/Memory.h"
#include "MemoryManagement/KernelImage.h"
#include "Core/Hardening/BootTrust.h"
#include "Core/Hardening/TPM.h"
#include "Core/VFS/SysFS.h"
#include "Core/Memory/Compact.h"
#include "Core/Memory/Swap.h"
#include "MMU/Paging.h"
#include "SMP/SMP.h"
#include "Platform/IO/IO.h"
#include "Drivers/Module/DriverModule.h"
#include "Drivers/Module/BlockManager.h"
#include "Drivers/Module/AudioManager.h"
#include "Drivers/Module/InputManager.h"
#include "Drivers/Module/DriverManager.h"
#include "Drivers/Module/DriverSelect.h"
#include "Drivers/Module/BusRegistry.h"
#include "Drivers/Module/PCI.h"
#include "Drivers/Module/PlatformBuiltinDrivers.h"
#include "Core/ELF/ELF_Loader.h"
#include "Core/Syscall/Syscall.h"
#include "Core/Syscall/Syscall_File.h"
#include "Core/Syscall/Syscall_Clock.h"
#include "Core/Power/PowerManager.h"
#include "Core/Process/ProcessManager.h"
#include "Kernel/Config.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Timer/Timer.h"
#include "Core/Random/Random.h"
#include "Core/Hardening/StackProtector.h"
#include "Boot/LoadBar.h"
#include "Boot/BootAnim.h"
#include "Boot/BGRTLogo.h"
#include "Platform/ACPI/ACPI.h"
#include "Platform/Interrupt/Interrupts.h"
#include "Core/VFS/VFS.h"
#include "Core/VFS/VFS_Pseudo.h"
#include "Drivers/Module/FS_VFS_Bridge.h"
#include <string.h>
#include "IPC/IPC.h"
#include "Debug/Printf/Printf.h"
#include "Debug/Panic/Panic.h"
#include "Core/VFS/SystemRoot.h"
#include "Network/Network.h"
#include "Debug/Serial/Serial.h"
#include "Debug/Log/KernelLog.h"
#include "Debug/Log/BootReport.h"
#include <stdio.h>
#include "Interfaces/ArchOps.h"
#include "Interfaces/Timer_HAL.h"
#include "Interfaces/HAL_CPU.h"
#include "Core/Debug/FlightRec.h"

static BOOT_INFO g_boot_info_copy;

static uint64_t g_boot_framebuffer_phys_base = 0;
static uint64_t g_boot_framebuffer_phys_size = 0;

#define KERNEL_BOOT_PROFILE_MAX 64u
static boot_profile_entry_t g_boot_profile[KERNEL_BOOT_PROFILE_MAX];
static uint32_t g_boot_profile_count = 0;

__attribute__((aligned(16))) static uint8_t kernel_stack[0x20000];

static uint64_t user_entry = 0;
extern const arch_ops_t *arch_ops_get(void);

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
    klog("boot", "%s finished in %llu us", entry->name,
         (unsigned long long)(entry->duration_ns / 1000u));
    serial_flush_log_file();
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
    if (!OS_CONFIG_LOG_ON_SCREEN) {
        load_bar_init(boot_info);
    }
}

bool all_fs_initialize(void)
{
    if (!vfs_init()) {
        return false;
    }

    if (!fs_bridge_mount_all()) {
        return false;
    }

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

    stack_protector_reseed((uint64_t)(uintptr_t)boot_info);

    if (!OS_CONFIG_LOG_ON_SCREEN) {
        load_bar_init(boot_info);
        timer_set_callback(load_spinner_timer);
    }
    boot_report_firmware(boot_info);

    phase_ns = boot_profile_begin();
    {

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

    physical_memory_reserve_region(0x0ULL, 0x100000ULL);

    {
        const arch_ops_t *ops = arch_ops_get();
        if (ops->reserve_user_windows != NULL) {
            ops->reserve_user_windows();
        }
    }
    boot_profile_end("pmm", phase_ns);

    phase_ns = boot_profile_begin();
    init_paging();
    kernel_rebind_boot_framebuffer_after_paging(boot_info);
    boot_profile_end("paging", phase_ns);

    phase_ns = boot_profile_begin();
    memory_init();
#if KERNEL_COW_FORK

    memory_init_page_refcounts();
    swap_init();
    memory_compact_init();
#endif
    boot_profile_end("heap", phase_ns);
    (void)debugger_start();
    boot_report_memory();

    phase_ns = boot_profile_begin();
    acpi_init(boot_info);
    platform_interrupts_configure(acpi_get_info());
    boot_profile_end("acpi_interrupts", phase_ns);

    const arch_ops_t *timer_ops = arch_ops_get();
    const timer_hal_t *timer = (timer_ops && timer_ops->get_timer_hal)
                                    ? timer_ops->get_timer_hal()
                                    : NULL;
    phase_ns = boot_profile_begin();
    timer_init(timer);
    boot_profile_end("timer", phase_ns);
    klog("timer", "%u ticks per second", timer_hz());

    kernel_random_init();
    stack_protector_reseed(timer_ticks());

    phase_ns = boot_profile_begin();
    syscall_init();
    boot_profile_end("syscall", phase_ns);

    phase_ns = boot_profile_begin();
    smp_init();
    boot_profile_end("smp", phase_ns);
    boot_report_processors();

    {
        const arch_ops_t *ops = arch_ops_get();
        if (ops && ops->enable_interrupts) {
            ops->enable_interrupts();
        }
    }

    timer_switch_lapic();
    timer_start_clock();
    phase_ns = boot_profile_begin();
    boot_trust_init(boot_info);
    driver_module_manager_init(boot_info);
    boot_profile_end("driver_module_load", phase_ns);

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
    bool disk_ok = disk_io_init(boot_info->PartitionStartLBA);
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

    system_root_open_logs();
    phase_ns = boot_profile_begin();
    bool display_ready = driver_manager_display_init();
    (void)debugger_display_init();
    boot_profile_end("display_init", phase_ns);
    boot_report_display();
    if (display_ready && !OS_CONFIG_LOG_ON_SCREEN) {
        (void)bgrt_logo_draw();
    }
    physical_memory_reclaim_boot((const void *)boot_info->MemoryMap,
                                 boot_info->MemoryMapSize,
                                 boot_info->MemoryMapDescriptorSize);

    {

        const arch_ops_t *ops = arch_ops_get();
        if (ops->user_windows_after_pci != NULL) {
            ops->user_windows_after_pci();
        }
    }
    phase_ns = boot_profile_begin();
    process_manager_init();
    boot_profile_end("process_manager", phase_ns);

    phase_ns = boot_profile_begin();
    ipc_init();
    syscall_file_init();
    boot_profile_end("kernel_services", phase_ns);

    phase_ns = boot_profile_begin();
#if OS_CONFIG_BOOT_FADE && !OS_CONFIG_LOG_ON_SCREEN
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
            system_root_close_logs();
            vfs_init();
            const bool mounted = all_fs_initialize();
            if (mounted) {
                system_root_open_logs();
            }
            if (!mounted ||
                !vfs_set_default_fs_for_file(OS_CONFIG_USERLAND_INIT_PATH,
                                            64u,
                                            userland_elf_magic,
                                            sizeof(userland_elf_magic))) {
                kernel_panic("Userland ELF not found or unreadable.", "kernel_main");
            }
        }

        if (!boot_trust_admit_file(OS_CONFIG_USERLAND_INIT_PATH)) {
            kernel_panic("The first program is not signed.", "kernel_main");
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

    bus_registry_retry_unclaimed();
    uint64_t deferred_irq_flags = irq_save_disable();
    driver_module_init_deferred();
    irq_restore(deferred_irq_flags);
    boot_profile_end("driver_module_deferred", phase_ns);
    if (tpm_is_present()) {
        sysfs_publish_tpm();
    }

    phase_ns = boot_profile_begin();
    audio_manager_init();

    network_stack_init();
    boot_profile_end("audio_network_init", phase_ns);
    power_manager_start();
    driver_module_start_workers();

    timer_start_services();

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

    boot_report_memory();
    klog("boot", "the kernel is ready, starting %s", OS_CONFIG_USERLAND_INIT_PATH);
    debugger_stop();
    serial_flush_log_file();

    (void)irq_save_disable();
    process_activate_boot_process();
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

    kernel_image_init(boot_info);

    flight_rec_init();

    if (boot_info != NULL) {
        memcpy(&g_boot_info_copy, boot_info, sizeof(BOOT_INFO));
        boot_info = &g_boot_info_copy;

        clock_realtime_set_boot_wall_clock(boot_info->BootWallClock);
        g_boot_framebuffer_phys_base = boot_info->FrameBufferBase;
        g_boot_framebuffer_phys_size = boot_info->FrameBufferSize;
    }

    uintptr_t sp = (uintptr_t)(kernel_stack + sizeof(kernel_stack));
    sp &= ~0xFULL;

    hal_arch_switch_stack_and_jump(sp, kernel_main_after_stack_switch, boot_info);

    __builtin_unreachable();
}
