#include "interfaces/arch_ops.h"

#include "cpu/GDT_Main.h"
#include "cpu/IDT_Main.h"
#include "Core/sync/Spinlock.h"
#include "virt/VMX.h"
#include "mmu/UserWindows.h"

#include "interfaces/hal_cpu.h"

static void x86_64_early_init(void)
{
}

static void x86_64_init_cpu_tables(void)
{
    init_gdt();
    init_idt();
}

static void x86_64_enable_interrupts(void)
{
    hal_cpu_enable_interrupts();
}

static void x86_64_disable_interrupts(void)
{
    hal_cpu_disable_interrupts();
}

static void x86_64_enter_user_mode(uint64_t saved_rsp, uint64_t user_rsp, uint64_t address_space)
{
    hal_cpu_disable_interrupts();
    if (hal_cpu_read_cr(3) != address_space) {
        hal_cpu_write_cr(3, address_space);
    }
    __asm__ volatile(
        "mov %[frame], %%rsp \n\t"
        "jmp syscall_enter_user_from_frame"
        :
        : [frame] "D"(saved_rsp),
          [usrsp] "S"(user_rsp)
        : "memory"
    );
    __builtin_unreachable();
}

static int x86_64_virtualization_init(void)
{
    vmx_init();
    return 0;
}

extern const timer_hal_t lapic_timer_hal;

static const timer_hal_t *x86_64_get_timer_hal(void)
{
    return &lapic_timer_hal;
}

static const arch_ops_t g_x86_64_arch_ops = {
    .early_init = x86_64_early_init,
    .init_cpu_tables = x86_64_init_cpu_tables,
    .enable_interrupts = x86_64_enable_interrupts,
    .disable_interrupts = x86_64_disable_interrupts,
    .irq_save_disable = irq_save_disable,
    .irq_restore = irq_restore,
    .enter_user_mode = x86_64_enter_user_mode,
    .virtualization_init = x86_64_virtualization_init,
    .get_timer_hal = x86_64_get_timer_hal,
    .reserve_user_windows = x86_64_reserve_user_windows,
};

const arch_ops_t *arch_ops_get(void)
{
    return &g_x86_64_arch_ops;
}
