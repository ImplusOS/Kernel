#include "Interfaces/ArchOps.h"

#include "CPU/GDT.h"
#include "CPU/IDT.h"
#include "Core/Sync/Spinlock.h"
#include "MMU/UserWindows.h"

#include "Interfaces/HAL_CPU.h"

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

static void x86_64_run_on_stack(uint64_t stack_top, void (*entry)(void))
{
    __asm__ volatile("mov %0, %%rsp\n\t"
                     "xor %%ebp, %%ebp\n\t"
                     "push $0\n\t"
                     "jmp *%1"
                     :
                     : "r"(stack_top), "r"(entry)
                     : "memory");
    __builtin_unreachable();
}

extern void x86_64_park_context(uint64_t *saved_stack, void (*entry)(void));
extern void x86_64_resume_context(uint64_t saved_stack);

#define PARKED_CONTEXT_QWORDS 8u
#define PARKED_CONTEXT_RETURN 6u

static uint64_t x86_64_prepare_context(uint64_t stack_top, void (*entry)(void))
{
    uint64_t *frame = (uint64_t *)(uintptr_t)(stack_top & ~0xFULL) - PARKED_CONTEXT_QWORDS;
    for (uint32_t i = 0; i < PARKED_CONTEXT_QWORDS; ++i) {
        frame[i] = 0u;
    }
    frame[PARKED_CONTEXT_RETURN] = (uint64_t)(uintptr_t)entry;
    return (uint64_t)(uintptr_t)frame;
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
    .get_timer_hal = x86_64_get_timer_hal,
    .reserve_user_windows = x86_64_reserve_user_windows,
    .run_on_stack = x86_64_run_on_stack,
    .park_context = x86_64_park_context,
    .resume_context = x86_64_resume_context,
    .prepare_context = x86_64_prepare_context,
};

const arch_ops_t *arch_ops_get(void)
{
    return &g_x86_64_arch_ops;
}
