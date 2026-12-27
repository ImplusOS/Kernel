#include "Interfaces/ArchOps.h"

#include "CPU/CPU.h"
#include "CPU/Exception.h"
#include "MMU/Paging.h"
#include "MMU/UserWindows.h"

static void arm64_init_cpu_tables(void)
{
    arm64_exception_init();
}

static void arm64_enter_user_mode(uint64_t saved_rsp, uint64_t user_rsp, uint64_t address_space)
{
    (void)user_rsp;
    paging_switch_cr3(address_space);
    arm64_enter_user_from_frame(saved_rsp);
    __builtin_unreachable();
}

static void arm64_run_on_stack(uint64_t stack_top, void (*entry)(void))
{
    __asm__ volatile("mov sp, %0\n\t"
                     "mov x29, xzr\n\t"
                     "mov x30, xzr\n\t"
                     "br %1"
                     :
                     : "r"(stack_top), "r"(entry)
                     : "memory");
    __builtin_unreachable();
}

extern void arm64_park_context(uint64_t *saved_stack, void (*entry)(void));
extern void arm64_resume_context(uint64_t saved_stack);

#define PARKED_CONTEXT_QWORDS 12u
#define PARKED_CONTEXT_RETURN 1u

static uint64_t arm64_prepare_context(uint64_t stack_top, void (*entry)(void))
{
    uint64_t *frame = (uint64_t *)(uintptr_t)(stack_top & ~0xFULL) - PARKED_CONTEXT_QWORDS;
    for (uint32_t i = 0; i < PARKED_CONTEXT_QWORDS; ++i) {
        frame[i] = 0u;
    }
    frame[PARKED_CONTEXT_RETURN] = (uint64_t)(uintptr_t)entry;
    return (uint64_t)(uintptr_t)frame;
}

extern const timer_hal_t generic_timer_hal;

static const timer_hal_t *arm64_get_timer_hal(void)
{
    return &generic_timer_hal;
}

static const arch_ops_t g_arm64_arch_ops = {
    .early_init = arm64_cpu_early_init,
    .init_cpu_tables = arm64_init_cpu_tables,
    .enable_interrupts = arm64_enable_interrupts,
    .disable_interrupts = arm64_disable_interrupts,
    .irq_save_disable = arm64_irq_save_disable,
    .irq_restore = arm64_irq_restore,
    .enter_user_mode = arm64_enter_user_mode,
    .get_timer_hal = arm64_get_timer_hal,
    .reserve_user_windows = arm64_reserve_user_windows,
    .user_windows_after_pci = arm64_user_windows_after_pci,
    .run_on_stack = arm64_run_on_stack,
    .park_context = arm64_park_context,
    .resume_context = arm64_resume_context,
    .prepare_context = arm64_prepare_context,
};

const arch_ops_t *arch_ops_get(void)
{
    return &g_arm64_arch_ops;
}
