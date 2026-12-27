#pragma once

#include <stdint.h>

#include "Interfaces/Timer_HAL.h"

typedef struct {
    void (*early_init)(void);
    void (*init_cpu_tables)(void);
    void (*enable_interrupts)(void);
    void (*disable_interrupts)(void);
    uint64_t (*irq_save_disable)(void);
    void (*irq_restore)(uint64_t flags);
    void (*enter_user_mode)(uint64_t saved_rsp, uint64_t user_rsp, uint64_t address_space);

    const timer_hal_t *(*get_timer_hal)(void);

    void (*reserve_user_windows)(void);

    void (*user_windows_after_pci)(void);

    void (*run_on_stack)(uint64_t stack_top, void (*entry)(void));

    void (*park_context)(uint64_t *saved_stack, void (*entry)(void));
    void (*resume_context)(uint64_t saved_stack);
    uint64_t (*prepare_context)(uint64_t stack_top, void (*entry)(void));
} arch_ops_t;

const arch_ops_t *arch_ops_get(void);
