#pragma once

#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessScheduler.h"

#include <stdbool.h>
#include <stdint.h>

int process_end_code(const process_t *proc);

void process_handle_forget_locked(process_t *proc);

uint64_t process_table_enter(void);
void process_table_leave(uint64_t irq_flags);
int32_t process_table_size(void);
process_t *process_table_at(int32_t pid);
process_t *process_table_owner_of(process_t *proc);
int32_t process_table_pid_of(const process_t *proc);

void process_table_wake(process_t *proc);
int process_table_signal(process_t *target, int32_t signum, const process_siginfo_t *info,
                         bool whole_group);

bool process_space_hold(int32_t pid, uint64_t *space);
void process_space_release(void);
