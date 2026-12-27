#include "Core/Process/ProcessTrace.h"

#include "Core/Process/Cgroup.h"
#include "Core/Process/ProcessMemory.h"
#include "Core/Process/ProcessTable.h"
#include "Core/Syscall/Syscall.h"

#if defined(__aarch64__)
#include "CPU/Exception.h"
#endif

#include <stddef.h>
#include <string.h>

#define ERROR_PERMISSION (-1)
#define ERROR_NO_PROCESS (-3)
#define ERROR_IO         (-5)
#define ERROR_INVALID    (-22)

#define SIGNAL_CHILD 17
#define SIGNAL_KILL  9
#define TRAPPED_MARK 0x80
#define EVENT_SHIFT  8

#define DUE_ENTRY       0x01u
#define DUE_CHILD       0x02u
#define DUE_VFORK_DONE  0x04u
#define DUE_EXEC        0x08u
#define DUE_EXIT_EVENT  0x10u
#define DUE_EXIT        0x20u
#define DUE_STEP        0x40u
#define DUE_INTERRUPTED 0x80u

#if defined(__x86_64__)
#define STEP_FLAG   (1ull << 8)
#define NUMBER_EXIT 60u
#define NUMBER_EXIT_GROUP 231u
#else
#define STEP_FLAG   (1ull << 21)
#define NUMBER_EXIT 93u
#define NUMBER_EXIT_GROUP 94u
#endif

static uint64_t *step_word(process_t *proc)
{
    if (proc->saved_rsp == 0u) {
        return NULL;
    }
#if defined(__x86_64__)
    return &((uint64_t *)(uintptr_t)proc->saved_rsp)[SYSCALL_FRAME_R11];
#else
    return &((arm64_exception_frame_t *)(uintptr_t)proc->saved_rsp)->spsr_el1;
#endif
}

static void set_step(process_t *proc, bool enabled)
{
    uint64_t *word = step_word(proc);
    if (word != NULL && (enabled || proc->trace.stepping != 0u)) {
        *word = enabled ? *word | STEP_FLAG : *word & ~STEP_FLAG;
    }
    proc->trace.stepping = enabled ? 1u : 0u;
}

static bool is_alive(const process_t *proc)
{
    return proc->state != PROCESS_STATE_UNUSED && proc->state != PROCESS_STATE_DEAD &&
           proc->state != PROCESS_STATE_ZOMBIE;
}

static int32_t current_process(void)
{
    process_t *self = process_table_at(process_get_current_tid());
    const process_t *owner = self != NULL ? process_table_owner_of(self) : NULL;
    return owner != NULL ? process_table_pid_of(owner) : -1;
}

static void tell_tracer(const process_t *proc, int32_t code, int32_t status)
{
    process_t *tracer = process_table_at(proc->trace.tracer);
    if (tracer == NULL || !is_alive(tracer)) {
        return;
    }
    const process_siginfo_t info = {
        .code = code,
        .pid = process_table_pid_of(proc),
        .uid = proc->ruid,
        .value = (uint64_t)(uint32_t)status,
    };
    (void)process_table_signal(tracer, SIGNAL_CHILD, &info, true);
    for (int32_t i = 1; i < process_table_size(); ++i) {
        process_t *thread = process_table_at(i);
        if (thread != NULL && process_table_owner_of(thread) == tracer &&
            thread->state == PROCESS_STATE_BLOCKED) {
            process_table_wake(thread);
        }
    }
}

static void stop_now(process_t *proc, int32_t code, trace_view_t view)
{
    process_trace_t *trace = &proc->trace;
    set_step(proc, false);
    trace->stopped = 1u;
    trace->reported = 0u;
    trace->group_stop = 0u;
    trace->code = code;
    trace->view = (uint8_t)view;
    proc->stopped |= PROCESS_STOPPED_TRACE | cgroup_freeze_bit(proc);
    process_scheduler_request_reschedule();
    tell_tracer(proc, PROCESS_CLD_TRAPPED, code & 0xFF);
}

static void stop_for_trap(process_t *proc, int32_t event, int32_t code, trace_view_t view)
{
    memset(&proc->trace.info, 0, sizeof(proc->trace.info));
    proc->trace.info.code = code;
    proc->trace.info.pid = process_table_pid_of(proc);
    proc->trace.info.uid = proc->ruid;
    stop_now(proc, event, view);
}

static int32_t syscall_stop_code(const process_trace_t *trace)
{
    return (trace->options & TRACE_OPTION_SYSCALL_MARK) != 0u
               ? TRACE_SIGNAL_TRAP | TRAPPED_MARK : TRACE_SIGNAL_TRAP;
}

static void stop_for_event(process_t *proc, int32_t event, uint64_t message)
{
    const int32_t code = TRACE_SIGNAL_TRAP | (event << EVENT_SHIFT);
    proc->trace.message = message;
    stop_for_trap(proc, code, code, TRACE_VIEW_PLAIN);
}

static bool take_due(process_trace_t *trace, uint32_t bit)
{
    const bool due = (trace->due & bit) != 0u;
    trace->due &= ~bit;
    return due;
}

static bool stop_for_due(process_t *proc)
{
    process_trace_t *trace = &proc->trace;
    if (take_due(trace, DUE_ENTRY)) {
        const int32_t code = syscall_stop_code(trace);
        stop_for_trap(proc, code, code, TRACE_VIEW_ENTRY);
    } else if (take_due(trace, DUE_CHILD)) {
        stop_for_event(proc, trace->child_event, trace->next_message);
    } else if (take_due(trace, DUE_VFORK_DONE)) {
        stop_for_event(proc, TRACE_EVENT_VFORK_DONE, trace->next_message);
    } else if (take_due(trace, DUE_EXEC)) {
        stop_for_event(proc, TRACE_EVENT_EXEC, trace->next_message);
    } else if (take_due(trace, DUE_EXIT_EVENT)) {
        stop_for_event(proc, TRACE_EVENT_EXIT, trace->next_message);
    } else if (take_due(trace, DUE_INTERRUPTED) && trace->run == TRACE_RUN_TO_SYSCALL) {
        const int32_t code = syscall_stop_code(trace);
        stop_for_trap(proc, code, code, TRACE_VIEW_INTERRUPTED);
    } else if (take_due(trace, DUE_EXIT) && trace->run == TRACE_RUN_TO_SYSCALL) {
        const int32_t code = syscall_stop_code(trace);
        stop_for_trap(proc, code, code, TRACE_VIEW_EXIT);
    } else if (take_due(trace, DUE_STEP)) {
        stop_for_trap(proc, TRACE_SIGNAL_TRAP, TRACE_CODE_STEP, TRACE_VIEW_PLAIN);
    } else {
        return false;
    }
    return true;
}

void process_trace_leave_syscall_locked(process_t *proc)
{
    if (proc->trace.tracer != 0 && proc->trace.in_syscall != 0u) {
        proc->trace.in_syscall = 0u;
        proc->trace.due |= DUE_INTERRUPTED;
    }
}

bool process_trace_waits_locked(const process_t *proc)
{
    return proc->trace.tracer != 0 && proc->trace.stopped == 0u &&
           (proc->trace.due != 0u || proc->trace.deliver != 0 || proc->trace.wants_stop != 0u);
}

bool process_trace_stops_locked(process_t *proc)
{
    process_trace_t *trace = &proc->trace;
    if (trace->tracer == 0) {
        return false;
    }
    if (trace->stopped != 0u || stop_for_due(proc)) {
        return true;
    }
    if (trace->deliver != 0 || trace->wants_stop == 0u) {
        return false;
    }
    trace->wants_stop = 0u;
    const int32_t code = TRACE_SIGNAL_TRAP | (TRACE_EVENT_STOP << EVENT_SHIFT);
    stop_for_trap(proc, code, code, TRACE_VIEW_PLAIN);
    return true;
}

bool process_trace_signal_locked(process_t *proc, int32_t signum, const process_siginfo_t *info)
{
    if (proc->trace.tracer == 0 || signum == SIGNAL_KILL) {
        return false;
    }
    proc->trace.info = *info;
    stop_now(proc, signum, TRACE_VIEW_PLAIN);
    return true;
}

int32_t process_trace_delivered_signal_locked(process_t *proc, process_siginfo_t *info)
{
    const int32_t signum = proc->trace.deliver;
    proc->trace.deliver = 0;
    if (signum != 0) {
        *info = proc->trace.info;
    }
    return signum;
}

void process_trace_group_stop_locked(process_t *proc, int32_t signum)
{
    process_trace_t *trace = &proc->trace;
    if (trace->tracer == 0) {
        return;
    }
    memset(&trace->info, 0, sizeof(trace->info));
    stop_now(proc, trace->seized != 0u ? signum | (TRACE_EVENT_STOP << EVENT_SHIFT) : signum,
             TRACE_VIEW_PLAIN);
    trace->group_stop = 1u;
}

void process_trace_forget_locked(process_t *proc)
{
    set_step(proc, false);
    memset(&proc->trace, 0, sizeof(proc->trace));
    proc->stopped &= (uint8_t)~PROCESS_STOPPED_TRACE;
}

static void run_again(process_t *proc)
{
    proc->trace.stopped = 0u;
    proc->trace.view = TRACE_VIEW_PLAIN;
    proc->stopped = cgroup_freeze_bit(proc);
    process_table_wake(proc);
}

void process_trace_tracer_ended_locked(int32_t pid)
{
    for (int32_t i = 1; i < process_table_size(); ++i) {
        process_t *proc = process_table_at(i);
        if (proc == NULL || proc->trace.tracer != pid) {
            continue;
        }
        const bool ends_too = (proc->trace.options & TRACE_OPTION_KILL) != 0u;
        const bool was_stopped = proc->trace.stopped != 0u;
        process_trace_forget_locked(proc);
        if (ends_too && is_alive(proc)) {
            (void)process_table_signal(proc, SIGNAL_KILL, NULL, true);
        } else if (was_stopped && is_alive(proc)) {
            run_again(proc);
        }
    }
}

void process_trace_tell_end_locked(process_t *proc)
{
    if (proc->trace.tracer != 0 && (proc->is_thread || proc->parent_pid != proc->trace.tracer)) {
        tell_tracer(proc, process_end_code(proc),
                    proc->exit_by_signal ? (int32_t)proc->exit_term_signal
                                         : proc->exit_status & 0xFF);
    }
}

int32_t process_trace_report_locked(process_t *proc, int32_t tracer, uint32_t what,
                                    process_wait_result_t *out)
{
    process_trace_t *trace = &proc->trace;
    const bool keep = (what & PROCESS_WAIT_KEEP) != 0u;
    if (trace->stopped != 0u && trace->reported == 0u && is_alive(proc)) {
        out->code = PROCESS_CLD_TRAPPED;
        out->status = trace->code;
        trace->reported = (uint8_t)(keep ? 0u : 1u);
        return 1;
    }
    const bool own_child = !proc->is_thread && proc->parent_pid == tracer;
    if (is_alive(proc) || own_child || proc->teardown_pending != 0u ||
        process_scheduler_pid_in_use_on_any_cpu(process_table_pid_of(proc))) {
        return 0;
    }
    out->code = process_end_code(proc);
    out->status = proc->exit_by_signal ? (int32_t)proc->exit_term_signal : proc->exit_status;
    if (!keep) {
        process_trace_forget_locked(proc);
        process_t *parent = process_table_at(proc->parent_pid);
        if (!proc->is_thread && parent != NULL && is_alive(parent)) {
            (void)process_table_signal(parent, SIGNAL_CHILD, NULL, true);
            process_table_wake(parent);
        }
    }
    return 1;
}

int32_t process_trace_me(void)
{
    int32_t rc = ERROR_PERMISSION;
    const uint64_t irq = process_table_enter();
    process_t *self = process_table_at(process_get_current_tid());
    const process_t *owner = self != NULL ? process_table_owner_of(self) : NULL;
    if (owner != NULL && self->trace.tracer == 0 && owner->parent_pid > 0) {
        self->trace.tracer = owner->parent_pid;
        rc = 0;
    }
    process_table_leave(irq);
    return rc;
}

int32_t process_trace_attach(int32_t tid, bool seize, uint32_t options)
{
    if ((options & ~TRACE_OPTION_ALL) != 0u) {
        return ERROR_IO;
    }
    if (!process_may_inspect(tid)) {
        return ERROR_PERMISSION;
    }
    int32_t rc = ERROR_PERMISSION;
    const uint64_t irq = process_table_enter();
    process_t *proc = process_table_at(tid);
    process_t *self = process_table_at(process_get_current_tid());
    if (proc == NULL || self == NULL || !is_alive(proc)) {
        rc = ERROR_NO_PROCESS;
    } else if (proc->trace.tracer == 0 && proc->abi_mode == self->abi_mode &&
               process_table_owner_of(proc) != process_table_owner_of(self)) {
        proc->trace.tracer = current_process();
        proc->trace.seized = seize ? 1u : 0u;
        proc->trace.options = options;
        if (!seize) {
            rc = process_table_signal(proc, TRACE_SIGNAL_STOP, NULL, false);
            proc->stopped &= (uint8_t)~PROCESS_STOPPED_FREEZE;
        } else {
            rc = 0;
        }
    }
    process_table_leave(irq);
    return rc;
}

static process_t *traced_by_me(int32_t tid, bool must_be_stopped)
{
    process_t *proc = process_table_at(tid);
    return proc != NULL && is_alive(proc) && proc->trace.tracer != 0 &&
                   proc->trace.tracer == current_process() &&
                   (!must_be_stopped || proc->trace.stopped != 0u)
               ? proc : NULL;
}

static void choose_signal(process_t *proc, int32_t signum)
{
    process_trace_t *trace = &proc->trace;
    if (signum != 0 && signum != (trace->code & 0x7F)) {
        const process_siginfo_t info = { .code = PROCESS_SI_USER, .pid = trace->tracer };
        trace->info = info;
    }
    trace->deliver = trace->code >> EVENT_SHIFT == 0 && trace->view == TRACE_VIEW_PLAIN &&
                             trace->group_stop == 0u
                         ? signum : 0;
}

int32_t process_trace_resume(int32_t tid, trace_run_t run, int32_t signum)
{
    if (signum < 0 || signum >= PROCESS_SIGNAL_MAX) {
        return ERROR_IO;
    }
    int32_t rc = ERROR_NO_PROCESS;
    const uint64_t irq = process_table_enter();
    process_t *proc = traced_by_me(tid, true);
    if (proc != NULL) {
        choose_signal(proc, signum);
        proc->trace.run = (uint8_t)run;
        run_again(proc);
        if (!stop_for_due(proc) && run == TRACE_RUN_ONE_STEP) {
            set_step(proc, true);
        }
        rc = 0;
    }
    process_table_leave(irq);
    return rc;
}

int32_t process_trace_detach(int32_t tid, int32_t signum)
{
    if (signum < 0 || signum >= PROCESS_SIGNAL_MAX) {
        return ERROR_IO;
    }
    int32_t rc = ERROR_NO_PROCESS;
    const uint64_t irq = process_table_enter();
    process_t *proc = traced_by_me(tid, true);
    if (proc != NULL) {
        choose_signal(proc, signum);
        const int32_t deliver = proc->trace.deliver;
        const process_siginfo_t info = proc->trace.info;
        process_trace_forget_locked(proc);
        run_again(proc);
        if (deliver != 0) {
            (void)process_table_signal(proc, deliver, &info, false);
        }
        rc = 0;
    }
    process_table_leave(irq);
    return rc;
}

int32_t process_trace_interrupt(int32_t tid)
{
    int32_t rc = ERROR_NO_PROCESS;
    const uint64_t irq = process_table_enter();
    process_t *proc = traced_by_me(tid, false);
    if (proc != NULL && proc->trace.seized == 0u) {
        rc = ERROR_IO;
    } else if (proc != NULL) {
        if (proc->trace.stopped == 0u) {
            proc->trace.wants_stop = 1u;
            proc->stopped &= (uint8_t)~PROCESS_STOPPED_FREEZE;
            process_table_wake(proc);
            process_scheduler_kick_cpu_of(tid);
        }
        rc = 0;
    }
    process_table_leave(irq);
    return rc;
}

int32_t process_trace_listen(int32_t tid)
{
    int32_t rc = ERROR_NO_PROCESS;
    const uint64_t irq = process_table_enter();
    process_t *proc = traced_by_me(tid, true);
    if (proc != NULL) {
        rc = proc->trace.seized != 0u && proc->trace.group_stop != 0u ? 0 : ERROR_IO;
        if (rc == 0) {
            proc->trace.stopped = 0u;
            proc->stopped = PROCESS_STOPPED_GROUP | cgroup_freeze_bit(proc);
        }
    }
    process_table_leave(irq);
    return rc;
}

int32_t process_trace_set_options(int32_t tid, uint32_t options)
{
    if ((options & ~TRACE_OPTION_ALL) != 0u) {
        return ERROR_INVALID;
    }
    int32_t rc = ERROR_NO_PROCESS;
    const uint64_t irq = process_table_enter();
    process_t *proc = traced_by_me(tid, true);
    if (proc != NULL) {
        proc->trace.options = options;
        rc = 0;
    }
    process_table_leave(irq);
    return rc;
}

int32_t process_trace_with_stopped(int32_t tid, int32_t (*use)(process_t *, void *),
                                   void *context)
{
    const uint64_t irq = process_table_enter();
    process_t *proc = traced_by_me(tid, true);
    const int32_t rc = proc != NULL ? use(proc, context) : ERROR_NO_PROCESS;
    process_table_leave(irq);
    return rc;
}

int32_t process_trace_tracer_of(int32_t tid)
{
    const uint64_t irq = process_table_enter();
    const process_t *proc = process_table_at(tid);
    const int32_t tracer = proc != NULL ? proc->trace.tracer : 0;
    process_table_leave(irq);
    return tracer;
}

bool process_trace_is_stopped(int32_t tid)
{
    const uint64_t irq = process_table_enter();
    const process_t *proc = process_table_at(tid);
    const bool stopped = proc != NULL && proc->trace.stopped != 0u;
    process_table_leave(irq);
    return stopped;
}

static process_t *traced_self(void)
{
    process_t *self = process_table_at(process_get_current_tid());
    return self != NULL && self->trace.tracer != 0 ? self : NULL;
}

bool process_trace_syscall_begins(uint64_t number, const uint64_t arguments[6])
{
    const process_t *quick = process_table_at(process_get_current_tid());
    if (quick == NULL || quick->trace.tracer == 0) {
        return false;
    }
    bool stops = false;
    const uint64_t irq = process_table_enter();
    process_t *self = traced_self();
    if (self != NULL) {
        process_trace_t *trace = &self->trace;
        if (trace->in_syscall == 0u) {
            trace->in_syscall = 1u;
            trace->due &= ~DUE_EXIT;
            trace->due |= trace->run == TRACE_RUN_TO_SYSCALL ? DUE_ENTRY : 0u;
        }
        trace->number = number;
        memcpy(trace->arguments, arguments, sizeof(trace->arguments));
        if ((number == NUMBER_EXIT || number == NUMBER_EXIT_GROUP) && trace->exit_seen == 0u &&
            (trace->options & TRACE_OPTION_EXIT) != 0u && (trace->due & DUE_ENTRY) == 0u) {
            trace->exit_seen = 1u;
            trace->next_message = (arguments[0] & 0xFFu) << 8;
            trace->due |= DUE_EXIT_EVENT;
        }
        stops = (trace->due & (DUE_ENTRY | DUE_EXIT_EVENT)) != 0u;
    }
    process_table_leave(irq);
    return stops;
}

void process_trace_syscall_ended(void)
{
    const process_t *quick = process_table_at(process_get_current_tid());
    if (quick == NULL || quick->trace.tracer == 0) {
        return;
    }
    const uint64_t irq = process_table_enter();
    process_t *self = traced_self();
    if (self != NULL && self->trace.in_syscall != 0u) {
        self->trace.in_syscall = 0u;
        self->trace.due |= DUE_EXIT;
        self->trace.due |= self->trace.run == TRACE_RUN_ONE_STEP ? DUE_STEP : 0u;
    }
    process_table_leave(irq);
}

void process_trace_expect_child(int32_t event)
{
    const uint64_t irq = process_table_enter();
    process_t *self = traced_self();
    if (self != NULL) {
        self->trace.child_event = event;
    }
    process_table_leave(irq);
}

void process_trace_child_locked(process_t *parent, process_t *child)
{
    process_trace_t *trace = &parent->trace;
    memset(&child->trace, 0, sizeof(child->trace));
    if (trace->tracer == 0 || trace->child_event == 0) {
        return;
    }
    const uint32_t wanted = trace->child_event == TRACE_EVENT_FORK    ? TRACE_OPTION_FORK
                            : trace->child_event == TRACE_EVENT_VFORK ? TRACE_OPTION_VFORK
                                                                      : TRACE_OPTION_CLONE;
    trace->next_message = (uint64_t)(uint32_t)process_table_pid_of(child);
    if (trace->child_event == TRACE_EVENT_VFORK) {
        trace->due |= (trace->options & TRACE_OPTION_VFORK_DONE) != 0u ? DUE_VFORK_DONE : 0u;
    }
    if ((trace->options & wanted) == 0u) {
        return;
    }
    trace->due |= DUE_CHILD;
    child->trace.tracer = trace->tracer;
    child->trace.options = trace->options;
    child->trace.seized = trace->seized;
    if (trace->seized != 0u) {
        child->trace.wants_stop = 1u;
    } else {
        (void)process_table_signal(child, TRACE_SIGNAL_STOP, NULL, false);
    }
}

void process_trace_exec_done(void)
{
    const uint64_t irq = process_table_enter();
    process_t *self = traced_self();
    if (self != NULL) {
        self->trace.stepping = 0u;
        if ((self->trace.options & TRACE_OPTION_EXEC) != 0u) {
            self->trace.next_message = (uint64_t)(uint32_t)process_table_pid_of(self);
            self->trace.due |= DUE_EXEC;
        } else if (self->trace.seized == 0u) {
            const process_siginfo_t info = { .code = PROCESS_SI_USER };
            (void)process_table_signal(self, TRACE_SIGNAL_TRAP, &info, false);
        }
    }
    process_table_leave(irq);
}

bool process_trace_takes_fault(int32_t signum, int32_t code, uint64_t address)
{
    const process_t *quick = process_table_at(process_get_current_tid());
    if (quick == NULL || quick->trace.tracer == 0) {
        return false;
    }
    const process_siginfo_t info = {
        .code = code,
        .pid = (int32_t)(uint32_t)address,
        .uid = (uint32_t)(address >> 32),
    };
    process_signal_force_current(signum, &info, false);
    return true;
}
