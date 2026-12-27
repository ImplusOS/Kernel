#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Core/Process/ProcessManager.h"

struct process;

#define TRACE_OPTION_SYSCALL_MARK 0x00000001u
#define TRACE_OPTION_FORK         0x00000002u
#define TRACE_OPTION_VFORK        0x00000004u
#define TRACE_OPTION_CLONE        0x00000008u
#define TRACE_OPTION_EXEC         0x00000010u
#define TRACE_OPTION_VFORK_DONE   0x00000020u
#define TRACE_OPTION_EXIT         0x00000040u
#define TRACE_OPTION_KILL         0x00100000u
#define TRACE_OPTION_ALL          0x0010007Fu

#define TRACE_EVENT_FORK       1
#define TRACE_EVENT_VFORK      2
#define TRACE_EVENT_CLONE      3
#define TRACE_EVENT_EXEC       4
#define TRACE_EVENT_VFORK_DONE 5
#define TRACE_EVENT_EXIT       6
#define TRACE_EVENT_STOP       128

#define TRACE_SIGNAL_TRAP 5
#define TRACE_SIGNAL_STOP 19
#define TRACE_CODE_STEP   2

typedef enum {
    TRACE_VIEW_PLAIN,
    TRACE_VIEW_ENTRY,
    TRACE_VIEW_EXIT,
    TRACE_VIEW_INTERRUPTED,
} trace_view_t;

typedef enum {
    TRACE_RUN,
    TRACE_RUN_TO_SYSCALL,
    TRACE_RUN_ONE_STEP,
} trace_run_t;

typedef struct {
    int32_t tracer;
    uint32_t options;
    uint8_t seized;
    uint8_t stopped;
    uint8_t reported;
    uint8_t group_stop;
    uint8_t view;
    uint8_t run;
    uint8_t in_syscall;
    uint8_t wants_stop;
    uint8_t exit_seen;
    uint8_t stepping;
    uint32_t due;
    int32_t child_event;
    int32_t code;
    int32_t deliver;
    uint64_t message;
    uint64_t next_message;
    uint64_t number;
    uint64_t arguments[6];
    process_siginfo_t info;
} process_trace_t;

int32_t process_trace_me(void);
int32_t process_trace_attach(int32_t tid, bool seize, uint32_t options);
int32_t process_trace_resume(int32_t tid, trace_run_t run, int32_t signum);
int32_t process_trace_detach(int32_t tid, int32_t signum);
int32_t process_trace_interrupt(int32_t tid);
int32_t process_trace_listen(int32_t tid);
int32_t process_trace_set_options(int32_t tid, uint32_t options);
int32_t process_trace_with_stopped(int32_t tid, int32_t (*use)(struct process *, void *),
                                   void *context);
int32_t process_trace_tracer_of(int32_t tid);
bool process_trace_is_stopped(int32_t tid);

bool process_trace_syscall_begins(uint64_t number, const uint64_t arguments[6]);
void process_trace_syscall_ended(void);
void process_trace_expect_child(int32_t event);
void process_trace_exec_done(void);
bool process_trace_takes_fault(int32_t signum, int32_t code, uint64_t address);

void process_trace_child_locked(struct process *parent, struct process *child);
bool process_trace_stops_locked(struct process *proc);
bool process_trace_signal_locked(struct process *proc, int32_t signum,
                                 const process_siginfo_t *info);
int32_t process_trace_delivered_signal_locked(struct process *proc, process_siginfo_t *info);
void process_trace_group_stop_locked(struct process *proc, int32_t signum);
void process_trace_leave_syscall_locked(struct process *proc);
bool process_trace_waits_locked(const struct process *proc);
void process_trace_forget_locked(struct process *proc);
void process_trace_tracer_ended_locked(int32_t pid);
void process_trace_tell_end_locked(struct process *proc);
int32_t process_trace_report_locked(struct process *proc, int32_t tracer, uint32_t what,
                                    process_wait_result_t *out);
