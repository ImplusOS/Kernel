#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "Core/Perf/PerfAttributes.h"
#include "Core/Perf/PerfRegisters.h"

#define PERF_RATE_MAX        250u
#define PERF_STACK_DEPTH_MAX 127u
#define PERF_READ_WORDS_MAX  256u
#define PERF_MLOCK_KIB       516u

struct ebpf_program;

enum {
    PERF_CONTROL_ENABLE,
    PERF_CONTROL_DISABLE,
    PERF_CONTROL_REFRESH,
    PERF_CONTROL_RESET,
    PERF_CONTROL_PERIOD,
    PERF_CONTROL_PAUSE,
};

extern uint32_t g_perf_watchers;

static inline bool perf_events_watching(void)
{
    return __atomic_load_n(&g_perf_watchers, __ATOMIC_RELAXED) != 0u;
}

int32_t  perf_event_create(const perf_attributes_t *attributes, int32_t task, int32_t cpu,
                           uint64_t group, uint64_t output, uint64_t *id_out);
void     perf_event_close(uint64_t id);
int32_t  perf_event_read(uint64_t id, uint64_t *words, uint32_t room, uint32_t *used);
int32_t  perf_event_control(uint64_t id, uint32_t action, bool group, uint64_t value);
int32_t  perf_event_share_ring(uint64_t id, uint64_t other);
int32_t  perf_event_set_program(uint64_t id, struct ebpf_program *program);
int32_t  perf_event_write_raw(uint64_t id, const void *data, uint32_t size,
                              const perf_registers_t *registers, bool locked);
uint32_t perf_user_chain(const perf_registers_t *registers, uint64_t *frames, uint32_t room);
void     perf_task_ids(int32_t task, uint32_t *pid, uint32_t *tid);
int32_t  perf_event_map(uint64_t id, uint64_t bytes, bool writable, uint64_t allowed_pages,
                        void **mapped);
uint32_t perf_event_poll(uint64_t id);
void     perf_events_control_task(int32_t task, bool enable);

void     perf_events_note_tick(void);
void     perf_events_interrupted(const void *frame);
void     perf_events_task_leave(int32_t task, int32_t next, bool preempted);
void     perf_events_task_enter(int32_t task, int32_t previous);
uint64_t perf_events_disk_mark(void);
void     perf_events_fault(const perf_registers_t *registers, uint64_t address, uint64_t disk_mark);
void     perf_events_fork(int32_t parent, int32_t child, bool is_thread);
void     perf_events_exit(int32_t task);
void     perf_events_forget(int32_t task);
void     perf_events_exec(int32_t task);
void     perf_events_named(int32_t task, bool by_exec);
void     perf_events_mapped(int32_t task, uint64_t address);
void     perf_events_deliver(void);
