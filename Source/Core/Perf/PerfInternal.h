#pragma once

#include "Core/Memory/Vma.h"
#include "Core/Perf/PerfEvents.h"

#define PERF_RECORD_BYTES_MAX 65528u

typedef enum {
    PERF_STATE_ENDED,
    PERF_STATE_OFF,
    PERF_STATE_ON,
} perf_state_t;

typedef struct perf_ring {
    struct perf_ring *next;
    uint32_t  refs;
    int32_t   memory;
    uint8_t **pages;
    uint32_t  data_pages;
    uint32_t  owner;
    uint64_t  head;
    uint64_t  lost;
    uint64_t  woken_at;
    uint64_t  ready_until;
    uint32_t  watermark;
    uint32_t  samples_since_wake;
    bool      overwrites;
    bool      backward;
    bool      paused;
    bool      ready;
} perf_ring_t;

typedef struct perf_event {
    struct perf_event *next;
    struct perf_event *next_open;
    struct perf_event *children;
    struct perf_event *next_child;
    struct perf_event *root;
    struct perf_event *leader;
    perf_ring_t       *ring;
    struct ebpf_program *program;
    perf_attributes_t  attributes;
    uint64_t     id;
    int32_t      task;
    int32_t      cpu;
    perf_state_t state;
    bool         ticking;
    bool         counting;
    bool         limited;
    uint32_t     limit;
    uint64_t     since;
    uint64_t     count;
    uint64_t     enabled;
    uint64_t     running;
    uint64_t     past_count;
    uint64_t     past_enabled;
    uint64_t     past_running;
    uint64_t     sampled;
    uint64_t     sampled_at;
    uint64_t     lost;
} perf_event_t;

typedef struct {
    int32_t  task;
    uint32_t pid;
    uint32_t tid;
    uint32_t cpu;
    uint64_t now;
    bool     idle;
    const perf_registers_t *registers;
    const perf_registers_t *user_registers;
} perf_context_t;

typedef struct {
    uint64_t period;
    uint64_t address;
    const void *raw;
    uint32_t raw_bytes;
} perf_sample_t;

typedef struct {
    uint8_t *bytes;
    uint32_t used;
    uint32_t room;
} perf_record_t;

static inline bool perf_event_has(const perf_event_t *event, uint64_t flag)
{
    return (event->attributes.flags & flag) != 0u;
}

uint32_t perf_event_values(perf_event_t *event, bool with_children, uint64_t *words, uint32_t room);

void perf_ring_ready(perf_ring_t *ring);
bool perf_write_sample(perf_event_t *event, const perf_context_t *at, const perf_sample_t *sample);
void perf_write_read(perf_event_t *event, const perf_context_t *at);
void perf_write_task(perf_event_t *event, const perf_context_t *at, bool is_exit,
                     const uint32_t ids[4]);
void perf_write_name(perf_event_t *event, const perf_context_t *at, const char *name, bool by_exec);
void perf_write_switch(perf_event_t *event, const perf_context_t *at, bool leaving, bool preempted,
                       const uint32_t other[2]);

void perf_write_mapping(perf_event_t *event, const perf_context_t *at, const vma_view_t *view);
