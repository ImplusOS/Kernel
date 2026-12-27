#include "Core/Perf/PerfInternal.h"

#include <string.h>

#include "Core/Process/ProcessTable.h"
#include "Core/Syscall/Syscall_Clock.h"
#include "Core/Usercopy/Usercopy.h"
#include "MMU/Paging.h"

#define RECORD_MMAP            1u
#define RECORD_LOST            2u
#define RECORD_COMM            3u
#define RECORD_EXIT            4u
#define RECORD_FORK            7u
#define RECORD_READ            8u
#define RECORD_SAMPLE          9u
#define RECORD_MMAP2           10u
#define RECORD_SWITCH          14u
#define RECORD_SWITCH_CPU_WIDE 15u

#define MISC_KERNEL            1u
#define MISC_USER              2u
#define MISC_MMAP_DATA         (1u << 13)
#define MISC_COMM_EXEC         (1u << 13)
#define MISC_SWITCH_OUT        (1u << 13)
#define MISC_SWITCH_PREEMPT    (1u << 14)

#define CONTEXT_KERNEL         ((uint64_t)-128)
#define CONTEXT_USER           ((uint64_t)-512)

#define REGISTERS_NONE         0u
#define REGISTERS_32           1u
#define REGISTERS_64           2u

#define DATA_SOURCE_UNKNOWN    ((UINT64_C(1) << 0) | (UINT64_C(1) << 5) | (UINT64_C(1) << 19) | \
                                (UINT64_C(1) << 24) | (UINT64_C(1) << 26) | (UINT64_C(0xF) << 33))

#define HEADER_BYTES           8u
#define TRAILER_BYTES_MAX      64u
#define SMALL_RECORD_BYTES     128u
#define CHAIN_MAX              (PERF_STACK_DEPTH_MAX + 2u)

#define PAGE_HEAD_AT           1024u
#define PAGE_TAIL_AT           1032u

static uint8_t g_bytes[PERF_RECORD_BYTES_MAX] __attribute__((aligned(8)));
static uint64_t g_chain[CHAIN_MAX];
static uint64_t g_values[PERF_READ_WORDS_MAX];

static void put(perf_record_t *record, const void *data, uint32_t size)
{
    if (size <= record->room - record->used) {
        memcpy(record->bytes + record->used, data, size);
        record->used += size;
    }
}

static void put_word(perf_record_t *record, uint64_t value)
{
    put(record, &value, sizeof(value));
}

static void put_pair(perf_record_t *record, uint32_t first, uint32_t second)
{
    const uint32_t both[2] = { first, second };
    put(record, both, sizeof(both));
}

static void put_text(perf_record_t *record, const char *text)
{
    static const uint8_t zeros[8];
    const uint32_t length = (uint32_t)strlen(text) + 1u;
    put(record, text, length);
    put(record, zeros, (8u - length % 8u) % 8u);
}

static perf_record_t start_in(uint8_t *bytes, uint32_t room, uint32_t type, uint32_t misc)
{
    perf_record_t record = { .bytes = bytes, .used = 0u, .room = room };
    const uint16_t tail[2] = { (uint16_t)misc, 0u };
    put(&record, &type, sizeof(type));
    put(&record, tail, sizeof(tail));
    return record;
}

static perf_record_t start(uint32_t type, uint32_t misc)
{
    return start_in(g_bytes, sizeof(g_bytes), type, misc);
}

static uint64_t root_id(const perf_event_t *event)
{
    return event->root != NULL ? event->root->id : event->id;
}

static uint64_t record_time(const perf_event_t *event, const perf_context_t *at)
{
    enum { CLOCK_REAL = 0, CLOCK_INTERNATIONAL = 11 };
    const bool wall = perf_event_has(event, PERF_ATTR_USE_CLOCKID) &&
                      (event->attributes.clock == CLOCK_REAL ||
                       event->attributes.clock == CLOCK_INTERNATIONAL);
    return wall ? (uint64_t)clock_realtime_ns() : at->now;
}

static void put_trailer(perf_record_t *record, const perf_event_t *event, const perf_context_t *at)
{
    const uint64_t wanted = event->attributes.sample_type;
    if (!perf_event_has(event, PERF_ATTR_SAMPLE_ID_ALL)) return;
    if ((wanted & PERF_SAMPLE_TID) != 0u) put_pair(record, at->pid, at->tid);
    if ((wanted & PERF_SAMPLE_TIME) != 0u) put_word(record, record_time(event, at));
    if ((wanted & PERF_SAMPLE_ID) != 0u) put_word(record, root_id(event));
    if ((wanted & PERF_SAMPLE_STREAM_ID) != 0u) put_word(record, event->id);
    if ((wanted & PERF_SAMPLE_CPU) != 0u) put_pair(record, at->cpu, 0u);
    if ((wanted & PERF_SAMPLE_IDENTIFIER) != 0u) put_word(record, root_id(event));
}

static void set_size(perf_record_t *record)
{
    const uint16_t size = (uint16_t)record->used;
    memcpy(record->bytes + 6u, &size, sizeof(size));
}

static uint64_t ring_bytes(const perf_ring_t *ring)
{
    return (uint64_t)ring->data_pages * PAGE_SIZE;
}

static void ring_copy(const perf_ring_t *ring, uint64_t at, const uint8_t *from, uint32_t size)
{
    while (size != 0u) {
        const uint64_t offset = at & (ring_bytes(ring) - 1u);
        const uint32_t inside = (uint32_t)(offset % PAGE_SIZE);
        const uint32_t room = (uint32_t)PAGE_SIZE - inside;
        const uint32_t part = size < room ? size : room;
        memcpy(ring->pages[1u + offset / PAGE_SIZE] + inside, from, part);
        from += part;
        at += part;
        size -= part;
    }
}

static void ring_append(perf_ring_t *ring, const perf_record_t *record)
{
    if (ring->backward) {
        ring->head -= record->used;
        ring_copy(ring, ring->head, record->bytes, record->used);
    } else {
        ring_copy(ring, ring->head, record->bytes, record->used);
        ring->head += record->used;
    }
}

static bool ring_has_room(const perf_ring_t *ring, uint64_t size)
{
    if (ring->overwrites) return size <= ring_bytes(ring);
    const uint64_t tail = __atomic_load_n((const uint64_t *)(const void *)(ring->pages[0] + PAGE_TAIL_AT),
                                          __ATOMIC_ACQUIRE);
    return ring->head - tail + size < ring_bytes(ring);
}

static bool finish(perf_record_t *record, perf_event_t *event, const perf_context_t *at)
{
    perf_ring_t *ring = event->root != NULL ? event->root->ring : event->ring;
    if (ring == NULL || ring->data_pages == 0u) return false;
    set_size(record);
    uint8_t small[SMALL_RECORD_BYTES];
    perf_record_t lost = start_in(small, sizeof(small), RECORD_LOST, 0u);
    if (ring->lost != 0u) {
        put_word(&lost, root_id(event));
        put_word(&lost, ring->lost);
        put_trailer(&lost, event, at);
        set_size(&lost);
    }
    const uint64_t needed = record->used + (ring->lost != 0u ? lost.used : 0u);
    if (ring->paused || !ring_has_room(ring, needed)) {
        ++ring->lost;
        ++event->lost;
        return false;
    }
    if (ring->lost != 0u) {
        ring_append(ring, &lost);
        ring->lost = 0u;
    }
    ring_append(ring, record);
    __atomic_store_n((uint64_t *)(void *)(ring->pages[0] + PAGE_HEAD_AT), ring->head,
                     __ATOMIC_RELEASE);
    const uint64_t written = ring->backward ? ring->woken_at - ring->head
                                            : ring->head - ring->woken_at;
    if (written > ring->watermark) {
        ring->woken_at = ring->head;
        perf_ring_ready(ring);
    }
    return true;
}

static uint32_t walk_user(const perf_registers_t *registers, bool narrow, uint64_t *out, uint32_t room)
{
    uint64_t frame = registers->fp;
    uint32_t used = 0u;
    if (room == 0u) return 0u;
    out[used++] = registers->ip;
    while (used < room && frame != 0u) {
        uint64_t next[2] = { 0u, 0u };
        uint32_t next_narrow[2];
        if (narrow) {
            if (!user_space_peek(next_narrow, frame, sizeof(next_narrow))) break;
            next[0] = next_narrow[0];
            next[1] = next_narrow[1];
        } else if ((frame & 7u) != 0u || !user_space_peek(next, frame, sizeof(next))) {
            break;
        }
        if (next[1] == 0u) break;
        out[used++] = next[1];
        if (next[0] <= frame) break;
        frame = next[0];
    }
    return used;
}

uint32_t perf_user_chain(const perf_registers_t *registers, uint64_t *frames, uint32_t room)
{
    const process_t *task = process_table_at(process_get_current_tid());
    return walk_user(registers, task != NULL && PROCESS_ABI_IS_COMPAT32(task->abi_mode), frames, room);
}

static uint32_t chain_of_user(const perf_registers_t *registers, bool narrow, uint32_t used,
                              uint32_t limit)
{
    if (used + 2u > limit + 1u) return used;
    g_chain[used++] = CONTEXT_USER;
    return used + walk_user(registers, narrow, g_chain + used, limit > used ? limit - used : 1u);
}

static void put_chain(perf_record_t *record, const perf_event_t *event, const perf_context_t *at,
                      bool narrow)
{
    const uint32_t asked = event->attributes.max_stack;
    const uint32_t depth = asked != 0u && asked < PERF_STACK_DEPTH_MAX ? asked : PERF_STACK_DEPTH_MAX;
    uint32_t used = 0u;
    if (!at->registers->user && !perf_event_has(event, PERF_ATTR_NO_KERNEL_CHAIN) &&
        !perf_event_has(event, PERF_ATTR_EXCLUDE_KERNEL)) {
        g_chain[used++] = CONTEXT_KERNEL;
        g_chain[used++] = at->registers->ip;
    }
    if (at->user_registers != NULL && !perf_event_has(event, PERF_ATTR_NO_USER_CHAIN) &&
        !perf_event_has(event, PERF_ATTR_EXCLUDE_USER)) {
        used = chain_of_user(at->user_registers, narrow, used, depth);
    }
    put_word(record, used);
    put(record, g_chain, used * (uint32_t)sizeof(uint64_t));
}

static void put_registers(perf_record_t *record, const perf_registers_t *registers, uint64_t mask,
                          bool narrow)
{
    put_word(record, registers == NULL ? REGISTERS_NONE : narrow ? REGISTERS_32 : REGISTERS_64);
    for (uint32_t i = 0u; registers != NULL && i < PERF_REGISTER_MAX; ++i) {
        if ((mask & (UINT64_C(1) << i)) != 0u) put_word(record, registers->values[i]);
    }
}

static void put_stack(perf_record_t *record, const perf_event_t *event,
                      const perf_registers_t *registers)
{
    const uint32_t reserved = 2u * (uint32_t)sizeof(uint64_t) + TRAILER_BYTES_MAX;
    const uint32_t left = record->room - record->used;
    uint32_t size = registers != NULL ? event->attributes.stack_user : 0u;
    if (size + reserved > left) size = left > reserved ? (left - reserved) & ~7u : 0u;
    put_word(record, size);
    if (size == 0u) return;
    uint32_t copied = 0u;
    uint8_t *to = record->bytes + record->used;
    while (copied < size) {
        const uint64_t from = registers->sp + copied;
        const uint32_t page = (uint32_t)(PAGE_SIZE - from % PAGE_SIZE);
        const uint32_t part = size - copied < page ? size - copied : page;
        if (!user_space_peek(to + copied, from, part)) break;
        copied += part;
    }
    memset(to + copied, 0, size - copied);
    record->used += size;
    put_word(record, copied & ~7u);
}

static void put_raw(perf_record_t *record, const perf_sample_t *sample)
{
    static const uint64_t zeros = 0u;
    const uint32_t size = ((sample->raw_bytes + 4u + 7u) & ~7u) - 4u;
    put(record, &size, sizeof(size));
    put(record, sample->raw, sample->raw_bytes);
    put(record, &zeros, size - sample->raw_bytes);
}

bool perf_write_sample(perf_event_t *event, const perf_context_t *at, const perf_sample_t *sample)
{
    const perf_attributes_t *how = &event->attributes;
    const uint64_t wanted = how->sample_type;
    const process_t *task = process_table_at(at->task);
    const bool narrow = task != NULL && PROCESS_ABI_IS_COMPAT32(task->abi_mode);
    perf_record_t record = start(RECORD_SAMPLE, at->registers->user ? MISC_USER : MISC_KERNEL);
    if ((wanted & PERF_SAMPLE_IDENTIFIER) != 0u) put_word(&record, root_id(event));
    if ((wanted & PERF_SAMPLE_IP) != 0u) put_word(&record, at->registers->ip);
    if ((wanted & PERF_SAMPLE_TID) != 0u) put_pair(&record, at->pid, at->tid);
    if ((wanted & PERF_SAMPLE_TIME) != 0u) put_word(&record, record_time(event, at));
    if ((wanted & PERF_SAMPLE_ADDR) != 0u) put_word(&record, sample->address);
    if ((wanted & PERF_SAMPLE_ID) != 0u) put_word(&record, root_id(event));
    if ((wanted & PERF_SAMPLE_STREAM_ID) != 0u) put_word(&record, event->id);
    if ((wanted & PERF_SAMPLE_CPU) != 0u) put_pair(&record, at->cpu, 0u);
    if ((wanted & PERF_SAMPLE_PERIOD) != 0u) put_word(&record, sample->period);
    if ((wanted & PERF_SAMPLE_READ) != 0u) {
        const uint32_t words = perf_event_values(event, false, g_values, PERF_READ_WORDS_MAX);
        put(&record, g_values, words * (uint32_t)sizeof(uint64_t));
    }
    if ((wanted & PERF_SAMPLE_CALLCHAIN) != 0u) put_chain(&record, event, at, narrow);
    if ((wanted & PERF_SAMPLE_RAW) != 0u) put_raw(&record, sample);
    if ((wanted & PERF_SAMPLE_REGS_USER) != 0u) {
        put_registers(&record, at->user_registers, how->registers_user, narrow);
    }
    if ((wanted & PERF_SAMPLE_STACK_USER) != 0u) put_stack(&record, event, at->user_registers);
    if ((wanted & (PERF_SAMPLE_WEIGHT | PERF_SAMPLE_WEIGHT_STRUCT)) != 0u) put_word(&record, 0u);
    if ((wanted & PERF_SAMPLE_DATA_SRC) != 0u) put_word(&record, DATA_SOURCE_UNKNOWN);
    if ((wanted & PERF_SAMPLE_TRANSACTION) != 0u) put_word(&record, 0u);
    if ((wanted & PERF_SAMPLE_REGS_INTR) != 0u) {
        put_registers(&record, at->registers->user ? at->registers : NULL,
                      how->registers_interrupted, narrow);
    }
    if ((wanted & PERF_SAMPLE_PHYS_ADDR) != 0u) put_word(&record, 0u);
    if ((wanted & PERF_SAMPLE_CGROUP) != 0u) put_word(&record, 1u);
    if ((wanted & PERF_SAMPLE_DATA_PAGE_SIZE) != 0u) {
        put_word(&record, sample->address != 0u ? PAGE_SIZE : 0u);
    }
    if ((wanted & PERF_SAMPLE_CODE_PAGE_SIZE) != 0u) put_word(&record, PAGE_SIZE);
    if (!finish(&record, event, at)) return false;
    if (perf_event_has(event, PERF_ATTR_WATERMARK) || how->wakeup == 0u) return true;
    perf_ring_t *ring = event->root != NULL ? event->root->ring : event->ring;
    if (++ring->samples_since_wake >= how->wakeup) {
        ring->samples_since_wake = 0u;
        perf_ring_ready(ring);
    }
    return true;
}

void perf_write_read(perf_event_t *event, const perf_context_t *at)
{
    perf_record_t record = start(RECORD_READ, 0u);
    const uint32_t words = perf_event_values(event, false, g_values, PERF_READ_WORDS_MAX);
    put_pair(&record, at->pid, at->tid);
    put(&record, g_values, words * (uint32_t)sizeof(uint64_t));
    put_trailer(&record, event, at);
    (void)finish(&record, event, at);
}

void perf_write_task(perf_event_t *event, const perf_context_t *at, bool is_exit,
                     const uint32_t ids[4])
{
    perf_record_t record = start(is_exit ? RECORD_EXIT : RECORD_FORK, 0u);
    put_pair(&record, ids[0], ids[1]);
    put_pair(&record, ids[2], ids[3]);
    put_word(&record, record_time(event, at));
    put_trailer(&record, event, at);
    (void)finish(&record, event, at);
}

void perf_write_name(perf_event_t *event, const perf_context_t *at, const char *name, bool by_exec)
{
    perf_record_t record = start(RECORD_COMM, by_exec ? MISC_COMM_EXEC : 0u);
    put_pair(&record, at->pid, at->tid);
    put_text(&record, name);
    put_trailer(&record, event, at);
    (void)finish(&record, event, at);
}

void perf_write_switch(perf_event_t *event, const perf_context_t *at, bool leaving, bool preempted,
                       const uint32_t other[2])
{
    const uint32_t misc = (leaving ? MISC_SWITCH_OUT : 0u) | (preempted ? MISC_SWITCH_PREEMPT : 0u);
    perf_record_t record = start(event->task < 0 ? RECORD_SWITCH_CPU_WIDE : RECORD_SWITCH, misc);
    if (event->task < 0) put_pair(&record, other[0], other[1]);
    put_trailer(&record, event, at);
    (void)finish(&record, event, at);
}

void perf_write_mapping(perf_event_t *event, const perf_context_t *at, const vma_view_t *view)
{
    const bool detailed = perf_event_has(event, PERF_ATTR_MMAP2);
    const uint32_t misc = MISC_USER | ((view->flags & VMA_EXEC) != 0u ? 0u : MISC_MMAP_DATA);
    perf_record_t record = start(detailed ? RECORD_MMAP2 : RECORD_MMAP, misc);
    put_pair(&record, at->pid, at->tid);
    put_word(&record, view->start);
    put_word(&record, view->end - view->start);
    put_word(&record, view->offset);
    if (detailed) {
        const uint32_t minor = (view->device & 0xFFu) | ((view->device >> 12) & 0xFFF00u);
        put_pair(&record, (view->device >> 8) & 0xFFFu, minor);
        put_word(&record, view->inode);
        put_word(&record, 0u);
        put_pair(&record, view->flags & VMA_PROT, (view->flags & VMA_SHARED) != 0u ? 1u : 2u);
    }
    put_text(&record, view->path[0] != '\0' ? view->path : "//anon");
    put_trailer(&record, event, at);
    (void)finish(&record, event, at);
}
