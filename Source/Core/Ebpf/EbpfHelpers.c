#include "Core/Ebpf/EbpfProgram.h"

#include <stdio.h>
#include <string.h>

#include "Core/Perf/PerfEvents.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessTable.h"
#include "Core/Random/Random.h"
#include "Core/Timer/Timer.h"
#include "Core/Usercopy/Usercopy.h"
#include "Core/VFS/CgroupFS.h"
#include "Core/Process/Cgroup.h"
#include "Debug/Serial/Serial.h"

#define THIS_CPU           0xFFFFFFFFull
#define NS_PER_TICK        4000000ull
#define LOOPS_MAX          (1u << 23)
#define TEXT_MAX           512u
#define VALUES_MAX         12u
#define PRINTS_MAX         1000u
#define LOCK_SPINS         (1u << 24)
#define STACK_DEPTH        PERF_STACK_DEPTH_MAX
#define FROM_USER_STACK    (1ull << 8)
#define COMPARE_HASH_ONLY  (1ull << 9)
#define REUSE_STACK        (1ull << 10)
#define SKIP_FRAMES        0xFFull
#define STACK_FLAGS        (SKIP_FRAMES | FROM_USER_STACK | COMPARE_HASH_ONLY | REUSE_STACK)

enum {
    MAP_LOOKUP = 1, MAP_UPDATE = 2, MAP_DELETE = 3, PROBE_READ = 4, CLOCK = 5, PRINT = 6,
    RANDOM = 7, PROCESSOR = 8, TAIL_CALL = 12, CURRENT_IDS = 14, CURRENT_USER = 15,
    CURRENT_NAME = 16, PERF_OUTPUT = 25, PACKET_LOAD = 26, STACK_ID = 27,
    PROBE_TEXT = 45, SOCKET_COOKIE = 46, STACK_COPY = 67, CURRENT_CGROUP = 80, MAP_PUSH = 87,
    MAP_POP = 88, MAP_PEEK = 89, LOCK = 93, UNLOCK = 94, TEXT_TO_LONG = 105,
    TEXT_TO_UNSIGNED = 106, PROBE_USER = 112, PROBE_KERNEL = 113, PROBE_USER_TEXT = 114,
    PROBE_KERNEL_TEXT = 115, TICKS = 118, CLOCK_BOOT = 125, RING_OUTPUT = 130, RING_RESERVE = 131,
    RING_SUBMIT = 132, RING_DISCARD = 133, RING_QUERY = 134, CLOCK_COARSE = 160, FOR_EACH = 164,
    TEXT_FORMAT = 165, LOOP = 181, TEXT_COMPARE = 182, MAP_LOOKUP_CPU = 195, CLOCK_TAI = 208,
};

bool ebpf_helper_exists(uint32_t type, uint32_t helper)
{
    const bool is_trace = type == EBPF_PROGRAM_PERF_EVENT;
    const bool is_socket = type == EBPF_PROGRAM_SOCKET_FILTER;
    switch (helper) {
    case PROBE_READ: case PROBE_TEXT: case PROBE_USER: case PROBE_KERNEL: case PROBE_USER_TEXT:
    case PROBE_KERNEL_TEXT: case STACK_ID: case STACK_COPY:
        return is_trace;
    case PACKET_LOAD:
        return is_socket;
    case SOCKET_COOKIE:
        return is_socket || type == EBPF_PROGRAM_CGROUP_SOCKET || type == EBPF_PROGRAM_CGROUP_ADDRESS;
    case CURRENT_IDS: case CURRENT_USER: case CURRENT_NAME: case CURRENT_CGROUP:
        return !is_socket;
    case LOCK: case UNLOCK:
        return !is_trace && !is_socket;
    case MAP_LOOKUP: case MAP_UPDATE: case MAP_DELETE: case CLOCK: case PRINT: case RANDOM:
    case PROCESSOR: case TAIL_CALL: case PERF_OUTPUT: case MAP_PUSH:
    case MAP_POP: case MAP_PEEK: case TEXT_TO_LONG: case TEXT_TO_UNSIGNED: case TICKS:
    case CLOCK_BOOT: case RING_OUTPUT: case RING_RESERVE: case RING_SUBMIT: case RING_DISCARD:
    case RING_QUERY: case CLOCK_COARSE: case FOR_EACH: case TEXT_FORMAT: case LOOP:
    case TEXT_COMPARE: case MAP_LOOKUP_CPU: case CLOCK_TAI:
        return true;
    default:
        return false;
    }
}

static uint64_t answer(int64_t value)
{
    return (uint64_t)value;
}

static ebpf_map_t *map_at(ebpf_run_t *run, uint64_t address)
{
    const uint64_t slot = (address >> EBPF_ADDRESS_SLOT) & UINT16_MAX;
    if (address >> EBPF_ADDRESS_TAG != EBPF_TAG_MAP || slot >= run->program->map_count) {
        ebpf_fail(run, "invalid map pointer");
        return NULL;
    }
    return run->program->maps[slot];
}

static uint64_t slot_bits(uint64_t map_address)
{
    return map_address & (0xFFFFull << EBPF_ADDRESS_SLOT);
}

static uint64_t value_address(const ebpf_map_t *map, uint64_t map_address, const uint8_t *value)
{
    if (value == NULL) return 0u;
    return ((uint64_t)EBPF_TAG_VALUE << EBPF_ADDRESS_TAG) | slot_bits(map_address) |
           (uint64_t)(value - map->values);
}

static bool holds_data(const ebpf_map_t *map)
{
    return map->shape.key_size != 0u && map->shape.type != EBPF_MAP_PROGRAMS &&
           map->shape.type != EBPF_MAP_PERF_EVENTS;
}

static uint64_t map_lookup(ebpf_run_t *run, const uint64_t a[5], uint64_t cpu)
{
    ebpf_map_t *map = map_at(run, a[0]);
    if (map == NULL || !holds_data(map)) return 0u;
    const uint8_t *key = ebpf_reach(run, a[1], map->shape.key_size, false);
    if (key == NULL || cpu >= (map->copies > 1u ? map->copies : UINT32_MAX)) return 0u;
    return value_address(map, a[0], ebpf_map_find(map, key, (uint32_t)cpu));
}

static uint64_t map_update(ebpf_run_t *run, const uint64_t a[5])
{
    ebpf_map_t *map = map_at(run, a[0]);
    if (map == NULL || !holds_data(map) || map->shape.type == EBPF_MAP_STACKS ||
        (map->shape.flags & EBPF_MAP_READ_ONLY) != 0u) {
        return answer(EBPF_ERROR_INVALID);
    }
    const uint8_t *key = ebpf_reach(run, a[1], map->shape.key_size, false);
    const uint8_t *value = ebpf_reach(run, a[2], map->shape.value_size, false);
    if (key == NULL || value == NULL) return 0u;
    return answer(ebpf_map_update(map, key, value, a[3], run->cpu, false));
}

static uint64_t map_delete(ebpf_run_t *run, const uint64_t a[5])
{
    ebpf_map_t *map = map_at(run, a[0]);
    if (map == NULL || map->keys == NULL || (map->shape.flags & EBPF_MAP_READ_ONLY) != 0u) {
        return answer(EBPF_ERROR_INVALID);
    }
    const uint8_t *key = ebpf_reach(run, a[1], map->shape.key_size, false);
    return key == NULL ? 0u : answer(ebpf_map_delete(map, key));
}

static uint64_t map_queue(ebpf_run_t *run, uint32_t helper, const uint64_t a[5])
{
    ebpf_map_t *map = map_at(run, a[0]);
    if (map == NULL) return 0u;
    uint8_t *value = ebpf_reach(run, a[1], map->shape.value_size, helper != MAP_PUSH);
    if (value == NULL) return 0u;
    return answer(helper == MAP_PUSH ? ebpf_map_push(map, value, a[2])
                                     : ebpf_map_pop(map, value, helper == MAP_PEEK));
}

static uint64_t for_each(ebpf_run_t *run, const uint64_t a[5], uint32_t depth)
{
    ebpf_map_t *map = map_at(run, a[0]);
    if (map == NULL || !holds_data(map) || a[3] != 0u) return answer(EBPF_ERROR_INVALID);
    const uint64_t key_tag = ((uint64_t)EBPF_TAG_KEY << EBPF_ADDRESS_TAG) | slot_bits(a[0]);
    uint64_t visited = 0u;
    for (uint32_t i = 0u; i < map->shape.entries && !run->failed; ++i) {
        const uint8_t *key = NULL;
        const uint8_t *value = ebpf_map_entry(map, i, run->cpu, &key);
        if (value == NULL) continue;
        run->indexes[depth] = i;
        const uint64_t key_at = key != NULL ? (uint64_t)(key - map->keys)
                                            : (uint64_t)depth * sizeof(uint32_t);
        const uint64_t arguments[5] = { a[0], key_tag | key_at, value_address(map, a[0], value), a[2], 0u };
        ++visited;
        if (ebpf_call_back(run, a[1], arguments, depth) != 0u) break;
    }
    return visited;
}

static uint64_t loop(ebpf_run_t *run, const uint64_t a[5], uint32_t depth)
{
    const uint32_t wanted = (uint32_t)a[0];
    if (a[3] != 0u) return answer(EBPF_ERROR_INVALID);
    if (wanted > LOOPS_MAX) return answer(EBPF_ERROR_TOO_BIG);
    for (uint32_t i = 0u; i < wanted && !run->failed; ++i) {
        const uint64_t arguments[5] = { i, a[2], 0u, 0u, 0u };
        if (ebpf_call_back(run, a[1], arguments, depth) != 0u) return i + 1u;
    }
    return wanted;
}

static uint64_t tail_call(ebpf_run_t *run, const uint64_t a[5])
{
    ebpf_map_t *map = map_at(run, a[1]);
    if (map == NULL || map->shape.type != EBPF_MAP_PROGRAMS || a[0] != EBPF_ADDRESS_CONTEXT) {
        ebpf_fail(run, "invalid tail call");
        return 0u;
    }
    if (run->tail_calls == EBPF_TAIL_CALLS_MAX || (uint32_t)a[2] >= map->shape.entries) {
        return answer(EBPF_ERROR_NOT_FOUND);
    }
    ebpf_program_t *next = (ebpf_program_t *)(uintptr_t)ebpf_map_reference(map, (uint32_t)a[2]);
    if (next == NULL) return answer(EBPF_ERROR_NOT_FOUND);
    run->tails[run->tail_calls++] = next;
    run->tail = next;
    return 0u;
}

static int64_t probe(uint8_t *to, uint32_t size, uint64_t from, const ebpf_run_t *run, bool kernel)
{
    if (size == 0u) return 0;
    if (kernel) {
        const uint8_t *found = ebpf_look(run, from, size, false);
        if (found != NULL) {
            memmove(to, found, size);
            return 0;
        }
    } else if (user_space_peek(to, from, size)) {
        return 0;
    }
    memset(to, 0, size);
    return EBPF_ERROR_FAULT;
}

static uint64_t probe_memory(ebpf_run_t *run, const uint64_t a[5], bool kernel)
{
    uint8_t *to = ebpf_reach(run, a[0], (uint32_t)a[1], true);
    return to == NULL ? 0u : answer(probe(to, (uint32_t)a[1], a[2], run, kernel));
}

static uint64_t probe_text(ebpf_run_t *run, const uint64_t a[5], bool kernel)
{
    const uint32_t room = (uint32_t)a[1];
    uint8_t *to = ebpf_reach(run, a[0], room, true);
    if (to == NULL || room == 0u) return 0u;
    for (uint32_t i = 0u; i < room; ++i) {
        const int64_t rc = probe(to + i, 1u, a[2] + i, run, kernel);
        if (rc != 0) {
            to[0] = 0u;
            return answer(rc);
        }
        if (to[i] == 0u) return i + 1u;
    }
    to[room - 1u] = 0u;
    return room;
}

typedef struct {
    char    *text;
    uint32_t room;
    uint32_t used;
} text_out_t;

static void put_character(text_out_t *out, char character)
{
    if (out->used + 1u < out->room) out->text[out->used] = character;
    ++out->used;
}

static void put_words(ebpf_run_t *run, text_out_t *out, uint64_t address, char kind)
{
    for (uint32_t i = 0u; i < TEXT_MAX; ++i) {
        char character = '\0';
        const uint8_t *here = kind == 'u' ? NULL : ebpf_look(run, address + i, 1u, false);
        if (here != NULL) {
            character = (char)*here;
        } else if (kind != 'u' || !user_space_peek(&character, address + i, 1u)) {
            break;
        }
        if (character == '\0') return;
        put_character(out, character);
    }
}

static bool put_number(text_out_t *out, const char *start, uint32_t size, uint64_t value)
{
    char pattern[16];
    char digits[40];
    uint32_t used = 0u;
    uint32_t longs = 0u;
    if (size > 10u) return false;
    for (uint32_t i = 0u; i + 1u < size; ++i) {
        if (start[i] == 'l') ++longs;
        else pattern[used++] = start[i];
    }
    const char kind = start[size - 1u];
    if (longs == 0u && kind != 'p') {
        value = kind == 'd' || kind == 'i' ? (uint64_t)(int64_t)(int32_t)value : (uint32_t)value;
    }
    pattern[used++] = 'l';
    pattern[used++] = 'l';
    pattern[used++] = kind == 'p' ? 'x' : kind;
    pattern[used] = '\0';
    if (kind == 'p') {
        put_character(out, '0');
        put_character(out, 'x');
    }
    const int written = snprintf(digits, sizeof(digits), pattern, (unsigned long long)value);
    for (int i = 0; i < written && i < (int)sizeof(digits) - 1; ++i) put_character(out, digits[i]);
    return true;
}

static int64_t format_text(ebpf_run_t *run, text_out_t *out, const char *format, uint32_t format_size,
                           const uint64_t *values, uint32_t count)
{
    uint32_t taken = 0u;
    for (uint32_t i = 0u; i < format_size && format[i] != '\0'; ++i) {
        if (format[i] != '%') {
            put_character(out, format[i]);
            continue;
        }
        if (i + 1u < format_size && format[i + 1u] == '%') {
            put_character(out, '%');
            ++i;
            continue;
        }
        uint32_t end = i + 1u;
        while (end < format_size && ((format[end] >= '0' && format[end] <= '9') ||
                                     format[end] == '-' || format[end] == '#' || format[end] == 'l')) {
            ++end;
        }
        if (end >= format_size || taken == count) return EBPF_ERROR_INVALID;
        const uint64_t value = values[taken++];
        switch (format[end]) {
        case 's':
            put_words(run, out, value, 'k');
            break;
        case 'c':
            put_character(out, (char)value);
            break;
        case 'd': case 'i': case 'u': case 'x': case 'X': case 'p':
            if (!put_number(out, format + i, end + 1u - i, value)) return EBPF_ERROR_INVALID;
            if (format[end] == 'p' && end + 1u < format_size && format[end + 1u] == 'K') ++end;
            break;
        default:
            return EBPF_ERROR_INVALID;
        }
        i = end;
    }
    if (taken != count) return EBPF_ERROR_INVALID;
    if (out->room != 0u) out->text[out->used < out->room ? out->used : out->room - 1u] = '\0';
    return (int64_t)out->used + 1;
}

static uint64_t format_to_memory(ebpf_run_t *run, const uint64_t a[5])
{
    const uint32_t bytes = (uint32_t)a[4];
    uint64_t values[VALUES_MAX];
    if (bytes % sizeof(uint64_t) != 0u || bytes > sizeof(values)) return answer(EBPF_ERROR_INVALID);
    uint8_t *to = a[1] == 0u ? NULL : ebpf_reach(run, a[0], (uint32_t)a[1], true);
    const uint8_t *from = bytes == 0u ? NULL : ebpf_reach(run, a[3], bytes, false);
    char format[TEXT_MAX];
    uint32_t used = 0u;
    while (used < sizeof(format) && !run->failed) {
        const uint8_t *here = ebpf_reach(run, a[2] + used, 1u, false);
        if (here == NULL) return 0u;
        format[used++] = (char)*here;
        if (*here == 0u) break;
    }
    if (run->failed || format[used - 1u] != '\0') return answer(EBPF_ERROR_INVALID);
    if (from != NULL) memcpy(values, from, bytes);
    text_out_t out = { .text = (char *)to, .room = to != NULL ? (uint32_t)a[1] : 0u };
    return answer(format_text(run, &out, format, used, values, bytes / (uint32_t)sizeof(uint64_t)));
}

static uint64_t print(ebpf_run_t *run, const uint64_t a[5])
{
    static uint32_t prints;
    const uint32_t size = (uint32_t)a[1];
    if (size == 0u || size > TEXT_MAX) return answer(EBPF_ERROR_INVALID);
    const char *format = (const char *)ebpf_reach(run, a[0], size, false);
    if (format == NULL) return 0u;
    uint32_t wanted = 0u;
    for (uint32_t i = 0u; i + 1u < size && format[i] != '\0'; ++i) {
        if (format[i] != '%') continue;
        if (format[i + 1u] != '%') ++wanted;
        ++i;
    }
    char line[TEXT_MAX];
    text_out_t out = { .text = line, .room = sizeof(line) - 1u };
    if (wanted > 3u) return answer(EBPF_ERROR_INVALID);
    const int64_t written = format_text(run, &out, format, size, &a[2], wanted);
    if (written > 0 && __atomic_fetch_add(&prints, 1u, __ATOMIC_RELAXED) < PRINTS_MAX) {
        serial_write_string("[bpf] ");
        serial_write_string(line);
        if (out.used == 0u || out.used >= out.room || line[out.used - 1u] != '\n') serial_write_string("\n");
    }
    return answer(written);
}

static uint64_t text_to_number(ebpf_run_t *run, const uint64_t a[5], bool is_signed)
{
    const uint32_t size = (uint32_t)a[1];
    const char *text = (const char *)ebpf_reach(run, a[0], size, false);
    uint8_t *to = ebpf_reach(run, a[3], sizeof(uint64_t), true);
    uint64_t base = a[2];
    if (text == NULL || to == NULL) return 0u;
    if (base != 0u && base != 8u && base != 10u && base != 16u) return answer(EBPF_ERROR_INVALID);
    uint32_t at = 0u;
    while (at < size && (text[at] == ' ' || (text[at] >= '\t' && text[at] <= '\r'))) ++at;
    const bool negative = is_signed && at < size && text[at] == '-';
    if (negative) ++at;
    if (at + 1u < size && text[at] == '0' && (text[at + 1u] | 0x20) == 'x' && (base == 0u || base == 16u)) {
        base = 16u;
        at += 2u;
    } else if (base == 0u) {
        base = at < size && text[at] == '0' ? 8u : 10u;
    }
    const uint32_t first = at;
    uint64_t value = 0u;
    for (; at < size; ++at) {
        const char lower = (char)(text[at] | 0x20);
        const uint64_t digit = text[at] >= '0' && text[at] <= '9' ? (uint64_t)(text[at] - '0')
                               : lower >= 'a' && lower <= 'f' ? (uint64_t)(lower - 'a') + 10u : 16u;
        if (digit >= base) break;
        if (value > (UINT64_MAX - digit) / base) return answer(EBPF_ERROR_RANGE);
        value = value * base + digit;
    }
    if (at == first) return answer(EBPF_ERROR_INVALID);
    if (is_signed && value > (uint64_t)INT64_MAX + (negative ? 1u : 0u)) return answer(EBPF_ERROR_RANGE);
    if (negative) value = 0u - value;
    memcpy(to, &value, sizeof(value));
    return at;
}

static uint64_t compare_text(ebpf_run_t *run, const uint64_t a[5])
{
    const uint32_t size = (uint32_t)a[1];
    const uint8_t *left = ebpf_reach(run, a[0], size, false);
    if (left == NULL) return 0u;
    for (uint32_t i = 0u; i < size; ++i) {
        const uint8_t *right = ebpf_reach(run, a[2] + i, 1u, false);
        if (right == NULL) return 0u;
        if (left[i] != *right) return answer((int64_t)left[i] - (int64_t)*right);
        if (left[i] == 0u) return 0u;
    }
    return 0u;
}

static uint64_t ring_reserve(ebpf_run_t *run, const uint64_t a[5])
{
    ebpf_map_t *map = map_at(run, a[0]);
    if (map == NULL || a[2] != 0u) return 0u;
    for (uint32_t i = 0u; i < EBPF_RECORDS_MAX; ++i) {
        if (run->records[i].memory != NULL) continue;
        if (!ebpf_ring_reserve(map, a[1], &run->records[i])) return 0u;
        return ((uint64_t)EBPF_TAG_RECORD << EBPF_ADDRESS_TAG) | ((uint64_t)i << EBPF_ADDRESS_SLOT);
    }
    return 0u;
}

static uint64_t ring_finish(ebpf_run_t *run, const uint64_t a[5], bool discard)
{
    const uint64_t index = (a[0] >> EBPF_ADDRESS_SLOT) & UINT16_MAX;
    const uint64_t first = ((uint64_t)EBPF_TAG_RECORD << EBPF_ADDRESS_TAG) | (index << EBPF_ADDRESS_SLOT);
    if (a[0] != first || index >= EBPF_RECORDS_MAX || run->records[index].memory == NULL) {
        ebpf_fail(run, "invalid ring buffer record");
        return 0u;
    }
    ebpf_ring_commit(&run->records[index], discard, a[1]);
    run->records[index].memory = NULL;
    return 0u;
}

static uint64_t ring_output(ebpf_run_t *run, const uint64_t a[5])
{
    ebpf_map_t *map = map_at(run, a[0]);
    const uint8_t *from = ebpf_reach(run, a[1], a[2], false);
    ebpf_reserved_t record;
    if (map == NULL || from == NULL) return 0u;
    if ((a[3] & ~3ull) != 0u) return answer(EBPF_ERROR_INVALID);
    if (!ebpf_ring_reserve(map, a[2], &record)) return answer(EBPF_ERROR_AGAIN);
    memcpy(record.memory, from, record.size);
    ebpf_ring_commit(&record, false, a[3]);
    return 0u;
}

static uint64_t ring_query(ebpf_run_t *run, const uint64_t a[5])
{
    ebpf_map_t *map = map_at(run, a[0]);
    return map == NULL || map->shape.type != EBPF_MAP_RING ? 0u : ebpf_ring_query(map, a[1]);
}

static uint64_t perf_output(ebpf_run_t *run, const uint64_t a[5])
{
    ebpf_map_t *map = map_at(run, a[1]);
    const uint32_t size = (uint32_t)a[4];
    const uint8_t *data = ebpf_reach(run, a[3], size, false);
    if (map == NULL || data == NULL) return 0u;
    if (map->shape.type != EBPF_MAP_PERF_EVENTS || (a[2] & ~THIS_CPU) != 0u) {
        return answer(EBPF_ERROR_INVALID);
    }
    const uint64_t index = a[2] == THIS_CPU ? run->cpu : a[2];
    if (index >= map->shape.entries) return answer(EBPF_ERROR_TOO_BIG);
    const uint64_t event = ebpf_map_reference(map, (uint32_t)index);
    return event == 0u ? answer(EBPF_ERROR_NOT_FOUND)
                       : answer(perf_event_write_raw(event, data, size, run->input->user_registers,
                                                     run->input->under_perf_lock));
}

static int64_t user_stack(const ebpf_run_t *run, uint64_t flags, uint64_t *frames, uint32_t room)
{
    uint64_t chain[STACK_DEPTH];
    const uint32_t skipped = (uint32_t)(flags & SKIP_FRAMES);
    if ((flags & FROM_USER_STACK) == 0u || run->input->user_registers == NULL) return EBPF_ERROR_FAULT;
    const uint32_t depth = perf_user_chain(run->input->user_registers, chain, STACK_DEPTH);
    if (depth <= skipped) return EBPF_ERROR_FAULT;
    const uint32_t kept = depth - skipped < room ? depth - skipped : room;
    memcpy(frames, chain + skipped, kept * sizeof(uint64_t));
    return kept;
}

static uint64_t stack_id(ebpf_run_t *run, const uint64_t a[5])
{
    ebpf_map_t *map = map_at(run, a[1]);
    uint64_t frames[STACK_DEPTH] = { 0u };
    if (map == NULL || map->shape.type != EBPF_MAP_STACKS || (a[2] & ~STACK_FLAGS) != 0u) {
        return answer(EBPF_ERROR_INVALID);
    }
    const uint32_t words = map->shape.value_size / (uint32_t)sizeof(uint64_t);
    const uint32_t room = words < STACK_DEPTH ? words : STACK_DEPTH;
    const int64_t depth = user_stack(run, a[2], frames, room);
    if (depth < 0) return answer(depth);
    uint32_t hash = 0x811C9DC5u;
    for (int64_t i = 0; i < depth; ++i) {
        hash = (hash ^ (uint32_t)frames[i] ^ (uint32_t)(frames[i] >> 32)) * 0x01000193u;
    }
    const uint32_t id = (hash ^ hash >> 15) % map->shape.entries;
    uint8_t *stored = ebpf_map_find(map, &id, 0u);
    const uint32_t bytes = room * (uint32_t)sizeof(uint64_t);
    if (memcmp(stored, frames, bytes) == 0) return id;
    uint64_t first;
    memcpy(&first, stored, sizeof(first));
    if (first != 0u && (a[2] & REUSE_STACK) == 0u) return answer(EBPF_ERROR_EXISTS);
    memcpy(stored, frames, bytes);
    return id;
}

static uint64_t stack_copy(ebpf_run_t *run, const uint64_t a[5])
{
    const uint32_t size = (uint32_t)a[2];
    uint8_t *to = ebpf_reach(run, a[1], size, true);
    if (to == NULL) return 0u;
    uint64_t frames[STACK_DEPTH] = { 0u };
    if ((a[3] & ~(SKIP_FRAMES | FROM_USER_STACK)) != 0u || size % sizeof(uint64_t) != 0u) {
        return answer(EBPF_ERROR_INVALID);
    }
    const uint32_t words = size / (uint32_t)sizeof(uint64_t);
    const int64_t depth = user_stack(run, a[3], frames, words < STACK_DEPTH ? words : STACK_DEPTH);
    memset(to, 0, size);
    if (depth < 0) return answer(depth);
    memcpy(to, frames, (uint64_t)depth * sizeof(uint64_t));
    return (uint64_t)depth * sizeof(uint64_t);
}

static uint64_t load_packet(ebpf_run_t *run, const uint64_t a[5])
{
    const ebpf_input_t *input = run->input;
    const uint32_t offset = (uint32_t)a[1];
    const uint32_t size = (uint32_t)a[3];
    uint8_t *to = ebpf_reach(run, a[2], size, true);
    if (to == NULL) return 0u;
    if (offset > input->packet_size || size > input->packet_size - offset) {
        memset(to, 0, size);
        return answer(EBPF_ERROR_FAULT);
    }
    memcpy(to, input->packet + offset, size);
    return 0u;
}

static uint64_t lock_word(ebpf_run_t *run, const uint64_t a[5], bool take)
{
    uint32_t *word = (uint32_t *)(void *)ebpf_reach(run, a[0], sizeof(uint32_t), true);
    if (word == NULL) return 0u;
    if (((uintptr_t)word & 3u) != 0u || (take ? run->held != NULL : run->held != word)) {
        ebpf_fail(run, "wrong use of a lock");
        return 0u;
    }
    if (!take) {
        run->held = NULL;
        __atomic_store_n(word, 0u, __ATOMIC_RELEASE);
        return 0u;
    }
    for (uint32_t i = 0u; i < LOCK_SPINS; ++i) {
        if (__atomic_exchange_n(word, 1u, __ATOMIC_ACQUIRE) == 0u) {
            run->held = word;
            return 0u;
        }
    }
    ebpf_fail(run, "a lock was never released");
    return 0u;
}

static uint64_t current_ids(void)
{
    uint32_t pid = 0u;
    uint32_t tid = 0u;
    perf_task_ids(process_get_current_tid(), &pid, &tid);
    return (uint64_t)pid << 32 | tid;
}

static uint64_t current_user(void)
{
    const process_t *task = process_table_at(process_get_current_tid());
    return task == NULL ? 0u : (uint64_t)task->rgid << 32 | task->ruid;
}

static uint64_t current_name(ebpf_run_t *run, const uint64_t a[5])
{
    const uint32_t size = (uint32_t)a[1];
    uint8_t *to = ebpf_reach(run, a[0], size, true);
    if (to == NULL || size == 0u) return 0u;
    const char *name = process_get_current_name_str();
    memset(to, 0, size);
    for (uint32_t i = 0u; name != NULL && name[i] != '\0' && i + 1u < size && i + 1u < EBPF_NAME_BYTES; ++i) {
        to[i] = (uint8_t)name[i];
    }
    return 0u;
}

static uint64_t random_number(void)
{
    uint32_t value = 0u;
    kernel_random_bytes((uint8_t *)&value, sizeof(value));
    return value;
}

uint64_t ebpf_call_helper(ebpf_run_t *run, uint32_t helper, const uint64_t a[5], uint32_t depth)
{
    switch (helper) {
    case MAP_LOOKUP:          return map_lookup(run, a, run->cpu);
    case MAP_LOOKUP_CPU:      return map_lookup(run, a, (uint32_t)a[2]);
    case MAP_UPDATE:          return map_update(run, a);
    case MAP_DELETE:          return map_delete(run, a);
    case MAP_PUSH:
    case MAP_POP:
    case MAP_PEEK:            return map_queue(run, helper, a);
    case FOR_EACH:            return for_each(run, a, depth);
    case LOOP:                return loop(run, a, depth);
    case TAIL_CALL:           return tail_call(run, a);
    case PROBE_READ:
    case PROBE_USER:          return probe_memory(run, a, false);
    case PROBE_KERNEL:        return probe_memory(run, a, true);
    case PROBE_TEXT:
    case PROBE_USER_TEXT:     return probe_text(run, a, false);
    case PROBE_KERNEL_TEXT:   return probe_text(run, a, true);
    case CLOCK:
    case CLOCK_BOOT:
    case CLOCK_COARSE:
    case CLOCK_TAI:           return timer_monotonic_ns();
    case TICKS:               return timer_monotonic_ns() / NS_PER_TICK;
    case PRINT:               return print(run, a);
    case TEXT_FORMAT:         return format_to_memory(run, a);
    case TEXT_TO_LONG:        return text_to_number(run, a, true);
    case TEXT_TO_UNSIGNED:    return text_to_number(run, a, false);
    case TEXT_COMPARE:        return compare_text(run, a);
    case RANDOM:              return random_number();
    case PROCESSOR:           return run->cpu;
    case CURRENT_IDS:         return current_ids();
    case CURRENT_USER:        return current_user();
    case CURRENT_NAME:        return current_name(run, a);
    case CURRENT_CGROUP:      return cgroupfs_identity(cgroup_current());
    case SOCKET_COOKIE:       return run->input->cookie;
    case PACKET_LOAD:         return load_packet(run, a);
    case PERF_OUTPUT:         return perf_output(run, a);
    case STACK_ID:            return stack_id(run, a);
    case STACK_COPY:          return stack_copy(run, a);
    case RING_OUTPUT:         return ring_output(run, a);
    case RING_RESERVE:        return ring_reserve(run, a);
    case RING_SUBMIT:         return ring_finish(run, a, false);
    case RING_DISCARD:        return ring_finish(run, a, true);
    case RING_QUERY:          return ring_query(run, a);
    case LOCK:                return lock_word(run, a, true);
    case UNLOCK:              return lock_word(run, a, false);
    default:
        ebpf_fail(run, "unknown helper");
        return 0u;
    }
}
