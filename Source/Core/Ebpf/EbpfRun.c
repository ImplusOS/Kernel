#include "Core/Ebpf/EbpfProgram.h"

#include <stdio.h>
#include <string.h>

#include "Debug/Serial/Serial.h"
#include "SMP/SMP.h"

#define STEPS_MAX          1000000u
#define STEPS_MAX_IN_TICK  50000u
#define REPORTS_MAX        8u
#define REGISTERS          11u
#define FRAME_REGISTER     10u
#define SLOT_MASK          ((1u << (EBPF_ADDRESS_TAG - EBPF_ADDRESS_SLOT)) - 1u)
#define OFFSET_MASK        ((UINT64_C(1) << EBPF_ADDRESS_SLOT) - 1u)
#define PACKET_LOAD_LIMIT  0x7FFFFFFFu

void ebpf_fail(ebpf_run_t *run, const char *reason)
{
    if (run->failed) return;
    run->failed = true;
    run->reason = reason;
    run->left = 0u;
}

static uint8_t *look_at_value(const ebpf_run_t *run, uint64_t address, uint64_t size, bool write)
{
    const uint64_t slot = (address >> EBPF_ADDRESS_SLOT) & SLOT_MASK;
    const uint64_t offset = address & OFFSET_MASK;
    if (slot >= run->program->map_count) return NULL;
    const ebpf_map_t *map = run->program->maps[slot];
    if (map->values == NULL || map->stride == 0u ||
        (map->shape.flags & (write ? EBPF_MAP_READ_ONLY : EBPF_MAP_WRITE_ONLY)) != 0u ||
        map->shape.type == EBPF_MAP_PROGRAMS || map->shape.type == EBPF_MAP_PERF_EVENTS ||
        offset >= (uint64_t)map->stride * map->copies * map->shape.entries ||
        offset % map->stride + size > map->shape.value_size) {
        return NULL;
    }
    return map->values + offset;
}

static uint8_t *look_at_key(const ebpf_run_t *run, uint64_t address, uint64_t size)
{
    const uint64_t slot = (address >> EBPF_ADDRESS_SLOT) & SLOT_MASK;
    const uint64_t offset = address & OFFSET_MASK;
    if (slot >= run->program->map_count) return NULL;
    const ebpf_map_t *map = run->program->maps[slot];
    const uint32_t key_size = map->shape.key_size;
    if (key_size == 0u || offset % key_size + size > key_size) return NULL;
    if (map->keys == NULL) {
        return offset < sizeof(run->indexes) ? (uint8_t *)(uintptr_t)run->indexes + offset : NULL;
    }
    return offset < (uint64_t)key_size * map->shape.entries ? map->keys + offset : NULL;
}

uint8_t *ebpf_look(const ebpf_run_t *run, uint64_t address, uint64_t size, bool write)
{
    const uint64_t tag = address >> EBPF_ADDRESS_TAG;
    const ebpf_input_t *input = run->input;
    if (size > UINT32_MAX) return NULL;
    if (tag == EBPF_TAG_VALUE) return look_at_value(run, address, size, write);
    if (tag == EBPF_TAG_KEY) return write ? NULL : look_at_key(run, address, size);
    if (tag == EBPF_TAG_RECORD) {
        const ebpf_reserved_t *record = &run->records[(address >> EBPF_ADDRESS_SLOT) &
                                                      (EBPF_RECORDS_MAX - 1u)];
        const uint64_t offset = address & OFFSET_MASK;
        const bool inside = record->memory != NULL && offset <= record->size &&
                            size <= record->size - offset;
        return inside ? record->memory + offset : NULL;
    }
    const uint64_t stack_bytes = (uint64_t)(run->depth + 1u) * EBPF_STACK_BYTES;
    if (size <= stack_bytes && address - EBPF_ADDRESS_STACK <= stack_bytes - size) {
        return (uint8_t *)(uintptr_t)run->stack + (address - EBPF_ADDRESS_STACK);
    }
    if (size <= input->context_size && address - EBPF_ADDRESS_CONTEXT <= input->context_size - size) {
        return input->context + (address - EBPF_ADDRESS_CONTEXT);
    }
    if (size <= input->packet_size && address - EBPF_ADDRESS_PACKET <= input->packet_size - size &&
        (!write || input->packet_writable)) {
        return input->packet + (address - EBPF_ADDRESS_PACKET);
    }
    return NULL;
}

uint8_t *ebpf_reach(ebpf_run_t *run, uint64_t address, uint64_t size, bool write)
{
    uint8_t *found = ebpf_look(run, address, size, write);
    if (found == NULL) ebpf_fail(run, "memory access outside of what the program may use");
    return found;
}

static uint32_t bytes_of(uint8_t code)
{
    static const uint8_t sizes[4] = { 4u, 2u, 1u, 8u };
    return sizes[(code >> 3) & 3u];
}

static uint64_t load(ebpf_run_t *run, uint64_t address, uint32_t size, bool is_signed)
{
    const uint8_t *from = ebpf_reach(run, address, size, false);
    uint64_t value = 0u;
    if (from == NULL) return 0u;
    memcpy(&value, from, size);
    if (!is_signed) return value;
    const uint32_t unused = 64u - size * 8u;
    return (uint64_t)((int64_t)(value << unused) >> unused);
}

static void store(ebpf_run_t *run, uint64_t address, uint32_t size, uint64_t value)
{
    uint8_t *to = ebpf_reach(run, address, size, true);
    if (to != NULL) memcpy(to, &value, size);
}

#define ATOMIC_STEP(kind, at, operation, value, compared, old)                                      \
    do {                                                                                            \
        kind *word = (kind *)(void *)(at);                                                          \
        kind expected = (kind)(compared);                                                           \
        switch ((operation) & ~1u) {                                                                \
        case 0x00u: (old) = __atomic_fetch_add(word, (kind)(value), __ATOMIC_SEQ_CST); break;       \
        case 0x40u: (old) = __atomic_fetch_or(word, (kind)(value), __ATOMIC_SEQ_CST); break;        \
        case 0x50u: (old) = __atomic_fetch_and(word, (kind)(value), __ATOMIC_SEQ_CST); break;       \
        case 0xA0u: (old) = __atomic_fetch_xor(word, (kind)(value), __ATOMIC_SEQ_CST); break;       \
        case 0xE0u: (old) = __atomic_exchange_n(word, (kind)(value), __ATOMIC_SEQ_CST); break;      \
        default:                                                                                    \
            (void)__atomic_compare_exchange_n(word, &expected, (kind)(value), false,                \
                                              __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);                  \
            (old) = expected;                                                                       \
            break;                                                                                  \
        }                                                                                           \
    } while (0)

static void do_atomic(ebpf_run_t *run, const ebpf_instruction_t *code, uint64_t registers[REGISTERS])
{
    const uint32_t size = bytes_of(code->code);
    const uint32_t operation = (uint32_t)code->value;
    const uint64_t address = registers[code->target] + (uint64_t)(int64_t)code->offset;
    uint8_t *at = ebpf_reach(run, address, size, true);
    uint64_t old = 0u;
    if (at == NULL) return;
    if (((uintptr_t)at & (size - 1u)) != 0u) {
        ebpf_fail(run, "atomic operation on an unaligned address");
        return;
    }
    if (size == 8u) {
        ATOMIC_STEP(uint64_t, at, operation, registers[code->source], registers[0], old);
    } else {
        ATOMIC_STEP(uint32_t, at, operation, registers[code->source], registers[0], old);
    }
    if (operation == 0xF1u) {
        registers[0] = old;
    } else if ((operation & 1u) != 0u) {
        registers[code->source] = old;
    }
}

static uint64_t swap_bytes(uint64_t value, int32_t bits)
{
    return bits == 16 ? __builtin_bswap16((uint16_t)value)
           : bits == 32 ? __builtin_bswap32((uint32_t)value) : __builtin_bswap64(value);
}

static uint64_t cut(uint64_t value, int32_t bits)
{
    return bits == 16 ? (uint16_t)value : bits == 32 ? (uint32_t)value : value;
}

static uint64_t divide(uint64_t left, uint64_t right, bool is_signed, bool remainder, bool wide)
{
    if (right == 0u) return remainder ? left : 0u;
    if (!is_signed) return remainder ? left % right : left / right;
    const int64_t a = wide ? (int64_t)left : (int32_t)(uint32_t)left;
    const int64_t b = wide ? (int64_t)right : (int32_t)(uint32_t)right;
    if (b == -1) return remainder ? 0u : 0u - (uint64_t)a;
    return (uint64_t)(remainder ? a % b : a / b);
}

static uint64_t extend(uint64_t value, int16_t bits)
{
    return bits == 8 ? (uint64_t)(int64_t)(int8_t)value
           : bits == 16 ? (uint64_t)(int64_t)(int16_t)value
           : bits == 32 ? (uint64_t)(int64_t)(int32_t)value : value;
}

static uint64_t calculate(const ebpf_instruction_t *code, uint64_t left, uint64_t right)
{
    const bool wide = (code->code & 7u) == EBPF_ALU64;
    const uint32_t shift = (uint32_t)right & (wide ? 63u : 31u);
    if (!wide) {
        left = (uint32_t)left;
        right = (uint32_t)right;
    }
    uint64_t result;
    switch (code->code >> 4) {
    case 0x0: result = left + right; break;
    case 0x1: result = left - right; break;
    case 0x2: result = left * right; break;
    case 0x3: result = divide(left, right, code->offset != 0, false, wide); break;
    case 0x4: result = left | right; break;
    case 0x5: result = left & right; break;
    case 0x6: result = left << shift; break;
    case 0x7: result = left >> shift; break;
    case 0x8: result = 0u - left; break;
    case 0x9: result = divide(left, right, code->offset != 0, true, wide); break;
    case 0xA: result = left ^ right; break;
    case 0xB: result = (code->code & 8u) != 0u ? extend(right, code->offset) : right; break;
    case 0xC: result = wide ? (uint64_t)((int64_t)left >> shift)
                            : (uint64_t)(uint32_t)((int32_t)(uint32_t)left >> shift); break;
    default:  return wide || (code->code & 8u) != 0u ? swap_bytes(left, code->value) : cut(left, code->value);
    }
    return wide ? result : (uint32_t)result;
}

static bool compare(uint32_t operation, uint64_t left, uint64_t right, bool wide)
{
    if (!wide) {
        left = (uint32_t)left;
        right = (uint32_t)right;
    }
    const int64_t a = wide ? (int64_t)left : (int32_t)(uint32_t)left;
    const int64_t b = wide ? (int64_t)right : (int32_t)(uint32_t)right;
    switch (operation) {
    case 0x1: return left == right;
    case 0x2: return left > right;
    case 0x3: return left >= right;
    case 0x4: return (left & right) != 0u;
    case 0x5: return left != right;
    case 0x6: return a > b;
    case 0x7: return a >= b;
    case 0xA: return left < right;
    case 0xB: return left <= right;
    case 0xC: return a < b;
    default:  return a <= b;
    }
}

static bool load_packet(const ebpf_run_t *run, const ebpf_instruction_t *code, uint64_t registers[REGISTERS])
{
    const ebpf_input_t *input = run->input;
    const uint32_t size = bytes_of(code->code);
    const uint64_t extra = (code->code & 0xE0u) == 0x40u ? (uint32_t)registers[code->source] : 0u;
    const uint64_t offset = (uint32_t)((uint32_t)code->value + extra);
    if (offset > PACKET_LOAD_LIMIT || input->packet_start + offset + size > input->packet_size) return false;
    const uint8_t *from = input->packet + input->packet_start + offset;
    uint64_t value = 0u;
    for (uint32_t i = 0u; i < size; ++i) value = value << 8 | from[i];
    registers[0] = value;
    return true;
}

static uint64_t frame_address(uint32_t depth)
{
    return EBPF_ADDRESS_STACK + (uint64_t)(depth + 1u) * EBPF_STACK_BYTES;
}

static uint64_t execute(ebpf_run_t *run, uint32_t at, const uint64_t arguments[5], uint32_t depth);

static uint64_t call(ebpf_run_t *run, const ebpf_instruction_t *code, uint32_t at,
                     const uint64_t arguments[5], uint32_t depth)
{
    if (code->source == 0u) return ebpf_call_helper(run, (uint32_t)code->value, arguments, depth);
    if (depth + 1u >= EBPF_FRAMES_MAX) {
        ebpf_fail(run, "too many nested calls");
        return 0u;
    }
    const ebpf_program_t *mine = run->program;
    const uint64_t result = execute(run, (uint32_t)((int64_t)at + 1 + code->value), arguments, depth + 1u);
    run->program = mine;
    run->depth = depth;
    return result;
}

uint64_t ebpf_call_back(ebpf_run_t *run, uint64_t function, const uint64_t arguments[5], uint32_t depth)
{
    const uint64_t at = function & ((UINT64_C(1) << EBPF_ADDRESS_TAG) - 1u);
    if (function >> EBPF_ADDRESS_TAG != EBPF_TAG_FUNCTION || at >= run->program->shape.count ||
        depth + 1u >= EBPF_FRAMES_MAX) {
        ebpf_fail(run, "invalid callback");
        return 0u;
    }
    const ebpf_program_t *mine = run->program;
    const uint64_t result = execute(run, (uint32_t)at, arguments, depth + 1u);
    run->program = mine;
    run->depth = depth;
    return result;
}

static uint64_t execute(ebpf_run_t *run, uint32_t at, const uint64_t arguments[5], uint32_t depth)
{
    uint64_t registers[REGISTERS] = { 0u };
    memcpy(&registers[1], arguments, 5u * sizeof(uint64_t));
    registers[FRAME_REGISTER] = frame_address(depth);
    run->depth = depth;
    memset(run->stack + depth * EBPF_STACK_BYTES, 0, EBPF_STACK_BYTES);
    while (run->left != 0u) {
        --run->left;
        const ebpf_instruction_t *code = &run->program->code[at];
        const uint32_t kind = code->code & 7u;
        uint64_t *target = &registers[code->target];
        const uint64_t source = (code->code & 8u) != 0u ? registers[code->source]
                                                        : (uint64_t)(int64_t)code->value;
        ++at;
        switch (kind) {
        case EBPF_ALU:
        case EBPF_ALU64:
            *target = calculate(code, *target, source);
            break;
        case EBPF_LDX:
            *target = load(run, registers[code->source] + (uint64_t)(int64_t)code->offset,
                           bytes_of(code->code), (code->code & 0xE0u) == 0x80u);
            break;
        case EBPF_ST:
            store(run, *target + (uint64_t)(int64_t)code->offset, bytes_of(code->code),
                  (uint64_t)(int64_t)code->value);
            break;
        case EBPF_STX:
            if ((code->code & 0xE0u) == 0xC0u) {
                do_atomic(run, code, registers);
            } else {
                store(run, *target + (uint64_t)(int64_t)code->offset, bytes_of(code->code),
                      registers[code->source]);
            }
            break;
        case EBPF_LD:
            if (code->code == 0x18u) {
                *target = (uint32_t)code->value | ((uint64_t)(uint32_t)code[1].value << 32);
                ++at;
            } else if (!load_packet(run, code, registers)) {
                return 0u;
            }
            break;
        default:
            if (code->code == 0x95u) return registers[0];
            if (code->code == 0x85u) {
                registers[0] = call(run, code, at - 1u, &registers[1], depth);
                memset(&registers[1], 0, 5u * sizeof(uint64_t));
                if (run->tail != NULL) {
                    run->program = run->tail;
                    run->tail = NULL;
                    memset(registers, 0, sizeof(registers));
                    registers[1] = EBPF_ADDRESS_CONTEXT;
                    registers[FRAME_REGISTER] = frame_address(depth);
                    at = 0u;
                }
            } else if (code->code == 0x05u) {
                at = (uint32_t)((int64_t)at + code->offset);
            } else if (code->code == 0x06u) {
                at = (uint32_t)((int64_t)at + code->value);
            } else if (compare(code->code >> 4, *target, source, kind == EBPF_JMP)) {
                at = (uint32_t)((int64_t)at + code->offset);
            }
            break;
        }
    }
    ebpf_fail(run, "too many instructions");
    return 0u;
}

static void report(const ebpf_program_t *program, const char *reason)
{
    static uint32_t reports;
    if (__atomic_fetch_add(&reports, 1u, __ATOMIC_RELAXED) >= REPORTS_MAX) return;
    char line[160];
    (void)snprintf(line, sizeof(line), "[bpf] program %u (%s) stopped: %s\n",
                   (unsigned)program->object.id, program->shape.name, reason);
    serial_write_string(line);
}

ebpf_result_t ebpf_program_run(const ebpf_program_t *program, const ebpf_input_t *input)
{
    ebpf_run_t run;
    run.program = program;
    run.input = input;
    run.tail = NULL;
    run.tail_calls = 0u;
    run.cpu = smp_get_current_cpu_id();
    run.left = input->under_perf_lock ? STEPS_MAX_IN_TICK : STEPS_MAX;
    run.failed = false;
    run.reason = NULL;
    run.held = NULL;
    memset(run.records, 0, sizeof(run.records));
    const uint64_t arguments[5] = { EBPF_ADDRESS_CONTEXT, 0u, 0u, 0u, 0u };
    const uint64_t value = execute(&run, 0u, arguments, 0u);
    for (uint32_t i = 0u; i < EBPF_RECORDS_MAX; ++i) {
        if (run.records[i].memory != NULL) ebpf_ring_commit(&run.records[i], true, 0u);
    }
    for (uint32_t i = 0u; i < run.tail_calls; ++i) ebpf_object_drop_later(&run.tails[i]->object);
    if (run.held != NULL) __atomic_store_n(run.held, 0u, __ATOMIC_RELEASE);
    if (run.failed) report(program, run.reason);
    return (ebpf_result_t){ .value = run.failed ? 0u : value, .failed = run.failed };
}
