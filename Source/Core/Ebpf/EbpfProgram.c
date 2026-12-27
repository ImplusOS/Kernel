#include "Core/Ebpf/EbpfProgram.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Core/Timer/Timer.h"

#define WIDE_LOAD        0x18u
#define SOURCE_MAP       1u
#define SOURCE_VALUE     2u
#define SOURCE_FUNCTION  4u
#define SOURCE_MAP_AT    5u
#define SOURCE_VALUE_AT  6u
#define CALL             0x85u
#define EXIT             0x95u
#define JUMP             0x05u
#define JUMP_FAR         0x06u
#define CALL_HELPER      0u
#define CALL_LOCAL       1u
#define FRAME_REGISTER   10u

#define FLOW_START       1u
#define FLOW_SEEN        2u
#define FLOW_SECOND      4u

void ebpf_log(ebpf_log_t *log, const char *format, ...)
{
    if (log == NULL || log->text == NULL || log->room == 0u) return;
    char line[160];
    va_list arguments;
    va_start(arguments, format);
    const int size = vsnprintf(line, sizeof(line), format, arguments);
    va_end(arguments);
    uint32_t used = size < 0 ? 0u : (uint32_t)size < sizeof(line) ? (uint32_t)size : (uint32_t)sizeof(line) - 1u;
    if (used > log->room - 1u - log->used) {
        used = log->room - 1u - log->used;
        log->truncated = true;
    }
    memcpy(log->text + log->used, line, used);
    log->used += used;
    log->text[log->used] = '\0';
}

uint32_t ebpf_context_size(uint32_t type)
{
    switch (type) {
    case EBPF_PROGRAM_SOCKET_FILTER:  return 192u;
    case EBPF_PROGRAM_PERF_EVENT:     return 512u;
    case EBPF_PROGRAM_CGROUP_SOCKET:  return 80u;
    case EBPF_PROGRAM_CGROUP_DEVICE:  return 12u;
    case EBPF_PROGRAM_CGROUP_ADDRESS: return 72u;
    default:                          return 0u;
    }
}

static bool calculation_is_known(const ebpf_instruction_t *code, bool wide)
{
    enum { MULTIPLY = 0x2, DIVIDE = 0x3, REMAINDER = 0x9, MOVE = 0xB, ARITHMETIC_SHIFT = 0xC, ORDER = 0xD };
    const uint32_t operation = code->code >> 4;
    if (operation > ORDER) return false;
    if (operation == ORDER) {
        return code->offset == 0 && (!wide || (code->code & 8u) == 0u) &&
               (code->value == 16 || code->value == 32 || code->value == 64);
    }
    if (operation == DIVIDE || operation == REMAINDER) return code->offset == 0 || code->offset == 1;
    if (operation == MOVE && (code->code & 8u) != 0u) {
        return code->offset == 0 || code->offset == 8 || code->offset == 16 ||
               (wide && code->offset == 32);
    }
    return code->offset == 0;
}

static bool atomic_is_known(const ebpf_instruction_t *code)
{
    const uint32_t size = code->code & 0x18u;
    const uint32_t operation = (uint32_t)code->value;
    if (size != 0x00u && size != 0x18u) return false;
    switch (operation & ~1u) {
    case 0x00u: case 0x40u: case 0x50u: case 0xA0u: return true;
    default: return operation == 0xE1u || operation == 0xF1u;
    }
}

static bool instruction_is_known(const ebpf_instruction_t *code, uint32_t type)
{
    const uint32_t mode = code->code & 0xE0u;
    const uint32_t size = code->code & 0x18u;
    const uint32_t operation = code->code >> 4;
    const bool reads_packet = type == EBPF_PROGRAM_SOCKET_FILTER;
    switch (code->code & 7u) {
    case EBPF_LD:
        return code->code == WIDE_LOAD ||
               ((mode == 0x20u || mode == 0x40u) && size != 0x18u && reads_packet);
    case EBPF_LDX:   return mode == 0x60u || (mode == 0x80u && size != 0x18u);
    case EBPF_ST:    return mode == 0x60u;
    case EBPF_STX:   return mode == 0x60u || (mode == 0xC0u && atomic_is_known(code));
    case EBPF_ALU:   return calculation_is_known(code, false);
    case EBPF_ALU64: return calculation_is_known(code, true);
    case EBPF_JMP:   return operation <= 0xDu && (operation != 0u || (code->code & 8u) == 0u) &&
                            (operation != 8u || (code->code & 8u) == 0u) &&
                            (operation != 9u || (code->code & 8u) == 0u);
    default:         return operation <= 0xDu && operation != 8u && operation != 9u &&
                            (operation != 0u || (code->code & 8u) == 0u);
    }
}

static bool writes_register(const ebpf_instruction_t *code)
{
    const uint32_t kind = code->code & 7u;
    return kind == EBPF_ALU || kind == EBPF_ALU64 || kind == EBPF_LDX || code->code == WIDE_LOAD;
}

static bool is_gpl_only(uint32_t helper)
{
    return helper == 4u || helper == 6u || helper == 25u || helper == 27u || helper == 45u ||
           helper == 67u || (helper >= 112u && helper <= 115u);
}

static int32_t check_call(const ebpf_program_request_t *shape, const ebpf_instruction_t *code,
                          uint32_t at, ebpf_log_t *log)
{
    if (code->source == CALL_LOCAL) return 0;
    if (code->source != CALL_HELPER) {
        ebpf_log(log, "%u: calling kernel function is not allowed\n", at);
        return EBPF_ERROR_INVALID;
    }
    if (!ebpf_helper_exists(shape->type, (uint32_t)code->value)) {
        ebpf_log(log, "%u: unknown func #%d\n", at, code->value);
        return EBPF_ERROR_INVALID;
    }
    if (!shape->is_gpl && is_gpl_only((uint32_t)code->value)) {
        ebpf_log(log, "%u: cannot call GPL-restricted function from non-GPL compatible program\n", at);
        return EBPF_ERROR_INVALID;
    }
    return 0;
}

static int32_t check_instructions(const ebpf_program_request_t *shape, const ebpf_instruction_t *code,
                                  uint8_t *flow, ebpf_log_t *log)
{
    for (uint32_t i = 0u; i < shape->count; ++i) {
        if (!instruction_is_known(&code[i], shape->type)) {
            ebpf_log(log, "%u: unknown opcode %02x\n", i, (unsigned)code[i].code);
            return EBPF_ERROR_INVALID;
        }
        if (code[i].target > FRAME_REGISTER || (code[i].code != WIDE_LOAD && code[i].source > FRAME_REGISTER)) {
            ebpf_log(log, "%u: R%u is invalid\n", i,
                     (unsigned)(code[i].target > FRAME_REGISTER ? code[i].target : code[i].source));
            return EBPF_ERROR_INVALID;
        }
        if (writes_register(&code[i]) && code[i].target == FRAME_REGISTER) {
            ebpf_log(log, "%u: frame pointer is read only\n", i);
            return EBPF_ERROR_ACCESS;
        }
        if (code[i].code == CALL) {
            const int32_t rc = check_call(shape, &code[i], i, log);
            if (rc != 0) return rc;
        }
        flow[i] |= FLOW_START;
        if (code[i].code == WIDE_LOAD) {
            if (i + 1u == shape->count || code[i + 1u].code != 0u || code[i + 1u].target != 0u ||
                code[i + 1u].source != 0u || code[i + 1u].offset != 0) {
                ebpf_log(log, "%u: invalid BPF_LD_IMM insn\n", i);
                return EBPF_ERROR_INVALID;
            }
            flow[++i] |= FLOW_SECOND;
        }
    }
    return 0;
}

typedef struct {
    const ebpf_instruction_t *code;
    uint32_t  count;
    uint8_t  *flow;
    uint32_t *pending;
    uint32_t  used;
    ebpf_log_t *log;
} flow_check_t;

static bool visit(flow_check_t *check, uint32_t from, int64_t to)
{
    if (to < 0 || to >= (int64_t)check->count || (check->flow[to] & FLOW_START) == 0u) {
        ebpf_log(check->log, "jump out of range from insn %u to %d\n", from, (int)to);
        return false;
    }
    if ((check->flow[to] & FLOW_SEEN) == 0u) {
        check->flow[to] |= FLOW_SEEN;
        check->pending[check->used++] = (uint32_t)to;
    }
    return true;
}

static bool follow(flow_check_t *check, uint32_t at)
{
    const ebpf_instruction_t *code = &check->code[at];
    const uint32_t kind = code->code & 7u;
    const int64_t here = at;
    if (code->code == EXIT) return true;
    if (code->code == JUMP) return visit(check, at, here + 1 + code->offset);
    if (code->code == JUMP_FAR) return visit(check, at, here + 1 + code->value);
    if (code->code == CALL && code->source == CALL_LOCAL && !visit(check, at, here + 1 + code->value)) {
        return false;
    }
    if (code->code == WIDE_LOAD) {
        if (code->source == SOURCE_FUNCTION && !visit(check, at, here + 1 + code->value)) return false;
        return visit(check, at, here + 2);
    }
    if ((kind == EBPF_JMP || kind == EBPF_JMP32) && code->code != CALL &&
        !visit(check, at, here + 1 + code->offset)) {
        return false;
    }
    return visit(check, at, here + 1);
}

static int32_t check_flow(const ebpf_program_request_t *shape, const ebpf_instruction_t *code,
                          uint8_t *flow, uint32_t *pending, ebpf_log_t *log)
{
    flow_check_t check = { .code = code, .count = shape->count, .flow = flow, .pending = pending,
                           .log = log };
    if (!visit(&check, 0u, 0)) return EBPF_ERROR_INVALID;
    while (check.used != 0u) {
        if (!follow(&check, check.pending[--check.used])) return EBPF_ERROR_INVALID;
    }
    for (uint32_t i = 0u; i < shape->count; ++i) {
        if ((flow[i] & (FLOW_SEEN | FLOW_SECOND)) == 0u) {
            ebpf_log(log, "unreachable insn %u\n", i);
            return EBPF_ERROR_INVALID;
        }
    }
    return 0;
}

static int32_t slot_of(ebpf_program_t *program, ebpf_map_t *map)
{
    for (uint32_t i = 0u; i < program->map_count; ++i) {
        if (program->maps[i] == map) {
            ebpf_object_drop(&map->object, false);
            return (int32_t)i;
        }
    }
    if (program->map_count == EBPF_MAPS_MAX) {
        ebpf_object_drop(&map->object, false);
        return EBPF_ERROR_TOO_BIG;
    }
    program->maps[program->map_count] = map;
    return (int32_t)program->map_count++;
}

static void set_wide(ebpf_instruction_t *code, uint64_t value)
{
    code[0].source = 0u;
    code[0].value = (int32_t)(uint32_t)value;
    code[1].value = (int32_t)(uint32_t)(value >> 32);
}

static int32_t resolve(ebpf_program_t *program, uint32_t at, ebpf_find_map_t find_map,
                       const void *context, ebpf_log_t *log)
{
    ebpf_instruction_t *code = &program->code[at];
    const uint32_t source = code->source;
    if (source == 0u) return 0;
    program->resolved[at / 8u] |= (uint8_t)(1u << (at % 8u));
    if (source == SOURCE_FUNCTION) {
        set_wide(code, ((uint64_t)EBPF_TAG_FUNCTION << EBPF_ADDRESS_TAG) |
                           (uint64_t)((int64_t)at + 1 + code->value));
        return 0;
    }
    const bool by_index = source == SOURCE_MAP_AT || source == SOURCE_VALUE_AT;
    const bool is_value = source == SOURCE_VALUE || source == SOURCE_VALUE_AT;
    if (!by_index && source != SOURCE_MAP && !is_value) {
        ebpf_log(log, "%u: unrecognized bpf_ld_imm64 insn\n", at);
        return EBPF_ERROR_INVALID;
    }
    ebpf_map_t *map = find_map(context, code->value, by_index);
    if (map == NULL) {
        ebpf_log(log, "fd %d is not pointing to valid bpf_map\n", code->value);
        return EBPF_ERROR_BAD_FILE;
    }
    const uint32_t offset = (uint32_t)code[1].value;
    const bool fits = !is_value || (map->shape.type == EBPF_MAP_ARRAY && map->shape.entries == 1u &&
                                    offset < map->shape.value_size);
    const int32_t slot = slot_of(program, map);
    if (slot < 0) return slot;
    if (!fits || (!is_value && offset != 0u)) {
        ebpf_log(log, "%u: invalid access to map value pointer\n", at);
        return EBPF_ERROR_INVALID;
    }
    set_wide(code, ((uint64_t)(is_value ? EBPF_TAG_VALUE : EBPF_TAG_MAP) << EBPF_ADDRESS_TAG) |
                       ((uint64_t)(uint32_t)slot << EBPF_ADDRESS_SLOT) | (is_value ? offset : 0u));
    return 0;
}

static void program_destroy(ebpf_object_t *object)
{
    ebpf_program_t *program = (ebpf_program_t *)object;
    for (uint32_t i = 0u; i < program->map_count; ++i) {
        ebpf_object_drop(&program->maps[i]->object, false);
    }
    free(program->code);
    free(program->resolved);
    free(program);
}

static void make_tag(ebpf_program_t *program)
{
    const uint8_t *bytes = (const uint8_t *)program->code;
    uint64_t hash = 0xCBF29CE484222325ull;
    for (uint64_t i = 0u; i < (uint64_t)program->shape.count * sizeof(ebpf_instruction_t); ++i) {
        hash = (hash ^ bytes[i]) * 0x100000001B3ull;
    }
    memcpy(program->tag, &hash, sizeof(program->tag));
}

static int32_t check(const ebpf_program_t *program, ebpf_log_t *log)
{
    const uint32_t count = program->shape.count;
    uint8_t *flow = calloc(count, 1u);
    uint32_t *pending = malloc((uint64_t)count * sizeof(*pending));
    int32_t rc = flow == NULL || pending == NULL
                     ? EBPF_ERROR_NO_MEMORY : check_instructions(&program->shape, program->code, flow, log);
    if (rc == 0) rc = check_flow(&program->shape, program->code, flow, pending, log);
    free(pending);
    free(flow);
    return rc;
}

int32_t ebpf_program_load(const ebpf_program_request_t *request, ebpf_instruction_t *code,
                          ebpf_find_map_t find_map, const void *find_context, ebpf_log_t *log,
                          ebpf_program_t **out)
{
    ebpf_program_t *program = malloc(sizeof(*program));
    if (program == NULL) {
        free(code);
        return EBPF_ERROR_NO_MEMORY;
    }
    memset(program, 0, sizeof(*program));
    program->shape = *request;
    program->code = code;
    program->load_time_ns = timer_monotonic_ns();
    program->object.destroy = program_destroy;
    int32_t rc = ebpf_context_size(request->type) == 0u ? EBPF_ERROR_INVALID : check(program, log);
    if (rc == 0) make_tag(program);
    program->resolved = calloc((uint64_t)request->count / 8u + 1u, 1u);
    if (rc == 0 && program->resolved == NULL) rc = EBPF_ERROR_NO_MEMORY;
    for (uint32_t i = 0u; rc == 0 && i < request->count; ++i) {
        if (code[i].code == WIDE_LOAD) {
            rc = resolve(program, i, find_map, find_context, log);
            ++i;
        }
    }
    if (rc != 0) {
        program_destroy(&program->object);
        return rc;
    }
    ebpf_log(log, "processed %u insns (limit %u) max_states_per_insn 0 total_states 0 "
             "peak_states 0 mark_read 0\n", request->count, EBPF_PROGRAM_MAX);
    ebpf_object_add(&program->object, EBPF_OBJECT_PROGRAM);
    *out = program;
    return 0;
}
