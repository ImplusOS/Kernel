#pragma once

#include "Core/Ebpf/EbpfMap.h"
#include "Core/Perf/PerfRegisters.h"

typedef struct {
    uint32_t type;
    uint32_t attach_type;
    uint32_t count;
    bool     is_gpl;
    uint32_t owner;
    char     name[EBPF_NAME_BYTES];
} ebpf_program_request_t;

typedef struct ebpf_program {
    ebpf_object_t object;
    ebpf_program_request_t shape;
    ebpf_instruction_t *code;
    uint8_t *resolved;
    ebpf_map_t *maps[EBPF_MAPS_MAX];
    uint32_t map_count;
    uint8_t  tag[EBPF_TAG_BYTES];
    uint64_t load_time_ns;
    uint64_t faults;
} ebpf_program_t;

typedef struct {
    char    *text;
    uint32_t room;
    uint32_t used;
    bool     truncated;
} ebpf_log_t;

typedef struct {
    uint8_t       *context;
    uint32_t       context_size;
    uint8_t       *packet;
    uint32_t       packet_size;
    uint32_t       packet_start;
    bool           packet_writable;
    const perf_registers_t *user_registers;
    bool           under_perf_lock;
    uint64_t       cookie;
} ebpf_input_t;

typedef struct {
    uint64_t value;
    bool     failed;
} ebpf_result_t;

void ebpf_log(ebpf_log_t *log, const char *format, ...);
typedef ebpf_map_t *(*ebpf_find_map_t)(const void *context, int32_t number, bool is_index);

int32_t ebpf_program_load(const ebpf_program_request_t *request, ebpf_instruction_t *code,
                          ebpf_find_map_t find_map, const void *find_context, ebpf_log_t *log,
                          ebpf_program_t **out);
bool ebpf_helper_exists(uint32_t type, uint32_t helper);
uint32_t ebpf_context_size(uint32_t type);

ebpf_result_t ebpf_program_run(const ebpf_program_t *program, const ebpf_input_t *input);

#define EBPF_ADDRESS_STACK    0x10000000ull
#define EBPF_ADDRESS_CONTEXT  0x20000000ull
#define EBPF_ADDRESS_PACKET   0x40000000ull
#define EBPF_ADDRESS_TAG      60u
#define EBPF_TAG_MAP          3u
#define EBPF_TAG_VALUE        4u
#define EBPF_TAG_RECORD       5u
#define EBPF_TAG_FUNCTION     6u
#define EBPF_TAG_KEY          7u
#define EBPF_ADDRESS_SLOT     44u

#define EBPF_RECORDS_MAX    8u
#define EBPF_TAIL_CALLS_MAX 33u

typedef struct {
    const ebpf_program_t *program;
    const ebpf_input_t   *input;
    uint8_t  stack[EBPF_FRAMES_MAX * EBPF_STACK_BYTES] __attribute__((aligned(8)));
    ebpf_reserved_t records[EBPF_RECORDS_MAX];
    ebpf_program_t *tail;
    ebpf_program_t *tails[EBPF_TAIL_CALLS_MAX];
    uint32_t tail_calls;
    uint32_t indexes[EBPF_FRAMES_MAX];
    uint32_t *held;
    uint32_t cpu;
    uint32_t depth;
    uint32_t left;
    bool     failed;
    const char *reason;
} ebpf_run_t;

uint8_t *ebpf_look(const ebpf_run_t *run, uint64_t address, uint64_t size, bool write);
uint8_t *ebpf_reach(ebpf_run_t *run, uint64_t address, uint64_t size, bool write);
uint64_t ebpf_call_helper(ebpf_run_t *run, uint32_t helper, const uint64_t arguments[5], uint32_t depth);
uint64_t ebpf_call_back(ebpf_run_t *run, uint64_t function, const uint64_t arguments[5], uint32_t depth);
void ebpf_fail(ebpf_run_t *run, const char *reason);
