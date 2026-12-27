#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define EBPF_ERROR_PERMISSION  (-1)
#define EBPF_ERROR_NOT_FOUND   (-2)
#define EBPF_ERROR_TOO_BIG     (-7)
#define EBPF_ERROR_BAD_FILE    (-9)
#define EBPF_ERROR_AGAIN       (-11)
#define EBPF_ERROR_NO_MEMORY   (-12)
#define EBPF_ERROR_ACCESS      (-13)
#define EBPF_ERROR_FAULT       (-14)
#define EBPF_ERROR_BUSY        (-16)
#define EBPF_ERROR_EXISTS      (-17)
#define EBPF_ERROR_INVALID     (-22)
#define EBPF_ERROR_NO_SPACE    (-28)
#define EBPF_ERROR_RANGE       (-34)
#define EBPF_ERROR_NOT_NOW     (-95)
#define EBPF_ERROR_NO_MESSAGE  (-61)
#define EBPF_ERROR_UNSUPPORTED (-524)

#define EBPF_NAME_BYTES     16u
#define EBPF_TAG_BYTES      8u
#define EBPF_PROGRAM_MAX    1000000u
#define EBPF_MAPS_MAX       64u
#define EBPF_STACK_BYTES    512u
#define EBPF_FRAMES_MAX     8u

typedef struct {
    uint8_t code;
    uint8_t target : 4;
    uint8_t source : 4;
    int16_t offset;
    int32_t value;
} ebpf_instruction_t;

_Static_assert(sizeof(ebpf_instruction_t) == 8u, "bpf_insn");

enum {
    EBPF_LD, EBPF_LDX, EBPF_ST, EBPF_STX, EBPF_ALU, EBPF_JMP, EBPF_JMP32, EBPF_ALU64,
};

enum {
    EBPF_MAP_HASH = 1,
    EBPF_MAP_ARRAY = 2,
    EBPF_MAP_PROGRAMS = 3,
    EBPF_MAP_PERF_EVENTS = 4,
    EBPF_MAP_PERCPU_HASH = 5,
    EBPF_MAP_PERCPU_ARRAY = 6,
    EBPF_MAP_STACKS = 7,
    EBPF_MAP_LRU_HASH = 9,
    EBPF_MAP_LRU_PERCPU_HASH = 10,
    EBPF_MAP_PREFIXES = 11,
    EBPF_MAP_QUEUE = 22,
    EBPF_MAP_STACK = 23,
    EBPF_MAP_RING = 27,
};

enum {
    EBPF_PROGRAM_SOCKET_FILTER = 1,
    EBPF_PROGRAM_PERF_EVENT = 7,
    EBPF_PROGRAM_CGROUP_SOCKET = 9,
    EBPF_PROGRAM_CGROUP_DEVICE = 15,
    EBPF_PROGRAM_CGROUP_ADDRESS = 18,
};

#define EBPF_MAP_NO_PREALLOC    (1u << 0)
#define EBPF_MAP_USER_READ_ONLY (1u << 3)
#define EBPF_MAP_USER_WRITE_ONLY (1u << 4)
#define EBPF_MAP_READ_ONLY      (1u << 7)
#define EBPF_MAP_WRITE_ONLY     (1u << 8)
#define EBPF_MAP_MAPPABLE       (1u << 10)
#define EBPF_MAP_FLAGS_KNOWN    (EBPF_MAP_NO_PREALLOC | EBPF_MAP_USER_READ_ONLY | \
                                 EBPF_MAP_USER_WRITE_ONLY | EBPF_MAP_READ_ONLY | \
                                 EBPF_MAP_WRITE_ONLY | EBPF_MAP_MAPPABLE)

#define EBPF_UPDATE_ANY    0u
#define EBPF_UPDATE_NEW    1u
#define EBPF_UPDATE_EXISTS 2u

typedef enum {
    EBPF_OBJECT_MAP,
    EBPF_OBJECT_PROGRAM,
    EBPF_OBJECT_TYPES,
    EBPF_OBJECT_LINK,
    EBPF_OBJECT_KINDS,
} ebpf_kind_t;

typedef struct ebpf_object {
    struct ebpf_object *next;
    ebpf_kind_t kind;
    uint32_t    id;
    uint32_t    refs;
    uint32_t    user_refs;
    void      (*end_use)(struct ebpf_object *object);
    void      (*destroy)(struct ebpf_object *object);
} ebpf_object_t;

void ebpf_object_add(ebpf_object_t *object, ebpf_kind_t kind);
void ebpf_object_hold(ebpf_object_t *object, bool by_user);
void ebpf_object_drop(ebpf_object_t *object, bool by_user);
ebpf_object_t *ebpf_object_take(ebpf_kind_t kind, uint32_t id, bool by_user);
void ebpf_object_drop_later(ebpf_object_t *object);
void ebpf_objects_collect(void);
uint32_t ebpf_object_following(ebpf_kind_t kind, uint32_t id);
