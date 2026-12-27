#pragma once

#include <stdint.h>

#define PERF_TYPE_HARDWARE 0u
#define PERF_TYPE_SOFTWARE 1u

enum {
    PERF_CPU_CLOCK,
    PERF_TASK_CLOCK,
    PERF_PAGE_FAULTS,
    PERF_CONTEXT_SWITCHES,
    PERF_CPU_MIGRATIONS,
    PERF_PAGE_FAULTS_MINOR,
    PERF_PAGE_FAULTS_MAJOR,
    PERF_ALIGNMENT_FAULTS,
    PERF_EMULATION_FAULTS,
    PERF_DUMMY,
    PERF_BPF_OUTPUT,
    PERF_CGROUP_SWITCHES,
    PERF_SOFTWARE_COUNT,
};

#define PERF_ATTR_DISABLED         (UINT64_C(1) << 0)
#define PERF_ATTR_INHERIT          (UINT64_C(1) << 1)
#define PERF_ATTR_PINNED           (UINT64_C(1) << 2)
#define PERF_ATTR_EXCLUSIVE        (UINT64_C(1) << 3)
#define PERF_ATTR_EXCLUDE_USER     (UINT64_C(1) << 4)
#define PERF_ATTR_EXCLUDE_KERNEL   (UINT64_C(1) << 5)
#define PERF_ATTR_EXCLUDE_IDLE     (UINT64_C(1) << 7)
#define PERF_ATTR_MMAP             (UINT64_C(1) << 8)
#define PERF_ATTR_COMM             (UINT64_C(1) << 9)
#define PERF_ATTR_FREQ             (UINT64_C(1) << 10)
#define PERF_ATTR_INHERIT_STAT     (UINT64_C(1) << 11)
#define PERF_ATTR_ENABLE_ON_EXEC   (UINT64_C(1) << 12)
#define PERF_ATTR_TASK             (UINT64_C(1) << 13)
#define PERF_ATTR_WATERMARK        (UINT64_C(1) << 14)
#define PERF_ATTR_MMAP_DATA        (UINT64_C(1) << 17)
#define PERF_ATTR_SAMPLE_ID_ALL    (UINT64_C(1) << 18)
#define PERF_ATTR_NO_KERNEL_CHAIN  (UINT64_C(1) << 21)
#define PERF_ATTR_NO_USER_CHAIN    (UINT64_C(1) << 22)
#define PERF_ATTR_MMAP2            (UINT64_C(1) << 23)
#define PERF_ATTR_USE_CLOCKID      (UINT64_C(1) << 25)
#define PERF_ATTR_CONTEXT_SWITCH   (UINT64_C(1) << 26)
#define PERF_ATTR_WRITE_BACKWARD   (UINT64_C(1) << 27)
#define PERF_ATTR_NAMESPACES       (UINT64_C(1) << 28)
#define PERF_ATTR_AUX_OUTPUT       (UINT64_C(1) << 31)
#define PERF_ATTR_INHERIT_THREAD   (UINT64_C(1) << 35)
#define PERF_ATTR_REMOVE_ON_EXEC   (UINT64_C(1) << 36)
#define PERF_ATTR_SIGTRAP          (UINT64_C(1) << 37)
#define PERF_ATTR_KNOWN            ((UINT64_C(1) << 38) - 1u)

#define PERF_SAMPLE_IP             (1u << 0)
#define PERF_SAMPLE_TID            (1u << 1)
#define PERF_SAMPLE_TIME           (1u << 2)
#define PERF_SAMPLE_ADDR           (1u << 3)
#define PERF_SAMPLE_READ           (1u << 4)
#define PERF_SAMPLE_CALLCHAIN      (1u << 5)
#define PERF_SAMPLE_ID             (1u << 6)
#define PERF_SAMPLE_CPU            (1u << 7)
#define PERF_SAMPLE_PERIOD         (1u << 8)
#define PERF_SAMPLE_STREAM_ID      (1u << 9)
#define PERF_SAMPLE_RAW            (1u << 10)
#define PERF_SAMPLE_BRANCH_STACK   (1u << 11)
#define PERF_SAMPLE_REGS_USER      (1u << 12)
#define PERF_SAMPLE_STACK_USER     (1u << 13)
#define PERF_SAMPLE_WEIGHT         (1u << 14)
#define PERF_SAMPLE_DATA_SRC       (1u << 15)
#define PERF_SAMPLE_IDENTIFIER     (1u << 16)
#define PERF_SAMPLE_TRANSACTION    (1u << 17)
#define PERF_SAMPLE_REGS_INTR      (1u << 18)
#define PERF_SAMPLE_PHYS_ADDR      (1u << 19)
#define PERF_SAMPLE_AUX            (1u << 20)
#define PERF_SAMPLE_CGROUP         (1u << 21)
#define PERF_SAMPLE_DATA_PAGE_SIZE (1u << 22)
#define PERF_SAMPLE_CODE_PAGE_SIZE (1u << 23)
#define PERF_SAMPLE_WEIGHT_STRUCT  (1u << 24)
#define PERF_SAMPLE_KNOWN          ((1u << 25) - 1u)

#define PERF_FORMAT_ENABLED        (1u << 0)
#define PERF_FORMAT_RUNNING        (1u << 1)
#define PERF_FORMAT_ID             (1u << 2)
#define PERF_FORMAT_GROUP          (1u << 3)
#define PERF_FORMAT_LOST           (1u << 4)
#define PERF_FORMAT_KNOWN          ((1u << 5) - 1u)

typedef struct {
    uint32_t type;
    uint32_t size;
    uint64_t config;
    uint64_t period;
    uint64_t sample_type;
    uint64_t read_format;
    uint64_t flags;
    uint32_t wakeup;
    uint32_t breakpoint_type;
    uint64_t config1;
    uint64_t config2;
    uint64_t branch_sample_type;
    uint64_t registers_user;
    uint32_t stack_user;
    int32_t  clock;
    uint64_t registers_interrupted;
    uint32_t aux_watermark;
    uint16_t max_stack;
    uint16_t reserved2;
    uint32_t aux_sample_size;
    uint32_t aux_action;
    uint64_t signal_data;
    uint64_t config3;
} perf_attributes_t;

_Static_assert(sizeof(perf_attributes_t) == 136u, "perf_event_attr");
