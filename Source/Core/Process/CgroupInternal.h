#pragma once

#include "Core/Process/Cgroup.h"

#define CGROUP_CPUSET 0x1u
#define CGROUP_CPU    0x2u
#define CGROUP_MEMORY 0x4u
#define CGROUP_PIDS   0x8u
#define CGROUP_ALL    0xFu

#define CGROUP_WEIGHT_DEFAULT 100u
#define CGROUP_PERIOD_DEFAULT (100ull * 1000ull * 1000ull)
#define CGROUP_FILE_KINDS     48u

#define CGROUP_ERROR_PERMISSION (-1)
#define CGROUP_ERROR_NOT_FOUND  (-2)
#define CGROUP_ERROR_NO_PROCESS (-3)
#define CGROUP_ERROR_AGAIN      (-11)
#define CGROUP_ERROR_NO_MEMORY  (-12)
#define CGROUP_ERROR_ACCESS     (-13)
#define CGROUP_ERROR_BUSY       (-16)
#define CGROUP_ERROR_EXISTS     (-17)
#define CGROUP_ERROR_INVALID    (-22)
#define CGROUP_ERROR_RANGE      (-34)
#define CGROUP_ERROR_REFUSED    (-95)

typedef enum { CGROUP_FREE = 0, CGROUP_LIVE, CGROUP_DYING } cgroup_state_t;

typedef struct {
    uint32_t uid;
    uint32_t gid;
    uint16_t mode;
} cgroup_owner_t;

typedef struct {
    uint32_t weight;
    uint64_t quota_ns;
    uint64_t period_ns;
    uint64_t burst_ns;
    uint64_t usage_ns;
    uint64_t nice_ns;
    int64_t left_ns;
    uint64_t period_start_ns;
    uint64_t stopped_until_ns;
    uint64_t periods;
    uint64_t stopped_periods;
    uint64_t stopped_ns;
    uint64_t run;
    uint64_t own_run;
    uint64_t least_run;
} cgroup_cpu_t;

typedef struct {
    uint64_t min;
    uint64_t low;
    uint64_t high;
    uint64_t max;
    uint64_t swap_max;
    uint64_t pages;
    uint64_t shared_pages;
    uint64_t stored_pages;
    uint64_t stored_bytes;
    uint64_t peak;
    uint64_t stored_peak;
    uint64_t rest_until_ns;
    uint64_t victim_space;
    uint64_t victim_ns;
    int32_t victim;
    bool kills_all;
    uint64_t high_events;
    uint64_t max_events;
    uint64_t oom_events;
    uint64_t kill_events;
    uint64_t group_kill_events;
    uint64_t stored_max_events;
} cgroup_memory_t;

typedef struct {
    cgroup_state_t state;
    uint16_t parent;
    uint16_t depth;
    uint16_t weight_home;
    uint16_t held_by;
    uint8_t enabled;
    bool wants_freeze;
    bool frozen;
    bool populated;
    uint32_t serial;
    uint32_t depth_max;
    uint32_t descendants_max;
    uint32_t event_seq;
    uint32_t event_seen;
    uint32_t memory_seq;
    uint32_t memory_seen;
    uint32_t pids_seq;
    uint32_t pids_seen;
    uint64_t freeze_start_ns;
    uint64_t frozen_ns;
    uint64_t settling_since_ns;
    uint64_t pids_max;
    uint64_t pids_peak;
    uint64_t pids_events;
    uint64_t cpus;
    uint64_t cpus_allowed;
    uint8_t nodes;
    uint8_t nodes_allowed;
    cgroup_cpu_t cpu;
    cgroup_memory_t memory;
    char name[CGROUP_NAME_MAX];
    cgroup_owner_t folder;
    cgroup_owner_t file[CGROUP_FILE_KINDS];
} cgroup_t;

cgroup_t *cgroup_at(uint32_t group);
bool cgroup_is_live(uint32_t group);
uint32_t cgroup_limit(void);
uint32_t cgroup_find(const char *path);
uint32_t cgroup_child(uint32_t parent, const char *name);
uint8_t cgroup_offered(uint32_t group);

int32_t cgroup_make(uint32_t parent, const char *name, uint32_t uid, uint32_t gid);
int32_t cgroup_remove(uint32_t group);
int32_t cgroup_move_process(uint32_t group, int32_t pid);
int32_t cgroup_enable(uint32_t group, uint8_t on, uint8_t off);
void cgroup_freeze(uint32_t group, bool frozen);
uint32_t cgroup_signal_all(uint32_t group, int32_t signum);
void cgroup_end_for_memory(uint32_t group);
uint64_t cgroup_frozen_ns(uint32_t group);
void cgroup_note_memory(uint32_t group, uint64_t *counter);
void cgroup_count(uint32_t group, bool *populated, bool *frozen);
uint64_t cgroup_count_tasks(uint32_t group);
uint32_t cgroup_list(uint32_t group, bool threads, int32_t *out, uint32_t cap);
void cgroup_count_descendants(uint32_t group, uint32_t *live, uint32_t *dying);
bool cgroup_set_cpus(uint32_t group, uint64_t cpus);
bool cgroup_set_nodes(uint32_t group, uint64_t nodes);
void cgroup_weights_changed_locked(void);

void cgroup_cpu_reset(cgroup_cpu_t *cpu);
void cgroup_cpu_set_quota(cgroup_t *group, uint64_t quota_ns, uint64_t period_ns);
void cgroup_memory_reset(cgroup_memory_t *memory);
uint64_t cgroup_memory_used(const cgroup_t *group);
bool cgroup_memory_is_empty(const cgroup_t *group);
uint64_t cgroup_memory_reclaim(uint32_t group, uint64_t pages);
void cgroup_memory_enforce(uint32_t group);
