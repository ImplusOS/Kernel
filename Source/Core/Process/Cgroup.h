#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Core/Process/ProcessScheduler.h"

#define CGROUP_ROOT      0u
#define CGROUP_MAX       256u
#define CGROUP_NAME_MAX  128u
#define CGROUP_PATH_MAX  240u
#define CGROUP_UNLIMITED UINT64_MAX
#define CGROUP_MOUNT     "/sys/fs/cgroup"

uint32_t cgroup_current(void);
void cgroup_adopt_locked(process_t *proc, uint32_t group);
uint8_t cgroup_freeze_bit(const process_t *proc);
bool cgroup_admits_locked(uint32_t group);
uint32_t cgroup_for_child_locked(process_t *caller);
bool cgroup_refuses_cpu(const process_t *proc, uint32_t cpu);
void cgroup_refresh(void);

uint32_t cgroup_live_count(void);
int32_t cgroup_set_for_child(uint32_t group);
int32_t process_cgroup_of(int32_t pid);
void cgroup_describe(int32_t pid, uint32_t viewer_root, char *out, uint32_t cap);
void cgroup_path(uint32_t group, char *out, uint32_t cap);

void cgroup_charge_run(process_t *proc, uint64_t now_ns);
bool cgroup_run_is_over(const process_t *proc);
bool cgroup_weights_matter(void);
int32_t cgroup_choose_by_weight(const int16_t *candidates, const uint16_t *runnable);
uint32_t cgroup_weight_home(uint32_t group);

void cgroup_charge_frame(uint64_t phys, bool shared);
void cgroup_uncharge_frame(uint64_t phys);
void cgroup_move_frame(uint64_t from, uint64_t to);
uint32_t cgroup_charge_stored(uint64_t phys, uint32_t bytes);
void cgroup_uncharge_stored(uint32_t group, uint32_t bytes);
bool cgroup_may_store(uint64_t phys);
bool cgroup_owns_frame(uint32_t group, uint64_t phys);
void cgroup_memory_balance(void);
void cgroup_memory_make_room(uint64_t pages);
bool cgroup_holds(uint32_t top, uint32_t group);
bool cgroup_is_protected(uint32_t group, bool urgent);
