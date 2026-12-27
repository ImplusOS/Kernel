#pragma once

#include <stdbool.h>
#include <stdint.h>

#define NUMA_NODES_MAX 8u
#define NUMA_NODE_NONE 0xFFu

typedef enum {
    NUMA_DEFAULT = 0,
    NUMA_PREFERRED = 1,
    NUMA_BIND = 2,
    NUMA_INTERLEAVE = 3,
    NUMA_LOCAL = 4,
    NUMA_PREFERRED_MANY = 5,
    NUMA_MODES,
} numa_mode_t;

#define NUMA_STATIC_NODES   1u
#define NUMA_RELATIVE_NODES 2u
#define NUMA_BALANCING      4u

typedef struct {
    uint8_t mode;
    uint8_t flags;
    uint8_t nodes;
    uint8_t home;
} numa_policy_t;

typedef struct {
    numa_policy_t policy;
    uint8_t allowed;
    uint32_t turn;
} numa_task_t;

typedef enum {
    NUMA_HIT,
    NUMA_MISS,
    NUMA_FOREIGN,
    NUMA_INTERLEAVE_HIT,
    NUMA_LOCAL_NODE,
    NUMA_OTHER_NODE,
    NUMA_COUNTERS,
} numa_counter_t;

uint8_t numa_node_for_domain(uint32_t domain);
uint8_t numa_find_domain(uint32_t domain);
void numa_place_cpu(uint32_t cpu, uint8_t node);
void numa_set_distance(uint8_t from, uint8_t to, uint8_t distance);
void numa_start(void);

bool numa_is_active(void);
uint32_t numa_node_count(void);
uint8_t numa_nodes(void);
uint8_t numa_nodes_with_memory(void);
uint64_t numa_cpus_of(uint32_t node);
uint8_t numa_node_of_cpu(uint32_t cpu);
uint8_t numa_current_node(void);
uint8_t numa_distance(uint32_t from, uint32_t to);
uint64_t numa_counter(uint32_t node, numa_counter_t which);

bool numa_same_policy(numa_policy_t a, numa_policy_t b);
uint8_t numa_policy_nodes(numa_policy_t policy, uint8_t allowed);
uint8_t numa_next_in_turn(numa_policy_t policy, uint8_t allowed, uint32_t turn);

void *numa_take_pages(uint32_t want, uint32_t *got, bool user_only_too);
void *numa_take_user_page(uint64_t address);
void *numa_take_on(uint8_t node, bool user_only_too);
