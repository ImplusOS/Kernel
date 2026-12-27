#include "Core/Memory/Numa.h"

#include <stddef.h>

#include "Core/Memory/Vma.h"
#include "Core/Process/ProcessManager.h"
#include "Debug/Serial/Serial.h"
#include "Kernel/Config.h"
#include "Kernel/Bits.h"
#include "MMU/Paging.h"
#include "MemoryManagement/Memory.h"
#include "SMP/SMP.h"

#define DISTANCE_SELF  10u
#define DISTANCE_OTHER 20u
#define PASSES 3u

static uint32_t g_domains[NUMA_NODES_MAX];
static uint32_t g_count;
static bool g_active;
static uint8_t g_with_memory = 1u;
static uint8_t g_cpu_node[OS_CONFIG_SMP_MAX_CPUS];
static uint8_t g_distance[NUMA_NODES_MAX][NUMA_NODES_MAX];
static uint8_t g_nearest[NUMA_NODES_MAX][NUMA_NODES_MAX];
static uint64_t g_counters[NUMA_NODES_MAX][NUMA_COUNTERS];

typedef struct {
    uint8_t wanted;
    uint8_t allowed;
    uint8_t near;
    bool in_turn;
} choice_t;

uint8_t numa_find_domain(uint32_t domain)
{
    for (uint32_t i = 0u; i < g_count; ++i) {
        if (g_domains[i] == domain) {
            return (uint8_t)i;
        }
    }
    return NUMA_NODE_NONE;
}

uint8_t numa_node_for_domain(uint32_t domain)
{
    const uint8_t known = numa_find_domain(domain);
    if (known != NUMA_NODE_NONE || g_count >= NUMA_NODES_MAX) {
        return known;
    }
    g_domains[g_count] = domain;
    return (uint8_t)g_count++;
}

void numa_place_cpu(uint32_t cpu, uint8_t node)
{
    if (cpu < OS_CONFIG_SMP_MAX_CPUS) {
        g_cpu_node[cpu] = node < numa_node_count() ? node : 0u;
    }
}

void numa_set_distance(uint8_t from, uint8_t to, uint8_t distance)
{
    if (from < NUMA_NODES_MAX && to < NUMA_NODES_MAX) {
        g_distance[from][to] = distance;
    }
}

uint8_t numa_distance(uint32_t from, uint32_t to)
{
    if (from >= NUMA_NODES_MAX || to >= NUMA_NODES_MAX) {
        return UINT8_MAX;
    }
    const uint8_t told = g_distance[from][to];
    return told >= DISTANCE_SELF ? told : from == to ? DISTANCE_SELF : DISTANCE_OTHER;
}

static void sort_by_distance(uint32_t from)
{
    uint8_t *order = g_nearest[from];
    for (uint32_t i = 0u; i < g_count; ++i) {
        uint32_t at = i;
        for (; at != 0u && numa_distance(from, order[at - 1u]) > numa_distance(from, i); --at) {
            order[at] = order[at - 1u];
        }
        order[at] = (uint8_t)i;
    }
}

void numa_start(void)
{
    g_with_memory = 0u;
    for (uint32_t i = 0u; i < g_count; ++i) {
        uint64_t total = 0u;
        uint64_t unused = 0u;
        memory_node_pages(i, &total, &unused);
        g_with_memory |= (uint8_t)(total != 0u ? 1u << i : 0u);
        sort_by_distance(i);
        serial_write_string("[numa] node ");
        serial_write_uint32(i);
        serial_write_string(": pages ");
        serial_write_uint32((uint32_t)total);
        serial_write_string("\n");
    }
    g_active = g_count > 1u && g_with_memory != 0u;
    g_with_memory = g_active ? g_with_memory : 1u;
}

bool numa_is_active(void)
{
    return g_active;
}

uint32_t numa_node_count(void)
{
    return g_active ? g_count : 1u;
}

uint8_t numa_nodes(void)
{
    return (uint8_t)((1u << numa_node_count()) - 1u);
}

uint8_t numa_nodes_with_memory(void)
{
    return g_with_memory;
}

uint8_t numa_node_of_cpu(uint32_t cpu)
{
    return cpu < OS_CONFIG_SMP_MAX_CPUS ? g_cpu_node[cpu] : 0u;
}

uint8_t numa_current_node(void)
{
    return g_active ? numa_node_of_cpu(smp_get_current_cpu_id()) : 0u;
}

uint64_t numa_cpus_of(uint32_t node)
{
    uint64_t mask = 0u;
    for (uint32_t cpu = 0u; cpu < smp_get_cpu_count() && cpu < OS_CONFIG_SMP_MAX_CPUS; ++cpu) {
        mask |= g_cpu_node[cpu] == node ? 1ull << cpu : 0u;
    }
    return mask;
}

uint64_t numa_counter(uint32_t node, numa_counter_t which)
{
    return node < NUMA_NODES_MAX ? __atomic_load_n(&g_counters[node][which], __ATOMIC_RELAXED) : 0u;
}

static void count(uint8_t node, numa_counter_t which, uint32_t pages)
{
    __atomic_add_fetch(&g_counters[node][which], pages, __ATOMIC_RELAXED);
}

bool numa_same_policy(numa_policy_t a, numa_policy_t b)
{
    return a.mode == b.mode && a.flags == b.flags && a.nodes == b.nodes && a.home == b.home;
}

static uint8_t nth_node(uint8_t mask, uint32_t n)
{
    for (uint32_t skip = n % bits_set(mask); skip != 0u; --skip) {
        mask &= (uint8_t)(mask - 1u);
    }
    return (uint8_t)__builtin_ctz(mask);
}

static uint8_t fold_onto(uint8_t nodes, uint8_t allowed)
{
    uint8_t out = 0u;
    for (uint32_t i = 0u; i < NUMA_NODES_MAX; ++i) {
        if ((nodes & (1u << i)) != 0u) {
            out |= (uint8_t)(1u << nth_node(allowed, i));
        }
    }
    return out;
}

uint8_t numa_policy_nodes(numa_policy_t policy, uint8_t allowed)
{
    return (policy.flags & NUMA_RELATIVE_NODES) != 0u ? fold_onto(policy.nodes, allowed)
                                                      : policy.nodes & allowed;
}

uint8_t numa_next_in_turn(numa_policy_t policy, uint8_t allowed, uint32_t turn)
{
    const uint8_t nodes = numa_policy_nodes(policy, allowed);
    return nth_node(nodes != 0u ? nodes : allowed, turn);
}

static choice_t choose(numa_policy_t policy, uint8_t allowed, uint64_t index)
{
    const uint8_t here = numa_current_node();
    choice_t choice = { .wanted = allowed, .allowed = allowed, .near = here };
    const uint8_t nodes = numa_policy_nodes(policy, allowed);
    if (nodes == 0u) {
        return choice;
    }
    switch (policy.mode) {
    case NUMA_PREFERRED:
        choice.near = (uint8_t)__builtin_ctz(nodes);
        choice.wanted = (uint8_t)(1u << choice.near);
        break;
    case NUMA_INTERLEAVE:
        choice.near = nth_node(nodes, (uint32_t)(index % bits_set(nodes)));
        choice.wanted = (uint8_t)(1u << choice.near);
        choice.in_turn = true;
        break;
    case NUMA_BIND:
    case NUMA_PREFERRED_MANY:
        choice.near = policy.home != 0u ? (uint8_t)(policy.home - 1u) : here;
        choice.wanted = nodes;
        break;
    default:
        break;
    }
    return choice;
}

static void note(const choice_t *choice, uint8_t from, uint32_t pages)
{
    uint8_t first = choice->near;
    for (uint32_t i = 0u; i < g_count; ++i) {
        if ((choice->wanted & (1u << g_nearest[choice->near][i])) != 0u) {
            first = g_nearest[choice->near][i];
            break;
        }
    }
    count(from, from == first ? NUMA_HIT : NUMA_MISS, pages);
    if (from != first) {
        count(first, NUMA_FOREIGN, pages);
    } else if (choice->in_turn) {
        count(from, NUMA_INTERLEAVE_HIT, pages);
    }
    count(from, from == numa_current_node() ? NUMA_LOCAL_NODE : NUMA_OTHER_NODE, pages);
}

static void *take(const choice_t *choice, uint32_t want, uint32_t *got, bool user_only_too)
{
    const uint8_t passes[PASSES] = { choice->wanted, choice->allowed, g_with_memory };
    uint8_t tried = 0u;
    for (uint32_t pass = 0u; pass < PASSES; ++pass) {
        for (uint32_t i = 0u; i < g_count; ++i) {
            const uint8_t node = g_nearest[choice->near][i];
            const uint8_t bit = (uint8_t)(1u << node);
            if ((passes[pass] & bit) == 0u || (tried & bit) != 0u) {
                continue;
            }
            tried |= bit;
            void *pages = memory_take_on_node(node, want, got, user_only_too);
            if (pages != NULL) {
                note(choice, node, *got);
                return pages;
            }
        }
    }
    return NULL;
}

void *numa_take_pages(uint32_t want, uint32_t *got, bool user_only_too)
{
    const numa_task_t task = process_current_numa(true);
    const choice_t choice = choose(task.policy, task.allowed, task.turn);
    return take(&choice, choice.in_turn ? 1u : want, got, user_only_too);
}

void *numa_take_user_page(uint64_t address)
{
    const numa_task_t task = process_current_numa(false);
    numa_policy_t policy = task.policy;
    uint64_t index = address / PAGE_SIZE;
    numa_policy_t of_area;
    if (vma_policy_at(process_get_current_pid(), address, &of_area, &index)) {
        policy = of_area;
    }
    const choice_t choice = choose(policy, task.allowed, index);
    uint32_t got = 0u;
    return take(&choice, 1u, &got, true);
}

void *numa_take_on(uint8_t node, bool user_only_too)
{
    uint32_t got = 0u;
    return node < NUMA_NODES_MAX ? memory_take_on_node(node, 1u, &got, user_only_too) : NULL;
}
