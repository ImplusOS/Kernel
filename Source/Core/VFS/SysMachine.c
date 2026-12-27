#include "Core/VFS/SysMachine.h"

#include <stdio.h>
#include <string.h>

#include "Core/Memory/Numa.h"
#include "Core/VFS/NumberSet.h"
#include "Interfaces/CPU_Topology.h"
#include "Kernel/Config.h"
#include "MMU/Paging.h"
#include "MemoryManagement/Memory.h"
#include "SMP/SMP.h"

#define COUNT(list) ((uint32_t)(sizeof(list) / sizeof((list)[0])))
#define PAGE_KIB (PAGE_SIZE / 1024u)

typedef enum {
    PLACE_NONE,
    PLACE_ROOT,
    PLACE_CPUS,
    PLACE_CPU,
    PLACE_TOPOLOGY,
    PLACE_REGISTERS,
    PLACE_IDENTIFICATION,
    PLACE_NODES,
    PLACE_NODE,
    PLACE_LINK,
    PLACE_FILE,
} place_kind_t;

typedef struct {
    place_kind_t kind;
    place_kind_t parent;
    uint32_t number;
    uint32_t other;
    const char *file;
} place_t;

static const char *const g_cpus_files[] = { "isolated", "kernel_max", "offline", "online", "possible",
                                            "present" };
static const char *const g_topology_files[] = {
    "core_cpus", "core_cpus_list", "core_id", "core_siblings", "core_siblings_list",
    "package_cpus", "package_cpus_list", "physical_package_id", "thread_siblings",
    "thread_siblings_list",
};
static const char *const g_nodes_files[] = { "has_cpu", "has_memory", "has_normal_memory", "online",
                                             "possible" };
static const char *const g_node_files[] = { "cpulist", "cpumap", "distance", "meminfo", "numastat",
                                            "vmstat" };
static const char *const g_identification_files[] = { "midr_el1" };

static bool listed(const char *const *list, uint32_t count, const char *name)
{
    for (uint32_t i = 0u; i < count; ++i) {
        if (strcmp(list[i], name) == 0) {
            return true;
        }
    }
    return false;
}

static const char *numbered(const char *text, const char *prefix, uint32_t limit, uint32_t *number)
{
    const size_t length = strlen(prefix);
    if (strncmp(text, prefix, length) != 0 || text[length] < '0' || text[length] > '9') {
        return NULL;
    }
    uint32_t value = 0u;
    const char *at = text + length;
    for (; *at >= '0' && *at <= '9' && value < 1000u; ++at) {
        value = value * 10u + (uint32_t)(*at - '0');
    }
    if (value >= limit || (*at != '\0' && *at != '/')) {
        return NULL;
    }
    *number = value;
    return *at == '/' ? at + 1u : at;
}

static place_t folder_or_file(place_kind_t kind, uint32_t number, const char *rest,
                              const char *const *files, uint32_t count)
{
    if (*rest == '\0') {
        return (place_t){ .kind = kind, .number = number };
    }
    return (place_t){ .kind = listed(files, count, rest) ? PLACE_FILE : PLACE_NONE,
                      .parent = kind, .number = number, .file = rest };
}

static place_t find_cpu(const char *rest)
{
    uint32_t cpu;
    const char *inside = numbered(rest, "cpu", smp_get_cpu_count(), &cpu);
    if (inside == NULL) {
        return folder_or_file(PLACE_CPUS, 0u, rest, g_cpus_files, COUNT(g_cpus_files));
    }
    if (*inside == '\0') {
        return (place_t){ .kind = PLACE_CPU, .number = cpu };
    }
    uint32_t node;
    const char *end = numbered(inside, "node", numa_node_count(), &node);
    if (end != NULL && *end == '\0' && numa_node_of_cpu(cpu) == node) {
        return (place_t){ .kind = PLACE_LINK, .parent = PLACE_CPU, .number = cpu, .other = node };
    }
    if (strncmp(inside, "topology", 8u) == 0 && (inside[8] == '\0' || inside[8] == '/')) {
        return folder_or_file(PLACE_TOPOLOGY, cpu, inside[8] == '/' ? inside + 9u : inside + 8u,
                              g_topology_files, COUNT(g_topology_files));
    }
    if (cpu_topology_identification() != 0u && strncmp(inside, "regs", 4u) == 0) {
        if (inside[4] == '\0') {
            return (place_t){ .kind = PLACE_REGISTERS, .number = cpu };
        }
        if (strncmp(inside + 4u, "/identification", 15u) == 0 &&
            (inside[19] == '\0' || inside[19] == '/')) {
            return folder_or_file(PLACE_IDENTIFICATION, cpu,
                                  inside[19] == '/' ? inside + 20u : inside + 19u,
                                  g_identification_files, COUNT(g_identification_files));
        }
    }
    return (place_t){ .kind = PLACE_NONE };
}

static place_t find_node(const char *rest)
{
    uint32_t node;
    const char *inside = numbered(rest, "node", numa_node_count(), &node);
    if (inside == NULL) {
        return folder_or_file(PLACE_NODES, 0u, rest, g_nodes_files, COUNT(g_nodes_files));
    }
    uint32_t cpu;
    const char *end = numbered(inside, "cpu", smp_get_cpu_count(), &cpu);
    if (end != NULL && *end == '\0' && numa_node_of_cpu(cpu) == node) {
        return (place_t){ .kind = PLACE_LINK, .parent = PLACE_NODE, .number = node, .other = cpu };
    }
    return folder_or_file(PLACE_NODE, node, inside, g_node_files, COUNT(g_node_files));
}

static place_t find(const char *path)
{
    const size_t length = strlen(SYS_MACHINE_ROOT);
    if (strncmp(path, SYS_MACHINE_ROOT, length) != 0) {
        return (place_t){ .kind = PLACE_NONE };
    }
    const char *rest = path + length;
    if (*rest == '\0') {
        return (place_t){ .kind = PLACE_ROOT };
    }
    if (strncmp(rest, "/cpu", 4u) == 0 && (rest[4] == '\0' || rest[4] == '/')) {
        return find_cpu(rest[4] == '/' ? rest + 5u : rest + 4u);
    }
    if (strncmp(rest, "/node", 5u) == 0 && (rest[5] == '\0' || rest[5] == '/')) {
        return find_node(rest[5] == '/' ? rest + 6u : rest + 5u);
    }
    return (place_t){ .kind = PLACE_NONE };
}

bool sys_machine_owns(const char *path)
{
    const size_t length = strlen(SYS_MACHINE_ROOT);
    return strncmp(path, SYS_MACHINE_ROOT, length) == 0 &&
           (path[length] == '\0' || path[length] == '/');
}

static bool put_list(char *out, uint32_t cap, uint64_t mask)
{
    char text[NUMBER_SET_TEXT_MAX];
    (void)number_set_text(mask, text, sizeof(text));
    (void)snprintf(out, cap, "%s\n", text);
    return true;
}

static bool put_map(char *out, uint32_t cap, uint64_t mask)
{
    const uint32_t cpus = smp_get_cpu_count();
    if (cpus > 32u) {
        (void)snprintf(out, cap, "%0*x,%08x\n", (int)((cpus - 32u + 3u) / 4u), (uint32_t)(mask >> 32),
                       (uint32_t)mask);
    } else {
        (void)snprintf(out, cap, "%0*x\n", (int)((cpus + 3u) / 4u), (uint32_t)mask);
    }
    return true;
}

static bool put_number(char *out, uint32_t cap, uint64_t value)
{
    (void)snprintf(out, cap, "%llu\n", (unsigned long long)value);
    return true;
}

static uint64_t all_cpus(void)
{
    const uint32_t count = smp_get_cpu_count();
    return count >= 64u ? UINT64_MAX : (1ull << count) - 1u;
}

static bool cpus_text(const char *file, char *out, uint32_t cap)
{
    if (strcmp(file, "kernel_max") == 0) {
        return put_number(out, cap, OS_CONFIG_SMP_MAX_CPUS - 1u);
    }
    const bool none = strcmp(file, "isolated") == 0 || strcmp(file, "offline") == 0;
    return put_list(out, cap, none ? 0u : all_cpus());
}

static uint64_t cpus_beside(uint32_t cpu, bool same_core)
{
    cpu_place_t mine;
    cpu_place_t theirs;
    uint64_t mask = 0u;
    cpu_topology_place(cpu, &mine);
    for (uint32_t i = 0u; i < smp_get_cpu_count(); ++i) {
        cpu_topology_place(i, &theirs);
        mask |= theirs.package == mine.package && (!same_core || theirs.core == mine.core)
                    ? 1ull << i : 0u;
    }
    return mask;
}

static bool topology_text(uint32_t cpu, const char *file, char *out, uint32_t cap)
{
    cpu_place_t place;
    cpu_topology_place(cpu, &place);
    if (strcmp(file, "core_id") == 0) {
        return put_number(out, cap, place.core);
    }
    if (strcmp(file, "physical_package_id") == 0) {
        return put_number(out, cap, place.package);
    }
    const bool same_core = strncmp(file, "core_cpus", 9u) == 0 || strncmp(file, "thread", 6u) == 0;
    const uint64_t mask = cpus_beside(cpu, same_core);
    return strstr(file, "_list") != NULL ? put_list(out, cap, mask) : put_map(out, cap, mask);
}

static bool nodes_text(const char *file, char *out, uint32_t cap)
{
    uint64_t mask = numa_nodes();
    if (strcmp(file, "has_memory") == 0 || strcmp(file, "has_normal_memory") == 0) {
        mask = numa_nodes_with_memory();
    } else if (strcmp(file, "has_cpu") == 0) {
        mask = 0u;
        for (uint32_t i = 0u; i < numa_node_count(); ++i) {
            mask |= numa_cpus_of(i) != 0u ? 1ull << i : 0u;
        }
    }
    return put_list(out, cap, mask);
}

static bool counters_text(uint32_t node, bool with_pages, char *out, uint32_t cap)
{
    static const char *const names[NUMA_COUNTERS] = {
        [NUMA_HIT] = "numa_hit", [NUMA_MISS] = "numa_miss", [NUMA_FOREIGN] = "numa_foreign",
        [NUMA_INTERLEAVE_HIT] = "interleave_hit", [NUMA_LOCAL_NODE] = "local_node",
        [NUMA_OTHER_NODE] = "other_node",
    };
    int used = 0;
    if (with_pages) {
        uint64_t total;
        uint64_t unused;
        memory_node_pages(node, &total, &unused);
        used = snprintf(out, cap, "nr_free_pages %llu\n", (unsigned long long)unused);
    }
    for (uint32_t i = 0u; i < NUMA_COUNTERS && used >= 0 && (uint32_t)used < cap; ++i) {
        used += snprintf(out + used, cap - (uint32_t)used, "%s %llu\n",
                         with_pages && i == NUMA_INTERLEAVE_HIT ? "numa_interleave" : names[i],
                         (unsigned long long)numa_counter(node, (numa_counter_t)i));
    }
    return true;
}

static bool node_text(uint32_t node, const char *file, char *out, uint32_t cap)
{
    if (strcmp(file, "cpulist") == 0) {
        return put_list(out, cap, numa_cpus_of(node));
    }
    if (strcmp(file, "cpumap") == 0) {
        return put_map(out, cap, numa_cpus_of(node));
    }
    if (strcmp(file, "distance") == 0) {
        int used = 0;
        for (uint32_t i = 0u; i < numa_node_count(); ++i) {
            used += snprintf(out + used, cap - (uint32_t)used, i == 0u ? "%u" : " %u",
                             numa_distance(node, i));
        }
        (void)snprintf(out + used, cap - (uint32_t)used, "\n");
        return true;
    }
    if (strcmp(file, "meminfo") == 0) {
        uint64_t total;
        uint64_t unused;
        memory_node_pages(node, &total, &unused);
        unused = unused < total ? unused : total;
        (void)snprintf(out, cap,
                       "Node %u MemTotal:       %8llu kB\nNode %u MemFree:        %8llu kB\n"
                       "Node %u MemUsed:        %8llu kB\n",
                       node, (unsigned long long)(total * PAGE_KIB), node,
                       (unsigned long long)(unused * PAGE_KIB), node,
                       (unsigned long long)((total - unused) * PAGE_KIB));
        return true;
    }
    return counters_text(node, strcmp(file, "vmstat") == 0, out, cap);
}

bool sys_machine_text(const char *path, char *out, uint32_t cap)
{
    const place_t place = find(path);
    if (place.kind != PLACE_FILE) {
        return false;
    }
    switch (place.parent) {
    case PLACE_CPUS:
        return cpus_text(place.file, out, cap);
    case PLACE_TOPOLOGY:
        return topology_text(place.number, place.file, out, cap);
    case PLACE_IDENTIFICATION:
        (void)snprintf(out, cap, "0x%016llx\n", (unsigned long long)cpu_topology_identification());
        return true;
    case PLACE_NODES:
        return nodes_text(place.file, out, cap);
    case PLACE_NODE:
        return node_text(place.number, place.file, out, cap);
    default:
        return false;
    }
}

bool sys_machine_link(const char *path, char *out, uint32_t cap)
{
    const place_t place = find(path);
    if (place.kind != PLACE_LINK) {
        return false;
    }
    (void)snprintf(out, cap, place.parent == PLACE_CPU ? "../../node/node%u" : "../../cpu/cpu%u",
                   place.other);
    return true;
}

bool sys_machine_is_directory(const char *path)
{
    const place_kind_t kind = find(path).kind;
    return kind != PLACE_NONE && kind != PLACE_FILE && kind != PLACE_LINK;
}

static bool name_entry(vfs_dirent_t *out, const char *name, bool directory)
{
    memset(out, 0, sizeof(*out));
    strncpy(out->name, name, sizeof(out->name) - 1u);
    out->is_directory = directory;
    return true;
}

static bool number_entry(vfs_dirent_t *out, const char *prefix, uint32_t number, bool directory)
{
    char name[24];
    (void)snprintf(name, sizeof(name), "%s%u", prefix, number);
    return name_entry(out, name, directory);
}

static bool file_entry(vfs_dirent_t *out, const char *const *files, uint32_t count, uint32_t index)
{
    return index < count && name_entry(out, files[index], false);
}

static bool cpu_entry(uint32_t cpu, uint32_t index, vfs_dirent_t *out)
{
    if (index == 0u) {
        return name_entry(out, "topology", true);
    }
    if (index == 1u) {
        return number_entry(out, "node", numa_node_of_cpu(cpu), false);
    }
    return index == 2u && cpu_topology_identification() != 0u && name_entry(out, "regs", true);
}

static bool node_entry(uint32_t node, uint32_t index, vfs_dirent_t *out)
{
    if (index < COUNT(g_node_files)) {
        return name_entry(out, g_node_files[index], false);
    }
    uint64_t cpus = numa_cpus_of(node);
    for (index -= COUNT(g_node_files); index != 0u && cpus != 0u; --index) {
        cpus &= cpus - 1u;
    }
    return cpus != 0u && number_entry(out, "cpu", (uint32_t)__builtin_ctzll(cpus), false);
}

bool sys_machine_entry(const char *path, uint32_t index, vfs_dirent_t *out)
{
    const place_t place = find(path);
    switch (place.kind) {
    case PLACE_ROOT:
        return index < 2u && name_entry(out, index == 0u ? "cpu" : "node", true);
    case PLACE_CPUS:
        return index < smp_get_cpu_count()
                   ? number_entry(out, "cpu", index, true)
                   : file_entry(out, g_cpus_files, COUNT(g_cpus_files), index - smp_get_cpu_count());
    case PLACE_CPU:
        return cpu_entry(place.number, index, out);
    case PLACE_TOPOLOGY:
        return file_entry(out, g_topology_files, COUNT(g_topology_files), index);
    case PLACE_REGISTERS:
        return index == 0u && name_entry(out, "identification", true);
    case PLACE_IDENTIFICATION:
        return file_entry(out, g_identification_files, COUNT(g_identification_files), index);
    case PLACE_NODES:
        return index < numa_node_count()
                   ? number_entry(out, "node", index, true)
                   : file_entry(out, g_nodes_files, COUNT(g_nodes_files), index - numa_node_count());
    case PLACE_NODE:
        return node_entry(place.number, index, out);
    default:
        return false;
    }
}
