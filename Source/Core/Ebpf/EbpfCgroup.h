#pragma once

#include "Core/Ebpf/EbpfProgram.h"

#define EBPF_ATTACH_SOCKET_CREATE   2u
#define EBPF_ATTACH_DEVICE          6u
#define EBPF_ATTACH_BIND4           8u
#define EBPF_ATTACH_BIND6           9u
#define EBPF_ATTACH_CONNECT4        10u
#define EBPF_ATTACH_CONNECT6        11u
#define EBPF_ATTACH_POST_BIND4      12u
#define EBPF_ATTACH_POST_BIND6      13u
#define EBPF_ATTACH_SEND4           14u
#define EBPF_ATTACH_SEND6           15u
#define EBPF_ATTACH_PERF_EVENT      41u
#define EBPF_CGROUP_ATTACHES        16u

#define EBPF_ATTACH_MAY_OVERRIDE 1u
#define EBPF_ATTACH_MANY         2u
#define EBPF_ATTACH_REPLACE      4u
#define EBPF_ATTACHED_MAX        64u

#define EBPF_DEVICE_MAKE  1u
#define EBPF_DEVICE_READ  2u
#define EBPF_DEVICE_WRITE 4u

typedef struct {
    int32_t  family;
    int32_t  type;
    int32_t  protocol;
    uint32_t ip;
    uint16_t port;
    uint64_t cookie;
} ebpf_socket_view_t;

extern uint32_t g_ebpf_cgroup_attached;

static inline bool ebpf_cgroups_watch(uint32_t attach)
{
    return (__atomic_load_n(&g_ebpf_cgroup_attached, __ATOMIC_RELAXED) & (1u << attach)) != 0u;
}

bool ebpf_cgroup_attach_fits(uint32_t program_type, uint32_t attach);
int32_t ebpf_cgroup_attach(uint32_t group, uint32_t attach, ebpf_program_t *program, uint32_t flags,
                           const ebpf_program_t *replaced, const void *link);
int32_t ebpf_cgroup_detach(uint32_t group, uint32_t attach, const ebpf_program_t *program,
                           const void *link);
int32_t ebpf_cgroup_query(uint32_t group, uint32_t attach, bool effective, uint32_t *flags,
                          uint32_t ids[EBPF_ATTACHED_MAX]);
void ebpf_cgroup_forget(uint32_t group);
void ebpf_cgroups_collect(void);

bool ebpf_cgroup_allows_device(bool is_block, uint32_t major, uint32_t minor, uint32_t access);
bool ebpf_cgroup_allows_socket(uint32_t attach, const ebpf_socket_view_t *socket);
bool ebpf_cgroup_changes_address(uint32_t attach, ebpf_socket_view_t *socket);
