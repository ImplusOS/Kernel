#include "Core/Ebpf/EbpfCgroup.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Process/CgroupInternal.h"
#include "Interfaces/HAL_CPU.h"
#include "Network/IPv6/NetAddress.h"
#include "Network/NetworkUtils.h"

#define FAMILY_V6 10
#define ALLOWED   1u

typedef struct attachment {
    struct attachment *next;
    ebpf_program_t    *program;
    const void        *link;
} attachment_t;

typedef struct {
    attachment_t *first;
    uint32_t      flags;
} attach_point_t;

typedef struct {
    uint32_t family;
    uint32_t ip4;
    uint8_t  ip6[NET_ADDRESS_BYTES];
    uint32_t port;
    uint32_t socket_family;
    uint32_t type;
    uint32_t protocol;
    uint32_t source_ip4;
    uint8_t  source_ip6[NET_ADDRESS_BYTES];
    uint32_t unused;
    uint64_t socket;
} address_context_t;

typedef struct {
    uint32_t interface;
    uint32_t family;
    uint32_t type;
    uint32_t protocol;
    uint32_t mark;
    uint32_t priority;
    uint32_t source_ip4;
    uint8_t  source_ip6[NET_ADDRESS_BYTES];
    uint32_t source_port;
    uint32_t target_port;
    uint32_t target_ip4;
    uint8_t  target_ip6[NET_ADDRESS_BYTES];
    uint32_t state;
    int32_t  queue;
} socket_context_t;

_Static_assert(sizeof(address_context_t) == 72u, "bpf_sock_addr");
_Static_assert(sizeof(socket_context_t) == 80u, "bpf_sock");

uint32_t g_ebpf_cgroup_attached;

static spinlock_t g_lock;
static attach_point_t g_points[CGROUP_MAX][EBPF_CGROUP_ATTACHES];
static uint32_t g_counts[EBPF_CGROUP_ATTACHES];
static attachment_t *g_ended;

static uint64_t points_lock(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    return flags;
}

static void points_unlock(uint64_t flags)
{
    spinlock_unlock(&g_lock);
    irq_restore(flags);
}

bool ebpf_cgroup_attach_fits(uint32_t program_type, uint32_t attach)
{
    switch (attach) {
    case EBPF_ATTACH_DEVICE:
        return program_type == EBPF_PROGRAM_CGROUP_DEVICE;
    case EBPF_ATTACH_SOCKET_CREATE:
    case EBPF_ATTACH_POST_BIND4:
    case EBPF_ATTACH_POST_BIND6:
        return program_type == EBPF_PROGRAM_CGROUP_SOCKET;
    case EBPF_ATTACH_BIND4:
    case EBPF_ATTACH_BIND6:
    case EBPF_ATTACH_CONNECT4:
    case EBPF_ATTACH_CONNECT6:
    case EBPF_ATTACH_SEND4:
    case EBPF_ATTACH_SEND6:
        return program_type == EBPF_PROGRAM_CGROUP_ADDRESS;
    default:
        return false;
    }
}

static void count_locked(uint32_t attach, bool added)
{
    if (added) {
        ++g_counts[attach];
    } else {
        --g_counts[attach];
    }
    const uint32_t bit = 1u << attach;
    if (g_counts[attach] != 0u) {
        (void)__atomic_fetch_or(&g_ebpf_cgroup_attached, bit, __ATOMIC_RELAXED);
    } else {
        (void)__atomic_fetch_and(&g_ebpf_cgroup_attached, ~bit, __ATOMIC_RELAXED);
    }
}

static bool parents_agree(uint32_t group, uint32_t attach)
{
    while (group != CGROUP_ROOT) {
        group = cgroup_at(group)->parent;
        const attach_point_t *point = &g_points[group][attach];
        if ((point->flags & EBPF_ATTACH_MANY) != 0u) return true;
        if (point->first != NULL) return (point->flags & EBPF_ATTACH_MAY_OVERRIDE) != 0u;
    }
    return true;
}

static int32_t find_place(attach_point_t *point, uint32_t flags, const ebpf_program_t *program,
                          const ebpf_program_t *replaced, attachment_t **out)
{
    uint32_t count = 0u;
    *out = NULL;
    for (attachment_t *at = point->first; at != NULL; at = at->next, ++count) {
        if ((flags & EBPF_ATTACH_MANY) == 0u || (replaced != NULL && at->program == replaced)) *out = at;
        if ((flags & EBPF_ATTACH_MANY) != 0u && at->program == program && replaced != program) {
            return EBPF_ERROR_INVALID;
        }
    }
    if (replaced != NULL && *out == NULL) return EBPF_ERROR_NOT_FOUND;
    return *out == NULL && count == EBPF_ATTACHED_MAX ? EBPF_ERROR_TOO_BIG : 0;
}

int32_t ebpf_cgroup_attach(uint32_t group, uint32_t attach, ebpf_program_t *program, uint32_t flags,
                           const ebpf_program_t *replaced, const void *link)
{
    const uint32_t kept = flags & (EBPF_ATTACH_MAY_OVERRIDE | EBPF_ATTACH_MANY);
    if (kept == (EBPF_ATTACH_MAY_OVERRIDE | EBPF_ATTACH_MANY) ||
        ((flags & EBPF_ATTACH_REPLACE) != 0u && (flags & EBPF_ATTACH_MANY) == 0u)) {
        return EBPF_ERROR_INVALID;
    }
    attachment_t *added = malloc(sizeof(*added));
    if (added == NULL) return EBPF_ERROR_NO_MEMORY;
    ebpf_object_hold(&program->object, false);
    *added = (attachment_t){ .program = program, .link = link };
    ebpf_program_t *dropped = program;
    const uint64_t irq = points_lock();
    attach_point_t *point = &g_points[group][attach];
    attachment_t *place = NULL;
    int32_t rc = cgroup_is_live(group) ? 0 : EBPF_ERROR_NOT_FOUND;
    if (rc == 0 && (!parents_agree(group, attach) || (point->first != NULL && point->flags != kept))) {
        rc = EBPF_ERROR_PERMISSION;
    }
    if (rc == 0) rc = find_place(point, kept, program, replaced, &place);
    if (rc == 0 && place != NULL) {
        dropped = place->program;
        place->program = program;
        place->link = link;
    } else if (rc == 0) {
        attachment_t **last = &point->first;
        while (*last != NULL) last = &(*last)->next;
        *last = added;
        added = NULL;
        dropped = NULL;
        count_locked(attach, true);
    }
    if (rc == 0) point->flags = kept;
    points_unlock(irq);
    free(added);
    if (dropped != NULL) ebpf_object_drop(&dropped->object, false);
    return rc;
}

int32_t ebpf_cgroup_detach(uint32_t group, uint32_t attach, const ebpf_program_t *program,
                           const void *link)
{
    const uint64_t irq = points_lock();
    attach_point_t *point = &g_points[group][attach];
    const bool many = (point->flags & EBPF_ATTACH_MANY) != 0u;
    attachment_t **at = &point->first;
    while (*at != NULL && ((*at)->link != link || (many && link == NULL && (*at)->program != program))) {
        at = &(*at)->next;
    }
    attachment_t *found = *at;
    if (found != NULL) {
        *at = found->next;
        count_locked(attach, false);
        if (point->first == NULL) point->flags = 0u;
    }
    points_unlock(irq);
    if (found == NULL) return link == NULL && many && program == NULL ? EBPF_ERROR_INVALID : EBPF_ERROR_NOT_FOUND;
    ebpf_object_drop(&found->program->object, false);
    free(found);
    return 0;
}

static uint32_t gather_locked(uint32_t group, uint32_t attach, bool effective,
                              ebpf_program_t *out[EBPF_ATTACHED_MAX])
{
    uint32_t count = 0u;
    for (;;) {
        const attach_point_t *point = &g_points[group][attach];
        if (count == 0u || (point->flags & EBPF_ATTACH_MANY) != 0u) {
            for (attachment_t *at = point->first; at != NULL && count < EBPF_ATTACHED_MAX; at = at->next) {
                out[count++] = at->program;
            }
        }
        if (group == CGROUP_ROOT || !effective) return count;
        group = cgroup_at(group)->parent;
    }
}

int32_t ebpf_cgroup_query(uint32_t group, uint32_t attach, bool effective, uint32_t *flags,
                          uint32_t ids[EBPF_ATTACHED_MAX])
{
    ebpf_program_t *programs[EBPF_ATTACHED_MAX];
    const uint64_t irq = points_lock();
    const uint32_t count = gather_locked(group, attach, effective, programs);
    for (uint32_t i = 0u; i < count; ++i) ids[i] = programs[i]->object.id;
    *flags = effective ? 0u : g_points[group][attach].flags;
    points_unlock(irq);
    return (int32_t)count;
}

void ebpf_cgroup_forget(uint32_t group)
{
    const uint64_t irq = points_lock();
    for (uint32_t attach = 0u; attach < EBPF_CGROUP_ATTACHES; ++attach) {
        attach_point_t *point = &g_points[group][attach];
        while (point->first != NULL) {
            attachment_t *ended = point->first;
            point->first = ended->next;
            ended->next = g_ended;
            g_ended = ended;
            count_locked(attach, false);
        }
        point->flags = 0u;
    }
    points_unlock(irq);
}

void ebpf_cgroups_collect(void)
{
    if (__atomic_load_n(&g_ended, __ATOMIC_RELAXED) == NULL) return;
    const uint64_t irq = points_lock();
    attachment_t *ended = g_ended;
    g_ended = NULL;
    points_unlock(irq);
    while (ended != NULL) {
        attachment_t *next = ended->next;
        ebpf_object_drop(&ended->program->object, false);
        free(ended);
        ended = next;
    }
}

static bool ask(uint32_t attach, void *context, uint32_t size, uint64_t cookie)
{
    ebpf_program_t *programs[EBPF_ATTACHED_MAX];
    const uint64_t irq = points_lock();
    const uint32_t count = gather_locked(cgroup_current(), attach, true, programs);
    for (uint32_t i = 0u; i < count; ++i) ebpf_object_hold(&programs[i]->object, false);
    points_unlock(irq);
    const ebpf_input_t input = { .context = context, .context_size = size, .cookie = cookie };
    bool allowed = true;
    for (uint32_t i = 0u; i < count; ++i) {
        const ebpf_result_t result = ebpf_program_run(programs[i], &input);
        allowed = allowed && !result.failed && ((uint32_t)result.value & ALLOWED) != 0u;
        ebpf_object_drop(&programs[i]->object, false);
    }
    return allowed;
}

bool ebpf_cgroup_allows_device(bool is_block, uint32_t major, uint32_t minor, uint32_t access)
{
    uint32_t context[3] = { access << 16 | (is_block ? 1u : 2u), major, minor };
    return !ebpf_cgroups_watch(EBPF_ATTACH_DEVICE) || ask(EBPF_ATTACH_DEVICE, context, sizeof(context), 0u);
}

static void write_address(uint32_t ip, uint32_t *ip4, uint8_t ip6[NET_ADDRESS_BYTES], int32_t family)
{
    if (family == FAMILY_V6) {
        (void)net_address_get(ip, ip6);
    } else {
        *ip4 = net_htonl(ip);
    }
}

bool ebpf_cgroup_allows_socket(uint32_t attach, const ebpf_socket_view_t *socket)
{
    if (!ebpf_cgroups_watch(attach)) return true;
    socket_context_t context;
    memset(&context, 0, sizeof(context));
    context.family = (uint32_t)socket->family;
    context.type = (uint32_t)socket->type;
    context.protocol = (uint32_t)socket->protocol;
    context.source_port = socket->port;
    context.queue = -1;
    if (attach != EBPF_ATTACH_SOCKET_CREATE) {
        write_address(socket->ip, &context.source_ip4, context.source_ip6, socket->family);
    }
    return ask(attach, &context, sizeof(context), socket->cookie);
}

bool ebpf_cgroup_changes_address(uint32_t attach, ebpf_socket_view_t *socket)
{
    if (!ebpf_cgroups_watch(attach)) return true;
    address_context_t context;
    memset(&context, 0, sizeof(context));
    context.family = (uint32_t)socket->family;
    context.socket_family = (uint32_t)socket->family;
    context.type = (uint32_t)socket->type;
    context.protocol = (uint32_t)socket->protocol;
    context.port = net_htons(socket->port);
    write_address(socket->ip, &context.ip4, context.ip6, socket->family);
    const address_context_t before = context;
    if (!ask(attach, &context, sizeof(context), socket->cookie)) return false;
    socket->port = net_ntohs((uint16_t)context.port);
    if (socket->family == FAMILY_V6) {
        if (memcmp(before.ip6, context.ip6, sizeof(before.ip6)) != 0) {
            socket->ip = net_address_intern_scoped(context.ip6);
        }
    } else {
        socket->ip = net_ntohl(context.ip4);
    }
    return true;
}
