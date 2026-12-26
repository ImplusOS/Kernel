#include "Core/Process/Namespace.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Sync/Spinlock.h"

#define ID_MASK 0xFFFFFu

struct uts_namespace {
    uint32_t references;
    char names[2][NAMESPACE_NAME_MAX];
};

static uts_namespace_t g_first = {
    .references = 1u,
    .names = { "implusos", "(none)" },
};
static spinlock_t g_lock;
static uint32_t g_last_id;

static uts_namespace_t *uts_of(const namespace_set_t *set)
{
    return set != NULL && set->uts != NULL ? set->uts : &g_first;
}

uint32_t namespace_new_id(void)
{
    uint32_t id;
    do {
        id = __atomic_add_fetch(&g_last_id, 1u, __ATOMIC_RELAXED) & ID_MASK;
    } while (id == 0u);
    return id;
}

void namespace_set_share(namespace_set_t *to, const namespace_set_t *from)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    if (from->uts != NULL) ++from->uts->references;
    spinlock_unlock(&g_lock);
    irq_restore(flags);
    namespace_set_t held = *to;
    *to = *from;
    if (from->children_get_pid && from->children_init >= 0) to->pid = from->children_pid;
    to->children_get_pid = false;
    namespace_set_drop(&held);
}

void namespace_set_drop(namespace_set_t *set)
{
    uts_namespace_t *uts = set->uts;
    memset(set, 0, sizeof(*set));
    if (uts == NULL) return;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    const bool last = --uts->references == 0u;
    spinlock_unlock(&g_lock);
    irq_restore(flags);
    if (last) free(uts);
}

void namespace_join_uts(namespace_set_t *set, const namespace_set_t *from)
{
    namespace_set_t held = { .uts = set->uts };
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    set->uts = from->uts;
    set->uts_id = from->uts_id;
    if (set->uts != NULL) ++set->uts->references;
    spinlock_unlock(&g_lock);
    irq_restore(flags);
    namespace_set_drop(&held);
}

bool namespace_split_uts(namespace_set_t *set)
{
    uts_namespace_t *own = malloc(sizeof(*own));
    if (own == NULL) return false;
    uts_namespace_t *held = set->uts;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    *own = *uts_of(set);
    own->references = 1u;
    set->uts = own;
    set->uts_id = namespace_new_id();
    const bool last = held != NULL && --held->references == 0u;
    spinlock_unlock(&g_lock);
    irq_restore(flags);
    if (last) free(held);
    return true;
}

void namespace_uts_read(const namespace_set_t *set, uts_name_t which,
                        char out[NAMESPACE_NAME_MAX])
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    memcpy(out, uts_of(set)->names[which], NAMESPACE_NAME_MAX);
    spinlock_unlock(&g_lock);
    irq_restore(flags);
}

void namespace_uts_write(namespace_set_t *set, uts_name_t which, const char *name)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    char *out = uts_of(set)->names[which];
    memset(out, 0, NAMESPACE_NAME_MAX);
    memcpy(out, name, strnlen(name, NAMESPACE_NAME_MAX - 1u));
    spinlock_unlock(&g_lock);
    irq_restore(flags);
}

uint32_t id_map_show(const id_map_t *map, uint32_t outside)
{
    if (map->count == 0u) {
        return outside;
    }
    return outside - map->outside < map->count ? map->inside + (outside - map->outside)
                                               : NAMESPACE_ID_UNKNOWN;
}

uint32_t id_map_real(const id_map_t *map, uint32_t inside)
{
    if (map->count == 0u || inside == UINT32_MAX) {
        return inside;
    }
    return inside - map->inside < map->count ? map->outside + (inside - map->inside)
                                             : NAMESPACE_ID_UNKNOWN;
}
