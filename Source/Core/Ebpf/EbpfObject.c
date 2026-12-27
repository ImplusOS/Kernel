#include "Core/Ebpf/EbpfTypes.h"

#include "Core/Sync/Spinlock.h"
#include "Interfaces/HAL_CPU.h"

static spinlock_t g_lock;
static ebpf_object_t *g_objects[EBPF_OBJECT_KINDS];
static ebpf_object_t *g_late;
static uint32_t g_last_id[EBPF_OBJECT_KINDS];

static uint64_t objects_lock(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    return flags;
}

static void objects_unlock(uint64_t flags)
{
    spinlock_unlock(&g_lock);
    irq_restore(flags);
}

void ebpf_object_add(ebpf_object_t *object, ebpf_kind_t kind)
{
    object->kind = kind;
    object->refs = 1u;
    object->user_refs = 1u;
    const uint64_t flags = objects_lock();
    object->id = ++g_last_id[kind];
    ebpf_object_t **at = &g_objects[kind];
    while (*at != NULL) at = &(*at)->next;
    object->next = NULL;
    *at = object;
    objects_unlock(flags);
}

void ebpf_object_hold(ebpf_object_t *object, bool by_user)
{
    const uint64_t flags = objects_lock();
    ++object->refs;
    if (by_user) ++object->user_refs;
    objects_unlock(flags);
}

void ebpf_object_drop(ebpf_object_t *object, bool by_user)
{
    if (object == NULL) return;
    uint64_t flags = objects_lock();
    const bool unused = by_user && --object->user_refs == 0u;
    objects_unlock(flags);
    if (unused && object->end_use != NULL) object->end_use(object);
    flags = objects_lock();
    const bool last = --object->refs == 0u;
    for (ebpf_object_t **at = &g_objects[object->kind]; last && *at != NULL; at = &(*at)->next) {
        if (*at == object) {
            *at = object->next;
            break;
        }
    }
    objects_unlock(flags);
    if (last) object->destroy(object);
}

void ebpf_object_drop_later(ebpf_object_t *object)
{
    const uint64_t flags = objects_lock();
    const bool last = object->refs == 1u;
    if (!last) --object->refs;
    for (ebpf_object_t **at = &g_objects[object->kind]; last && *at != NULL; at = &(*at)->next) {
        if (*at == object) {
            *at = object->next;
            break;
        }
    }
    if (last) {
        object->next = g_late;
        g_late = object;
    }
    objects_unlock(flags);
}

void ebpf_objects_collect(void)
{
    if (__atomic_load_n(&g_late, __ATOMIC_RELAXED) == NULL) return;
    const uint64_t flags = objects_lock();
    ebpf_object_t *object = g_late;
    g_late = NULL;
    objects_unlock(flags);
    while (object != NULL) {
        ebpf_object_t *next = object->next;
        object->destroy(object);
        object = next;
    }
}

ebpf_object_t *ebpf_object_take(ebpf_kind_t kind, uint32_t id, bool by_user)
{
    const uint64_t flags = objects_lock();
    ebpf_object_t *object = g_objects[kind];
    while (object != NULL && object->id != id) object = object->next;
    if (object != NULL) {
        ++object->refs;
        if (by_user) ++object->user_refs;
    }
    objects_unlock(flags);
    return object;
}

uint32_t ebpf_object_following(ebpf_kind_t kind, uint32_t id)
{
    const uint64_t flags = objects_lock();
    const ebpf_object_t *object = g_objects[kind];
    while (object != NULL && object->id <= id) object = object->next;
    const uint32_t found = object != NULL ? object->id : 0u;
    objects_unlock(flags);
    return found;
}
