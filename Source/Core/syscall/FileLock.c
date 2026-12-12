#include "FileLock.h"

#include "Core/sync/Spinlock.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>

typedef struct lock_node {
    struct lock_node *next;
    file_lock_t lock;
} lock_node_t;

/* By file. Few files are locked at a time, and few ranges of each. */
#define FILE_LOCK_BUCKETS 64u
static lock_node_t *g_buckets[FILE_LOCK_BUCKETS];
static uint32_t g_lock_count;
/* Taken with interrupts off, also inside the file table's lock. */
static spinlock_t g_lock;

static lock_node_t **bucket_of(const void *mount, uint64_t id)
{
    uint64_t h = ((uint64_t)(uintptr_t)mount >> 4) ^ id;
    h = (h ^ (h >> 32)) * 0x9E3779B97F4A7C15ull;
    return &g_buckets[(h >> 40) % FILE_LOCK_BUCKETS];
}

static bool same_file(const file_lock_t *a, const file_lock_t *b)
{
    return a->mount == b->mount && a->id == b->id;
}

static bool overlaps(const file_lock_t *a, const file_lock_t *b)
{
    return a->start <= b->end && b->start <= a->end;
}

static bool same_owner(const file_lock_t *a, const file_lock_t *b)
{
    return a->kind == b->kind && a->owner == b->owner;
}

/* Whether `held` keeps `wanted` from being given. */
static bool conflicts(const file_lock_t *held, const file_lock_t *wanted)
{
    return same_file(held, wanted) &&
           (held->kind == FILE_LOCK_FLOCK) == (wanted->kind == FILE_LOCK_FLOCK) &&
           !same_owner(held, wanted) && (held->exclusive || wanted->exclusive) &&
           overlaps(held, wanted);
}

/* Take the range of `lock` out of its owner's locks on the file. *spare is
 * used (and set to NULL) when one of them is cut in two. */
static void cut_out_locked(const file_lock_t *lock, lock_node_t **spare)
{
    lock_node_t **link = bucket_of(lock->mount, lock->id);
    while (*link != NULL) {
        lock_node_t *n = *link;
        if (!same_file(&n->lock, lock) || !same_owner(&n->lock, lock) ||
            !overlaps(&n->lock, lock)) {
            link = &n->next;
            continue;
        }
        const bool head = n->lock.start < lock->start;
        const bool tail = n->lock.end > lock->end;
        if (head && tail) {
            /* Only one can contain the whole range, so one spare will do. */
            lock_node_t *rest = *spare;
            *spare = NULL;
            rest->lock = n->lock;
            rest->lock.start = lock->end + 1u;
            n->lock.end = lock->start - 1u;
            rest->next = n->next;
            n->next = rest;
            ++g_lock_count;
            return;
        }
        if (head) {
            n->lock.end = lock->start - 1u;
        } else if (tail) {
            n->lock.start = lock->end + 1u;
        } else {
            *link = n->next;
            --g_lock_count;
            free(n);
            continue;
        }
        link = &n->next;
    }
}

static const lock_node_t *conflict_locked(const file_lock_t *lock)
{
    const lock_node_t *n = *bucket_of(lock->mount, lock->id);
    while (n != NULL && !conflicts(&n->lock, lock)) n = n->next;
    return n;
}

int file_lock_acquire(const file_lock_t *lock)
{
    lock_node_t *node = (lock_node_t *)malloc(sizeof(*node));
    lock_node_t *spare = (lock_node_t *)malloc(sizeof(*spare));
    if (node == NULL || spare == NULL) {
        free(node);
        free(spare);
        return FILE_LOCK_NO_MEM;
    }
    int rc = 0;
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_lock);
    if (conflict_locked(lock) != NULL) {
        rc = FILE_LOCK_BUSY;
    } else {
        cut_out_locked(lock, &spare);
        lock_node_t **bucket = bucket_of(lock->mount, lock->id);
        node->lock = *lock;
        node->next = *bucket;
        *bucket = node;
        node = NULL;
        __atomic_add_fetch(&g_lock_count, 1u, __ATOMIC_RELEASE);
    }
    spinlock_unlock(&g_lock);
    irq_restore(irq);
    free(node);
    free(spare);
    return rc;
}

int file_lock_release(const file_lock_t *lock)
{
    if (!file_lock_any()) return 0;
    lock_node_t *spare = (lock_node_t *)malloc(sizeof(*spare));
    if (spare == NULL) return FILE_LOCK_NO_MEM;
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_lock);
    cut_out_locked(lock, &spare);
    spinlock_unlock(&g_lock);
    irq_restore(irq);
    free(spare);
    return 0;
}

int file_lock_find_conflict(const file_lock_t *lock, file_lock_t *found)
{
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_lock);
    const lock_node_t *n = conflict_locked(lock);
    if (n != NULL) *found = n->lock;
    spinlock_unlock(&g_lock);
    irq_restore(irq);
    return n != NULL;
}

/* Drop every lock in *bucket that `lock` describes: its owner's, and of its
 * file unless `any_file`. */
static void drop_matching_locked(lock_node_t **bucket, const file_lock_t *lock,
                                 bool any_file)
{
    while (*bucket != NULL) {
        lock_node_t *n = *bucket;
        if (same_owner(&n->lock, lock) && (any_file || same_file(&n->lock, lock))) {
            *bucket = n->next;
            --g_lock_count;
            free(n);
        } else {
            bucket = &n->next;
        }
    }
}

static void drop_all(file_lock_kind_t kind, int32_t owner)
{
    const file_lock_t lock = { .kind = kind, .owner = owner };
    if (!file_lock_any()) return;
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_lock);
    for (uint32_t i = 0u; i < FILE_LOCK_BUCKETS; ++i) {
        drop_matching_locked(&g_buckets[i], &lock, true);
    }
    spinlock_unlock(&g_lock);
    irq_restore(irq);
}

void file_lock_forget_file(const void *mount, uint64_t id, int32_t pid)
{
    const file_lock_t lock = {
        .mount = mount, .id = id, .kind = FILE_LOCK_POSIX, .owner = pid,
    };
    if (!file_lock_any()) return;
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_lock);
    drop_matching_locked(bucket_of(mount, id), &lock, false);
    spinlock_unlock(&g_lock);
    irq_restore(irq);
}

void file_lock_forget_description(int32_t description)
{
    drop_all(FILE_LOCK_OFD, description);
    drop_all(FILE_LOCK_FLOCK, description);
}

void file_lock_forget_process(int32_t pid)
{
    drop_all(FILE_LOCK_POSIX, pid);
}

int file_lock_any(void)
{
    return __atomic_load_n(&g_lock_count, __ATOMIC_ACQUIRE) != 0u;
}
