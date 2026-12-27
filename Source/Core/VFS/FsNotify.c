#include "FsNotify.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "Core/Sync/Spinlock.h"
#include "Core/Syscall/Poll_Wait.h"
#include "Core/VFS/Fanotify.h"
#include "Core/VFS/VFS.h"
#include "Kernel/Status.h"

#define FSNOTIFY_MAX_INSTANCES 256
#define FSNOTIFY_MAX_WATCHES   8192u
#define FSNOTIFY_MAX_QUEUED    16384u
#define FSNOTIFY_PATH_MAX      256u
#define FSNOTIFY_HEADER_BYTES  16u

typedef struct fsnotify_watch {
    struct fsnotify_watch *next;
    int32_t wd;
    uint32_t mask;
    uint32_t path_len;
    char path[];
} fsnotify_watch_t;

typedef struct fsnotify_event {
    struct fsnotify_event *next;
    int32_t wd;
    uint32_t mask;
    uint32_t cookie;
    uint32_t name_len;
    char name[];
} fsnotify_event_t;

typedef struct {
    uint32_t refs;
    int32_t next_wd;
    uint32_t queued;
    uint32_t queued_bytes;
    bool overflowed;
    fsnotify_watch_t *watches;
    fsnotify_event_t *head;
    fsnotify_event_t *tail;
} fsnotify_instance_t;

static fsnotify_instance_t *g_instances[FSNOTIFY_MAX_INSTANCES];
static uint32_t g_watch_count;
static uint32_t g_next_cookie;
static uint32_t g_wake_pending;
static spinlock_t g_fsnotify_lock;

static uint64_t fsnotify_lock(void)
{
    uint64_t flags = irq_save_disable();
    spinlock_lock(&g_fsnotify_lock);
    return flags;
}

static void fsnotify_unlock(uint64_t flags)
{
    spinlock_unlock(&g_fsnotify_lock);
    irq_restore(flags);
}

static fsnotify_instance_t *instance_get_locked(int32_t instance)
{
    if (instance < 0 || instance >= FSNOTIFY_MAX_INSTANCES) {
        return NULL;
    }
    return g_instances[instance];
}

static uint32_t event_name_field(uint32_t name_len)
{
    return name_len == 0u ? 0u : (name_len + 16u) & ~15u;
}

static uint32_t event_bytes(const fsnotify_event_t *event)
{
    return FSNOTIFY_HEADER_BYTES + event_name_field(event->name_len);
}

static bool event_repeats(const fsnotify_event_t *last, int32_t wd, uint32_t mask,
                          uint32_t cookie, const char *name, uint32_t name_len)
{
    return last != NULL && last->wd == wd && last->mask == mask &&
           last->cookie == cookie && last->name_len == name_len &&
           memcmp(last->name, name, name_len) == 0;
}

void fsnotify_wake_later(void)
{
    __atomic_store_n(&g_wake_pending, 1u, __ATOMIC_RELEASE);
}

static void queue_event_locked(fsnotify_instance_t *in, int32_t wd, uint32_t mask,
                               uint32_t cookie, const char *name, uint32_t name_len)
{
    if (event_repeats(in->tail, wd, mask, cookie, name, name_len)) {
        return;
    }
    if (in->queued >= FSNOTIFY_MAX_QUEUED) {
        if (in->overflowed) {
            return;
        }
        in->overflowed = true;
        wd = -1;
        mask = FSNOTIFY_Q_OVERFLOW;
        cookie = 0u;
        name_len = 0u;
    }
    fsnotify_event_t *event =
        (fsnotify_event_t *)malloc(sizeof(*event) + (size_t)name_len + 1u);
    if (event == NULL) {
        return;
    }
    event->next = NULL;
    event->wd = wd;
    event->mask = mask;
    event->cookie = cookie;
    event->name_len = name_len;
    if (name_len != 0u) {
        memcpy(event->name, name, name_len);
    }
    event->name[name_len] = '\0';

    if (in->tail != NULL) {
        in->tail->next = event;
    } else {
        in->head = event;
    }
    in->tail = event;
    ++in->queued;
    in->queued_bytes += event_bytes(event);
    fsnotify_wake_later();
}

static void drop_watch_locked(fsnotify_instance_t *in, fsnotify_watch_t **link)
{
    fsnotify_watch_t *watch = *link;
    *link = watch->next;
    queue_event_locked(in, watch->wd, FSNOTIFY_IGNORED, 0u, "", 0u);
    free(watch);
    __atomic_sub_fetch(&g_watch_count, 1u, __ATOMIC_RELEASE);
}

static uint32_t parent_length(const char *path, uint32_t len, const char **name_out)
{
    uint32_t slash = len;
    while (slash > 0u && path[slash - 1u] != '/') {
        --slash;
    }
    *name_out = path + slash;
    return slash <= 1u ? slash : slash - 1u;
}

static bool canonical_path(const char *path, char out[FSNOTIFY_PATH_MAX], uint32_t *len_out)
{
    size_t len = path != NULL ? strlen(path) : 0u;
    if (len == 0u || len >= FSNOTIFY_PATH_MAX) {
        return false;
    }
    memcpy(out, path, len + 1u);
    vfs_canonicalize_path(out);
    len = strlen(out);
    while (len > 1u && out[len - 1u] == '/') {
        out[--len] = '\0';
    }
    *len_out = (uint32_t)len;
    return len != 0u;
}

static void deliver_locked(const char *path, uint32_t len, uint32_t child_mask,
                           uint32_t self_mask, uint32_t cookie, bool is_dir)
{
    const char *name;
    const uint32_t parent_len = parent_length(path, len, &name);
    const uint32_t name_len = (uint32_t)(path + len - name);
    const uint32_t dir_bit = is_dir ? FSNOTIFY_ISDIR : 0u;

    for (int32_t i = 0; i < FSNOTIFY_MAX_INSTANCES; ++i) {
        fsnotify_instance_t *in = g_instances[i];
        if (in == NULL) {
            continue;
        }
        fsnotify_watch_t **link = &in->watches;
        while (*link != NULL) {
            fsnotify_watch_t *watch = *link;
            uint32_t hit = 0u;
            if (name_len != 0u && watch->path_len == parent_len &&
                memcmp(watch->path, path, parent_len) == 0) {
                hit = child_mask & watch->mask;
                if (hit != 0u) {
                    queue_event_locked(in, watch->wd, hit | dir_bit, cookie, name, name_len);
                }
            } else if (watch->path_len == len && memcmp(watch->path, path, len) == 0) {
                hit = self_mask & watch->mask;
                if (hit != 0u) {
                    const uint32_t bit =
                        (hit & (FSNOTIFY_DELETE_SELF | FSNOTIFY_MOVE_SELF)) != 0u ? 0u : dir_bit;
                    queue_event_locked(in, watch->wd, hit | bit, 0u, "", 0u);
                }
                if ((self_mask & FSNOTIFY_DELETE_SELF) != 0u) {
                    drop_watch_locked(in, link);
                    continue;
                }
            }
            if (hit != 0u && (watch->mask & FSNOTIFY_ONESHOT) != 0u) {
                drop_watch_locked(in, link);
                continue;
            }
            link = &watch->next;
        }
    }
}

static bool is_watched(void)
{
    return __atomic_load_n(&g_watch_count, __ATOMIC_ACQUIRE) != 0u;
}

bool fsnotify_active(void)
{
    return is_watched() || fanotify_active();
}

void fsnotify_wake_readers(void)
{
    if (__atomic_load_n(&g_wake_pending, __ATOMIC_ACQUIRE) != 0u &&
        __atomic_exchange_n(&g_wake_pending, 0u, __ATOMIC_ACQ_REL) != 0u) {
        poll_wait_notify();
    }
    fanotify_wake_askers();
}

static void tell_watchers(const char *path, uint32_t mask, bool is_dir)
{
    char canonical[FSNOTIFY_PATH_MAX];
    uint32_t len;
    if (!is_watched() || !canonical_path(path, canonical, &len)) {
        return;
    }
    const uint32_t self_mask =
        mask & ~(FSNOTIFY_CREATE | FSNOTIFY_DELETE | FSNOTIFY_MOVED_FROM | FSNOTIFY_MOVED_TO);
    uint64_t flags = fsnotify_lock();
    deliver_locked(canonical, len, mask, self_mask, 0u, is_dir);
    fsnotify_unlock(flags);
}

void fsnotify_emit(const char *path, uint32_t mask, bool is_dir)
{
    tell_watchers(path, mask, is_dir);
    fanotify_event(path, mask, is_dir);
}

void fsnotify_emit_device(const char *path, uint32_t mask)
{
    tell_watchers(path, mask, false);
}

void fsnotify_emit_removed(const char *path, bool is_dir)
{
    char canonical[FSNOTIFY_PATH_MAX];
    uint32_t len;
    fanotify_removed(path, is_dir);
    if (!is_watched() || !canonical_path(path, canonical, &len)) {
        return;
    }
    uint64_t flags = fsnotify_lock();
    if (!is_dir) {
        deliver_locked(canonical, len, 0u, FSNOTIFY_ATTRIB, 0u, false);
    }
    deliver_locked(canonical, len, FSNOTIFY_DELETE, FSNOTIFY_DELETE_SELF, 0u, is_dir);
    fsnotify_unlock(flags);
}

static void move_watches_locked(const char *old_path, uint32_t old_len,
                                const char *new_path, uint32_t new_len)
{
    for (int32_t i = 0; i < FSNOTIFY_MAX_INSTANCES; ++i) {
        fsnotify_instance_t *in = g_instances[i];
        if (in == NULL) {
            continue;
        }
        for (fsnotify_watch_t **link = &in->watches; *link != NULL; link = &(*link)->next) {
            fsnotify_watch_t *watch = *link;
            if (watch->path_len < old_len || memcmp(watch->path, old_path, old_len) != 0 ||
                (watch->path_len > old_len && watch->path[old_len] != '/')) {
                continue;
            }
            const uint32_t rest = watch->path_len - old_len;
            fsnotify_watch_t *moved =
                (fsnotify_watch_t *)malloc(sizeof(*moved) + (size_t)new_len + rest + 1u);
            if (moved == NULL) {
                continue;
            }
            moved->next = watch->next;
            moved->wd = watch->wd;
            moved->mask = watch->mask;
            moved->path_len = new_len + rest;
            memcpy(moved->path, new_path, new_len);
            memcpy(moved->path + new_len, watch->path + old_len, (size_t)rest + 1u);
            *link = moved;
            free(watch);
        }
    }
}

void fsnotify_emit_renamed(const char *old_path, const char *new_path, bool is_dir,
                           bool replaced)
{
    char from[FSNOTIFY_PATH_MAX];
    char to[FSNOTIFY_PATH_MAX];
    uint32_t from_len;
    uint32_t to_len;
    fanotify_renamed(old_path, new_path, is_dir, replaced);
    if (!is_watched() || !canonical_path(old_path, from, &from_len) ||
        !canonical_path(new_path, to, &to_len)) {
        return;
    }
    if (from_len == to_len && memcmp(from, to, from_len) == 0) {
        return;
    }
    uint64_t flags = fsnotify_lock();
    if (++g_next_cookie == 0u) {
        ++g_next_cookie;
    }
    const uint32_t cookie = g_next_cookie;
    deliver_locked(from, from_len, FSNOTIFY_MOVED_FROM, 0u, cookie, is_dir);
    deliver_locked(to, to_len, FSNOTIFY_MOVED_TO, FSNOTIFY_DELETE_SELF, cookie, is_dir);
    deliver_locked(from, from_len, 0u, FSNOTIFY_MOVE_SELF, 0u, is_dir);
    move_watches_locked(from, from_len, to, to_len);
    fsnotify_unlock(flags);
}

int32_t fsnotify_create(void)
{
    fsnotify_instance_t *in = (fsnotify_instance_t *)malloc(sizeof(*in));
    if (in == NULL) {
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }
    memset(in, 0, sizeof(*in));
    in->refs = 1u;
    in->next_wd = 1;

    int32_t result = (int32_t)OS_STATUS_LIMIT_REACHED;
    uint64_t flags = fsnotify_lock();
    for (int32_t i = 0; i < FSNOTIFY_MAX_INSTANCES; ++i) {
        if (g_instances[i] == NULL) {
            g_instances[i] = in;
            result = i;
            break;
        }
    }
    fsnotify_unlock(flags);
    if (result < 0) {
        free(in);
    }
    return result;
}

void fsnotify_retain(int32_t instance)
{
    uint64_t flags = fsnotify_lock();
    fsnotify_instance_t *in = instance_get_locked(instance);
    if (in != NULL) {
        ++in->refs;
    }
    fsnotify_unlock(flags);
}

void fsnotify_release(int32_t instance)
{
    uint64_t flags = fsnotify_lock();
    fsnotify_instance_t *in = instance_get_locked(instance);
    if (in == NULL || --in->refs != 0u) {
        fsnotify_unlock(flags);
        return;
    }
    g_instances[instance] = NULL;
    fsnotify_unlock(flags);

    while (in->watches != NULL) {
        fsnotify_watch_t *watch = in->watches;
        in->watches = watch->next;
        free(watch);
        __atomic_sub_fetch(&g_watch_count, 1u, __ATOMIC_RELEASE);
    }
    while (in->head != NULL) {
        fsnotify_event_t *event = in->head;
        in->head = event->next;
        free(event);
    }
    free(in);
}

int32_t fsnotify_add_watch(int32_t instance, const char *path, uint32_t mask)
{
    char canonical[FSNOTIFY_PATH_MAX];
    uint32_t len;
    if ((mask & FSNOTIFY_ALL_EVENTS) == 0u ||
        (mask & (FSNOTIFY_MASK_ADD | FSNOTIFY_MASK_CREATE)) ==
            (FSNOTIFY_MASK_ADD | FSNOTIFY_MASK_CREATE) ||
        !canonical_path(path, canonical, &len)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    const uint32_t kept = mask & (FSNOTIFY_ALL_EVENTS | FSNOTIFY_ONESHOT | FSNOTIFY_EXCL_UNLINK);

    fsnotify_watch_t *fresh = (fsnotify_watch_t *)malloc(sizeof(*fresh) + (size_t)len + 1u);
    if (fresh == NULL) {
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }

    int32_t result;
    uint64_t flags = fsnotify_lock();
    fsnotify_instance_t *in = instance_get_locked(instance);
    fsnotify_watch_t *watch = in != NULL ? in->watches : NULL;
    while (watch != NULL &&
           (watch->path_len != len || memcmp(watch->path, canonical, len) != 0)) {
        watch = watch->next;
    }
    if (in == NULL) {
        result = (int32_t)OS_STATUS_INVALID_ARG;
    } else if (watch != NULL && (mask & FSNOTIFY_MASK_CREATE) != 0u) {
        result = (int32_t)OS_STATUS_ALREADY_EXISTS;
    } else if (watch != NULL) {
        watch->mask = (mask & FSNOTIFY_MASK_ADD) != 0u ? watch->mask | kept : kept;
        result = watch->wd;
    } else if (g_watch_count >= FSNOTIFY_MAX_WATCHES) {
        result = (int32_t)OS_STATUS_NO_SPACE;
    } else {
        fresh->wd = in->next_wd++;
        fresh->mask = kept;
        fresh->path_len = len;
        memcpy(fresh->path, canonical, (size_t)len + 1u);
        fresh->next = in->watches;
        in->watches = fresh;
        result = fresh->wd;
        fresh = NULL;
        __atomic_add_fetch(&g_watch_count, 1u, __ATOMIC_RELEASE);
    }
    fsnotify_unlock(flags);
    free(fresh);
    return result;
}

int32_t fsnotify_remove_watch(int32_t instance, int32_t wd)
{
    int32_t result = (int32_t)OS_STATUS_INVALID_ARG;
    uint64_t flags = fsnotify_lock();
    fsnotify_instance_t *in = instance_get_locked(instance);
    if (in != NULL) {
        for (fsnotify_watch_t **link = &in->watches; *link != NULL; link = &(*link)->next) {
            if ((*link)->wd == wd) {
                drop_watch_locked(in, link);
                result = 0;
                break;
            }
        }
    }
    fsnotify_unlock(flags);
    fsnotify_wake_readers();
    return result;
}

int64_t fsnotify_read(int32_t instance, uint8_t *buffer, uint64_t length)
{
    uint64_t done = 0u;
    int64_t result = (int64_t)OS_STATUS_WOULD_BLOCK;
    uint64_t flags = fsnotify_lock();
    fsnotify_instance_t *in = instance_get_locked(instance);
    if (in == NULL) {
        result = (int64_t)OS_STATUS_INVALID_ARG;
    }
    while (in != NULL && in->head != NULL) {
        fsnotify_event_t *event = in->head;
        const uint32_t bytes = event_bytes(event);
        if (length - done < bytes) {
            if (done == 0u) {
                result = (int64_t)OS_STATUS_INVALID_ARG;
            }
            break;
        }
        const uint32_t name_field = event_name_field(event->name_len);
        const uint32_t header[4] = {
            (uint32_t)event->wd, event->mask, event->cookie, name_field
        };
        memcpy(buffer + done, header, sizeof(header));
        if (name_field != 0u) {
            memset(buffer + done + sizeof(header), 0, name_field);
            memcpy(buffer + done + sizeof(header), event->name, event->name_len);
        }
        done += bytes;

        in->head = event->next;
        if (in->head == NULL) {
            in->tail = NULL;
        }
        --in->queued;
        in->queued_bytes -= bytes;
        if (event->mask == FSNOTIFY_Q_OVERFLOW) {
            in->overflowed = false;
        }
        free(event);
    }
    fsnotify_unlock(flags);
    return done != 0u ? (int64_t)done : result;
}

uint32_t fsnotify_pending_bytes(int32_t instance)
{
    uint64_t flags = fsnotify_lock();
    const fsnotify_instance_t *in = instance_get_locked(instance);
    const uint32_t bytes = in != NULL ? in->queued_bytes : 0u;
    fsnotify_unlock(flags);
    return bytes;
}
