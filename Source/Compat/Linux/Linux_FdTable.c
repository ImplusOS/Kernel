#include "Linux_FdTable.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "Kernel/Config.h"
#include "Core/Syscall/Syscall_File.h"
#include "Debug/Serial/Serial.h"

#define LXFD_EMPTY (-1)

#define LXFD_NOFILE_DEFAULT 1024u

typedef struct {
    int32_t cap;
    uint32_t nofile_cur;
    uint32_t nofile_max;
    int32_t *global;
    uint8_t *cloexec;
    int32_t *held;
    uint32_t held_count;
    uint32_t held_capacity;
} lxfd_table_t;

#define LXFD_FIRST_HELD 32u

static lxfd_table_t *g_lxfd[OS_CONFIG_PROCESS_MAX_COUNT];
static spinlock_t g_lxfd_lock;
static volatile uint8_t g_lxfd_lock_ready;

static uint64_t lxfd_lock(void)
{
    uint64_t flags = irq_save_disable();
    if (!g_lxfd_lock_ready) {
        spinlock_init(&g_lxfd_lock);
        g_lxfd_lock_ready = 1u;
    }
    spinlock_lock(&g_lxfd_lock);
    return flags;
}

static void lxfd_unlock(uint64_t flags)
{
    spinlock_unlock(&g_lxfd_lock);
    irq_restore(flags);
}

static int32_t lxfd_owner_of(int32_t pid)
{
    int32_t owner = process_memory_owner_pid_of(pid);
    if (owner < 0 || owner >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        return -1;
    }
    return owner;
}

static void lxfd_free_table(lxfd_table_t *t)
{
    if (t != NULL) {
        free(t->global);
        free(t->cloexec);
        free(t->held);
        free(t);
    }
}

static lxfd_table_t *lxfd_alloc_table(int32_t cap)
{
    lxfd_table_t *t = (lxfd_table_t *)malloc(sizeof(lxfd_table_t));
    if (t == NULL) {
        return NULL;
    }
    t->global = (int32_t *)malloc((size_t)cap * sizeof(int32_t));
    t->cloexec = (uint8_t *)malloc((size_t)cap / 8u);
    if (t->global == NULL || t->cloexec == NULL) {
        lxfd_free_table(t);
        return NULL;
    }
    t->held = NULL;
    t->held_count = 0u;
    t->held_capacity = 0u;
    t->cap = cap;
    t->nofile_cur = LXFD_NOFILE_DEFAULT;
    t->nofile_max = LXFD_MAX;
    for (int32_t i = 0; i < cap; ++i) {
        t->global[i] = LXFD_EMPTY;
    }
    memset(t->cloexec, 0, (size_t)cap / 8u);
    return t;
}

static lxfd_table_t *lxfd_new_table(void)
{
    lxfd_table_t *t = lxfd_alloc_table((int32_t)LXFD_NOFILE_DEFAULT);
    if (t == NULL) {
        return NULL;
    }
    t->global[0] = 0;
    t->global[1] = 1;
    t->global[2] = 2;
    return t;
}

static int lxfd_grow_locked(lxfd_table_t *t, int32_t ufd)
{
    if (ufd < t->cap) {
        return 0;
    }
    if (ufd < 0 || (uint32_t)ufd >= t->nofile_cur) {
        return -1;
    }
    int32_t cap = t->cap;
    while (cap <= ufd) {
        cap *= 2;
    }
    if (cap > (int32_t)LXFD_MAX) {
        cap = (int32_t)LXFD_MAX;
    }
    int32_t *global = (int32_t *)malloc((size_t)cap * sizeof(int32_t));
    uint8_t *cloexec = (uint8_t *)malloc((size_t)cap / 8u);
    if (global == NULL || cloexec == NULL) {
        free(global);
        free(cloexec);
        return -1;
    }
    memcpy(global, t->global, (size_t)t->cap * sizeof(int32_t));
    for (int32_t i = t->cap; i < cap; ++i) {
        global[i] = LXFD_EMPTY;
    }
    memcpy(cloexec, t->cloexec, (size_t)t->cap / 8u);
    memset(cloexec + t->cap / 8, 0, (size_t)(cap - t->cap) / 8u);
    free(t->global);
    free(t->cloexec);
    t->global = global;
    t->cloexec = cloexec;
    t->cap = cap;
    return 0;
}

static lxfd_table_t *lxfd_current_locked(void)
{
    int32_t owner = lxfd_owner_of(process_get_current_pid());
    if (owner < 0) {
        return NULL;
    }
    if (g_lxfd[owner] == NULL) {
        g_lxfd[owner] = lxfd_new_table();
    }
    return g_lxfd[owner];
}

static int lxfd_cloexec_test(const lxfd_table_t *t, int32_t ufd)
{
    return (t->cloexec[ufd >> 3] & (uint8_t)(1u << (ufd & 7))) != 0u;
}

static void lxfd_cloexec_put(lxfd_table_t *t, int32_t ufd, int on)
{
    uint8_t bit = (uint8_t)(1u << (ufd & 7));
    if (on) {
        t->cloexec[ufd >> 3] |= bit;
    } else {
        t->cloexec[ufd >> 3] &= (uint8_t)~bit;
    }
}

static int32_t lxfd_refs_locked(const lxfd_table_t *t, int32_t global)
{
    int32_t n = 0;
    for (int32_t i = 0; i < t->cap; ++i) {
        if (t->global[i] == global) {
            ++n;
        }
    }
    for (uint32_t i = 0; i < t->held_count; ++i) {
        n += t->held[i] == global ? 1 : 0;
    }
    return n;
}

static bool lxfd_hold_locked(lxfd_table_t *t, int32_t global)
{
    if (t->held_count == t->held_capacity) {
        const uint32_t capacity = t->held_capacity != 0u ? t->held_capacity * 2u
                                                         : LXFD_FIRST_HELD;
        int32_t *grown = (int32_t *)malloc((size_t)capacity * sizeof(int32_t));
        if (grown == NULL) {
            return false;
        }
        if (t->held_count != 0u) {
            memcpy(grown, t->held, (size_t)t->held_count * sizeof(int32_t));
        }
        free(t->held);
        t->held = grown;
        t->held_capacity = capacity;
    }
    t->held[t->held_count++] = global;
    return true;
}

void lxfd_fork(int32_t parent_pid, int32_t child_pid)
{
    int32_t parent = lxfd_owner_of(parent_pid);
    if (parent < 0 || child_pid < 0 ||
        child_pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        return;
    }

    uint64_t flags = lxfd_lock();
    lxfd_table_t *stale = g_lxfd[child_pid];
    g_lxfd[child_pid] = NULL;
    const lxfd_table_t *from = g_lxfd[parent];
    if (from != NULL) {
        lxfd_table_t *fresh = lxfd_alloc_table(from->cap);
        if (fresh != NULL) {
            memcpy(fresh->global, from->global, (size_t)from->cap * sizeof(int32_t));
            memcpy(fresh->cloexec, from->cloexec, (size_t)from->cap / 8u);
            fresh->nofile_cur = from->nofile_cur;
            fresh->nofile_max = from->nofile_max;
            g_lxfd[child_pid] = fresh;
        }
    }
    lxfd_unlock(flags);

    lxfd_free_table(stale);
}

int32_t lxfd_give_stdio(int32_t child_pid, const int32_t stdio[3])
{
    if (child_pid < 0 || child_pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        return -1;
    }
    lxfd_table_t *fresh = lxfd_new_table();
    if (fresh == NULL) {
        return -1;
    }
    for (int32_t i = 0; i < 3; ++i) {
        if (stdio[i] < 0) continue;
        if (syscall_file_share_with(stdio[i], child_pid) < 0) {
            for (int32_t j = 0; j < i; ++j) {
                if (stdio[j] >= 0) syscall_file_unshare_with(stdio[j], child_pid);
            }
            lxfd_free_table(fresh);
            return -1;
        }
        fresh->global[i] = stdio[i];
    }
    uint64_t flags = lxfd_lock();
    lxfd_table_t *stale = g_lxfd[child_pid];
    g_lxfd[child_pid] = fresh;
    lxfd_unlock(flags);
    lxfd_free_table(stale);
    return 0;
}

void lxfd_release_process(int32_t pid, void (*on_ref)(int32_t global))
{
    if (pid < 0 || pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        return;
    }
    uint64_t flags = lxfd_lock();
    lxfd_table_t *t = g_lxfd[pid];
    g_lxfd[pid] = NULL;
    lxfd_unlock(flags);
    if (t == NULL) {
        return;
    }
    if (on_ref != NULL) {
        for (int32_t i = 0; i < t->cap; ++i) {
            int32_t g = t->global[i];
            if (g == LXFD_EMPTY) {
                continue;
            }

            for (int32_t j = i + 1; j < t->cap; ++j) {
                if (t->global[j] == g) {
                    t->global[j] = LXFD_EMPTY;
                }
            }
            on_ref(g);
        }
    }
    lxfd_free_table(t);
}

int32_t lxfd_get(int32_t ufd)
{
    if (ufd < 0 || ufd >= (int32_t)LXFD_MAX) {
        return -1;
    }
    uint64_t flags = lxfd_lock();
    lxfd_table_t *t = lxfd_current_locked();
    int32_t g = (t != NULL && ufd < t->cap) ? t->global[ufd] : -1;
    lxfd_unlock(flags);
    return g;
}

int32_t lxfd_get_for(int32_t pid, int32_t ufd)
{
    if (ufd < 0 || ufd >= (int32_t)LXFD_MAX) {
        return -1;
    }
    int32_t owner = lxfd_owner_of(pid);
    if (owner < 0) {
        return -1;
    }
    uint64_t flags = lxfd_lock();
    const lxfd_table_t *t = g_lxfd[owner];
    int32_t g = (t != NULL && ufd < t->cap) ? t->global[ufd] : -1;
    lxfd_unlock(flags);
    return g;
}

static int32_t g_lxfd_report_copy[LXFD_MAX];
static volatile uint32_t g_lxfd_report_busy;

static void lxfd_report_full(int32_t pid)
{
    static uint32_t failures;
    if (failures++ % 256u != 0u ||
        __atomic_exchange_n(&g_lxfd_report_busy, 1u, __ATOMIC_ACQUIRE) != 0u) {
        return;
    }
    uint64_t flags = lxfd_lock();
    lxfd_table_t *t = lxfd_current_locked();
    int32_t count = 0;
    uint32_t limit = 0u;
    if (t != NULL) {
        count = t->cap;
        limit = t->nofile_cur;
        memcpy(g_lxfd_report_copy, t->global, (size_t)count * sizeof(int32_t));
    }
    lxfd_unlock(flags);
    if (t == NULL) {
        __atomic_store_n(&g_lxfd_report_busy, 0u, __ATOMIC_RELEASE);
        return;
    }

    uint32_t n[15];
    memset(n, 0, sizeof(n));

    const char *mnt[4] = {NULL, NULL, NULL, NULL};
    uint32_t mnt_n[5] = {0u, 0u, 0u, 0u, 0u};
    uint32_t sz_n[4] = {0u, 0u, 0u, 0u};
    for (int32_t i = 0; i < count; ++i) {
        const int32_t g = g_lxfd_report_copy[i];
        if (g == LXFD_EMPTY) continue;
        if ((g >= 512 && g < 768) || (g >= 0x9000 && g < 0xA000)) { ++n[8]; continue; }
        if ((g >= 768 && g < 1024) || (g >= 0x8000 && g < 0x9000)) { ++n[9]; continue; }
        if (g >= 0x4000 && g < 0x5000) { ++n[10]; continue; }
        if (g >= 0x5000 && g < 0x6000) { ++n[11]; continue; }
        if (g >= 0x6000 && g < 0x7000) { ++n[12]; continue; }
        if (g >= 0x7000 && g < 0x8000) { ++n[13]; continue; }
        const char *prefix = NULL;
        uint64_t size = 0u;
        const char kind = syscall_file_debug_kind(g, &prefix, &size);
        if (kind == 'f' || kind == 't') {
            int slot = 4;
            for (int m = 0; m < 4; ++m) {
                if (mnt[m] == NULL) { mnt[m] = prefix != NULL ? prefix : "?"; slot = m; break; }
                if (prefix != NULL && strcmp(mnt[m], prefix) == 0) { slot = m; break; }
            }
            ++mnt_n[slot];
            ++sz_n[size == 0u ? 0 : size <= 65536u ? 1 : size <= 1048576u ? 2 : 3];
        }
        switch (kind) {
        case 'f': ++n[0]; break;
        case 't': ++n[1]; break;
        case 'd': ++n[2]; break;
        case 'r': case 'w': ++n[3]; break;
        case 'T': ++n[4]; break;
        case 'm': ++n[5]; break;
        case 's': ++n[6]; break;
        case 0: ++n[14]; break;
        default: ++n[7]; break;
        }
    }
    __atomic_store_n(&g_lxfd_report_busy, 0u, __ATOMIC_RELEASE);
    char line[240];
    snprintf(line, sizeof(line),
             "[OS] [FD] pid %d: all %u descriptors in use (%u failures): file %u tmpfs %u "
             "dir %u pipe %u timerfd %u memfd %u signalfd %u inet %u unix %u epoll %u "
             "eventfd %u drm %u evdev %u other %u stale %u\n",
             pid, limit, failures, n[0], n[1], n[2], n[3], n[4], n[5], n[6],
             n[8], n[9], n[10], n[11], n[12], n[13], n[7], n[14]);
    serial_write_string(line);
    snprintf(line, sizeof(line),
             "[OS] [FD]   files by mount: '%s' %u, '%s' %u, '%s' %u, '%s' %u, more %u;"
             " by size: 0 %u, <=64K %u, <=1M %u, >1M %u\n",
             mnt[0] ? mnt[0] : "-", mnt_n[0], mnt[1] ? mnt[1] : "-", mnt_n[1],
             mnt[2] ? mnt[2] : "-", mnt_n[2], mnt[3] ? mnt[3] : "-", mnt_n[3], mnt_n[4],
             sz_n[0], sz_n[1], sz_n[2], sz_n[3]);
    serial_write_string(line);
}

int32_t lxfd_install(int32_t global, int cloexec, int32_t min_ufd)
{
    if (min_ufd < 0) {
        min_ufd = 0;
    }
    uint64_t flags = lxfd_lock();
    lxfd_table_t *t = lxfd_current_locked();
    int32_t result = -24;
    int full = 0;
    if (t != NULL && (uint32_t)min_ufd < t->nofile_cur) {
        const int32_t limit = (int32_t)t->nofile_cur;
        const int32_t end = t->cap < limit ? t->cap : limit;
        for (int32_t i = min_ufd; i < end; ++i) {
            if (t->global[i] == LXFD_EMPTY) {
                result = i;
                break;
            }
        }
        if (result < 0) {
            const int32_t want = min_ufd > t->cap ? min_ufd : t->cap;
            if (want < limit && lxfd_grow_locked(t, want) == 0) {
                result = want;
            } else {
                full = (want >= limit);
            }
        }
        if (result >= 0) {
            t->global[result] = global;
            lxfd_cloexec_put(t, result, cloexec);
        }
    }
    lxfd_unlock(flags);
    if (full) {
        lxfd_report_full(process_get_current_pid());
    }
    return result;
}

int32_t lxfd_count(int32_t global)
{
    uint64_t flags = lxfd_lock();
    lxfd_table_t *t = lxfd_current_locked();
    int32_t n = (t != NULL) ? lxfd_refs_locked(t, global) : 0;
    lxfd_unlock(flags);
    return n;
}

int32_t lxfd_set(int32_t ufd, int32_t global, int cloexec,
                 int32_t *replaced, int *replaced_last)
{
    *replaced = -1;
    *replaced_last = 0;
    if (ufd < 0 || ufd >= (int32_t)LXFD_MAX) {
        return -9;
    }
    uint64_t flags = lxfd_lock();
    lxfd_table_t *t = lxfd_current_locked();
    if (t == NULL) {
        lxfd_unlock(flags);
        return -12;
    }

    if ((uint32_t)ufd >= t->nofile_cur) {
        lxfd_unlock(flags);
        return -9;
    }
    if (lxfd_grow_locked(t, ufd) != 0) {
        lxfd_unlock(flags);
        return -12;
    }
    int32_t old = t->global[ufd];
    t->global[ufd] = global;
    lxfd_cloexec_put(t, ufd, cloexec);
    if (old != LXFD_EMPTY && old != global) {
        *replaced = old;
        *replaced_last = (lxfd_refs_locked(t, old) == 0);
    }
    lxfd_unlock(flags);
    return ufd;
}

int lxfd_remove(int32_t ufd, int32_t *global_out)
{
    *global_out = -1;
    if (ufd < 0) {
        return -9;
    }
    uint64_t flags = lxfd_lock();
    lxfd_table_t *t = lxfd_current_locked();
    int rc = -9;
    if (t != NULL && ufd < t->cap && t->global[ufd] != LXFD_EMPTY) {
        int32_t g = t->global[ufd];
        t->global[ufd] = LXFD_EMPTY;
        lxfd_cloexec_put(t, ufd, 0);
        *global_out = g;
        rc = (lxfd_refs_locked(t, g) == 0) ? 1 : 0;
    }
    lxfd_unlock(flags);
    return rc;
}

int lxfd_get_cloexec(int32_t ufd)
{
    if (ufd < 0) {
        return -9;
    }
    uint64_t flags = lxfd_lock();
    lxfd_table_t *t = lxfd_current_locked();
    int rc = -9;
    if (t != NULL && ufd < t->cap && t->global[ufd] != LXFD_EMPTY) {
        rc = lxfd_cloexec_test(t, ufd);
    }
    lxfd_unlock(flags);
    return rc;
}

int lxfd_set_cloexec(int32_t ufd, int on)
{
    if (ufd < 0) {
        return -9;
    }
    uint64_t flags = lxfd_lock();
    lxfd_table_t *t = lxfd_current_locked();
    int rc = -9;
    if (t != NULL && ufd < t->cap && t->global[ufd] != LXFD_EMPTY) {
        lxfd_cloexec_put(t, ufd, on);
        rc = 0;
    }
    lxfd_unlock(flags);
    return rc;
}

int lxfd_table_exists(int32_t owner_pid)
{
    if (owner_pid < 0 || owner_pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        return 0;
    }
    return __atomic_load_n(&g_lxfd[owner_pid], __ATOMIC_ACQUIRE) != NULL;
}

void lxfd_exec_close_cloexec(void (*closer)(int32_t global))
{

    int32_t doomed[64];
    for (;;) {
        uint32_t count = 0;
        uint64_t flags = lxfd_lock();
        lxfd_table_t *t = lxfd_current_locked();
        if (t != NULL) {
            for (int32_t i = 0; i < t->cap && count < 64u; ++i) {
                if (t->global[i] == LXFD_EMPTY || !lxfd_cloexec_test(t, i)) {
                    continue;
                }
                int32_t g = t->global[i];
                t->global[i] = LXFD_EMPTY;
                lxfd_cloexec_put(t, i, 0);
                if (lxfd_refs_locked(t, g) == 0) {
                    doomed[count++] = g;
                }
            }
        }
        lxfd_unlock(flags);
        for (uint32_t i = 0; i < count; ++i) {
            if (closer != NULL) {
                closer(doomed[i]);
            }
        }
        if (count < 64u) {
            return;
        }
    }
}

int32_t lxfd_next_open(int32_t pid, int32_t after)
{
    int32_t owner = lxfd_owner_of(pid);
    if (owner < 0) {
        return -2;
    }
    int32_t start = (after < 0) ? 0 : after + 1;
    uint64_t flags = lxfd_lock();
    lxfd_table_t *t = g_lxfd[owner];
    int32_t found = -1;
    if (t == NULL) {
        found = -2;
    } else {
        for (int32_t i = start; i < t->cap; ++i) {
            if (t->global[i] != LXFD_EMPTY) {
                found = i;
                break;
            }
        }
    }
    lxfd_unlock(flags);
    return found;
}

int lxfd_get_nofile(int32_t pid, uint32_t *cur_out, uint32_t *max_out)
{
    *cur_out = LXFD_NOFILE_DEFAULT;
    *max_out = LXFD_MAX;
    int32_t owner = lxfd_owner_of(pid);
    if (owner < 0) {
        return -1;
    }
    uint64_t flags = lxfd_lock();
    const lxfd_table_t *t = g_lxfd[owner];
    if (t != NULL) {
        *cur_out = t->nofile_cur;
        *max_out = t->nofile_max;
    }
    lxfd_unlock(flags);
    return 0;
}

int lxfd_set_nofile(uint32_t cur, uint32_t max)
{
    if (cur > max) {
        return -22;
    }
    if (max > LXFD_MAX) {
        return -1;
    }
    uint64_t flags = lxfd_lock();
    lxfd_table_t *t = lxfd_current_locked();
    int rc = -12;
    if (t != NULL) {

        t->nofile_cur = cur;
        t->nofile_max = max;
        rc = 0;
    }
    lxfd_unlock(flags);
    return rc;
}

int32_t lxfd_hold(int32_t ufd)
{
    const uint64_t flags = lxfd_lock();
    lxfd_table_t *t = lxfd_current_locked();
    int32_t global = -9;
    if (t != NULL && ufd >= 0 && ufd < t->cap && t->global[ufd] != LXFD_EMPTY) {
        global = lxfd_hold_locked(t, t->global[ufd]) ? t->global[ufd] : -12;
    }
    lxfd_unlock(flags);
    return global;
}

bool lxfd_hold_number(int32_t global)
{
    const uint64_t flags = lxfd_lock();
    lxfd_table_t *t = lxfd_current_locked();
    const bool held = t != NULL && lxfd_hold_locked(t, global);
    lxfd_unlock(flags);
    return held;
}

bool lxfd_release_held(int32_t global)
{
    const uint64_t flags = lxfd_lock();
    lxfd_table_t *t = lxfd_current_locked();
    bool last = false;
    for (uint32_t i = 0; t != NULL && i < t->held_count; ++i) {
        if (t->held[i] == global) {
            t->held[i] = t->held[--t->held_count];
            last = lxfd_refs_locked(t, global) == 0;
            break;
        }
    }
    lxfd_unlock(flags);
    return last;
}
