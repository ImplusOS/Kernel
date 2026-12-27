#include "Core/Process/ProcessHandle.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Process/ProcessTable.h"
#include "Core/Sync/Spinlock.h"
#include "Kernel/Status.h"

#define HANDLES_MAX      16384
#define PROCESS_GONE     (-1)
#define CORE_LEFT        0x80
#define EXIT_CODE_SHIFT  8

typedef struct {
    uint32_t references;
    int32_t  pid;
    int32_t  wait_status;
    uint64_t serial;
} handle_t;

static handle_t *g_handles[HANDLES_MAX];
static int32_t g_next = PROCESS_HANDLE_NONE + 1;
static uint64_t g_serial;
static spinlock_t g_lock;

static uint64_t hold_lock(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    return flags;
}

static void drop_lock(uint64_t flags)
{
    spinlock_unlock(&g_lock);
    irq_restore(flags);
}

static handle_t *handle_at(int32_t handle)
{
    return handle > PROCESS_HANDLE_NONE && handle < HANDLES_MAX ? g_handles[handle] : NULL;
}

static void unreference(int32_t handle)
{
    handle_t *entry = handle_at(handle);
    if (entry != NULL && --entry->references == 0u) {
        g_handles[handle] = NULL;
        free(entry);
    }
}

static int32_t find_room(void)
{
    for (int32_t tried = 1; tried < HANDLES_MAX; ++tried) {
        const int32_t at = g_next;
        g_next = g_next + 1 < HANDLES_MAX ? g_next + 1 : PROCESS_HANDLE_NONE + 1;
        if (g_handles[at] == NULL) {
            return at;
        }
    }
    return PROCESS_HANDLE_NONE;
}

static int32_t handle_for(process_t *proc)
{
    const uint64_t flags = hold_lock();
    if (proc->handle == PROCESS_HANDLE_NONE) {
        const int32_t at = find_room();
        handle_t *entry = at != PROCESS_HANDLE_NONE ? malloc(sizeof(*entry)) : NULL;
        if (entry != NULL) {
            entry->references = 1u;
            entry->pid = process_table_pid_of(proc);
            entry->wait_status = 0;
            entry->serial = ++g_serial;
            g_handles[at] = entry;
            proc->handle = at;
        }
    }
    const int32_t handle = proc->handle;
    if (handle != PROCESS_HANDLE_NONE) {
        ++g_handles[handle]->references;
    }
    drop_lock(flags);
    return handle;
}

static process_handle_state_t state_of(const process_t *proc)
{
    if (proc->is_thread) {
        return proc->state == PROCESS_STATE_DEAD || proc->state == PROCESS_STATE_ZOMBIE
                   ? PROCESS_HANDLE_COLLECTED : PROCESS_HANDLE_RUNNING;
    }
    if (proc->state == PROCESS_STATE_DEAD) {
        return PROCESS_HANDLE_COLLECTED;
    }
    if (proc->state != PROCESS_STATE_ZOMBIE || proc->ended == 0u) {
        return PROCESS_HANDLE_RUNNING;
    }
    return proc->parent_pid < 0 ? PROCESS_HANDLE_COLLECTED : PROCESS_HANDLE_ENDED;
}

static int32_t wait_status_of(const process_t *proc)
{
    if (proc->exit_by_signal != 0u) {
        return (int32_t)proc->exit_term_signal | (proc->exit_left_core != 0u ? CORE_LEFT : 0);
    }
    return (proc->exit_status & 0xFF) << EXIT_CODE_SHIFT;
}

int32_t process_handle_open(int32_t pid, bool thread)
{
    int32_t handle = (int32_t)OS_STATUS_NOT_FOUND;
    const uint64_t irq = process_table_enter();
    process_t *proc = process_table_at(pid);
    if (proc != NULL && state_of(proc) != PROCESS_HANDLE_COLLECTED) {
        handle = proc->is_thread && !thread ? (int32_t)OS_STATUS_INVALID_ARG : handle_for(proc);
        if (handle == PROCESS_HANDLE_NONE) {
            handle = (int32_t)OS_STATUS_LIMIT_REACHED;
        }
    }
    process_table_leave(irq);
    return handle;
}

int32_t process_handle_of_current(bool thread)
{
    process_t *proc = process_table_at(process_get_current_tid());
    process_t *chosen = proc == NULL || thread ? proc : process_table_owner_of(proc);
    return chosen != NULL ? handle_for(chosen) : PROCESS_HANDLE_NONE;
}

void process_handle_retain(int32_t handle)
{
    const uint64_t flags = hold_lock();
    handle_t *entry = handle_at(handle);
    if (entry != NULL) {
        ++entry->references;
    }
    drop_lock(flags);
}

void process_handle_release(int32_t handle)
{
    const uint64_t flags = hold_lock();
    unreference(handle);
    drop_lock(flags);
}

void process_handle_forget_locked(process_t *proc)
{
    if (proc->handle == PROCESS_HANDLE_NONE) {
        return;
    }
    const uint64_t flags = hold_lock();
    handle_t *entry = handle_at(proc->handle);
    if (entry != NULL) {
        entry->pid = PROCESS_GONE;
        entry->wait_status = wait_status_of(proc);
    }
    unreference(proc->handle);
    proc->handle = PROCESS_HANDLE_NONE;
    drop_lock(flags);
}

bool process_handle_describe(int32_t handle, process_handle_info_t *out)
{
    const uint64_t irq = process_table_enter();
    const uint64_t flags = hold_lock();
    const handle_t *entry = handle_at(handle);
    const bool found = entry != NULL;
    if (found) {
        const process_t *proc = entry->pid != PROCESS_GONE ? process_table_at(entry->pid) : NULL;
        out->state = proc != NULL ? state_of(proc) : PROCESS_HANDLE_COLLECTED;
        out->wait_status = proc != NULL ? wait_status_of(proc) : entry->wait_status;
        out->pid = out->state != PROCESS_HANDLE_COLLECTED ? entry->pid : PROCESS_GONE;
        out->serial = entry->serial;
    }
    drop_lock(flags);
    process_table_leave(irq);
    return found;
}

int32_t process_handle_pid(int32_t handle)
{
    process_handle_info_t info;
    return process_handle_describe(handle, &info) ? info.pid : PROCESS_GONE;
}
