#include "Syscall_Desktop.h"

#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"

#define DESKTOPS_MAX 16u
#define ROOT_UID     0u

typedef struct {
    int32_t  pid;
    uint32_t uid;
    bool     used;
} desktop_t;

static spinlock_t g_desktop_lock;
static desktop_t  g_desktops[DESKTOPS_MAX];
static int32_t    g_shown_pid = DESKTOP_NONE;

static uint64_t lock_desktops(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_desktop_lock);
    return flags;
}

static void unlock_desktops(uint64_t flags)
{
    spinlock_unlock(&g_desktop_lock);
    irq_restore(flags);
}

bool desktop_register(int32_t pid)
{
    if (pid < 0) {
        return false;
    }
    const uint32_t uid = process_access_uid(pid);
    desktop_t *slot = NULL;
    bool taken = false;
    const uint64_t flags = lock_desktops();
    for (uint32_t i = 0u; i < DESKTOPS_MAX; ++i) {
        desktop_t *desktop = &g_desktops[i];
        if (desktop->used && desktop->uid == uid) {
            taken = desktop->pid != pid;
            slot = desktop;
            break;
        }
        if (!desktop->used && slot == NULL) {
            slot = desktop;
        }
    }
    const bool done = slot != NULL && !taken;
    if (done) {
        *slot = (desktop_t){ .pid = pid, .uid = uid, .used = true };
    }
    unlock_desktops(flags);
    return done;
}

void desktop_forget(int32_t pid)
{
    const uint64_t flags = lock_desktops();
    for (uint32_t i = 0u; i < DESKTOPS_MAX; ++i) {
        if (g_desktops[i].used && g_desktops[i].pid == pid) {
            g_desktops[i].used = false;
        }
    }
    if (g_shown_pid == pid) {
        g_shown_pid = DESKTOP_NONE;
    }
    unlock_desktops(flags);
}

int32_t desktop_of(int32_t pid)
{
    const uint32_t uid = process_access_uid(pid);
    int32_t found = DESKTOP_NONE;
    const uint64_t flags = lock_desktops();
    for (uint32_t i = 0u; i < DESKTOPS_MAX && found == DESKTOP_NONE; ++i) {
        const desktop_t *desktop = &g_desktops[i];
        if (desktop->used &&
            (uid == ROOT_UID ? desktop->pid == g_shown_pid : desktop->uid == uid)) {
            found = desktop->pid;
        }
    }
    unlock_desktops(flags);
    return found;
}

void desktop_show(int32_t pid)
{
    const uint64_t flags = lock_desktops();
    g_shown_pid = pid > 0 ? pid : DESKTOP_NONE;
    unlock_desktops(flags);
}

int32_t desktop_shown(void)
{
    const uint64_t flags = lock_desktops();
    const int32_t pid = g_shown_pid;
    unlock_desktops(flags);
    return pid;
}

bool desktop_may_read_input(int32_t pid)
{
    const int32_t shown = desktop_shown();
    return shown != DESKTOP_NONE ? shown == pid : process_access_uid(pid) == ROOT_UID;
}

bool desktop_may_use_screen(int32_t pid)
{
    const uint32_t uid = process_access_uid(pid);
    if (uid == ROOT_UID) {
        return true;
    }
    const int32_t shown = desktop_shown();
    return shown != DESKTOP_NONE && process_access_uid(shown) == uid;
}

bool desktop_may_talk(int32_t from, int32_t to)
{
    const uint32_t sender = process_access_uid(from);
    if (sender == ROOT_UID) {
        return true;
    }
    const uint32_t receiver = process_access_uid(to);
    return receiver == ROOT_UID || receiver == sender;
}
