#include "Audit.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../Process/ProcessManager.h"
#include "../Sync/Spinlock.h"
#include "../Timer/Timer.h"
#include "Debug/Serial/Serial.h"

#define AUDIT_WINDOW_MS    10000u
#define AUDIT_WINDOW_LINES 40u
#define AUDIT_LINE_MAX     384u

static spinlock_t g_audit_lock;
static uint64_t g_window_started_ms;
static uint32_t g_window_lines;

static bool may_write_line(void)
{
    const uint64_t now = timer_monotonic_ns() / 1000000u;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_audit_lock);
    if (now - g_window_started_ms >= AUDIT_WINDOW_MS) {
        g_window_started_ms = now;
        g_window_lines = 0u;
    }
    const bool allowed = g_window_lines < AUDIT_WINDOW_LINES;
    if (allowed) ++g_window_lines;
    spinlock_unlock(&g_audit_lock);
    irq_restore(flags);
    return allowed;
}

void audit_denied(const char *action, const char *object)
{
    if (!may_write_line()) return;
    const int32_t pid = process_get_current_pid();
    process_perf_info_t info;
    memset(&info, 0, sizeof(info));
    (void)process_get_perf_info(pid, &info);
    char line[AUDIT_LINE_MAX];
    snprintf(line, sizeof(line), "[audit] denied %s uid=%u pid=%d program=%.63s object=%.200s\n",
             action, (unsigned)process_access_uid(pid), (int)pid, info.name, object);
    serial_write_string(line);
}
