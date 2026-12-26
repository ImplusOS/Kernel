#include "Compat/Linux/Linux_Timers.h"

#include <stdbool.h>
#include <string.h>

#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessScheduler.h"
#include "Core/Process/ProcessTimers.h"
#include "Core/Usercopy/Usercopy.h"

#define NS_PER_SECOND  1000000000ull
#define NS_PER_MICRO   1000ull
#define SECONDS_MAX    (INT64_MAX / (int64_t)NS_PER_SECOND)

#define ERROR_FAULT    (-14)
#define ERROR_INVALID  (-22)

#define CLOCK_REALTIME_ID   0
#define CLOCK_MONOTONIC_ID  1
#define CLOCK_PROCESS_ID    2
#define CLOCK_BOOT_ID       7
#define TIMER_ABSOLUTE      1u

#define EVENT_SIGNAL        0
#define EVENT_NONE          1
#define EVENT_THREAD        2
#define EVENT_THREAD_ID     4
#define DEFAULT_SIGNAL      14

typedef struct {
    int64_t interval_seconds;
    int64_t interval_part;
    int64_t value_seconds;
    int64_t value_part;
} linux_timer_pair_t;

typedef struct {
    uint64_t value;
    int32_t  signum;
    int32_t  notify;
    int32_t  thread;
    int32_t  padding[11];
} linux_sigevent_t;
_Static_assert(sizeof(linux_sigevent_t) == 64u, "struct sigevent");

static bool to_ns(int64_t seconds, int64_t part, uint64_t scale, uint64_t *out)
{
    if (seconds < 0 || part < 0 || (uint64_t)part >= NS_PER_SECOND / scale) {
        return false;
    }
    const int64_t capped = seconds < SECONDS_MAX ? seconds : SECONDS_MAX - 1;
    *out = (uint64_t)capped * NS_PER_SECOND + (uint64_t)part * scale;
    return true;
}

static int64_t read_pair(uint64_t ptr, uint64_t scale, process_timer_value_t *out)
{
    linux_timer_pair_t pair;
    if (copy_from_user(&pair, (const void *)(uintptr_t)ptr, sizeof(pair)) != 0u) {
        return ERROR_FAULT;
    }
    return to_ns(pair.interval_seconds, pair.interval_part, scale, &out->interval_ns) &&
           to_ns(pair.value_seconds, pair.value_part, scale, &out->left_ns) ? 0 : ERROR_INVALID;
}

static int64_t write_pair(uint64_t ptr, uint64_t scale, const process_timer_value_t *value)
{
    if (ptr == 0u) {
        return 0;
    }
    const uint64_t left = value->left_ns + scale - 1u;
    const linux_timer_pair_t pair = {
        .interval_seconds = (int64_t)(value->interval_ns / NS_PER_SECOND),
        .interval_part = (int64_t)(value->interval_ns % NS_PER_SECOND / scale),
        .value_seconds = (int64_t)(left / NS_PER_SECOND),
        .value_part = (int64_t)(left % NS_PER_SECOND / scale),
    };
    return copy_to_user((void *)(uintptr_t)ptr, &pair, sizeof(pair)) == 0u ? 0 : ERROR_FAULT;
}

int64_t linux_getitimer(uint64_t which, uint64_t out_ptr)
{
    if (which >= PROCESS_TIMER_INTERVAL_KINDS) {
        return ERROR_INVALID;
    }
    process_timer_value_t value;
    process_interval_timer_get((uint32_t)which, &value);
    return out_ptr != 0u ? write_pair(out_ptr, NS_PER_MICRO, &value) : ERROR_FAULT;
}

int64_t linux_setitimer(uint64_t which, uint64_t new_ptr, uint64_t old_ptr)
{
    if (which >= PROCESS_TIMER_INTERVAL_KINDS) {
        return ERROR_INVALID;
    }
    process_timer_value_t value = { 0u, 0u };
    process_timer_value_t old;
    int64_t rc = new_ptr != 0u ? read_pair(new_ptr, NS_PER_MICRO, &value) : 0;
    if (rc == 0) {
        rc = process_interval_timer_set((uint32_t)which, &value, &old);
    }
    return rc == 0 ? write_pair(old_ptr, NS_PER_MICRO, &old) : rc;
}

int64_t linux_alarm(uint64_t seconds)
{
    const process_timer_value_t value = { (seconds & UINT32_MAX) * NS_PER_SECOND, 0u };
    process_timer_value_t old;
    if (process_interval_timer_set(PROCESS_TIMER_REAL, &value, &old) != 0 || old.left_ns == 0u) {
        return 0;
    }
    const uint64_t left = (old.left_ns + NS_PER_SECOND / 2u) / NS_PER_SECOND;
    return left != 0u ? (int64_t)left : 1;
}

int64_t linux_timer_create(uint64_t clock_id, uint64_t event_ptr, uint64_t id_ptr)
{
    process_timer_event_t event = { .signum = DEFAULT_SIGNAL, .use_id = true };
    switch ((int32_t)clock_id) {
        case CLOCK_REALTIME_ID:  event.clock = TIMER_CLOCK_REALTIME; break;
        case CLOCK_MONOTONIC_ID:
        case CLOCK_BOOT_ID:      event.clock = TIMER_CLOCK_MONOTONIC; break;
        case CLOCK_PROCESS_ID:   event.clock = TIMER_CLOCK_PROCESS_CPU; break;
        default:                 return ERROR_INVALID;
    }
    if (event_ptr != 0u) {
        linux_sigevent_t wanted;
        if (copy_from_user(&wanted, (const void *)(uintptr_t)event_ptr, sizeof(wanted)) != 0u) {
            return ERROR_FAULT;
        }
        const bool silent = wanted.notify == EVENT_NONE;
        if ((wanted.notify < EVENT_SIGNAL || wanted.notify > EVENT_THREAD) &&
            wanted.notify != EVENT_THREAD_ID) {
            return ERROR_INVALID;
        }
        if (!silent && (wanted.signum <= 0 || wanted.signum >= (int32_t)PROCESS_SIGNAL_MAX)) {
            return ERROR_INVALID;
        }
        event.signum = silent ? 0 : wanted.signum;
        event.value = wanted.value;
        event.use_id = false;
        if (wanted.notify == EVENT_THREAD_ID) {
            event.thread = process_pid_from_current_view(wanted.thread);
            if (!process_signal_validate_group(process_get_current_pid(), event.thread)) {
                return ERROR_INVALID;
            }
        }
    }
    const int32_t id = process_timer_create(&event);
    if (id >= 0 && copy_to_user((void *)(uintptr_t)id_ptr, &id, sizeof(id)) != 0u) {
        (void)process_timer_delete(id);
        return ERROR_FAULT;
    }
    return id >= 0 ? 0 : id;
}

int64_t linux_timer_settime(uint64_t id, uint64_t flags, uint64_t new_ptr, uint64_t old_ptr)
{
    process_timer_value_t value;
    process_timer_value_t old;
    int64_t rc = new_ptr != 0u ? read_pair(new_ptr, 1u, &value) : ERROR_INVALID;
    if (rc == 0) {
        rc = process_timer_set((int32_t)id, &value, (flags & TIMER_ABSOLUTE) != 0u, &old);
    }
    return rc == 0 ? write_pair(old_ptr, 1u, &old) : rc;
}

int64_t linux_timer_gettime(uint64_t id, uint64_t out_ptr)
{
    process_timer_value_t value;
    const int64_t rc = process_timer_get((int32_t)id, &value);
    if (rc != 0) {
        return rc;
    }
    return out_ptr != 0u ? write_pair(out_ptr, 1u, &value) : ERROR_FAULT;
}
