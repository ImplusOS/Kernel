#include "Syscall_Main.h"
#include "Core/process/ProcessManager.h"
#include "Core/usercopy/Usercopy.h"
#include "Core/timer/Timer.h"
#include "Platform/timer/HPET.h"
#include "Platform/rtc/RTC.h"
#include "Core/sync/Spinlock.h"
#include "Syscall_Clock.h"

#include <stddef.h>
#include <stdint.h>

/* POSIX clock ids (Linux uapi values). */
#define CLOCK_REALTIME           0
#define CLOCK_MONOTONIC          1
#define CLOCK_PROCESS_CPUTIME_ID 2
#define CLOCK_THREAD_CPUTIME_ID  3
#define CLOCK_MONOTONIC_RAW      4
#define CLOCK_REALTIME_COARSE    5
#define CLOCK_MONOTONIC_COARSE   6
#define CLOCK_BOOTTIME           7

typedef struct {
    int64_t tv_sec;
    int64_t tv_nsec;
} kernel_timespec_t;

/* Nanoseconds since boot -> {sec,nsec}. This single monotonic base is shared
 * by every MONOTONIC-family clock so CLOCK_MONOTONIC, CLOCK_MONOTONIC_RAW and
 * CLOCK_BOOTTIME never disagree with each other or drift relative to the
 * timerfd/futex/nanosleep code, which is driven off the same helper
 * (TODO_Chromium_LinuxABI.md section 3.8). There is no suspend state, so
 * BOOTTIME == MONOTONIC by construction.
 *
 * timer_monotonic_ns() rather than timer_ticks()/timer_hz(): the tick counter
 * is only as accurate as the assumed interrupt rate, and measured against the
 * HPET it runs ~14% fast, so every guest timeout was short by that much. The
 * HPET is what timer_monotonic_ns() uses when the platform has one, and the
 * kernel's own timing already trusts it. */
static void clock_monotonic_now(kernel_timespec_t *out)
{
    uint64_t ns = timer_monotonic_ns();
    out->tv_sec = (int64_t)(ns / 1000000000ULL);
    out->tv_nsec = (int64_t)(ns % 1000000000ULL);
}

/* The RTC's reading at the moment the monotonic clock read `base_mono_ns`,
 * as nanoseconds since the Unix epoch. Taken once: the RTC only counts whole
 * seconds and every read is a dozen port exits, while monotonic time is
 * precise and cheap. */
static volatile uint8_t g_realtime_base_ready;
static int64_t g_realtime_base_ns;
static uint64_t g_realtime_base_mono_ns;
static spinlock_t g_realtime_base_lock;

static int64_t clock_rtc_epoch_seconds(void)
{
    rtc_time_t rtc;
    rtc_read_time(&rtc);

    uint64_t days = 0;
    for (uint16_t y = 1970; y < rtc.year; ++y) {
        days += (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)) ? 366 : 365;
    }
    static const uint16_t mdays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    for (uint8_t m = 1; m < rtc.month && m <= 12; ++m) {
        days += mdays[m - 1];
        if (m == 2 && rtc.year % 4 == 0 &&
            (rtc.year % 100 != 0 || rtc.year % 400 == 0)) {
            days += 1;
        }
    }
    days += (uint64_t)(rtc.day - 1);
    uint64_t secs = days * 86400ULL + (uint64_t)rtc.hour * 3600ULL +
                    (uint64_t)rtc.minute * 60ULL + (uint64_t)rtc.second;
    return (int64_t)secs;
}

int64_t clock_realtime_ns(void)
{
    if (__atomic_load_n(&g_realtime_base_ready, __ATOMIC_ACQUIRE) == 0u) {
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&g_realtime_base_lock);
        if (g_realtime_base_ready == 0u) {
            /* Wait for the seconds digit to change so the base lands on a
             * second boundary instead of being up to a second behind. */
            int64_t first = clock_rtc_epoch_seconds();
            int64_t secs = first;
            uint64_t start = timer_monotonic_ns();
            while (secs == first && timer_monotonic_ns() - start < 1100000000ULL) {
                secs = clock_rtc_epoch_seconds();
            }
            g_realtime_base_mono_ns = timer_monotonic_ns();
            g_realtime_base_ns = secs * 1000000000LL;
            __atomic_store_n(&g_realtime_base_ready, 1u, __ATOMIC_RELEASE);
        }
        spinlock_unlock(&g_realtime_base_lock);
        irq_restore(irq_flags);
    }

    /* clock_settime() can replace the base while another CPU is reading it.
     * Copy both halves under the same lock so a reader never combines the
     * new epoch with the old monotonic origin (or vice versa). */
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_realtime_base_lock);
    int64_t base_ns = g_realtime_base_ns;
    uint64_t base_mono_ns = g_realtime_base_mono_ns;
    spinlock_unlock(&g_realtime_base_lock);
    irq_restore(irq_flags);

    return base_ns + (int64_t)(timer_monotonic_ns() - base_mono_ns);
}

void clock_realtime_set_ns(int64_t realtime_ns)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_realtime_base_lock);
    /* Keep the base pair coherent with clock_realtime_ns() readers. */
    g_realtime_base_mono_ns = timer_monotonic_ns();
    g_realtime_base_ns = realtime_ns;
    __atomic_store_n(&g_realtime_base_ready, 1u, __ATOMIC_RELEASE);
    spinlock_unlock(&g_realtime_base_lock);
    irq_restore(irq_flags);
}

static void clock_realtime_now(kernel_timespec_t *out)
{
    int64_t ns = clock_realtime_ns();
    out->tv_sec = ns / 1000000000LL;
    out->tv_nsec = ns % 1000000000LL;
}

int64_t syscall_clock_gettime(int32_t clk_id, uint64_t tp_ptr)
{
    kernel_timespec_t *tp = (kernel_timespec_t *)(uintptr_t)tp_ptr;
    if (tp == NULL || !process_user_buffer_is_valid(tp, sizeof(*tp))) {
        return -14;
    }

    kernel_timespec_t value = {0};
    switch (clk_id) {
        case CLOCK_REALTIME:
        case CLOCK_REALTIME_COARSE:
            clock_realtime_now(&value);
            break;
        case CLOCK_MONOTONIC:
        case CLOCK_MONOTONIC_RAW:
        case CLOCK_MONOTONIC_COARSE:
        case CLOCK_BOOTTIME:
            clock_monotonic_now(&value);
            break;
        case CLOCK_PROCESS_CPUTIME_ID:
        case CLOCK_THREAD_CPUTIME_ID:
            /* No per-task CPU accounting yet; approximate CPU time with the
             * monotonic wall clock. glibc/V8 use these only for relative
             * deltas (profiling counters), so a consistent monotonic source
             * is acceptable and far better than ENOSYS. */
            clock_monotonic_now(&value);
            break;
        default:
            return -22;
    }
    return (copy_to_user(tp, &value, sizeof(value)) == 0u) ? 0 : -14;
}

int64_t syscall_clock_settime(int32_t clk_id, uint64_t tp_ptr)
{
    const kernel_timespec_t *tp = (const kernel_timespec_t *)(uintptr_t)tp_ptr;
    kernel_timespec_t value;
    if (clk_id != CLOCK_REALTIME) {
        return -22;
    }
    if (tp == NULL || !process_user_buffer_is_valid(tp, sizeof(value)) ||
        copy_from_user(&value, tp, sizeof(value)) != 0) {
        return -14;
    }
    if (value.tv_sec < 0 || value.tv_nsec < 0 ||
        value.tv_nsec >= 1000000000LL ||
        value.tv_sec > (INT64_MAX - value.tv_nsec) / 1000000000LL) {
        return -22;
    }
    clock_realtime_set_ns(value.tv_sec * 1000000000LL + value.tv_nsec);
    return 0;
}

int64_t syscall_clock_getres(int32_t clk_id, uint64_t res_ptr)
{
    kernel_timespec_t *res = (kernel_timespec_t *)(uintptr_t)res_ptr;
    if (res == NULL) return 0;
    if (!process_user_buffer_is_valid(res, sizeof(*res))) {
        return -14;
    }

    switch (clk_id) {
        case CLOCK_REALTIME:
        case CLOCK_MONOTONIC:
        case CLOCK_MONOTONIC_RAW:
        case CLOCK_BOOTTIME:
        case CLOCK_PROCESS_CPUTIME_ID:
        case CLOCK_THREAD_CPUTIME_ID:
        case CLOCK_REALTIME_COARSE:
        case CLOCK_MONOTONIC_COARSE: {
            /* Report what clock_monotonic_now() can actually resolve. With an
             * HPET that is far finer than a timer tick; claiming the tick
             * period made callers that round their deadlines up to the
             * reported resolution (glibc's timer code among them) wait whole
             * ticks longer than asked. */
            uint32_t hz = timer_hz();
            if (hz == 0u) {
                hz = 60u;
            }
            kernel_timespec_t value = {
                .tv_sec = 0,
                .tv_nsec = hpet_is_available() ? 1000
                                               : (int64_t)(1000000000ULL / hz),
            };
            return (copy_to_user(res, &value, sizeof(value)) == 0u) ? 0 : -14;
        }
        default:
            return -22;
    }
}
