#include "Syscall.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Usercopy/Usercopy.h"
#include "Core/Timer/Timer.h"
#include "Platform/Timer/HPET.h"
#include "Drivers/Module/DriverBinary.h"
#include "Drivers/Module/DriverManager.h"
#include "Core/Sync/Spinlock.h"
#include "Syscall_Clock.h"
#include "Debug/Serial/Serial.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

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

static void clock_monotonic_now(kernel_timespec_t *out)
{
    uint64_t ns = timer_monotonic_ns();
    out->tv_sec = (int64_t)(ns / 1000000000ULL);
    out->tv_nsec = (int64_t)(ns % 1000000000ULL);
}

enum {
    CLOCK_BASE_NONE = 0,
    CLOCK_BASE_FIRMWARE,
    CLOCK_BASE_RTC,
    CLOCK_BASE_SET,
};
static volatile uint8_t g_realtime_base_ready;
static uint8_t g_realtime_base_source;
static int64_t g_realtime_base_ns;
static uint64_t g_realtime_base_mono_ns;
static spinlock_t g_realtime_base_lock;
static uint64_t g_boot_wall_clock_seconds;

static int64_t clock_days_from_civil(int64_t year, uint32_t month, uint32_t day)
{
    int64_t y = year - (month <= 2u ? 1 : 0);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    uint64_t yoe = (uint64_t)(y - era * 400);
    uint64_t mp = month > 2u ? month - 3u : month + 9u;
    uint64_t doy = (153u * mp + 2u) / 5u + day - 1u;
    uint64_t doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static bool clock_rtc_epoch_seconds(int64_t *out_seconds)
{
    const driver_rtc_t *rtc =
        (const driver_rtc_t *)driver_manager_get_by_kind(DEVICE_TYPE_RTC);
    driver_rtc_time_t t = {0};
    if (rtc == NULL || rtc->read_time == NULL || !rtc->read_time(&t)) {
        return false;
    }
    if (t.year < 1970u || t.month < 1u || t.month > 12u || t.day < 1u ||
        t.day > 31u || t.hour > 23u || t.minute > 59u || t.second > 60u) {
        return false;
    }
    *out_seconds = clock_days_from_civil(t.year, t.month, t.day) * 86400 +
                   (int64_t)t.hour * 3600 + (int64_t)t.minute * 60 +
                   (int64_t)t.second;
    return true;
}

void clock_realtime_set_boot_wall_clock(uint64_t unix_seconds)
{
    g_boot_wall_clock_seconds = unix_seconds;
}

void clock_realtime_rtc_attached(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_realtime_base_lock);
    if (g_realtime_base_source < CLOCK_BASE_RTC) {

        __atomic_store_n(&g_realtime_base_ready, 0u, __ATOMIC_RELEASE);
    }
    spinlock_unlock(&g_realtime_base_lock);
    irq_restore(irq_flags);
}

int64_t clock_realtime_ns(void)
{
    if (__atomic_load_n(&g_realtime_base_ready, __ATOMIC_ACQUIRE) == 0u) {
        uint8_t latched = CLOCK_BASE_NONE;
        bool did_latch = false;
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&g_realtime_base_lock);
        if (g_realtime_base_ready == 0u) {
            int64_t first = 0;
            if (clock_rtc_epoch_seconds(&first)) {

                int64_t secs = first;
                uint64_t start = timer_monotonic_ns();
                while (secs == first &&
                       timer_monotonic_ns() - start < 1100000000ULL) {
                    if (!clock_rtc_epoch_seconds(&secs)) break;
                }
                g_realtime_base_mono_ns = timer_monotonic_ns();
                g_realtime_base_ns = secs * 1000000000LL;
                g_realtime_base_source = CLOCK_BASE_RTC;
            } else {

                g_realtime_base_mono_ns = 0u;
                g_realtime_base_ns =
                    (int64_t)g_boot_wall_clock_seconds * 1000000000LL;
                g_realtime_base_source = g_boot_wall_clock_seconds != 0u
                                             ? CLOCK_BASE_FIRMWARE
                                             : CLOCK_BASE_NONE;
            }
            __atomic_store_n(&g_realtime_base_ready, 1u, __ATOMIC_RELEASE);
            latched = g_realtime_base_source;
            did_latch = true;
        }
        spinlock_unlock(&g_realtime_base_lock);
        irq_restore(irq_flags);
        if (did_latch) {
            serial_write_string(latched == CLOCK_BASE_RTC
                                    ? "[clock] wall clock from the RTC driver\n"
                                : latched == CLOCK_BASE_FIRMWARE
                                    ? "[clock] wall clock from the boot firmware\n"
                                    : "[clock] no wall clock source; starting at the epoch\n");
        }
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_realtime_base_lock);
    int64_t base_ns = g_realtime_base_ns;
    uint64_t base_mono_ns = g_realtime_base_mono_ns;
    spinlock_unlock(&g_realtime_base_lock);
    irq_restore(irq_flags);

    return base_ns + (int64_t)(timer_monotonic_ns() - base_mono_ns);
}

void clock_realtime_civil(clock_civil_time_t *out)
{
    int64_t secs = clock_realtime_ns() / 1000000000LL;
    if (secs < 0) secs = 0;
    int64_t days = secs / 86400;
    int64_t rem = secs % 86400;
    out->hour = (uint8_t)(rem / 3600);
    out->minute = (uint8_t)((rem % 3600) / 60);
    out->second = (uint8_t)(rem % 60);

    int64_t z = days + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    uint64_t doe = (uint64_t)(z - era * 146097);
    uint64_t yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    int64_t y = (int64_t)yoe + era * 400;
    uint64_t doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    uint64_t mp = (5u * doy + 2u) / 153u;
    uint64_t d = doy - (153u * mp + 2u) / 5u + 1u;
    uint64_t m = mp < 10u ? mp + 3u : mp - 9u;
    if (m <= 2u) {
        ++y;
    }
    out->day = (uint8_t)d;
    out->month = (uint8_t)m;
    out->year = (uint16_t)y;
}

void clock_realtime_set_ns(int64_t realtime_ns)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_realtime_base_lock);

    g_realtime_base_mono_ns = timer_monotonic_ns();
    g_realtime_base_ns = realtime_ns;
    g_realtime_base_source = CLOCK_BASE_SET;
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

#define CPU_CLOCK_KIND_MASK 3
#define CPU_CLOCK_SCHEDULED 2
#define CPU_CLOCK_THREAD    4
#define CPU_CLOCK_PID_SHIFT 3

static void clock_from_ns(uint64_t ns, kernel_timespec_t *out)
{
    out->tv_sec = (int64_t)(ns / 1000000000u);
    out->tv_nsec = (int64_t)(ns % 1000000000u);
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
            clock_from_ns(process_group_cpu_ns(process_get_current_pid()), &value);
            break;
        case CLOCK_THREAD_CPUTIME_ID:
            clock_from_ns(process_thread_cpu_ns(process_get_current_tid()), &value);
            break;
        default: {
            if (clk_id >= 0 || (clk_id & CPU_CLOCK_KIND_MASK) != CPU_CLOCK_SCHEDULED) {
                return -22;
            }
            const bool one_thread = (clk_id & CPU_CLOCK_THREAD) != 0;
            const int32_t shown = ~(clk_id >> CPU_CLOCK_PID_SHIFT);
            const int32_t id = shown != 0 ? process_pid_from_current_view(shown)
                             : one_thread ? process_get_current_tid()
                                          : process_get_current_pid();
            if (id < 0) {
                return -22;
            }
            clock_from_ns(one_thread ? process_thread_cpu_ns(id) : process_group_cpu_ns(id),
                          &value);
            break;
        }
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
