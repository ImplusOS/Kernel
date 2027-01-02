#include "PowerManager.h"

#include <stddef.h>
#include <string.h>

#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Syscall/Syscall_Clock.h"
#include "Core/Timer/Timer.h"
#include "Core/VFS/VFS.h"
#include "Debug/Serial/Serial.h"
#include "Drivers/Module/DisplayManager.h"
#include "Drivers/Module/DriverManager.h"
#include "Drivers/Module/InputManager.h"
#include "Kernel/KeyCodes.h"
#include "Platform/ACPI/ACPI.h"

#define SUPPLIES_MAX 8u
#define ZONES_MAX    8u

#define IDLE_WAIT_MS      1000u
#define SLEEP_POLL_MS     50u
#define SETTLE_MS         10u
#define SETTLE_TRIES      200u
#define REFRESH_NS        10000000000ull
#define DEAF_AFTER_WAKE_NS 1000000000ull
#define END_PROGRAMS_NS   3000000000ull
#define END_SERVERS_NS    20000000000ull
#define FIRMWARE_LEAVE_MS 1000u
#define SIGNAL_TERMINATE  15
#define HOT_READINGS_MAX  2u
#define START_WAIT_MS     5000u
#define START_POLL_MS     10u

typedef enum {
    LEAVE_NOT = 0,
    LEAVE_OFF,
    LEAVE_RESTART,
} leave_t;

typedef struct {
    driver_power_supply_t supplies[SUPPLIES_MAX];
    driver_thermal_zone_t zones[ZONES_MAX];
    uint32_t supply_count;
    uint32_t zone_count;
    bool has_lid;
    bool lid_open;
} shown_t;

static const driver_power_t *g_driver;
static int32_t g_worker = -1;
static volatile uint32_t g_work_ready;
static volatile uint32_t g_woken;
static volatile uint32_t g_asleep;
static volatile uint32_t g_leave;
static volatile uint32_t g_started;
static volatile uint32_t g_leave_politely;
static uint64_t g_sleeps_asked;
static uint64_t g_sleeps_over;
static uint64_t g_awake_since_ns;
static int64_t g_alarm_ns;

static shown_t g_shown;
static spinlock_t g_shown_lock;

void power_sleep_in_place(uint32_t ms)
{
    if (process_sleep_current_ms(ms) == 0) {
        (void)process_park_current();
    }
}

void power_work_ready(void)
{
    __atomic_store_n(&g_work_ready, 1u, __ATOMIC_RELEASE);
    const int32_t worker = __atomic_load_n(&g_worker, __ATOMIC_ACQUIRE);
    if (worker >= 0) {
        (void)process_wake_pid(worker);
    }
}

static void wait_for_work(uint32_t ms)
{
    if (process_sleep_current_ms(ms) != 0) {
        return;
    }
    if (__atomic_load_n(&g_work_ready, __ATOMIC_ACQUIRE) != 0u) {
        (void)process_wake_pid(process_get_current_tid());
    }
    (void)process_park_current();
}

static void publish(void)
{
    static shown_t next;
    next = (shown_t){ 0 };
    if (g_driver != NULL) {
        for (uint32_t i = 0u; i < g_driver->supply_count() && next.supply_count < SUPPLIES_MAX;
             ++i) {
            next.supply_count += g_driver->get_supply(i, &next.supplies[next.supply_count]) ? 1u : 0u;
        }
        for (uint32_t i = 0u; i < g_driver->zone_count() && next.zone_count < ZONES_MAX; ++i) {
            next.zone_count += g_driver->get_zone(i, &next.zones[next.zone_count]) ? 1u : 0u;
        }
        next.has_lid = g_driver->get_lid(&next.lid_open);
    }
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_shown_lock);
    g_shown = next;
    spinlock_unlock(&g_shown_lock);
    irq_restore(flags);
}

void power_event(driver_power_event_t event)
{
    const bool asleep = __atomic_load_n(&g_asleep, __ATOMIC_ACQUIRE) != 0u;
    const bool deaf = timer_monotonic_ns() - g_awake_since_ns < DEAF_AFTER_WAKE_NS;
    bool open = true;
    switch (event) {
    case DRIVER_POWER_EVENT_BUTTON:
    case DRIVER_POWER_EVENT_SLEEP:
        if (asleep) {
            __atomic_store_n(&g_woken, 1u, __ATOMIC_RELEASE);
        } else if (!deaf) {
            input_manager_press_key(event == DRIVER_POWER_EVENT_BUTTON ? KEY_POWER
                                                                       : KEY_SLEEP);
        }
        break;
    case DRIVER_POWER_EVENT_LID:
        if (g_driver != NULL && g_driver->get_lid(&open)) {
            if (!asleep) {
                input_manager_press_key(open ? KEY_LID_OPENED : KEY_LID_CLOSED);
            } else if (open) {
                __atomic_store_n(&g_woken, 1u, __ATOMIC_RELEASE);
            }
        }
        break;
    case DRIVER_POWER_EVENT_SUPPLY:
    case DRIVER_POWER_EVENT_THERMAL:
        break;
    }
    power_work_ready();
}

static void run_driver(void)
{
    if (__atomic_exchange_n(&g_work_ready, 0u, __ATOMIC_ACQ_REL) == 0u || g_driver == NULL) {
        return;
    }
    if (g_driver->has_pending()) {
        g_driver->run_pending();
    }
    publish();
}

static bool user_acts(void)
{
    bool acts = false;
    driver_keyboard_event_t key = { 0 };
    driver_mouse_event_t mouse = { 0 };
    input_manager_poll();
    while (input_manager_read_keyboard(&key) > 0) {
        acts = acts || key.pressed != 0u;
    }
    while (input_manager_read_mouse(&mouse) > 0) {
        acts = acts || mouse.buttons != 0u;
    }
    return acts;
}

static bool alarm_rings(void)
{
    const int64_t alarm = __atomic_load_n(&g_alarm_ns, __ATOMIC_ACQUIRE);
    if (alarm == 0 || clock_realtime_ns() < alarm) {
        return false;
    }
    __atomic_store_n(&g_alarm_ns, 0, __ATOMIC_RELEASE);
    return true;
}

static void system_sleep(void)
{
    vfs_sync();
    serial_write_string("[power] going to sleep\n");
    process_hold_for_sleep(true);
    for (uint32_t i = 0u; i < SETTLE_TRIES && process_others_run(); ++i) {
        power_sleep_in_place(SETTLE_MS);
        process_hold_for_sleep(true);
    }
    (void)user_acts();
    (void)display_manager_set_power(false);
    __atomic_store_n(&g_woken, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_asleep, 1u, __ATOMIC_RELEASE);
    const uint64_t start = timer_monotonic_ns();
    const char *reason = NULL;
    while (reason == NULL) {
        wait_for_work(SLEEP_POLL_MS);
        run_driver();
        reason = __atomic_load_n(&g_woken, __ATOMIC_ACQUIRE) != 0u ? "button or lid"
                 : alarm_rings()                                  ? "alarm"
                 : user_acts()                                    ? "input" : NULL;
    }
    g_awake_since_ns = timer_monotonic_ns();
    __atomic_store_n(&g_asleep, 0u, __ATOMIC_RELEASE);
    (void)display_manager_set_power(true);
    input_manager_press_key(KEY_WAKEUP);
    process_hold_for_sleep(false);
    serial_write_string("[power] awake after ");
    serial_write_uint32((uint32_t)((g_awake_since_ns - start) / 1000000ull));
    serial_write_string(" ms: ");
    serial_write_string(reason);
    serial_write_string("\n");
}

static void end_group(bool file_servers, uint64_t patience_ns)
{
    if (process_end_programs(SIGNAL_TERMINATE, file_servers) == 0u) {
        return;
    }
    const uint64_t start = timer_monotonic_ns();
    while (process_end_programs(0, file_servers) != 0u &&
           timer_monotonic_ns() - start < patience_ns) {
        power_sleep_in_place(SETTLE_MS);
    }
}

static void leave(leave_t how, bool politely)
{
    if (politely) {
        end_group(false, END_PROGRAMS_NS);
        end_group(true, END_SERVERS_NS);
    }
    vfs_sync();
    serial_write_string(how == LEAVE_RESTART ? "[power] restarting\n" : "[power] turning off\n");
    if (g_driver != NULL && g_driver->leave(how == LEAVE_RESTART)) {
        power_sleep_in_place(FIRMWARE_LEAVE_MS);
    }
    if (how == LEAVE_RESTART) {
        acpi_reboot();
    }
    acpi_shutdown();
}

void power_leave(bool restart, bool end_programs)
{
    if (__atomic_load_n(&g_worker, __ATOMIC_ACQUIRE) < 0) {
        leave(restart ? LEAVE_RESTART : LEAVE_OFF, false);
        return;
    }
    __atomic_store_n(&g_leave_politely, end_programs ? 1u : 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_leave, restart ? LEAVE_RESTART : LEAVE_OFF, __ATOMIC_RELEASE);
    power_work_ready();
}

static bool too_hot(void)
{
    static uint32_t readings;
    bool hot = false;
    for (uint32_t i = 0u; i < g_shown.zone_count; ++i) {
        const driver_thermal_zone_t *zone = &g_shown.zones[i];
        hot = hot || (zone->has_temperature && zone->has_critical &&
                      zone->temperature >= zone->critical);
    }
    readings = hot ? readings + 1u : 0u;
    return readings >= HOT_READINGS_MAX;
}

static void power_main(void *argument)
{
    (void)argument;
    const device_t *device = driver_manager_find(DEVICE_TYPE_POWER, NULL);
    const driver_power_t *driver = device != NULL ? (const driver_power_t *)device->ops : NULL;
    if (driver != NULL && driver->start()) {
        g_driver = driver;
        publish();
    }
    __atomic_store_n(&g_started, 1u, __ATOMIC_RELEASE);
    uint64_t refreshed = timer_monotonic_ns();
    for (;;) {
        run_driver();
        if (g_driver != NULL && timer_monotonic_ns() - refreshed >= REFRESH_NS) {
            g_driver->refresh();
            publish();
            refreshed = timer_monotonic_ns();
            if (too_hot()) {
                serial_write_string("[power] the critical temperature is reached\n");
                leave(LEAVE_OFF, true);
            }
        }
        const leave_t wanted = (leave_t)__atomic_load_n(&g_leave, __ATOMIC_ACQUIRE);
        if (wanted != LEAVE_NOT) {
            leave(wanted, __atomic_load_n(&g_leave_politely, __ATOMIC_ACQUIRE) != 0u);
        }
        const uint64_t asked = __atomic_load_n(&g_sleeps_asked, __ATOMIC_ACQUIRE);
        if (asked != g_sleeps_over) {
            system_sleep();
            __atomic_store_n(&g_sleeps_over, asked, __ATOMIC_RELEASE);
        }
        wait_for_work(IDLE_WAIT_MS);
    }
}

static bool wait_until_started(void)
{
    for (uint32_t waited = 0u; __atomic_load_n(&g_started, __ATOMIC_ACQUIRE) == 0u;
         waited += START_POLL_MS) {
        if (waited >= START_WAIT_MS) {
            return false;
        }
        power_sleep_in_place(START_POLL_MS);
    }
    return g_driver != NULL;
}

bool power_device_memory(const char *device_id, uint64_t *base, uint64_t *size)
{
    return wait_until_started() && g_driver->device_memory(device_id, base, size);
}

bool power_i2c_hid_device(uint32_t index, driver_i2c_hid_t *out)
{
    return wait_until_started() && g_driver->i2c_hid_device(index, out);
}

void power_manager_start(void)
{
    const int32_t worker = process_start_worker(power_main, NULL, "power");
    __atomic_store_n(&g_worker, worker, __ATOMIC_RELEASE);
    if (worker < 0) {
        serial_write_string("[power] the worker cannot be started\n");
    }
}

uint64_t power_request_sleep(void)
{
    const uint64_t request = __atomic_load_n(&g_sleeps_over, __ATOMIC_ACQUIRE) + 1u;
    __atomic_store_n(&g_sleeps_asked, request, __ATOMIC_RELEASE);
    power_work_ready();
    return request;
}

bool power_sleep_is_over(uint64_t request)
{
    return __atomic_load_n(&g_sleeps_over, __ATOMIC_ACQUIRE) >= request;
}

void power_set_alarm(int64_t realtime_ns)
{
    __atomic_store_n(&g_alarm_ns, realtime_ns, __ATOMIC_RELEASE);
}

int64_t power_get_alarm(void)
{
    return __atomic_load_n(&g_alarm_ns, __ATOMIC_ACQUIRE);
}

static void copy_shown(const void *from, void *to, size_t size)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_shown_lock);
    memcpy(to, from, size);
    spinlock_unlock(&g_shown_lock);
    irq_restore(flags);
}

uint32_t power_supply_count(void)
{
    return __atomic_load_n(&g_shown.supply_count, __ATOMIC_ACQUIRE);
}

bool power_get_supply(uint32_t index, driver_power_supply_t *out)
{
    if (index >= power_supply_count()) {
        return false;
    }
    copy_shown(&g_shown.supplies[index], out, sizeof(*out));
    return true;
}

uint32_t power_zone_count(void)
{
    return __atomic_load_n(&g_shown.zone_count, __ATOMIC_ACQUIRE);
}

bool power_get_zone(uint32_t index, driver_thermal_zone_t *out)
{
    if (index >= power_zone_count()) {
        return false;
    }
    copy_shown(&g_shown.zones[index], out, sizeof(*out));
    return true;
}

bool power_get_lid(bool *open)
{
    *open = g_shown.lid_open;
    return g_shown.has_lid;
}
