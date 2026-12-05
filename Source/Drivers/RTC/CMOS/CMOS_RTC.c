/*
 * CMOS_RTC.c -- the PC's battery-backed real-time clock (MC146818-compatible,
 * index/data ports 0x70/0x71) as a DEVICE_TYPE_RTC driver module.
 *
 * The kernel keeps no RTC code of its own: its wall clock
 * (Core/syscall/Syscall_Clock.c) reads whichever driver_rtc_t registers,
 * once, and otherwise starts from the time the boot firmware reported
 * (BOOT_INFO.BootWallClock). AArch64 boards have no CMOS -- port I/O there
 * reads 0xFF -- so this module declines to load on them, and UEFI's clock
 * covers them.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "Drivers/Module/DriverBinary.h"

static const driver_binary_t *g_api = NULL;

#define CMOS_ADDR 0x70u
#define CMOS_DATA 0x71u
#define CMOS_NMI_DISABLE 0x80u /* keep NMIs masked while a register is selected */

#define CMOS_REG_SECONDS 0x00u
#define CMOS_REG_MINUTES 0x02u
#define CMOS_REG_HOURS   0x04u
#define CMOS_REG_DAY     0x07u
#define CMOS_REG_MONTH   0x08u
#define CMOS_REG_YEAR    0x09u
#define CMOS_REG_A       0x0Au
#define CMOS_REG_B       0x0Bu
#define CMOS_REG_CENTURY 0x32u /* the de-facto location (ACPI FADT's default) */

#define CMOS_A_UIP     0x80u
#define CMOS_B_24HOUR  0x02u
#define CMOS_B_BINARY  0x04u

/* An update cycle lasts under 2 ms; a port access is about a microsecond. */
#define CMOS_UIP_SPIN_MAX 100000u

/* CMOS is an index/data port pair, so two CPUs reading at once can select a
 * register and read back the one the other selected -- seconds as the month,
 * and so on (Chromium's log dates once wandered between January and
 * December, and TLS rejected certificates as expired). */
static volatile uint32_t g_cmos_lock;

static void cmos_lock(void)
{
    while (__atomic_exchange_n(&g_cmos_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        while (__atomic_load_n(&g_cmos_lock, __ATOMIC_RELAXED) != 0u) {
#if defined(__x86_64__)
            __asm__ volatile("pause");
#endif
        }
    }
}

static void cmos_unlock(void)
{
    __atomic_store_n(&g_cmos_lock, 0u, __ATOMIC_RELEASE);
}

static uint8_t cmos_read(uint8_t reg)
{
    g_api->outb((uint16_t)CMOS_ADDR, (uint8_t)(CMOS_NMI_DISABLE | reg));
    return g_api->inb((uint16_t)CMOS_DATA);
}

static bool cmos_wait_update_done(void)
{
    for (uint32_t spin = 0u; spin < CMOS_UIP_SPIN_MAX; ++spin) {
        if ((cmos_read(CMOS_REG_A) & CMOS_A_UIP) == 0u) {
            return true;
        }
    }
    return false;
}

typedef struct {
    uint8_t second, minute, hour, day, month, year, century;
} cmos_regs_t;

static void cmos_read_regs(cmos_regs_t *r)
{
    r->second = cmos_read(CMOS_REG_SECONDS);
    r->minute = cmos_read(CMOS_REG_MINUTES);
    r->hour = cmos_read(CMOS_REG_HOURS);
    r->day = cmos_read(CMOS_REG_DAY);
    r->month = cmos_read(CMOS_REG_MONTH);
    r->year = cmos_read(CMOS_REG_YEAR);
    r->century = cmos_read(CMOS_REG_CENTURY);
}

static bool cmos_regs_equal(const cmos_regs_t *a, const cmos_regs_t *b)
{
    return a->second == b->second && a->minute == b->minute &&
           a->hour == b->hour && a->day == b->day && a->month == b->month &&
           a->year == b->year && a->century == b->century;
}

static uint8_t bcd_to_bin(uint8_t v)
{
    return (uint8_t)((v & 0x0Fu) + (v >> 4) * 10u);
}

static bool cmos_read_time(driver_rtc_time_t *out)
{
    if (out == NULL || g_api == NULL) {
        return false;
    }

    /* Two full readings until they agree, so an update that lands between
     * registers cannot mix two different times. */
    cmos_regs_t now, again;
    uint8_t reg_b;
    bool ok = false;
    cmos_lock();
    for (int attempt = 0; attempt < 8; ++attempt) {
        if (!cmos_wait_update_done()) break;
        cmos_read_regs(&now);
        if (!cmos_wait_update_done()) break;
        cmos_read_regs(&again);
        if (cmos_regs_equal(&now, &again)) {
            ok = true;
            break;
        }
    }
    reg_b = cmos_read(CMOS_REG_B);
    cmos_unlock();
    if (!ok) {
        return false;
    }

    uint8_t pm = (uint8_t)(now.hour & 0x80u);
    uint8_t hour = (uint8_t)(now.hour & 0x7Fu);
    uint8_t second = now.second, minute = now.minute, day = now.day;
    uint8_t month = now.month, year = now.year, century = now.century;
    if ((reg_b & CMOS_B_BINARY) == 0u) {
        second = bcd_to_bin(second);
        minute = bcd_to_bin(minute);
        hour = bcd_to_bin(hour);
        day = bcd_to_bin(day);
        month = bcd_to_bin(month);
        year = bcd_to_bin(year);
        century = bcd_to_bin(century);
    }
    if ((reg_b & CMOS_B_24HOUR) == 0u) {
        /* 12-hour mode: 12 AM is 0, 12 PM is 12. */
        hour = (uint8_t)(hour % 12u);
        if (pm != 0u) hour = (uint8_t)(hour + 12u);
    }
    /* A plausible century register (19..29) wins; otherwise 20xx. */
    uint16_t full_year = (century >= 19u && century <= 29u)
                             ? (uint16_t)(century * 100u + year)
                             : (uint16_t)(2000u + year);

    out->year = full_year;
    out->month = month;
    out->day = day;
    out->hour = hour;
    out->minute = minute;
    out->second = second;
    out->reserved = 0u;
    return true;
}

static const driver_rtc_t g_cmos_rtc = {
    .name = "CMOS real-time clock",
    .read_time = cmos_read_time,
};

static void cmos_shutdown(void)
{
    g_api = NULL;
}

static const driver_module_descriptor_t g_cmos_module = {
    .magic = DRIVER_DESCRIPTOR_MAGIC,
    .version = DRIVER_DESCRIPTOR_VERSION,
    .kind = DEVICE_TYPE_RTC,
    .load_priority = 100u,
    .deps = { NULL },
    .driver_api = &g_cmos_rtc,
    .shutdown = cmos_shutdown,
};

__attribute__((visibility("default")))
const driver_module_descriptor_t *driver_module_init(const driver_binary_t *api)
{
#if defined(PLATFORM_X86_64)
    if (api == NULL || api->version_major != DRIVER_API_VERSION_MAJOR ||
        api->inb == NULL || api->outb == NULL) {
        return NULL;
    }
    g_api = api;
    /* No CMOS behind the ports (a floating bus reads 0xFF): stay unloaded so
     * the firmware's clock is used. */
    if (cmos_read(CMOS_REG_B) == 0xFFu || !cmos_wait_update_done()) {
        g_api = NULL;
        return NULL;
    }
    return &g_cmos_module;
#else
    (void)api;
    (void)g_cmos_module;
    return NULL;
#endif
}
