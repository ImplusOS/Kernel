#include "Core/sync/Spinlock.h"
#include "interfaces/timer_hal.h"
#include <stdint.h>
#include <stddef.h>

#include "cpu/IDT_Main.h"
#include "Platform/io/IO_Main.h"
#include "Platform/interrupt/LAPIC.h"
#include "Platform/interrupt/Interrupts.h"
#include "Arch/x86_64/smp/SMP_Main.h"
#include "interfaces/hal_cpu.h"
#include "Platform/timer/HPET.h"
#include "Core/timer/Timer.h"

#define PIT_CHANNEL0_DATA 0x40
#define PIT_COMMAND       0x43
#define PIT_BASE_FREQ     1193182U

static uint32_t g_timer_hz = 0;
static void (*g_timer_callback)(void) = NULL;
static volatile uint64_t g_ticks = 0;
static uint32_t g_lapic_timer_initial = 0;

static void pit_set_frequency(uint32_t hz) {
    if (hz == 0) return;

    uint32_t clamped_hz = hz;
    if (clamped_hz < 10u)  clamped_hz = 10u;
    if (clamped_hz > 1000u) clamped_hz = 1000u;

    uint32_t divisor32 = PIT_BASE_FREQ / clamped_hz;
    if (divisor32 == 0u) divisor32 = 1u;
    if (divisor32 > 0xFFFFu) divisor32 = 0xFFFFu;

    uint16_t divisor = (uint16_t)divisor32;

    outb(PIT_COMMAND, 0x36);
    outb(PIT_CHANNEL0_DATA, (uint8_t)(divisor & 0xFF));
    outb(PIT_CHANNEL0_DATA, (uint8_t)((divisor >> 8) & 0xFF));

    g_timer_hz = clamped_hz;
}

#define LAPIC_HIRES_MIN_NS   20000ull
#define LAPIC_TICK_SLACK_NS  50000ull

static volatile uint8_t  g_bsp_oneshot;
static uint64_t          g_lapic_counts_per_sec;
static uint64_t          g_tick_period_ns;
static uint64_t          g_next_tick_ns;
static volatile uint64_t g_bsp_armed_ns = UINT64_MAX;

static void lapic_bsp_arm(uint64_t now)
{
    uint64_t due = g_next_tick_ns;
    uint64_t hires = timer_hires_next_due_ns();
    if (hires < due) due = hires;
    uint64_t delta = due > now ? due - now : 0u;
    if (delta < LAPIC_HIRES_MIN_NS) delta = LAPIC_HIRES_MIN_NS;
    uint64_t count = (delta * g_lapic_counts_per_sec) / 1000000000ull;
    if (count == 0u) count = 1u;
    if (count > 0xFFFFFFFFull) count = 0xFFFFFFFFull;
    __atomic_store_n(&g_bsp_armed_ns, now + delta, __ATOMIC_RELEASE);
    (void)lapic_timer_start(VECTOR_TIMER, (uint32_t)count, 0, 16u);
}

static void lapic_hires_request(uint64_t due_ns)
{
    if (!g_bsp_oneshot) return;
    uint64_t armed = __atomic_load_n(&g_bsp_armed_ns, __ATOMIC_ACQUIRE);
    if (due_ns + LAPIC_HIRES_MIN_NS >= armed) return;

    if (!__atomic_compare_exchange_n(&g_bsp_armed_ns, &armed, due_ns, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        return;
    }
    smp_send_vector_ipi(0u, VECTOR_TIMER);
}

static void lapic_timer_handler(void) {
    if (smp_get_current_cpu_id() != 0u) {

        if (g_timer_callback) {
            g_timer_callback();
        }
        return;
    }
    if (g_bsp_oneshot) {
        uint64_t now = timer_monotonic_ns();
        int tick = 0;
        if (now + LAPIC_TICK_SLACK_NS >= g_next_tick_ns) {
            tick = 1;
            g_next_tick_ns += g_tick_period_ns;
            if (g_next_tick_ns <= now) {

                g_next_tick_ns = now + g_tick_period_ns;
            }
        }
        timer_hires_service(now);

        lapic_bsp_arm(timer_monotonic_ns());
        if (!tick) {
            return;
        }
    }
    __atomic_fetch_add(&g_ticks, 1u, __ATOMIC_RELAXED);
    if (g_timer_callback) {
        g_timer_callback();
    }
}

static void lapic_timer_hal_init(uint32_t hz) {
    g_timer_hz = hz;
    register_interrupt_handler(VECTOR_TIMER, lapic_timer_handler);

    pit_set_frequency(hz);

    if (!platform_interrupts_using_lapic()) {
        uint8_t master_mask = inb(0x21);
        master_mask &= (uint8_t)~0x01u;
        outb(0x21, master_mask);
    }

    platform_interrupts_route_pit();
}

static uint64_t lapic_get_ticks(void) {
    return g_ticks;
}

static void lapic_msleep(uint32_t ms) {
    if (ms == 0) return;

    uint64_t wait_ticks = ((uint64_t)ms * g_timer_hz + 999) / 1000;
    uint64_t end = g_ticks + wait_ticks;

    uint64_t rflags;
    __asm__ volatile("pushfq; popq %0" : "=r"(rflags) :: "memory");
    int irqs_enabled = (rflags & (1ull << 9)) != 0;

    while (g_ticks < end) {
        if (irqs_enabled) {
            __asm__ volatile("hlt");
        } else {
            __asm__ volatile("pause" ::: "memory");
        }
    }
}

static void lapic_set_handler(void (*handler)(void)) {
    g_timer_callback = handler;
}

static void lapic_disable_irq(void) {
    platform_interrupts_mask_pit();

    if (!platform_interrupts_using_lapic()) {
        uint8_t master_mask = inb(0x21);
        master_mask |= 0x01u;
        outb(0x21, master_mask);
    }
}

#define LAPIC_CAL_WINDOW_NS   50000000ull
#define LAPIC_CAL_MIN_TICKS   1000u

static void lapic_switch_to_local(void) {
    if (!platform_interrupts_using_lapic() || !lapic_is_present()) {
        return;
    }
    if (g_timer_hz == 0u) {
        return;
    }

    uint32_t initial = 0u;
    uint64_t rate = 0u;

    if (hpet_is_available()) {

        if (lapic_timer_start(VECTOR_TIMER, 0xFFFFFFFFu, 0, 16u) != 0) {
            return;
        }
        uint64_t start_ns = hpet_monotonic_ns();
        uint32_t start_count = lapic_timer_current();
        while ((hpet_monotonic_ns() - start_ns) < LAPIC_CAL_WINDOW_NS) {
            hal_cpu_pause();
        }
        uint32_t end_count = lapic_timer_current();
        uint64_t end_ns = hpet_monotonic_ns();
        lapic_timer_stop();

        if (end_count >= start_count || end_ns <= start_ns) {
            return;
        }
        uint64_t counted = (uint64_t)(start_count - end_count);
        uint64_t span_ns = end_ns - start_ns;
        if (counted < LAPIC_CAL_MIN_TICKS) {
            return;
        }
        uint64_t per_second = (counted * 1000000000ull) / span_ns;
        rate = per_second;
        uint64_t count = per_second / (uint64_t)g_timer_hz;
        if (count == 0u || count > 0xFFFFFFFFull) {
            return;
        }
        initial = (uint32_t)count;
    } else {
        if (lapic_timer_start(VECTOR_TIMER, 0xFFFFFFFFu, 0, 16u) != 0) {
            return;
        }

        uint64_t start_tick = g_ticks;
        uint64_t target = start_tick + 10u;
        while (g_ticks < target) {
            hal_cpu_pause();
        }
        uint32_t elapsed = 0xFFFFFFFFu - lapic_timer_current();
        lapic_timer_stop();
        if (elapsed < LAPIC_CAL_MIN_TICKS) {
            return;
        }
        initial = elapsed / 10u;
    }

    g_lapic_timer_initial = initial;
    platform_interrupts_mask_pit();
    if (rate != 0u && smp_get_current_cpu_id() == 0u) {

        g_lapic_counts_per_sec = rate;
        g_tick_period_ns = 1000000000ull / (uint64_t)g_timer_hz;
        uint64_t now = timer_monotonic_ns();
        g_next_tick_ns = now + g_tick_period_ns;
        __atomic_store_n(&g_bsp_oneshot, 1u, __ATOMIC_RELEASE);
        lapic_bsp_arm(now);
        return;
    }
    (void)lapic_timer_start(VECTOR_TIMER, initial, 1, 16u);
}

void lapic_timer_ap_init(void) {
    while (__atomic_load_n(&g_lapic_timer_initial, __ATOMIC_ACQUIRE) == 0u) {
        /* Interrupts are off here and the boot CPU may change kernel mappings
           meanwhile; it waits for every online CPU to drop its TLB entries. */
        smp_tlb_poll();
        hal_cpu_pause();
    }
    (void)lapic_timer_start(VECTOR_TIMER, g_lapic_timer_initial, 1, 16u);
}

const timer_hal_t lapic_timer_hal = {
    .init = lapic_timer_hal_init,
    .get_ticks = lapic_get_ticks,
    .msleep = lapic_msleep,
    .set_handler = lapic_set_handler,
    .disable_irq = lapic_disable_irq,
    .switch_to_local = lapic_switch_to_local,
    .hires_request = lapic_hires_request
};
