#include "Watchdog.h"

#include <stdint.h>
#include <stdio.h>

#include "Debug/Panic/Panic.h"
#include "Debug/Serial/Serial.h"
#include "Kernel/Config.h"
#include "SMP/SMP.h"

typedef struct {
    uint32_t beats;
    uint32_t peer_beats;
    uint32_t silent_seconds;
} watchdog_cpu_t;

static watchdog_cpu_t g_watch[OS_CONFIG_SMP_MAX_CPUS];

void watchdog_tick(uint32_t cpu, uint32_t hz)
{
    const uint32_t count = smp_get_cpu_count();
    if (cpu >= OS_CONFIG_SMP_MAX_CPUS || count > OS_CONFIG_SMP_MAX_CPUS || hz == 0u) {
        return;
    }
    watchdog_cpu_t *self = &g_watch[cpu];
    const uint32_t beat = __atomic_add_fetch(&self->beats, 1u, __ATOMIC_RELAXED);
    if (count < 2u || beat % hz != 0u) {
        return;
    }

    const uint32_t peer = (cpu + 1u) % count;
    const uint32_t seen = __atomic_load_n(&g_watch[peer].beats, __ATOMIC_RELAXED);
    if (seen == 0u || seen != self->peer_beats) {
        self->peer_beats = seen;
        self->silent_seconds = 0u;
        return;
    }
    self->silent_seconds++;
    if (self->silent_seconds == OS_CONFIG_WATCHDOG_REPORT_SECONDS) {
        char line[96];
        (void)snprintf(line, sizeof(line),
                       "[watchdog] cpu %u takes no interrupts for %u s\n",
                       peer, self->silent_seconds);
        serial_write_string(line);
    }
    if (OS_CONFIG_WATCHDOG_PANIC_SECONDS != 0 &&
        self->silent_seconds == OS_CONFIG_WATCHDOG_PANIC_SECONDS) {
        kernel_panic("watchdog", "A CPU stopped responding");
    }
}
