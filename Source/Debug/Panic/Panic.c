#include "Panic.h"
#include "CrashLog.h"
#include "Core/Timer/Timer.h"
#include "Debug/Serial/Serial.h"
#include "SMP/SMP.h"
#include "MemoryManagement/KernelImage.h"
#include "Include/Interfaces/HAL_CPU.h"
#include <stdint.h>
#include <stddef.h>

static uint32_t g_panic_cpu = UINT32_MAX;
static uint64_t g_panic_ns;
static bool g_panic_saved;

#define PANIC_SAVE_LIMIT_NS 3000000000ULL

bool kernel_panic_stops_this_cpu(void)
{
    const uint32_t owner = __atomic_load_n(&g_panic_cpu, __ATOMIC_ACQUIRE);
    return owner != UINT32_MAX && owner != smp_get_current_cpu_id() &&
           (__atomic_load_n(&g_panic_saved, __ATOMIC_ACQUIRE) ||
            timer_monotonic_ns() - g_panic_ns > PANIC_SAVE_LIMIT_NS);
}

static void __attribute__((noreturn)) panic_halt(void)
{
    hal_cpu_disable_interrupts();
    for (;;) {
        hal_cpu_halt();
    }
}

void kernel_panic(const char* module_name, const char* message) {
    hal_cpu_disable_interrupts();
    uint32_t nobody = UINT32_MAX;
    if (!__atomic_compare_exchange_n(&g_panic_cpu, &nobody, smp_get_current_cpu_id(),
                                     false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        panic_halt();
    }
    g_panic_ns = timer_monotonic_ns();
    serial_write_string("[OS] [PANIC] ");
    serial_write_string(module_name != NULL ? module_name : "?");
    serial_write_string(": ");
    serial_write_string(message != NULL ? message : "?");
    serial_write_string("\n");
    kernel_image_log_slide();
    crash_log_save(module_name, message);
    __atomic_store_n(&g_panic_saved, true, __ATOMIC_RELEASE);
    panic_halt();
}
