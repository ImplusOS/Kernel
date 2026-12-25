#include "PlatformBuiltinDrivers.h"
#include "DriverManager.h"
#include "kernel/interfaces/device.h"

#ifdef PLATFORM_X86_64
#include "Platform/interrupt/LAPIC.h"
#include "Platform/interrupt/IOAPIC.h"
#elif defined(PLATFORM_ARM64)
#include "Arch/arm64/interrupt/GIC.h"
#endif

 





















typedef struct {
    const char *description;
} platform_builtin_driver_ops_t;

static const platform_builtin_driver_ops_t g_acpi_ops = {
    "ACPI (RSDP/MADT discovery, SMP + interrupt routing input)"
};
static const platform_builtin_driver_ops_t g_timer_ops = {
    "System timer (see arch_ops_t.get_timer_hal for the per-arch backend)"
};
#ifdef PLATFORM_X86_64
static const platform_builtin_driver_ops_t g_lapic_ops = { "Local APIC" };
static const platform_builtin_driver_ops_t g_ioapic_ops = { "I/O APIC" };
#elif defined(PLATFORM_ARM64)
static const platform_builtin_driver_ops_t g_gic_ops = {
    "Generic Interrupt Controller v3"
};
#endif

void platform_builtin_drivers_register(void)
{
    (void)driver_manager_attach("ACPI", DEVICE_TYPE_PLATFORM, &g_acpi_ops);
    (void)driver_manager_attach("Timer", DEVICE_TYPE_PLATFORM, &g_timer_ops);
#ifdef PLATFORM_X86_64
    if (lapic_is_present()) {
        (void)driver_manager_attach("LAPIC", DEVICE_TYPE_PLATFORM, &g_lapic_ops);
    }
    if (ioapic_is_present()) {
        (void)driver_manager_attach("IOAPIC", DEVICE_TYPE_PLATFORM, &g_ioapic_ops);
    }
#elif defined(PLATFORM_ARM64)
    (void)driver_manager_attach("GIC", DEVICE_TYPE_PLATFORM, &g_gic_ops);
#endif
}
