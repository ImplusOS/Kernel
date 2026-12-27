#include "Firmware.h"

#include <uacpi/event.h>
#include <uacpi/notify.h>
#include <uacpi/utilities.h>

#define NOTIFY_PRESSED 0x80u

static uacpi_namespace_node *g_lid;

static uacpi_interrupt_ret fixed_button(uacpi_handle context)
{
    g_api->platform.power_event((driver_power_event_t)(uintptr_t)context);
    return UACPI_INTERRUPT_HANDLED;
}

static uacpi_status button_notified(uacpi_handle context, uacpi_namespace_node *node,
                                    uacpi_u64 value)
{
    (void)node;
    if (value == NOTIFY_PRESSED) {
        g_api->platform.power_event((driver_power_event_t)(uintptr_t)context);
    }
    return UACPI_STATUS_OK;
}

static uacpi_iteration_decision found_button(void *user, uacpi_namespace_node *node,
                                             uacpi_u32 depth)
{
    (void)depth;
    (void)uacpi_install_notify_handler(node, button_notified, user);
    if ((uintptr_t)user == DRIVER_POWER_EVENT_LID && g_lid == NULL) {
        g_lid = node;
    }
    return UACPI_ITERATION_DECISION_CONTINUE;
}

static void watch(const char *id, driver_power_event_t event)
{
    (void)uacpi_find_devices(id, found_button, (void *)(uintptr_t)event);
}

void buttons_start(void)
{
    (void)uacpi_install_fixed_event_handler(UACPI_FIXED_EVENT_POWER_BUTTON, fixed_button,
                                            (uacpi_handle)(uintptr_t)DRIVER_POWER_EVENT_BUTTON);
    (void)uacpi_install_fixed_event_handler(UACPI_FIXED_EVENT_SLEEP_BUTTON, fixed_button,
                                            (uacpi_handle)(uintptr_t)DRIVER_POWER_EVENT_SLEEP);
    watch("PNP0C0C", DRIVER_POWER_EVENT_BUTTON);
    watch("PNP0C0E", DRIVER_POWER_EVENT_SLEEP);
    watch("PNP0C0D", DRIVER_POWER_EVENT_LID);
}

bool buttons_lid(bool *open)
{
    uint64_t value = 0u;
    if (g_lid == NULL || !firmware_number(g_lid, "_LID", &value)) {
        return false;
    }
    *open = value != 0u;
    return true;
}
