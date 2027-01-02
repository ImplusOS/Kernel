#include "Firmware.h"

#include <uacpi/event.h>
#include <uacpi/sleep.h>
#include <uacpi/utilities.h>

const driver_binary_t *g_api;

static bool failed(uacpi_status status, const char *step)
{
    if (status == UACPI_STATUS_OK) {
        return false;
    }
    firmware_log(step);
    firmware_log(uacpi_status_to_string(status));
    return true;
}

static void refresh(void)
{
    supplies_refresh();
    zones_refresh();
}

static bool start(void)
{
    if (failed(uacpi_initialize(0u), "the tables cannot be used") ||
        failed(uacpi_namespace_load(), "the namespace cannot be loaded")) {
        return false;
    }
#if defined(__aarch64__)
    (void)uacpi_set_interrupt_model(UACPI_INTERRUPT_MODEL_GIC);
#else
    (void)uacpi_set_interrupt_model(UACPI_INTERRUPT_MODEL_IOAPIC);
#endif
    (void)controller_start();
    if (failed(uacpi_namespace_initialize(), "the devices cannot be set up")) {
        return false;
    }
    buttons_start();
    supplies_start();
    zones_start();
    event_devices_start();
    i2c_devices_start();
    (void)uacpi_finalize_gpe_initialization();
    refresh();
    driver_log(g_api, "acpi", "devices are set up: %u power supplies, %u temperature zones",
               supplies_count(), zones_count());
    return true;
}

static bool has_pending(void)
{
    return host_work_waits() || controller_has_pending() || event_devices_have_pending();
}

static void run_pending(void)
{
    event_devices_run_pending();
    controller_run_pending();
    host_run_work();
}

static bool leave(bool restart)
{
    if (restart) {
        return uacpi_reboot() == UACPI_STATUS_OK;
    }
    if (uacpi_prepare_for_sleep_state(UACPI_SLEEP_STATE_S5) != UACPI_STATUS_OK) {
        return false;
    }
    const uint64_t state = g_api->hal.cpu_save_interrupts();
    const uacpi_status status = uacpi_enter_sleep_state(UACPI_SLEEP_STATE_S5);
    g_api->hal.cpu_restore_interrupts(state);
    return status == UACPI_STATUS_OK;
}

static const driver_power_t g_power = {
    .start = start,
    .has_pending = has_pending,
    .run_pending = run_pending,
    .refresh = refresh,
    .supply_count = supplies_count,
    .get_supply = supplies_get,
    .zone_count = zones_count,
    .get_zone = zones_get,
    .get_lid = buttons_lid,
    .leave = leave,
    .device_memory = memory_of_device,
    .i2c_hid_device = i2c_devices_get,
};

static const driver_module_descriptor_t g_module = {
    .magic = DRIVER_DESCRIPTOR_MAGIC,
    .version = DRIVER_DESCRIPTOR_VERSION,
    .kind = DEVICE_TYPE_POWER,
    .load_priority = 120u,
    .deps = { "PCI_Driver.elf", NULL },
    .driver_api = &g_power,
};

const driver_module_descriptor_t *driver_module_init(const driver_binary_t *api)
{
    if (api == NULL || api->version_major != DRIVER_API_VERSION_MAJOR ||
        api->version_minor < 2u || api->platform.acpi_root == NULL ||
        api->platform.acpi_root() == 0u) {
        return NULL;
    }
    g_api = api;
    return &g_module;
}
