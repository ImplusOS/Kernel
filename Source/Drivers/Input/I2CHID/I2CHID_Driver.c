#include "Bus.h"
#include "Device.h"

#define DEVICES_MAX       4u
#define START_TRIES       5u
#define START_AGAIN_MS    2000u
#define FAILURES_MAX      50u
#define AWAKE_MS          1000u
#define WAIT_TOUCHED_MS   1u
#define WAIT_IDLE_MS      16u

const driver_binary_t *g_api;

static hid_device_t g_devices[DEVICES_MAX];
static uint32_t g_device_count;
static pointer_queue_t g_queue;

static uint64_t now_ms(void)
{
    return g_api->timer.monotonic_ns() / 1000000u;
}

static void publish(const char *name)
{
    if (g_api->pnp_notify == NULL) {
        return;
    }
    pnp_event_t event;
    pnp_event_init(&event, PNP_EVENT_DEVICE_ADDED, PNP_BUS_PLATFORM, PNP_CLASS_MOUSE,
                   "I2CHID_Driver.elf", name, "I2C device ready");
    g_api->pnp_notify(&event);
}

static bool start_device(hid_device_t *device)
{
    const char *reason = NULL;
    for (uint32_t i = 0u; i < START_TRIES; ++i) {
        if (i != 0u) {
            g_api->platform.sleep_in_place(START_AGAIN_MS);
        }
        if (device_start(device, &g_queue, &reason)) {
            return true;
        }
        if (reason == NULL) {
            driver_log(g_api, "i2c-hid", "%s: neither a touchpad nor a mouse", device->place.name);
            return false;
        }
    }
    driver_log(g_api, "i2c-hid", "%s: not started: %s", device->place.name, reason);
    return false;
}

static void start_devices(void)
{
    driver_i2c_hid_t place;
    for (uint32_t i = 0u; g_device_count < DEVICES_MAX &&
                          g_api->service.i2c_hid_device(i, &place); ++i) {
        hid_device_t *device = &g_devices[g_device_count];
        device->place = place;
        if (place.controller_on_pci) {
            driver_log(g_api, "i2c-hid", "%s: address 0x%x on PCI %02x:%02x.%u", place.name,
                       place.address, place.pci_bus, place.pci_device, place.pci_function);
        } else {
            driver_log(g_api, "i2c-hid", "%s: address 0x%x on %s", place.name, place.address,
                       place.controller_id);
        }
        if (start_device(device)) {
            publish(device->layout.touchpad.found ? "I2C touchpad" : "I2C mouse");
            ++g_device_count;
        }
    }
}

static bool serve(hid_device_t *device)
{
    const hid_read_t read = device_read(device, now_ms());
    touchpad_tick(&device->pad, now_ms());
    if (device->failures >= FAILURES_MAX) {
        driver_log(g_api, "i2c-hid", "%s: no longer answers, starting it again",
                   device->place.name);
        device->ready = start_device(device);
    }
    return read == HID_READ_REPORT || touchpad_is_busy(&device->pad);
}

static void work(void *argument)
{
    (void)argument;
    start_devices();
    uint64_t busy_ms = now_ms();
    for (;;) {
        bool busy = false;
        bool any = false;
        for (uint32_t i = 0u; i < g_device_count; ++i) {
            if (g_devices[i].ready) {
                any = true;
                busy = serve(&g_devices[i]) || busy;
            }
        }
        if (!any) {
            break;
        }
        const uint64_t now = now_ms();
        busy_ms = busy ? now : busy_ms;
        g_api->platform.sleep_in_place(now - busy_ms < AWAKE_MS ? WAIT_TOUCHED_MS : WAIT_IDLE_MS);
    }
}

static void init(void)
{
    pointer_queue_reset(&g_queue, g_api);
    if (!g_api->service.start_worker(work, NULL, "i2c-hid")) {
        driver_log(g_api, "i2c-hid", "not started: no worker");
    }
}

static int32_t read_mouse(driver_mouse_event_t *out)
{
    return out == NULL ? -1 : (pointer_queue_pop(&g_queue, out) ? 1 : 0);
}

static const driver_input_t g_input = {
    .init = init,
    .read_mouse = read_mouse,
};

static const driver_module_descriptor_t g_module = {
    .magic = DRIVER_DESCRIPTOR_MAGIC,
    .version = DRIVER_DESCRIPTOR_VERSION,
    .kind = DEVICE_TYPE_INPUT,
    .load_priority = 41u,
    .deps = { "PCI_Driver.elf", NULL },
    .driver_api = &g_input,
};

const driver_module_descriptor_t *driver_module_init(const driver_binary_t *api)
{
    if (api == NULL || api->version_major != DRIVER_API_VERSION_MAJOR ||
        api->version_minor < DRIVER_API_MINOR_WITH_SERVICE ||
        api->platform.acpi_root == NULL || api->platform.acpi_root() == 0u) {
        return NULL;
    }
    g_api = api;
    return &g_module;
}
