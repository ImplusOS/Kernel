#include "Controller.h"
#include "Keyboard.h"
#include "Pointer.h"

#define KEYBOARD_START 0xF4u
#define READS_PER_POLL 128u

const driver_binary_t *g_api;

static bool g_started;
static volatile uint32_t g_port_taken;

static void publish(uint32_t device_class, const char *name, const char *detail, uint32_t port)
{
    if (g_api->pnp_notify == NULL) {
        return;
    }
    pnp_event_t event;
    pnp_event_init(&event, PNP_EVENT_DEVICE_ADDED, PNP_BUS_PS2, device_class, "PS2_Driver.elf",
                   name, detail);
    event.location0 = port;
    g_api->pnp_notify(&event);
}

static bool try_take_port(void)
{
    return __atomic_exchange_n(&g_port_taken, 1u, __ATOMIC_ACQUIRE) == 0u;
}

static void leave_port(void)
{
    __atomic_store_n(&g_port_taken, 0u, __ATOMIC_RELEASE);
}

static const char *pointer_name(pointer_kind_t kind)
{
    switch (kind) {
    case POINTER_MOUSE:
        return "PS/2 mouse";
    case POINTER_WHEEL_MOUSE:
        return "PS/2 mouse with a wheel";
    case POINTER_SYNAPTICS:
        return "PS/2 touchpad";
    default:
        return "no pointer";
    }
}

static pointer_kind_t start_pointer(void)
{
    const pointer_kind_t kind = pointer_start();
    driver_log(g_api, "ps2", "%s", pointer_name(kind));
    if (kind != POINTER_NONE) {
        publish(PNP_CLASS_MOUSE, pointer_name(kind), "PS/2 device ready", 2u);
    }
    return kind;
}

static void start(void)
{
    const char *reason = NULL;
    g_started = false;
    keyboard_reset();
    pointer_reset();
    if (!controller_start(&reason)) {
        driver_log(g_api, "ps2", "not started: %s", reason);
        return;
    }
    const bool answers = keyboard_port_command(KEYBOARD_START);
    driver_log(g_api, "ps2", "keyboard %s", answers ? "ready" : "does not answer, listening");
    if (answers) {
        publish(PNP_CLASS_KEYBOARD, "PS/2 keyboard", "PS/2 device ready", 1u);
    }
    (void)start_pointer();
    g_started = true;
}

static void poll(void)
{
    if (!g_started || !try_take_port()) {
        return;
    }
    uint8_t value = 0u;
    bool from_pointer = false;
    for (uint32_t i = 0u; i < READS_PER_POLL && controller_take(&value, &from_pointer); ++i) {
        if (from_pointer) {
            pointer_take(value);
        } else {
            keyboard_take(value);
        }
    }
    pointer_tick();
    leave_port();
}

static bool poll_hotplug(void)
{
    if (!g_started || !pointer_wants_start() || !try_take_port()) {
        return false;
    }
    const pointer_kind_t kind = start_pointer();
    leave_port();
    return kind != POINTER_NONE;
}

static int32_t read_keyboard(driver_keyboard_event_t *out)
{
    return out == NULL ? -1 : (keyboard_read(out) ? 1 : 0);
}

static int32_t read_mouse(driver_mouse_event_t *out)
{
    return out == NULL ? -1 : (pointer_read(out) ? 1 : 0);
}

static const driver_input_t g_input = {
    .init = start,
    .poll = poll,
    .read_keyboard = read_keyboard,
    .read_mouse = read_mouse,
    .poll_hotplug = poll_hotplug,
};

static void shutdown(void)
{
    g_started = false;
}

static const driver_module_descriptor_t g_module = {
    .magic = DRIVER_DESCRIPTOR_MAGIC,
    .version = DRIVER_DESCRIPTOR_VERSION,
    .kind = DEVICE_TYPE_INPUT,
    .load_priority = 40u,
    .deps = { NULL },
    .driver_api = &g_input,
    .shutdown = shutdown,
};

static bool has_ports(void)
{
#if defined(PLATFORM_X86_64)
    return true;
#else
    return false;
#endif
}

const driver_module_descriptor_t *driver_module_init(const driver_binary_t *api)
{
    if (!has_ports() || api == NULL || api->version_major != DRIVER_API_VERSION_MAJOR ||
        api->inb == NULL || api->outb == NULL || api->timer.monotonic_ns == NULL) {
        return NULL;
    }
    g_api = api;
    return &g_module;
}
