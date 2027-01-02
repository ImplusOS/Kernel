#include "InputManager.h"

#include "DeviceRegistry.h"

#include "Core/Sync/Spinlock.h"
#include "Core/Timer/Timer.h"
#include "Debug/Log/KernelLog.h"
#include "Kernel/KeyCodes.h"

#define INPUT_MAX_DRIVERS 8u
#define PALM_AFTER_KEY_NS 300000000ull

static const driver_input_t *g_drivers[INPUT_MAX_DRIVERS];
static uint32_t g_driver_count = 0;
static volatile uint32_t g_poll_pending = 0;
static volatile uint32_t g_poll_active = 0;
static uint32_t g_init_generation = 0;

#define PRESSED_KEYS_MAX 16u

static uint16_t g_pressed_keys[PRESSED_KEYS_MAX];
static uint32_t g_pressed_first;
static uint32_t g_pressed_next;
static spinlock_t g_pressed_lock;
static uint64_t g_typed_ns;
static bool g_touchpad_pressed;

static void input_manager_add_driver(const driver_input_t *drv, const char *name)
{
    if (drv == 0) {
        return;
    }

    if (g_driver_count >= INPUT_MAX_DRIVERS) {
        return;
    }

    if (drv->init != 0) {
        drv->init();
    }

    g_drivers[g_driver_count++] = drv;
    klog("input", "%s is asked for keys and pointer movement", name);
}

void input_manager_init(void)
{
    g_driver_count = 0;
    __atomic_store_n(&g_poll_active, 0u, __ATOMIC_RELEASE);
    ++g_init_generation;

    for (uint32_t i = 0; i < INPUT_MAX_DRIVERS; ++i) {
        g_drivers[i] = 0;
    }

    for (uint32_t i = 0;; ++i) {
        const device_t *dev = device_registry_find_by_index(DEVICE_TYPE_INPUT, i);

        if (dev == 0) {
            break;
        }

        input_manager_add_driver((const driver_input_t *)dev->ops, dev->name);
    }

    for (uint32_t i = 0;; ++i) {
        const device_t *dev = device_registry_find_by_index(DEVICE_TYPE_USB, i);
        const usb_master_vtable_t *usb;

        if (dev == 0) {
            break;
        }

        usb = (const usb_master_vtable_t *)dev->ops;
        input_manager_add_driver(&usb->input, dev->name);
    }
}

void input_manager_poll(void)
{
    __atomic_store_n(&g_poll_pending, 0u, __ATOMIC_RELEASE);
    if (__atomic_exchange_n(&g_poll_active, 1u, __ATOMIC_ACQUIRE) != 0u) {
        __atomic_store_n(&g_poll_pending, 1u, __ATOMIC_RELEASE);
        return;
    }

    for (uint32_t i = 0; i < g_driver_count; ++i) {
        if (g_drivers[i] != 0 && g_drivers[i]->poll != 0) {
            g_drivers[i]->poll();
        }
    }

    __atomic_store_n(&g_poll_active, 0u, __ATOMIC_RELEASE);
}

void input_manager_press_key(uint16_t code)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_pressed_lock);
    if (g_pressed_next - g_pressed_first < PRESSED_KEYS_MAX) {
        g_pressed_keys[g_pressed_next % PRESSED_KEYS_MAX] = code;
        ++g_pressed_next;
    }
    spinlock_unlock(&g_pressed_lock);
    irq_restore(flags);
}

static bool take_pressed_key(driver_keyboard_event_t *out)
{
    static bool released = true;
    bool found = false;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_pressed_lock);
    if (g_pressed_next != g_pressed_first) {
        released = !released;
        *out = (driver_keyboard_event_t){
            .keycode = g_pressed_keys[g_pressed_first % PRESSED_KEYS_MAX],
            .pressed = released ? 0u : 1u,
        };
        g_pressed_first += released ? 1u : 0u;
        found = true;
    }
    spinlock_unlock(&g_pressed_lock);
    irq_restore(flags);
    return found;
}

static bool is_modifier(uint16_t code)
{
    switch (code) {
    case KEY_LEFTSHIFT:
    case KEY_RIGHTSHIFT:
    case KEY_LEFTCTRL:
    case KEY_RIGHTCTRL:
    case KEY_LEFTALT:
    case KEY_RIGHTALT:
    case KEY_LEFTMETA:
    case KEY_RIGHTMETA:
        return true;
    default:
        return false;
    }
}

static void note_typing(const driver_keyboard_event_t *event)
{
    if (event->pressed != 0u && !is_modifier(event->keycode)) {
        __atomic_store_n(&g_typed_ns, timer_monotonic_ns(), __ATOMIC_RELEASE);
    }
}

static bool is_palm(const driver_mouse_event_t *event)
{
    if ((event->flags & DRIVER_MOUSE_FLAG_TOUCHPAD) == 0u) {
        return false;
    }
    const uint64_t typed = __atomic_load_n(&g_typed_ns, __ATOMIC_ACQUIRE);
    if (!g_touchpad_pressed && typed != 0u &&
        timer_monotonic_ns() - typed < PALM_AFTER_KEY_NS) {
        return true;
    }
    g_touchpad_pressed = event->buttons != 0u;
    return false;
}

int32_t input_manager_read_keyboard(driver_keyboard_event_t *out_event)
{
    if (out_event == 0) {
        return -1;
    }
    if (take_pressed_key(out_event)) {
        return 1;
    }

    for (uint32_t i = 0; i < g_driver_count; ++i) {
        if (g_drivers[i] != 0 && g_drivers[i]->read_keyboard != 0) {
            int32_t rc = g_drivers[i]->read_keyboard(out_event);
            if (rc > 0) {
                note_typing(out_event);
                return rc;
            }
        }
    }
    return 0;
}

int32_t input_manager_read_mouse(driver_mouse_event_t *out_event)
{
    if (out_event == 0) {
        return -1;
    }

    for (uint32_t i = 0; i < g_driver_count; ++i) {
        if (g_drivers[i] != 0 && g_drivers[i]->read_mouse != 0) {
            int32_t rc = g_drivers[i]->read_mouse(out_event);
            while (rc > 0 && is_palm(out_event)) {
                rc = g_drivers[i]->read_mouse(out_event);
            }
            if (rc > 0) {
                return rc;
            }
        }
    }
    return 0;
}

void input_manager_drain_keyboard(driver_keyboard_event_t *tmp,
                                  void (*forward)(driver_keyboard_event_t *))
{
    for (uint32_t i = 0; i < g_driver_count; ++i) {
        if (g_drivers[i] != 0 && g_drivers[i]->drain_keyboard != 0) {
            g_drivers[i]->drain_keyboard(tmp, forward);
            continue;
        }
        if (g_drivers[i] == 0 || g_drivers[i]->read_keyboard == 0) {
            continue;
        }
        while (g_drivers[i]->read_keyboard(tmp) > 0) {
            if (forward != 0) {
                forward(tmp);
            }
        }
    }
}

void input_manager_drain_mouse(driver_mouse_event_t *tmp,
                               void (*forward)(driver_mouse_event_t *))
{
    for (uint32_t i = 0; i < g_driver_count; ++i) {
        if (g_drivers[i] != 0 && g_drivers[i]->drain_mouse != 0) {
            g_drivers[i]->drain_mouse(tmp, forward);
            continue;
        }
        if (g_drivers[i] == 0 || g_drivers[i]->read_mouse == 0) {
            continue;
        }
        while (g_drivers[i]->read_mouse(tmp) > 0) {
            if (forward != 0) {
                forward(tmp);
            }
        }
    }
}

void input_manager_schedule_poll(void)
{
    __atomic_store_n(&g_poll_pending, 1u, __ATOMIC_RELEASE);
}

bool input_manager_check_poll(void)
{
    return __atomic_exchange_n(&g_poll_pending, 0u, __ATOMIC_ACQ_REL) != 0u;
}
