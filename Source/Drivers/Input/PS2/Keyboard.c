#include "Keyboard.h"

#include "Controller.h"
#include "Kernel/InputUtils.h"
#include "Kernel/KeyCodes.h"

#define QUEUE_SIZE 128u

#define BYTE_LOST_1   0x00u
#define BYTE_EXTENDED 0xE0u
#define BYTE_PAUSE    0xE1u
#define BYTE_DONE     0xFAu
#define BYTE_AGAIN    0xFEu
#define BYTE_LOST_2   0xFFu

#define RELEASED           0x80u
#define EXTENDED           0xE000u
#define PAUSE_BYTES_AFTER  2u

static driver_keyboard_event_t g_events[QUEUE_SIZE];
static uint32_t g_first;
static uint32_t g_count;
static volatile uint32_t g_locked;
static bool g_extended;
static uint32_t g_skip;
static uint8_t g_modifiers;

static uint64_t lock_queue(void)
{
    const uint64_t state = g_api->hal.cpu_save_interrupts();
    while (__atomic_exchange_n(&g_locked, 1u, __ATOMIC_ACQUIRE) != 0u) {
        g_api->hal.cpu_pause();
    }
    return state;
}

static void unlock_queue(uint64_t state)
{
    __atomic_store_n(&g_locked, 0u, __ATOMIC_RELEASE);
    g_api->hal.cpu_restore_interrupts(state);
}

void keyboard_reset(void)
{
    g_first = 0u;
    g_count = 0u;
    g_extended = false;
    g_skip = 0u;
    g_modifiers = 0u;
}

static void update_modifiers(uint16_t keycode, bool pressed)
{
    uint8_t modifier = 0u;
    switch (keycode) {
    case KEY_LEFTSHIFT:
    case KEY_RIGHTSHIFT:
        modifier = DRIVER_KBD_MOD_SHIFT;
        break;
    case KEY_LEFTCTRL:
    case KEY_RIGHTCTRL:
        modifier = DRIVER_KBD_MOD_CTRL;
        break;
    case KEY_LEFTALT:
    case KEY_RIGHTALT:
        modifier = DRIVER_KBD_MOD_ALT;
        break;
    case KEY_CAPSLOCK:
        if (pressed) {
            g_modifiers ^= DRIVER_KBD_MOD_CAPS;
        }
        return;
    default:
        return;
    }
    if (pressed) {
        g_modifiers |= modifier;
    } else {
        g_modifiers &= (uint8_t)~modifier;
    }
}

static void push(uint16_t keycode, bool pressed)
{
    const driver_keyboard_event_t event = {
        .keycode = keycode,
        .pressed = pressed ? 1u : 0u,
        .ascii = pressed ? (uint8_t)keycode_to_ascii(keycode, g_modifiers) : 0u,
        .modifiers = g_modifiers,
    };
    const uint64_t state = lock_queue();
    if (g_count == QUEUE_SIZE) {
        g_first = (g_first + 1u) % QUEUE_SIZE;
        --g_count;
    }
    g_events[(g_first + g_count) % QUEUE_SIZE] = event;
    ++g_count;
    unlock_queue(state);
}

void keyboard_take(uint8_t value)
{
    if (value == BYTE_EXTENDED) {
        g_extended = true;
        return;
    }
    if (value == BYTE_PAUSE) {
        g_skip = PAUSE_BYTES_AFTER;
        return;
    }
    const bool extended = g_extended;
    g_extended = false;
    if (g_skip != 0u) {
        --g_skip;
        return;
    }
    if (value == BYTE_LOST_1 || value == BYTE_LOST_2 || value == BYTE_DONE ||
        value == BYTE_AGAIN) {
        return;
    }
    const bool pressed = (value & RELEASED) == 0u;
    const uint16_t code = (uint16_t)(value & (uint8_t)~RELEASED);
    if (extended && (code == KEY_LEFTSHIFT || code == KEY_RIGHTSHIFT)) {
        return;
    }
    const uint16_t keycode = extended ? (uint16_t)(EXTENDED | code) : code;
    update_modifiers(keycode, pressed);
    push(keycode, pressed);
}

bool keyboard_read(driver_keyboard_event_t *out)
{
    const uint64_t state = lock_queue();
    const bool found = g_count != 0u;
    if (found) {
        *out = g_events[g_first];
        g_first = (g_first + 1u) % QUEUE_SIZE;
        --g_count;
    }
    unlock_queue(state);
    return found;
}
