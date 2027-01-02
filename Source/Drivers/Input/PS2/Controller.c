#include "Controller.h"

#include "Keyboard.h"

#define PORT_DATA    0x60u
#define PORT_STATUS  0x64u
#define PORT_COMMAND 0x64u

#define STATUS_OUTPUT_FULL 0x01u
#define STATUS_INPUT_FULL  0x02u
#define STATUS_POINTER     0x20u
#define STATUS_ABSENT      0xFFu

#define COMMAND_READ_CONFIG     0x20u
#define COMMAND_WRITE_CONFIG    0x60u
#define COMMAND_DISABLE_POINTER 0xA7u
#define COMMAND_ENABLE_POINTER  0xA8u
#define COMMAND_DISABLE_KEYS    0xADu
#define COMMAND_ENABLE_KEYS     0xAEu
#define COMMAND_TO_POINTER      0xD4u

#define CONFIG_INTERRUPT_KEYS    0x01u
#define CONFIG_INTERRUPT_POINTER 0x02u
#define CONFIG_TRANSLATE         0x40u

#define ANSWER_DONE   0xFAu
#define ANSWER_AGAIN  0xFEu
#define ANSWER_FAILED 0xFCu

#define WAIT_MS       100u
#define WAIT_READS    1000000u
#define FLUSH_READS   64u
#define COMMAND_TRIES 3u

uint64_t ps2_now_ms(void)
{
    return g_api->timer.monotonic_ns() / 1000000u;
}

static bool wait_for(uint8_t mask, uint8_t wanted)
{
    const uint64_t start = ps2_now_ms();
    for (uint32_t i = 0u; i < WAIT_READS; ++i) {
        if ((g_api->inb(PORT_STATUS) & mask) == wanted) {
            return true;
        }
        if ((i & 63u) == 63u && ps2_now_ms() - start >= WAIT_MS) {
            return false;
        }
    }
    return false;
}

static bool write_command(uint8_t command)
{
    if (!wait_for(STATUS_INPUT_FULL, 0u)) {
        return false;
    }
    g_api->outb(PORT_COMMAND, command);
    return true;
}

static bool write_data(uint8_t data)
{
    if (!wait_for(STATUS_INPUT_FULL, 0u)) {
        return false;
    }
    g_api->outb(PORT_DATA, data);
    return true;
}

static void flush(void)
{
    for (uint32_t i = 0u; i < FLUSH_READS &&
                          (g_api->inb(PORT_STATUS) & STATUS_OUTPUT_FULL) != 0u; ++i) {
        (void)g_api->inb(PORT_DATA);
    }
}

static bool read_config(uint8_t *out)
{
    if (!write_command(COMMAND_READ_CONFIG) ||
        !wait_for(STATUS_OUTPUT_FULL, STATUS_OUTPUT_FULL)) {
        return false;
    }
    *out = g_api->inb(PORT_DATA);
    return true;
}

bool controller_take(uint8_t *value, bool *from_pointer)
{
    const uint8_t status = g_api->inb(PORT_STATUS);
    if (status == STATUS_ABSENT || (status & STATUS_OUTPUT_FULL) == 0u) {
        return false;
    }
    *value = g_api->inb(PORT_DATA);
    *from_pointer = (status & STATUS_POINTER) != 0u;
    return true;
}

bool controller_start(const char **reason)
{
    uint8_t config = 0u;
    if (g_api->inb(PORT_STATUS) == STATUS_ABSENT) {
        *reason = "there is no controller";
        return false;
    }
    if (!write_command(COMMAND_DISABLE_KEYS) || !write_command(COMMAND_DISABLE_POINTER)) {
        *reason = "the controller takes no commands";
        return false;
    }
    flush();
    if (!read_config(&config)) {
        *reason = "the controller does not answer";
        return false;
    }
    config &= (uint8_t)~(CONFIG_INTERRUPT_KEYS | CONFIG_INTERRUPT_POINTER);
    config |= CONFIG_TRANSLATE;
    if (!write_command(COMMAND_WRITE_CONFIG) || !write_data(config) ||
        !write_command(COMMAND_ENABLE_KEYS)) {
        *reason = "the controller cannot be set up";
        return false;
    }
    return true;
}

static bool next_from(bool pointer, uint8_t *out)
{
    for (;;) {
        bool from_pointer = false;
        if (!wait_for(STATUS_OUTPUT_FULL, STATUS_OUTPUT_FULL) ||
            !controller_take(out, &from_pointer)) {
            return false;
        }
        if (from_pointer == pointer) {
            return true;
        }
        if (!from_pointer) {
            keyboard_take(*out);
        }
    }
}

bool keyboard_port_command(uint8_t command)
{
    for (uint32_t i = 0u; i < COMMAND_TRIES; ++i) {
        uint8_t answer = 0u;
        if (!write_data(command)) {
            return false;
        }
        do {
            if (!next_from(false, &answer)) {
                return false;
            }
            if (answer != ANSWER_DONE && answer != ANSWER_AGAIN) {
                keyboard_take(answer);
            }
        } while (answer != ANSWER_DONE && answer != ANSWER_AGAIN);
        if (answer == ANSWER_DONE) {
            return true;
        }
    }
    return false;
}

void pointer_port_enable(bool enable)
{
    (void)write_command(enable ? COMMAND_ENABLE_POINTER : COMMAND_DISABLE_POINTER);
}

bool pointer_port_command(uint8_t command)
{
    for (uint32_t i = 0u; i < COMMAND_TRIES; ++i) {
        uint8_t answer = 0u;
        if (!write_command(COMMAND_TO_POINTER) || !write_data(command)) {
            return false;
        }
        const uint64_t start = ps2_now_ms();
        do {
            if (!next_from(true, &answer) || ps2_now_ms() - start >= WAIT_MS) {
                return false;
            }
        } while (answer != ANSWER_DONE && answer != ANSWER_AGAIN && answer != ANSWER_FAILED);
        if (answer == ANSWER_DONE) {
            return true;
        }
    }
    return false;
}

bool pointer_port_answer(uint8_t *out, uint32_t count)
{
    for (uint32_t i = 0u; i < count; ++i) {
        if (!next_from(true, &out[i])) {
            return false;
        }
    }
    return true;
}
