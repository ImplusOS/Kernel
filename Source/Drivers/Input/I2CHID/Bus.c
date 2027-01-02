#include "Bus.h"

#include "Interfaces/MMIO.h"

#define REG_CONTROL       0x00u
#define REG_TARGET        0x04u
#define REG_DATA          0x10u
#define REG_STANDARD_HIGH 0x14u
#define REG_FAST_HIGH     0x1Cu
#define REG_INTERRUPTS_ON 0x30u
#define REG_EVENTS        0x34u
#define REG_CLEAR_EVENTS  0x40u
#define REG_CLEAR_ABORT   0x54u
#define REG_ENABLE        0x6Cu
#define REG_STATUS        0x70u
#define REG_SEND_LEVEL    0x74u
#define REG_RECEIVE_LEVEL 0x78u
#define REG_HOLD          0x7Cu
#define REG_ENABLED       0x9Cu
#define REG_PARAMETERS    0xF4u
#define REG_TYPE          0xFCu

#define CONTROL_MASTER        0x01u
#define CONTROL_STANDARD      0x02u
#define CONTROL_FAST          0x04u
#define CONTROL_RESTART       0x20u
#define CONTROL_NOT_A_TARGET  0x40u

#define DATA_READ    0x100u
#define DATA_STOP    0x200u
#define DATA_RESTART 0x400u

#define EVENT_ABORT 0x040u
#define EVENT_STOP  0x200u

#define STATUS_MASTER_BUSY 0x20u
#define ENABLE_ON    1u
#define ENABLE_ABORT 2u

#define TYPE_DESIGNWARE 0x44570140u

#define RESET_BLOCK        0x200u
#define RESET_BLOCK_OLD    0x800u
#define RESET_OFFSET       0x04u
#define RESET_RELEASED     0x07u
#define RESET_RELEASED_OLD 0x03u
#define PLACE_OFFSET       0x40u

#define PCI_COMMAND         0x04u
#define PCI_COMMAND_MEMORY  0x02u
#define PCI_CAPABILITY_POWER 0x01u
#define PCI_POWER_STATE     0x03u
#define PCI_VENDOR_INTEL    0x8086u
#define PCI_WAKE_MS         12u

#define CONTROLLER_SHARED  "AMDI0019"
#define REGISTER_BYTES     0x1000u
#define FAST_HZ            400000u
#define CLOCK_KHZ_FASTEST  216000u
#define CLOCK_KHZ_AMD      150000u

#define TIMEOUT_MS      60u
#define DISABLE_TRIES   2000u

static uint32_t reg_read(const i2c_bus_t *bus, uint32_t offset)
{
    return mmio_read32(bus->registers + offset);
}

static void reg_write(const i2c_bus_t *bus, uint32_t offset, uint32_t value)
{
    mmio_write32(bus->registers + offset, value);
}

static uint64_t now_ms(void)
{
    return g_api->timer.monotonic_ns() / 1000000u;
}

static bool begins_with(const char *text, const char *start)
{
    while (*start != '\0') {
        if (*text++ != *start++) {
            return false;
        }
    }
    return true;
}

static uint32_t larger(uint32_t a, uint32_t b)
{
    return a > b ? a : b;
}

static bool open_pci(const driver_i2c_hid_t *device, uint64_t *base, const char **reason)
{
    const uint8_t b = device->pci_bus;
    const uint8_t d = device->pci_device;
    const uint8_t f = device->pci_function;
    driver_pci_bar_t bar;
    if ((g_api->pci.read_config(b, d, f, 0u) & 0xFFFFu) != PCI_VENDOR_INTEL) {
        *reason = "the controller is not one of Intel's";
        return false;
    }
    const int32_t power = g_api->pci.find_capability(b, d, f, PCI_CAPABILITY_POWER);
    if (power > 0) {
        const uint16_t place = (uint16_t)(power + 4);
        const uint32_t state = g_api->pci.read_config(b, d, f, place);
        if ((state & PCI_POWER_STATE) != 0u) {
            g_api->pci.write_config(b, d, f, place, state & ~PCI_POWER_STATE);
            g_api->platform.sleep_in_place(PCI_WAKE_MS);
        }
    }
    if (!g_api->pci.get_bar(b, d, f, 0u, &bar) || bar.is_io != 0u || bar.address == 0u) {
        *reason = "the controller has no registers";
        return false;
    }
    const uint32_t command = g_api->pci.read_config(b, d, f, PCI_COMMAND) & 0xFFFFu;
    g_api->pci.write_config(b, d, f, PCI_COMMAND, command | PCI_COMMAND_MEMORY);
    *base = bar.address;
    return true;
}

static void release_reset(i2c_bus_t *bus, const driver_i2c_hid_t *device, uint64_t base)
{
    const char *id = device->controller_id;
    if (begins_with(id, "INT33C") || begins_with(id, "INT343") || begins_with(id, "8086")) {
        reg_write(bus, RESET_BLOCK_OLD + RESET_OFFSET, RESET_RELEASED_OLD);
        return;
    }
    if (device->controller_on_pci || begins_with(id, "INT34")) {
        reg_write(bus, RESET_BLOCK + RESET_OFFSET, RESET_RELEASED);
        reg_write(bus, RESET_BLOCK + PLACE_OFFSET, (uint32_t)base);
        reg_write(bus, RESET_BLOCK + PLACE_OFFSET + 4u, (uint32_t)(base >> 32));
    }
}

static uint32_t periods(uint32_t clock_khz, uint32_t ns)
{
    return (uint32_t)(((uint64_t)clock_khz * ns + 500000u) / 1000000u);
}

static void choose_timing(i2c_bus_t *bus, const driver_i2c_hid_t *device)
{
    const bool fast = device->speed_hz >= FAST_HZ;
    const driver_i2c_timing_t *told = fast ? &device->fast : &device->standard;
    const uint32_t clock = begins_with(device->controller_id, "AMD") ? CLOCK_KHZ_AMD
                                                                     : CLOCK_KHZ_FASTEST;
    bus->speed_bits = fast ? CONTROL_FAST : CONTROL_STANDARD;
    bus->high_register = fast ? REG_FAST_HIGH : REG_STANDARD_HIGH;
    if (told->known) {
        bus->high = told->high;
        bus->low = told->low;
        bus->hold = told->hold;
        return;
    }
    bus->high = periods(clock, fast ? 900u : 4300u) - 3u;
    bus->low = periods(clock, fast ? 1600u : 5000u) - 1u;
    bus->hold = periods(clock, 300u) | 0x10000u;
}

static bool switch_off(i2c_bus_t *bus)
{
    for (uint32_t i = 0u; i < DISABLE_TRIES; ++i) {
        reg_write(bus, REG_ENABLE, 0u);
        if ((reg_read(bus, REG_ENABLED) & ENABLE_ON) == 0u) {
            return true;
        }
        g_api->hal.cpu_pause();
    }
    return false;
}

bool bus_open(i2c_bus_t *bus, const driver_i2c_hid_t *device, const char **reason)
{
    if (begins_with(device->controller_id, CONTROLLER_SHARED)) {
        *reason = "the controller is shared with the security processor";
        return false;
    }
    uint64_t base = device->controller_base;
    uint64_t size = device->controller_size;
    if (device->controller_on_pci) {
        size = REGISTER_BYTES;
        if (!open_pci(device, &base, reason)) {
            return false;
        }
    }
    bus->registers = g_api->hw.map_mmio_range(base, larger((uint32_t)size, REGISTER_BYTES));
    if (bus->registers == NULL) {
        *reason = "the controller cannot be reached";
        return false;
    }
    release_reset(bus, device, base);
    if (reg_read(bus, REG_TYPE) != TYPE_DESIGNWARE) {
        *reason = "the controller is of an unknown kind";
        return false;
    }
    if (!switch_off(bus)) {
        *reason = "the controller does not stop";
        return false;
    }
    const uint32_t parameters = reg_read(bus, REG_PARAMETERS);
    bus->send_room = ((parameters >> 16) & 0xFFu) + 1u;
    bus->receive_room = ((parameters >> 8) & 0xFFu) + 1u;
    choose_timing(bus, device);
    return true;
}

static void prepare(i2c_bus_t *bus, uint16_t address)
{
    reg_write(bus, REG_CONTROL, CONTROL_MASTER | CONTROL_RESTART | CONTROL_NOT_A_TARGET |
                                    bus->speed_bits);
    reg_write(bus, bus->high_register, bus->high);
    reg_write(bus, bus->high_register + 4u, bus->low);
    if (bus->hold != 0u) {
        reg_write(bus, REG_HOLD, bus->hold);
    }
    reg_write(bus, REG_TARGET, address);
    reg_write(bus, REG_INTERRUPTS_ON, 0u);
    reg_write(bus, REG_ENABLE, ENABLE_ON);
    (void)reg_read(bus, REG_CLEAR_EVENTS);
}

static uint32_t command_at(const i2c_message_t *message, uint32_t index)
{
    const bool last = index + 1u == message->out_bytes + message->in_bytes;
    const uint32_t stop = last ? DATA_STOP : 0u;
    if (index < message->out_bytes) {
        return message->out[index] | stop;
    }
    const bool turn = index == message->out_bytes && index != 0u;
    return DATA_READ | (turn ? DATA_RESTART : 0u) | stop;
}

static bool run(i2c_bus_t *bus, const i2c_message_t *message)
{
    const uint32_t total = message->out_bytes + message->in_bytes;
    const uint64_t start = now_ms();
    uint32_t given = 0u;
    uint32_t asked = 0u;
    uint32_t received = 0u;
    for (;;) {
        if ((reg_read(bus, REG_EVENTS) & EVENT_ABORT) != 0u) {
            (void)reg_read(bus, REG_CLEAR_ABORT);
            return false;
        }
        for (uint32_t ready = reg_read(bus, REG_RECEIVE_LEVEL);
             ready != 0u && received < message->in_bytes; --ready) {
            message->in[received++] = (uint8_t)reg_read(bus, REG_DATA);
        }
        for (uint32_t waiting = reg_read(bus, REG_SEND_LEVEL);
             given < total && waiting < bus->send_room &&
             asked - received < bus->receive_room; ++waiting) {
            reg_write(bus, REG_DATA, command_at(message, given));
            asked += given >= message->out_bytes ? 1u : 0u;
            ++given;
        }
        if (given == total && received == message->in_bytes &&
            (reg_read(bus, REG_EVENTS) & (EVENT_STOP | EVENT_ABORT)) == EVENT_STOP) {
            return true;
        }
        if (now_ms() - start > TIMEOUT_MS + total / 8u) {
            return false;
        }
        if (given == total) {
            g_api->platform.sleep_in_place(1u);
        } else {
            g_api->hal.cpu_pause();
        }
    }
}

bool bus_transfer(i2c_bus_t *bus, uint16_t address, const i2c_message_t *message)
{
    if (!switch_off(bus)) {
        return false;
    }
    prepare(bus, address);
    const bool done = run(bus, message);
    if (!done && (reg_read(bus, REG_STATUS) & STATUS_MASTER_BUSY) != 0u) {
        reg_write(bus, REG_ENABLE, ENABLE_ON | ENABLE_ABORT);
        g_api->platform.sleep_in_place(1u);
    }
    return switch_off(bus) && done;
}
