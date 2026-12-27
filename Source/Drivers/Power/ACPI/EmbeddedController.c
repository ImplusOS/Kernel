#include "Firmware.h"

#include <uacpi/event.h>
#include <uacpi/kernel_api.h>
#include <uacpi/opregion.h>
#include <uacpi/resources.h>
#include <uacpi/utilities.h>

#define STATUS_OUTPUT_FULL 0x01u
#define STATUS_INPUT_FULL  0x02u
#define STATUS_EVENT       0x20u

#define COMMAND_READ  0x80u
#define COMMAND_WRITE 0x81u
#define COMMAND_QUERY 0x84u

#define WAIT_NS       500000000ull
#define SPIN_NS       1000000ull
#define EVENTS_AT_ONCE 32u

typedef struct {
    uacpi_namespace_node *node;
    uint16_t data_port;
    uint16_t command_port;
    uint16_t event;
    uint8_t ports;
    bool uses_global_lock;
} controller_t;

static controller_t g_controller;
static volatile uint32_t g_pending;

static bool wait_status(uint8_t mask, uint8_t wanted)
{
    const uint64_t start = g_api->timer.monotonic_ns();
    for (;;) {
        if ((g_api->hal.io_in8(g_controller.command_port) & mask) == wanted) {
            return true;
        }
        const uint64_t waited = g_api->timer.monotonic_ns() - start;
        if (waited >= WAIT_NS) {
            return false;
        }
        if (waited < SPIN_NS) {
            g_api->hal.cpu_pause();
        } else {
            g_api->platform.sleep_in_place(1u);
        }
    }
}

static bool send(uint16_t port, uint8_t value)
{
    if (!wait_status(STATUS_INPUT_FULL, 0u)) {
        return false;
    }
    g_api->hal.io_out8(port, value);
    return true;
}

static bool receive(uint8_t *out)
{
    if (!wait_status(STATUS_OUTPUT_FULL, STATUS_OUTPUT_FULL)) {
        return false;
    }
    *out = g_api->hal.io_in8(g_controller.data_port);
    return true;
}

static bool controller_read(uint8_t address, uint8_t *out)
{
    return send(g_controller.command_port, COMMAND_READ) &&
           send(g_controller.data_port, address) && receive(out);
}

static bool controller_write(uint8_t address, uint8_t value)
{
    return send(g_controller.command_port, COMMAND_WRITE) &&
           send(g_controller.data_port, address) && send(g_controller.data_port, value) &&
           wait_status(STATUS_INPUT_FULL, 0u);
}

static uacpi_status region_access(uacpi_region_op op, uacpi_handle data)
{
    if (op == UACPI_REGION_OP_ATTACH || op == UACPI_REGION_OP_DETACH) {
        return UACPI_STATUS_OK;
    }
    if (op != UACPI_REGION_OP_READ && op != UACPI_REGION_OP_WRITE) {
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
    uacpi_region_rw_data *access = data;
    uacpi_u32 lock = 0u;
    if (g_controller.uses_global_lock &&
        uacpi_acquire_global_lock(0xFFFFu, &lock) != UACPI_STATUS_OK) {
        return UACPI_STATUS_HARDWARE_TIMEOUT;
    }
    bool good = true;
    uint64_t value = op == UACPI_REGION_OP_WRITE ? access->value : 0u;
    for (uint32_t i = 0u; i < access->byte_width && good; ++i) {
        const uint8_t address = (uint8_t)(access->offset + i);
        uint8_t byte = (uint8_t)(value >> (i * 8u));
        if (op == UACPI_REGION_OP_WRITE) {
            good = controller_write(address, byte);
        } else {
            good = controller_read(address, &byte);
            value |= (uint64_t)byte << (i * 8u);
        }
    }
    if (g_controller.uses_global_lock) {
        (void)uacpi_release_global_lock(lock);
    }
    if (op == UACPI_REGION_OP_READ) {
        access->value = value;
    }
    return good ? UACPI_STATUS_OK : UACPI_STATUS_HARDWARE_TIMEOUT;
}

static uacpi_interrupt_ret controller_event(uacpi_handle context, uacpi_namespace_node *device,
                                            uacpi_u16 number)
{
    (void)context;
    (void)device;
    (void)number;
    __atomic_store_n(&g_pending, 1u, __ATOMIC_RELEASE);
    g_api->platform.power_work_ready();
    return UACPI_INTERRUPT_HANDLED;
}

bool controller_has_pending(void)
{
    return __atomic_load_n(&g_pending, __ATOMIC_ACQUIRE) != 0u;
}

static void run_query(uint8_t number)
{
    static const char digits[] = "0123456789ABCDEF";
    const char name[5] = { '_', 'Q', digits[number >> 4], digits[number & 15u], '\0' };
    (void)uacpi_execute_simple(g_controller.node, name);
}

void controller_run_pending(void)
{
    if (__atomic_exchange_n(&g_pending, 0u, __ATOMIC_ACQ_REL) == 0u) {
        return;
    }
    for (uint32_t i = 0u; i < EVENTS_AT_ONCE; ++i) {
        uint8_t number = 0u;
        if ((g_api->hal.io_in8(g_controller.command_port) & STATUS_EVENT) == 0u ||
            !send(g_controller.command_port, COMMAND_QUERY) || !receive(&number) ||
            number == 0u) {
            break;
        }
        run_query(number);
    }
    (void)uacpi_finish_handling_gpe(NULL, g_controller.event);
}

static uacpi_iteration_decision take_port(void *user, uacpi_resource *resource)
{
    controller_t *controller = user;
    uint16_t port = 0u;
    if (resource->type == UACPI_RESOURCE_TYPE_IO) {
        port = resource->io.minimum;
    } else if (resource->type == UACPI_RESOURCE_TYPE_FIXED_IO) {
        port = resource->fixed_io.address;
    } else {
        return UACPI_ITERATION_DECISION_CONTINUE;
    }
    if (controller->ports == 0u) {
        controller->data_port = port;
    } else if (controller->ports == 1u) {
        controller->command_port = port;
    }
    ++controller->ports;
    return UACPI_ITERATION_DECISION_CONTINUE;
}

static uacpi_iteration_decision found_controller(void *user, uacpi_namespace_node *node,
                                                 uacpi_u32 depth)
{
    (void)depth;
    bool *found = user;
    controller_t controller = { .node = node };
    uint64_t number = 0u;
    if (uacpi_for_each_device_resource(node, "_CRS", take_port, &controller) != UACPI_STATUS_OK ||
        controller.ports < 2u || !firmware_number(node, "_GPE", &number)) {
        return UACPI_ITERATION_DECISION_CONTINUE;
    }
    controller.event = (uint16_t)number;
    controller.uses_global_lock = firmware_number(node, "_GLK", &number) && number != 0u;
    g_controller = controller;
    *found = true;
    return UACPI_ITERATION_DECISION_BREAK;
}

bool controller_start(void)
{
    bool found = false;
    (void)uacpi_find_devices("PNP0C09", found_controller, &found);
    if (!found) {
        return false;
    }
    if (uacpi_install_address_space_handler(g_controller.node,
                                            UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER,
                                            region_access, NULL) != UACPI_STATUS_OK) {
        firmware_log("the embedded controller cannot be used");
        return false;
    }
    if (uacpi_install_gpe_handler(NULL, g_controller.event, UACPI_GPE_TRIGGERING_EDGE,
                                  controller_event, NULL) == UACPI_STATUS_OK) {
        (void)uacpi_enable_gpe(NULL, g_controller.event);
    }
    __atomic_store_n(&g_pending, 1u, __ATOMIC_RELEASE);
    firmware_log_number("embedded controller, event ", g_controller.event);
    return true;
}
