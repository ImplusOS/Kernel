#include "Firmware.h"

#include <uacpi/resources.h>
#include <uacpi/utilities.h>

#define DEVICES_MAX 8u
#define DSM_REVISION 1u
#define DSM_HID_DESCRIPTION 1u

static const uint8_t g_hid_over_i2c[16] = {
    0xF7u, 0xF6u, 0xDFu, 0x3Cu, 0x67u, 0x42u, 0x55u, 0x45u,
    0xADu, 0x05u, 0xB3u, 0x0Au, 0x3Du, 0x89u, 0x38u, 0xDEu,
};

typedef struct {
    bool found;
    uacpi_namespace_node *node;
    uacpi_namespace_node *controller;
    driver_i2c_hid_t *out;
} search_t;

static driver_i2c_hid_t g_devices[DEVICES_MAX];
static uacpi_namespace_node *g_nodes[DEVICES_MAX];
static uint32_t g_device_count;

static uacpi_iteration_decision take_connection(void *user, uacpi_resource *resource)
{
    search_t *search = user;
    if (resource->type != UACPI_RESOURCE_TYPE_SERIAL_I2C_CONNECTION) {
        return UACPI_ITERATION_DECISION_CONTINUE;
    }
    const uacpi_resource_i2c_connection *connection = &resource->i2c_connection;
    if (connection->addressing_mode != UACPI_I2C_7BIT ||
        connection->common.source.string == NULL ||
        uacpi_namespace_node_find(search->node, connection->common.source.string,
                                  &search->controller) != UACPI_STATUS_OK) {
        return UACPI_ITERATION_DECISION_CONTINUE;
    }
    search->out->address = connection->slave_address;
    search->out->speed_hz = connection->connection_speed;
    search->found = true;
    return UACPI_ITERATION_DECISION_BREAK;
}

static bool description_register(uacpi_namespace_node *node, uint16_t *out)
{
    const uacpi_data_view view = { .const_bytes = g_hid_over_i2c,
                                   .length = sizeof(g_hid_over_i2c) };
    uacpi_object *arguments[4] = {
        uacpi_object_create_buffer(view),
        uacpi_object_create_integer(DSM_REVISION),
        uacpi_object_create_integer(DSM_HID_DESCRIPTION),
        uacpi_object_create_package((uacpi_object_array){ .objects = NULL, .count = 0u }),
    };
    const uacpi_object_array list = { .objects = arguments, .count = 4u };
    uacpi_u64 value = 0u;
    const bool complete = arguments[0] != NULL && arguments[1] != NULL && arguments[2] != NULL &&
                          arguments[3] != NULL;
    const bool known = complete &&
                       uacpi_eval_integer(node, "_DSM", &list, &value) == UACPI_STATUS_OK;
    for (uint32_t i = 0u; i < 4u; ++i) {
        if (arguments[i] != NULL) {
            uacpi_object_unref(arguments[i]);
        }
    }
    *out = (uint16_t)value;
    return known;
}

static void switch_on(uacpi_namespace_node *node)
{
    uacpi_object *owner = NULL;
    uacpi_object_array list;
    if (uacpi_eval_simple_package(node, "_PR0", &owner) == UACPI_STATUS_OK) {
        if (uacpi_object_get_package(owner, &list) == UACPI_STATUS_OK) {
            for (uint32_t i = 0u; i < list.count; ++i) {
                uacpi_namespace_node *supply = NULL;
                if (uacpi_object_is_aml_namepath(list.objects[i]) &&
                    uacpi_object_resolve_as_aml_namepath(list.objects[i], node, &supply) ==
                        UACPI_STATUS_OK) {
                    (void)uacpi_execute_simple(supply, "_ON");
                }
            }
        }
        uacpi_object_unref(owner);
    }
    (void)uacpi_execute_simple(node, "_PS0");
}

static void learn_timing(uacpi_namespace_node *controller, const char *name,
                         driver_i2c_timing_t *out)
{
    uacpi_object *owner = NULL;
    uacpi_object_array list;
    uacpi_u64 numbers[3] = { 0u, 0u, 0u };
    if (uacpi_eval_simple_package(controller, name, &owner) != UACPI_STATUS_OK) {
        return;
    }
    bool good = uacpi_object_get_package(owner, &list) == UACPI_STATUS_OK && list.count >= 3u;
    for (uint32_t i = 0u; i < 3u && good; ++i) {
        good = uacpi_object_get_integer(list.objects[i], &numbers[i]) == UACPI_STATUS_OK;
    }
    uacpi_object_unref(owner);
    if (good && numbers[0] != 0u && numbers[1] != 0u) {
        *out = (driver_i2c_timing_t){ .known = true, .high = (uint16_t)numbers[0],
                                      .low = (uint16_t)numbers[1],
                                      .hold = (uint16_t)numbers[2] };
    }
}

static bool describe_controller(uacpi_namespace_node *controller, driver_i2c_hid_t *out)
{
    uacpi_id_string *id = NULL;
    learn_timing(controller, "SSCN", &out->standard);
    learn_timing(controller, "FMCN", &out->fast);
    if (uacpi_eval_hid(controller, &id) == UACPI_STATUS_OK) {
        uint32_t length = 0u;
        while (length + 1u < sizeof(out->controller_id) && length < id->size &&
               id->value[length] != '\0') {
            out->controller_id[length] = id->value[length];
            ++length;
        }
        out->controller_id[length] = '\0';
        uacpi_free_id_string(id);
        return memory_of_node(controller, &out->controller_base, &out->controller_size);
    }
    uacpi_u64 place = 0u;
    uint64_t bus = 0u;
    if (uacpi_eval_adr(controller, &place) != UACPI_STATUS_OK) {
        return false;
    }
    (void)firmware_number(uacpi_namespace_node_parent(controller), "_BBN", &bus);
    out->controller_on_pci = true;
    out->pci_bus = (uint8_t)bus;
    out->pci_device = (uint8_t)((place >> 16) & 0x1Fu);
    out->pci_function = (uint8_t)(place & 7u);
    return true;
}

static bool is_known(const uacpi_namespace_node *node)
{
    for (uint32_t i = 0u; i < g_device_count; ++i) {
        if (g_nodes[i] == node) {
            return true;
        }
    }
    return false;
}

static uacpi_iteration_decision found_device(void *user, uacpi_namespace_node *node,
                                             uacpi_u32 depth)
{
    (void)user;
    (void)depth;
    if (g_device_count == DEVICES_MAX || is_known(node)) {
        return UACPI_ITERATION_DECISION_CONTINUE;
    }
    driver_i2c_hid_t *out = &g_devices[g_device_count];
    *out = (driver_i2c_hid_t){ 0 };
    firmware_copy_name(node, out->name, sizeof(out->name));
    search_t search = { .node = node, .out = out };
    (void)uacpi_for_each_device_resource(node, "_CRS", take_connection, &search);
    if (!search.found) {
        driver_log(g_api, "acpi", "%s: the I2C connection is not described", out->name);
        return UACPI_ITERATION_DECISION_CONTINUE;
    }
    if (!description_register(node, &out->description)) {
        driver_log(g_api, "acpi", "%s: the HID description is not named", out->name);
        return UACPI_ITERATION_DECISION_CONTINUE;
    }
    switch_on(search.controller);
    switch_on(node);
    if (!describe_controller(search.controller, out)) {
        driver_log(g_api, "acpi", "%s: its I2C controller is not described", out->name);
        return UACPI_ITERATION_DECISION_CONTINUE;
    }
    g_nodes[g_device_count] = node;
    ++g_device_count;
    return UACPI_ITERATION_DECISION_CONTINUE;
}

void i2c_devices_start(void)
{
    (void)uacpi_find_devices("PNP0C50", found_device, NULL);
    (void)uacpi_find_devices("ACPI0C50", found_device, NULL);
}

bool i2c_devices_get(uint32_t index, driver_i2c_hid_t *out)
{
    if (index >= g_device_count) {
        return false;
    }
    *out = g_devices[index];
    return true;
}
