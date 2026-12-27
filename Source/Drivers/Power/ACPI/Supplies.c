#include "Firmware.h"

#include <uacpi/notify.h>
#include <uacpi/utilities.h>

#define UNKNOWN 0xFFFFFFFFu
#define NOTIFY_INFORMATION 0x81u
#define STATUS_PRESENT 0x10u

#define STATE_DISCHARGING 1u
#define STATE_CHARGING    2u

typedef struct {
    uacpi_namespace_node *node;
    bool described;
    driver_power_supply_t shown;
} supply_t;

static supply_t g_supplies[SUPPLIES_MAX];
static uint32_t g_supply_count;

static bool package_of(uacpi_namespace_node *node, const char *name, uint32_t least,
                       uacpi_object **owner, uacpi_object_array *out)
{
    if (uacpi_eval_simple_package(node, name, owner) != UACPI_STATUS_OK) {
        return false;
    }
    if (uacpi_object_get_package(*owner, out) != UACPI_STATUS_OK || out->count < least) {
        uacpi_object_unref(*owner);
        return false;
    }
    return true;
}

static uint32_t number_at(const uacpi_object_array *list, uint32_t index)
{
    uacpi_u64 value = UNKNOWN;
    return uacpi_object_get_integer(list->objects[index], &value) == UACPI_STATUS_OK
               ? (uint32_t)value : UNKNOWN;
}

static uint32_t known(uint32_t value)
{
    return value == UNKNOWN ? 0u : value;
}

static void text_at(const uacpi_object_array *list, uint32_t index, char *out, uint32_t capacity)
{
    uacpi_data_view text;
    uint32_t length = 0u;
    if (uacpi_object_get_string_or_buffer(list->objects[index], &text) == UACPI_STATUS_OK) {
        while (length < text.length && length + 1u < capacity && text.const_bytes[length] >= ' ' &&
               text.const_bytes[length] < 127u) {
            out[length] = (char)text.const_bytes[length];
            ++length;
        }
    }
    while (length > 0u && out[length - 1u] == ' ') {
        --length;
    }
    out[length] = '\0';
}

static bool describe(supply_t *supply)
{
    uacpi_object *owner = NULL;
    uacpi_object_array list;
    uint32_t first = 1u;
    uint32_t texts = 16u;
    if (!package_of(supply->node, "_BIX", 20u, &owner, &list)) {
        first = 0u;
        texts = 9u;
        if (!package_of(supply->node, "_BIF", 13u, &owner, &list)) {
            return false;
        }
    }
    driver_power_supply_t *shown = &supply->shown;
    shown->counts_charge = number_at(&list, first) == 1u;
    shown->design = known(number_at(&list, first + 1u));
    shown->full = known(number_at(&list, first + 2u));
    shown->design_voltage = known(number_at(&list, first + 4u));
    shown->warning = known(number_at(&list, first + 5u));
    shown->cycles = first != 0u ? known(number_at(&list, 8u)) : 0u;
    text_at(&list, texts, shown->model, sizeof(shown->model));
    text_at(&list, texts + 1u, shown->serial, sizeof(shown->serial));
    text_at(&list, texts + 2u, shown->technology, sizeof(shown->technology));
    text_at(&list, texts + 3u, shown->maker, sizeof(shown->maker));
    uacpi_object_unref(owner);
    return true;
}

static driver_power_state_t state_of(uint32_t bits, const driver_power_supply_t *shown)
{
    if ((bits & STATE_CHARGING) != 0u) {
        return DRIVER_POWER_STATE_CHARGING;
    }
    if ((bits & STATE_DISCHARGING) != 0u) {
        return DRIVER_POWER_STATE_DISCHARGING;
    }
    return shown->full != 0u && shown->remaining >= shown->full - shown->full / 20u
               ? DRIVER_POWER_STATE_FULL : DRIVER_POWER_STATE_IDLE;
}

static void refresh_battery(supply_t *supply)
{
    driver_power_supply_t *shown = &supply->shown;
    uacpi_u32 status = 0u;
    shown->present = uacpi_eval_sta(supply->node, &status) == UACPI_STATUS_OK &&
                     (status & STATUS_PRESENT) != 0u;
    if (!shown->present) {
        supply->described = false;
        return;
    }
    if (!supply->described) {
        supply->described = describe(supply);
    }
    uacpi_object *owner = NULL;
    uacpi_object_array list;
    if (!package_of(supply->node, "_BST", 4u, &owner, &list)) {
        shown->state = DRIVER_POWER_STATE_UNKNOWN;
        return;
    }
    shown->rate = known(number_at(&list, 1u));
    shown->remaining = known(number_at(&list, 2u));
    shown->voltage = known(number_at(&list, 3u));
    shown->state = state_of(number_at(&list, 0u), shown);
    uacpi_object_unref(owner);
}

static void refresh(supply_t *supply)
{
    if (!supply->shown.mains) {
        refresh_battery(supply);
        return;
    }
    uint64_t online = 0u;
    supply->shown.present = true;
    supply->shown.online = firmware_number(supply->node, "_PSR", &online) && online == 1u;
}

static uacpi_status supply_notified(uacpi_handle context, uacpi_namespace_node *node,
                                    uacpi_u64 value)
{
    (void)node;
    supply_t *supply = context;
    if (value == NOTIFY_INFORMATION) {
        supply->described = false;
    }
    supplies_refresh();
    g_api->platform.power_event(DRIVER_POWER_EVENT_SUPPLY);
    return UACPI_STATUS_OK;
}

static uacpi_iteration_decision found_supply(void *user, uacpi_namespace_node *node,
                                             uacpi_u32 depth)
{
    (void)depth;
    if (g_supply_count == SUPPLIES_MAX) {
        return UACPI_ITERATION_DECISION_BREAK;
    }
    supply_t *supply = &g_supplies[g_supply_count++];
    supply->node = node;
    supply->shown.mains = user != NULL;
    firmware_copy_name(node, supply->shown.name, sizeof(supply->shown.name));
    (void)uacpi_install_notify_handler(node, supply_notified, supply);
    return UACPI_ITERATION_DECISION_CONTINUE;
}

void supplies_start(void)
{
    (void)uacpi_find_devices("PNP0C0A", found_supply, NULL);
    (void)uacpi_find_devices("ACPI0003", found_supply, g_supplies);
}

void supplies_refresh(void)
{
    for (uint32_t i = 0u; i < g_supply_count; ++i) {
        refresh(&g_supplies[i]);
    }
}

uint32_t supplies_count(void)
{
    return g_supply_count;
}

bool supplies_get(uint32_t index, driver_power_supply_t *out)
{
    if (index >= g_supply_count) {
        return false;
    }
    *out = g_supplies[index].shown;
    return true;
}
