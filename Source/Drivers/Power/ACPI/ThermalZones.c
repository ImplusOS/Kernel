#include "Firmware.h"

#include <uacpi/notify.h>

#define ZERO_CELSIUS_TENTHS 2732
#define TENTHS_MAX 6000u

typedef struct {
    uacpi_namespace_node *node;
    driver_thermal_zone_t shown;
} zone_t;

static zone_t g_zones[ZONES_MAX];
static uint32_t g_zone_count;

static bool temperature(uacpi_namespace_node *node, const char *name, int32_t *out)
{
    uint64_t tenths = 0u;
    if (!firmware_number(node, name, &tenths) || tenths == 0u || tenths > TENTHS_MAX) {
        return false;
    }
    *out = ((int32_t)tenths - ZERO_CELSIUS_TENTHS) * 100;
    return true;
}

static void refresh(zone_t *zone)
{
    driver_thermal_zone_t *shown = &zone->shown;
    shown->has_temperature = temperature(zone->node, "_TMP", &shown->temperature);
    shown->has_passive = temperature(zone->node, "_PSV", &shown->passive);
    shown->has_hot = temperature(zone->node, "_HOT", &shown->hot);
    shown->has_critical = temperature(zone->node, "_CRT", &shown->critical);
}

static uacpi_status zone_notified(uacpi_handle context, uacpi_namespace_node *node,
                                  uacpi_u64 value)
{
    (void)node;
    (void)value;
    refresh(context);
    g_api->platform.power_event(DRIVER_POWER_EVENT_THERMAL);
    return UACPI_STATUS_OK;
}

static uacpi_iteration_decision found_zone(void *user, uacpi_namespace_node *node,
                                           uacpi_u32 depth)
{
    (void)user;
    (void)depth;
    if (g_zone_count == ZONES_MAX) {
        return UACPI_ITERATION_DECISION_BREAK;
    }
    zone_t *zone = &g_zones[g_zone_count++];
    zone->node = node;
    firmware_copy_name(node, zone->shown.name, sizeof(zone->shown.name));
    (void)uacpi_install_notify_handler(node, zone_notified, zone);
    return UACPI_ITERATION_DECISION_CONTINUE;
}

void zones_start(void)
{
    (void)uacpi_namespace_for_each_child(uacpi_namespace_root(), found_zone, NULL,
                                         UACPI_OBJECT_THERMAL_ZONE_BIT, UACPI_MAX_DEPTH_ANY,
                                         NULL);
}

void zones_refresh(void)
{
    for (uint32_t i = 0u; i < g_zone_count; ++i) {
        refresh(&g_zones[i]);
    }
}

uint32_t zones_count(void)
{
    return g_zone_count;
}

bool zones_get(uint32_t index, driver_thermal_zone_t *out)
{
    if (index >= g_zone_count) {
        return false;
    }
    *out = g_zones[index].shown;
    return true;
}
