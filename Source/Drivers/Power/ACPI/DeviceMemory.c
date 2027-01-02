#include "Firmware.h"

#include <uacpi/resources.h>
#include <uacpi/utilities.h>

typedef struct {
    uint64_t base;
    uint64_t size;
} range_t;

static uacpi_iteration_decision take_range(void *user, uacpi_resource *resource)
{
    range_t *range = user;
    switch (resource->type) {
    case UACPI_RESOURCE_TYPE_FIXED_MEMORY32:
        range->base = resource->fixed_memory32.address;
        range->size = resource->fixed_memory32.length;
        break;
    case UACPI_RESOURCE_TYPE_ADDRESS32:
        range->base = resource->address32.minimum;
        range->size = resource->address32.address_length;
        break;
    case UACPI_RESOURCE_TYPE_ADDRESS64:
        range->base = resource->address64.minimum;
        range->size = resource->address64.address_length;
        break;
    default:
        return UACPI_ITERATION_DECISION_CONTINUE;
    }
    return UACPI_ITERATION_DECISION_BREAK;
}

bool memory_of_node(uacpi_namespace_node *node, uint64_t *base, uint64_t *size)
{
    range_t range = { 0u, 0u };
    (void)uacpi_for_each_device_resource(node, "_CRS", take_range, &range);
    *base = range.base;
    *size = range.size;
    return range.size != 0u;
}

static uacpi_iteration_decision found_device(void *user, uacpi_namespace_node *node,
                                             uacpi_u32 depth)
{
    const range_t *range = user;
    (void)depth;
    (void)uacpi_for_each_device_resource(node, "_CRS", take_range, user);
    return range->size != 0u ? UACPI_ITERATION_DECISION_BREAK : UACPI_ITERATION_DECISION_CONTINUE;
}

bool memory_of_device(const char *id, uint64_t *base, uint64_t *size)
{
    range_t range = { 0u, 0u };
    (void)uacpi_find_devices(id, found_device, &range);
    *base = range.base;
    *size = range.size;
    return range.size != 0u;
}
