#include "Firmware.h"

#include <uacpi/kernel_api.h>
#include <uacpi/resources.h>
#include <uacpi/utilities.h>

#define LINES_MAX 16u

typedef struct {
    uacpi_namespace_node *node;
    uint32_t line;
    bool level;
    volatile uint32_t pending;
} event_line_t;

static event_line_t g_lines[LINES_MAX];
static uint32_t g_line_count;

static void line_fired(void *context)
{
    event_line_t *line = context;
    if (line->level) {
        g_api->platform.mask_line(line->line);
    }
    __atomic_store_n(&line->pending, 1u, __ATOMIC_RELEASE);
    g_api->platform.power_work_ready();
}

static void add_line(uacpi_namespace_node *node, uint32_t number, bool level, bool active_low)
{
    if (g_line_count == LINES_MAX) {
        return;
    }
    event_line_t *line = &g_lines[g_line_count];
    *line = (event_line_t){ .node = node, .line = number, .level = level };
    if (g_api->platform.connect_line(number, level, active_low, line_fired, line)) {
        ++g_line_count;
    }
}

static uacpi_iteration_decision take_line(void *user, uacpi_resource *resource)
{
    uacpi_namespace_node *node = user;
    if (resource->type == UACPI_RESOURCE_TYPE_EXTENDED_IRQ) {
        const uacpi_resource_extended_irq *irq = &resource->extended_irq;
        for (uint32_t i = 0u; i < irq->num_irqs; ++i) {
            add_line(node, irq->irqs[i], irq->triggering == UACPI_TRIGGERING_LEVEL,
                     irq->polarity == UACPI_POLARITY_ACTIVE_LOW);
        }
    } else if (resource->type == UACPI_RESOURCE_TYPE_IRQ) {
        const uacpi_resource_irq *irq = &resource->irq;
        for (uint32_t i = 0u; i < irq->num_irqs; ++i) {
            add_line(node, irq->irqs[i], irq->triggering == UACPI_TRIGGERING_LEVEL,
                     irq->polarity == UACPI_POLARITY_ACTIVE_LOW);
        }
    }
    return UACPI_ITERATION_DECISION_CONTINUE;
}

static uacpi_iteration_decision found_device(void *user, uacpi_namespace_node *node,
                                             uacpi_u32 depth)
{
    (void)user;
    (void)depth;
    (void)uacpi_for_each_device_resource(node, "_CRS", take_line, node);
    return UACPI_ITERATION_DECISION_CONTINUE;
}

void event_devices_start(void)
{
    (void)uacpi_find_devices("ACPI0013", found_device, NULL);
    if (g_line_count != 0u) {
        firmware_log_number("generic event device, lines: ", g_line_count);
    }
}

bool event_devices_have_pending(void)
{
    for (uint32_t i = 0u; i < g_line_count; ++i) {
        if (__atomic_load_n(&g_lines[i].pending, __ATOMIC_ACQUIRE) != 0u) {
            return true;
        }
    }
    return false;
}

static void run_event(const event_line_t *line)
{
    static const char digits[] = "0123456789ABCDEF";
    if (line->line < 256u) {
        const char name[5] = { '_', line->level ? 'L' : 'E', digits[line->line >> 4],
                               digits[line->line & 15u], '\0' };
        if (uacpi_execute_simple(line->node, name) == UACPI_STATUS_OK) {
            return;
        }
    }
    uacpi_object *number = uacpi_object_create_integer(line->line);
    if (number == NULL) {
        return;
    }
    const uacpi_object_array arguments = { .objects = &number, .count = 1u };
    if (uacpi_execute(line->node, "_EVT", &arguments) != UACPI_STATUS_OK) {
        firmware_log_number("no method for event line ", line->line);
    }
    uacpi_object_unref(number);
}

void event_devices_run_pending(void)
{
    for (uint32_t i = 0u; i < g_line_count; ++i) {
        event_line_t *line = &g_lines[i];
        if (__atomic_exchange_n(&line->pending, 0u, __ATOMIC_ACQ_REL) == 0u) {
            continue;
        }
        run_event(line);
        if (line->level) {
            g_api->platform.unmask_line(line->line);
        }
    }
}
