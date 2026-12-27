#include "IOMMU_Port.h"

#define REG_DEVICES     0x00u
#define REG_COMMANDS    0x08u
#define REG_EVENTS      0x10u
#define REG_CONTROL     0x18u
#define REG_COMMAND_TAIL 0x2008u
#define REG_COMMAND_HEAD 0x2000u
#define REG_EVENT_HEAD  0x2010u
#define REG_EVENT_TAIL  0x2018u
#define REG_STATUS      0x2020u
#define UNIT_BYTES      0x4000u

#define CONTROL_ON       1ull
#define CONTROL_EVENTS   (1ull << 2)
#define CONTROL_COHERENT (1ull << 10)
#define CONTROL_COMMANDS (1ull << 12)

#define DEVICES         65536u
#define DEVICE_WORDS    4u
#define DEVICE_PAGES    512u
#define QUEUE_ENTRIES   512u
#define QUEUE_PAGES     2u
#define QUEUE_LENGTH    (9ull << 56)
#define DOMAIN          1ull
#define LEVELS          4u

#define DEVICE_VALID    3ull
#define ACCESS          (3ull << 61)
#define COMMAND_WAIT    (1ull << 60)
#define COMMAND_DEVICE  (2ull << 60)
#define COMMAND_PAGES   (3ull << 60)
#define ALL_PAGES       0x7FFFFFFFFFFFF003ull
#define EVENT_PAGE      2u
#define EVENT_WRITE     (1ull << 53)
#define EVENT_OVERFLOW  1u

#define TABLE_FIRST     48u
#define TYPE_UNIT_OLD   0x10u
#define TYPE_UNIT       0x11u
#define TYPE_UNIT_NAMED 0x40u
#define TYPE_MEMORY_ALL 0x20u
#define TYPE_MEMORY_ONE 0x21u
#define TYPE_MEMORY_SPAN 0x22u

typedef struct {
    uint64_t base;
    volatile uint8_t *registers;
    uint64_t *commands;
    uint64_t *events;
    uint64_t  commands_address;
    uint64_t  events_address;
    uint32_t  tail;
    bool      on;
} unit_t;

static unit_t g_units[IOMMU_UNITS_MAX];
static uint32_t g_unit_count;
static const uint8_t *g_table;
static uint32_t g_table_length;
static uint64_t *g_devices;
static uint64_t g_devices_address;
static volatile uint32_t *g_done;
static uint64_t g_done_address;

static uint64_t make_table(uint64_t address, uint32_t level)
{
    return address | 1u | (uint64_t)level << 9 | ACCESS;
}

static uint64_t make_page(uint64_t address)
{
    return address | 1u | 1ull << 60 | ACCESS;
}

static bool find(void)
{
    g_table = (const uint8_t *)g_api->platform.acpi_table("IVRS", &g_table_length);
    return g_table != NULL && g_table_length > TABLE_FIRST;
}

static const uint8_t *next_part(const uint8_t *part)
{
    const uint8_t *end = g_table + g_table_length;
    const uint8_t *next = part == NULL ? g_table + TABLE_FIRST : part + iommu_load(part + 2, 2u);
    return next + 4 <= end && iommu_load(next + 2, 2u) >= 4u &&
                   next + iommu_load(next + 2, 2u) <= end
               ? next : NULL;
}

static void submit(unit_t *unit, uint64_t low, uint64_t high)
{
    unit->commands[2u * unit->tail] = low;
    unit->commands[2u * unit->tail + 1u] = high;
    unit->tail = (unit->tail + 1u) % QUEUE_ENTRIES;
}

static void ring(unit_t *unit)
{
    static uint32_t ticket;
    if (++ticket == 0u) {
        ticket = 1u;
    }
    submit(unit, COMMAND_WAIT | g_done_address | 1u, ticket);
    g_api->hal.cpu_memory_barrier();
    mmio_write64(unit->registers + REG_COMMAND_TAIL, (uint64_t)unit->tail << 4);
    if (!iommu_wait32((const volatile uint8_t *)g_done, UINT32_MAX, ticket)) {
        g_api->dbg.write_string("[iommu] an old entry may still be used\n");
    }
}

static void changed(bool removed)
{
    (void)removed;
    for (uint32_t i = 0u; i < g_unit_count; ++i) {
        if (g_units[i].on) {
            submit(&g_units[i], COMMAND_PAGES | DOMAIN << 32, ALL_PAGES);
            ring(&g_units[i]);
        }
    }
}

static bool admit(uint32_t requester)
{
    uint64_t *entry = g_devices + DEVICE_WORDS * requester;
    if ((entry[0] & ACCESS) != 0u) {
        return true;
    }
    entry[1] = DOMAIN;
    g_api->hal.cpu_memory_barrier();
    __atomic_store_n(&entry[0], tables_root() | DEVICE_VALID | (uint64_t)LEVELS << 9 | ACCESS,
                     __ATOMIC_RELEASE);
    for (uint32_t i = 0u; i < g_unit_count; ++i) {
        if (g_units[i].on) {
            submit(&g_units[i], COMMAND_DEVICE | requester, 0u);
            ring(&g_units[i]);
        }
    }
    return true;
}

static bool add_unit(uint64_t base)
{
    for (uint32_t i = 0u; i < g_unit_count; ++i) {
        if (g_units[i].base == base) {
            return true;
        }
    }
    if (g_unit_count == IOMMU_UNITS_MAX) {
        return false;
    }
    unit_t *unit = &g_units[g_unit_count];
    unit->base = base;
    unit->registers = (volatile uint8_t *)g_api->hw.map_mmio_range(base, UNIT_BYTES);
    unit->commands = (uint64_t *)iommu_pages(QUEUE_PAGES, &unit->commands_address);
    unit->events = (uint64_t *)iommu_pages(QUEUE_PAGES, &unit->events_address);
    if (unit->registers == NULL || unit->commands == NULL || unit->events == NULL) {
        return false;
    }
    g_unit_count++;
    return true;
}

static bool add_memory(const uint8_t *part, uint32_t type)
{
    if (iommu_load(part + 2, 2u) < 32u) {
        return false;
    }
    const uint32_t first = (uint32_t)iommu_load(part + 4, 2u);
    const uint32_t last = type == TYPE_MEMORY_SPAN ? (uint32_t)iommu_load(part + 6, 2u) : first;
    if (!tables_add(iommu_load(part + 16, 8u), iommu_load(part + 24, 8u))) {
        return false;
    }
    for (uint32_t id = first; type != TYPE_MEMORY_ALL && id <= last; ++id) {
        (void)admit(id);
    }
    return true;
}

static bool start(void)
{
    const table_format_t format = { make_table, make_page, LEVELS, true };
    uint64_t address = 0u;
    g_devices = (uint64_t *)iommu_pages(DEVICE_PAGES, &g_devices_address);
    g_done = (volatile uint32_t *)iommu_pages(1u, &address);
    g_done_address = address;
    if (g_devices == NULL || g_done == NULL || !tables_start(&format)) {
        return false;
    }
    for (uint32_t i = 0u; i < DEVICES; ++i) {
        g_devices[DEVICE_WORDS * i] = DEVICE_VALID;
    }
    for (const uint8_t *part = next_part(NULL); part != NULL; part = next_part(part)) {
        const uint32_t type = part[0];
        const bool is_unit = type == TYPE_UNIT_OLD || type == TYPE_UNIT || type == TYPE_UNIT_NAMED;
        if (is_unit && !add_unit(iommu_load(part + 8, 8u))) {
            return false;
        }
        if (type >= TYPE_MEMORY_ALL && type <= TYPE_MEMORY_SPAN && !add_memory(part, type)) {
            return false;
        }
    }
    return g_unit_count != 0u;
}

static bool enable(void)
{
    for (uint32_t i = 0u; i < g_unit_count; ++i) {
        unit_t *unit = &g_units[i];
        mmio_write64(unit->registers + REG_CONTROL, 0u);
        mmio_write64(unit->registers + REG_DEVICES, g_devices_address | (DEVICE_PAGES - 1u));
        mmio_write64(unit->registers + REG_COMMANDS, unit->commands_address | QUEUE_LENGTH);
        mmio_write64(unit->registers + REG_EVENTS, unit->events_address | QUEUE_LENGTH);
        mmio_write64(unit->registers + REG_COMMAND_HEAD, 0u);
        mmio_write64(unit->registers + REG_COMMAND_TAIL, 0u);
        mmio_write64(unit->registers + REG_EVENT_HEAD, 0u);
        mmio_write64(unit->registers + REG_EVENT_TAIL, 0u);
        g_api->hal.cpu_memory_barrier();
        mmio_write64(unit->registers + REG_CONTROL, CONTROL_ON | CONTROL_EVENTS |
                                                        CONTROL_COHERENT | CONTROL_COMMANDS);
        unit->on = true;
        submit(unit, COMMAND_PAGES | DOMAIN << 32, ALL_PAGES);
        ring(unit);
        if (__atomic_load_n(g_done, __ATOMIC_ACQUIRE) == 0u) {
            return false;
        }
    }
    return true;
}

static uint32_t take_faults(driver_iommu_fault_t *faults, uint32_t capacity)
{
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < g_unit_count; ++i) {
        unit_t *unit = &g_units[i];
        const uint64_t tail = mmio_read64(unit->registers + REG_EVENT_TAIL);
        uint64_t head = mmio_read64(unit->registers + REG_EVENT_HEAD);
        if (head == tail) {
            continue;
        }
        while (head != tail && count < capacity) {
            const uint64_t *event = unit->events + head / 8u;
            if (event[0] >> 60 == EVENT_PAGE) {
                faults[count++] = (driver_iommu_fault_t){
                    .address = event[1] & ~(uint64_t)(IOMMU_PAGE - 1u),
                    .requester = (uint16_t)event[0],
                    .write = (event[0] & EVENT_WRITE) != 0u,
                };
            }
            head = (head + 16u) % (QUEUE_ENTRIES * 16u);
        }
        mmio_write64(unit->registers + REG_EVENT_HEAD, head);
        if ((mmio_read64(unit->registers + REG_STATUS) & EVENT_OVERFLOW) != 0u) {
            const uint64_t control = mmio_read64(unit->registers + REG_CONTROL);
            mmio_write64(unit->registers + REG_CONTROL, control & ~CONTROL_EVENTS);
            mmio_write64(unit->registers + REG_STATUS, EVENT_OVERFLOW);
            mmio_write64(unit->registers + REG_CONTROL, control);
        }
    }
    return count;
}

const iommu_port_t g_amd_port = {
    .name = "AMD-Vi",
    .find = find,
    .start = start,
    .enable = enable,
    .changed = changed,
    .admit = admit,
    .take_faults = take_faults,
};
