#include "IOMMU_Port.h"

#define REG_CAPABILITY  0x08u
#define REG_EXTENDED    0x10u
#define REG_COMMAND     0x18u
#define REG_STATUS      0x1Cu
#define REG_ROOT        0x20u
#define REG_FAULT       0x34u
#define REG_PROTECTED   0x64u
#define REG_QUEUE_TAIL  0x88u
#define REG_QUEUE       0x90u
#define UNIT_BYTES      0x1000u

#define BIT_TRANSLATE   (1u << 31)
#define BIT_ROOT        (1u << 30)
#define BIT_WRITE_FLUSH (1u << 27)
#define BIT_QUEUE       (1u << 26)
#define BIT_INTERRUPTS  (1u << 25)
#define ONE_SHOT_BITS   ((1u << 30) | (1u << 29) | (1u << 27) | (1u << 24))
#define PROTECTED_ON    (1u << 31)
#define PROTECTED_STATE 1u

#define CAP_WRITE_FLUSH (1ull << 4)
#define CAP_CACHES_GAPS (1ull << 7)
#define CAP_3_LEVELS    (1ull << 9)
#define CAP_4_LEVELS    (1ull << 10)
#define ECAP_COHERENT   1ull
#define ECAP_QUEUE      2ull

#define QUEUE_ENTRIES   256u
#define FORGET_CONTEXT  0x11ull
#define FORGET_PAGES    0x12ull
#define DRAIN           0xC0ull
#define WAIT_WRITE      0x25ull
#define DOMAIN          1ull
#define PRESENT         1ull
#define FAULT_VALID     (1ull << 63)
#define FAULT_READ      (1ull << 62)
#define FAULT_LOST      1u

#define TABLE_FIRST     48u
#define TYPE_UNIT       0u
#define TYPE_RESERVED   1u
#define SCOPE_ENDPOINT  1u
#define SCOPE_BRIDGE    2u

typedef struct {
    volatile uint8_t *registers;
    uint64_t *queue;
    uint64_t  queue_address;
    uint32_t  tail;
    uint64_t  capability;
    uint64_t  extended;
} unit_t;

static unit_t g_units[IOMMU_UNITS_MAX];
static uint32_t g_unit_count;
static const uint8_t *g_table;
static uint32_t g_table_length;
static uint64_t *g_root;
static uint64_t g_root_address;
static uint64_t *g_context[256];
static volatile uint32_t *g_done;
static uint64_t g_done_address;
static bool g_coherent;
static uint32_t g_levels;

static uint64_t make_table(uint64_t address, uint32_t level)
{
    (void)level;
    return address | 3u;
}

static uint64_t make_page(uint64_t address)
{
    return address | 3u;
}

static bool find(void)
{
    g_table = (const uint8_t *)g_api->platform.acpi_table("DMAR", &g_table_length);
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

static void command(const unit_t *unit, uint32_t bit, bool on)
{
    const uint32_t now = mmio_read32(unit->registers + REG_STATUS) & ~ONE_SHOT_BITS;
    mmio_write32(unit->registers + REG_COMMAND, on ? now | bit : now & ~bit);
    (void)iommu_wait32(unit->registers + REG_STATUS, bit,
                       on && bit != BIT_WRITE_FLUSH ? bit : 0u);
}

static void submit(unit_t *unit, uint64_t low, uint64_t high)
{
    uint64_t *entry = unit->queue + 2u * unit->tail;
    entry[0] = low;
    entry[1] = high;
    if (!g_coherent) {
        iommu_flush(entry, 16u);
    }
    unit->tail = (unit->tail + 1u) % QUEUE_ENTRIES;
}

static void ring(unit_t *unit)
{
    static uint32_t ticket;
    if (++ticket == 0u) {
        ticket = 1u;
    }
    submit(unit, WAIT_WRITE | (uint64_t)ticket << 32, g_done_address);
    g_api->hal.cpu_memory_barrier();
    mmio_write64(unit->registers + REG_QUEUE_TAIL, (uint64_t)unit->tail << 4);
    if (!iommu_wait32((const volatile uint8_t *)g_done, UINT32_MAX, ticket)) {
        g_api->dbg.write_string("[iommu] an old entry may still be used\n");
    }
}

static void forget(unit_t *unit, bool contexts)
{
    if ((unit->capability & CAP_WRITE_FLUSH) != 0u) {
        command(unit, BIT_WRITE_FLUSH, true);
    }
    if (contexts) {
        submit(unit, FORGET_CONTEXT, 0u);
    }
    submit(unit, FORGET_PAGES | DRAIN, 0u);
    ring(unit);
}

static bool add_unit(uint64_t base)
{
    volatile uint8_t *registers = (volatile uint8_t *)g_api->hw.map_mmio_range(base, UNIT_BYTES);
    if (registers == NULL || g_unit_count == IOMMU_UNITS_MAX) {
        return false;
    }
    unit_t *unit = &g_units[g_unit_count];
    unit->registers = registers;
    unit->capability = mmio_read64(registers + REG_CAPABILITY);
    unit->extended = mmio_read64(registers + REG_EXTENDED);
    unit->queue = (uint64_t *)iommu_pages(1u, &unit->queue_address);
    if (unit->capability == UINT64_MAX || (unit->extended & ECAP_QUEUE) == 0u ||
        unit->queue == NULL) {
        return false;
    }
    g_coherent = g_coherent && (unit->extended & ECAP_COHERENT) != 0u;
    if ((unit->capability & CAP_4_LEVELS) == 0u) {
        g_levels = 3u;
    }
    g_unit_count++;
    return true;
}

static bool levels_fit(void)
{
    const uint64_t wanted = g_levels == 4u ? CAP_4_LEVELS : CAP_3_LEVELS;
    for (uint32_t i = 0u; i < g_unit_count; ++i) {
        if ((g_units[i].capability & wanted) == 0u) {
            return false;
        }
    }
    return g_unit_count != 0u;
}

static bool admit(uint32_t requester)
{
    const uint32_t bus = requester >> 8;
    const uint32_t index = requester & 0xFFu;
    uint64_t address = 0u;
    if (g_context[bus] == NULL) {
        g_context[bus] = (uint64_t *)iommu_pages(1u, &address);
        if (g_context[bus] == NULL) {
            return false;
        }
        if (!g_coherent) {
            iommu_flush(g_context[bus], IOMMU_PAGE);
        }
        __atomic_store_n(&g_root[2u * bus], address | PRESENT, __ATOMIC_RELEASE);
        iommu_flush(&g_root[2u * bus], 16u);
    }
    uint64_t *entry = g_context[bus] + 2u * index;
    if ((entry[0] & PRESENT) != 0u) {
        return true;
    }
    entry[1] = DOMAIN << 8 | (g_levels - 2u);
    __atomic_store_n(&entry[0], tables_root() | PRESENT, __ATOMIC_RELEASE);
    iommu_flush(entry, 16u);
    for (uint32_t i = 0u; i < g_unit_count; ++i) {
        if ((mmio_read32(g_units[i].registers + REG_STATUS) & BIT_QUEUE) != 0u) {
            forget(&g_units[i], true);
        }
    }
    return true;
}

static void admit_scope(const uint8_t *scope, uint32_t length)
{
    uint32_t bus = scope[5];
    for (uint32_t at = 6u; at + 2u <= length; at += 2u) {
        const uint8_t device = scope[at];
        const uint8_t function = scope[at + 1u];
        if (at + 4u > length) {
            (void)admit(bus << 8 | (uint32_t)device << 3 | function);
            return;
        }
        bus = g_api->pci.read_config((uint8_t)bus, device, function, 0x18u) >> 8 & 0xFFu;
    }
}

static bool add_reserved(const uint8_t *part)
{
    const uint32_t length = (uint32_t)iommu_load(part + 2, 2u);
    const uint64_t base = iommu_load(part + 8, 8u);
    const uint64_t limit = iommu_load(part + 16, 8u);
    if (length < 24u || limit <= base || !tables_add(base, limit - base + 1u)) {
        return false;
    }
    for (uint32_t at = 24u; at + 6u <= length && part[at + 1u] >= 6u; at += part[at + 1u]) {
        if (part[at] == SCOPE_ENDPOINT || part[at] == SCOPE_BRIDGE) {
            admit_scope(part + at, part[at + 1u]);
        }
    }
    return true;
}

static bool start(void)
{
    uint64_t address = 0u;
    g_coherent = true;
    g_levels = 4u;
    for (const uint8_t *part = next_part(NULL); part != NULL; part = next_part(part)) {
        if (iommu_load(part, 2u) == TYPE_UNIT && !add_unit(iommu_load(part + 8, 8u))) {
            return false;
        }
    }
    g_root = (uint64_t *)iommu_pages(1u, &g_root_address);
    g_done = (volatile uint32_t *)iommu_pages(1u, &address);
    g_done_address = address;
    const table_format_t format = { make_table, make_page, g_levels, g_coherent };
    if (!levels_fit() || g_root == NULL || g_done == NULL || !tables_start(&format)) {
        return false;
    }
    for (const uint8_t *part = next_part(NULL); part != NULL; part = next_part(part)) {
        if (iommu_load(part, 2u) == TYPE_RESERVED && !add_reserved(part)) {
            return false;
        }
    }
    return true;
}

static bool enable(void)
{
    bool good = true;
    for (uint32_t i = 0u; i < g_unit_count; ++i) {
        unit_t *unit = &g_units[i];
        command(unit, BIT_TRANSLATE, false);
        command(unit, BIT_INTERRUPTS, false);
        command(unit, BIT_QUEUE, false);
        mmio_write64(unit->registers + REG_QUEUE_TAIL, 0u);
        mmio_write64(unit->registers + REG_QUEUE, unit->queue_address);
        command(unit, BIT_QUEUE, true);
        mmio_write64(unit->registers + REG_ROOT, g_root_address);
        command(unit, BIT_ROOT, true);
        forget(unit, true);
        command(unit, BIT_TRANSLATE, true);
        if ((mmio_read32(unit->registers + REG_PROTECTED) & PROTECTED_STATE) != 0u) {
            mmio_write32(unit->registers + REG_PROTECTED,
                         mmio_read32(unit->registers + REG_PROTECTED) & ~PROTECTED_ON);
        }
        good = good && (mmio_read32(unit->registers + REG_STATUS) & BIT_TRANSLATE) != 0u;
    }
    return good;
}

static void changed(bool removed)
{
    for (uint32_t i = 0u; i < g_unit_count; ++i) {
        unit_t *unit = &g_units[i];
        const bool on = (mmio_read32(unit->registers + REG_STATUS) & BIT_QUEUE) != 0u;
        if (on && (removed || (unit->capability & (CAP_CACHES_GAPS | CAP_WRITE_FLUSH)) != 0u)) {
            forget(unit, false);
        }
    }
}

static uint32_t take_unit_faults(const unit_t *unit, driver_iommu_fault_t *faults,
                                 uint32_t capacity)
{
    const uint32_t records = (uint32_t)(unit->capability >> 40 & 0xFFu) + 1u;
    volatile uint8_t *record =
        unit->registers + 16u * (uint32_t)(unit->capability >> 24 & 0x3FFu);
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < records && count < capacity; ++i, record += 16) {
        const uint64_t high = mmio_read64(record + 8);
        if ((high & FAULT_VALID) == 0u) {
            continue;
        }
        faults[count++] = (driver_iommu_fault_t){
            .address = mmio_read64(record) & ~(uint64_t)(IOMMU_PAGE - 1u),
            .requester = (uint16_t)high,
            .write = (high & FAULT_READ) == 0u,
        };
        mmio_write64(record + 8, FAULT_VALID);
    }
    mmio_write32(unit->registers + REG_FAULT, FAULT_LOST);
    return count;
}

static uint32_t take_faults(driver_iommu_fault_t *faults, uint32_t capacity)
{
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < g_unit_count && count < capacity; ++i) {
        count += take_unit_faults(&g_units[i], faults + count, capacity - count);
    }
    return count;
}

const iommu_port_t g_vtd_port = {
    .name = "Intel VT-d",
    .find = find,
    .start = start,
    .enable = enable,
    .changed = changed,
    .admit = admit,
    .take_faults = take_faults,
};
