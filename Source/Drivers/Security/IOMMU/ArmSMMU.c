#include "IOMMU_Port.h"

#define REG_FEATURES    0x00u
#define REG_SIZES       0x04u
#define REG_FORMATS     0x14u
#define REG_CONTROL     0x20u
#define REG_CONTROL_NOW 0x24u
#define REG_MEMORY      0x28u
#define REG_OPTIONS     0x2Cu
#define REG_BYPASS      0x44u
#define REG_INTERRUPTS  0x50u
#define REG_STREAMS     0x80u
#define REG_STREAMS_FORM 0x88u
#define REG_COMMANDS    0x90u
#define REG_COMMAND_PUT 0x98u
#define REG_COMMAND_GET 0x9Cu
#define REG_EVENTS      0xA0u
#define REG_EVENT_PUT   0x100A8u
#define REG_EVENT_GET   0x100ACu
#define UNIT_BYTES      0x20000u

#define HAS_STAGE_1     (1u << 1)
#define HAS_TABLES_64   (1u << 3)
#define IS_COHERENT     (1u << 4)
#define TWO_LEVEL_SHIFT 27u
#define PRESET          (3u << 29)
#define HAS_4K          (1u << 4)

#define CONTROL_ON       1u
#define CONTROL_EVENTS   (1u << 2)
#define CONTROL_COMMANDS (1u << 3)
#define MEMORY_CACHED    0xD75u
#define OPTION_RECORD    (1u << 1)
#define OPTION_PRIVATE   (1u << 2)
#define BYPASS_ABORT     (1u << 20)
#define BYPASS_UPDATE    (1u << 31)
#define READ_ALLOCATE    (1ull << 62)

#define STREAM_BITS     16u
#define SPLIT           8u
#define STREAM_WORDS    8u
#define TWO_LEVEL       (1u << 16)
#define LINEAR_PAGES    1024u
#define SECOND_PAGES    4u
#define QUEUE_BITS      8u
#define EVENT_BITS      7u
#define COMMAND_WORDS   2u
#define EVENT_WORDS     4u

#define STREAM_VALID    1ull
#define STREAM_STAGE_1  (5ull << 1)
#define STREAM_CACHED   0xD4ull
#define STREAM_SHARED   (1ull << 44)

#define CONTEXT_FIRST   16ull
#define CONTEXT_CACHED  (1ull << 8 | 1ull << 10 | 3ull << 12)
#define CONTEXT_ONE     (1ull << 30)
#define CONTEXT_VALID   (1ull << 31)
#define CONTEXT_PRIVATE (1ull << 35)
#define CONTEXT_64      (1ull << 41)
#define CONTEXT_REPORT  (3ull << 45)
#define CONTEXT_ALONE   (1ull << 47)
#define ASID            1ull
#define MEMORY_NORMAL   0xFFull

#define FORGET_STREAM   0x03ull
#define FORGET_ALL      0x04ull
#define FORGET_PAGES    0x11ull
#define FORGET_ALL_PAGES 0x30ull
#define SYNC            0x46ull

#define EVENT_FIRST_PAGE 0x10u
#define EVENT_READ      (1ull << 35)

#define NODE_ROOT       2u
#define NODE_SMMU       4u

typedef struct {
    uint32_t offset;
    volatile uint8_t *registers;
    uint64_t *commands;
    uint64_t *events;
    uint64_t *streams;
    uint64_t *second[1u << (STREAM_BITS - SPLIT)];
    uint64_t  commands_address;
    uint64_t  events_address;
    uint64_t  streams_address;
    uint32_t  put;
    uint32_t  get_events;
    bool      two_level;
    bool      on;
} unit_t;

static unit_t g_units[IOMMU_UNITS_MAX];
static uint32_t g_unit_count;
static const uint8_t *g_table;
static uint32_t g_table_length;
static uint64_t *g_context;
static uint64_t g_context_address;
static uint64_t g_size_code;
static bool g_coherent;

static uint64_t make_table(uint64_t address, uint32_t level)
{
    (void)level;
    return address | 3u;
}

static uint64_t make_page(uint64_t address)
{
    return address | 3u | 1ull << 6 | 3ull << 8 | 1ull << 10 | 1ull << 11 | 3ull << 53;
}

static bool find(void)
{
    g_table = (const uint8_t *)g_api->platform.acpi_table("IORT", &g_table_length);
    if (g_table == NULL || g_table_length < 48u) {
        return false;
    }
    const uint32_t count = (uint32_t)iommu_load(g_table + 36, 4u);
    uint32_t at = (uint32_t)iommu_load(g_table + 40, 4u);
    for (uint32_t i = 0u; i < count && at + 16u <= g_table_length; ++i) {
        if (g_table[at] == NODE_SMMU) {
            return true;
        }
        at += (uint32_t)iommu_load(g_table + at + 1u, 2u);
    }
    return false;
}

static void publish(const void *start, size_t bytes)
{
    if (!g_coherent) {
        iommu_flush(start, bytes);
    }
    g_api->hal.cpu_memory_barrier();
}

static void submit(unit_t *unit, uint64_t low, uint64_t high)
{
    const uint32_t mask = (1u << QUEUE_BITS) - 1u;
    uint64_t *entry = unit->commands + COMMAND_WORDS * (unit->put & mask);
    entry[0] = low;
    entry[1] = high;
    publish(entry, 16u);
    unit->put = (unit->put + 1u) & ((2u << QUEUE_BITS) - 1u);
}

static bool ring(unit_t *unit)
{
    submit(unit, SYNC, 0u);
    mmio_write32(unit->registers + REG_COMMAND_PUT, unit->put);
    const bool done = iommu_wait32(unit->registers + REG_COMMAND_GET,
                                   (2u << QUEUE_BITS) - 1u, unit->put);
    if (!done) {
        g_api->dbg.write_string("[iommu] an old entry may still be used\n");
    }
    return done;
}

static bool add_unit(uint32_t offset)
{
    if (g_unit_count == IOMMU_UNITS_MAX) {
        return false;
    }
    unit_t *unit = &g_units[g_unit_count];
    unit->offset = offset;
    unit->registers = (volatile uint8_t *)g_api->hw.map_mmio_range(
        iommu_load(g_table + offset + 16u, 8u), UNIT_BYTES);
    if (unit->registers == NULL) {
        return false;
    }
    const uint32_t features = mmio_read32(unit->registers + REG_FEATURES);
    const uint32_t formats = mmio_read32(unit->registers + REG_FORMATS);
    const uint32_t size = formats & 7u;
    if ((features & HAS_STAGE_1) == 0u || (features & HAS_TABLES_64) == 0u ||
        (formats & HAS_4K) == 0u ||
        (mmio_read32(unit->registers + REG_SIZES) & PRESET) != 0u) {
        return false;
    }
    g_coherent = g_coherent && (features & IS_COHERENT) != 0u;
    g_size_code = size < g_size_code ? size : g_size_code;
    unit->two_level = (features >> TWO_LEVEL_SHIFT & 3u) == 1u;
    unit->commands = (uint64_t *)iommu_pages(1u, &unit->commands_address);
    unit->events = (uint64_t *)iommu_pages(1u, &unit->events_address);
    unit->streams = (uint64_t *)iommu_aligned_pages(unit->two_level ? 1u : LINEAR_PAGES,
                                                    &unit->streams_address);
    if (unit->commands == NULL || unit->events == NULL || unit->streams == NULL) {
        return false;
    }
    g_unit_count++;
    return true;
}

static uint64_t *stream_entry(unit_t *unit, uint32_t stream)
{
    if (stream >> STREAM_BITS != 0u) {
        return NULL;
    }
    if (!unit->two_level) {
        return unit->streams + STREAM_WORDS * stream;
    }
    const uint32_t first = stream >> SPLIT;
    if (unit->second[first] == NULL) {
        uint64_t address = 0u;
        uint64_t *made = (uint64_t *)iommu_aligned_pages(SECOND_PAGES, &address);
        if (made == NULL) {
            return NULL;
        }
        publish(made, SECOND_PAGES * IOMMU_PAGE);
        unit->second[first] = made;
        __atomic_store_n(&unit->streams[first], address | (SPLIT + 1u), __ATOMIC_RELEASE);
        publish(&unit->streams[first], 8u);
    }
    return unit->second[first] + STREAM_WORDS * (stream & ((1u << SPLIT) - 1u));
}

static bool admit_stream(unit_t *unit, uint32_t stream)
{
    uint64_t *entry = stream_entry(unit, stream);
    if (entry == NULL) {
        return false;
    }
    if ((entry[0] & STREAM_VALID) != 0u) {
        return true;
    }
    entry[1] = STREAM_CACHED | STREAM_SHARED;
    publish(entry, 64u);
    __atomic_store_n(&entry[0], g_context_address | STREAM_STAGE_1 | STREAM_VALID,
                     __ATOMIC_RELEASE);
    publish(entry, 64u);
    if (unit->on) {
        submit(unit, FORGET_STREAM | (uint64_t)stream << 32, 1u);
        return ring(unit);
    }
    return true;
}

static unit_t *unit_at(uint32_t offset)
{
    for (uint32_t i = 0u; i < g_unit_count; ++i) {
        if (g_units[i].offset == offset) {
            return &g_units[i];
        }
    }
    return NULL;
}

static bool admit_through(uint32_t node, uint32_t requester)
{
    const uint32_t count = (uint32_t)iommu_load(g_table + node + 8u, 4u);
    uint32_t at = node + (uint32_t)iommu_load(g_table + node + 12u, 4u);
    bool good = true;
    for (uint32_t i = 0u; i < count && at + 20u <= g_table_length; ++i, at += 20u) {
        const uint32_t first = (uint32_t)iommu_load(g_table + at, 4u);
        const uint32_t more = (uint32_t)iommu_load(g_table + at + 4u, 4u);
        const uint32_t output = (uint32_t)iommu_load(g_table + at + 8u, 4u);
        unit_t *unit = unit_at((uint32_t)iommu_load(g_table + at + 12u, 4u));
        if (unit != NULL && requester >= first && requester - first <= more) {
            good = admit_stream(unit, output + (requester - first)) && good;
        }
    }
    return good;
}

static bool admit(uint32_t requester)
{
    const uint32_t count = (uint32_t)iommu_load(g_table + 36, 4u);
    uint32_t at = (uint32_t)iommu_load(g_table + 40, 4u);
    bool good = true;
    for (uint32_t i = 0u; i < count && at + 32u <= g_table_length; ++i) {
        if (g_table[at] == NODE_ROOT && iommu_load(g_table + at + 28u, 4u) == 0u) {
            good = admit_through(at, requester) && good;
        }
        at += (uint32_t)iommu_load(g_table + at + 1u, 2u);
    }
    return good;
}

static bool start(void)
{
    const uint32_t count = (uint32_t)iommu_load(g_table + 36, 4u);
    uint32_t at = (uint32_t)iommu_load(g_table + 40, 4u);
    g_coherent = true;
    g_size_code = 5u;
    for (uint32_t i = 0u; i < count && at + 32u <= g_table_length; ++i) {
        if (g_table[at] == NODE_SMMU && !add_unit(at)) {
            return false;
        }
        at += (uint32_t)iommu_load(g_table + at + 1u, 2u);
    }
    const table_format_t format = { make_table, make_page, 4u, g_coherent };
    g_context = (uint64_t *)iommu_pages(1u, &g_context_address);
    if (g_context == NULL || !tables_start(&format)) {
        return false;
    }
    g_context[0] = CONTEXT_FIRST | CONTEXT_CACHED | CONTEXT_ONE | CONTEXT_VALID |
                   g_size_code << 32 | CONTEXT_PRIVATE | CONTEXT_64 | CONTEXT_REPORT |
                   CONTEXT_ALONE | ASID << 48;
    g_context[1] = tables_root();
    g_context[3] = MEMORY_NORMAL;
    publish(g_context, 64u);
    return true;
}

static bool set_control(const unit_t *unit, uint32_t value)
{
    mmio_write32(unit->registers + REG_CONTROL, value);
    return iommu_wait32(unit->registers + REG_CONTROL_NOW, UINT32_MAX, value);
}

static bool enable_unit(unit_t *unit)
{
    mmio_write32(unit->registers + REG_BYPASS, BYPASS_ABORT | BYPASS_UPDATE);
    if (!iommu_wait32(unit->registers + REG_BYPASS, BYPASS_UPDATE, 0u) || !set_control(unit, 0u)) {
        return false;
    }
    mmio_write32(unit->registers + REG_INTERRUPTS, 0u);
    mmio_write32(unit->registers + REG_MEMORY, MEMORY_CACHED);
    mmio_write32(unit->registers + REG_OPTIONS, OPTION_RECORD | OPTION_PRIVATE);
    mmio_write64(unit->registers + REG_STREAMS, unit->streams_address | READ_ALLOCATE);
    mmio_write32(unit->registers + REG_STREAMS_FORM,
                 STREAM_BITS | (unit->two_level ? SPLIT << 6 | TWO_LEVEL : 0u));
    mmio_write64(unit->registers + REG_COMMANDS,
                 unit->commands_address | READ_ALLOCATE | QUEUE_BITS);
    mmio_write32(unit->registers + REG_COMMAND_PUT, 0u);
    mmio_write32(unit->registers + REG_COMMAND_GET, 0u);
    if (!set_control(unit, CONTROL_COMMANDS)) {
        return false;
    }
    submit(unit, FORGET_ALL, 31u);
    submit(unit, FORGET_ALL_PAGES, 0u);
    if (!ring(unit)) {
        return false;
    }
    mmio_write64(unit->registers + REG_EVENTS, unit->events_address | READ_ALLOCATE | EVENT_BITS);
    mmio_write32(unit->registers + REG_EVENT_PUT, 0u);
    mmio_write32(unit->registers + REG_EVENT_GET, 0u);
    unit->on = set_control(unit, CONTROL_COMMANDS | CONTROL_EVENTS) &&
               set_control(unit, CONTROL_COMMANDS | CONTROL_EVENTS | CONTROL_ON);
    return unit->on;
}

static bool enable(void)
{
    bool good = true;
    for (uint32_t i = 0u; i < g_unit_count; ++i) {
        good = enable_unit(&g_units[i]) && good;
    }
    return good;
}

static void changed(bool removed)
{
    for (uint32_t i = 0u; removed && i < g_unit_count; ++i) {
        if (g_units[i].on) {
            submit(&g_units[i], FORGET_PAGES | ASID << 48, 0u);
            (void)ring(&g_units[i]);
        }
    }
}

static uint32_t take_unit_faults(unit_t *unit, driver_iommu_fault_t *faults, uint32_t capacity)
{
    const uint32_t mask = (2u << EVENT_BITS) - 1u;
    const uint32_t put = mmio_read32(unit->registers + REG_EVENT_PUT);
    uint32_t count = 0u;
    if (unit->get_events == (put & mask)) {
        return 0u;
    }
    while (unit->get_events != (put & mask) && count < capacity) {
        const uint64_t *event =
            unit->events + EVENT_WORDS * (unit->get_events & ((1u << EVENT_BITS) - 1u));
        if (!g_coherent) {
            iommu_flush(event, 32u);
        }
        const bool pages = (event[0] & 0xFFu) >= EVENT_FIRST_PAGE;
        faults[count++] = (driver_iommu_fault_t){
            .address = pages ? event[2] & ~(uint64_t)(IOMMU_PAGE - 1u) : 0u,
            .requester = (uint16_t)(event[0] >> 32),
            .write = pages && (event[1] & EVENT_READ) == 0u,
        };
        unit->get_events = (unit->get_events + 1u) & mask;
    }
    mmio_write32(unit->registers + REG_EVENT_GET, unit->get_events | (put & (1u << 31)));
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

const iommu_port_t g_smmu_port = {
    .name = "Arm SMMUv3",
    .find = find,
    .start = start,
    .enable = enable,
    .changed = changed,
    .admit = admit,
    .take_faults = take_faults,
};
