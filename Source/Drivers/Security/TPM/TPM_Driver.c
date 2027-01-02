#include "Interfaces/MMIO.h"
#include "TPM_Port.h"

#define TABLE_CONTROL_AREA 40u
#define TABLE_START_METHOD 48u
#define TABLE_BYTES_MIN    52u
#define START_TIS          6u
#define START_CRB          7u
#define TIS_DEFAULT        0xFED40000u
#define TIS_BYTES          0x5000u
#define CRB_CONTROL_OFFSET 0x40u
#define CRB_BYTES          0x1000u
#define DEVICE_NAME        "MSFT0101"
#define FAST_POLLS         200u

const driver_binary_t *g_api;
static const tpm_port_t *g_port;

static uint64_t load(const uint8_t *at, uint32_t bytes)
{
    uint64_t value = 0u;
    for (uint32_t i = 0u; i < bytes; ++i) {
        value |= (uint64_t)at[i] << (8u * i);
    }
    return value;
}

bool tpm_wait(const volatile uint8_t *address, uint32_t mask, uint32_t wanted, uint32_t limit_ms)
{
    for (uint32_t i = 0u; i < FAST_POLLS; ++i) {
        if ((mmio_read32(address) & mask) == wanted) {
            return true;
        }
    }
    const uint64_t begin = g_api->timer.monotonic_ns();
    while (g_api->timer.monotonic_ns() - begin < (uint64_t)limit_ms * 1000000u) {
        g_api->platform.sleep_in_place(1u);
        if ((mmio_read32(address) & mask) == wanted) {
            return true;
        }
    }
    return false;
}

uint32_t tpm_answer_length(const uint8_t *header)
{
    return (uint32_t)header[2] << 24 | (uint32_t)header[3] << 16 | (uint32_t)header[4] << 8 |
           header[5];
}

static uint64_t find_registers(const uint8_t *table, uint32_t method)
{
    const uint64_t control = load(table + TABLE_CONTROL_AREA, 8u);
    uint64_t base = 0u;
    uint64_t size = 0u;
    if (method == START_CRB) {
        return control >= CRB_CONTROL_OFFSET ? control - CRB_CONTROL_OFFSET : 0u;
    }
    if (g_api->platform.acpi_memory(DEVICE_NAME, &base, &size)) {
        return base;
    }
#if defined(__x86_64__)
    return TIS_DEFAULT;
#else
    return 0u;
#endif
}

static bool start(void)
{
    uint32_t length = 0u;
    const uint8_t *table = g_api->platform.acpi_table("TPM2", &length);
    if (g_port != NULL) {
        return true;
    }
    if (table == NULL || length < TABLE_BYTES_MIN) {
        return false;
    }
    const uint32_t method = (uint32_t)load(table + TABLE_START_METHOD, 4u);
    const tpm_port_t *port = method == START_TIS   ? &g_tis_port
                             : method == START_CRB ? &g_crb_port : NULL;
    if (port == NULL) {
        g_api->dbg.write_string("[tpm] no support for start method ");
        g_api->dbg.write_uint32(method);
        g_api->dbg.write_string("\n");
        return false;
    }
    const uint64_t base = find_registers(table, method);
    driver_log(g_api, "tpm", "start method %u, registers at 0x%llx", method, (unsigned long long)base);
    volatile uint8_t *registers =
        base != 0u ? g_api->hw.map_mmio_range(base, port == &g_tis_port ? TIS_BYTES : CRB_BYTES)
                   : NULL;
    if (registers == NULL || !port->start(registers)) {
        g_api->dbg.write_string("[tpm] the chip does not answer\n");
        return false;
    }
    g_port = port;
    g_api->dbg.write_string(port == &g_tis_port ? "[tpm] ready (TIS)\n" : "[tpm] ready (CRB)\n");
    return true;
}

static int32_t transmit(uint8_t *buffer, uint32_t command_bytes, uint32_t capacity)
{
    return g_port != NULL ? g_port->transmit(buffer, command_bytes, capacity) : -1;
}

static const driver_tpm_t g_tpm = {
    .start = start,
    .transmit = transmit,
};

static const driver_module_descriptor_t g_module = {
    .magic = DRIVER_DESCRIPTOR_MAGIC,
    .version = DRIVER_DESCRIPTOR_VERSION,
    .kind = DEVICE_TYPE_TPM,
    .load_priority = 130u,
    .deps = { NULL },
    .driver_api = &g_tpm,
};

const driver_module_descriptor_t *driver_module_init(const driver_binary_t *api)
{
    uint32_t length = 0u;
    if (api == NULL || api->version_major != DRIVER_API_VERSION_MAJOR ||
        api->version_minor < 3u || api->platform.acpi_table("TPM2", &length) == NULL) {
        return NULL;
    }
    g_api = api;
    return &g_module;
}
