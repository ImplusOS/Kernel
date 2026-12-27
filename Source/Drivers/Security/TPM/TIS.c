#include "Interfaces/MMIO.h"
#include "TPM_Port.h"

#define REG_ACCESS 0x000u
#define REG_STATUS 0x018u
#define REG_DATA   0x024u
#define REG_ID     0xF00u

#define ACCESS_VALID   0x80u
#define ACCESS_ACTIVE  0x20u
#define ACCESS_REQUEST 0x02u

#define STATUS_VALID   0x80u
#define STATUS_READY   0x40u
#define STATUS_GO      0x20u
#define STATUS_DATA    0x10u
#define STATUS_EXPECT  0x08u
#define STATUS_BURST(status) ((status) >> 8 & 0xFFFFu)

#define HEADER_BYTES 10u

static volatile uint8_t *g_registers;

static uint32_t wait_burst(void)
{
    const uint64_t begin = g_api->timer.monotonic_ns();
    uint32_t burst = STATUS_BURST(mmio_read32(g_registers + REG_STATUS));
    while (burst == 0u &&
           g_api->timer.monotonic_ns() - begin < (uint64_t)TPM_SHORT_MS * 1000000u) {
        g_api->platform.sleep_in_place(1u);
        burst = STATUS_BURST(mmio_read32(g_registers + REG_STATUS));
    }
    return burst;
}

static void make_ready(void)
{
    mmio_write8(g_registers + REG_STATUS, STATUS_READY);
}

static bool send(const uint8_t *data, uint32_t length)
{
    make_ready();
    if (!tpm_wait(g_registers + REG_STATUS, STATUS_READY, STATUS_READY, TPM_SHORT_MS)) {
        return false;
    }
    uint32_t sent = 0u;
    while (sent < length) {
        const uint32_t burst = wait_burst();
        if (burst == 0u) {
            return false;
        }
        for (uint32_t i = 0u; i < burst && sent < length; ++i) {
            mmio_write8(g_registers + REG_DATA, data[sent++]);
        }
    }
    return tpm_wait(g_registers + REG_STATUS, STATUS_VALID | STATUS_EXPECT, STATUS_VALID,
                    TPM_SHORT_MS);
}

static bool receive(uint8_t *data, uint32_t length)
{
    uint32_t got = 0u;
    while (got < length) {
        if (!tpm_wait(g_registers + REG_STATUS, STATUS_VALID | STATUS_DATA,
                      STATUS_VALID | STATUS_DATA, TPM_SHORT_MS)) {
            return false;
        }
        const uint32_t burst = wait_burst();
        if (burst == 0u) {
            return false;
        }
        for (uint32_t i = 0u; i < burst && got < length; ++i) {
            data[got++] = mmio_read8(g_registers + REG_DATA);
        }
    }
    return true;
}

static bool start(volatile uint8_t *registers)
{
    g_registers = registers;
    const uint32_t id = mmio_read32(registers + REG_ID);
    if (id == 0u || id == UINT32_MAX) {
        return false;
    }
    mmio_write8(registers + REG_ACCESS, ACCESS_REQUEST);
    const uint64_t begin = g_api->timer.monotonic_ns();
    const uint8_t wanted = ACCESS_VALID | ACCESS_ACTIVE;
    while ((mmio_read8(registers + REG_ACCESS) & wanted) != wanted) {
        if (g_api->timer.monotonic_ns() - begin > (uint64_t)TPM_SHORT_MS * 1000000u) {
            return false;
        }
        g_api->platform.sleep_in_place(1u);
    }
    return true;
}

static int32_t exchange(uint8_t *buffer, uint32_t command_bytes, uint32_t capacity)
{
    if (!send(buffer, command_bytes)) {
        return -1;
    }
    mmio_write8(g_registers + REG_STATUS, STATUS_GO);
    if (!tpm_wait(g_registers + REG_STATUS, STATUS_VALID | STATUS_DATA,
                  STATUS_VALID | STATUS_DATA, TPM_LONG_MS) ||
        !receive(buffer, HEADER_BYTES)) {
        return -1;
    }
    const uint32_t total = tpm_answer_length(buffer);
    if (total < HEADER_BYTES || total > capacity ||
        !receive(buffer + HEADER_BYTES, total - HEADER_BYTES)) {
        return -1;
    }
    return (int32_t)total;
}

static int32_t transmit(uint8_t *buffer, uint32_t command_bytes, uint32_t capacity)
{
    const int32_t total = exchange(buffer, command_bytes, capacity);
    make_ready();
    return total;
}

const tpm_port_t g_tis_port = { .start = start, .transmit = transmit };
