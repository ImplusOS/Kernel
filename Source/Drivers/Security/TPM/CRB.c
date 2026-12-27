#include "Interfaces/MMIO.h"
#include "TPM_Port.h"

#define REG_LOCALITY_STATE   0x00u
#define REG_LOCALITY_CONTROL 0x08u
#define REG_REQUEST          0x40u
#define REG_STATUS           0x44u
#define REG_START            0x4Cu
#define REG_COMMAND_SIZE     0x58u
#define REG_COMMAND_LOW      0x5Cu
#define REG_COMMAND_HIGH     0x60u
#define REG_ANSWER_SIZE      0x64u
#define REG_ANSWER_LOW       0x68u
#define REG_ANSWER_HIGH      0x6Cu

#define LOCALITY_REQUEST  1u
#define LOCALITY_ASSIGNED 0x02u
#define LOCALITY_VALID    0x80u
#define REQUEST_READY     1u
#define REQUEST_IDLE      2u
#define STATUS_ERROR      1u
#define START_NOW         1u

#define HEADER_BYTES 10u
#define BUFFER_MAX   0x10000u

typedef struct {
    volatile uint8_t *at;
    uint32_t          bytes;
} window_t;

static volatile uint8_t *g_registers;
static window_t g_command;
static window_t g_answer;

static bool map_window(window_t *window, uint32_t size, uint32_t low, uint32_t high)
{
    const uint32_t bytes = mmio_read32(g_registers + size);
    const uint64_t address = (uint64_t)mmio_read32(g_registers + high) << 32 |
                             mmio_read32(g_registers + low);
    if (address == 0u || bytes < HEADER_BYTES || bytes > BUFFER_MAX) {
        return false;
    }
    window->at = g_api->hw.map_mmio_range(address, bytes);
    window->bytes = bytes;
    return window->at != NULL;
}

static bool start(volatile uint8_t *registers)
{
    g_registers = registers;
    mmio_write32(registers + REG_LOCALITY_CONTROL, LOCALITY_REQUEST);
    const uint32_t wanted = LOCALITY_ASSIGNED | LOCALITY_VALID;
    return tpm_wait(registers + REG_LOCALITY_STATE, wanted, wanted, TPM_SHORT_MS) &&
           map_window(&g_command, REG_COMMAND_SIZE, REG_COMMAND_LOW, REG_COMMAND_HIGH) &&
           map_window(&g_answer, REG_ANSWER_SIZE, REG_ANSWER_LOW, REG_ANSWER_HIGH);
}

static bool request(uint32_t state)
{
    mmio_write32(g_registers + REG_REQUEST, state);
    return tpm_wait(g_registers + REG_REQUEST, state, 0u, TPM_SHORT_MS);
}

static int32_t exchange(uint8_t *buffer, uint32_t command_bytes, uint32_t capacity)
{
    if (command_bytes > g_command.bytes || !request(REQUEST_READY)) {
        return -1;
    }
    for (uint32_t i = 0u; i < command_bytes; ++i) {
        mmio_write8(g_command.at + i, buffer[i]);
    }
    mmio_write32(g_registers + REG_START, START_NOW);
    if (!tpm_wait(g_registers + REG_START, START_NOW, 0u, TPM_LONG_MS) ||
        (mmio_read32(g_registers + REG_STATUS) & STATUS_ERROR) != 0u) {
        return -1;
    }
    for (uint32_t i = 0u; i < HEADER_BYTES; ++i) {
        buffer[i] = mmio_read8(g_answer.at + i);
    }
    const uint32_t total = tpm_answer_length(buffer);
    if (total < HEADER_BYTES || total > capacity || total > g_answer.bytes) {
        return -1;
    }
    for (uint32_t i = HEADER_BYTES; i < total; ++i) {
        buffer[i] = mmio_read8(g_answer.at + i);
    }
    return (int32_t)total;
}

static int32_t transmit(uint8_t *buffer, uint32_t command_bytes, uint32_t capacity)
{
    const int32_t total = exchange(buffer, command_bytes, capacity);
    (void)request(REQUEST_IDLE);
    return total;
}

const tpm_port_t g_crb_port = { .start = start, .transmit = transmit };
