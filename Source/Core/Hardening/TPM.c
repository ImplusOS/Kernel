#include "Core/Hardening/TPM.h"

#include <string.h>

#include "Core/Sync/SleepLock.h"
#include "Core/Sync/Spinlock.h"
#include "Debug/Serial/Serial.h"
#include "Drivers/Module/DriverManager.h"

#define BUFFER_BYTES     4096u
#define HEADER_BYTES     10u
#define TAG_NO_SESSIONS  0x8001u
#define TAG_SESSIONS     0x8002u
#define COMMAND_STARTUP  0x144u
#define COMMAND_EXTEND   0x182u
#define PASSWORD_SESSION 0x40000009u
#define ALGORITHM_SHA256 0x000Bu
#define AUTH_BYTES       9u
#define POLL_IN          0x0001u
#define POLL_OUT         0x0004u

#define ERROR_IO      (-5)
#define ERROR_BUSY    (-16)
#define ERROR_INVALID (-22)
#define ERROR_DENIED  (-1)

typedef struct {
    uint8_t  data[BUFFER_BYTES];
    uint32_t length;
} packet_t;

static sleep_lock_t g_lock;
static spinlock_t g_open_lock;
static const driver_tpm_t *g_driver;
static packet_t g_packet;
static uint32_t g_answer_at;
static bool g_opened;
static volatile uint32_t g_forbidden;

static void add(packet_t *packet, uint64_t value, uint32_t bytes)
{
    for (uint32_t i = bytes; i > 0u; --i) {
        packet->data[packet->length++] = (uint8_t)(value >> (8u * (i - 1u)));
    }
}

static uint32_t get_u32(const uint8_t *at)
{
    return (uint32_t)at[0] << 24 | (uint32_t)at[1] << 16 | (uint32_t)at[2] << 8 | at[3];
}

static void begin(packet_t *packet, uint32_t tag, uint32_t command)
{
    packet->length = 0u;
    add(packet, tag, 2u);
    add(packet, 0u, 4u);
    add(packet, command, 4u);
}

static bool run(packet_t *packet)
{
    const uint32_t length = packet->length;
    packet->length = 2u;
    add(packet, length, 4u);
    const int32_t got = g_driver->transmit(packet->data, length, BUFFER_BYTES);
    packet->length = got > 0 ? (uint32_t)got : 0u;
    return got >= (int32_t)HEADER_BYTES && get_u32(packet->data + 6) == 0u;
}

static bool start_locked(void)
{
    if (g_driver != NULL) {
        return true;
    }
    const device_t *device = driver_manager_find(DEVICE_TYPE_TPM, NULL);
    const driver_tpm_t *driver = device != NULL ? (const driver_tpm_t *)device->ops : NULL;
    if (driver == NULL || !driver->start()) {
        return false;
    }
    g_driver = driver;
    begin(&g_packet, TAG_NO_SESSIONS, COMMAND_STARTUP);
    add(&g_packet, 0u, 2u);
    (void)run(&g_packet);
    return true;
}

bool tpm_is_present(void)
{
    return driver_manager_find(DEVICE_TYPE_TPM, NULL) != NULL;
}

bool tpm_is_open(void)
{
    return __atomic_load_n(&g_opened, __ATOMIC_ACQUIRE);
}

bool tpm_open(void)
{
    spinlock_lock(&g_open_lock);
    const bool mine = !g_opened;
    g_opened = true;
    spinlock_unlock(&g_open_lock);
    if (!mine) {
        return false;
    }
    sleep_lock_take(&g_lock);
    const bool good = start_locked();
    g_packet.length = 0u;
    g_answer_at = 0u;
    sleep_lock_drop(&g_lock);
    if (!good) {
        tpm_close();
    }
    return good;
}

void tpm_close(void)
{
    sleep_lock_take(&g_lock);
    memset(&g_packet, 0, sizeof(g_packet));
    g_answer_at = 0u;
    sleep_lock_drop(&g_lock);
    spinlock_lock(&g_open_lock);
    g_opened = false;
    spinlock_unlock(&g_open_lock);
}

int64_t tpm_write(const uint8_t *command, uint64_t length)
{
    if (length < HEADER_BYTES || length > BUFFER_BYTES || get_u32(command + 2) != length) {
        return ERROR_INVALID;
    }
    if (__atomic_load_n(&g_forbidden, __ATOMIC_ACQUIRE) != 0u) {
        return ERROR_DENIED;
    }
    sleep_lock_take(&g_lock);
    int64_t result = ERROR_BUSY;
    if (g_answer_at >= g_packet.length) {
        memcpy(g_packet.data, command, (size_t)length);
        const int32_t got = g_driver->transmit(g_packet.data, (uint32_t)length, BUFFER_BYTES);
        g_packet.length = got > 0 ? (uint32_t)got : 0u;
        g_answer_at = 0u;
        result = got > 0 ? (int64_t)length : ERROR_IO;
    }
    sleep_lock_drop(&g_lock);
    return result;
}

int64_t tpm_read(uint8_t *out, uint64_t length)
{
    sleep_lock_take(&g_lock);
    const uint32_t left = g_packet.length - g_answer_at;
    const uint32_t count = length < left ? (uint32_t)length : left;
    memcpy(out, g_packet.data + g_answer_at, count);
    memset(g_packet.data + g_answer_at, 0, count);
    g_answer_at += count;
    sleep_lock_drop(&g_lock);
    return count;
}

uint32_t tpm_poll(uint32_t events)
{
    sleep_lock_take(&g_lock);
    const bool waits = g_answer_at < g_packet.length;
    sleep_lock_drop(&g_lock);
    return events & (waits ? POLL_IN : POLL_OUT);
}

bool tpm_extend(uint32_t pcr, const uint8_t digest[TPM_DIGEST_BYTES])
{
    static packet_t packet;
    if (!tpm_is_present()) {
        return true;
    }
    sleep_lock_take(&g_lock);
    bool good = start_locked();
    if (good) {
        begin(&packet, TAG_SESSIONS, COMMAND_EXTEND);
        add(&packet, pcr, 4u);
        add(&packet, AUTH_BYTES, 4u);
        add(&packet, PASSWORD_SESSION, 4u);
        add(&packet, 0u, 2u);
        add(&packet, 0u, 1u);
        add(&packet, 0u, 2u);
        add(&packet, 1u, 4u);
        add(&packet, ALGORITHM_SHA256, 2u);
        memcpy(packet.data + packet.length, digest, TPM_DIGEST_BYTES);
        packet.length += TPM_DIGEST_BYTES;
        good = run(&packet);
    }
    sleep_lock_drop(&g_lock);
    return good;
}

void tpm_forbid(void)
{
    if (__atomic_exchange_n(&g_forbidden, 1u, __ATOMIC_ACQ_REL) == 0u && tpm_is_present()) {
        serial_write_string("[tpm] closed until the next start\n");
    }
}
