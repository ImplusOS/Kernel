#include "Serial.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "Interfaces/UART_HAL.h"
#include "Core/VFS/VFS.h"
#include "Core/Sync/Spinlock.h"
#include "SMP/SMP.h"
#include "Kernel/Config.h"

#define LOG_BUF_SIZE 65536

static const uart_hal_t *g_uart = NULL;
static const serial_backend_t *g_backend = NULL;
static serial_mirror_char_t g_screen_mirror = NULL;
static volatile uint8_t g_screen_mirror_active = 0;

static char g_log_buf[LOG_BUF_SIZE];
static uint32_t g_log_buf_pos = 0;
static bool g_log_buf_wrapped = false;
static bool g_log_buf_active = true;

static uint64_t g_log_total = 0;

#define APPLOG_BUF_SIZE 4096
static char     g_app_buf[APPLOG_BUF_SIZE];
static uint32_t g_app_pos;
static uint64_t g_app_total;

#define LOG_FILE_CHUNK 4096u
#define LOG_FILE_PATH_MAX 64u
static vfs_file_t g_log_file;
static bool g_log_file_open = false;
static uint32_t g_log_file_offset = 0;
static uint64_t g_log_file_flushed = 0;
static volatile uint8_t g_log_file_writing = 0;
static char g_log_file_path[LOG_FILE_PATH_MAX];
static char g_log_file_chunk[LOG_FILE_CHUNK];

static spinlock_t g_serial_lock;
static volatile int32_t g_serial_lock_owner = -1;
static volatile uint8_t g_serial_lock_ready = 0;

static int serial_lock_acquire(uint64_t *irq_flags_out)
{
    *irq_flags_out = irq_save_disable();
    if (!g_serial_lock_ready) {
        spinlock_init(&g_serial_lock);
        g_serial_lock_ready = 1u;
    }
    int32_t cpu = (int32_t)smp_get_current_cpu_id();
    if (g_serial_lock_owner == cpu) {
        return 0;
    }
    spinlock_lock(&g_serial_lock);
    g_serial_lock_owner = cpu;
    return 1;
}

static void serial_lock_release(int held, uint64_t irq_flags)
{
    if (held) {
        g_serial_lock_owner = -1;
        spinlock_unlock(&g_serial_lock);
    }
    irq_restore(irq_flags);
}

static void serial_backend_init(void)
{
    if (g_uart == NULL) {
        g_uart = uart_hal_get();
    }
}

void serial_init(void)
{
    serial_backend_init();
    if (g_uart && g_uart->init) {
        g_uart->init(115200);
    }
}

void serial_register_backend(const serial_backend_t *backend)
{
    g_backend = backend;
}

void serial_set_screen_mirror(serial_mirror_char_t writer)
{
    uint64_t irq_flags;
    int held = serial_lock_acquire(&irq_flags);
    g_screen_mirror = writer;
    serial_lock_release(held, irq_flags);
}

void serial_replay_to_screen(serial_mirror_char_t writer, void (*finished)(void))
{
    uint64_t irq_flags;
    int held = serial_lock_acquire(&irq_flags);
    const uint32_t length = g_log_buf_wrapped ? LOG_BUF_SIZE : g_log_buf_pos;
    const uint32_t start = g_log_buf_wrapped ? g_log_buf_pos : 0u;
    for (uint32_t i = 0u; i < length; ++i) {
        writer(g_log_buf[(start + i) % LOG_BUF_SIZE]);
    }
    finished();
    g_screen_mirror = writer;
    serial_lock_release(held, irq_flags);
}

static void serial_mirror_char(char c)
{
    if (g_screen_mirror == NULL || g_screen_mirror_active != 0) {
        return;
    }

    g_screen_mirror_active = 1;
    g_screen_mirror(c);
    g_screen_mirror_active = 0;
}

static void serial_mirror_string(const char *str)
{
    while (*str) {
        serial_mirror_char(*str++);
    }
}

static void serial_write_char_to_uart(char c)
{
    serial_backend_init();
    if (g_uart && g_uart->write_char) {
        g_uart->write_char(c);
    }
}

static void serial_write_string_to_uart(const char *str)
{
    serial_backend_init();
    if (!g_uart) {
        return;
    }

    if (g_uart->write_string) {
        g_uart->write_string(str);
        return;
    }

    if (!g_uart->write_char) {
        return;
    }

    while (*str) {
        g_uart->write_char(*str++);
    }
}

static void serial_ring_char(char c)
{
    if (!g_log_buf_active) {
        return;
    }
    g_log_buf[g_log_buf_pos] = c;
    g_log_buf_pos = (g_log_buf_pos + 1u) % LOG_BUF_SIZE;
    if (g_log_buf_pos == 0u) {
        g_log_buf_wrapped = true;
    }
    ++g_log_total;
}

static void serial_log_file_rotate(void)
{
    char old_path[LOG_FILE_PATH_MAX + 4u];
    size_t len = strlen(g_log_file_path);
    memcpy(old_path, g_log_file_path, len);
    memcpy(old_path + len, ".old", 5u);

    (void)vfs_close_file(&g_log_file);
    g_log_file_open = false;
    (void)vfs_rename(g_log_file_path, old_path);
    (void)vfs_creat(g_log_file_path);
    memset(&g_log_file, 0, sizeof(g_log_file));
    if (vfs_find_file(g_log_file_path, &g_log_file)) {
        g_log_file_offset = 0u;
        g_log_file_open = true;
    }
}

static void serial_log_file_write(const char *data, uint32_t length)
{
    if ((uint64_t)g_log_file_offset + length > OS_CONFIG_LOG_FILE_MAX_BYTES) {
        serial_log_file_rotate();
        if (!g_log_file_open) {
            return;
        }
    }
    (void)vfs_write_at(&g_log_file, g_log_file_offset,
                       (const uint8_t *)data, length);
    g_log_file_offset += length;
}

static void serial_log_file_pump(bool line_end)
{
    if (!g_log_file_open) {
        return;
    }
    if (!line_end &&
        __atomic_load_n(&g_log_total, __ATOMIC_RELAXED) -
            __atomic_load_n(&g_log_file_flushed, __ATOMIC_RELAXED) < LOG_FILE_CHUNK) {
        return;
    }
    if (g_serial_lock_owner == (int32_t)smp_get_current_cpu_id()) {
        return;
    }
    if (__atomic_exchange_n(&g_log_file_writing, 1u, __ATOMIC_ACQUIRE) != 0u) {
        return;
    }

    for (uint32_t round = 0; round < 64u && g_log_file_open; ++round) {
        uint64_t irq_flags;
        int held = serial_lock_acquire(&irq_flags);
        const uint64_t total = g_log_total;
        uint64_t from = g_log_file_flushed;
        uint64_t lost = 0;
        if (total - from > LOG_BUF_SIZE) {
            lost = total - LOG_BUF_SIZE - from;
            from = total - LOG_BUF_SIZE;
        }
        uint32_t n = (total - from > LOG_FILE_CHUNK) ? LOG_FILE_CHUNK
                                                     : (uint32_t)(total - from);
        for (uint32_t k = 0; k < n; ++k) {
            g_log_file_chunk[k] = g_log_buf[(from + k) % LOG_BUF_SIZE];
        }
        serial_lock_release(held, irq_flags);

        if (lost != 0u) {
            static const char note[] = "\n[log] bytes lost before this point\n";
            serial_log_file_write(note, (uint32_t)sizeof(note) - 1u);
        }
        if (n == 0u) {
            __atomic_store_n(&g_log_file_flushed, from, __ATOMIC_RELAXED);
            break;
        }
        serial_log_file_write(g_log_file_chunk, n);
        __atomic_store_n(&g_log_file_flushed, from + n, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&g_log_file_writing, 0u, __ATOMIC_RELEASE);
}

void serial_write_char(char c)
{
    uint64_t irq_flags;
    int held = serial_lock_acquire(&irq_flags);
    serial_ring_char(c);
    if (g_backend && g_backend->write_char) {
        g_backend->write_char(c);
    } else {
        serial_write_char_to_uart(c);
        serial_mirror_char(c);
    }
    serial_lock_release(held, irq_flags);

    serial_log_file_pump(c == '\n');
}

void serial_write_buffer(const char *data, uint32_t length)
{
    if (data == NULL || length == 0u) {
        return;
    }

    uint64_t irq_flags;
    int held = serial_lock_acquire(&irq_flags);

    for (uint32_t i = 0; i < length; ++i) {
        serial_ring_char(data[i]);
    }

    if (g_backend && g_backend->write_char) {
        for (uint32_t i = 0; i < length; ++i) {
            g_backend->write_char(data[i]);
        }
    } else {
        for (uint32_t i = 0; i < length; ++i) {
            serial_write_char_to_uart(data[i]);
            serial_mirror_char(data[i]);
        }
    }
    serial_lock_release(held, irq_flags);

    serial_log_file_pump(memchr(data, '\n', length) != NULL);
}

void serial_write_log(const char *line)
{
    uint64_t irq_flags;
    int held = serial_lock_acquire(&irq_flags);

    for (const char *p = line; *p != '\0'; ++p) {
        serial_ring_char(*p);
    }

    if (g_backend && g_backend->write_string) {
        g_backend->write_string(line);
    } else {
        serial_write_string_to_uart(line);
        serial_mirror_string(line);
    }
    serial_lock_release(held, irq_flags);
}

void serial_write_string(const char *str)
{
    if (!str) {
        return;
    }

    uint64_t irq_flags;
    int held = serial_lock_acquire(&irq_flags);

    for (const char *p = str; *p != '\0'; ++p) {
        serial_ring_char(*p);
    }

    if (g_backend && g_backend->write_string) {
        g_backend->write_string(str);
    } else {
        serial_write_string_to_uart(str);
        serial_mirror_string(str);
    }
    serial_lock_release(held, irq_flags);

    serial_log_file_pump(strchr(str, '\n') != NULL);
}

void serial_enable_file_logging(const char *path)
{
    if (!path) {
        return;
    }

    if (g_log_file_open || strlen(path) >= LOG_FILE_PATH_MAX) {
        return;
    }
    vfs_creat(path);

    memset(&g_log_file, 0, sizeof(g_log_file));
    if (!vfs_find_file(path, &g_log_file)) {
        return;
    }
    memcpy(g_log_file_path, path, strlen(path) + 1u);

    g_log_file_offset = 0u;
    g_log_file_flushed = g_log_total > LOG_BUF_SIZE ? g_log_total - LOG_BUF_SIZE : 0u;
    g_log_file_open = true;
    serial_log_file_pump(true);
}

void serial_close_file_logging(void)
{
    if (!g_log_file_open) {
        return;
    }
    serial_log_file_pump(true);
    while (__atomic_exchange_n(&g_log_file_writing, 1u, __ATOMIC_ACQUIRE) != 0u) {
        __asm__ volatile("" : : : "memory");
    }
    g_log_file_open = false;
    (void)vfs_close_file(&g_log_file);
    __atomic_store_n(&g_log_file_writing, 0u, __ATOMIC_RELEASE);
}

void serial_flush_log_file(void)
{
    serial_log_file_pump(true);
}

uint64_t serial_log_total(void)
{
    return g_log_total;
}

void serial_applog_write(const char *line)
{
    if (line == NULL) {
        return;
    }
    for (const char *p = line; *p != '\0'; ++p) {
        g_app_buf[g_app_pos] = *p;
        g_app_pos = (g_app_pos + 1u) % APPLOG_BUF_SIZE;
        ++g_app_total;
    }
}

uint64_t serial_applog_total(void)
{
    return g_app_total;
}

static uint32_t serial_ring_read(const char *ring, uint32_t ring_size,
                                 uint64_t total, uint64_t *cursor,
                                 char *buffer, uint32_t max)
{
    if (cursor == NULL || buffer == NULL || max == 0u || *cursor >= total) {
        return 0u;
    }
    uint64_t oldest = (total > (uint64_t)ring_size)
                          ? (total - (uint64_t)ring_size) : 0u;
    if (*cursor < oldest) {
        *cursor = oldest;
    }

    uint64_t behind = total - *cursor;
    uint32_t count = (behind > (uint64_t)max) ? max : (uint32_t)behind;

    for (uint32_t i = 0; i < count; ++i) {
        buffer[i] = ring[(uint32_t)((*cursor + i) % ring_size)];
    }
    *cursor += count;
    return count;
}

uint32_t serial_applog_read(uint64_t *cursor, char *buffer, uint32_t max)
{
    return serial_ring_read(g_app_buf, APPLOG_BUF_SIZE, g_app_total,
                            cursor, buffer, max);
}

uint32_t serial_read_log(uint64_t *cursor, char *buffer, uint32_t max)
{
    return serial_ring_read(g_log_buf, LOG_BUF_SIZE, g_log_total,
                            cursor, buffer, max);
}

uint32_t serial_copy_log(char *buffer, uint32_t buffer_size)
{
    if (buffer == NULL || buffer_size == 0u) {
        return 0u;
    }

    uint32_t available = g_log_buf_wrapped ? LOG_BUF_SIZE : g_log_buf_pos;
    uint32_t copy_len = available;
    if (copy_len + 1u > buffer_size) {
        copy_len = buffer_size - 1u;
    }

    if (copy_len == 0u) {
        buffer[0] = '\0';
        return 0u;
    }

    uint32_t start = 0u;
    if (g_log_buf_wrapped) {
        start = (g_log_buf_pos + (LOG_BUF_SIZE - copy_len)) % LOG_BUF_SIZE;
    } else if (available > copy_len) {
        start = available - copy_len;
    }

    for (uint32_t i = 0u; i < copy_len; ++i) {
        buffer[i] = g_log_buf[(start + i) % LOG_BUF_SIZE];
    }
    buffer[copy_len] = '\0';
    return copy_len;
}

static void serial_write_hex(uint64_t value, uint8_t nibbles)
{
    static const char hex[] = "0123456789ABCDEF";

    serial_write_string("0x");

    for (int i = (int)((nibbles - 1u) * 4u); i >= 0; i -= 4) {
        serial_write_char(hex[(value >> i) & 0xF]);
    }
}

void serial_write_uint64(uint64_t value)
{
    serial_write_hex(value, 16u);
}

void serial_write_uint32(uint32_t value)
{
    serial_write_hex(value, 8u);
}

void serial_write_uint16(uint16_t value)
{
    serial_write_hex(value, 4u);
}

void serial_write_uint8(uint8_t value)
{
    serial_write_hex(value, 2u);
}

void serial_write_dec16(uint16_t v)
{
    char buf[6];
    int i = (int)sizeof(buf);
    buf[--i] = '\0';

    if (v == 0) {
        buf[--i] = '0';
    } else {
        while (v > 0 && i > 0) {
            buf[--i] = (char)('0' + (v % 10));
            v /= 10;
        }
    }

    serial_write_string(&buf[i]);
}
