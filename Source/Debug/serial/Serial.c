#include "Serial.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "interfaces/uart_hal.h"
#include "Core/vfs/VFS.h"
#include "Core/sync/Spinlock.h"
#include "smp/SMP_Main.h"
#include "kernel/config.h"

/* In-RAM scrollback for the on-screen log viewer / panic screen. 8 KiB was too
 * small to keep a verbose Chromium abort (the [FATAL:...] line plus its stack)
 * from scrolling out before it could be read. */
#define LOG_BUF_SIZE 65536

static const uart_hal_t *g_uart = NULL;
static const serial_backend_t *g_backend = NULL;
static serial_mirror_char_t g_screen_mirror = NULL;
static volatile uint8_t g_screen_mirror_active = 0;

static char g_log_buf[LOG_BUF_SIZE];
static uint32_t g_log_buf_pos = 0;
static bool g_log_buf_wrapped = false;
static bool g_log_buf_active = true;
/* Absolute count of bytes ever put in the ring. /dev/kmsg readers hold a
 * position on this axis, which is what lets them resume without re-reading. */
static uint64_t g_log_total = 0;

/* Launch-log ring. Small on purpose: it holds a handful of lines per program,
 * and a reader that falls this far behind has lost interest anyway. */
#define APPLOG_BUF_SIZE 4096
static char     g_app_buf[APPLOG_BUF_SIZE];
static uint32_t g_app_pos;
static uint64_t g_app_total;

/* The log file (serial_enable_file_logging(); /Kernel.log on the boot
 * disk). It is filled from the ring, not byte by byte as the bytes are
 * logged: whoever logs the end of a line, or leaves a full chunk unwritten,
 * copies what the file is missing out of the ring and writes it with one
 * vfs_write_at() per chunk. One CPU writes at a time (g_log_file_writing);
 * lines logged meanwhile -- by other CPUs, or by the filesystem the write
 * goes through -- are picked up by that writer before it lets go. It used
 * to be one vfs_write_at() per character, each a read-modify-write of a
 * cluster of the boot disk, and nothing bounded the file.
 *
 * At OS_CONFIG_LOG_FILE_MAX_BYTES the file is renamed to <path>.old
 * (replacing the one before) and a new one started, so the two hold the
 * most recent 512 KiB to 1 MiB of log. */
#define LOG_FILE_CHUNK 4096u
#define LOG_FILE_PATH_MAX 64u
static vfs_file_t g_log_file;
static bool g_log_file_open = false;
static uint32_t g_log_file_offset = 0;
static uint64_t g_log_file_flushed = 0;     /* g_log_total the file holds up to */
static volatile uint8_t g_log_file_writing = 0;
static char g_log_file_path[LOG_FILE_PATH_MAX];
static char g_log_file_chunk[LOG_FILE_CHUNK];

/*
 * One writer at a time on the wire.
 *
 * Nothing used to serialise these, and with four CPUs logging at once a line
 * came back spliced through another character by character -- to the point
 * that "ERROR" in a Chromium message could not be grepped for, because half
 * of a kernel trace line sat in the middle of it. Every question about a
 * multi-process boot is answered by reading this log, so a line has to
 * survive as a line.
 *
 * Only the ring and the UART are covered. The log *file* write goes through
 * the VFS, which takes locks of its own and is reached from code that logs,
 * so holding this across it invites a lock-order deadlock; a torn line in
 * /var/log is the lesser problem. The owner check keeps a backend that logs
 * from inside its own write path from deadlocking on itself.
 */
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
        return 0; /* Re-entered on this CPU: already inside the critical section. */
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
    g_screen_mirror = writer;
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

/* The in-RAM ring. Filled for every byte the kernel logs, whatever transport
 * carries it: a driver module can take over the *wire* by registering a
 * backend, but /dev/kmsg, serial_copy_log() and the panic screen all read out
 * of this ring, and they must not go blank because a driver loaded. */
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

/* Bring the file up to the ring. `line_end`: what was just logged ends a
 * line, so write even a short tail; otherwise only a full chunk is worth a
 * write. Never from inside the serial lock: the write goes through the VFS
 * and a filesystem, which take locks of their own and log. */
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
        return;     /* logged from inside a serial write on this CPU */
    }
    if (__atomic_exchange_n(&g_log_file_writing, 1u, __ATOMIC_ACQUIRE) != 0u) {
        return;     /* another CPU is writing; it will take these bytes too */
    }
    /* Bounded, so a CPU is not kept here for good by the others' logging;
     * whatever is left goes with the next line anyone logs. */
    for (uint32_t round = 0; round < 64u && g_log_file_open; ++round) {
        uint64_t irq_flags;
        int held = serial_lock_acquire(&irq_flags);
        const uint64_t total = g_log_total;
        uint64_t from = g_log_file_flushed;
        uint64_t lost = 0;
        if (total - from > LOG_BUF_SIZE) {      /* overwritten in the ring */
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

/* A counted write, held under the same lock for its whole length.
 *
 * This is what a foreign program's stdout/stderr goes through. Emitting it a
 * character at a time took and dropped the lock per character, so a Chromium
 * log line still came back shredded by whatever another CPU was printing.
 * One write() from user space should appear as one run of bytes. */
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

    /* The in-RAM ring stays live. It used to be switched off here on the
     * grounds that the file superseded it, but /dev/kmsg -- and therefore
     * every on-screen log viewer -- reads out of this ring, and the panic
     * screen does too. It is a fixed 64 KiB, so keeping it costs nothing. */
    if (g_log_file_open || strlen(path) >= LOG_FILE_PATH_MAX) {
        return;
    }
    vfs_creat(path);

    memset(&g_log_file, 0, sizeof(g_log_file));
    if (!vfs_find_file(path, &g_log_file)) {
        return;
    }
    memcpy(g_log_file_path, path, strlen(path) + 1u);

    /* Start with everything the ring still holds -- the boot so far. */
    g_log_file_offset = 0u;
    g_log_file_flushed = g_log_total > LOG_BUF_SIZE ? g_log_total - LOG_BUF_SIZE : 0u;
    g_log_file_open = true;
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

/* Shared body for both rings; see serial_read_log() for the contract. */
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
        *cursor = oldest; /* reader fell behind: skip what is gone */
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
