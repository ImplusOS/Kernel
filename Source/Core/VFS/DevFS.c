#include "Core/VFS/BlockFS.h"
#include "Core/Hardening/TPM.h"
#include "Core/Sound/ALSA.h"
#include "Core/VFS/DevFS.h"

#include <stdio.h>
#include <string.h>

#include "Core/Process/ProcessManager.h"
#include "Core/Syscall/Syscall_File.h"
#include "Core/Random/Random.h"
#include "Debug/Serial/Serial.h"
#include "Core/DRM/DRM_Kms.h"
#include "Core/TTY/Pty.h"
#include "Kernel/Config.h"
#include "Drivers/Module/Evdev_Client.h"

typedef enum {
    DEVFS_KIND_NULL = 0,
    DEVFS_KIND_ZERO,
    DEVFS_KIND_FULL,
    DEVFS_KIND_URANDOM,
    DEVFS_KIND_RANDOM,
    DEVFS_KIND_TTY,
    DEVFS_KIND_CONSOLE,
    DEVFS_KIND_PLACE,

    DEVFS_KIND_DRM_CARD,
    DEVFS_KIND_DRM_RENDER,
    DEVFS_KIND_INPUT_EVENT0,
    DEVFS_KIND_INPUT_EVENT1,

    DEVFS_KIND_PTMX,
    DEVFS_KIND_PTS,

    DEVFS_KIND_KMSG,
    DEVFS_KIND_APPLOG,
    DEVFS_KIND_SND_CTL,
    DEVFS_KIND_SND_PCM,
    DEVFS_KIND_TPM,

    DEVFS_KIND_DRM_PRIME,

    DEVFS_KIND_DRM_SYNC,
    DEVFS_KIND_COUNT
} devfs_kind_t;

#define DEVFS_KIND_MASK   0xFFu
#define DEVFS_INDEX_SHIFT 8u

static void *devfs_pack(devfs_kind_t kind, int32_t pty_index)
{
    uintptr_t packed = (uintptr_t)kind & DEVFS_KIND_MASK;
    if (pty_index >= 0) {
        packed |= ((uintptr_t)pty_index + 1u) << DEVFS_INDEX_SHIFT;
    }
    return (void *)packed;
}

static devfs_kind_t devfs_kind_of(const vfs_file_t *file)
{
    if (file == NULL) {
        return DEVFS_KIND_COUNT;
    }
    return (devfs_kind_t)((uintptr_t)file->driver_data & DEVFS_KIND_MASK);
}

static int32_t devfs_pty_index_of(const vfs_file_t *file)
{
    if (file == NULL) {
        return -1;
    }
    uintptr_t packed = (uintptr_t)file->driver_data >> DEVFS_INDEX_SHIFT;
    return packed == 0u ? -1 : (int32_t)(packed - 1u);
}

static void devfs_set_pty_index(vfs_file_t *file, devfs_kind_t kind,
                                int32_t pty_index)
{
    if (file != NULL) {
        file->driver_data = devfs_pack(kind, pty_index);
    }
}

typedef struct {
    const char *name;
    devfs_kind_t kind;
    uint32_t size;
    uint8_t is_char_device;
} devfs_entry_t;

#define DEVFS_STREAM_SIZE (64u * 1024u * 1024u)

#define DEVFS_O_PATH 0x200000u
#define DEVFS_O_NOCTTY 0x0100u
#define DEVFS_PTS_DIR  "/dev/pts"
#define DEVFS_DEFAULT_MODE 0666
#define DEVFS_PRIVATE_MODE 0600

static const devfs_entry_t g_devfs_entries[] = {
    { "/dev/null",    DEVFS_KIND_NULL,    0u,                1u },
    { "/dev/zero",    DEVFS_KIND_ZERO,    DEVFS_STREAM_SIZE, 1u },
    { "/dev/full",    DEVFS_KIND_FULL,    DEVFS_STREAM_SIZE, 1u },
    { "/dev/urandom", DEVFS_KIND_URANDOM, DEVFS_STREAM_SIZE, 1u },
    { "/dev/random",  DEVFS_KIND_RANDOM,  DEVFS_STREAM_SIZE, 1u },
    { "/dev/tty",     DEVFS_KIND_TTY,     0u,                1u },
    { "/dev/console", DEVFS_KIND_CONSOLE, 0u,                1u },
    { "/dev/dri/card0",        DEVFS_KIND_DRM_CARD,     0u, 1u },
    { "/dev/dri/renderD128",   DEVFS_KIND_DRM_RENDER,   0u, 1u },
    { "/dev/input/event0",     DEVFS_KIND_INPUT_EVENT0, 0u, 1u },
    { "/dev/input/event1",     DEVFS_KIND_INPUT_EVENT1, 0u, 1u },
    { "/dev/ptmx",             DEVFS_KIND_PTMX,         0u, 1u },
    { "/dev/pts/ptmx",         DEVFS_KIND_PTMX,         0u, 1u },
    { "/dev/kmsg",             DEVFS_KIND_KMSG,         0u, 1u },
    { "/dev/applog",           DEVFS_KIND_APPLOG,       0u, 1u },
    { "/dev/snd/controlC0",    DEVFS_KIND_SND_CTL,      0u, 1u },
    { "/dev/snd/pcmC0D0p",     DEVFS_KIND_SND_PCM,      0u, 1u },
    { "/dev/tpm0",             DEVFS_KIND_TPM,          0u, 1u },
};

#define DEVFS_ENTRY_COUNT (sizeof(g_devfs_entries) / sizeof(g_devfs_entries[0]))

static bool devfs_is_there(const devfs_entry_t *entry)
{
    return entry->kind != DEVFS_KIND_TPM || tpm_is_present();
}

static const devfs_entry_t *devfs_lookup(const char *path)
{
    if (path == NULL) {
        return NULL;
    }
    for (uint32_t i = 0; i < DEVFS_ENTRY_COUNT; ++i) {
        if (strcmp(path, g_devfs_entries[i].name) == 0) {
            return devfs_is_there(&g_devfs_entries[i]) ? &g_devfs_entries[i] : NULL;
        }
    }
    return NULL;
}

static void devfs_fill_random(uint8_t *buffer, uint32_t length)
{
    kernel_random_bytes(buffer, length);
}

static const devfs_entry_t g_devfs_pts_entry = {
    "/dev/pts", DEVFS_KIND_PTS, 0u, 1u
};

static bool devfs_vfs_find_file(const char *path, vfs_file_t *out_file)
{

    int32_t pty_index = pty_index_from_path(path);
    if (pty_index >= 0) {
        if (!pty_is_valid_index(pty_index)) {
            return false;
        }
        out_file->internal_id = (uint64_t)(uintptr_t)&g_devfs_pts_entry +
                                (uint64_t)pty_index;
        out_file->size = 0u;
        out_file->driver_data = devfs_pack(DEVFS_KIND_PTS, pty_index);
        return true;
    }

    const devfs_entry_t *entry = devfs_lookup(path);
    if (entry == NULL) {
        return false;
    }

    if (entry->kind == DEVFS_KIND_TTY) {
        int32_t ctty = pty_ctty_index_for_current();
        if (ctty >= 0) {
            out_file->internal_id = (uint64_t)(uintptr_t)&g_devfs_pts_entry +
                                    (uint64_t)ctty;
            out_file->size = 0u;
            out_file->driver_data = devfs_pack(DEVFS_KIND_PTS, ctty);
            return true;
        }
    }

    out_file->internal_id = (uint64_t)(uintptr_t)entry;
    out_file->size = entry->size;
    out_file->driver_data = devfs_pack(entry->kind, -1);
    return true;
}

#define DEVFS_KMSG_MAX_READERS 8u
#define DEVFS_KMSG_POLL_MS     20u
#define DEVFS_KMSG_BACKLOG_BYTES 4096u

typedef struct {
    uint8_t  used;
    uint8_t  applog;
    uint64_t cursor;
} devfs_kmsg_reader_t;

static devfs_kmsg_reader_t g_kmsg_readers[DEVFS_KMSG_MAX_READERS];

static int32_t devfs_kmsg_open(uint8_t applog)
{
    for (uint32_t i = 0; i < DEVFS_KMSG_MAX_READERS; ++i) {
        if (!g_kmsg_readers[i].used) {
            g_kmsg_readers[i].used = 1u;
            g_kmsg_readers[i].applog = applog;

            uint64_t total = applog ? serial_applog_total() : serial_log_total();
            g_kmsg_readers[i].cursor =
                (total > DEVFS_KMSG_BACKLOG_BYTES)
                    ? (total - DEVFS_KMSG_BACKLOG_BYTES) : 0u;
            return (int32_t)i;
        }
    }
    return -1;
}

static void devfs_kmsg_close(int32_t index)
{
    if (index >= 0 && (uint32_t)index < DEVFS_KMSG_MAX_READERS) {
        g_kmsg_readers[index].used = 0u;
    }
}

static int devfs_kmsg_signal_is_pending(void)
{
    uint64_t pending = process_get_current_pending_signals();
    uint64_t masked = process_signal_get_mask();
    return (pending & ~masked) != 0u ? 1 : 0;
}

static int64_t devfs_kmsg_read(int32_t index, uint8_t *kernel_buffer,
                               uint64_t length, uint32_t nonblock)
{
    if (index < 0 || (uint32_t)index >= DEVFS_KMSG_MAX_READERS ||
        !g_kmsg_readers[index].used) {
        return -9;
    }
    if (length == 0u) {
        return 0;
    }

    for (;;) {
        char staged[512];
        uint32_t want = (length < sizeof(staged)) ? (uint32_t)length
                                                  : (uint32_t)sizeof(staged);
        uint32_t got = g_kmsg_readers[index].applog
            ? serial_applog_read(&g_kmsg_readers[index].cursor, staged, want)
            : serial_read_log(&g_kmsg_readers[index].cursor, staged, want);
        if (got > 0u) {
            memcpy(kernel_buffer, staged, got);
            return (int64_t)got;
        }
        if (nonblock != 0u) {
            return -11;
        }
        if (devfs_kmsg_signal_is_pending()) {
            return -4;
        }
        (void)process_sleep_current_ms(DEVFS_KMSG_POLL_MS);
        (void)process_park_current();
    }
}

static uint32_t devfs_kmsg_poll(int32_t index, uint32_t events)
{
    if (index < 0 || (uint32_t)index >= DEVFS_KMSG_MAX_READERS ||
        !g_kmsg_readers[index].used) {
        return 0x20u;
    }
    uint64_t total = g_kmsg_readers[index].applog ? serial_applog_total()
                                                  : serial_log_total();
    uint32_t revents = 0u;
    if (g_kmsg_readers[index].cursor < total) {
        revents |= (events & 0x1u);
    }
    return revents;
}

static bool devfs_vfs_open_file(vfs_file_t *file, uint64_t flags)
{
    if ((flags & DEVFS_O_PATH) != 0u) {
        const int32_t index = devfs_pty_index_of(file);
        devfs_set_pty_index(file, DEVFS_KIND_PLACE,
                            (int32_t)devfs_kind_of(file) |
                                (index > 0 ? index << DEVFS_INDEX_SHIFT : 0));
        return true;
    }
    switch (devfs_kind_of(file)) {
        case DEVFS_KIND_PTMX: {
            int32_t index = pty_allocate();
            if (index < 0) {
                return false;
            }
            devfs_set_pty_index(file, DEVFS_KIND_PTMX, index);
            return true;
        }
        case DEVFS_KIND_PTS: {
            int32_t index = devfs_pty_index_of(file);
            if (index < 0 || pty_slave_acquire(index) < 0) {
                return false;
            }

            if ((flags & DEVFS_O_NOCTTY) == 0u &&
                pty_ctty_index_for_current() < 0) {
                (void)pty_ctty_bind_current(index);
            }
            return true;
        }
        case DEVFS_KIND_TTY:
            return false;
        case DEVFS_KIND_KMSG:
        case DEVFS_KIND_APPLOG: {
            devfs_kind_t k = devfs_kind_of(file);
            int32_t index = devfs_kmsg_open(k == DEVFS_KIND_APPLOG ? 1u : 0u);
            if (index < 0) {
                return false;
            }
            devfs_set_pty_index(file, k, index);
            return true;
        }

        case DEVFS_KIND_TPM:
            return tpm_open();
        case DEVFS_KIND_SND_CTL:
            return alsa_ctl_open() == 0;
        case DEVFS_KIND_SND_PCM: {
            int index = alsa_pcm_open();
            if (index < 0) {
                return false;
            }
            devfs_set_pty_index(file, DEVFS_KIND_SND_PCM, index);
            return true;
        }
        case DEVFS_KIND_DRM_RENDER: {

            int32_t slot = drm_render_open();
            if (slot < 0) {
                return false;
            }
            devfs_set_pty_index(file, DEVFS_KIND_DRM_RENDER, slot);
            return true;
        }
        case DEVFS_KIND_DRM_CARD: {

            int32_t slot = drm_render_open();
            devfs_set_pty_index(file, DEVFS_KIND_DRM_CARD, slot);
            return true;
        }
        default:
            return true;
    }
}

static bool devfs_vfs_read_at(vfs_file_t *file, uint64_t offset,
                              uint8_t *buffer, uint32_t size)
{
    (void)offset;
    if (file == NULL || buffer == NULL) {
        return false;
    }
    devfs_kind_t kind = devfs_kind_of(file);
    switch (kind) {
        case DEVFS_KIND_NULL:
            return true;
        case DEVFS_KIND_ZERO:
        case DEVFS_KIND_FULL:
            memset(buffer, 0, size);
            return true;
        case DEVFS_KIND_URANDOM:
        case DEVFS_KIND_RANDOM:
            devfs_fill_random(buffer, size);
            return true;
        case DEVFS_KIND_CONSOLE:
            return true;
        default:
            return false;
    }
}

static bool devfs_vfs_write_at(vfs_file_t *file, uint64_t offset,
                               const uint8_t *buffer, uint32_t size);

static int64_t devfs_vfs_dev_write(vfs_file_t *file, const uint8_t *buffer,
                                   uint64_t length, uint32_t nonblock)
{
    if (file == NULL || buffer == NULL) return -14;
    devfs_kind_t kind = devfs_kind_of(file);
    if (kind == DEVFS_KIND_PTMX || kind == DEVFS_KIND_PTS) {
        return pty_write(devfs_pty_index_of(file), kind == DEVFS_KIND_PTMX,
                         buffer, length, nonblock);
    }

    if (kind == DEVFS_KIND_TPM) {
        return tpm_write(buffer, length);
    }

    return devfs_vfs_write_at(file, 0u, buffer, (uint32_t)length) ?
        (int64_t)length : -5;
}

static bool devfs_vfs_write_at(vfs_file_t *file, uint64_t offset,
                               const uint8_t *buffer, uint32_t size)
{
    (void)offset;
    if (file == NULL) {
        return false;
    }
    devfs_kind_t kind = devfs_kind_of(file);
    switch (kind) {
        case DEVFS_KIND_NULL:
        case DEVFS_KIND_ZERO:
        case DEVFS_KIND_URANDOM:
        case DEVFS_KIND_RANDOM:
            return true;
        case DEVFS_KIND_FULL:
            return false;
        case DEVFS_KIND_INPUT_EVENT0:
        case DEVFS_KIND_INPUT_EVENT1:

            return true;
        case DEVFS_KIND_CONSOLE:
            if (buffer != NULL) {
                for (uint32_t i = 0; i < size; ++i) {
                    serial_write_char((char)buffer[i]);
                }
            }
            return true;
        default:
            return false;
    }
}

static bool devfs_vfs_read_file(vfs_file_t *file, uint8_t *buffer)
{
    return devfs_vfs_read_at(file, 0, buffer, file != NULL ? (uint32_t)file->size : 0u);
}

static bool devfs_vfs_write_file(vfs_file_t *file, const uint8_t *buffer)
{
    return devfs_vfs_write_at(file, 0, buffer, file != NULL ? (uint32_t)file->size : 0u);
}

static bool devfs_vfs_truncate(vfs_file_t *file, uint64_t new_size)
{
    (void)file;
    (void)new_size;
    return true;
}

static uint64_t devfs_vfs_get_file_size(vfs_file_t *file)
{
    if (file == NULL) return 0u;

    if (devfs_kind_of(file) == DEVFS_KIND_DRM_PRIME) {
        return drm_prime_size(devfs_pty_index_of(file));
    }
    return file->size;
}

static bool devfs_vfs_creat(const char *path)
{
    (void)path;
    return false;
}

static bool devfs_vfs_mkdir(const char *path)
{
    (void)path;
    return false;
}

typedef struct {
    uint8_t in_use;

    uint8_t nested;
    char dir[32];
    uint32_t cursor;
} devfs_dir_handle_t;

#define DEVFS_DIR_HANDLE_MAX 128
static devfs_dir_handle_t g_devfs_dir_handles[DEVFS_DIR_HANDLE_MAX];

static bool devfs_dir_prefix(const char *path, char *out, uint32_t cap)
{
    uint32_t len = (uint32_t)strlen(path);
    while (len > 1u && path[len - 1u] == '/') {
        --len;
    }
    if (len == 4u && strncmp(path, "/dev", 4) == 0) {
        if (cap > 0u) {
            out[0] = '\0';
        }
        return true;
    }
    if (len < 5u || strncmp(path, "/dev/", 5) != 0 || len >= cap) {
        return false;
    }
    if (len == strlen(DEVFS_PTS_DIR) && strncmp(path, DEVFS_PTS_DIR, len) == 0) {
        strcpy(out, DEVFS_PTS_DIR);
        return true;
    }
    for (uint32_t i = 0; i < DEVFS_ENTRY_COUNT; ++i) {
        const char *name = g_devfs_entries[i].name;
        uint32_t nlen = (uint32_t)strlen(name);

        if (nlen > len && strncmp(name, path, len) == 0 && name[len] == '/') {
            memcpy(out, path, len);
            out[len] = '\0';
            return true;
        }
    }
    return false;
}

typedef struct {
    const char *name;
    const char *target;
} devfs_link_t;

static const devfs_link_t g_devfs_links[] = {
    { "fd",     "/proc/self/fd" },
    { "stdin",  "/proc/self/fd/0" },
    { "stdout", "/proc/self/fd/1" },
    { "stderr", "/proc/self/fd/2" },
};

#define DEVFS_LINK_COUNT ((uint32_t)(sizeof(g_devfs_links) / sizeof(g_devfs_links[0])))

static int32_t devfs_vfs_readlink(const char *path, char *buf, uint32_t size)
{
    if (path == NULL || buf == NULL || strncmp(path, "/dev/", 5u) != 0) {
        return -1;
    }
    for (uint32_t i = 0; i < DEVFS_LINK_COUNT; ++i) {
        if (strcmp(path + 5, g_devfs_links[i].name) == 0) {
            const uint32_t length = (uint32_t)strlen(g_devfs_links[i].target);
            const uint32_t copied = length < size ? length : size;
            memcpy(buf, g_devfs_links[i].target, copied);
            return (int32_t)copied;
        }
    }
    return -1;
}

static int32_t devfs_vfs_opendir(const char *path)
{
    char dir[32];
    if (path == NULL || !devfs_dir_prefix(path, dir, sizeof(dir))) {
        return -1;
    }
    for (int32_t i = 0; i < DEVFS_DIR_HANDLE_MAX; ++i) {
        if (!g_devfs_dir_handles[i].in_use) {
            devfs_dir_handle_t *h = &g_devfs_dir_handles[i];
            h->in_use = 1;
            h->cursor = 0;
            h->nested = (dir[0] != '\0') ? 1u : 0u;
            strncpy(h->dir, dir, sizeof(h->dir) - 1u);
            h->dir[sizeof(h->dir) - 1u] = '\0';
            return i;
        }
    }
    return -1;
}

static int32_t devfs_next_terminal(devfs_dir_handle_t *h, vfs_dirent_t *out_entry)
{
    while (h->cursor - (uint32_t)DEVFS_ENTRY_COUNT < PTY_MAX_COUNT) {
        const uint32_t index = h->cursor - (uint32_t)DEVFS_ENTRY_COUNT;
        ++h->cursor;
        if (pty_is_valid_index((int32_t)index)) {
            snprintf(out_entry->name, sizeof(out_entry->name), "%u", (unsigned)index);
            out_entry->size = 0u;
            out_entry->is_directory = false;
            return 1;
        }
    }
    return 0;
}

static int32_t devfs_vfs_readdir(int32_t handle, vfs_dirent_t *out_entry)
{
    if (handle < 0 || handle >= DEVFS_DIR_HANDLE_MAX ||
        !g_devfs_dir_handles[handle].in_use || out_entry == NULL) {
        return -1;
    }
    devfs_dir_handle_t *h = &g_devfs_dir_handles[handle];
    uint32_t dir_len = h->nested ? (uint32_t)strlen(h->dir) : 0u;
    while (h->cursor < DEVFS_ENTRY_COUNT) {
        const devfs_entry_t *entry = &g_devfs_entries[h->cursor];
        ++h->cursor;
        if (!devfs_is_there(entry)) {
            continue;
        }
        const char *base_name;
        if (h->nested) {
            const char *name = entry->name;
            uint32_t nlen = (uint32_t)strlen(name);
            if (nlen <= dir_len + 1u || strncmp(name, h->dir, dir_len) != 0 ||
                name[dir_len] != '/') {
                continue;
            }
            base_name = name + dir_len + 1u;
            if (strchr(base_name, '/') != NULL) {
                continue;
            }
        } else {

            const char *relative = entry->name + 5;
            const char *slash = strchr(relative, '/');
            if (slash != NULL) {
                uint32_t component_len = (uint32_t)(slash - relative);
                bool already_emitted = false;
                for (uint32_t prior = 0u; prior + 1u < h->cursor; ++prior) {
                    const char *prior_name = g_devfs_entries[prior].name + 5;
                    const char *prior_slash = strchr(prior_name, '/');
                    if (prior_slash != NULL &&
                        (uint32_t)(prior_slash - prior_name) == component_len &&
                        strncmp(prior_name, relative, component_len) == 0) {
                        already_emitted = true;
                        break;
                    }
                }
                if (already_emitted || component_len == 0u ||
                    component_len >= sizeof(out_entry->name)) {
                    continue;
                }
                memcpy(out_entry->name, relative, component_len);
                out_entry->name[component_len] = '\0';
                out_entry->size = 0u;
                out_entry->is_directory = true;
                return 1;
            }
            base_name = relative;
        }
        strncpy(out_entry->name, base_name, sizeof(out_entry->name) - 1);
        out_entry->name[sizeof(out_entry->name) - 1] = '\0';
        out_entry->size = entry->size;
        out_entry->is_directory = false;
        return 1;
    }
    if (h->nested && strcmp(h->dir, DEVFS_PTS_DIR) == 0) {
        return devfs_next_terminal(h, out_entry);
    }
    const uint32_t extra = h->cursor - (uint32_t)DEVFS_ENTRY_COUNT;
    if (!h->nested && extra < DEVFS_LINK_COUNT) {
        ++h->cursor;
        strncpy(out_entry->name, g_devfs_links[extra].name, sizeof(out_entry->name) - 1u);
        out_entry->size = strlen(g_devfs_links[extra].target);
        out_entry->type = VFS_TYPE_LINK;
        return 1;
    }
    if (!h->nested && blockfs_name(extra - DEVFS_LINK_COUNT, out_entry->name,
                                   (uint32_t)sizeof(out_entry->name))) {
        ++h->cursor;
        out_entry->size = 0u;
        out_entry->is_directory = false;
        return 1;
    }
    return 0;
}

static int32_t devfs_vfs_closedir(int32_t handle)
{
    if (handle < 0 || handle >= DEVFS_DIR_HANDLE_MAX) {
        return -1;
    }
    g_devfs_dir_handles[handle].in_use = 0;
    return 0;
}

static bool devfs_vfs_close_file(vfs_file_t *file)
{
    if (file != NULL) {
        devfs_kind_t kind = devfs_kind_of(file);
        if (kind == DEVFS_KIND_DRM_CARD) {
            drm_kms_close();
            drm_render_close(devfs_pty_index_of(file));
        } else if (kind == DEVFS_KIND_DRM_RENDER) {
            drm_render_close(devfs_pty_index_of(file));
        } else if (kind == DEVFS_KIND_PTMX) {
            pty_master_release(devfs_pty_index_of(file));
        } else if (kind == DEVFS_KIND_PTS) {
            pty_slave_release(devfs_pty_index_of(file));
        } else if (kind == DEVFS_KIND_KMSG || kind == DEVFS_KIND_APPLOG) {
            devfs_kmsg_close(devfs_pty_index_of(file));
        } else if (kind == DEVFS_KIND_TPM) {
            tpm_close();
        } else if (kind == DEVFS_KIND_SND_CTL) {
            alsa_ctl_close();
        } else if (kind == DEVFS_KIND_SND_PCM) {
            alsa_pcm_close(devfs_pty_index_of(file));
        } else if (kind == DEVFS_KIND_DRM_PRIME) {

            drm_prime_close(devfs_pty_index_of(file));
        } else if (kind == DEVFS_KIND_DRM_SYNC) {
            drm_sync_file_close(devfs_pty_index_of(file));
        }
    }
    return true;
}

static int32_t devfs_evdev_fd(devfs_kind_t kind)
{
    if (kind == DEVFS_KIND_INPUT_EVENT0) return EVDEV_FD_BASE + 0;
    if (kind == DEVFS_KIND_INPUT_EVENT1) return EVDEV_FD_BASE + 1;
    return -1;
}

static int64_t devfs_vfs_dev_ioctl(vfs_file_t *file, uint64_t request, uint64_t arg)
{
    if (file == NULL) return -25;
    devfs_kind_t kind = devfs_kind_of(file);
    switch (kind) {
        case DEVFS_KIND_DRM_CARD:
            return drm_kms_ioctl(devfs_pty_index_of(file), request, arg);
        case DEVFS_KIND_DRM_RENDER:
            return drm_render_ioctl(devfs_pty_index_of(file), request, arg);
        case DEVFS_KIND_INPUT_EVENT0:
        case DEVFS_KIND_INPUT_EVENT1:
            return evdev_ioctl(devfs_evdev_fd(kind), request, arg);
        case DEVFS_KIND_PTMX:
        case DEVFS_KIND_PTS:
            return pty_ioctl(devfs_pty_index_of(file), kind == DEVFS_KIND_PTMX,
                             request, arg);
        case DEVFS_KIND_SND_CTL:
            return alsa_ctl_ioctl(request, arg);
        case DEVFS_KIND_SND_PCM:
            return alsa_pcm_ioctl(devfs_pty_index_of(file), request, arg);
        case DEVFS_KIND_DRM_PRIME:

            return drm_prime_ioctl(devfs_pty_index_of(file), request, arg);
        case DEVFS_KIND_DRM_SYNC:
            return drm_sync_file_ioctl(devfs_pty_index_of(file), request, arg);
        default:
            return -25;
    }
}

static int64_t devfs_vfs_dev_read(vfs_file_t *file, uint8_t *buffer,
                                  uint64_t length, uint32_t nonblock)
{
    if (file == NULL || buffer == NULL) return -14;
    devfs_kind_t kind = devfs_kind_of(file);
    switch (kind) {
        case DEVFS_KIND_DRM_CARD:
            return drm_kms_read(buffer, length, nonblock);
        case DEVFS_KIND_DRM_RENDER:
            return drm_render_read(buffer, length, nonblock);
        case DEVFS_KIND_INPUT_EVENT0:
        case DEVFS_KIND_INPUT_EVENT1: {
            const uint64_t limit = 24u * 32u;
            return evdev_read(devfs_evdev_fd(kind), buffer,
                              length < limit ? length : limit);
        }
        case DEVFS_KIND_PTMX:
        case DEVFS_KIND_PTS:
            return pty_read(devfs_pty_index_of(file), kind == DEVFS_KIND_PTMX,
                            buffer, length, nonblock);
        case DEVFS_KIND_KMSG:
        case DEVFS_KIND_APPLOG:
            return devfs_kmsg_read(devfs_pty_index_of(file), buffer, length,
                                   nonblock);
        case DEVFS_KIND_TPM:
            return tpm_read(buffer, length);
        case DEVFS_KIND_NULL:
        case DEVFS_KIND_CONSOLE:
            return 0;
        case DEVFS_KIND_ZERO:
        case DEVFS_KIND_FULL:
        case DEVFS_KIND_URANDOM:
        case DEVFS_KIND_RANDOM: {
            const uint32_t bytes = (uint32_t)(length < (1ull << 25) ? length : (1ull << 25));
            return devfs_vfs_read_at(file, 0u, buffer, bytes) ? (int64_t)bytes : -5;
        }
        case DEVFS_KIND_DRM_PRIME:
        case DEVFS_KIND_DRM_SYNC:

            return -22;
        default:
            return -14;
    }
}

static uint32_t devfs_vfs_dev_poll(vfs_file_t *file, uint32_t events)
{
    if (file == NULL) return 0;
    devfs_kind_t kind = devfs_kind_of(file);
    switch (kind) {
        case DEVFS_KIND_DRM_CARD:
            return drm_kms_poll(events);
        case DEVFS_KIND_DRM_RENDER:
            return drm_render_poll(events);
        case DEVFS_KIND_DRM_PRIME:

            return drm_prime_poll(devfs_pty_index_of(file), events);
        case DEVFS_KIND_DRM_SYNC:
            return drm_sync_file_poll(devfs_pty_index_of(file), events);
        case DEVFS_KIND_INPUT_EVENT0:
        case DEVFS_KIND_INPUT_EVENT1:

            return (evdev_has_events(devfs_evdev_fd(kind)) != 0)
                       ? (events & 0x1u) : 0u;
        case DEVFS_KIND_PTMX:
        case DEVFS_KIND_PTS:
            return pty_poll(devfs_pty_index_of(file), kind == DEVFS_KIND_PTMX,
                            events);
        case DEVFS_KIND_KMSG:
        case DEVFS_KIND_APPLOG:
            return devfs_kmsg_poll(devfs_pty_index_of(file), events);
        case DEVFS_KIND_TPM:
            return tpm_poll(events);
        case DEVFS_KIND_SND_PCM:
            return alsa_pcm_poll(devfs_pty_index_of(file), events);
        default:
            return 0;
    }
}

static int64_t devfs_vfs_dev_mmap(vfs_file_t *file, uint64_t offset,
                                  uint64_t length, uint64_t prot, uint64_t flags)
{
    if (file == NULL) return -25;
    devfs_kind_t kind = devfs_kind_of(file);
    if (kind == DEVFS_KIND_DRM_CARD) {
        return drm_kms_mmap(devfs_pty_index_of(file), offset, length, prot,
                            flags);
    }
    if (kind == DEVFS_KIND_DRM_RENDER) {
        return drm_render_mmap(devfs_pty_index_of(file), offset, length,
                               prot, flags);
    }
    if (kind == DEVFS_KIND_DRM_PRIME) {
        return drm_prime_mmap(devfs_pty_index_of(file), offset, length, prot,
                              flags);
    }
    return -25;
}

static bool devfs_vfs_unlink(const char *path)
{
    (void)path;
    return false;
}

static void devfs_vfs_list_root(void)
{
}

static void devfs_vfs_set_case_sensitive(bool enabled)
{
    (void)enabled;
}

static bool devfs_vfs_get_case_sensitive(void)
{
    return true;
}

static int32_t devfs_terminal_of(const char *path, const vfs_file_t *file)
{
    if (file == NULL) {
        return path != NULL ? pty_index_from_path(path) : -1;
    }
    return devfs_kind_of(file) == DEVFS_KIND_PTS ? devfs_pty_index_of(file) : -1;
}

static int32_t devfs_vfs_get_mode(const char *path, vfs_file_t *file)
{
    vfs_identity_t identity;
    if (pty_get_identity(devfs_terminal_of(path, file), &identity)) {
        return (int32_t)identity.mode;
    }
    const devfs_entry_t *entry = file == NULL ? devfs_lookup(path) : NULL;
    if (file == NULL && entry == NULL) {
        return -1;
    }
    const devfs_kind_t kind = file != NULL ? devfs_kind_of(file) : entry->kind;
    return kind == DEVFS_KIND_TPM ? DEVFS_PRIVATE_MODE : DEVFS_DEFAULT_MODE;
}

static bool devfs_vfs_set_mode(const char *path, vfs_file_t *file, uint32_t mode)
{
    return pty_set_mode(devfs_terminal_of(path, file), mode);
}

static bool devfs_vfs_get_owner(const char *path, vfs_file_t *file, uint32_t *uid, uint32_t *gid)
{
    vfs_identity_t identity = {0u, 0u, 0u};
    if (!pty_get_identity(devfs_terminal_of(path, file), &identity) && file == NULL &&
        devfs_lookup(path) == NULL) {
        return false;
    }
    *uid = identity.uid;
    *gid = identity.gid;
    return true;
}

static bool devfs_vfs_set_owner(const char *path, vfs_file_t *file, uint32_t uid, uint32_t gid)
{
    return pty_set_owner(devfs_terminal_of(path, file), uid, gid);
}

static const vfs_driver_t g_devfs_vfs_driver = {
    .get_mode = devfs_vfs_get_mode,
    .set_mode = devfs_vfs_set_mode,
    .get_owner = devfs_vfs_get_owner,
    .set_owner = devfs_vfs_set_owner,
    .fs_type = "devfs",
    .media_kind = VFS_MEDIA_KIND_PSEUDO,
    .prefix = NULL,
    .find_file = devfs_vfs_find_file,
    .read_file = devfs_vfs_read_file,
    .write_file = devfs_vfs_write_file,
    .read_at = devfs_vfs_read_at,
    .write_at = devfs_vfs_write_at,
    .truncate = devfs_vfs_truncate,
    .get_file_size = devfs_vfs_get_file_size,
    .creat = devfs_vfs_creat,
    .mkdir = devfs_vfs_mkdir,
    .opendir = devfs_vfs_opendir,
    .readdir = devfs_vfs_readdir,
    .readlink = devfs_vfs_readlink,
    .closedir = devfs_vfs_closedir,
    .close_file = devfs_vfs_close_file,
    .unlink = devfs_vfs_unlink,
    .list_root = devfs_vfs_list_root,
    .set_case_sensitive = devfs_vfs_set_case_sensitive,
    .get_case_sensitive = devfs_vfs_get_case_sensitive,
    .dev_ioctl = devfs_vfs_dev_ioctl,
    .dev_read = devfs_vfs_dev_read,
    .dev_poll = devfs_vfs_dev_poll,
    .dev_mmap = devfs_vfs_dev_mmap,
    .dev_write = devfs_vfs_dev_write,
    .open_file = devfs_vfs_open_file,
};

void devfs_init(void)
{
    memset(g_devfs_dir_handles, 0, sizeof(g_devfs_dir_handles));
    pty_init();
}

bool devfs_file_is_pty(const vfs_file_t *file)
{

    if (file == NULL || file->fs_driver == NULL ||
        file->fs_driver->dev_ioctl != devfs_vfs_dev_ioctl) {
        return false;
    }
    devfs_kind_t kind = devfs_kind_of(file);
    return kind == DEVFS_KIND_PTMX || kind == DEVFS_KIND_PTS;
}

const vfs_driver_t *devfs_vfs_get_driver(void)
{
    return &g_devfs_vfs_driver;
}

int32_t devfs_prime_fd(int32_t slot, uint32_t size)
{
    if (slot < 0) return -22;

    vfs_file_t file;
    memset(&file, 0, sizeof(file));

    file.internal_id = 0xE0000000ull | (uint64_t)(uint32_t)slot;
    file.size = size;
    file.driver_data = devfs_pack(DEVFS_KIND_DRM_PRIME, slot);
    file.fs_driver = devfs_vfs_get_driver();
    return syscall_file_install_dev(&file);
}

int32_t devfs_sync_fd(int32_t slot)
{
    if (slot < 0) return -22;
    vfs_file_t file;
    memset(&file, 0, sizeof(file));
    file.internal_id = 0xE1000000ull | (uint64_t)(uint32_t)slot;
    file.size = 0u;
    file.driver_data = devfs_pack(DEVFS_KIND_DRM_SYNC, slot);
    file.fs_driver = devfs_vfs_get_driver();
    return syscall_file_install_dev(&file);
}

int32_t devfs_sync_slot(const vfs_file_t *file)
{
    if (file == NULL || devfs_kind_of(file) != DEVFS_KIND_DRM_SYNC) {
        return -1;
    }
    return devfs_pty_index_of(file);
}

int32_t devfs_prime_slot(const vfs_file_t *file)
{
    if (file == NULL || devfs_kind_of(file) != DEVFS_KIND_DRM_PRIME) {
        return -1;
    }
    return devfs_pty_index_of(file);
}

bool devfs_path_is_device(const char *path)
{
    return devfs_lookup(path) != NULL || pty_index_from_path(path) >= 0;
}

static uint64_t devfs_linux_makedev(uint32_t major_num, uint32_t minor_num)
{

    return (uint64_t)(minor_num & 0xFFu) |
           ((uint64_t)(major_num & 0xFFFu) << 8) |
           ((uint64_t)(minor_num & ~0xFFu) << 12) |
           ((uint64_t)(major_num & ~0xFFFu) << 32);
}

static uint64_t devfs_kind_rdev(devfs_kind_t kind)
{
    static const struct {
        uint16_t major;
        uint16_t minor;
    } numbers[DEVFS_KIND_COUNT] = {
        [DEVFS_KIND_NULL] = { 1u, 3u },    [DEVFS_KIND_ZERO] = { 1u, 5u },
        [DEVFS_KIND_FULL] = { 1u, 7u },    [DEVFS_KIND_RANDOM] = { 1u, 8u },
        [DEVFS_KIND_URANDOM] = { 1u, 9u }, [DEVFS_KIND_KMSG] = { 1u, 11u },
        [DEVFS_KIND_CONSOLE] = { 5u, 1u },
        [DEVFS_KIND_TTY] = { 5u, 0u },     [DEVFS_KIND_PTMX] = { 5u, 2u },
        [DEVFS_KIND_PTS] = { 136u, 0u },   [DEVFS_KIND_SND_CTL] = { 116u, 0u },
        [DEVFS_KIND_SND_PCM] = { 116u, 16u },
    };
    if (kind == DEVFS_KIND_DRM_CARD) {
        return devfs_linux_makedev(DEVFS_DRM_MAJOR, DEVFS_DRM_CARD_MINOR);
    }
    if (kind == DEVFS_KIND_DRM_RENDER) {
        return devfs_linux_makedev(DEVFS_DRM_MAJOR, DEVFS_DRM_RENDER_MINOR);
    }
    if (kind == DEVFS_KIND_INPUT_EVENT0) {
        return devfs_linux_makedev(DEVFS_INPUT_MAJOR, DEVFS_INPUT_EVENT0_MINOR);
    }
    if (kind == DEVFS_KIND_INPUT_EVENT1) {
        return devfs_linux_makedev(DEVFS_INPUT_MAJOR, DEVFS_INPUT_EVENT1_MINOR);
    }
    return kind < DEVFS_KIND_COUNT && numbers[kind].major != 0u
               ? devfs_linux_makedev(numbers[kind].major, numbers[kind].minor)
               : devfs_linux_makedev(10u, 240u + ((uint32_t)kind & 7u));
}

bool devfs_file_is_taken(const vfs_file_t *file)
{
    return devfs_kind_of(file) == DEVFS_KIND_TPM && tpm_is_open();
}

uint64_t devfs_path_rdev(const char *path)
{
    const devfs_entry_t *entry = devfs_lookup(path);
    const int32_t pty = entry == NULL ? pty_index_from_path(path) : -1;
    return pty >= 0 ? devfs_linux_makedev(136u, (uint32_t)pty)
                    : devfs_kind_rdev(entry != NULL ? entry->kind : DEVFS_KIND_NULL);
}

uint64_t devfs_file_rdev(const vfs_file_t *file)
{
    devfs_kind_t kind = devfs_kind_of(file);
    uint32_t index = (uint32_t)devfs_pty_index_of(file);
    if (kind == DEVFS_KIND_PLACE) {
        kind = (devfs_kind_t)(index & DEVFS_KIND_MASK);
        index >>= DEVFS_INDEX_SHIFT;
    }
    return kind == DEVFS_KIND_PTS
               ? devfs_linux_makedev(136u, index)
               : devfs_kind_rdev(kind);
}
