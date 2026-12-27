#include "Kernel/Status.h"
#include "Core/VFS/MountTable.h"
#include "Kernel/Config.h"
#include "Core/Process/ProcessManager.h"
#include "VFS.h"
#include <stdlib.h>
#include <string.h>
#include "Core/Sync/Spinlock.h"
#include "Core/Syscall/Syscall_Clock.h"
#include "Core/Timer/Timer.h"
#include "Debug/Serial/Serial.h"

#define VFS_DRIVERS_MAX 32

static vfs_driver_t g_vfs_drivers[VFS_DRIVERS_MAX];

static bool g_vfs_overlay[VFS_DRIVERS_MAX];
static int g_vfs_driver_count = 0;
static const vfs_driver_t *g_default_fs = NULL;

#define VFS_DIR_LAYERS_MAX 4
typedef struct {
    const vfs_driver_t *drv;
    int32_t driver_handle;
    uint8_t layer;
    uint8_t layer_count;
    uint8_t exhausted;
    const vfs_driver_t *layers[VFS_DIR_LAYERS_MAX];
    char *path;
} vfs_directory_handle_t;

#define VFS_DIRECTORIES_MAX (FILE_MAX_DIR_HANDLE_CONFIG + 64)
static vfs_directory_handle_t g_vfs_directory_handles[VFS_DIRECTORIES_MAX];
static spinlock_t g_vfs_lock;

uint64_t vfs_directory_identity(const char *path)
{
    uint64_t hash = 0xcbf29ce484222325ULL;
    for (const char *p = path; *p != '\0'; ++p) {
        hash ^= (uint8_t)*p;
        hash *= 0x100000001b3ULL;
    }
    return (hash | (1ULL << 62)) & ~(1ULL << 63);
}

bool vfs_mount_overlay(const char *prefix, const vfs_driver_t *driver) {
    if (!vfs_mount(prefix, driver)) {
        return false;
    }
    g_vfs_overlay[g_vfs_driver_count - 1] = true;
    return true;
}

bool vfs_mount(const char *prefix, const vfs_driver_t *driver) {
    if (g_vfs_driver_count < VFS_DRIVERS_MAX) {
        g_vfs_drivers[g_vfs_driver_count] = *driver;
        g_vfs_drivers[g_vfs_driver_count].prefix = prefix;
        g_vfs_overlay[g_vfs_driver_count] = false;
        g_vfs_driver_count++;
        return true;
    }

    return false;
}

bool vfs_has_mount(const char *prefix)
{
    for (int i = 0; i < g_vfs_driver_count; i++) {
        if (g_vfs_drivers[i].prefix != NULL && strcmp(g_vfs_drivers[i].prefix, prefix) == 0) {
            return true;
        }
    }
    return false;
}

bool vfs_set_default_fs(const char *fs_type) {
    for (int i = 0; i < g_vfs_driver_count; i++) {
        if (strcmp(g_vfs_drivers[i].fs_type, fs_type) == 0) {
            g_default_fs = &g_vfs_drivers[i];
            return true;
        }
    }
    return false;
}

bool vfs_set_default_fs_by_kind(vfs_media_kind_t kind) {
    for (int i = 0; i < g_vfs_driver_count; i++) {
        if (g_vfs_drivers[i].media_kind == kind &&
            g_vfs_drivers[i].prefix != NULL && g_vfs_drivers[i].prefix[0] == '\0') {
            g_default_fs = &g_vfs_drivers[i];
            return true;
        }
    }
    return false;
}

bool vfs_init(void) {
    spinlock_init(&g_vfs_lock);
    g_vfs_driver_count = 0;
    g_default_fs = NULL;
    memset(g_vfs_drivers, 0, sizeof(g_vfs_drivers));
    memset(g_vfs_directory_handles, 0, sizeof(g_vfs_directory_handles));
    return true;
}

static bool vfs_probe_file_on_driver(const vfs_driver_t *driver,
                                     const char *path,
                                     uint32_t min_size,
                                     const uint8_t *magic,
                                     uint32_t magic_size)
{
    if (driver == NULL || driver->find_file == NULL || path == NULL) {
        return false;
    }
    if (magic_size > 16u) {
        return false;
    }

    vfs_file_t file;
    memset(&file, 0, sizeof(file));
    if (!driver->find_file(path, &file)) {
        return false;
    }
    file.fs_driver = driver;

    bool ok = file.size >= min_size;
    if (ok && magic != NULL && magic_size != 0u) {
        uint8_t probe[16];
        memset(probe, 0, sizeof(probe));
        ok = driver->read_at != NULL &&
             driver->read_at(&file, 0u, probe, magic_size) &&
             memcmp(probe, magic, magic_size) == 0;
    }

    if (driver->close_file != NULL) {
        (void)driver->close_file(&file);
    }
    return ok;
}

bool vfs_set_default_fs_for_file(const char *path,
                                 uint32_t min_size,
                                 const uint8_t *magic,
                                 uint32_t magic_size)
{
    if (path == NULL || path[0] == '\0') {
        return false;
    }

    if (g_default_fs != NULL) {
        if (vfs_probe_file_on_driver(g_default_fs, path, min_size,
                                     magic, magic_size)) {
            return true;
        }
    }

    for (int i = 0; i < g_vfs_driver_count; i++) {
        const vfs_driver_t *driver = &g_vfs_drivers[i];
        if (driver == g_default_fs) {
            continue;
        }
        if (vfs_probe_file_on_driver(driver, path, min_size,
                                     magic, magic_size)) {
            g_default_fs = driver;
            return true;
        }
    }

    return false;
}

#define VFS_MAX_CANDIDATES 16
#define VFS_PATH_MAX 256

static const char *vfs_normalize_path(const char *path, char *buf, size_t cap)
{
    if (path == NULL) {
        return NULL;
    }
    size_t len = strlen(path);
    if (len == 0u || len >= cap) {
        return path;
    }

    bool needs_fix = (len > 1u && path[len - 1u] == '/');
    if (!needs_fix) {
        for (size_t i = 1; i < len; ++i) {
            if (path[i] == '/' && path[i - 1u] == '/') {
                needs_fix = true;
                break;
            }
        }
    }
    if (!needs_fix) {
        return path;
    }

    size_t out = 0;
    for (size_t i = 0; i < len; ++i) {
        if (path[i] == '/' && out > 0u && buf[out - 1u] == '/') {
            continue;
        }
        buf[out++] = path[i];
    }
    while (out > 1u && buf[out - 1u] == '/') {
        --out;
    }
    buf[out] = '\0';
    return buf;
}

static const char *vfs_locate(const char *path, char *buf, size_t cap)
{
    const char *clean = vfs_normalize_path(path, buf, cap);
    bool read_only = false;
    return clean != NULL && mount_translate(clean, buf, cap, &read_only) ? buf : clean;
}

void vfs_canonicalize_path(char *path)
{
    if (path[0] != '/') {
        return;
    }
    uint64_t in = 0u;
    uint64_t out = 0u;
    while (path[in] != '\0') {
        while (path[in] == '/') {
            ++in;
        }
        if (path[in] == '\0') {
            break;
        }
        uint64_t start = in;
        while (path[in] != '\0' && path[in] != '/') {
            ++in;
        }
        uint64_t len = in - start;
        if (len == 1u && path[start] == '.') {
            continue;
        }
        if (len == 2u && path[start] == '.' && path[start + 1u] == '.') {
            while (out > 0u) {
                --out;
                if (path[out] == '/') {
                    break;
                }
            }
            continue;
        }
        path[out++] = '/';
        memmove(path + out, path + start, len);
        out += len;
    }
    if (out == 0u) {
        out = 1u;
    }
    path[out] = '\0';
}

static int vfs_resolve_candidates(const char *path,
                                  const vfs_driver_t *out[VFS_MAX_CANDIDATES])
{
    int n = 0;
    size_t best_match_len = 0;

    for (int i = 0; i < g_vfs_driver_count; i++) {
        size_t len = strlen(g_vfs_drivers[i].prefix);
        if (len > 0 && strncmp(path, g_vfs_drivers[i].prefix, len) == 0) {
            if (len > best_match_len) {
                best_match_len = len;
            }
        }
    }

    if (best_match_len > 0) {
        for (int i = 0; i < g_vfs_driver_count && n < VFS_MAX_CANDIDATES; i++) {
            if (strlen(g_vfs_drivers[i].prefix) == best_match_len &&
                strncmp(path, g_vfs_drivers[i].prefix, best_match_len) == 0) {
                out[n++] = &g_vfs_drivers[i];
            }
        }

    }

    if (g_default_fs && n < VFS_MAX_CANDIDATES) {
        out[n++] = g_default_fs;
    }
    for (int i = 0; i < g_vfs_driver_count && n < VFS_MAX_CANDIDATES; i++) {
        if (&g_vfs_drivers[i] == g_default_fs) continue;
        if (g_vfs_drivers[i].prefix[0] == '\0') {
            out[n++] = &g_vfs_drivers[i];
        }
    }
    return n;
}

static const vfs_content_watch_t *g_vfs_content_watch;

void vfs_set_content_watch(const vfs_content_watch_t *watch)
{
    __atomic_store_n(&g_vfs_content_watch, watch, __ATOMIC_RELEASE);
}

static const vfs_content_watch_t *vfs_watch(void)
{
    return __atomic_load_n(&g_vfs_content_watch, __ATOMIC_ACQUIRE);
}

static const vfs_mapped_files_t *g_vfs_mapped_files;

void vfs_set_mapped_files(const vfs_mapped_files_t *ops)
{
    __atomic_store_n(&g_vfs_mapped_files, ops, __ATOMIC_RELEASE);
}

static const vfs_mapped_files_t *vfs_mapped(const vfs_driver_t *drv)
{
    const vfs_mapped_files_t *m =
        __atomic_load_n(&g_vfs_mapped_files, __ATOMIC_ACQUIRE);
    return m != NULL && drv != NULL && m->any(drv) ? m : NULL;
}

static void *vfs_mapped_begin(const vfs_file_t *file,
                              const vfs_mapped_files_t **m_out)
{
    const vfs_mapped_files_t *m =
        file->internal_id != 0u ? vfs_mapped(file->fs_driver) : NULL;
    *m_out = m;
    return m != NULL ? m->begin(file->fs_driver, file->internal_id) : NULL;
}

#define VFS_GENERATIONS 1024u
static uint32_t g_vfs_generation[VFS_GENERATIONS];

static uint32_t *vfs_generation_of(const vfs_file_t *file)
{
    uint64_t h = ((uint64_t)(uintptr_t)file->fs_driver >> 4) ^ file->internal_id;
    h = (h ^ (h >> 32)) * 0x9E3779B97F4A7C15ull;
    return &g_vfs_generation[(h >> 40) % VFS_GENERATIONS];
}

void vfs_forget_content(void)
{
    for (uint32_t i = 0; i < VFS_GENERATIONS; ++i) {
        (void)__atomic_add_fetch(&g_vfs_generation[i], 1u, __ATOMIC_ACQ_REL);
    }
}

uint32_t vfs_content_generation(const vfs_file_t *file)
{
    if (file->fs_driver->block_device) {
        return 0u;
    }
    const vfs_mapped_files_t *m = vfs_mapped(file->fs_driver);
    if (m != NULL && file->internal_id != 0u &&
        m->is_mapped(file->fs_driver, file->internal_id)) {
        return 0u;
    }
    return __atomic_load_n(vfs_generation_of(file), __ATOMIC_ACQUIRE) * 2u + 1u;
}

static const vfs_content_watch_t *vfs_watch_of(const vfs_file_t *file)
{
    const vfs_content_watch_t *w = vfs_watch();
    return w != NULL && file != NULL && file->fs_driver != NULL &&
           file->internal_id != 0u && w->watching(file->fs_driver) ? w : NULL;
}

static void vfs_bump_generation(const vfs_file_t *file)
{
    if (file != NULL && file->fs_driver != NULL) {
        __atomic_add_fetch(vfs_generation_of(file), 1u, __ATOMIC_ACQ_REL);
    }
}

static void vfs_watch_changed(const vfs_file_t *file)
{
    vfs_bump_generation(file);
    const vfs_content_watch_t *w = vfs_watch_of(file);
    if (w != NULL) {
        w->changed(file->fs_driver, file->internal_id);
    }
}

static void vfs_watch_written(const vfs_file_t *file, uint64_t offset, uint32_t size)
{
    vfs_bump_generation(file);
    const vfs_content_watch_t *w = vfs_watch_of(file);
    if (w != NULL) {
        w->written(file->fs_driver, file->internal_id, offset, size);
    }
}

void vfs_note_content_changed(const vfs_file_t *file)
{
    vfs_watch_changed(file);
}

static bool vfs_watching(const vfs_driver_t *drv)
{
    const vfs_content_watch_t *w = vfs_watch();
    return (w != NULL && w->watching(drv)) || vfs_mapped(drv) != NULL;
}

static bool vfs_watch_lookup(const char *path, vfs_file_t *out)
{
    if (path == NULL) {
        return false;
    }
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    bool any = false;
    for (int i = 0; i < n && !any; i++) {
        any = vfs_watching(candidates[i]);
    }
    if (!any || !vfs_find_file(path, out)) {
        return false;
    }
    if (!vfs_watching(out->fs_driver)) {
        (void)vfs_close_file(out);
        return false;
    }
    return true;
}

static void vfs_watch_done(vfs_file_t *file, bool changed)
{
    vfs_file_t named = *file;
    (void)vfs_close_file(file);
    if (changed) {
        vfs_watch_changed(&named);
    }
}

bool vfs_find_file(const char *path, vfs_file_t *out_file) {
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    for (int i = 0; i < n; i++) {
        if (candidates[i]->find_file && candidates[i]->find_file(path, out_file)) {
            out_file->fs_driver = candidates[i];
            return true;
        }
    }
    return false;
}

static uint32_t vfs_whole_size(const vfs_file_t *file) {
    return file->size > VFS_FILE_SIZE_4GIB ? UINT32_MAX : (uint32_t)file->size;
}

bool vfs_read_file(vfs_file_t *file, uint8_t *buffer) {
    if (!file || !file->fs_driver) return false;
    const vfs_mapped_files_t *m;
    void *mapped = vfs_mapped_begin(file, &m);
    bool ok = file->fs_driver->read_file(file, buffer);
    if (mapped != NULL) {
        if (ok) m->read(mapped, 0u, buffer, vfs_whole_size(file));
        m->end(mapped);
    }
    return ok;
}

bool vfs_write_file(vfs_file_t *file, const uint8_t *buffer) {
    if (!file || !file->fs_driver) return false;
    const vfs_mapped_files_t *m;
    void *mapped = vfs_mapped_begin(file, &m);
    bool ok = file->fs_driver->write_file(file, buffer);
    if (mapped != NULL) {
        if (ok) m->wrote(mapped, 0u, buffer, vfs_whole_size(file));
        m->end(mapped);
    }
    vfs_watch_changed(file);
    return ok;
}

bool vfs_read_at(vfs_file_t *file, uint64_t offset, uint8_t *buffer, uint32_t size) {
    if (!file || !file->fs_driver) return false;
    const vfs_mapped_files_t *m;
    void *mapped = vfs_mapped_begin(file, &m);
    const vfs_content_watch_t *w = vfs_watch_of(file);
    bool ok = w != NULL ? w->read(file, offset, buffer, size)
                        : vfs_read_at_direct(file, offset, buffer, size);
    if (mapped != NULL) {
        if (ok) m->read(mapped, offset, buffer, size);
        m->end(mapped);
    }
    return ok;
}

bool vfs_read_at_direct(vfs_file_t *file, uint64_t offset, uint8_t *buffer, uint32_t size) {
    if (!file || !file->fs_driver) return false;
    bool (*read_at)(vfs_file_t *, uint64_t, uint8_t *, uint32_t) = file->fs_driver->read_at;
    if (!read_at) {
        return false;
    }
    return read_at(file, offset, buffer, size);
}

bool vfs_file_is_chardev(const vfs_file_t *file) {
    if (!file || !file->fs_driver || file->fs_driver->block_device) return false;
    return file->fs_driver->dev_ioctl || file->fs_driver->dev_read ||
           file->fs_driver->dev_poll || file->fs_driver->dev_mmap;
}

int64_t vfs_dev_ioctl(vfs_file_t *file, uint64_t request, uint64_t arg) {
    if (!file || !file->fs_driver || !file->fs_driver->dev_ioctl) return -25;
    return file->fs_driver->dev_ioctl(file, request, arg);
}

bool vfs_file_takes_messages(const vfs_file_t *file) {
    return file != NULL && file->fs_driver != NULL && file->fs_driver->dev_wait != NULL;
}

int64_t vfs_dev_wait(vfs_file_t *file) {
    return vfs_file_takes_messages(file) ? file->fs_driver->dev_wait(file) : 0;
}

int64_t vfs_dev_read(vfs_file_t *file, uint8_t *buffer, uint64_t length,
                     uint32_t nonblock) {
    if (!file || !file->fs_driver || !file->fs_driver->dev_read) return -25;
    return file->fs_driver->dev_read(file, buffer, length, nonblock);
}

uint32_t vfs_dev_poll(vfs_file_t *file, uint32_t events) {
    if (!file || !file->fs_driver || !file->fs_driver->dev_poll) return 0;
    return file->fs_driver->dev_poll(file, events);
}

int64_t vfs_dev_mmap(vfs_file_t *file, uint64_t offset, uint64_t length,
                     uint64_t prot, uint64_t flags) {
    if (!file || !file->fs_driver || !file->fs_driver->dev_mmap) return -25;
    return file->fs_driver->dev_mmap(file, offset, length, prot, flags);
}

bool vfs_file_has_dev_write(const vfs_file_t *file) {
    return file && file->fs_driver && file->fs_driver->dev_write;
}

int64_t vfs_dev_write(vfs_file_t *file, const uint8_t *buffer, uint64_t length,
                      uint32_t nonblock) {
    if (!file || !file->fs_driver || !file->fs_driver->dev_write) return -25;
    return file->fs_driver->dev_write(file, buffer, length, nonblock);
}

bool vfs_open_file(vfs_file_t *file, uint64_t flags) {
    if (!file || !file->fs_driver) return false;
    if (!file->fs_driver->open_file) return true;
    return file->fs_driver->open_file(file, flags);
}

uint64_t vfs_max_file_size(const vfs_file_t *file) {
    return file && file->fs_driver && file->fs_driver->max_file_size != 0u ?
        file->fs_driver->max_file_size : VFS_FILE_SIZE_MAX;
}

static bool vfs_range_fits(const vfs_file_t *file, uint64_t offset, uint32_t size) {
    const uint64_t limit = vfs_max_file_size(file);
    return offset <= limit && size <= limit - offset;
}

bool vfs_write_at(vfs_file_t *file, uint64_t offset, const uint8_t *buffer, uint32_t size) {
    if (!file || !file->fs_driver || !vfs_range_fits(file, offset, size)) return false;
    const vfs_mapped_files_t *m;
    void *mapped = vfs_mapped_begin(file, &m);
    bool ok = file->fs_driver->write_at(file, offset, buffer, size);
    if (mapped != NULL) {
        if (ok) m->wrote(mapped, offset, buffer, size);
        m->end(mapped);
    }
    vfs_watch_written(file, offset, size);
    return ok;
}

bool vfs_write_at_direct(vfs_file_t *file, uint64_t offset, const uint8_t *buffer, uint32_t size) {
    if (!file || !file->fs_driver || !vfs_range_fits(file, offset, size)) return false;
    bool ok = file->fs_driver->write_at(file, offset, buffer, size);
    vfs_watch_written(file, offset, size);
    return ok;
}

bool vfs_truncate(vfs_file_t *file, uint64_t new_size) {
    if (!file || !file->fs_driver || !file->fs_driver->truncate ||
        !vfs_range_fits(file, new_size, 0u)) return false;
    const vfs_mapped_files_t *m;
    void *mapped = vfs_mapped_begin(file, &m);
    bool ok = file->fs_driver->truncate(file, new_size);
    if (mapped != NULL) {
        if (ok) m->truncated(mapped, new_size);
        m->end(mapped);
    }
    vfs_watch_changed(file);
    return ok;
}

uint64_t vfs_get_file_size(vfs_file_t *file) {
    if (!file || !file->fs_driver) return 0;
    return file->fs_driver->get_file_size(file);
}

bool vfs_close_file(vfs_file_t *file) {
    if (!file || !file->fs_driver || !file->fs_driver->close_file) {
        return false;
    }
    bool result = file->fs_driver->close_file(file);
    file->driver_data = NULL;
    file->internal_id = 0;
    file->size = 0;
    file->fs_driver = NULL;
    return result;
}

void vfs_release_lookup(vfs_file_t *file) {
    if (!file || !file->fs_driver) return;
    if (file->fs_driver->release_lookup) file->fs_driver->release_lookup(file);
    file->driver_data = NULL;
    file->internal_id = 0;
    file->size = 0;
    file->fs_driver = NULL;
}

static bool vfs_driver_has(const vfs_driver_t *drv, const char *path)
{
    uint32_t uid, gid;
    return drv->get_owner != NULL && drv->get_owner(path, NULL, &uid, &gid);
}

static void vfs_claim_new(const vfs_driver_t *drv, const char *path)
{
    if (drv->set_owner == NULL) {
        return;
    }
    const int32_t pid = process_get_current_pid();
    (void)drv->set_owner(path, NULL, process_access_uid(pid), process_access_gid(pid));
}

bool vfs_creat(const char *path) {
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));

    vfs_file_t existing;
    bool watched = vfs_watch_lookup(path, &existing);
    bool ok = false;
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    for (int i = 0; i < n && !ok; i++) {
        if (candidates[i]->creat == NULL) continue;
        const bool existed = vfs_driver_has(candidates[i], path);
        ok = candidates[i]->creat(path);
        if (ok && !existed) vfs_claim_new(candidates[i], path);
    }
    if (watched && ok) {
        const vfs_mapped_files_t *m;
        void *mapped = vfs_mapped_begin(&existing, &m);
        if (mapped != NULL) {
            m->truncated(mapped, 0u);
            m->end(mapped);
        }
    }
    if (watched) vfs_watch_done(&existing, ok);
    return ok;
}

int32_t vfs_creat_excl(const char *path, const uint8_t *data, uint32_t size) {
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));

    vfs_file_t existing;
    if (vfs_find_file(path, &existing)) {
        vfs_release_lookup(&existing);
        return -17;
    }
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    for (int i = 0; i < n; i++) {
        if (candidates[i]->creat_excl == NULL) continue;
        int32_t rc = candidates[i]->creat_excl(path, data, size);
        if (rc == 0) vfs_claim_new(candidates[i], path);
        if (rc == 0 || rc == -17) return rc;
    }

    if (!vfs_creat(path)) return -5;
    if (size != 0u) {
        vfs_file_t created;
        if (!vfs_find_file(path, &created)) {
            (void)vfs_unlink(path);
            return -5;
        }
        bool wrote = vfs_write_at(&created, 0u, data, size);
        vfs_release_lookup(&created);
        if (!wrote) {
            (void)vfs_unlink(path);
            return -5;
        }
    }
    return 0;
}

bool vfs_mkdir(const char *path) {
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    for (int i = 0; i < n; i++) {
        if (candidates[i]->mkdir == NULL) continue;
        const bool existed = vfs_driver_has(candidates[i], path);
        if (candidates[i]->mkdir(path)) {
            if (!existed) vfs_claim_new(candidates[i], path);
            return true;
        }
    }
    return false;
}

static bool vfs_is_overlay(const vfs_driver_t *drv)
{
    for (int i = 0; i < g_vfs_driver_count; i++) {
        if (&g_vfs_drivers[i] == drv) return g_vfs_overlay[i];
    }
    return false;
}

int32_t vfs_opendir(const char *path) {
    const vfs_driver_t *drv = NULL;
    int32_t handle = -1;
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));

    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    int first = -1;
    for (int i = 0; i < n; i++) {
        if (!candidates[i]->opendir) continue;
        handle = candidates[i]->opendir(path);
        if (handle >= 0) {
            drv = candidates[i];
            first = i;
            break;
        }
    }
    if (handle < 0 || drv == NULL) {
        return -1;
    }

    const vfs_driver_t *layers[VFS_DIR_LAYERS_MAX];
    uint8_t layer_count = 1u;
    layers[0] = drv;
    char *path_copy = NULL;
    if (vfs_is_overlay(drv)) {
        for (int i = first + 1; i < n && layer_count < VFS_DIR_LAYERS_MAX; i++) {
            if (candidates[i]->opendir && candidates[i]->readdir) {
                layers[layer_count++] = candidates[i];
            }
        }
        if (layer_count > 1u) {
            size_t len = strlen(path);
            path_copy = (char *)malloc(len + 1u);
            if (path_copy != NULL) {
                memcpy(path_copy, path, len + 1u);
            } else {
                layer_count = 1u;
            }
        }
    }

    spinlock_lock(&g_vfs_lock);
    for (int i = 0; i < VFS_DIRECTORIES_MAX; i++) {
        vfs_directory_handle_t *h = &g_vfs_directory_handles[i];
        if (h->drv == NULL) {
            h->drv = drv;
            h->driver_handle = handle;
            h->layer = 0u;
            h->layer_count = layer_count;
            h->exhausted = 0u;
            for (uint8_t k = 0u; k < layer_count; ++k) h->layers[k] = layers[k];
            h->path = path_copy;
            spinlock_unlock(&g_vfs_lock);
            return i;
        }
    }
    spinlock_unlock(&g_vfs_lock);
    drv->closedir(handle);
    free(path_copy);
    return -1;
}

bool vfs_dir_is_writable(const char *path) {
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));

    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    for (int i = 0; i < n; i++) {
        if (!candidates[i]->opendir) continue;
        int32_t handle = candidates[i]->opendir(path);
        if (handle < 0) continue;

        if (candidates[i]->closedir) (void)candidates[i]->closedir(handle);
        return candidates[i]->creat != NULL;
    }
    return false;
}

bool vfs_file_get_space(vfs_file_t *file, uint64_t *total_bytes,
                        uint64_t *free_bytes)
{
    return file != NULL && file->fs_driver != NULL &&
           file->fs_driver->get_space != NULL &&
           file->fs_driver->get_space(NULL, file, total_bytes, free_bytes);
}

const vfs_driver_t *vfs_driver_of_path(const char *path)
{
    char norm[VFS_PATH_MAX];
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    path = vfs_locate(path, norm, sizeof(norm));
    return vfs_resolve_candidates(path, candidates) > 0 ? candidates[0] : NULL;
}

bool vfs_get_space(const char *path, uint64_t *total_bytes,
                   uint64_t *free_bytes)
{
    vfs_file_t file;
    if (vfs_find_file(path, &file)) {
        bool ok = vfs_file_get_space(&file, total_bytes, free_bytes);
        vfs_release_lookup(&file);
        return ok;
    }
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    for (int i = 0; i < n; i++) {
        if (!candidates[i]->opendir) continue;
        int32_t handle = candidates[i]->opendir(path);
        if (handle < 0) continue;
        if (candidates[i]->closedir) (void)candidates[i]->closedir(handle);
        return candidates[i]->get_space != NULL &&
               candidates[i]->get_space(path, NULL, total_bytes, free_bytes);
    }
    return false;
}

bool vfs_dir_takes_symlinks(const char *path) {
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));

    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    for (int i = 0; i < n; i++) {
        if (!candidates[i]->opendir) continue;
        int32_t handle = candidates[i]->opendir(path);
        if (handle < 0) continue;
        if (candidates[i]->closedir) (void)candidates[i]->closedir(handle);
        return candidates[i]->symlink != NULL;
    }
    return false;
}

static bool vfs_overlay_name_shadowed(const vfs_directory_handle_t *h,
                                      uint8_t layer, const char *dir,
                                      const char *name)
{
    char full[VFS_PATH_MAX];
    size_t dlen = strlen(dir);
    size_t nlen = strlen(name);
    if (dlen + 1u + nlen + 1u > sizeof(full)) return false;
    memcpy(full, dir, dlen);
    full[dlen] = '/';
    memcpy(full + dlen + 1u, name, nlen + 1u);
    for (uint8_t k = 0u; k < layer; ++k) {
        const vfs_driver_t *upper = h->layers[k];
        if (upper->get_mode != NULL && upper->get_mode(full, NULL) >= 0) {
            return true;
        }
    }
    return false;
}

int32_t vfs_readdir(int32_t handle, vfs_dirent_t *out_entry) {
    if (handle < 0 || handle >= VFS_DIRECTORIES_MAX) return -1;
    for (;;) {
        spinlock_lock(&g_vfs_lock);
        vfs_directory_handle_t *h = &g_vfs_directory_handles[handle];
        if (!h->drv) {
            spinlock_unlock(&g_vfs_lock);
            return -1;
        }
        if (h->exhausted) {
            spinlock_unlock(&g_vfs_lock);
            return 0;
        }
        const vfs_driver_t *drv = h->drv;
        int32_t driver_handle = h->driver_handle;
        uint8_t layer = h->layer;
        uint8_t layer_count = h->layer_count;
        spinlock_unlock(&g_vfs_lock);

        memset(out_entry, 0, sizeof(*out_entry));
        int32_t rc = drv->readdir(driver_handle, out_entry);
        if (layer_count <= 1u) {
            return rc;
        }
        if (rc > 0) {
            if (layer > 0u &&
                vfs_overlay_name_shadowed(h, layer, h->path, out_entry->name)) {
                continue;
            }
            return rc;
        }
        if (rc < 0) {
            return rc;
        }

        drv->closedir(driver_handle);
        const vfs_driver_t *next = NULL;
        int32_t next_handle = -1;
        uint8_t next_layer = (uint8_t)(layer + 1u);
        for (; next_layer < layer_count; ++next_layer) {
            next_handle = h->layers[next_layer]->opendir(h->path);
            if (next_handle >= 0) {
                next = h->layers[next_layer];
                break;
            }
        }
        spinlock_lock(&g_vfs_lock);
        if (next != NULL) {
            h->drv = next;
            h->driver_handle = next_handle;
            h->layer = next_layer;
        } else {
            h->exhausted = 1u;
            h->driver_handle = -1;
        }
        spinlock_unlock(&g_vfs_lock);
        if (next == NULL) {
            return 0;
        }
    }
}

int32_t vfs_closedir(int32_t handle) {
    if (handle < 0 || handle >= VFS_DIRECTORIES_MAX) return -1;
    spinlock_lock(&g_vfs_lock);
    vfs_directory_handle_t *h = &g_vfs_directory_handles[handle];
    if (!h->drv) {
        spinlock_unlock(&g_vfs_lock);
        return -1;
    }
    const vfs_driver_t *drv = h->drv;
    int32_t driver_handle = h->driver_handle;
    bool exhausted = h->exhausted != 0u;
    char *path = h->path;
    h->drv = NULL;
    h->driver_handle = 0;
    h->path = NULL;
    h->layer_count = 0u;
    h->exhausted = 0u;
    spinlock_unlock(&g_vfs_lock);

    free(path);
    return exhausted ? 0 : drv->closedir(driver_handle);
}

bool vfs_unlink(const char *path) {

    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));
    vfs_file_t victim;
    bool watched = vfs_watch_lookup(path, &victim);
    bool ok = false;
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    for (int i = 0; i < n && !ok; i++) {
        ok = candidates[i]->unlink && candidates[i]->unlink(path);
    }
    if (watched) vfs_watch_done(&victim, ok);
    return ok;
}

bool vfs_symlink(const char *target, const char *linkpath)
{
    if (target == NULL || linkpath == NULL || linkpath[0] == '\0') {
        return false;
    }
    char norm[VFS_PATH_MAX];
    linkpath = vfs_locate(linkpath, norm, sizeof(norm));
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(linkpath, candidates);
    for (int i = 0; i < n; i++) {
        if (candidates[i]->symlink && candidates[i]->symlink(target, linkpath)) {
            vfs_claim_new(candidates[i], linkpath);
            return true;
        }
    }
    return false;
}

int32_t vfs_readlink(const char *path, char *buf, uint32_t size)
{
    if (path == NULL || buf == NULL || size == 0u) {
        return -1;
    }
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    for (int i = 0; i < n; i++) {
        if (candidates[i]->readlink == NULL) {
            continue;
        }
        int32_t rc = candidates[i]->readlink(path, buf, size);
        if (rc >= 0) {
            return rc;
        }
    }
    return -1;
}

bool vfs_set_mode(const char *path, uint32_t mode)
{
    if (path == NULL || path[0] == '\0') {
        return false;
    }
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    for (int i = 0; i < n; i++) {
        if (candidates[i]->set_mode && candidates[i]->set_mode(path, NULL, mode)) {
            return true;
        }
    }
    return false;
}

bool vfs_set_file_mode(vfs_file_t *file, uint32_t mode)
{
    if (file == NULL || file->fs_driver == NULL ||
        file->fs_driver->set_mode == NULL) {
        return false;
    }
    return file->fs_driver->set_mode(NULL, file, mode & 07777u);
}

bool vfs_get_owner(const char *path, vfs_file_t *file,
                   uint32_t *uid_out, uint32_t *gid_out)
{
    if (file != NULL) {
        return file->fs_driver != NULL && file->fs_driver->get_owner != NULL &&
               file->fs_driver->get_owner(NULL, file, uid_out, gid_out);
    }
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    for (int i = 0; i < n; i++) {
        if (candidates[i]->get_owner != NULL &&
            candidates[i]->get_owner(path, NULL, uid_out, gid_out)) {
            return true;
        }
    }
    return false;
}

int32_t vfs_link(const char *old_path, const char *new_path)
{
    char old_norm[VFS_PATH_MAX];
    char new_norm[VFS_PATH_MAX];
    old_path = vfs_locate(old_path, old_norm, sizeof(old_norm));
    new_path = vfs_locate(new_path, new_norm, sizeof(new_norm));
    vfs_file_t existing;
    if (vfs_find_file(new_path, &existing)) {
        vfs_release_lookup(&existing);
        return -17;
    }
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    const int n = vfs_resolve_candidates(new_path, candidates);
    for (int i = 0; i < n; i++) {
        if (candidates[i]->link == NULL) continue;
        const int32_t rc = candidates[i]->link(old_path, new_path);
        if (rc == 0) vfs_claim_new(candidates[i], new_path);
        if (rc != VFS_LINK_NOT_SUPPORTED) return rc;
    }
    return VFS_LINK_NOT_SUPPORTED;
}

uint32_t vfs_get_links(const char *path, vfs_file_t *file)
{
    if (file != NULL) {
        return file->fs_driver != NULL && file->fs_driver->get_links != NULL
                   ? file->fs_driver->get_links(NULL, file) : 1u;
    }
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    const int n = vfs_resolve_candidates(path, candidates);
    for (int i = 0; i < n; i++) {
        const uint32_t links = candidates[i]->get_links != NULL
                                   ? candidates[i]->get_links(path, NULL) : 0u;
        if (links != 0u) return links;
    }
    return 1u;
}

bool vfs_set_owner(const char *path, vfs_file_t *file, uint32_t uid, uint32_t gid)
{
    if (file != NULL) {
        return file->fs_driver != NULL && file->fs_driver->set_owner != NULL &&
               file->fs_driver->set_owner(NULL, file, uid, gid);
    }
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    for (int i = 0; i < n; i++) {
        if (candidates[i]->set_owner != NULL &&
            candidates[i]->set_owner(path, NULL, uid, gid)) {
            return true;
        }
    }
    return false;
}

static int32_t vfs_stored_mode(const char *path)
{
    if (path == NULL || path[0] == '\0') {
        return -1;
    }
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    for (int i = 0; i < n; i++) {
        if (candidates[i]->get_mode == NULL) {
            continue;
        }
        int32_t mode = candidates[i]->get_mode(path, NULL);
        if (mode >= 0) {
            return mode;
        }
    }
    return -1;
}

int32_t vfs_get_file_mode(vfs_file_t *file)
{
    if (file == NULL || file->fs_driver == NULL ||
        file->fs_driver->get_mode == NULL) {
        return -1;
    }
    const int32_t mode = file->fs_driver->get_mode(NULL, file);
    return mode >= 0 ? mode & 07777 : mode;
}

int32_t vfs_get_mode(const char *path)
{
    const int32_t mode = vfs_stored_mode(path);
    return mode >= 0 ? mode & 07777 : mode;
}

uint32_t vfs_special_type(const char *path, vfs_file_t *file)
{
    int32_t mode = -1;
    if (path != NULL) {
        mode = vfs_stored_mode(path);
    } else if (file != NULL && file->fs_driver != NULL && file->fs_driver->get_mode != NULL) {
        mode = file->fs_driver->get_mode(NULL, file);
    }
    return mode >= 0 ? (uint32_t)mode & VFS_TYPE_MASK : 0u;
}

int32_t vfs_create_special(const char *path, uint32_t mode)
{
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    const int count = vfs_resolve_candidates(path, candidates);
    int32_t result = (int32_t)OS_STATUS_NOT_PERMITTED;
    for (int i = 0; i < count && result != 0 && result != -17; ++i) {
        if (candidates[i]->creat_excl != NULL) {
            result = candidates[i]->creat_excl(path, NULL, mode);
            if (result == 0) vfs_claim_new(candidates[i], path);
        }
    }
    return result == 0 || result == -17 ? result : (int32_t)OS_STATUS_NOT_PERMITTED;
}

int32_t vfs_rename(const char *old_path, const char *new_path)
{
    if (!old_path || !new_path || old_path[0] == '\0' ||
        new_path[0] == '\0') return -22;
    char old_norm[VFS_PATH_MAX];
    char new_norm[VFS_PATH_MAX];
    old_path = vfs_locate(old_path, old_norm, sizeof(old_norm));
    new_path = vfs_locate(new_path, new_norm, sizeof(new_norm));
    if (strcmp(old_path, new_path) == 0) return 0;

    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(old_path, candidates);

    const vfs_driver_t *new_owner[VFS_MAX_CANDIDATES];
    int new_n = vfs_resolve_candidates(new_path, new_owner);
    for (int i = 0; i < n; i++) {
        if (candidates[i]->rename == NULL) continue;
        if (new_n <= 0 || new_owner[0] != candidates[i]) continue;

        vfs_file_t moved, replaced;
        bool watched_old = vfs_watch_lookup(old_path, &moved);
        bool watched_new = vfs_watch_lookup(new_path, &replaced);
        int32_t rc = candidates[i]->rename(old_path, new_path);
        if (watched_old) vfs_watch_done(&moved, rc == 0);
        if (watched_new) vfs_watch_done(&replaced, rc == 0);
        if (rc != VFS_RENAME_NOT_MINE) return rc;
    }

    vfs_file_t source;
    if (!vfs_find_file(old_path, &source)) {
        return vfs_get_mode(old_path) >= 0 ? VFS_RENAME_NOT_MINE : -2;
    }
    const uint64_t size = vfs_get_file_size(&source);

    vfs_file_t existing;
    if (vfs_find_file(new_path, &existing)) {
        if (existing.fs_driver == source.fs_driver &&
            existing.internal_id == source.internal_id) {
            (void)vfs_close_file(&existing);
            (void)vfs_close_file(&source);
            return 0;
        }
        (void)vfs_close_file(&existing);
        if (!vfs_unlink(new_path)) {
            (void)vfs_close_file(&source);
            return -5;
        }
    }
    if (!vfs_creat(new_path)) {
        (void)vfs_close_file(&source);
        return -5;
    }

    vfs_file_t destination;
    if (!vfs_find_file(new_path, &destination)) {
        (void)vfs_close_file(&source);
        (void)vfs_unlink(new_path);
        return -5;
    }

    uint8_t buffer[4096];
    bool ok = true;
    for (uint64_t offset = 0; offset < size;) {
        const uint32_t chunk = size - offset < sizeof(buffer) ?
            (uint32_t)(size - offset) : (uint32_t)sizeof(buffer);
        if (!vfs_read_at(&source, offset, buffer, chunk) ||
            !vfs_write_at(&destination, offset, buffer, chunk)) {
            ok = false;
            break;
        }
        offset += chunk;
    }
    if (ok) ok = vfs_truncate(&destination, size);

    vfs_times_t times;
    if (ok && vfs_get_times(old_path, &source, &times)) {
        (void)vfs_set_times(new_path, &destination, &times.atime, &times.mtime);
    }
    (void)vfs_close_file(&source);
    (void)vfs_close_file(&destination);
    if (!ok) {
        (void)vfs_unlink(new_path);
        return -5;
    }
    if (!vfs_unlink(old_path)) {
        (void)vfs_unlink(new_path);
        return -5;
    }
    return 0;
}

void vfs_sync(void)
{
    for (int i = 0; i < g_vfs_driver_count; i++) {
        if (g_vfs_drivers[i].sync != NULL) {
            g_vfs_drivers[i].sync();
        }
    }
}

void vfs_time_now(vfs_timespec_t *out)
{
    int64_t ns = clock_realtime_ns();
    out->sec = ns / 1000000000LL;
    out->nsec = (uint32_t)(ns % 1000000000LL);
}

void vfs_boot_times(vfs_times_t *out)
{
    static volatile uint8_t ready;
    static vfs_timespec_t boot;
    if (__atomic_load_n(&ready, __ATOMIC_ACQUIRE) == 0u) {
        int64_t ns = clock_realtime_ns() - (int64_t)timer_monotonic_ns();
        vfs_timespec_t t = { ns / 1000000000LL,
                             (uint32_t)(ns % 1000000000LL) };
        spinlock_lock(&g_vfs_lock);
        if (ready == 0u) {
            boot = t;
            __atomic_store_n(&ready, 1u, __ATOMIC_RELEASE);
        }
        spinlock_unlock(&g_vfs_lock);
    }
    out->atime = boot;
    out->mtime = boot;
    out->ctime = boot;
    out->btime = boot;
    out->flags = 0u;
}

bool vfs_get_times(const char *path, vfs_file_t *file, vfs_times_t *out)
{
    if (out == NULL) {
        return false;
    }
    if (file != NULL && file->fs_driver != NULL &&
        file->fs_driver->get_times != NULL &&
        file->fs_driver->get_times(path, file, out)) {
        return true;
    }
    if (file == NULL && path != NULL && path[0] != '\0') {
        char norm[VFS_PATH_MAX];
        path = vfs_locate(path, norm, sizeof(norm));
        const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
        int n = vfs_resolve_candidates(path, candidates);
        for (int i = 0; i < n; i++) {
            if (candidates[i]->get_times != NULL &&
                candidates[i]->get_times(path, NULL, out)) {
                return true;
            }
        }
    }
    vfs_boot_times(out);
    return false;
}

bool vfs_set_times(const char *path, vfs_file_t *file,
                   const vfs_timespec_t *atime, const vfs_timespec_t *mtime)
{
    if (file != NULL) {
        return file->fs_driver != NULL && file->fs_driver->set_times != NULL &&
               file->fs_driver->set_times(path, file, atime, mtime);
    }
    if (path == NULL || path[0] == '\0') {
        return false;
    }
    char norm[VFS_PATH_MAX];
    path = vfs_locate(path, norm, sizeof(norm));
    const vfs_driver_t *candidates[VFS_MAX_CANDIDATES];
    int n = vfs_resolve_candidates(path, candidates);
    for (int i = 0; i < n; i++) {
        if (candidates[i]->set_times != NULL &&
            candidates[i]->set_times(path, NULL, atime, mtime)) {
            return true;
        }
    }
    return false;
}

int vfs_driver_count_get(void) {
    return g_vfs_driver_count;
}

const vfs_driver_t *vfs_driver_get_by_index(int index) {
    if (index < 0 || index >= g_vfs_driver_count) {
        return NULL;
    }
    return &g_vfs_drivers[index];
}

void vfs_list_root(void) {
    if (g_default_fs && g_default_fs->list_root) {
        g_default_fs->list_root();
    }
}

void vfs_set_case_sensitive(bool enabled) {
    if (g_default_fs && g_default_fs->set_case_sensitive) {
        g_default_fs->set_case_sensitive(enabled);
    }
}

bool vfs_get_case_sensitive(void) {
    if (g_default_fs && g_default_fs->get_case_sensitive) {
        return g_default_fs->get_case_sensitive();
    }
    return false;
}
