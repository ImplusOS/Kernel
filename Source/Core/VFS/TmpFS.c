#include "TmpFS.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Process/Cgroup.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Memory/SharedMemory.h"
#include "Core/VFS/VFS.h"
#include "Kernel/Config.h"
#include "MemoryManagement/Memory.h"

#define TMPFS_MAX_FILES 16384u

#define TMPFS_HASH_BUCKETS 4096u
#define TMPFS_NO_SLOT 0xFFFFFFFFu
#define TMPFS_PATH_MAX  256u
#define TMPFS_PREFIX    "/dev/shm"

static const char *const TMPFS_PREFIXES[] = { "/dev/shm", "/tmp", "/run", "/var", "/etc" };

static bool tmpfs_path_ok(const char *path)
{
    if (path == NULL) {
        return false;
    }
    for (uint32_t i = 0; i < sizeof(TMPFS_PREFIXES) / sizeof(TMPFS_PREFIXES[0]); ++i) {
        size_t plen = strlen(TMPFS_PREFIXES[i]);
        if (strncmp(path, TMPFS_PREFIXES[i], plen) == 0 &&
            (path[plen] == '\0' || path[plen] == '/')) {
            return true;
        }
    }
    return false;
}

#define TMPFS_MODE_FILE 0644u
#define TMPFS_MODE_DIR  0755u

typedef struct {
    uint8_t in_use;

    uint8_t is_symlink;

    uint8_t is_dir;

    uint8_t is_link;
    uint32_t link_target;
    uint32_t extra_links;

    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    char path[TMPFS_PATH_MAX];

    uint8_t *data;
    uint8_t **chunks;
    uint32_t chunk_slots;
    uint32_t size;
    uint32_t capacity;

    uint32_t open_count;
    uint8_t unlinked;

    int32_t shm_handle;
    uint32_t shm_size;

    uint8_t hashed;
    uint32_t hash_next;
    uint32_t index;

    vfs_times_t times;
} tmpfs_slot_t;

static const vfs_driver_t g_tmpfs_vfs_driver;

#define TMPFS_CHUNK_SLOTS 128u
static tmpfs_slot_t *g_tmpfs_chunks[TMPFS_MAX_FILES / TMPFS_CHUNK_SLOTS];
static uint32_t g_tmpfs_slot_count;

static inline tmpfs_slot_t *tmpfs_slot_at(uint32_t index)
{
    return &g_tmpfs_chunks[index / TMPFS_CHUNK_SLOTS][index % TMPFS_CHUNK_SLOTS];
}

static spinlock_t g_tmpfs_lock;

static uint32_t g_tmpfs_bucket[TMPFS_HASH_BUCKETS];
static bool g_tmpfs_hash_ready;

static uint32_t g_tmpfs_free_hint;

static uint32_t tmpfs_hash(const char *path)
{
    uint32_t h = 2166136261u;
    for (uint32_t i = 0; i < TMPFS_PATH_MAX && path[i] != '\0'; ++i) {
        h = (h ^ (uint8_t)path[i]) * 16777619u;
    }
    return h % TMPFS_HASH_BUCKETS;
}

static void tmpfs_hash_init_locked(void)
{
    if (g_tmpfs_hash_ready) {
        return;
    }
    for (uint32_t b = 0; b < TMPFS_HASH_BUCKETS; ++b) {
        g_tmpfs_bucket[b] = TMPFS_NO_SLOT;
    }
    g_tmpfs_hash_ready = true;
}

static void tmpfs_hash_insert_locked(tmpfs_slot_t *slot)
{
    tmpfs_hash_init_locked();
    uint32_t b = tmpfs_hash(slot->path);
    slot->hash_next = g_tmpfs_bucket[b];
    g_tmpfs_bucket[b] = slot->index;
    slot->hashed = 1u;
}

static void tmpfs_hash_remove_locked(tmpfs_slot_t *slot)
{
    if (!slot->hashed) {
        return;
    }
    uint32_t index = slot->index;
    uint32_t *link = &g_tmpfs_bucket[tmpfs_hash(slot->path)];
    while (*link != TMPFS_NO_SLOT) {
        if (*link == index) {
            *link = slot->hash_next;
            break;
        }
        link = &tmpfs_slot_at(*link)->hash_next;
    }
    slot->hashed = 0u;
    slot->hash_next = TMPFS_NO_SLOT;
}

static tmpfs_slot_t *tmpfs_find_name_locked(const char *path)
{
    tmpfs_hash_init_locked();
    for (uint32_t i = g_tmpfs_bucket[tmpfs_hash(path)]; i != TMPFS_NO_SLOT;
         i = tmpfs_slot_at(i)->hash_next) {
        if (tmpfs_slot_at(i)->in_use &&
            strncmp(tmpfs_slot_at(i)->path, path, TMPFS_PATH_MAX) == 0) {
            return tmpfs_slot_at(i);
        }
    }
    return NULL;
}

static tmpfs_slot_t *tmpfs_file_of_locked(tmpfs_slot_t *name)
{
    return name != NULL && name->is_link ? tmpfs_slot_at(name->link_target) : name;
}

static tmpfs_slot_t *tmpfs_find_locked(const char *path)
{
    return tmpfs_file_of_locked(tmpfs_find_name_locked(path));
}

static tmpfs_slot_t *tmpfs_reset_slot(uint32_t index)
{
    tmpfs_slot_t *slot = tmpfs_slot_at(index);
    memset(slot, 0, sizeof(*slot));
    slot->index = index;
    slot->hash_next = TMPFS_NO_SLOT;
    g_tmpfs_free_hint = index + 1u;
    return slot;
}

static tmpfs_slot_t *tmpfs_take_slot_locked(void)
{
    const uint32_t count = g_tmpfs_slot_count;
    for (uint32_t n = 0; n < count; ++n) {
        const uint32_t i = (g_tmpfs_free_hint + n) % count;
        if (!tmpfs_slot_at(i)->in_use) {
            return tmpfs_reset_slot(i);
        }
    }
    if (count >= TMPFS_MAX_FILES) {
        return NULL;
    }
    tmpfs_slot_t *chunk = (tmpfs_slot_t *)calloc(TMPFS_CHUNK_SLOTS, sizeof(*chunk));
    if (chunk == NULL) {
        return NULL;
    }
    g_tmpfs_chunks[count / TMPFS_CHUNK_SLOTS] = chunk;
    __atomic_store_n(&g_tmpfs_slot_count, count + TMPFS_CHUNK_SLOTS, __ATOMIC_RELEASE);
    return tmpfs_reset_slot(count);
}

#define TMPFS_ROOT_COUNT (sizeof(TMPFS_PREFIXES) / sizeof(TMPFS_PREFIXES[0]))
static vfs_times_t g_tmpfs_root_times[TMPFS_ROOT_COUNT];
static volatile uint8_t g_tmpfs_roots_ready;

static void tmpfs_roots_prepare(void)
{
    if (__atomic_load_n(&g_tmpfs_roots_ready, __ATOMIC_ACQUIRE) != 0u) {
        return;
    }
    vfs_times_t boot;
    vfs_boot_times(&boot);
    spinlock_lock(&g_tmpfs_lock);
    if (g_tmpfs_roots_ready == 0u) {
        for (uint32_t i = 0; i < TMPFS_ROOT_COUNT; ++i) {
            g_tmpfs_root_times[i] = boot;
        }
        __atomic_store_n(&g_tmpfs_roots_ready, 1u, __ATOMIC_RELEASE);
    }
    spinlock_unlock(&g_tmpfs_lock);
}

static int32_t tmpfs_root_index(const char *path, size_t len)
{
    for (uint32_t i = 0; i < TMPFS_ROOT_COUNT; ++i) {
        size_t plen = strlen(TMPFS_PREFIXES[i]);
        if (plen == len && strncmp(path, TMPFS_PREFIXES[i], plen) == 0) {
            return (int32_t)i;
        }
    }
    return -1;
}

static void tmpfs_stamp_new_locked(tmpfs_slot_t *slot, const vfs_timespec_t *now)
{
    slot->times.atime = *now;
    slot->times.mtime = *now;
    slot->times.ctime = *now;
    slot->times.btime = *now;
    slot->times.flags = VFS_TIMES_HAS_BTIME;
}

static void tmpfs_stamp_modified_locked(vfs_times_t *times,
                                        const vfs_timespec_t *now)
{
    times->mtime = *now;
    times->ctime = *now;
}

static void tmpfs_parent_changed_locked(const char *path,
                                        const vfs_timespec_t *now)
{
    const char *slash = strrchr(path, '/');
    if (slash == NULL || slash == path) {
        return;
    }
    size_t len = (size_t)(slash - path);
    int32_t root = tmpfs_root_index(path, len);
    if (root >= 0) {
        tmpfs_stamp_modified_locked(&g_tmpfs_root_times[root], now);
        return;
    }
    char parent[TMPFS_PATH_MAX];
    if (len >= sizeof(parent)) {
        return;
    }
    memcpy(parent, path, len);
    parent[len] = '\0';
    tmpfs_slot_t *dir = tmpfs_find_locked(parent);
    if (dir != NULL && dir->is_dir) {
        tmpfs_stamp_modified_locked(&dir->times, now);
    }
}

static bool tmpfs_vfs_find_file(const char *path, vfs_file_t *out_file)
{
    if (!tmpfs_path_ok(path)) {
        return false;
    }
    spinlock_lock(&g_tmpfs_lock);
    tmpfs_slot_t *slot = tmpfs_find_locked(path);
    spinlock_unlock(&g_tmpfs_lock);
    if (slot == NULL || slot->is_dir) {
        return false;
    }
    out_file->internal_id = (uint64_t)(uintptr_t)slot;
    out_file->size = slot->size;
    out_file->driver_data = slot;
    return true;
}

#define TMPFS_OPENED_TAG ((uintptr_t)1u)

static tmpfs_slot_t *tmpfs_slot_of(const vfs_file_t *file)
{
    return (tmpfs_slot_t *)((uintptr_t)file->driver_data & ~TMPFS_OPENED_TAG);
}

static bool tmpfs_is_dir_locked(const char *path);
static void tmpfs_free_slot_locked(tmpfs_slot_t *slot);

#define TMPFS_PAGE_BACKED_MIN (64u * 1024u)
#define TMPFS_CHUNK           (64u * 1024u)
#define TMPFS_FILE_MAX        0xFFFF0000u

static void tmpfs_storage_free_locked(tmpfs_slot_t *slot)
{
    if (slot->data != NULL) {
        free(slot->data);
        slot->data = NULL;
    }
    if (slot->chunks != NULL) {
        const uint32_t n = slot->capacity / TMPFS_CHUNK;
        for (uint32_t i = 0; i < n; ++i) {
            if (slot->chunks[i] != NULL) {
                free_contiguous_pages(slot->chunks[i], TMPFS_CHUNK / 4096u);
            }
        }
        free(slot->chunks);
        slot->chunks = NULL;
        slot->chunk_slots = 0u;
    }
    slot->capacity = 0u;
}

static bool tmpfs_ensure_capacity_locked(tmpfs_slot_t *slot, uint32_t required)
{
    if (required <= slot->capacity) {
        return true;
    }
    if (slot->chunks == NULL) {
        uint32_t new_capacity = slot->capacity == 0u ? 4096u : slot->capacity;
        while (new_capacity < required && new_capacity < TMPFS_PAGE_BACKED_MIN) {
            new_capacity *= 2u;
        }
        if (new_capacity < TMPFS_PAGE_BACKED_MIN) {
            uint8_t *resized = (uint8_t *)malloc(new_capacity);
            if (resized == NULL) {
                return false;
            }
            if (slot->data != NULL && slot->capacity != 0u) {
                memcpy(resized, slot->data, slot->capacity);
            }
            memset(resized + slot->capacity, 0, new_capacity - slot->capacity);
            free(slot->data);
            slot->data = resized;
            slot->capacity = new_capacity;
            return true;
        }
    }

    const uint64_t want_chunks = ((uint64_t)required + TMPFS_CHUNK - 1u) / TMPFS_CHUNK;
    if (want_chunks * TMPFS_CHUNK > TMPFS_FILE_MAX) {
        return false;
    }
    if (want_chunks > slot->chunk_slots) {
        uint32_t slots = slot->chunk_slots == 0u ? 16u : slot->chunk_slots;
        while (slots < want_chunks) {
            slots *= 2u;
        }
        uint8_t **table = (uint8_t **)malloc((uint64_t)slots * sizeof(uint8_t *));
        if (table == NULL) {
            return false;
        }
        memset(table, 0, (uint64_t)slots * sizeof(uint8_t *));
        if (slot->chunks != NULL) {
            memcpy(table, slot->chunks, (uint64_t)slot->chunk_slots * sizeof(uint8_t *));
            free(slot->chunks);
        }
        slot->chunks = table;
        slot->chunk_slots = slots;
    }
    uint32_t have = slot->data != NULL ? 0u : slot->capacity / TMPFS_CHUNK;
    while (have < want_chunks) {
        uint8_t *chunk = (uint8_t *)alloc_contiguous_pages(TMPFS_CHUNK / 4096u, 1u);
        if (chunk == NULL) {
            return false;
        }
        for (uint32_t at = 0u; at < TMPFS_CHUNK; at += 4096u) {
            cgroup_charge_frame((uint64_t)(uintptr_t)chunk + at, true);
        }
        memset(chunk, 0, TMPFS_CHUNK);
        if (have == 0u && slot->data != NULL) {

            memcpy(chunk, slot->data, slot->capacity);
            free(slot->data);
            slot->data = NULL;
        }
        slot->chunks[have++] = chunk;
        slot->capacity = have * TMPFS_CHUNK;
    }
    return true;
}

static void tmpfs_copy_out_locked(const tmpfs_slot_t *slot, uint32_t off, uint8_t *dst, uint32_t n)
{
    if (slot->data != NULL) {
        memcpy(dst, slot->data + off, n);
        return;
    }
    while (n != 0u) {
        const uint32_t in = off % TMPFS_CHUNK;
        const uint32_t take = TMPFS_CHUNK - in < n ? TMPFS_CHUNK - in : n;
        memcpy(dst, slot->chunks[off / TMPFS_CHUNK] + in, take);
        dst += take;
        off += take;
        n -= take;
    }
}

static void tmpfs_copy_in_locked(tmpfs_slot_t *slot, uint32_t off, const uint8_t *src, uint32_t n)
{
    if (slot->data != NULL) {
        if (src != NULL) {
            memcpy(slot->data + off, src, n);
        } else {
            memset(slot->data + off, 0, n);
        }
        return;
    }
    while (n != 0u) {
        const uint32_t in = off % TMPFS_CHUNK;
        const uint32_t take = TMPFS_CHUNK - in < n ? TMPFS_CHUNK - in : n;
        uint8_t *p = slot->chunks[off / TMPFS_CHUNK] + in;
        if (src != NULL) {
            memcpy(p, src, take);
            src += take;
        } else {
            memset(p, 0, take);
        }
        off += take;
        n -= take;
    }
}

uint64_t tmpfs_debug_bytes(uint32_t *files_out, uint64_t *shared_bytes_out)
{
    uint64_t bytes = 0, shared = 0;
    uint32_t files = 0;
    for (uint32_t i = 0; i < g_tmpfs_slot_count; ++i) {
        const tmpfs_slot_t *slot = tmpfs_slot_at(i);
        if (!slot->in_use || slot->is_dir || slot->is_link) continue;
        ++files;
        bytes += slot->capacity;
        if (slot->shm_handle > 0) shared += slot->shm_size;
    }
    if (files_out != NULL) *files_out = files;
    if (shared_bytes_out != NULL) *shared_bytes_out = shared;
    return bytes;
}

static bool tmpfs_vfs_read_at(vfs_file_t *file, uint64_t position,
                              uint8_t *buffer, uint32_t size)
{
    if (file == NULL || file->driver_data == NULL || buffer == NULL) {
        return false;
    }
    tmpfs_slot_t *slot = tmpfs_slot_of(file);
    spinlock_lock(&g_tmpfs_lock);
    if (position > slot->size || size > slot->size - position) {
        spinlock_unlock(&g_tmpfs_lock);
        return false;
    }
    const uint32_t offset = (uint32_t)position;
    bool ok = true;
    if (slot->shm_handle > 0) {
        ok = shared_memory_copy_out(slot->shm_handle, offset, buffer, size) == 0;
    } else {
        tmpfs_copy_out_locked(slot, offset, buffer, size);
    }

    bool stale_atime =
        ok && size != 0u &&
        (vfs_timespec_cmp(&slot->times.atime, &slot->times.mtime) <= 0 ||
         vfs_timespec_cmp(&slot->times.atime, &slot->times.ctime) <= 0);
    spinlock_unlock(&g_tmpfs_lock);
    if (stale_atime) {
        vfs_timespec_t now;
        vfs_time_now(&now);
        spinlock_lock(&g_tmpfs_lock);
        if (slot->in_use && vfs_timespec_cmp(&slot->times.atime, &now) < 0) {
            slot->times.atime = now;
        }
        spinlock_unlock(&g_tmpfs_lock);
    }
    return ok;
}

static void tmpfs_shm_zero_locked(tmpfs_slot_t *slot, uint32_t from, uint32_t to)
{
    static const uint8_t zeros[256];
    while (from < to) {
        uint32_t n = to - from < sizeof(zeros) ? to - from : (uint32_t)sizeof(zeros);
        (void)shared_memory_copy_in(slot->shm_handle, from, zeros, n);
        from += n;
    }
}

static bool tmpfs_unshare_locked(tmpfs_slot_t *slot)
{
    if (slot->shm_handle <= 0) {
        return true;
    }
    uint32_t keep = slot->size < slot->shm_size ? slot->size : slot->shm_size;
    if (!tmpfs_ensure_capacity_locked(slot, keep != 0u ? keep : 1u)) {
        return false;
    }
    for (uint32_t off = 0; off < keep;) {
        const uint32_t n = keep - off < TMPFS_CHUNK - off % TMPFS_CHUNK ?
                           keep - off : TMPFS_CHUNK - off % TMPFS_CHUNK;
        uint8_t *dst = slot->data != NULL ? slot->data + off
                                          : slot->chunks[off / TMPFS_CHUNK] + off % TMPFS_CHUNK;
        (void)shared_memory_copy_out(slot->shm_handle, off, dst, n);
        off += n;
    }
    (void)shared_memory_release(slot->shm_handle);
    slot->shm_handle = 0;
    slot->shm_size = 0u;
    return true;
}

static bool tmpfs_vfs_write_at(vfs_file_t *file, uint64_t position,
                               const uint8_t *buffer, uint32_t size)
{
    if (file == NULL || file->driver_data == NULL ||
        position > TMPFS_FILE_MAX || size > TMPFS_FILE_MAX - position) {
        return false;
    }
    const uint32_t offset = (uint32_t)position;
    const uint32_t end = offset + size;
    tmpfs_slot_t *slot = tmpfs_slot_of(file);
    vfs_timespec_t now;
    vfs_time_now(&now);
    spinlock_lock(&g_tmpfs_lock);
    if (slot->shm_handle > 0 && end > slot->shm_size &&
        !tmpfs_unshare_locked(slot)) {
        spinlock_unlock(&g_tmpfs_lock);
        return false;
    }
    if (slot->shm_handle > 0) {
        if (offset > slot->size) {
            tmpfs_shm_zero_locked(slot, slot->size, offset);
        }
        if (buffer != NULL && size != 0u) {
            (void)shared_memory_copy_in(slot->shm_handle, offset, buffer, size);
        }
    } else {
        if (!tmpfs_ensure_capacity_locked(slot, end)) {
            spinlock_unlock(&g_tmpfs_lock);
            return false;
        }

        if (offset > slot->size) {
            tmpfs_copy_in_locked(slot, slot->size, NULL, offset - slot->size);
        }
        if (buffer != NULL && size != 0u) {
            tmpfs_copy_in_locked(slot, offset, buffer, size);
        }
    }
    if (end > slot->size) {
        slot->size = end;
    }
    if (size != 0u) {
        tmpfs_stamp_modified_locked(&slot->times, &now);
    }
    file->size = slot->size;
    spinlock_unlock(&g_tmpfs_lock);
    return true;
}

static bool tmpfs_vfs_read_file(vfs_file_t *file, uint8_t *buffer)
{
    return tmpfs_vfs_read_at(file, 0, buffer, file != NULL ? (uint32_t)file->size : 0u);
}

static bool tmpfs_vfs_write_file(vfs_file_t *file, const uint8_t *buffer)
{
    return tmpfs_vfs_write_at(file, 0, buffer, file != NULL ? (uint32_t)file->size : 0u);
}

static bool tmpfs_vfs_truncate(vfs_file_t *file, uint64_t length)
{
    if (file == NULL || file->driver_data == NULL || length > TMPFS_FILE_MAX) {
        return false;
    }
    const uint32_t new_size = (uint32_t)length;
    tmpfs_slot_t *slot = tmpfs_slot_of(file);
    vfs_timespec_t now;
    vfs_time_now(&now);
    spinlock_lock(&g_tmpfs_lock);
    if (slot->shm_handle > 0 && new_size > slot->shm_size &&
        !tmpfs_unshare_locked(slot)) {
        spinlock_unlock(&g_tmpfs_lock);
        return false;
    }
    if (slot->shm_handle > 0) {
        if (new_size > slot->size) {
            tmpfs_shm_zero_locked(slot, slot->size, new_size);
        }
    } else {
        if (new_size > slot->capacity &&
            !tmpfs_ensure_capacity_locked(slot, new_size)) {
            spinlock_unlock(&g_tmpfs_lock);
            return false;
        }
        if (new_size > slot->size) {
            tmpfs_copy_in_locked(slot, slot->size, NULL, new_size - slot->size);
        }
    }
    slot->size = new_size;
    file->size = new_size;

    tmpfs_stamp_modified_locked(&slot->times, &now);
    spinlock_unlock(&g_tmpfs_lock);
    return true;
}

static bool tmpfs_slot_size_now(const vfs_file_t *file, uint64_t *size_out)
{
    if (file == NULL || file->driver_data == NULL) {
        return false;
    }
    const tmpfs_slot_t *slot = tmpfs_slot_of(file);
    spinlock_lock(&g_tmpfs_lock);
    const bool ok = slot->in_use != 0u && slot->is_dir == 0u;
    if (ok && size_out != NULL) {
        *size_out = slot->size;
    }
    spinlock_unlock(&g_tmpfs_lock);
    return ok;
}

static uint64_t tmpfs_vfs_get_file_size(vfs_file_t *file)
{
    uint64_t size = file != NULL ? file->size : 0u;
    (void)tmpfs_slot_size_now(file, &size);
    return size;
}

static bool tmpfs_vfs_creat(const char *path)
{
    if (!tmpfs_path_ok(path) || strlen(path) >= TMPFS_PATH_MAX) {
        return false;
    }
    vfs_timespec_t now;
    tmpfs_roots_prepare();
    vfs_time_now(&now);
    spinlock_lock(&g_tmpfs_lock);
    if (tmpfs_find_locked(path) != NULL) {
        spinlock_unlock(&g_tmpfs_lock);
        return true;
    }
    tmpfs_slot_t *slot = tmpfs_take_slot_locked();
    if (slot != NULL) {
        slot->in_use = 1;
        slot->mode = TMPFS_MODE_FILE;
        strncpy(slot->path, path, TMPFS_PATH_MAX - 1u);
        tmpfs_hash_insert_locked(slot);
        tmpfs_stamp_new_locked(slot, &now);
        tmpfs_parent_changed_locked(path, &now);
    }
    spinlock_unlock(&g_tmpfs_lock);
    return slot != NULL;
}

static int32_t tmpfs_vfs_creat_excl(const char *path, const uint8_t *data,
                                    uint32_t size)
{
    if (!tmpfs_path_ok(path) || strlen(path) >= TMPFS_PATH_MAX) {
        return -22;
    }
    vfs_timespec_t now;
    tmpfs_roots_prepare();
    vfs_time_now(&now);
    spinlock_lock(&g_tmpfs_lock);
    if (tmpfs_find_locked(path) != NULL || tmpfs_is_dir_locked(path)) {
        spinlock_unlock(&g_tmpfs_lock);
        return -17;
    }
    tmpfs_slot_t *slot = tmpfs_take_slot_locked();
    if (slot == NULL) {
        spinlock_unlock(&g_tmpfs_lock);
        return -28;
    }
    slot->in_use = 1;
    slot->mode = TMPFS_MODE_FILE;
    if (data == NULL && size != 0u) {
        slot->mode = size;
    } else if (size != 0u) {
        if (!tmpfs_ensure_capacity_locked(slot, size)) {
            tmpfs_free_slot_locked(slot);
            spinlock_unlock(&g_tmpfs_lock);
            return -28;
        }
        tmpfs_copy_in_locked(slot, 0u, data, size);
        slot->size = size;
    }
    strncpy(slot->path, path, TMPFS_PATH_MAX - 1u);
    tmpfs_hash_insert_locked(slot);
    tmpfs_stamp_new_locked(slot, &now);
    tmpfs_parent_changed_locked(path, &now);
    spinlock_unlock(&g_tmpfs_lock);
    return 0;
}

static bool tmpfs_vfs_mkdir(const char *path)
{

    if (!tmpfs_path_ok(path) || strlen(path) >= TMPFS_PATH_MAX) {
        return false;
    }
    vfs_timespec_t now;
    tmpfs_roots_prepare();
    vfs_time_now(&now);
    spinlock_lock(&g_tmpfs_lock);
    if (tmpfs_find_locked(path) == NULL) {
        tmpfs_slot_t *slot = tmpfs_take_slot_locked();
        if (slot != NULL) {
            slot->in_use = 1;
            slot->is_dir = 1;
            slot->mode = TMPFS_MODE_DIR;
            strncpy(slot->path, path, TMPFS_PATH_MAX - 1u);
            tmpfs_hash_insert_locked(slot);
            tmpfs_stamp_new_locked(slot, &now);
        }
        tmpfs_parent_changed_locked(path, &now);
    }
    spinlock_unlock(&g_tmpfs_lock);
    return true;
}

static void tmpfs_materialize_dir_locked(tmpfs_slot_t *slot, const char *path,
                                         const vfs_timespec_t *now)
{
    slot->in_use = 1;
    slot->is_dir = 1;
    slot->mode = TMPFS_MODE_DIR;
    strncpy(slot->path, path, TMPFS_PATH_MAX - 1u);
    tmpfs_hash_insert_locked(slot);
    tmpfs_stamp_new_locked(slot, now);
}

static tmpfs_slot_t *tmpfs_slot_to_change_locked(const char *path, vfs_file_t *file,
                                                 const vfs_timespec_t *now)
{
    if (file != NULL) {
        tmpfs_slot_t *open = tmpfs_slot_of(file);
        return open != NULL && open->in_use != 0u ? open : NULL;
    }
    tmpfs_slot_t *slot = tmpfs_find_locked(path);
    if (slot == NULL && tmpfs_root_index(path, strlen(path)) < 0 &&
        tmpfs_is_dir_locked(path) && (slot = tmpfs_take_slot_locked()) != NULL) {
        tmpfs_materialize_dir_locked(slot, path, now);
    }
    return slot;
}

static bool tmpfs_vfs_set_owner(const char *path, vfs_file_t *file,
                                uint32_t uid, uint32_t gid)
{
    if (file == NULL && !tmpfs_path_ok(path)) {
        return false;
    }
    vfs_timespec_t now;
    vfs_time_now(&now);
    spinlock_lock(&g_tmpfs_lock);
    tmpfs_slot_t *slot = tmpfs_slot_to_change_locked(path, file, &now);
    if (slot != NULL) {
        slot->uid = uid;
        slot->gid = gid;
        slot->times.ctime = now;
    }
    spinlock_unlock(&g_tmpfs_lock);
    return slot != NULL;
}

static bool tmpfs_vfs_get_owner(const char *path, vfs_file_t *file,
                                uint32_t *uid_out, uint32_t *gid_out)
{
    if (file == NULL && !tmpfs_path_ok(path) &&
        tmpfs_root_index(path, strlen(path)) < 0) {
        return false;
    }
    spinlock_lock(&g_tmpfs_lock);
    const tmpfs_slot_t *slot = file != NULL ? tmpfs_slot_of(file)
                                            : tmpfs_find_locked(path);
    const bool known = slot != NULL ? slot->in_use != 0u
                                    : file == NULL && tmpfs_is_dir_locked(path);
    if (known) {
        *uid_out = slot != NULL ? slot->uid : 0u;
        *gid_out = slot != NULL ? slot->gid : 0u;
    }
    spinlock_unlock(&g_tmpfs_lock);
    return known;
}

static bool tmpfs_vfs_set_mode(const char *path, vfs_file_t *file, uint32_t mode)
{
    if (file == NULL && !tmpfs_path_ok(path)) {
        return false;
    }
    vfs_timespec_t now;
    vfs_time_now(&now);
    spinlock_lock(&g_tmpfs_lock);
    tmpfs_slot_t *slot = tmpfs_slot_to_change_locked(path, file, &now);
    if (slot != NULL) {
        slot->mode = (slot->mode & VFS_TYPE_MASK) | (mode & 07777u);
        slot->times.ctime = now;
    }
    spinlock_unlock(&g_tmpfs_lock);
    return slot != NULL;
}

static bool tmpfs_root_is_shared(const char *root)
{
    return strcmp(root, "/tmp") == 0 || strcmp(root, "/dev/shm") == 0;
}

static int32_t tmpfs_vfs_get_mode(const char *path, vfs_file_t *file)
{
    if (file != NULL) {
        tmpfs_slot_t *slot = tmpfs_slot_of(file);
        if (slot == NULL) {
            return -1;
        }
        spinlock_lock(&g_tmpfs_lock);
        int32_t mode = slot->in_use != 0u ? (int32_t)slot->mode : -1;
        spinlock_unlock(&g_tmpfs_lock);
        return mode;
    }
    const int32_t root = tmpfs_root_index(path, strlen(path));
    if (root >= 0) {
        return tmpfs_root_is_shared(TMPFS_PREFIXES[root]) ? 01777 : 0755;
    }
    if (!tmpfs_path_ok(path)) {
        return -1;
    }
    spinlock_lock(&g_tmpfs_lock);
    tmpfs_slot_t *slot = tmpfs_find_locked(path);
    int32_t mode;
    if (slot != NULL) {
        mode = (int32_t)slot->mode;
    } else if (tmpfs_is_dir_locked(path)) {

        mode = 0x1EDu;
    } else {
        mode = -1;
    }
    spinlock_unlock(&g_tmpfs_lock);
    return mode;
}

#define TMPFS_DIR_HANDLE_MAX ((uint32_t)FILE_MAX_DIR_HANDLE_CONFIG)
static uint8_t g_tmpfs_dir_in_use[TMPFS_DIR_HANDLE_MAX];
static uint32_t g_tmpfs_dir_cursor[TMPFS_DIR_HANDLE_MAX];
static char g_tmpfs_dir_path[TMPFS_DIR_HANDLE_MAX][TMPFS_PATH_MAX];

static bool tmpfs_is_dir_locked(const char *path)
{
    size_t len = strlen(path);
    while (len > 1u && path[len - 1u] == '/') {
        --len;
    }
    for (uint32_t i = 0; i < sizeof(TMPFS_PREFIXES) / sizeof(TMPFS_PREFIXES[0]); ++i) {
        size_t plen = strlen(TMPFS_PREFIXES[i]);
        if (plen == len && strncmp(path, TMPFS_PREFIXES[i], plen) == 0) {
            return true;
        }
    }
    for (uint32_t i = 0; i < g_tmpfs_slot_count; ++i) {
        if (!tmpfs_slot_at(i)->in_use) {
            continue;
        }
        const char *p = tmpfs_slot_at(i)->path;
        if (strncmp(p, path, len) != 0) {
            continue;
        }
        if (p[len] == '\0') {
            return tmpfs_slot_at(i)->is_dir != 0u;
        }
        if (p[len] == '/') {
            return true;
        }
    }
    return false;
}

static int32_t tmpfs_vfs_opendir(const char *path)
{
    if (!tmpfs_path_ok(path) || strlen(path) >= TMPFS_PATH_MAX) {
        return -1;
    }
    spinlock_lock(&g_tmpfs_lock);
    if (!tmpfs_is_dir_locked(path)) {
        spinlock_unlock(&g_tmpfs_lock);
        return -1;
    }
    for (uint32_t i = 0; i < TMPFS_DIR_HANDLE_MAX; ++i) {
        if (!g_tmpfs_dir_in_use[i]) {
            g_tmpfs_dir_in_use[i] = 1;
            g_tmpfs_dir_cursor[i] = 0;
            strncpy(g_tmpfs_dir_path[i], path, TMPFS_PATH_MAX - 1u);
            g_tmpfs_dir_path[i][TMPFS_PATH_MAX - 1u] = '\0';

            size_t l = strlen(g_tmpfs_dir_path[i]);
            if (l > 1u && g_tmpfs_dir_path[i][l - 1u] == '/') {
                g_tmpfs_dir_path[i][l - 1u] = '\0';
            }
            spinlock_unlock(&g_tmpfs_lock);
            return (int32_t)i;
        }
    }

    spinlock_unlock(&g_tmpfs_lock);
    return -1;
}

static int32_t tmpfs_vfs_readdir(int32_t handle, vfs_dirent_t *out_entry)
{
    if (handle < 0 || (uint32_t)handle >= TMPFS_DIR_HANDLE_MAX || out_entry == NULL) {
        return -1;
    }
    spinlock_lock(&g_tmpfs_lock);
    if (!g_tmpfs_dir_in_use[handle]) {
        spinlock_unlock(&g_tmpfs_lock);
        return -1;
    }
    const char *dir = g_tmpfs_dir_path[handle];
    size_t dirlen = strlen(dir);
    uint32_t cursor = g_tmpfs_dir_cursor[handle];
    for (; cursor < g_tmpfs_slot_count; ++cursor) {
        if (!tmpfs_slot_at(cursor)->in_use) {
            continue;
        }
        const char *p = tmpfs_slot_at(cursor)->path;

        if (strncmp(p, dir, dirlen) != 0 || p[dirlen] != '/') {
            continue;
        }
        const char *base_name = p + dirlen + 1u;
        if (base_name[0] == '\0' || strchr(base_name, '/') != NULL) {
            continue;
        }
        strncpy(out_entry->name, base_name, sizeof(out_entry->name) - 1u);
        out_entry->name[sizeof(out_entry->name) - 1u] = '\0';
        out_entry->size = tmpfs_file_of_locked(tmpfs_slot_at(cursor))->size;
        const tmpfs_slot_t *entry = tmpfs_file_of_locked(tmpfs_slot_at(cursor));
        out_entry->is_directory = entry->is_dir != 0u;
        out_entry->type = entry->is_symlink != 0u ? VFS_TYPE_LINK : entry->mode & VFS_TYPE_MASK;
        out_entry->id = entry->is_dir == 0u && entry->is_symlink == 0u
                            ? (uint64_t)(uintptr_t)entry : 0u;
        g_tmpfs_dir_cursor[handle] = cursor + 1u;
        spinlock_unlock(&g_tmpfs_lock);
        return 1;
    }
    g_tmpfs_dir_cursor[handle] = cursor;
    spinlock_unlock(&g_tmpfs_lock);
    return 0;
}

static int32_t tmpfs_vfs_closedir(int32_t handle)
{
    if (handle < 0 || (uint32_t)handle >= TMPFS_DIR_HANDLE_MAX) {
        return -1;
    }
    spinlock_lock(&g_tmpfs_lock);
    g_tmpfs_dir_in_use[handle] = 0;
    spinlock_unlock(&g_tmpfs_lock);
    return 0;
}

static void tmpfs_free_slot_locked(tmpfs_slot_t *slot)
{
    tmpfs_hash_remove_locked(slot);
    tmpfs_storage_free_locked(slot);
    if (slot->shm_handle > 0) {
        (void)shared_memory_release(slot->shm_handle);
    }
    memset(slot, 0, sizeof(*slot));
}

static bool tmpfs_vfs_open_file(vfs_file_t *file, uint64_t flags)
{
    (void)flags;
    if (file == NULL || file->driver_data == NULL) {
        return true;
    }
    tmpfs_slot_t *slot = tmpfs_slot_of(file);
    spinlock_lock(&g_tmpfs_lock);
    if (slot->in_use && ((uintptr_t)file->driver_data & TMPFS_OPENED_TAG) == 0u) {
        ++slot->open_count;
        file->driver_data = (void *)((uintptr_t)slot | TMPFS_OPENED_TAG);
    }
    spinlock_unlock(&g_tmpfs_lock);
    return true;
}

static void tmpfs_trim_locked(tmpfs_slot_t *slot)
{
    if (slot->shm_handle > 0 || slot->chunks == NULL) {
        return;
    }
    uint32_t keep = (uint32_t)(((uint64_t)slot->size + TMPFS_CHUNK - 1u) / TMPFS_CHUNK);
    if (keep == 0u) {
        keep = 1u;
    }
    uint32_t have = slot->capacity / TMPFS_CHUNK;
    while (have > keep) {
        --have;
        free_contiguous_pages(slot->chunks[have], TMPFS_CHUNK / 4096u);
        slot->chunks[have] = NULL;
    }
    slot->capacity = have * TMPFS_CHUNK;
}

static bool tmpfs_vfs_close_file(vfs_file_t *file)
{
    if (file == NULL || file->driver_data == NULL) {
        return true;
    }
    if (((uintptr_t)file->driver_data & TMPFS_OPENED_TAG) == 0u) {
        return true;
    }
    tmpfs_slot_t *slot = tmpfs_slot_of(file);
    file->driver_data = slot;
    spinlock_lock(&g_tmpfs_lock);
    if (slot->in_use && slot->open_count > 0u) {
        --slot->open_count;
        if (slot->open_count == 0u && slot->unlinked && slot->extra_links == 0u) {
            tmpfs_free_slot_locked(slot);
        } else if (slot->open_count == 0u) {
            tmpfs_trim_locked(slot);
        }
    }
    spinlock_unlock(&g_tmpfs_lock);
    return true;
}

bool tmpfs_file_size_now(const vfs_file_t *file, uint64_t *size_out)
{

    if (file == NULL || file->fs_driver == NULL ||
        file->fs_driver->share_map != tmpfs_share_mapping) {
        return false;
    }
    return tmpfs_slot_size_now(file, size_out);
}

int32_t tmpfs_share_mapping(vfs_file_t *file, uint64_t length)
{

    if (file == NULL || file->fs_driver == NULL ||
        file->fs_driver->share_map != tmpfs_share_mapping ||
        file->driver_data == NULL) {
        return -1;
    }
    tmpfs_slot_t *slot = tmpfs_slot_of(file);
    spinlock_lock(&g_tmpfs_lock);
    if (!slot->in_use || slot->is_dir || slot->is_symlink) {
        spinlock_unlock(&g_tmpfs_lock);
        return -1;
    }
    if (slot->shm_handle > 0) {
        int32_t existing = length <= (uint64_t)slot->shm_size ? slot->shm_handle : -1;
        spinlock_unlock(&g_tmpfs_lock);
        return existing;
    }
    uint64_t want = slot->size > length ? (uint64_t)slot->size : length;
    spinlock_unlock(&g_tmpfs_lock);
    if (want == 0u || want > 64ull * 1024ull * 1024ull) {
        return -1;
    }

    int32_t handle = shared_memory_create((uint32_t)want);
    if (handle <= 0) {
        return -1;
    }
    (void)shared_memory_set_public(handle);

    spinlock_lock(&g_tmpfs_lock);
    if (!slot->in_use || slot->shm_handle > 0 ||
        (uint64_t)slot->size > want) {
        int32_t existing = (slot->in_use && slot->shm_handle > 0 &&
                            length <= (uint64_t)slot->shm_size) ? slot->shm_handle : -1;
        spinlock_unlock(&g_tmpfs_lock);
        (void)shared_memory_release(handle);
        return existing;
    }
    for (uint32_t off = 0; off < slot->size;) {
        const uint32_t n = slot->size - off < TMPFS_CHUNK - off % TMPFS_CHUNK ?
                           slot->size - off : TMPFS_CHUNK - off % TMPFS_CHUNK;
        const uint8_t *src = slot->data != NULL ? slot->data + off
                                                : slot->chunks[off / TMPFS_CHUNK] + off % TMPFS_CHUNK;
        (void)shared_memory_copy_in(handle, off, src, n);
        off += n;
    }
    tmpfs_storage_free_locked(slot);
    slot->shm_handle = handle;
    slot->shm_size = (uint32_t)want;
    spinlock_unlock(&g_tmpfs_lock);
    return handle;
}

static void tmpfs_drop_name_locked(tmpfs_slot_t *slot, const vfs_timespec_t *now)
{
    if (slot->is_link) {
        tmpfs_slot_t *file = tmpfs_file_of_locked(slot);
        tmpfs_free_slot_locked(slot);
        --file->extra_links;
        file->times.ctime = *now;
        if (file->unlinked && file->open_count == 0u && file->extra_links == 0u) {
            tmpfs_free_slot_locked(file);
        }
        return;
    }
    if (slot->open_count > 0u || slot->extra_links > 0u) {
        slot->times.ctime = *now;
        slot->unlinked = 1u;
        tmpfs_hash_remove_locked(slot);
        slot->path[0] = '\0';
        return;
    }
    tmpfs_free_slot_locked(slot);
}

static int32_t tmpfs_vfs_link(const char *old_path, const char *new_path)
{
    if (!tmpfs_path_ok(old_path) || !tmpfs_path_ok(new_path)) {
        return VFS_LINK_NOT_SUPPORTED;
    }
    if (strlen(new_path) >= TMPFS_PATH_MAX) {
        return -36;
    }
    vfs_timespec_t now;
    tmpfs_roots_prepare();
    vfs_time_now(&now);
    spinlock_lock(&g_tmpfs_lock);
    tmpfs_slot_t *file = tmpfs_find_locked(old_path);
    int32_t rc = 0;
    if (file == NULL) {
        rc = tmpfs_is_dir_locked(old_path) ? -1 : VFS_LINK_NOT_SUPPORTED;
    } else if (file->is_dir) {
        rc = -1;
    } else if (tmpfs_find_name_locked(new_path) != NULL || tmpfs_is_dir_locked(new_path)) {
        rc = -17;
    }
    tmpfs_slot_t *name = rc == 0 ? tmpfs_take_slot_locked() : NULL;
    if (rc == 0 && name == NULL) {
        rc = -28;
    }
    if (rc == 0) {
        name->in_use = 1u;
        name->is_link = 1u;
        name->link_target = file->index;
        strncpy(name->path, new_path, TMPFS_PATH_MAX - 1u);
        tmpfs_hash_insert_locked(name);
        ++file->extra_links;
        file->times.ctime = now;
        tmpfs_parent_changed_locked(new_path, &now);
    }
    spinlock_unlock(&g_tmpfs_lock);
    return rc;
}

static uint32_t tmpfs_vfs_get_links(const char *path, vfs_file_t *file)
{
    spinlock_lock(&g_tmpfs_lock);
    const tmpfs_slot_t *slot = file != NULL ? tmpfs_slot_of(file) : tmpfs_find_locked(path);
    uint32_t links = 0u;
    if (slot != NULL && slot->in_use && !slot->is_dir) {
        links = slot->extra_links + (slot->unlinked ? 0u : 1u);
    }
    spinlock_unlock(&g_tmpfs_lock);
    return links;
}

static bool tmpfs_has_children_locked(const char *path, size_t len);

static bool tmpfs_vfs_unlink(const char *path)
{
    if (!tmpfs_path_ok(path)) {
        return false;
    }
    vfs_timespec_t now;
    tmpfs_roots_prepare();
    vfs_time_now(&now);
    spinlock_lock(&g_tmpfs_lock);
    tmpfs_slot_t *slot = tmpfs_find_name_locked(path);
    if (slot == NULL ||
        (slot->is_dir != 0u && tmpfs_has_children_locked(path, strlen(path)))) {
        spinlock_unlock(&g_tmpfs_lock);
        return false;
    }
    tmpfs_parent_changed_locked(path, &now);
    tmpfs_drop_name_locked(slot, &now);
    spinlock_unlock(&g_tmpfs_lock);
    return true;
}

static bool tmpfs_vfs_symlink(const char *target, const char *linkpath)
{
    if (target == NULL || linkpath == NULL ||
        !tmpfs_path_ok(linkpath) || strlen(linkpath) >= TMPFS_PATH_MAX) {
        return false;
    }
    size_t target_len = strlen(target);
    if (target_len == 0u || target_len >= TMPFS_PATH_MAX) {
        return false;
    }
    vfs_timespec_t now;
    tmpfs_roots_prepare();
    vfs_time_now(&now);
    spinlock_lock(&g_tmpfs_lock);
    if (tmpfs_find_locked(linkpath) != NULL) {
        spinlock_unlock(&g_tmpfs_lock);
        return false;
    }
    tmpfs_slot_t *slot = tmpfs_take_slot_locked();
    if (slot == NULL || !tmpfs_ensure_capacity_locked(slot, (uint32_t)target_len)) {
        spinlock_unlock(&g_tmpfs_lock);
        return false;
    }
    slot->in_use = 1;
    slot->is_symlink = 1;
    slot->mode = 0777u;
    strncpy(slot->path, linkpath, TMPFS_PATH_MAX - 1u);
    tmpfs_copy_in_locked(slot, 0u, (const uint8_t *)target, (uint32_t)target_len);
    slot->size = (uint32_t)target_len;
    tmpfs_hash_insert_locked(slot);
    tmpfs_stamp_new_locked(slot, &now);
    tmpfs_parent_changed_locked(linkpath, &now);
    spinlock_unlock(&g_tmpfs_lock);
    return true;
}

static int32_t tmpfs_vfs_readlink(const char *path, char *buf, uint32_t size)
{
    if (path == NULL || buf == NULL || size == 0u || !tmpfs_path_ok(path)) {
        return -1;
    }
    spinlock_lock(&g_tmpfs_lock);
    tmpfs_slot_t *slot = tmpfs_find_locked(path);
    if (slot == NULL || !slot->is_symlink) {
        spinlock_unlock(&g_tmpfs_lock);
        return -1;
    }
    uint32_t n = slot->size < size ? slot->size : size;
    tmpfs_copy_out_locked(slot, 0u, (uint8_t *)buf, n);
    spinlock_unlock(&g_tmpfs_lock);
    return (int32_t)n;
}

static bool tmpfs_vfs_get_times(const char *path, vfs_file_t *file,
                                vfs_times_t *out)
{
    if (file != NULL) {
        tmpfs_slot_t *slot = tmpfs_slot_of(file);
        if (slot == NULL) {
            return false;
        }
        spinlock_lock(&g_tmpfs_lock);
        bool ok = slot->in_use != 0u;
        if (ok) {
            *out = slot->times;
        }
        spinlock_unlock(&g_tmpfs_lock);
        return ok;
    }
    if (!tmpfs_path_ok(path)) {
        return false;
    }
    tmpfs_roots_prepare();
    spinlock_lock(&g_tmpfs_lock);
    tmpfs_slot_t *slot = tmpfs_find_locked(path);
    int32_t root = slot == NULL ? tmpfs_root_index(path, strlen(path)) : -1;
    bool ok = true;
    if (slot != NULL) {
        *out = slot->times;
    } else if (root >= 0) {
        *out = g_tmpfs_root_times[root];
    } else {
        ok = false;
    }
    spinlock_unlock(&g_tmpfs_lock);
    return ok;
}

static void tmpfs_apply_times_locked(vfs_times_t *times,
                                     const vfs_timespec_t *atime,
                                     const vfs_timespec_t *mtime,
                                     const vfs_timespec_t *now)
{
    if (atime != NULL) {
        times->atime = *atime;
    }
    if (mtime != NULL) {
        times->mtime = *mtime;
    }
    times->ctime = *now;
}

static bool tmpfs_vfs_set_times(const char *path, vfs_file_t *file,
                                const vfs_timespec_t *atime,
                                const vfs_timespec_t *mtime)
{
    vfs_timespec_t now;
    vfs_time_now(&now);
    if (file != NULL) {
        tmpfs_slot_t *slot = tmpfs_slot_of(file);
        if (slot == NULL) {
            return false;
        }
        spinlock_lock(&g_tmpfs_lock);
        bool ok = slot->in_use != 0u;
        if (ok) {
            tmpfs_apply_times_locked(&slot->times, atime, mtime, &now);
        }
        spinlock_unlock(&g_tmpfs_lock);
        return ok;
    }
    if (!tmpfs_path_ok(path) || strlen(path) >= TMPFS_PATH_MAX) {
        return false;
    }
    tmpfs_roots_prepare();
    spinlock_lock(&g_tmpfs_lock);
    tmpfs_slot_t *slot = tmpfs_find_locked(path);
    if (slot == NULL) {
        int32_t root = tmpfs_root_index(path, strlen(path));
        if (root >= 0) {
            tmpfs_apply_times_locked(&g_tmpfs_root_times[root], atime, mtime, &now);
            spinlock_unlock(&g_tmpfs_lock);
            return true;
        }

        if (!tmpfs_is_dir_locked(path) ||
            (slot = tmpfs_take_slot_locked()) == NULL) {
            spinlock_unlock(&g_tmpfs_lock);
            return false;
        }
        tmpfs_materialize_dir_locked(slot, path, &now);
    }
    tmpfs_apply_times_locked(&slot->times, atime, mtime, &now);
    spinlock_unlock(&g_tmpfs_lock);
    return true;
}

static void tmpfs_vfs_list_root(void)
{
}

static void tmpfs_vfs_set_case_sensitive(bool enabled)
{
    (void)enabled;
}

static bool tmpfs_vfs_get_case_sensitive(void)
{
    return true;
}

static bool tmpfs_has_children_locked(const char *path, size_t len)
{
    for (uint32_t i = 0; i < g_tmpfs_slot_count; ++i) {
        const tmpfs_slot_t *s = tmpfs_slot_at(i);
        if (s->in_use && s->hashed && strncmp(s->path, path, len) == 0 &&
            s->path[len] == '/') {
            return true;
        }
    }
    return false;
}

static int32_t tmpfs_vfs_rename(const char *old_path, const char *new_path)
{
    if (!tmpfs_path_ok(old_path) || !tmpfs_path_ok(new_path)) {
        return VFS_RENAME_NOT_MINE;
    }
    size_t old_len = strlen(old_path);
    size_t new_len = strlen(new_path);
    if (old_len >= TMPFS_PATH_MAX || new_len >= TMPFS_PATH_MAX) {
        return -36;
    }
    if (tmpfs_root_index(old_path, old_len) >= 0 ||
        tmpfs_root_index(new_path, new_len) >= 0) {
        return -16;
    }
    vfs_timespec_t now;
    tmpfs_roots_prepare();
    vfs_time_now(&now);
    spinlock_lock(&g_tmpfs_lock);

    tmpfs_slot_t *src = tmpfs_find_name_locked(old_path);

    bool src_dir = src != NULL ? src->is_dir != 0u : tmpfs_is_dir_locked(old_path);
    if (src == NULL && !src_dir) {
        spinlock_unlock(&g_tmpfs_lock);
        return -2;
    }
    if (src_dir && strncmp(new_path, old_path, old_len) == 0 &&
        new_path[old_len] == '/') {
        spinlock_unlock(&g_tmpfs_lock);
        return -22;
    }

    tmpfs_slot_t *dst = tmpfs_find_name_locked(new_path);
    if (src != NULL && dst != NULL &&
        tmpfs_file_of_locked(src) == tmpfs_file_of_locked(dst)) {
        spinlock_unlock(&g_tmpfs_lock);
        return 0;
    }
    bool dst_dir = dst != NULL ? dst->is_dir != 0u : tmpfs_is_dir_locked(new_path);
    if (dst != NULL || dst_dir) {
        if (src_dir && !dst_dir) {
            spinlock_unlock(&g_tmpfs_lock);
            return -20;
        }
        if (!src_dir && dst_dir) {
            spinlock_unlock(&g_tmpfs_lock);
            return -21;
        }
        if (dst_dir && tmpfs_has_children_locked(new_path, new_len)) {
            spinlock_unlock(&g_tmpfs_lock);
            return -39;
        }
    }

    if (src_dir) {
        for (uint32_t i = 0; i < g_tmpfs_slot_count; ++i) {
            const tmpfs_slot_t *s = tmpfs_slot_at(i);
            if (s->in_use && s->hashed &&
                strncmp(s->path, old_path, old_len) == 0 &&
                s->path[old_len] == '/' &&
                new_len + strlen(s->path + old_len) >= TMPFS_PATH_MAX) {
                spinlock_unlock(&g_tmpfs_lock);
                return -36;
            }
        }
    }

    if (dst != NULL) {
        tmpfs_drop_name_locked(dst, &now);
    }
    if (src != NULL) {
        tmpfs_hash_remove_locked(src);
        memset(src->path, 0, sizeof(src->path));
        memcpy(src->path, new_path, new_len);
        tmpfs_hash_insert_locked(src);
        tmpfs_file_of_locked(src)->times.ctime = now;
    }
    if (src_dir) {
        for (uint32_t i = 0; i < g_tmpfs_slot_count; ++i) {
            tmpfs_slot_t *s = tmpfs_slot_at(i);
            if (!s->in_use || !s->hashed || s == src ||
                strncmp(s->path, old_path, old_len) != 0 ||
                s->path[old_len] != '/') {
                continue;
            }
            char renamed[TMPFS_PATH_MAX];
            size_t tail = strlen(s->path + old_len);
            memcpy(renamed, new_path, new_len);
            memcpy(renamed + new_len, s->path + old_len, tail + 1u);
            tmpfs_hash_remove_locked(s);
            memset(s->path, 0, sizeof(s->path));
            memcpy(s->path, renamed, new_len + tail);
            tmpfs_hash_insert_locked(s);
        }
    }
    tmpfs_parent_changed_locked(old_path, &now);
    tmpfs_parent_changed_locked(new_path, &now);
    spinlock_unlock(&g_tmpfs_lock);
    return 0;
}

static bool tmpfs_vfs_get_space(const char *path, vfs_file_t *file,
                                uint64_t *total_bytes, uint64_t *free_bytes)
{
    (void)path;
    (void)file;
    *total_bytes = get_total_memory_pages() * 4096u;
    *free_bytes = memory_free_pages() * 4096u;
    return true;
}

static const vfs_driver_t g_tmpfs_vfs_driver = {
    .fs_type = "tmpfs",
    .max_file_size = TMPFS_FILE_MAX,
    .media_kind = VFS_MEDIA_KIND_PSEUDO,
    .prefix = NULL,
    .find_file = tmpfs_vfs_find_file,
    .read_file = tmpfs_vfs_read_file,
    .write_file = tmpfs_vfs_write_file,
    .read_at = tmpfs_vfs_read_at,
    .write_at = tmpfs_vfs_write_at,
    .truncate = tmpfs_vfs_truncate,
    .get_file_size = tmpfs_vfs_get_file_size,
    .creat = tmpfs_vfs_creat,
    .mkdir = tmpfs_vfs_mkdir,
    .opendir = tmpfs_vfs_opendir,
    .readdir = tmpfs_vfs_readdir,
    .closedir = tmpfs_vfs_closedir,
    .open_file = tmpfs_vfs_open_file,
    .close_file = tmpfs_vfs_close_file,
    .unlink = tmpfs_vfs_unlink,
    .list_root = tmpfs_vfs_list_root,
    .set_case_sensitive = tmpfs_vfs_set_case_sensitive,
    .get_case_sensitive = tmpfs_vfs_get_case_sensitive,
    .get_space = tmpfs_vfs_get_space,
    .symlink = tmpfs_vfs_symlink,
    .readlink = tmpfs_vfs_readlink,
    .set_mode = tmpfs_vfs_set_mode,
    .get_mode = tmpfs_vfs_get_mode,
    .get_owner = tmpfs_vfs_get_owner,
    .set_owner = tmpfs_vfs_set_owner,
    .share_map = tmpfs_share_mapping,
    .creat_excl = tmpfs_vfs_creat_excl,
    .get_times = tmpfs_vfs_get_times,
    .set_times = tmpfs_vfs_set_times,
    .rename = tmpfs_vfs_rename,
    .link = tmpfs_vfs_link,
    .get_links = tmpfs_vfs_get_links,
};

void tmpfs_init(void)
{
    spinlock_init(&g_tmpfs_lock);
    memset(g_tmpfs_dir_in_use, 0, sizeof(g_tmpfs_dir_in_use));
    memset(g_tmpfs_dir_cursor, 0, sizeof(g_tmpfs_dir_cursor));
    memset(g_tmpfs_dir_path, 0, sizeof(g_tmpfs_dir_path));

}

const vfs_driver_t *tmpfs_vfs_get_driver(void)
{
    return &g_tmpfs_vfs_driver;
}
