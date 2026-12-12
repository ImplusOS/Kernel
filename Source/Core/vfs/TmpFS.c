#include "TmpFS.h"

#include <stdlib.h>
#include <string.h>

#include "Core/sync/Spinlock.h"
#include "Core/memory/SharedMemory.h"
#include "Core/vfs/VFS.h"
#include "kernel/config.h"
#include "MemoryManagement/Memory_Main.h"

/* One table serves all four mounts below, so it has to hold everything at
 * once: Xorg's sockets and compiled keymaps, the fontconfig cache, the login
 * session files, and a whole browser profile. A Chromium boot already reaches
 * at least 224 slots, so 256 left no room for a second profile or a larger
 * cache; once full, file creation fails and the syscall layer reports EIO.
 * (The "Something went wrong when opening your profile" dialog is NOT this:
 * it still appears on boots that peak below 256.)
 *
 * 4096 did not last a session either: a Firefox profile with its HTTP cache,
 * a Chromium profile and a Wine prefix (C:\windows\system32 alone is ~750
 * DLLs) filled it, after which wineboot failed half-way through system32
 * and Xorg could no longer create /tmp/.tXn-lock -- no X program could start
 * until reboot. A slot is ~300 bytes with file data allocated separately, so
 * 16384 cost about 5 MB; lookups go through the path hash below instead of
 * scanning the table. */
#define TMPFS_MAX_FILES 16384u
/* Chains of slot indices keyed by path (tmpfs_find_locked). */
#define TMPFS_HASH_BUCKETS 4096u
#define TMPFS_NO_SLOT 0xFFFFFFFFu
#define TMPFS_PATH_MAX  256u
#define TMPFS_PREFIX    "/dev/shm"

/* TmpFS backs several mount points with one flat, path-keyed namespace:
 *   /dev/shm  - POSIX shm (wl_shm, glibc)
 *   /tmp      - X server needs this writable and unchangeable: the X11 unix
 *               socket dir /tmp/.X11-unix and lock files /tmp/.X{n}-lock are
 *               compile-time paths in libX11/Xserver. Also HOME / XDG_* point
 *               here (fontconfig cache, xkb cache, ...).
 *   /run      - misc runtime state some Linux libs insist on.
 * Directories are implicit (mkdir is a no-op success); a path is a valid
 * tmpfs path iff it starts with one of these prefixes followed by '/' or end. */
/* "/var" is here for the same reason a diskless/live Linux keeps /var on
 * tmpfs: what programs keep there is per-boot state, and the boot medium
 * (the LiveCD / install USB stick, FAT32) should not collect it -- nor can
 * FAT hold the symlinks and modes programs create under /var. Xorg
 * specifically picks its compiled-keymap output directory by probing
 * access("/var/lib/xkb", W_OK|X_OK) (ddxLoad.c OutputDirectory), and
 * without a writable one it cannot run xkbcomp at all -- which is fatal
 * ("Failed to activate virtual core keyboard"). Directories are implicit in
 * this flat namespace, so /var/lib/xkb needs no mkdir. */
/* "/etc" is an overlay (vfs_mount_overlay()): the fixed configuration is a
 * plain file on the boot medium (Userland/RootFS/etc), and what the system
 * writes at run time -- the DHCP client's resolv.conf -- lands here, over it,
 * as on a live system with a writable /etc. */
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

/* Default permission bits, matching what the syscall layer reported before
 * tmpfs kept modes of its own. */
#define TMPFS_MODE_FILE 0644u
#define TMPFS_MODE_DIR  0755u

typedef struct {
    uint8_t in_use;
    /* A symlink is an ordinary slot whose content is the target path. Kept in
     * the same table (rather than a second one) so unlink/readdir/find_file
     * need no special case, and so a link and a file can never share a name. */
    uint8_t is_symlink;
    /* mkdir() records the directory rather than succeeding blindly, because a
     * mode has to live somewhere: mkdtemp() creates 0700 and Chromium then
     * CHECK()s stat() reports 0700. Lookups stay independent of this -- a path
     * under a tmpfs prefix is still a valid directory whether or not anybody
     * mkdir'ed it -- so this only adds modes and readdir visibility. */
    uint8_t is_dir;
    uint32_t mode;
    char path[TMPFS_PATH_MAX];
    /* Contents: a heap buffer (`data`) below TMPFS_PAGE_BACKED_MIN, else
     * TMPFS_CHUNK-sized page runs (`chunks`, capacity / TMPFS_CHUNK of them
     * in use, room for `chunk_slots`). At most one of the two is set. */
    uint8_t *data;
    uint8_t **chunks;
    uint32_t chunk_slots;
    uint32_t size;
    uint32_t capacity;
    /* Opens not yet closed, and whether the name was unlinked while some were
     * still open. POSIX keeps an unlinked file's data until its last close,
     * and Chromium depends on it: every shared-memory region is a /dev/shm
     * file that is created, opened, unlinked at once and then used through
     * the fd. Freeing the slot on unlink let the next file created take the
     * same slot, and two unrelated regions shared one buffer. */
    uint32_t open_count;
    uint8_t unlinked;
    /* > 0 once the file has been mapped MAP_SHARED: its bytes then live in
     * this shared-memory object (shm_size bytes, >= size) instead of `data`,
     * so read/write and every mapping see the same pages. */
    int32_t shm_handle;
    uint32_t shm_size;
    /* In the path hash (g_tmpfs_bucket): every in-use slot that has a name.
     * `hash_next` is the next slot index in the same bucket. */
    uint8_t hashed;
    uint32_t hash_next;
    /* See tmpfs_stamp_new_locked(). */
    vfs_times_t times;
} tmpfs_slot_t;

static const vfs_driver_t g_tmpfs_vfs_driver;

static tmpfs_slot_t g_tmpfs_slots[TMPFS_MAX_FILES];

static spinlock_t g_tmpfs_lock;

static uint32_t g_tmpfs_bucket[TMPFS_HASH_BUCKETS];
static bool g_tmpfs_hash_ready;
/* Where the search for a free slot starts: just past the last one taken. */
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

/* Enter a slot whose path has just been set. */
static void tmpfs_hash_insert_locked(tmpfs_slot_t *slot)
{
    tmpfs_hash_init_locked();
    uint32_t b = tmpfs_hash(slot->path);
    slot->hash_next = g_tmpfs_bucket[b];
    g_tmpfs_bucket[b] = (uint32_t)(slot - g_tmpfs_slots);
    slot->hashed = 1u;
}

/* Take a slot out before its path is cleared or the slot is freed. */
static void tmpfs_hash_remove_locked(tmpfs_slot_t *slot)
{
    if (!slot->hashed) {
        return;
    }
    uint32_t index = (uint32_t)(slot - g_tmpfs_slots);
    uint32_t *link = &g_tmpfs_bucket[tmpfs_hash(slot->path)];
    while (*link != TMPFS_NO_SLOT) {
        if (*link == index) {
            *link = slot->hash_next;
            break;
        }
        link = &g_tmpfs_slots[*link].hash_next;
    }
    slot->hashed = 0u;
    slot->hash_next = TMPFS_NO_SLOT;
}

static tmpfs_slot_t *tmpfs_find_locked(const char *path)
{
    tmpfs_hash_init_locked();
    for (uint32_t i = g_tmpfs_bucket[tmpfs_hash(path)]; i != TMPFS_NO_SLOT;
         i = g_tmpfs_slots[i].hash_next) {
        if (g_tmpfs_slots[i].in_use &&
            strncmp(g_tmpfs_slots[i].path, path, TMPFS_PATH_MAX) == 0) {
            return &g_tmpfs_slots[i];
        }
    }
    return NULL;
}

/* A free slot, wiped, or NULL when the table is full. */
static tmpfs_slot_t *tmpfs_take_slot_locked(void)
{
    for (uint32_t n = 0; n < TMPFS_MAX_FILES; ++n) {
        uint32_t i = (g_tmpfs_free_hint + n) % TMPFS_MAX_FILES;
        if (!g_tmpfs_slots[i].in_use) {
            g_tmpfs_free_hint = (i + 1u) % TMPFS_MAX_FILES;
            memset(&g_tmpfs_slots[i], 0, sizeof(g_tmpfs_slots[i]));
            g_tmpfs_slots[i].hash_next = TMPFS_NO_SLOT;
            return &g_tmpfs_slots[i];
        }
    }
    return NULL;
}

/* Timestamps, kept where Linux's tmpfs keeps them on an inode: creating a
 * node sets all four; a write or a truncate sets mtime and ctime; chmod,
 * unlinking an open file and utimensat set ctime; adding or removing a name
 * sets the directory's mtime and ctime; the first read after a change sets
 * atime (relatime). Callers read the clock before taking g_tmpfs_lock: the
 * first clock_realtime_ns() of a boot waits up to a second for the RTC.
 *
 * The mount roots have no slot, so their times live here; a directory that
 * exists only because something was created under it (see
 * tmpfs_is_dir_locked) has none until utimensat() records it. */
#define TMPFS_ROOT_COUNT (sizeof(TMPFS_PREFIXES) / sizeof(TMPFS_PREFIXES[0]))
static vfs_times_t g_tmpfs_root_times[TMPFS_ROOT_COUNT];
static volatile uint8_t g_tmpfs_roots_ready;

/* The roots were created at boot. Call before taking g_tmpfs_lock. */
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

/* Which mount root the first `len` bytes of `path` are, or -1. */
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

/* A name was added to or removed from the directory that holds `path`. */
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
        return false; /* a directory is not openable as a file */
    }
    out_file->internal_id = (uint64_t)(uintptr_t)slot;
    out_file->size = slot->size;
    out_file->driver_data = slot;
    return true;
}

/* A vfs_file_t's driver_data is its slot. Bit 0 says open_file() counted
 * this vfs_file_t in the slot's open_count, so that close_file() undoes
 * exactly the opens that were counted. A lookup is closed as well: the VFS
 * hands every vfs_find_file() result back to close_file() when it is done
 * with it (FS_VFS_Bridge allocates in find_file, and its close frees that),
 * and vfs_unlink() looks its victim up first. That close used to take one
 * real open off the count, so an unlinked file was freed while a descriptor
 * still had it open -- Chromium's shared memory is a /dev/shm file opened
 * read-write and read-only and then unlinked, and every Electron child it
 * started mapped zeros for the pseudonymization salt and died on a CHECK. */
#define TMPFS_OPENED_TAG ((uintptr_t)1u)

static tmpfs_slot_t *tmpfs_slot_of(const vfs_file_t *file)
{
    return (tmpfs_slot_t *)((uintptr_t)file->driver_data & ~TMPFS_OPENED_TAG);
}

/* Forward declaration for tmpfs_vfs_get_mode() */
static bool tmpfs_is_dir_locked(const char *path);
static void tmpfs_free_slot_locked(tmpfs_slot_t *slot);

/* File contents. Small files live on the kernel heap; anything from
 * TMPFS_PAGE_BACKED_MIN up comes straight from the page allocator. The heap
 * is a fixed carve-out sized at boot (at most 1 GiB), while a Wine prefix
 * alone copies ~700 MB of DLLs into C:\windows\system32 -- with every byte
 * of it on the heap the kernel ran out of heap halfway through wineboot and
 * every later allocation, its own included, failed.
 *
 * Page-backed contents are a table of TMPFS_CHUNK runs, not one run: a file
 * grows by adding chunks, with nothing copied. A single run had to be found
 * contiguous at 1.25 times the file's size, next to the old run it was
 * copied from, and once free memory was fragmented no file could grow past
 * ~230 MB (an I/O error): Steam's update could not write libcef.dll
 * (~330 MB) and stopped with "Failed to unzip item". */
#define TMPFS_PAGE_BACKED_MIN (64u * 1024u)
#define TMPFS_CHUNK           (64u * 1024u)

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
    /* Chunked from here on. */
    const uint64_t want_chunks = ((uint64_t)required + TMPFS_CHUNK - 1u) / TMPFS_CHUNK;
    if (want_chunks * TMPFS_CHUNK > 0xFFFF0000ULL) {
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
            return false;   /* what was added so far stays: capacity says so */
        }
        memset(chunk, 0, TMPFS_CHUNK);
        if (have == 0u && slot->data != NULL) {
            /* From the heap buffer (always smaller than one chunk). */
            memcpy(chunk, slot->data, slot->capacity);
            free(slot->data);
            slot->data = NULL;
        }
        slot->chunks[have++] = chunk;
        slot->capacity = have * TMPFS_CHUNK;
    }
    return true;
}

/* Copy [off, off + n) of the contents out to dst, or in from src (NULL:
 * zeros). The range is within capacity. */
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
    for (uint32_t i = 0; i < TMPFS_MAX_FILES; ++i) {
        const tmpfs_slot_t *slot = &g_tmpfs_slots[i];
        if (!slot->in_use || slot->is_dir) continue;
        ++files;
        bytes += slot->capacity;
        if (slot->shm_handle > 0) shared += slot->shm_size;
    }
    if (files_out != NULL) *files_out = files;
    if (shared_bytes_out != NULL) *shared_bytes_out = shared;
    return bytes;
}

static bool tmpfs_vfs_read_at(vfs_file_t *file, uint32_t offset,
                              uint8_t *buffer, uint32_t size)
{
    if (file == NULL || file->driver_data == NULL || buffer == NULL) {
        return false;
    }
    tmpfs_slot_t *slot = tmpfs_slot_of(file);
    spinlock_lock(&g_tmpfs_lock);
    if (offset > slot->size || size > slot->size - offset) {
        spinlock_unlock(&g_tmpfs_lock);
        return false;
    }
    bool ok = true;
    if (slot->shm_handle > 0) {
        ok = shared_memory_copy_out(slot->shm_handle, offset, buffer, size) == 0;
    } else {
        tmpfs_copy_out_locked(slot, offset, buffer, size);
    }
    /* relatime: only the first read since the last change moves atime, so
     * the clock is read once per change rather than on every read. */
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

/* Zero [from, to) of a shared slot's object. */
static void tmpfs_shm_zero_locked(tmpfs_slot_t *slot, uint32_t from, uint32_t to)
{
    static const uint8_t zeros[256];
    while (from < to) {
        uint32_t n = to - from < sizeof(zeros) ? to - from : (uint32_t)sizeof(zeros);
        (void)shared_memory_copy_in(slot->shm_handle, from, zeros, n);
        from += n;
    }
}

/* Move a shared slot's bytes back to heap storage and drop its object (the
 * pages stay alive for mappings that still hold them). Needed when the file
 * has to grow past the object. */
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

static bool tmpfs_vfs_write_at(vfs_file_t *file, uint32_t offset,
                               const uint8_t *buffer, uint32_t size)
{
    if (file == NULL || file->driver_data == NULL) {
        return false;
    }
    tmpfs_slot_t *slot = tmpfs_slot_of(file);
    vfs_timespec_t now;
    vfs_time_now(&now);
    spinlock_lock(&g_tmpfs_lock);
    uint64_t end = (uint64_t)offset + (uint64_t)size;
    if (end > 0xFFFFFFFFu) {
        spinlock_unlock(&g_tmpfs_lock);
        return false;
    }
    if (slot->shm_handle > 0 && end > (uint64_t)slot->shm_size &&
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
        if (!tmpfs_ensure_capacity_locked(slot, (uint32_t)end)) {
            spinlock_unlock(&g_tmpfs_lock);
            return false;
        }
        /* A write past the end leaves a hole that must read back as zeros.
         * Fresh capacity is zeroed when it is allocated, but bytes a truncate
         * cut off are still in the buffer. */
        if (offset > slot->size) {
            tmpfs_copy_in_locked(slot, slot->size, NULL, offset - slot->size);
        }
        if (buffer != NULL && size != 0u) {
            tmpfs_copy_in_locked(slot, offset, buffer, size);
        }
    }
    if ((uint32_t)end > slot->size) {
        slot->size = (uint32_t)end;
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
    return tmpfs_vfs_read_at(file, 0, buffer, file != NULL ? file->size : 0u);
}

static bool tmpfs_vfs_write_file(vfs_file_t *file, const uint8_t *buffer)
{
    return tmpfs_vfs_write_at(file, 0, buffer, file != NULL ? file->size : 0u);
}

static bool tmpfs_vfs_truncate(vfs_file_t *file, uint32_t new_size)
{
    if (file == NULL || file->driver_data == NULL) {
        return false;
    }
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
    /* Linux stamps a truncate even when the size does not change -- an
     * open(O_TRUNC) of an empty file still counts as a modification. */
    tmpfs_stamp_modified_locked(&slot->times, &now);
    spinlock_unlock(&g_tmpfs_lock);
    return true;
}

/* The slot's size, for a vfs_file_t known to be tmpfs's. */
static bool tmpfs_slot_size_now(const vfs_file_t *file, uint32_t *size_out)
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

static uint32_t tmpfs_vfs_get_file_size(vfs_file_t *file)
{
    uint32_t size = file != NULL ? file->size : 0u;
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
        return true; /* Already exists: O_CREAT without O_EXCL is fine. */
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

/* vfs_driver_t::creat_excl: open(O_CREAT|O_EXCL) and link(). The name check,
 * the new slot and its content all happen under one hold of g_tmpfs_lock, so
 * two callers cannot both create the name and no reader sees it empty. */
static int32_t tmpfs_vfs_creat_excl(const char *path, const uint8_t *data,
                                    uint32_t size)
{
    if (!tmpfs_path_ok(path) || strlen(path) >= TMPFS_PATH_MAX ||
        (size != 0u && data == NULL)) {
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
    if (size != 0u) {
        if (!tmpfs_ensure_capacity_locked(slot, size)) {
            tmpfs_free_slot_locked(slot); /* not in the hash yet: path is "" */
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
    /* Flat namespace: lookups treat directories as implicit, so success here
     * never depended on a node existing -- X's mkdir("/tmp/.X11-unix", 01777)
     * and friends must not abort. A node is still recorded when there is room,
     * so the directory has somewhere to keep its mode and shows up in a
     * readdir() of its parent; running out of slots degrades to the old
     * behaviour rather than failing the call. */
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

/* chmod(2), and the mode mkdir(2)/open(O_CREAT) asked for -- the VFS create
 * hooks carry no mode, so the syscall layer applies it here afterwards.
 * fchmod(2) comes with the open file instead of a path. */
static bool tmpfs_vfs_set_mode(const char *path, vfs_file_t *file, uint32_t mode)
{
    if (file == NULL && !tmpfs_path_ok(path)) {
        return false;
    }
    vfs_timespec_t now;
    vfs_time_now(&now);
    spinlock_lock(&g_tmpfs_lock);
    tmpfs_slot_t *slot;
    if (file != NULL) {
        slot = tmpfs_slot_of(file);
        if (slot != NULL && slot->in_use == 0u) {
            slot = NULL; /* unlinked since it was opened */
        }
    } else {
        slot = tmpfs_find_locked(path);
    }
    if (slot != NULL) {
        slot->mode = mode & 07777u;
        slot->times.ctime = now;
    }
    spinlock_unlock(&g_tmpfs_lock);
    return slot != NULL;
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
    if (!tmpfs_path_ok(path)) {
        return -1;
    }
    spinlock_lock(&g_tmpfs_lock);
    tmpfs_slot_t *slot = tmpfs_find_locked(path);
    int32_t mode;
    if (slot != NULL) {
        mode = (int32_t)slot->mode;
    } else if (tmpfs_is_dir_locked(path)) {
        /* Implicit directory (parent of an existing file/dir, or mount prefix).
         * Return a sensible default mode (0755 for directories). */
        mode = 0x1EDu; /* 0755 */
    } else {
        mode = -1;
    }
    spinlock_unlock(&g_tmpfs_lock);
    return mode;
}

/* Matched to the fd layer's own directory limit (FAT32 and exFAT already size
 * their pools this way), so the fd table is the only thing that can run out.
 *
 * It was 8. Every other filesystem here allows 32-256, and Syscall_File.c hands
 * out up to FILE_MAX_DIR_HANDLE_CONFIG directory fds, so tmpfs was the one
 * mount that could be exhausted by ordinary use -- and running out is not a
 * clean failure: linux_stat_path() treats "vfs_opendir() said no" as "this
 * path does not exist", so stat() of a perfectly real /tmp directory returns
 * ENOENT as soon as eight directories under /tmp, /run, /var or /dev/shm are
 * open at once. Chromium's ProcessSingleton stats the directory mkdtemp() just
 * made for it and CHECK-fails on a stat it cannot do ("Temp directory mode is
 * not 700: 0" -- the 0 is its uninitialised local, not a mode this ever
 * stores). That needs nothing more than Xorg holding a few handles while the
 * browser starts, which is why it showed up on real hardware and not under
 * QEMU, where the X server had already died. */
#define TMPFS_DIR_HANDLE_MAX ((uint32_t)FILE_MAX_DIR_HANDLE_CONFIG)
static uint8_t g_tmpfs_dir_in_use[TMPFS_DIR_HANDLE_MAX];
static uint32_t g_tmpfs_dir_cursor[TMPFS_DIR_HANDLE_MAX];
static char g_tmpfs_dir_path[TMPFS_DIR_HANDLE_MAX][TMPFS_PATH_MAX];

/* Is `path` a directory in this flat namespace? One of the mount roots, a
 * node mkdir() recorded, or an ancestor of something that exists (a file can
 * be created at /tmp/a/b without anyone mkdir'ing /tmp/a).
 *
 * Answering "yes" for every path under a tmpfs prefix -- which is what this
 * used to do -- is not a harmless simplification: opendir() is how the syscall
 * layer decides a path exists at all when find_file() misses, so stat() of any
 * absent /tmp path reported a directory, readlink() of a missing SingletonLock
 * reported EINVAL instead of ENOENT, and unlink() of one reported EIO. */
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
    for (uint32_t i = 0; i < TMPFS_MAX_FILES; ++i) {
        if (!g_tmpfs_slots[i].in_use) {
            continue;
        }
        const char *p = g_tmpfs_slots[i].path;
        if (strncmp(p, path, len) != 0) {
            continue;
        }
        if (p[len] == '\0') {
            return g_tmpfs_slots[i].is_dir != 0u; /* the node itself */
        }
        if (p[len] == '/') {
            return true; /* something lives under it */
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
            /* strip a single trailing '/' for uniform prefix matching */
            size_t l = strlen(g_tmpfs_dir_path[i]);
            if (l > 1u && g_tmpfs_dir_path[i][l - 1u] == '/') {
                g_tmpfs_dir_path[i][l - 1u] = '\0';
            }
            spinlock_unlock(&g_tmpfs_lock);
            return (int32_t)i;
        }
    }
    /* Out of handles. Worth a line: the caller above sees only "-1", and the
     * syscall layer turns that into ENOENT, so without this the symptom is an
     * existing directory that stat() says is not there. */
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
    for (; cursor < TMPFS_MAX_FILES; ++cursor) {
        if (!g_tmpfs_slots[cursor].in_use) {
            continue;
        }
        const char *p = g_tmpfs_slots[cursor].path;
        /* direct child of `dir` only: dir + '/' + name, name has no '/' */
        if (strncmp(p, dir, dirlen) != 0 || p[dirlen] != '/') {
            continue;
        }
        const char *base_name = p + dirlen + 1u;
        if (base_name[0] == '\0' || strchr(base_name, '/') != NULL) {
            continue;
        }
        strncpy(out_entry->name, base_name, sizeof(out_entry->name) - 1u);
        out_entry->name[sizeof(out_entry->name) - 1u] = '\0';
        out_entry->size = g_tmpfs_slots[cursor].size;
        out_entry->is_directory = g_tmpfs_slots[cursor].is_dir != 0u;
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

/* Give back the growth slack of a page-backed file once nobody has it open.
 * tmpfs_ensure_capacity_locked() over-allocates so a file written piece by
 * piece is not copied on every write -- by up to half for a file under
 * 1 MiB, a quarter above -- and that slack used to stay for the file's
 * lifetime. Wine's prefix alone is 751 DLLs (709 MiB) copied into
 * /tmp/wine, which held ~1 GiB of RAM that way. The tail pages of the
 * contiguous run go straight back to the page allocator; a later write
 * grows the file again as usual. */
static void tmpfs_trim_locked(tmpfs_slot_t *slot)
{
    if (slot->shm_handle > 0 || slot->chunks == NULL) {
        return;
    }
    uint32_t keep = (uint32_t)(((uint64_t)slot->size + TMPFS_CHUNK - 1u) / TMPFS_CHUNK);
    if (keep == 0u) {
        keep = 1u;  /* stays chunked: see tmpfs_ensure_capacity_locked() */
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
        return true; /* a lookup: nothing was counted for it */
    }
    tmpfs_slot_t *slot = tmpfs_slot_of(file);
    file->driver_data = slot;
    spinlock_lock(&g_tmpfs_lock);
    if (slot->in_use && slot->open_count > 0u) {
        --slot->open_count;
        if (slot->open_count == 0u && slot->unlinked) {
            tmpfs_free_slot_locked(slot);
        } else if (slot->open_count == 0u) {
            tmpfs_trim_locked(slot);
        }
    }
    spinlock_unlock(&g_tmpfs_lock);
    return true;
}

bool tmpfs_file_size_now(const vfs_file_t *file, uint32_t *size_out)
{
    /* Recognised by its share_map hook: see tmpfs_share_mapping(). */
    if (file == NULL || file->fs_driver == NULL ||
        file->fs_driver->share_map != tmpfs_share_mapping) {
        return false;
    }
    return tmpfs_slot_size_now(file, size_out);
}

int32_t tmpfs_share_mapping(vfs_file_t *file, uint64_t length)
{
    /* Identify tmpfs by its share_map hook, not by the address of
     * g_tmpfs_vfs_driver: vfs_mount() stores a *copy* of the driver struct
     * (so it can stamp the mount prefix into it), and a mounted file's
     * fs_driver therefore never equals the address of the original. An
     * identity test here made every MAP_SHARED tmpfs mapping answer "not
     * mine" and silently become a private snapshot -- which is what broke
     * Chromium's cross-process command buffers. See DevFS.c
     * devfs_file_is_pty() for the same trap. */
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

    /* Allocating the pages can take a while: do it unlocked, then check
     * nobody else shared (or removed) the slot meanwhile. */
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

static bool tmpfs_vfs_unlink(const char *path)
{
    if (!tmpfs_path_ok(path)) {
        return false;
    }
    vfs_timespec_t now;
    tmpfs_roots_prepare();
    vfs_time_now(&now);
    spinlock_lock(&g_tmpfs_lock);
    tmpfs_slot_t *slot = tmpfs_find_locked(path);
    if (slot == NULL) {
        spinlock_unlock(&g_tmpfs_lock);
        return false;
    }
    tmpfs_parent_changed_locked(path, &now);
    if (slot->open_count > 0u) {
        slot->times.ctime = now; /* its link count dropped */
        /* Still open: drop the name now (lookups and a new file of the same
         * name no longer see this slot), keep the data until the last close. */
        slot->unlinked = 1u;
        tmpfs_hash_remove_locked(slot);
        slot->path[0] = '\0';
        spinlock_unlock(&g_tmpfs_lock);
        return true;
    }
    tmpfs_free_slot_locked(slot);
    spinlock_unlock(&g_tmpfs_lock);
    return true;
}

/* symlink(2). Chromium's ProcessSingleton creates <user-data-dir>/SingletonLock
 * (-> "hostname-pid"), SingletonCookie and SingletonSocket with symlink() and
 * aborts the whole browser when that fails, so the writable tmpfs trees have
 * to carry real links rather than pretend. */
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
        spinlock_unlock(&g_tmpfs_lock); /* EEXIST -- symlink(2) never replaces */
        return false;
    }
    tmpfs_slot_t *slot = tmpfs_take_slot_locked();
    if (slot == NULL || !tmpfs_ensure_capacity_locked(slot, (uint32_t)target_len)) {
        spinlock_unlock(&g_tmpfs_lock);
        return false;
    }
    slot->in_use = 1;
    slot->is_symlink = 1;
    slot->mode = 0777u; /* symlinks are lrwxrwxrwx on Linux */
    strncpy(slot->path, linkpath, TMPFS_PATH_MAX - 1u);
    tmpfs_copy_in_locked(slot, 0u, (const uint8_t *)target, (uint32_t)target_len);
    slot->size = (uint32_t)target_len;
    tmpfs_hash_insert_locked(slot);
    tmpfs_stamp_new_locked(slot, &now);
    tmpfs_parent_changed_locked(linkpath, &now);
    spinlock_unlock(&g_tmpfs_lock);
    return true;
}

/* readlink(2): the target is NOT NUL-terminated and the count is the return
 * value. -1 means "not a symlink here", which lets the VFS try the next
 * candidate driver rather than reporting EINVAL for someone else's path. */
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
        ok = false; /* absent, or a directory nobody recorded */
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
        /* A directory that exists only through what is under it: record it,
         * as mkdir() would have, so the times have somewhere to live. */
        if (!tmpfs_is_dir_locked(path) ||
            (slot = tmpfs_take_slot_locked()) == NULL) {
            spinlock_unlock(&g_tmpfs_lock);
            return false;
        }
        slot->in_use = 1;
        slot->is_dir = 1;
        slot->mode = TMPFS_MODE_DIR;
        strncpy(slot->path, path, TMPFS_PATH_MAX - 1u);
        tmpfs_hash_insert_locked(slot);
        tmpfs_stamp_new_locked(slot, &now);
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

/* Drops `slot`'s name as unlink() does: freed at once, or -- still open --
 * kept nameless until its last close. */
static void tmpfs_drop_name_locked(tmpfs_slot_t *slot, const vfs_timespec_t *now)
{
    if (slot->open_count > 0u) {
        slot->times.ctime = *now;
        slot->unlinked = 1u;
        tmpfs_hash_remove_locked(slot);
        slot->path[0] = '\0';
        return;
    }
    tmpfs_free_slot_locked(slot);
}

/* Whether anything is named below directory `path` (len bytes). */
static bool tmpfs_has_children_locked(const char *path, size_t len)
{
    for (uint32_t i = 0; i < TMPFS_MAX_FILES; ++i) {
        const tmpfs_slot_t *s = &g_tmpfs_slots[i];
        if (s->in_use && s->hashed && strncmp(s->path, path, len) == 0 &&
            s->path[len] == '/') {
            return true;
        }
    }
    return false;
}

/* rename(2). Every node is a slot keyed by its full path, so a rename is a
 * re-key: the slot -- and for a directory every slot below it -- keeps its
 * data, mode, times and open descriptors and only takes the new name. The
 * VFS used to copy a file's contents to the new name instead, which cannot
 * move a directory: Discord's updater unpacks the application into
 * .app-<version>.installing and renames that to app-<version>, and the
 * install failed there with EIO. */
static int32_t tmpfs_vfs_rename(const char *old_path, const char *new_path)
{
    if (!tmpfs_path_ok(old_path) || !tmpfs_path_ok(new_path)) {
        return VFS_RENAME_NOT_MINE;
    }
    size_t old_len = strlen(old_path);
    size_t new_len = strlen(new_path);
    if (old_len >= TMPFS_PATH_MAX || new_len >= TMPFS_PATH_MAX) {
        return -36; /* ENAMETOOLONG */
    }
    if (tmpfs_root_index(old_path, old_len) >= 0 ||
        tmpfs_root_index(new_path, new_len) >= 0) {
        return -16; /* EBUSY: a mount point */
    }
    vfs_timespec_t now;
    tmpfs_roots_prepare();
    vfs_time_now(&now);
    spinlock_lock(&g_tmpfs_lock);

    tmpfs_slot_t *src = tmpfs_find_locked(old_path);
    /* Directories are implicit: one may exist only through what is in it. */
    bool src_dir = src != NULL ? src->is_dir != 0u : tmpfs_is_dir_locked(old_path);
    if (src == NULL && !src_dir) {
        spinlock_unlock(&g_tmpfs_lock);
        return -2; /* ENOENT */
    }
    if (src_dir && strncmp(new_path, old_path, old_len) == 0 &&
        new_path[old_len] == '/') {
        spinlock_unlock(&g_tmpfs_lock);
        return -22; /* EINVAL: into itself */
    }

    tmpfs_slot_t *dst = tmpfs_find_locked(new_path);
    bool dst_dir = dst != NULL ? dst->is_dir != 0u : tmpfs_is_dir_locked(new_path);
    if (dst != NULL || dst_dir) {
        if (src_dir && !dst_dir) {
            spinlock_unlock(&g_tmpfs_lock);
            return -20; /* ENOTDIR */
        }
        if (!src_dir && dst_dir) {
            spinlock_unlock(&g_tmpfs_lock);
            return -21; /* EISDIR */
        }
        if (dst_dir && tmpfs_has_children_locked(new_path, new_len)) {
            spinlock_unlock(&g_tmpfs_lock);
            return -39; /* ENOTEMPTY */
        }
    }

    /* Every new name must fit before anything is renamed. */
    if (src_dir) {
        for (uint32_t i = 0; i < TMPFS_MAX_FILES; ++i) {
            const tmpfs_slot_t *s = &g_tmpfs_slots[i];
            if (s->in_use && s->hashed &&
                strncmp(s->path, old_path, old_len) == 0 &&
                s->path[old_len] == '/' &&
                new_len + strlen(s->path + old_len) >= TMPFS_PATH_MAX) {
                spinlock_unlock(&g_tmpfs_lock);
                return -36; /* ENAMETOOLONG */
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
        src->times.ctime = now;
    }
    if (src_dir) {
        for (uint32_t i = 0; i < TMPFS_MAX_FILES; ++i) {
            tmpfs_slot_t *s = &g_tmpfs_slots[i];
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

/* Files here are memory: all there is, and what is left of it. */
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
    .share_map = tmpfs_share_mapping,
    .creat_excl = tmpfs_vfs_creat_excl,
    .get_times = tmpfs_vfs_get_times,
    .set_times = tmpfs_vfs_set_times,
    .rename = tmpfs_vfs_rename,
};

void tmpfs_init(void)
{
    spinlock_init(&g_tmpfs_lock);
    memset(g_tmpfs_slots, 0, sizeof(g_tmpfs_slots));
    memset(g_tmpfs_dir_in_use, 0, sizeof(g_tmpfs_dir_in_use));
    memset(g_tmpfs_dir_cursor, 0, sizeof(g_tmpfs_dir_cursor));
    memset(g_tmpfs_dir_path, 0, sizeof(g_tmpfs_dir_path));
    /* Directories are implicit in tmpfs: mkdir() succeeds even when the
     * directory already exists, and access() on a non-existent path correctly
     * returns ENOENT. Applications that need a specific directory should
     * create it with mkdir(2); pre-seeding Xorg-specific paths (/tmp/.X11-unix,
     * /var/lib/xkb) was a workaround and is no longer done. */
}

const vfs_driver_t *tmpfs_vfs_get_driver(void)
{
    return &g_tmpfs_vfs_driver;
}
