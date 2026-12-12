#include "SharedFile.h"

#include "Core/memory/SharedMemory.h"
#include "Core/process/ProcessManager.h"
#include "Core/sync/Spinlock.h"
#include "Core/syscall/Syscall_File.h"
#include "Core/vfs/VFS.h"
#include "MemoryManagement/Memory_Main.h"
#include "mmu/Paging_Main.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Files shared at once. Past it a mapping is a private copy again. */
#define SHARED_FILE_MAX 256u

typedef struct {
    const vfs_driver_t *mount;  /* NULL: free slot */
    uint64_t id;                /* vfs_file_t.internal_id on that mount */
    int32_t  shm;               /* sparse shared-memory object, 0 = none yet */
    int32_t  file;              /* reference on an open file, -1 = none yet */
    uint32_t users;             /* threads between sf_get() and sf_put() */
    uint32_t maps_made;         /* mappings ever made, to notice a new one */
    uint8_t  writable;          /* some mapping could write */
    uint32_t page_count;        /* entries of clean[] */
    /* Per page, a hash of what the file holds of it. The page tables keep no
     * usable dirty bit across every address space mapping a page, so what
     * has to be written back is found by comparing. */
    uint64_t *clean;
    /* Held over a read of the file plus the copy out of (or into) its shared
     * pages, so neither misses a change the other makes; also guards
     * everything below `id`. Filesystem locks are taken inside it. */
    spinlock_t io_lock;
} shared_file_t;

static shared_file_t g_sf[SHARED_FILE_MAX];
static spinlock_t g_sf_lock;    /* the table: mount, id, users, maps_made */
static uint32_t g_sf_count;

static bool sf_kind_ok(const vfs_driver_t *drv)
{
    return drv != NULL && drv->media_kind == VFS_MEDIA_KIND_DISK &&
           drv->share_map == NULL;
}

static uint64_t sf_hash(const uint8_t *page)
{
    const uint64_t *w = (const uint64_t *)(const void *)page;
    uint64_t h = 0x9E3779B97F4A7C15ull;
    for (uint32_t i = 0u; i < PAGE_SIZE / sizeof(*w); ++i) {
        h = (h ^ w[i]) * 0xFF51AFD7ED558CCDull;
        h ^= h >> 32;
    }
    return h;
}

/* The entry of a file, with a user counted, or NULL. `claim` makes one. */
static shared_file_t *sf_get(const vfs_driver_t *mount, uint64_t id, bool claim)
{
    if (!claim && __atomic_load_n(&g_sf_count, __ATOMIC_ACQUIRE) == 0u) {
        return NULL;
    }
    shared_file_t *found = NULL;
    shared_file_t *unused = NULL;
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_sf_lock);
    for (uint32_t i = 0u; i < SHARED_FILE_MAX && found == NULL; ++i) {
        if (g_sf[i].mount == NULL) {
            if (unused == NULL) unused = &g_sf[i];
        } else if (g_sf[i].mount == mount && g_sf[i].id == id) {
            found = &g_sf[i];
        }
    }
    if (found == NULL && claim && unused != NULL) {
        found = unused;
        memset(found, 0, sizeof(*found));
        found->mount = mount;
        found->id = id;
        found->file = -1;
        __atomic_add_fetch(&g_sf_count, 1u, __ATOMIC_ACQ_REL);
    }
    if (found != NULL) ++found->users;
    spinlock_unlock(&g_sf_lock);
    irq_restore(irq);
    return found;
}

/* Caller holds io_lock. */
static void sf_write_back_locked(shared_file_t *e)
{
    const vfs_file_t *open_file =
        e->file >= 0 ? syscall_file_mmap_file(e->file) : NULL;
    if (!e->writable || open_file == NULL || e->shm <= 0) return;

    vfs_file_t file = *open_file;
    const uint64_t size = vfs_get_file_size(&file);
    /* Written from a copy: the page may be changing under us, and what went
     * to the file has to be what its hash says. */
    uint8_t *copy = NULL;
    for (uint32_t page = 0u;
         page < e->page_count && (uint64_t)page * PAGE_SIZE < size; ++page) {
        const uint8_t *frame = shared_memory_sparse_page(e->shm, page);
        if (frame == NULL || sf_hash(frame) == e->clean[page]) continue;
        if (copy == NULL && (copy = (uint8_t *)malloc(PAGE_SIZE)) == NULL) {
            return;     /* next time */
        }
        memcpy(copy, frame, PAGE_SIZE);
        const uint64_t at = (uint64_t)page * PAGE_SIZE;
        const uint64_t n = size - at < PAGE_SIZE ? size - at : PAGE_SIZE;
        if (vfs_write_at_direct(&file, (uint32_t)at, copy, (uint32_t)n)) {
            e->clean[page] = sf_hash(copy);
        }
    }
    free(copy);
}

/* Done with an entry. The last one out of a file nobody maps any more writes
 * it back and frees it. */
static void sf_put(shared_file_t *e)
{
    bool written = false;
    uint32_t seen = 0u;
    for (;;) {
        uint64_t irq = irq_save_disable();
        spinlock_lock(&g_sf_lock);
        if (e->users > 1u ||
            (e->shm > 0 && shared_memory_mapping_count(e->shm) != 0u)) {
            --e->users;
            spinlock_unlock(&g_sf_lock);
            irq_restore(irq);
            return;
        }
        if (written && e->maps_made == seen) {
            /* Not mapped when the write-back began, nor since. */
            const int32_t shm = e->shm;
            const int32_t file = e->file;
            uint64_t *clean = e->clean;
            memset(e, 0, sizeof(*e));
            __atomic_sub_fetch(&g_sf_count, 1u, __ATOMIC_ACQ_REL);
            spinlock_unlock(&g_sf_lock);
            irq_restore(irq);
            free(clean);
            if (shm > 0) (void)shared_memory_release(shm);
            if (file >= 0) syscall_file_mmap_release(file);
            return;
        }
        seen = e->maps_made;
        spinlock_unlock(&g_sf_lock);
        irq_restore(irq);

        spinlock_lock(&e->io_lock);
        sf_write_back_locked(e);
        spinlock_unlock(&e->io_lock);
        written = true;
    }
}

/* Have shared pages for [first, first + count), read from the file. Caller
 * holds io_lock. */
static bool sf_cover_locked(shared_file_t *e, uint32_t first, uint32_t count)
{
    const uint32_t want = first + count;
    if (want > e->page_count) {
        uint64_t *clean = (uint64_t *)malloc((size_t)want * sizeof(*clean));
        if (clean == NULL) return false;
        if (shared_memory_sparse_extend(e->shm, want) < 0) {
            free(clean);
            return false;
        }
        memset(clean, 0, (size_t)want * sizeof(*clean));
        if (e->page_count != 0u) {
            memcpy(clean, e->clean, (size_t)e->page_count * sizeof(*clean));
        }
        free(e->clean);
        e->clean = clean;
        e->page_count = want;
    }
    const vfs_file_t *open_file = syscall_file_mmap_file(e->file);
    if (open_file == NULL) return false;
    vfs_file_t file = *open_file;
    const uint64_t size = vfs_get_file_size(&file);
    for (uint32_t page = first; page < want; ++page) {
        if (shared_memory_sparse_page(e->shm, page) != NULL) continue;
        uint8_t *frame = (uint8_t *)alloc_page();
        if (frame == NULL) return false;
        memset(frame, 0, PAGE_SIZE);
        const uint64_t at = (uint64_t)page * PAGE_SIZE;
        if (at < size) {
            const uint64_t n = size - at < PAGE_SIZE ? size - at : PAGE_SIZE;
            if (!vfs_read_at_direct(&file, (uint32_t)at, frame, (uint32_t)n)) {
                free_page(frame);
                return false;
            }
        }
        e->clean[page] = sf_hash(frame);
        shared_memory_sparse_set_page(e->shm, page, frame);
    }
    return true;
}

/* ---- vfs_mapped_files_t: read()/write()/ftruncate() of a shared file ---- */

static bool sf_any(const vfs_driver_t *drv)
{
    return __atomic_load_n(&g_sf_count, __ATOMIC_ACQUIRE) != 0u && sf_kind_ok(drv);
}

static void *sf_begin(const vfs_driver_t *drv, uint64_t id)
{
    shared_file_t *e = sf_get(drv, id, false);
    if (e != NULL) spinlock_lock(&e->io_lock);
    return e;
}

static void sf_end(void *handle)
{
    shared_file_t *e = (shared_file_t *)handle;
    spinlock_unlock(&e->io_lock);
    sf_put(e);
}

static void sf_copy(const shared_file_t *e, uint32_t offset, uint8_t *out,
                    const uint8_t *in, uint32_t size)
{
    if (e->shm <= 0) return;
    for (uint32_t done = 0u; done < size;) {
        const uint64_t at = (uint64_t)offset + done;
        const uint64_t page = at / PAGE_SIZE;
        if (page >= e->page_count) return;
        const uint32_t in_page = (uint32_t)(at % PAGE_SIZE);
        uint32_t n = (uint32_t)PAGE_SIZE - in_page;
        if (n > size - done) n = size - done;
        uint8_t *frame = shared_memory_sparse_page(e->shm, (uint32_t)page);
        if (frame != NULL) {
            if (out != NULL) memcpy(out + done, frame + in_page, n);
            else             memcpy(frame + in_page, in + done, n);
        }
        done += n;
    }
}

static void sf_read(void *handle, uint32_t offset, uint8_t *buffer, uint32_t size)
{
    sf_copy((const shared_file_t *)handle, offset, buffer, NULL, size);
}

/* clean[] is left alone: the page may hold stores of a mapping the file has
 * not seen, and those still have to be found. */
static void sf_wrote(void *handle, uint32_t offset, const uint8_t *buffer,
                     uint32_t size)
{
    sf_copy((const shared_file_t *)handle, offset, NULL, buffer, size);
}

/* Past the new end the pages read as zero, now and if the file grows back. */
static void sf_truncated(void *handle, uint32_t new_size)
{
    const shared_file_t *e = (const shared_file_t *)handle;
    if (e->shm <= 0) return;
    uint32_t from = new_size % (uint32_t)PAGE_SIZE;
    for (uint32_t page = new_size / (uint32_t)PAGE_SIZE; page < e->page_count; ++page) {
        uint8_t *frame = shared_memory_sparse_page(e->shm, page);
        if (frame != NULL) memset(frame + from, 0, PAGE_SIZE - from);
        from = 0u;
    }
}

static bool sf_is_mapped(const vfs_driver_t *drv, uint64_t id)
{
    bool found = false;
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_sf_lock);
    for (uint32_t i = 0u; i < SHARED_FILE_MAX && !found; ++i) {
        found = g_sf[i].mount == drv && g_sf[i].id == id;
    }
    spinlock_unlock(&g_sf_lock);
    irq_restore(irq);
    return found;
}

static const vfs_mapped_files_t g_sf_vfs = {
    .any       = sf_any,
    .is_mapped = sf_is_mapped,
    .begin     = sf_begin,
    .read      = sf_read,
    .wrote     = sf_wrote,
    .truncated = sf_truncated,
    .end       = sf_end,
};

/* ---- mappings ---- */

/* Map [offset, offset + length) of e's file; io_lock held, entry in use. */
static void *sf_map_locked(shared_file_t *e, uint64_t addr, uint64_t offset,
                           uint64_t length)
{
    const uint64_t pages = (length + PAGE_SIZE - 1u) / PAGE_SIZE;
    if (!sf_cover_locked(e, (uint32_t)(offset / PAGE_SIZE), (uint32_t)pages)) {
        return NULL;
    }
    void *at = addr != 0u ? (void *)(uintptr_t)addr : process_user_reserve(length);
    if (at == NULL) return NULL;
    if (shared_memory_map_fixed(e->shm, (uint64_t)(uintptr_t)at, offset,
                                length) == NULL) {
        if (addr == 0u) (void)process_user_munmap(at, length);
        return NULL;
    }
    __atomic_add_fetch(&e->maps_made, 1u, __ATOMIC_ACQ_REL);
    return at;
}

static bool sf_range_ok(uint64_t addr, uint64_t offset, uint64_t length)
{
    /* Offsets in the VFS are 32 bits wide. */
    return length != 0u && length <= 0xFFFFFFFFull &&
           offset <= 0xFFFFF000ull - length && (offset & (PAGE_SIZE - 1u)) == 0u &&
           (addr & (PAGE_SIZE - 1u)) == 0u;
}

void *shared_file_mmap(int32_t fd, uint64_t addr, uint64_t offset,
                       uint64_t length, int writable)
{
    vfs_file_t info;
    if (!sf_range_ok(addr, offset, length) ||
        syscall_file_get_file_info(fd, &info, NULL) < 0 ||
        !sf_kind_ok(info.fs_driver) || info.internal_id == 0u) {
        return NULL;
    }
    vfs_set_mapped_files(&g_sf_vfs);
    shared_file_t *e = sf_get(info.fs_driver, info.internal_id, writable != 0);
    if (e == NULL) return NULL;

    void *mapped = NULL;
    spinlock_lock(&e->io_lock);
    if (e->file < 0) e->file = syscall_file_mmap_acquire(fd);
    if (e->shm <= 0) e->shm = shared_memory_create_sparse();
    if (e->file >= 0 && e->shm > 0) {
        mapped = sf_map_locked(e, addr, offset, length);
        if (mapped != NULL && writable) e->writable = 1u;
    } else if (e->shm < 0) {
        e->shm = 0;
    }
    spinlock_unlock(&e->io_lock);
    sf_put(e);
    return mapped;
}

/* The next entry from *index on whose shared pages `wanted` picks, with a user
 * counted; NULL after the last. */
static shared_file_t *sf_next(uint32_t *index,
                              int (*wanted)(int32_t shm, uint64_t a, uint64_t b),
                              uint64_t a, uint64_t b)
{
    if (__atomic_load_n(&g_sf_count, __ATOMIC_ACQUIRE) == 0u) return NULL;
    shared_file_t *found = NULL;
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_sf_lock);
    while (*index < SHARED_FILE_MAX && found == NULL) {
        shared_file_t *e = &g_sf[(*index)++];
        if (e->mount != NULL && e->shm > 0 && wanted(e->shm, a, b)) {
            ++e->users;
            found = e;
        }
    }
    spinlock_unlock(&g_sf_lock);
    irq_restore(irq);
    return found;
}

static int sf_wants_mapped(int32_t shm, uint64_t addr, uint64_t length)
{
    return shared_memory_find_mapping(shm, addr, length, NULL, NULL);
}

static int sf_wants_unmapped(int32_t shm, uint64_t a, uint64_t b)
{
    (void)a;
    (void)b;
    return shared_memory_take_unmapped(shm);
}

void *shared_file_mremap(uint64_t addr, uint64_t old_length, uint64_t new_length)
{
    uint32_t index = 0u;
    shared_file_t *e = sf_next(&index, sf_wants_mapped, addr, 1u);
    if (e == NULL) return NULL;
    void *moved = NULL;
    uint64_t start = 0u, offset = 0u;
    spinlock_lock(&e->io_lock);
    if (shared_memory_find_mapping(e->shm, addr, 1u, &start, &offset) &&
        sf_range_ok(addr, offset + (addr - start), new_length)) {
        moved = sf_map_locked(e, 0u, offset + (addr - start), new_length);
    }
    spinlock_unlock(&e->io_lock);
    if (moved != NULL) {
        (void)shared_memory_unmap_range((void *)(uintptr_t)addr, old_length);
    }
    sf_put(e);
    return moved;
}

void shared_file_msync(uint64_t addr, uint64_t length)
{
    uint32_t index = 0u;
    shared_file_t *e;
    while ((e = sf_next(&index, sf_wants_mapped, addr, length)) != NULL) {
        spinlock_lock(&e->io_lock);
        sf_write_back_locked(e);
        spinlock_unlock(&e->io_lock);
        sf_put(e);
    }
}

void shared_file_unmapped(void)
{
    uint32_t index = 0u;
    shared_file_t *e;
    while ((e = sf_next(&index, sf_wants_unmapped, 0u, 0u)) != NULL) {
        /* Others still map it: their view is right either way, but a crash
         * of theirs, or of the machine, should not cost this one's data.
         * With nobody left sf_put() does it. */
        if (shared_memory_mapping_count(e->shm) != 0u) {
            spinlock_lock(&e->io_lock);
            sf_write_back_locked(e);
            spinlock_unlock(&e->io_lock);
        }
        sf_put(e);
    }
}

uint32_t shared_file_count(void)
{
    return __atomic_load_n(&g_sf_count, __ATOMIC_ACQUIRE);
}
