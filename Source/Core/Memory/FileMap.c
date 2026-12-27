#include "FileMap.h"
#include "Vma.h"

#include "Core/Syscall/Syscall_File.h"
#include "Core/Sync/Spinlock.h"
#include "MemoryManagement/Memory.h"
#include "MMU/Paging.h"
#include "Interfaces/HAL_CPU.h"
#include "Core/Process/ProcessManager.h"
#include "Debug/Serial/Serial.h"
#include "Core/Timer/Timer.h"
#include "Core/VFS/VFS.h"

#include <stddef.h>
#include <string.h>

#define FILEMAP_MAX 2048

#define FILEMAP_READAHEAD_PAGES 64

typedef struct {
    uint8_t  used;
    int32_t  owner_pid;
    uint64_t start;
    uint64_t length;
    int32_t  file_handle;
    uint64_t file_offset;
    uint64_t page_flags;
    uint64_t seq;
} filemap_t;

static filemap_t  g_filemaps[FILEMAP_MAX];

static uint32_t   g_filemap_owner1[FILEMAP_MAX];
static spinlock_t g_filemap_lock;

static spinlock_t g_filemap_fault_lock;
static uint8_t    g_filemap_ready;
static uint64_t   g_filemap_seq;

static void filemap_init_once(void)
{
    if (g_filemap_ready == 0u) {
        spinlock_init(&g_filemap_lock);
        g_filemap_ready = 1u;
    }
}

#ifndef FILEMAP_SHARE_PAGES
#define FILEMAP_SHARE_PAGES 1
#endif

#define FMC_BITS 18u
#define FMC_SIZE (1u << FMC_BITS)
#define FMC_MASK (FMC_SIZE - 1u)
#define FMC_LIMIT (FMC_SIZE / 4u * 3u)

typedef struct {
    uint64_t mount;
    uint64_t id;
    uint32_t page;
    uint32_t recent;
    uint64_t phys;
} fmc_entry_t;

static fmc_entry_t *g_fmc;
static uint8_t     *g_fmc_frames;
static uint32_t     g_fmc_used;
static uint32_t     g_fmc_hand;
static uint32_t     g_fmc_since_balance;

#define FMC_BALANCE_INTERVAL 1024u
#define FMC_RESERVE_DIVISOR  8u
#define FMC_RECLAIM_MIN      4096u
#define FMC_READAHEAD_PAGES  64u
#define FMC_COUNT_TTL_NS     500000000ull
#define FMC_VISIT_ENTRIES    1024u

#define FMC_FILE_BITS 14u
#define FMC_FILE_SIZE (1u << FMC_FILE_BITS)
#define FMC_FILE_MASK (FMC_FILE_SIZE - 1u)
#define FMC_FILE_LIMIT (FMC_FILE_SIZE / 4u * 3u)

typedef struct {
    uint64_t mount;
    uint64_t id;
    uint32_t pages;
    uint32_t span;
} fmc_file_t;

static fmc_file_t  *g_fmc_files;
static uint32_t     g_fmc_files_used;

#define FMC_GEN_BUCKETS 4096u
static uint32_t     g_fmc_gen[FMC_GEN_BUCKETS];
static uint64_t     g_fmc_stat_dropped, g_fmc_stat_stale;

static uint64_t     g_fmc_stat_hits, g_fmc_stat_inserts, g_fmc_stat_full;
static uint64_t     g_fmc_stat_sweeps, g_fmc_stat_sweep_ns, g_fmc_stat_freed;
static uint64_t     g_fm_stat_faults, g_fm_stat_read_pages, g_fm_stat_read_ns;
static uint8_t      g_fmc_failed;
static spinlock_t   g_fmc_lock;

static void fmc_mark_frame_locked(uint64_t phys, bool cached)
{
    const uint64_t page = phys / PAGE_SIZE;
    if (g_fmc_frames == NULL || page >= get_physical_address_pages()) {
        return;
    }
    const uint8_t bit = (uint8_t)(1u << (page % 8u));
    if (cached) {
        g_fmc_frames[page / 8u] |= bit;
    } else {
        g_fmc_frames[page / 8u] &= (uint8_t)~bit;
    }
}

bool filemap_frame_is_cached(uint64_t phys)
{
    const uint64_t page = phys / PAGE_SIZE;
    return g_fmc_frames != NULL && page < get_physical_address_pages() &&
           (__atomic_load_n(&g_fmc_frames[page / 8u], __ATOMIC_RELAXED) &
            (1u << (page % 8u))) != 0u;
}

static inline uint32_t fmc_hash(uint64_t mount, uint64_t id, uint64_t page)
{
    uint64_t h = mount * 0x9E3779B97F4A7C15ull ^ id * 0xC2B2AE3D27D4EB4Full ^
                 page * 0x165667B19E3779F9ull;
    h ^= h >> 29;
    h *= 0xBF58476D1CE4E5B9ull;
    h ^= h >> 32;
    return (uint32_t)h & FMC_MASK;
}

static uint32_t fmc_slot_locked(uint64_t mount, uint64_t id, uint64_t page)
{
    uint32_t i = fmc_hash(mount, id, page);
    while (g_fmc[i].mount != 0u &&
           (g_fmc[i].mount != mount || g_fmc[i].id != id || g_fmc[i].page != page)) {
        i = (i + 1u) & FMC_MASK;
    }
    return i;
}

static inline uint32_t fmc_file_hash(uint64_t mount, uint64_t id)
{
    uint64_t h = mount * 0x9E3779B97F4A7C15ull ^ id * 0xC2B2AE3D27D4EB4Full;
    h ^= h >> 31;
    h *= 0xBF58476D1CE4E5B9ull;
    h ^= h >> 29;
    return (uint32_t)h;
}

static inline uint32_t *fmc_gen_of(uint64_t mount, uint64_t id)
{
    return &g_fmc_gen[fmc_file_hash(mount, id) % FMC_GEN_BUCKETS];
}

static uint32_t fmc_file_slot_locked(uint64_t mount, uint64_t id)
{
    uint32_t i = fmc_file_hash(mount, id) & FMC_FILE_MASK;
    while (g_fmc_files[i].mount != 0u &&
           (g_fmc_files[i].mount != mount || g_fmc_files[i].id != id)) {
        i = (i + 1u) & FMC_FILE_MASK;
    }
    return i;
}

static void fmc_file_delete_locked(uint32_t i)
{
    uint32_t j = i;
    for (;;) {
        j = (j + 1u) & FMC_FILE_MASK;
        if (g_fmc_files[j].mount == 0u) {
            break;
        }
        const uint32_t k =
            fmc_file_hash(g_fmc_files[j].mount, g_fmc_files[j].id) & FMC_FILE_MASK;
        const int stays = (i <= j) ? (k > i && k <= j) : (k > i || k <= j);
        if (!stays) {
            g_fmc_files[i] = g_fmc_files[j];
            i = j;
        }
    }
    g_fmc_files[i].mount = 0u;
    --g_fmc_files_used;
}

static void fmc_delete_locked(uint32_t i)
{
    fmc_mark_frame_locked(g_fmc[i].phys, false);
    const uint32_t f = fmc_file_slot_locked(g_fmc[i].mount, g_fmc[i].id);
    if (g_fmc_files[f].mount != 0u && --g_fmc_files[f].pages == 0u) {
        fmc_file_delete_locked(f);
    }

    uint32_t j = i;
    for (;;) {
        j = (j + 1u) & FMC_MASK;
        if (g_fmc[j].mount == 0u) {
            break;
        }
        const uint32_t k = fmc_hash(g_fmc[j].mount, g_fmc[j].id, g_fmc[j].page);

        const int stays = (i <= j) ? (k > i && k <= j) : (k > i || k <= j);
        if (!stays) {
            g_fmc[i] = g_fmc[j];
            i = j;
        }
    }
    g_fmc[i].mount = 0u;
    --g_fmc_used;
}

static uint64_t fmc_reclaim_locked(uint64_t target)
{
    const uint64_t t0 = timer_monotonic_ns();
    uint64_t freed = 0;
    uint32_t i = g_fmc_hand;
    for (uint32_t seen = 0; seen < 2u * FMC_SIZE && freed < target;) {
        if (g_fmc[i].mount != 0u && pmm_page_ref_get(g_fmc[i].phys) <= 1u) {
            if (g_fmc[i].recent == 0u) {
                free_page((void *)(uintptr_t)g_fmc[i].phys);
                fmc_delete_locked(i);
                ++freed;
                continue;
            }
            g_fmc[i].recent = 0u;
        }
        i = (i + 1u) & FMC_MASK;
        ++seen;
    }
    g_fmc_hand = i;
    ++g_fmc_stat_sweeps;
    g_fmc_stat_freed += freed;
    g_fmc_stat_sweep_ns += timer_monotonic_ns() - t0;
    return freed;
}

static const vfs_content_watch_t g_fmc_watch;

static int fmc_ready(void)
{
    if (g_fmc != NULL) {
        return 1;
    }
    if (g_fmc_failed) {
        return 0;
    }
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_fmc_lock);
    if (g_fmc == NULL && !g_fmc_failed) {
        const uint32_t pages = (uint32_t)((FMC_SIZE * sizeof(fmc_entry_t)) / PAGE_SIZE);
        const uint32_t file_pages =
            (uint32_t)((FMC_FILE_SIZE * sizeof(fmc_file_t)) / PAGE_SIZE);
        fmc_entry_t *t = (fmc_entry_t *)alloc_contiguous_pages(pages, 1u);
        fmc_file_t *ft = (fmc_file_t *)alloc_contiguous_pages(file_pages, 1u);
        if (t == NULL || ft == NULL) {
            if (t != NULL) pmm_free_pages(t, pages);
            if (ft != NULL) pmm_free_pages(ft, file_pages);
            g_fmc_failed = 1u;
        } else {
            memset(t, 0, (size_t)pages * PAGE_SIZE);
            memset(ft, 0, (size_t)file_pages * PAGE_SIZE);
            g_fmc_files = ft;
            const uint64_t map_bytes = get_physical_address_pages() / 8u + 1u;
            g_fmc_frames = alloc_contiguous_pages((uint32_t)(map_bytes / PAGE_SIZE + 1u), 1u);
            if (g_fmc_frames != NULL) {
                memset(g_fmc_frames, 0, (size_t)map_bytes);
            }

            __atomic_store_n(&g_fmc, t, __ATOMIC_RELEASE);
            vfs_set_content_watch(&g_fmc_watch);
            memory_set_page_reclaimer(filemap_reclaim_shared_pages);
        }
    }
    spinlock_unlock(&g_fmc_lock);
    irq_restore(irq);
    return g_fmc != NULL;
}

static uint64_t fmc_get(uint64_t mount, uint64_t id, uint64_t page)
{
    uint64_t phys = 0;
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_fmc_lock);
    const uint32_t i = fmc_slot_locked(mount, id, page);
    if (g_fmc[i].mount != 0u) {
        phys = g_fmc[i].phys;
        g_fmc[i].recent = 1u;
        pmm_page_ref_inc(phys);
        ++g_fmc_stat_hits;
    }
    spinlock_unlock(&g_fmc_lock);
    irq_restore(irq);
    return phys;
}

static uint64_t fmc_put(uint64_t mount, uint64_t id, uint64_t page,
                        uint64_t frame, uint32_t gen)
{
    uint64_t out = 0;
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_fmc_lock);
    if (*fmc_gen_of(mount, id) != gen) {

        ++g_fmc_stat_stale;
        spinlock_unlock(&g_fmc_lock);
        irq_restore(irq);
        return 0;
    }
    uint32_t i = fmc_slot_locked(mount, id, page);
    if (g_fmc[i].mount == 0u && g_fmc_used >= FMC_LIMIT &&
        fmc_reclaim_locked(FMC_RECLAIM_MIN) > 0u) {
        i = fmc_slot_locked(mount, id, page);
    }
    uint32_t f = fmc_file_slot_locked(mount, id);
    if (g_fmc[i].mount != 0u) {
        out = g_fmc[i].phys;
        pmm_page_ref_inc(out);
    } else if (g_fmc_used < FMC_LIMIT &&
               (g_fmc_files[f].mount != 0u || g_fmc_files_used < FMC_FILE_LIMIT)) {
        g_fmc[i].mount = mount;
        g_fmc[i].id = id;
        g_fmc[i].page = (uint32_t)page;
        g_fmc[i].recent = 0u;
        g_fmc[i].phys = frame;
        fmc_mark_frame_locked(frame, true);
        ++g_fmc_used;
        if (g_fmc_files[f].mount == 0u) {
            g_fmc_files[f].mount = mount;
            g_fmc_files[f].id = id;
            g_fmc_files[f].pages = 0u;
            g_fmc_files[f].span = 0u;
            ++g_fmc_files_used;
        }
        ++g_fmc_files[f].pages;
        if (page >= g_fmc_files[f].span) {
            g_fmc_files[f].span = (uint32_t)page + 1u;
        }
        pmm_page_ref_inc(frame);
        out = frame;
        ++g_fmc_stat_inserts;
    } else {
        ++g_fmc_stat_full;
    }
    spinlock_unlock(&g_fmc_lock);
    irq_restore(irq);
    return out;
}

static void fmc_drop_pages(const vfs_driver_t *drv, uint64_t internal_id,
                           uint64_t first, uint64_t end)
{
    const uint64_t mount = (uint64_t)(uintptr_t)drv;
    if (g_fmc == NULL || mount == 0u) {
        return;
    }
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_fmc_lock);
    ++*fmc_gen_of(mount, internal_id);
    uint32_t f = fmc_file_slot_locked(mount, internal_id);
    const uint32_t span = g_fmc_files[f].mount != 0u ? g_fmc_files[f].span : 0u;
    if (end > span) {
        end = span;
    }
    for (uint64_t page = first; page < end; ++page) {
        const uint32_t i = fmc_slot_locked(mount, internal_id, page);
        if (g_fmc[i].mount == 0u) {
            continue;
        }
        const uint64_t phys = g_fmc[i].phys;
        const int last = g_fmc_files[f].pages == 1u;
        fmc_delete_locked(i);
        free_page((void *)(uintptr_t)phys);
        ++g_fmc_stat_dropped;
        if (last) {
            break;
        }
        f = fmc_file_slot_locked(mount, internal_id);
    }
    spinlock_unlock(&g_fmc_lock);
    irq_restore(irq);
}

static void fmc_file_changed(const vfs_driver_t *drv, uint64_t internal_id)
{
    fmc_drop_pages(drv, internal_id, 0u, UINT64_MAX);
}

static void fmc_file_written(const vfs_driver_t *drv, uint64_t internal_id,
                             uint64_t offset, uint32_t size)
{
    const uint64_t end = (offset + size + PAGE_SIZE - 1u) / PAGE_SIZE;
    fmc_drop_pages(drv, internal_id, offset / PAGE_SIZE, end);
}

static void fmc_balance(void)
{
    if (g_fmc == NULL) {
        return;
    }
    const uint64_t reserve = get_total_memory_pages() / FMC_RESERVE_DIVISOR;
    const uint64_t free_now = memory_free_pages();
    if (free_now >= reserve) {
        return;
    }
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_fmc_lock);
    (void)fmc_reclaim_locked(reserve - free_now + FMC_RECLAIM_MIN);
    spinlock_unlock(&g_fmc_lock);
    irq_restore(irq);
}

static uint32_t fmc_missing_run(uint64_t mount, uint64_t id, uint32_t first,
                                uint32_t want, uint32_t limit)
{
    uint32_t run = 0;
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_fmc_lock);
    if (first != 0u && want < limit &&
        g_fmc[fmc_slot_locked(mount, id, first - 1u)].mount != 0u) {
        want = limit;
    }
    while (run < want &&
           g_fmc[fmc_slot_locked(mount, id, (uint64_t)first + run)].mount == 0u) {
        ++run;
    }
    spinlock_unlock(&g_fmc_lock);
    irq_restore(irq);
    return run;
}

static uint64_t fmc_size_of(vfs_file_t *file)
{
    return file->fs_driver->get_file_size != NULL ? vfs_get_file_size(file) : file->size;
}

static bool fmc_fill(vfs_file_t *file, uint32_t first, uint32_t want)
{
    const uint64_t mount = (uint64_t)(uintptr_t)file->fs_driver;
    const uint64_t id = file->internal_id;
    const uint32_t gen = __atomic_load_n(fmc_gen_of(mount, id), __ATOMIC_ACQUIRE);
    const uint64_t file_size = fmc_size_of(file);
    const uint64_t file_pages = (file_size + PAGE_SIZE - 1u) / PAGE_SIZE;
    if (first >= file_pages) {
        return false;
    }
    uint32_t limit = FMC_READAHEAD_PAGES;
    if (limit > file_pages - first) limit = (uint32_t)(file_pages - first);
    if (want > limit) want = limit;

    uint32_t pages = fmc_missing_run(mount, id, first, want, limit);
    if (pages == 0u) {
        return true;
    }
    if (__atomic_add_fetch(&g_fmc_since_balance, pages, __ATOMIC_RELAXED) >=
        FMC_BALANCE_INTERVAL) {
        __atomic_store_n(&g_fmc_since_balance, 0u, __ATOMIC_RELAXED);
        fmc_balance();
    }

    uint8_t *frames = alloc_movable_pages(pages, &pages);
    if (frames == NULL) {
        return false;
    }

    const uint64_t offset = (uint64_t)first * PAGE_SIZE;
    const uint64_t span = (uint64_t)pages * PAGE_SIZE;
    const uint64_t bytes = span < file_size - offset ? span : file_size - offset;
    const uint64_t t0 = timer_monotonic_ns();
    const bool ok = vfs_read_at_direct(file, offset, frames, (uint32_t)bytes);
    __atomic_add_fetch(&g_fm_stat_faults, 1u, __ATOMIC_RELAXED);
    __atomic_add_fetch(&g_fm_stat_read_pages, pages, __ATOMIC_RELAXED);
    __atomic_add_fetch(&g_fm_stat_read_ns, timer_monotonic_ns() - t0, __ATOMIC_RELAXED);
    if (ok) {
        memset(frames + bytes, 0, (size_t)(span - bytes));
    }

    for (uint32_t i = 0; i < pages; ++i) {
        uint8_t *frame = frames + (uint64_t)i * PAGE_SIZE;
        const uint64_t kept =
            ok ? fmc_put(mount, id, (uint64_t)first + i, (uint64_t)(uintptr_t)frame, gen)
               : 0u;
        if (kept != 0u) {
            free_page((void *)(uintptr_t)kept);
        }
        if (kept != (uint64_t)(uintptr_t)frame) {
            free_page(frame);
        }
    }
    return ok;
}

static bool fmc_read(vfs_file_t *file, uint64_t offset, uint8_t *buffer,
                     uint32_t size)
{
    const uint64_t mount = (uint64_t)(uintptr_t)file->fs_driver;
    const uint64_t id = file->internal_id;
    if (offset + size > fmc_size_of(file)) {
        return vfs_read_at_direct(file, offset, buffer, size);
    }

    uint32_t done = 0;
    while (done < size) {
        const uint64_t at = offset + done;
        const uint32_t page = (uint32_t)(at / PAGE_SIZE);
        const uint32_t skip = (uint32_t)(at % PAGE_SIZE);
        uint32_t chunk = PAGE_SIZE - skip;
        if (chunk > size - done) chunk = size - done;

        uint64_t phys = fmc_get(mount, id, page);
        if (phys == 0u) {
            const uint32_t last = (uint32_t)((offset + size - 1u) / PAGE_SIZE);
            if (fmc_fill(file, page, last - page + 1u)) {
                phys = fmc_get(mount, id, page);
            }
        }
        if (phys == 0u) {
            return vfs_read_at_direct(file, at, buffer + done, size - done);
        }
        memcpy(buffer + done, (const uint8_t *)(uintptr_t)phys + skip, chunk);
        free_page((void *)(uintptr_t)phys);
        done += chunk;
    }
    return true;
}

static bool fmc_watching(const vfs_driver_t *drv)
{
    return g_fmc != NULL && drv != NULL &&
           (drv->media_kind == VFS_MEDIA_KIND_DISK ||
            drv->media_kind == VFS_MEDIA_KIND_OPTICAL);
}

static const vfs_content_watch_t g_fmc_watch = {
    .watching = fmc_watching,
    .changed  = fmc_file_changed,
    .written  = fmc_file_written,
    .read     = fmc_read,
};

uint64_t filemap_trim(uint64_t pages)
{
    if (g_fmc == NULL) {
        return 0;
    }
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_fmc_lock);
    const uint64_t freed = fmc_reclaim_locked(pages);
    spinlock_unlock(&g_fmc_lock);
    irq_restore(irq);
    return freed;
}

void filemap_visit_cached(uint64_t (*visit)(void *, uint64_t), void *context)
{
    for (uint32_t first = 0; g_fmc != NULL && first < FMC_SIZE; first += FMC_VISIT_ENTRIES) {
        const uint64_t irq = irq_save_disable();
        spinlock_lock(&g_fmc_lock);
        for (uint32_t i = first; i < first + FMC_VISIT_ENTRIES && i < FMC_SIZE; ++i) {
            const uint64_t target = g_fmc[i].mount != 0u ? visit(context, g_fmc[i].phys) : 0u;
            if (target != 0u) {
                fmc_mark_frame_locked(g_fmc[i].phys, false);
                fmc_mark_frame_locked(target, true);
                g_fmc[i].phys = target;
            }
        }
        spinlock_unlock(&g_fmc_lock);
        irq_restore(irq);
    }
}

uint64_t filemap_reclaim_shared_pages(void)
{
    return filemap_trim(FMC_SIZE);
}

uint64_t filemap_reclaimable_pages(void)
{
    static uint64_t counted_ns;
    static uint32_t counted;
    const uint64_t now = timer_monotonic_ns();
    const uint64_t last = __atomic_load_n(&counted_ns, __ATOMIC_ACQUIRE);
    if (last == 0u || now - last >= FMC_COUNT_TTL_NS) {
        uint32_t unmapped = 0;
        (void)filemap_debug_shared_pages(&unmapped);
        __atomic_store_n(&counted, unmapped, __ATOMIC_RELAXED);
        __atomic_store_n(&counted_ns, now, __ATOMIC_RELEASE);
    }
    return __atomic_load_n(&counted, __ATOMIC_RELAXED);
}

void filemap_debug_read_stats(uint64_t out[3])
{
    out[0] = g_fm_stat_faults;
    out[1] = g_fm_stat_read_pages;
    out[2] = g_fm_stat_read_ns;
}

void filemap_debug_cache_stats(uint64_t out[8])
{
    out[0] = g_fmc_stat_hits;
    out[1] = g_fmc_stat_inserts;
    out[2] = g_fmc_stat_full;
    out[3] = g_fmc_stat_sweeps;
    out[4] = g_fmc_stat_sweep_ns;
    out[5] = g_fmc_stat_freed;
    out[6] = g_fmc_stat_dropped;
    out[7] = g_fmc_stat_stale;
}

uint32_t filemap_debug_shared_pages(uint32_t *unmapped_out)
{
    uint32_t used = 0, unmapped = 0;
    if (g_fmc != NULL) {
        for (uint32_t i = 0; i < FMC_SIZE; ++i) {
            if (g_fmc[i].mount == 0u) continue;
            ++used;
            if (pmm_page_ref_get(g_fmc[i].phys) <= 1u) ++unmapped;
        }
    }
    if (unmapped_out != NULL) *unmapped_out = unmapped;
    return used;
}

static int filemap_present(uint64_t cr3, uint64_t va)
{
    if (paging_is_user_shadow_window(va)) {
        return paging_is_user_range_mapped(cr3, va, PAGE_SIZE);
    }
    return paging_page_is_held(cr3, va);
}

static int filemap_install(uint64_t cr3, uint64_t va, uint64_t phys,
                           uint64_t page_flags, int shared)
{
    int ok = 1;
    uint64_t map_irq = irq_save_disable();
    spinlock_lock(&g_filemap_fault_lock);
    if (filemap_present(cr3, va)) {
        free_page((void *)(uintptr_t)phys);
    } else if ((shared ? paging_map_user_page_cow(cr3, va, phys, page_flags)
                       : paging_map_user_page(cr3, va, phys, page_flags)) < 0) {
        free_page((void *)(uintptr_t)phys);
        ok = 0;
    } else {
        hal_mmu_invalidate_tlb((uintptr_t)va);
    }
    spinlock_unlock(&g_filemap_fault_lock);
    irq_restore(map_irq);
    return ok;
}

int filemap_register(int32_t pid, uint64_t start, uint64_t length,
                     int32_t file_handle, uint64_t file_offset,
                     uint64_t page_flags)
{
    if (pid < 0 || length == 0u) {
        return -1;
    }
    filemap_init_once();

    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_filemap_lock);
    int result = -1;
    for (uint32_t i = 0; i < FILEMAP_MAX; ++i) {
        if (g_filemaps[i].used == 0u) {
            g_filemap_owner1[i]       = (uint32_t)pid + 1u;
            g_filemaps[i].used        = 1u;
            g_filemaps[i].owner_pid   = pid;
            g_filemaps[i].start       = start;
            g_filemaps[i].length      = length;
            g_filemaps[i].file_handle = file_handle;
            g_filemaps[i].file_offset = file_offset;
            g_filemaps[i].page_flags  = page_flags;
            g_filemaps[i].seq         = ++g_filemap_seq;
            result = 0;
            break;
        }
    }
    spinlock_unlock(&g_filemap_lock);
    irq_restore(irq);
    return result;
}

int filemap_register_zero(int32_t pid, uint64_t start, uint64_t length)
{
    if (g_filemap_ready == 0u) {
        return 0;
    }

    int overlaps = 0;
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_filemap_lock);
    for (uint32_t i = 0; i < FILEMAP_MAX; ++i) {
        const filemap_t *m = &g_filemaps[i];
        if (g_filemap_owner1[i] != (uint32_t)pid + 1u || m->file_handle < 0) continue;
        if (start + length <= m->start || start >= m->start + m->length) continue;
        overlaps = 1;
        break;
    }
    spinlock_unlock(&g_filemap_lock);
    irq_restore(irq);

    if (!overlaps) {
        return 0;
    }
    return filemap_register(pid, start, length, -1, 0u, 0u);
}

int filemap_addr_is_file_backed(int32_t pid, uint64_t addr)
{
    if (g_filemap_ready == 0u) {
        return 0;
    }
    int file_backed = 0;
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_filemap_lock);
    for (uint32_t i = 0; i < FILEMAP_MAX; ++i) {
        const filemap_t *m = &g_filemaps[i];
        if (g_filemap_owner1[i] != (uint32_t)pid + 1u) continue;
        if (addr < m->start || addr >= m->start + m->length) continue;
        if (m->file_handle < 0) {

            file_backed = 0;
            break;
        }
        file_backed = 1;
    }
    spinlock_unlock(&g_filemap_lock);
    irq_restore(irq);
    return file_backed;
}

static int filemap_service_fault(int32_t pid, uint64_t cr3, uint64_t fault_addr)
{
    if (pid < 0 || cr3 == 0u || g_filemap_ready == 0u) {
        return 0;
    }

    uint64_t page = fault_addr & ~0xFFFULL;

    int32_t  handle = -1;
    uint64_t file_offset = 0;
    uint64_t page_flags = 0;
    uint64_t best_seq = 0;
    uint64_t window_end = 0;

    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_filemap_lock);
    for (uint32_t i = 0; i < FILEMAP_MAX; ++i) {
        const filemap_t *m = &g_filemaps[i];
        if (g_filemap_owner1[i] != (uint32_t)pid + 1u) continue;
        if (page < m->start || page >= m->start + m->length) continue;
        if (m->seq < best_seq) continue;
        best_seq    = m->seq;
        handle      = m->file_handle;
        file_offset = m->file_offset + (page - m->start);
        page_flags  = m->page_flags;
        window_end  = m->start + m->length;
    }

    if (handle >= 0) {
        uint64_t cap = page + (uint64_t)FILEMAP_READAHEAD_PAGES * PAGE_SIZE;
        if (window_end > cap) window_end = cap;
        for (uint32_t i = 0; i < FILEMAP_MAX; ++i) {
            const filemap_t *m = &g_filemaps[i];
            if (g_filemap_owner1[i] != (uint32_t)pid + 1u) continue;
            if (m->seq <= best_seq) continue;
            if (m->start > page && m->start < window_end) {
                window_end = m->start;
            }
        }
    }
    spinlock_unlock(&g_filemap_lock);
    irq_restore(irq);

    if (handle < 0) {

        return 0;
    }

    vma_t area;
    if (vma_find(pid, page, &area)) {
        page_flags = vma_page_flags(area.flags);
        if (window_end > area.end) window_end = area.end;
    }

    uint64_t share_mount = 0, share_id = 0;
    const vfs_file_t *mapped_file = syscall_file_mmap_file(handle);
    if (FILEMAP_SHARE_PAGES && mapped_file != NULL && fmc_ready() &&
        (file_offset & (PAGE_SIZE - 1u)) == 0u &&
        syscall_file_mmap_identity(handle, &share_mount, &share_id) &&
        vfs_content_generation(mapped_file) != 0u) {
        const uint64_t first_index = file_offset / PAGE_SIZE;
        uint64_t phys = fmc_get(share_mount, share_id, first_index);
        if (phys == 0u) {
            vfs_file_t file = *mapped_file;
            if (fmc_fill(&file, (uint32_t)first_index,
                         (uint32_t)((window_end - page) / PAGE_SIZE))) {
                phys = fmc_get(share_mount, share_id, first_index);
            }
        }
        if (phys != 0u) {
            if (!filemap_install(cr3, page, phys, page_flags, 1)) {
                return 0;
            }
            for (uint64_t va = page + PAGE_SIZE; va < window_end; va += PAGE_SIZE) {
                if (filemap_present(cr3, va)) break;
                phys = fmc_get(share_mount, share_id, first_index + (va - page) / PAGE_SIZE);
                if (phys == 0u || !filemap_install(cr3, va, phys, page_flags, 1)) break;
            }
            return 1;
        }
    }

    uint64_t pages = 1;
    while (page + pages * PAGE_SIZE < window_end &&
           pages < (uint64_t)FILEMAP_READAHEAD_PAGES &&
           !filemap_present(cr3, page + pages * PAGE_SIZE)) {
        ++pages;
    }

    uint32_t got_pages = 0;
    uint8_t *frames = alloc_movable_pages((uint32_t)pages, &got_pages);
    pages = got_pages;
    if (frames == NULL) {
        serial_write_string("[OS] [PF] file map: no free page\n");
        process_debug_memory_report("file-backed fault", 0);
        return 0;
    }

    memset(frames, 0, (size_t)(pages * PAGE_SIZE));

    const uint64_t read_t0 = timer_monotonic_ns();
    int64_t got = syscall_file_mmap_read(handle, file_offset, frames,
                                         (uint32_t)(pages * PAGE_SIZE));
    __atomic_add_fetch(&g_fm_stat_faults, 1u, __ATOMIC_RELAXED);
    __atomic_add_fetch(&g_fm_stat_read_pages, pages, __ATOMIC_RELAXED);
    __atomic_add_fetch(&g_fm_stat_read_ns, timer_monotonic_ns() - read_t0, __ATOMIC_RELAXED);
    if (got < 0) {
        pmm_free_pages(frames, (size_t)pages);
        return 0;
    }

    uint64_t map_irq = irq_save_disable();
    spinlock_lock(&g_filemap_fault_lock);
    int serviced = 0;
    for (uint64_t i = 0; i < pages; ++i) {
        uint64_t va = page + i * PAGE_SIZE;
        uint8_t *frame = frames + i * PAGE_SIZE;
        if (filemap_present(cr3, va)) {
            pmm_free_pages(frame, 1);
            if (i == 0u) serviced = 1;
            continue;
        }
        if (paging_map_user_page(cr3, va, (uint64_t)(uintptr_t)frame,
                                 page_flags) < 0) {

            pmm_free_pages(frame, (size_t)(pages - i));
            break;
        }

        hal_mmu_invalidate_tlb((uintptr_t)va);
        if (i == 0u) serviced = 1;
    }
    spinlock_unlock(&g_filemap_fault_lock);
    irq_restore(map_irq);
    return serviced;
}

int filemap_handle_fault(int32_t pid, uint64_t cr3, uint64_t fault_addr)
{
    const uint64_t before = vma_changes(pid);
    const int rc = filemap_service_fault(pid, cr3, fault_addr);
    if (rc > 0 && vma_changes(pid) != before) {
        const uint64_t page = fault_addr & ~((uint64_t)PAGE_SIZE - 1u);
        for (uint64_t va = page; va < page + FILEMAP_READAHEAD_PAGES * (uint64_t)PAGE_SIZE; va += PAGE_SIZE) {
            vma_t area;
            if (vma_find(pid, va, &area)) {
                (void)paging_protect_user_range(cr3, va, PAGE_SIZE, vma_page_flags(area.flags));
            }
        }
    }
    return rc;
}

void filemap_unregister_range(int32_t pid, uint64_t start, uint64_t length)
{
    if (pid < 0 || length == 0u || g_filemap_ready == 0u) {
        return;
    }
    uint64_t end = start + length;

    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_filemap_lock);
    for (uint32_t i = 0; i < FILEMAP_MAX; ++i) {
        filemap_t *m = &g_filemaps[i];
        if (g_filemap_owner1[i] != (uint32_t)pid + 1u) continue;

        if (m->start < start || m->start + m->length > end) continue;
        int32_t handle = m->file_handle;
        memset(m, 0, sizeof(*m));
        g_filemap_owner1[i] = 0u;
        spinlock_unlock(&g_filemap_lock);
        irq_restore(irq);
        syscall_file_mmap_release(handle);
        irq = irq_save_disable();
        spinlock_lock(&g_filemap_lock);
    }
    spinlock_unlock(&g_filemap_lock);
    irq_restore(irq);
}

int filemap_range_has_records(int32_t pid, uint64_t start, uint64_t end)
{
    if (pid < 0 || end <= start || g_filemap_ready == 0u) {
        return 0;
    }
    int found = 0;
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_filemap_lock);
    for (uint32_t i = 0; i < FILEMAP_MAX && !found; ++i) {
        const filemap_t *m = &g_filemaps[i];
        if (g_filemap_owner1[i] == (uint32_t)pid + 1u &&
            m->start < end && m->start + m->length > start) {
            found = 1;
        }
    }
    spinlock_unlock(&g_filemap_lock);
    irq_restore(irq);
    return found;
}

uint32_t filemap_debug_count(int32_t pid)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < FILEMAP_MAX; ++i) {
        if (g_filemap_owner1[i] != 0u &&
            (pid < 0 || g_filemap_owner1[i] == (uint32_t)pid + 1u)) {
            ++n;
        }
    }
    return n;
}

uint32_t filemap_debug_capacity(void)
{
    return FILEMAP_MAX;
}

void filemap_release_pid(int32_t pid)
{
    vma_release(pid);
    if (pid < 0 || g_filemap_ready == 0u) {
        return;
    }
    for (;;) {
        int32_t handle = -1;
        int found = 0;
        uint64_t irq = irq_save_disable();
        spinlock_lock(&g_filemap_lock);
        for (uint32_t i = 0; i < FILEMAP_MAX; ++i) {
            if (g_filemap_owner1[i] == (uint32_t)pid + 1u) {
                handle = g_filemaps[i].file_handle;
                memset(&g_filemaps[i], 0, sizeof(g_filemaps[i]));
                g_filemap_owner1[i] = 0u;
                found = 1;
                break;
            }
        }
        spinlock_unlock(&g_filemap_lock);
        irq_restore(irq);

        if (!found) {
            break;
        }
        if (handle >= 0) {
            syscall_file_mmap_release(handle);
        }
    }

    fmc_balance();
}

int filemap_clone_for_fork(int32_t parent_pid, int32_t child_pid)
{
    if (parent_pid < 0 || child_pid < 0) {
        return 0;
    }
    if (vma_clone(parent_pid, child_pid) < 0) {
        return -1;
    }
    if (g_filemap_ready == 0u) {
        return 0;
    }

    uint64_t after_seq = 0;
    for (;;) {
        filemap_t entry;
        entry.used = 0u;

        uint64_t irq = irq_save_disable();
        spinlock_lock(&g_filemap_lock);
        uint64_t best = 0;
        for (uint32_t i = 0; i < FILEMAP_MAX; ++i) {
            const filemap_t *m = &g_filemaps[i];
            if (g_filemap_owner1[i] != (uint32_t)parent_pid + 1u) continue;
            if (m->seq <= after_seq) continue;
            if (best != 0u && m->seq >= best) continue;
            best = m->seq;
            entry = *m;
        }
        spinlock_unlock(&g_filemap_lock);
        irq_restore(irq);

        if (entry.used == 0u) {
            return 0;
        }
        after_seq = entry.seq;

        int32_t handle = -1;
        if (entry.file_handle >= 0) {
            handle = syscall_file_mmap_reacquire(entry.file_handle);
            if (handle < 0) {
                filemap_release_pid(child_pid);
                return -1;
            }
        }
        if (filemap_register(child_pid, entry.start, entry.length,
                             handle, entry.file_offset,
                             entry.page_flags) < 0) {
            if (handle >= 0) syscall_file_mmap_release(handle);
            filemap_release_pid(child_pid);
            return -1;
        }
    }
    return 0;
}
