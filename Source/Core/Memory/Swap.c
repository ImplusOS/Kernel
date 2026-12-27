#include "Swap.h"

#include "Core/Process/Cgroup.h"
#include "Core/Memory/FileMap.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Timer/Timer.h"
#include "Debug/Serial/Serial.h"
#include "MMU/Paging.h"
#include "Kernel/Config.h"
#include "MemoryManagement/Memory.h"
#include "SMP/SMP.h"
#include <stddef.h>
#include <string.h>

#define SWAP_CLAIM_WAIT_NS (20ull * 1000ull * 1000ull)
#define SWAP_CLAIM_PAUSES 1000u
#define SWAP_NO_INDEX UINT32_MAX
#define SWAP_CLASS_COUNT 12u
#define SWAP_LARGEST_CHUNK 2048u
#define SWAP_STORED_MAX 3072u
#define SWAP_BATCH 64u
#define SWAP_SCAN_NORMAL 4096u
#define SWAP_SCAN_URGENT 262144u
#define SWAP_LOW_DIVISOR 32u
#define SWAP_LOW_MIN 1024u
#define SWAP_LOW_MAX 16384u
#define SWAP_WAIT_TURNS 16u
#define SWAP_DROPPED_MAX 512u
#define SWAP_RESCUE_WAIT_NS (50ull * 1000ull * 1000ull)
#define SWAP_REST_NS (5ull * 1000ull * 1000ull)
#define SWAP_REST_MOST_NS (1000ull * 1000ull * 1000ull)
#define SWAP_REST_SHARE 4u
#define SWAP_POOR_YIELD (SWAP_BATCH / 8u)
#define SWAP_LAST_PAGES 64u
#define SWAP_LAST_TURNS 4u
#define SWAP_ROUNDS_TO_EVICT 3u
#define SWAP_RESERVE 64u
#define SWAP_TRIM_PAUSE_NS (100ull * 1000ull * 1000ull)

#define LZ_HASH_BITS 11u
#define LZ_MIN_MATCH 4u
#define LZ_TAIL 12u

typedef struct {
    uint32_t page;
    uint16_t size;
    uint16_t chunk;
} swap_part_t;

typedef struct {
    swap_part_t part[2];
    uint32_t refs;
    uint32_t next;
    uint32_t cgroup;
} swap_slot_t;

typedef struct {
    uint64_t frame;
    uint32_t used;
    uint32_t prev;
    uint32_t next;
    uint32_t class_index;
} swap_pool_page_t;

typedef struct {
    uint8_t **blocks;
    uint32_t item_size;
    uint32_t per_block;
    uint32_t limit;
    uint32_t count;
    uint32_t free_head;
} swap_table_t;

static const uint8_t g_chunks_per_page[SWAP_CLASS_COUNT] = {
    32u, 21u, 16u, 12u, 10u, 8u, 7u, 6u, 5u, 4u, 3u, 2u,
};

static spinlock_t g_swap_lock;
static swap_table_t g_slots;
static swap_table_t g_pool;
static uint32_t g_class_head[SWAP_CLASS_COUNT];
static bool g_swap_ready;
static uint64_t g_slots_used;
static uint64_t g_zero_used;
static uint64_t g_pool_pages;
static uint64_t g_reserve[SWAP_RESERVE];
static uint32_t g_reserve_count;
static uint64_t g_pages_out;
static uint64_t g_pages_in;

static uint8_t g_store_buffer[SWAP_STORED_MAX];
static uint8_t g_load_buffer[SWAP_STORED_MAX];
static uint16_t g_lz_hash[1u << LZ_HASH_BITS];

static volatile uint32_t g_balancing;
static uint8_t g_waiting[OS_CONFIG_SMP_MAX_CPUS];
static uint64_t g_evicted_space;
static int32_t g_evicted_pid = -1;
static uint64_t g_dropped_pages;
static bool g_any_frame_helps;
static uint32_t g_evicted_group;
static uint64_t g_low;
static uint64_t g_high;
static uint64_t g_urgent;
static int32_t g_cursor;
static uint64_t g_trim_after_ns;
static uint64_t g_rest_until_ns;

static uint32_t lz_load32(const uint8_t *at)
{
    uint32_t value;
    memcpy(&value, at, sizeof(value));
    return value;
}

static uint32_t lz_put_length(uint8_t *out, uint32_t rest)
{
    uint32_t n = 0;
    while (rest >= 255u) {
        out[n++] = 255u;
        rest -= 255u;
    }
    out[n++] = (uint8_t)rest;
    return n;
}

static uint32_t lz_put_sequence(uint8_t *out, uint32_t at, uint32_t cap,
                                const uint8_t *literals, uint32_t literal_count,
                                uint32_t offset, uint32_t match)
{
    if (at + literal_count + literal_count / 255u + match / 255u + 5u > cap) {
        return 0u;
    }
    const uint32_t extra = match != 0u ? match - LZ_MIN_MATCH : 0u;
    out[at++] = (uint8_t)(((literal_count < 15u ? literal_count : 15u) << 4) |
                          (extra < 15u ? extra : 15u));
    if (literal_count >= 15u) {
        at += lz_put_length(out + at, literal_count - 15u);
    }
    memcpy(out + at, literals, literal_count);
    at += literal_count;
    if (match == 0u) {
        return at;
    }
    out[at++] = (uint8_t)offset;
    out[at++] = (uint8_t)(offset >> 8);
    if (extra >= 15u) {
        at += lz_put_length(out + at, extra - 15u);
    }
    return at;
}

static uint32_t lz_compress(const uint8_t *in, uint8_t *out, uint32_t cap)
{
    uint32_t pos = 0, anchor = 0, at = 0, misses = 0;
    memset(g_lz_hash, 0, sizeof(g_lz_hash));
    while (pos + LZ_TAIL <= PAGE_SIZE) {
        const uint32_t sequence = lz_load32(in + pos);
        const uint32_t hash = (sequence * 2654435761u) >> (32u - LZ_HASH_BITS);
        const uint32_t candidate = g_lz_hash[hash];
        g_lz_hash[hash] = (uint16_t)pos;
        if (candidate >= pos || lz_load32(in + candidate) != sequence) {
            pos += 1u + (misses++ >> 5);
            continue;
        }
        misses = 0;
        uint32_t match = LZ_MIN_MATCH;
        while (pos + match < PAGE_SIZE && in[candidate + match] == in[pos + match]) {
            ++match;
        }
        at = lz_put_sequence(out, at, cap, in + anchor, pos - anchor, pos - candidate, match);
        if (at == 0u) {
            return 0u;
        }
        pos += match;
        anchor = pos;
    }
    return lz_put_sequence(out, at, cap, in + anchor, (uint32_t)PAGE_SIZE - anchor, 0u, 0u);
}

static int lz_get_length(const uint8_t *in, uint32_t size, uint32_t *at, uint32_t *length)
{
    uint8_t byte;
    do {
        if (*at >= size || *length > PAGE_SIZE) {
            return -1;
        }
        byte = in[(*at)++];
        *length += byte;
    } while (byte == 255u);
    return 0;
}

static int lz_expand(const uint8_t *in, uint32_t size, uint8_t *out)
{
    uint32_t at = 0, pos = 0;
    while (at < size) {
        const uint8_t token = in[at++];
        uint32_t literal_count = token >> 4;
        if (literal_count == 15u && lz_get_length(in, size, &at, &literal_count) < 0) {
            return -1;
        }
        if (literal_count > size - at || literal_count > PAGE_SIZE - pos) {
            return -1;
        }
        memcpy(out + pos, in + at, literal_count);
        at += literal_count;
        pos += literal_count;
        if (at == size) {
            break;
        }
        if (size - at < 2u) {
            return -1;
        }
        const uint32_t offset = (uint32_t)in[at] | ((uint32_t)in[at + 1u] << 8);
        at += 2u;
        uint32_t match = token & 15u;
        if (match == 15u && lz_get_length(in, size, &at, &match) < 0) {
            return -1;
        }
        match += LZ_MIN_MATCH;
        if (offset == 0u || offset > pos || match > PAGE_SIZE - pos) {
            return -1;
        }
        for (uint32_t i = 0; i < match; ++i) {
            out[pos + i] = out[pos + i - offset];
        }
        pos += match;
    }
    return pos == PAGE_SIZE ? 0 : -1;
}

static bool page_is_zero(const void *page)
{
    const uint64_t *word = page;
    for (uint32_t i = 0; i < PAGE_SIZE / sizeof(*word); ++i) {
        if (word[i] != 0u) {
            return false;
        }
    }
    return true;
}

static bool table_init(swap_table_t *table, uint32_t item_size, uint64_t items)
{
    table->item_size = item_size;
    table->per_block = (uint32_t)PAGE_SIZE / item_size;
    table->free_head = SWAP_NO_INDEX;
    const uint64_t blocks = items / table->per_block + 1u;
    const uint64_t bytes = blocks * sizeof(*table->blocks);
    const uint32_t pages = (uint32_t)((bytes + PAGE_SIZE - 1u) / PAGE_SIZE);
    table->blocks = alloc_contiguous_pages(pages, 1u);
    if (table->blocks == NULL) {
        return false;
    }
    memset(table->blocks, 0, (size_t)pages * PAGE_SIZE);
    table->limit = (uint32_t)(blocks * table->per_block);
    return true;
}

static void *table_at(const swap_table_t *table, uint32_t index)
{
    return table->blocks[index / table->per_block] +
           (size_t)(index % table->per_block) * table->item_size;
}

static uint64_t frame_for_store_locked(void)
{
    void *frame = alloc_user_frame();
    if (frame != NULL) {
        return (uint64_t)(uintptr_t)frame;
    }
    return g_reserve_count != 0u ? g_reserve[--g_reserve_count] : 0u;
}

static bool table_grow(swap_table_t *table)
{
    if (table->count == table->limit) {
        return false;
    }
    uint8_t **block = &table->blocks[table->count / table->per_block];
    if (*block == NULL) {
        const uint64_t frame = frame_for_store_locked();
        if (frame == 0u) {
            return false;
        }
        *block = user_page_ptr(frame);
    }
    return true;
}

static swap_slot_t *slot_at(uint64_t slot)
{
    if (slot == SWAP_ZERO_SLOT || slot > g_slots.count) {
        return NULL;
    }
    swap_slot_t *item = table_at(&g_slots, (uint32_t)slot - 1u);
    return item->refs != 0u ? item : NULL;
}

static swap_pool_page_t *pool_page_at(uint32_t index)
{
    return table_at(&g_pool, index);
}

static uint32_t class_chunk(uint32_t class_index)
{
    return (uint32_t)PAGE_SIZE / g_chunks_per_page[class_index];
}

static uint32_t class_for(uint32_t size)
{
    uint32_t class_index = 0;
    while (class_chunk(class_index) < size) {
        ++class_index;
    }
    return class_index;
}

static uint32_t class_full_mask(uint32_t class_index)
{
    const uint32_t chunks = g_chunks_per_page[class_index];
    return chunks == 32u ? UINT32_MAX : (1u << chunks) - 1u;
}

static void class_link(uint32_t index)
{
    swap_pool_page_t *page = pool_page_at(index);
    page->prev = SWAP_NO_INDEX;
    page->next = g_class_head[page->class_index];
    if (page->next != SWAP_NO_INDEX) {
        pool_page_at(page->next)->prev = index;
    }
    g_class_head[page->class_index] = index;
}

static void class_unlink(uint32_t index)
{
    swap_pool_page_t *page = pool_page_at(index);
    if (page->prev != SWAP_NO_INDEX) {
        pool_page_at(page->prev)->next = page->next;
    } else {
        g_class_head[page->class_index] = page->next;
    }
    if (page->next != SWAP_NO_INDEX) {
        pool_page_at(page->next)->prev = page->prev;
    }
}

static bool class_add_page_locked(uint32_t class_index)
{
    if (g_pool.free_head == SWAP_NO_INDEX && !table_grow(&g_pool)) {
        return false;
    }
    const uint64_t frame = frame_for_store_locked();
    if (frame == 0u) {
        return false;
    }
    uint32_t index = g_pool.free_head;
    if (index != SWAP_NO_INDEX) {
        g_pool.free_head = pool_page_at(index)->next;
    } else {
        index = g_pool.count++;
    }
    swap_pool_page_t *page = pool_page_at(index);
    page->frame = frame;
    page->used = 0u;
    page->class_index = class_index;
    class_link(index);
    ++g_pool_pages;
    return true;
}

static uint8_t *chunk_ptr(const swap_part_t *part)
{
    const swap_pool_page_t *page = pool_page_at(part->page);
    return (uint8_t *)user_page_ptr(page->frame) +
           (size_t)part->chunk * class_chunk(page->class_index);
}

static bool part_store_locked(swap_part_t *part, const uint8_t *data, uint32_t size)
{
    const uint32_t class_index = class_for(size);
    if (g_class_head[class_index] == SWAP_NO_INDEX && !class_add_page_locked(class_index)) {
        return false;
    }
    const uint32_t index = g_class_head[class_index];
    swap_pool_page_t *page = pool_page_at(index);
    const uint32_t chunk = (uint32_t)__builtin_ctz(~page->used);
    page->used |= 1u << chunk;
    if (page->used == class_full_mask(class_index)) {
        class_unlink(index);
    }
    part->page = index;
    part->chunk = (uint16_t)chunk;
    part->size = (uint16_t)size;
    memcpy(chunk_ptr(part), data, size);
    return true;
}

static void part_free_locked(const swap_part_t *part)
{
    if (part->size == 0u) {
        return;
    }
    swap_pool_page_t *page = pool_page_at(part->page);
    const bool was_full = page->used == class_full_mask(page->class_index);
    page->used &= ~(1u << part->chunk);
    if (page->used != 0u) {
        if (was_full) {
            class_link(part->page);
        }
        return;
    }
    if (!was_full) {
        class_unlink(part->page);
    }
    free_page((void *)(uintptr_t)page->frame);
    page->next = g_pool.free_head;
    g_pool.free_head = part->page;
    --g_pool_pages;
}

static uint64_t slot_store_locked(const uint8_t *data, uint32_t size)
{
    if (g_slots.free_head == SWAP_NO_INDEX && !table_grow(&g_slots)) {
        return SWAP_NO_ROOM;
    }
    swap_part_t part[2] = {0};
    const uint32_t first = size < SWAP_LARGEST_CHUNK ? size : SWAP_LARGEST_CHUNK;
    if (!part_store_locked(&part[0], data, first)) {
        return SWAP_NO_ROOM;
    }
    if (size > first && !part_store_locked(&part[1], data + first, size - first)) {
        part_free_locked(&part[0]);
        return SWAP_NO_ROOM;
    }
    uint32_t index = g_slots.free_head;
    if (index != SWAP_NO_INDEX) {
        g_slots.free_head = ((swap_slot_t *)table_at(&g_slots, index))->next;
    } else {
        index = g_slots.count++;
    }
    swap_slot_t *slot = table_at(&g_slots, index);
    slot->part[0] = part[0];
    slot->part[1] = part[1];
    slot->refs = 1u;
    ++g_slots_used;
    return (uint64_t)index + 1u;
}

uint64_t swap_store(const void *page, uint64_t frame)
{
    if (!cgroup_may_store(frame)) {
        return SWAP_NO_ROOM;
    }
    if (page_is_zero(page)) {
        __atomic_add_fetch(&g_zero_used, 1u, __ATOMIC_RELAXED);
        ++g_pages_out;
        return SWAP_ZERO_SLOT;
    }
    const uint32_t size = lz_compress(page, g_store_buffer, sizeof(g_store_buffer));
    if (size == 0u) {
        return SWAP_NONE;
    }
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_swap_lock);
    const uint64_t slot = slot_store_locked(g_store_buffer, size);
    spinlock_unlock(&g_swap_lock);
    irq_restore(irq);
    if (slot != SWAP_NO_ROOM) {
        slot_at(slot)->cgroup = cgroup_charge_stored(frame, size);
        ++g_pages_out;
    }
    return slot;
}

void swap_take_frame(uint64_t frame)
{
    bool kept = false;
    if (pmm_page_ref_get(frame) <= 1u && !filemap_frame_is_cached(frame)) {
        const uint64_t irq = irq_save_disable();
        spinlock_lock(&g_swap_lock);
        if (g_reserve_count < SWAP_RESERVE) {
            cgroup_uncharge_frame(frame);
            g_reserve[g_reserve_count++] = frame;
            kept = true;
        }
        spinlock_unlock(&g_swap_lock);
        irq_restore(irq);
    }
    if (!kept) {
        free_page((void *)(uintptr_t)frame);
    }
}

int swap_load(uint64_t slot, void *page)
{
    if (slot == SWAP_ZERO_SLOT) {
        memset(page, 0, PAGE_SIZE);
        __atomic_add_fetch(&g_pages_in, 1u, __ATOMIC_RELAXED);
        return 0;
    }
    int rc = -1;
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_swap_lock);
    const swap_slot_t *item = slot_at(slot);
    if (item != NULL) {
        const uint32_t first = item->part[0].size;
        const uint32_t second = item->part[1].size;
        memcpy(g_load_buffer, chunk_ptr(&item->part[0]), first);
        if (second != 0u) {
            memcpy(g_load_buffer + first, chunk_ptr(&item->part[1]), second);
        }
        rc = lz_expand(g_load_buffer, first + second, page);
    }
    spinlock_unlock(&g_swap_lock);
    irq_restore(irq);
    if (rc == 0) {
        __atomic_add_fetch(&g_pages_in, 1u, __ATOMIC_RELAXED);
    }
    return rc;
}

void swap_retain(uint64_t slot)
{
    if (slot == SWAP_ZERO_SLOT) {
        __atomic_add_fetch(&g_zero_used, 1u, __ATOMIC_RELAXED);
        return;
    }
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_swap_lock);
    swap_slot_t *item = slot_at(slot);
    if (item != NULL) {
        ++item->refs;
    }
    spinlock_unlock(&g_swap_lock);
    irq_restore(irq);
}

void swap_release(uint64_t slot)
{
    if (slot == SWAP_ZERO_SLOT) {
        __atomic_sub_fetch(&g_zero_used, 1u, __ATOMIC_RELAXED);
        return;
    }
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_swap_lock);
    swap_slot_t *item = slot_at(slot);
    if (item != NULL && --item->refs == 0u) {
        cgroup_uncharge_stored(item->cgroup, (uint32_t)item->part[0].size + item->part[1].size);
        part_free_locked(&item->part[0]);
        part_free_locked(&item->part[1]);
        item->next = g_slots.free_head;
        g_slots.free_head = (uint32_t)slot - 1u;
        --g_slots_used;
    }
    spinlock_unlock(&g_swap_lock);
    irq_restore(irq);
}

void swap_get_stats(swap_stats_t *out)
{
    out->total_pages = g_swap_ready ? get_total_memory_pages() : 0u;
    out->used_pages = __atomic_load_n(&g_slots_used, __ATOMIC_RELAXED) +
                      __atomic_load_n(&g_zero_used, __ATOMIC_RELAXED);
    if (out->used_pages > out->total_pages) {
        out->used_pages = out->total_pages;
    }
    out->pool_pages = __atomic_load_n(&g_pool_pages, __ATOMIC_RELAXED);
    out->pages_out = __atomic_load_n(&g_pages_out, __ATOMIC_RELAXED);
    out->pages_in = __atomic_load_n(&g_pages_in, __ATOMIC_RELAXED);
}

void swap_init(void)
{
    const uint64_t total = get_total_memory_pages();
    for (uint32_t i = 0; i < SWAP_CLASS_COUNT; ++i) {
        g_class_head[i] = SWAP_NO_INDEX;
    }
    if (!table_init(&g_slots, sizeof(swap_slot_t), total) ||
        !table_init(&g_pool, sizeof(swap_pool_page_t), total)) {
        serial_write_string("[OS] [swap] no memory for the tables\n");
        return;
    }
    g_low = total / SWAP_LOW_DIVISOR;
    if (g_low < SWAP_LOW_MIN) g_low = SWAP_LOW_MIN;
    if (g_low > SWAP_LOW_MAX) g_low = SWAP_LOW_MAX;
    g_high = g_low + g_low / 4u;
    g_urgent = g_low / 2u;
    __atomic_store_n(&g_swap_ready, true, __ATOMIC_RELEASE);
}

void swap_wait_for_space(uint64_t space)
{
    while (__atomic_load_n(&g_evicted_space, __ATOMIC_SEQ_CST) == space) {
        smp_tlb_poll();
        hal_cpu_pause();
    }
}

static uint64_t pages_for_everyone(void)
{
    const uint64_t all = memory_free_pages();
    const uint64_t user_only = memory_free_user_only_pages();
    const uint64_t general = all > user_only ? all - user_only : 0u;
    return all < 2u * general ? all : 2u * general;
}

bool swap_wants_frame(uint64_t phys)
{
    if (g_evicted_group != CGROUP_ROOT) {
        return cgroup_owns_frame(g_evicted_group, phys);
    }
    return g_any_frame_helps || pmm_page_is_user_only(phys) == 0;
}

static void trim_file_cache(uint64_t pages)
{
    const uint64_t now = timer_monotonic_ns();
    if (now < g_trim_after_ns) {
        return;
    }
    if (filemap_trim(pages) < pages) {
        g_trim_after_ns = now + SWAP_TRIM_PAUSE_NS;
    }
}

bool swap_may_drop_file_page(uint64_t va)
{
    if (!filemap_addr_is_file_backed(g_evicted_pid, va)) {
        return false;
    }
    ++g_dropped_pages;
    return true;
}

static void free_dropped_pages(void)
{
    if (g_dropped_pages != 0u) {
        (void)filemap_trim(g_dropped_pages);
        g_dropped_pages = 0u;
    }
}

static uint64_t evict_from(process_swap_claim_t *claim, uint64_t pages, uint64_t *scan)
{
    const uint64_t before = *claim->hand;
    g_evicted_pid = claim->pid;
    const uint64_t out = paging_swap_out(claim->space, claim->hand, pages, scan);
    if (*claim->hand <= before) {
        g_cursor = claim->pid + 1;
    }
    __atomic_store_n(&g_evicted_space, 0u, __ATOMIC_SEQ_CST);
    process_swap_unclaim(claim);
    return out;
}

static bool eviction_rests(void)
{
    return timer_monotonic_ns() < g_rest_until_ns;
}

static void rest_after(uint64_t started_ns)
{
    const uint64_t now = timer_monotonic_ns();
    uint64_t rest = (now - started_ns) * SWAP_REST_SHARE;
    rest = rest < SWAP_REST_NS ? SWAP_REST_NS : rest;
    g_rest_until_ns = now + (rest > SWAP_REST_MOST_NS ? SWAP_REST_MOST_NS : rest);
}

static uint64_t evict_pages(uint64_t pages, bool caller_is_clean, bool urgent, uint32_t group)
{
    const process_swap_scope_t scope = { .group = group, .urgent = urgent };
    const uint64_t started_ns = timer_monotonic_ns();
    g_any_frame_helps = memory_free_user_only_pages() < g_urgent;
    uint64_t out = 0;
    uint64_t scan = urgent ? SWAP_SCAN_URGENT : SWAP_SCAN_NORMAL;
    const int32_t first = g_cursor;
    for (uint32_t turn = 0; out < pages && scan != 0u && turn < 2u * SWAP_BATCH; ++turn) {
        process_swap_claim_t claim;
        if (!process_swap_claim(&claim, g_cursor, caller_is_clean, &scope, &g_evicted_space)) {
            break;
        }
        out += evict_from(&claim, pages - out, &scan);
        if (!urgent && turn != 0u && g_cursor == first) {
            break;
        }
    }
    if (out == 0u && caller_is_clean && cgroup_holds(group, cgroup_current())) {
        process_swap_claim_t claim;
        if (process_swap_claim_own(&claim, &g_evicted_space)) {
            scan = urgent ? SWAP_SCAN_URGENT : SWAP_SCAN_NORMAL;
            out = evict_from(&claim, pages, &scan);
        }
    }
    if (g_dropped_pages >= SWAP_DROPPED_MAX) {
        free_dropped_pages();
    }
    if (out == 0u && scan != 0u) {
        free_dropped_pages();
    }
    if (group == CGROUP_ROOT && out < SWAP_POOR_YIELD && (urgent || scan != 0u)) {
        rest_after(started_ns);
    }
    return out;
}

static bool balance_begin(void)
{
    return __atomic_load_n(&g_swap_ready, __ATOMIC_ACQUIRE) &&
           __atomic_exchange_n(&g_balancing, 1u, __ATOMIC_SEQ_CST) == 0u;
}

static void balance_end(void)
{
    __atomic_store_n(&g_balancing, 0u, __ATOMIC_SEQ_CST);
}

static void visit_pool_pages(uint64_t (*visit)(void *, uint64_t), void *context)
{
    for (uint32_t i = 0; i < g_pool.count; ++i) {
        const uint64_t irq = irq_save_disable();
        spinlock_lock(&g_swap_lock);
        swap_pool_page_t *page = pool_page_at(i);
        const uint64_t frame = page != NULL && page->used != 0u ? page->frame : 0u;
        const uint64_t target = frame != 0u ? visit(context, frame) : 0u;
        if (target != 0u) {
            page->frame = target;
        }
        spinlock_unlock(&g_swap_lock);
        irq_restore(irq);
    }
}

static void visit_reserve(uint64_t (*visit)(void *, uint64_t), void *context)
{
    for (uint32_t i = 0; i < SWAP_RESERVE; ++i) {
        const uint64_t irq = irq_save_disable();
        spinlock_lock(&g_swap_lock);
        const uint64_t target = i < g_reserve_count ? visit(context, g_reserve[i]) : 0u;
        if (target != 0u) {
            g_reserve[i] = target;
        }
        spinlock_unlock(&g_swap_lock);
        irq_restore(irq);
    }
}

static void visit_claimed(process_swap_claim_t *claim, uint64_t (*visit)(void *, uint64_t),
                          void *context)
{
    paging_visit_private_pages(claim->space, visit, context);
    __atomic_store_n(&g_evicted_space, 0u, __ATOMIC_SEQ_CST);
    process_swap_unclaim(claim);
}

void swap_visit_movable(uint64_t (*visit)(void *, uint64_t), void *context)
{
    process_swap_claim_t claim;
    bool own_seen = false;
    for (int32_t next = 0; process_swap_claim(&claim, next, true, NULL, &g_evicted_space);) {
        const bool wrapped = claim.pid < next;
        if (wrapped) {
            __atomic_store_n(&g_evicted_space, 0u, __ATOMIC_SEQ_CST);
            process_swap_unclaim(&claim);
            break;
        }
        next = claim.pid + 1;
        own_seen = own_seen || claim.space == paging_get_active_cr3();
        visit_claimed(&claim, visit, context);
    }
    if (!own_seen && process_swap_claim_own(&claim, &g_evicted_space)) {
        visit_claimed(&claim, visit, context);
    }
    visit_pool_pages(visit, context);
    visit_reserve(visit, context);
    filemap_visit_cached(visit, context);
}

static bool claim_process(process_swap_claim_t *claim, int32_t pid)
{
    if (pid == process_get_current_pid()) {
        return process_swap_claim_own(claim, &g_evicted_space);
    }
    const uint64_t deadline = timer_monotonic_ns() + SWAP_CLAIM_WAIT_NS;
    do {
        if (process_swap_claim(claim, pid, true, NULL, &g_evicted_space)) {
            if (claim->pid == pid) {
                return true;
            }
            __atomic_store_n(&g_evicted_space, 0u, __ATOMIC_SEQ_CST);
            process_swap_unclaim(claim);
        }
        for (uint32_t i = 0; i < SWAP_CLAIM_PAUSES; ++i) {
            smp_tlb_poll();
            hal_cpu_pause();
        }
    } while (timer_monotonic_ns() < deadline);
    return false;
}

bool swap_visit_process(int32_t pid, uint64_t (*visit)(void *, uint64_t), void *context)
{
    process_swap_claim_t claim;
    if (!claim_process(&claim, pid)) {
        return false;
    }
    visit_claimed(&claim, visit, context);
    return true;
}

bool swap_cpu_is_waiting(uint32_t cpu)
{
    return __atomic_load_n(&g_waiting[cpu], __ATOMIC_SEQ_CST) != 0u;
}

static void wait_for_balance(void)
{
    uint8_t *waiting = &g_waiting[smp_get_current_cpu_id()];
    do {
        __atomic_store_n(waiting, 1u, __ATOMIC_SEQ_CST);
        while (__atomic_load_n(&g_balancing, __ATOMIC_SEQ_CST) != 0u) {
            smp_tlb_poll();
            hal_cpu_pause();
        }
        __atomic_store_n(waiting, 0u, __ATOMIC_SEQ_CST);
    } while (__atomic_load_n(&g_balancing, __ATOMIC_SEQ_CST) != 0u);
}

bool swap_exclusive_begin(void)
{
    if (!__atomic_load_n(&g_swap_ready, __ATOMIC_ACQUIRE)) {
        return false;
    }
    while (!balance_begin()) {
        const uint64_t irq = irq_save_disable();
        wait_for_balance();
        irq_restore(irq);
    }
    return true;
}

void swap_exclusive_end(void)
{
    balance_end();
}

uint64_t swap_shrink_group(uint32_t group, uint64_t pages)
{
    uint64_t out = 0u;
    if (!swap_exclusive_begin()) {
        return 0u;
    }
    g_evicted_group = group;
    for (uint32_t idle = 0u; out < pages && idle < SWAP_ROUNDS_TO_EVICT;) {
        const uint64_t wanted = pages - out < SWAP_BATCH ? pages - out : SWAP_BATCH;
        const uint64_t got = evict_pages(wanted, true, true, group);
        idle = got == 0u ? idle + 1u : 0u;
        out += got;
    }
    g_evicted_group = CGROUP_ROOT;
    balance_end();
    return out;
}

void swap_balance(void)
{
    cgroup_memory_balance();
    for (uint32_t turn = 0; turn < SWAP_WAIT_TURNS; ++turn) {
        const uint64_t free_pages = pages_for_everyone();
        if (free_pages >= g_low) {
            return;
        }
        if (balance_begin()) {
            trim_file_cache(g_high - free_pages);
            const uint64_t left = pages_for_everyone();
            if (left < g_low && !eviction_rests()) {
                (void)evict_pages(SWAP_BATCH, true, left < g_urgent, CGROUP_ROOT);
            }
            balance_end();
            return;
        }
        if (free_pages >= g_urgent || !g_swap_ready) {
            return;
        }
        const uint64_t irq = irq_save_disable();
        wait_for_balance();
        irq_restore(irq);
    }
}

bool swap_memory_is_short(void)
{
    return pages_for_everyone() < g_low;
}

bool swap_last_effort(void)
{
    uint64_t out = 0;
    if (!swap_exclusive_begin()) {
        return false;
    }
    const uint64_t before = pages_for_everyone();
    const uint64_t turns = SWAP_LAST_TURNS + SWAP_ROUNDS_TO_EVICT * get_total_memory_pages() /
                                                 SWAP_SCAN_URGENT;
    for (uint64_t turn = 0; turn < turns && out < SWAP_BATCH / 2u; ++turn) {
        out += evict_pages(SWAP_BATCH, true, true, CGROUP_ROOT);
    }
    free_dropped_pages();
    balance_end();
    return out >= SWAP_BATCH / 2u || pages_for_everyone() >= before + SWAP_BATCH / 2u;
}

void swap_make_room(uint64_t pages)
{
    cgroup_memory_make_room(pages);
    const uint64_t most = get_total_memory_pages() / 2u;
    const uint64_t goal = g_low + (pages < most ? pages : most);
    if (memory_free_pages() >= goal || !swap_exclusive_begin()) {
        return;
    }
    trim_file_cache(goal - memory_free_pages());
    while (memory_free_pages() < goal) {
        if (evict_pages(SWAP_BATCH, true, true, CGROUP_ROOT) == 0u) {
            break;
        }
    }
    balance_end();
}

void swap_rescue(void)
{
    const uint64_t free_pages = pages_for_everyone();
    if (free_pages >= g_urgent / 2u || !g_swap_ready ||
        (free_pages >= SWAP_LAST_PAGES && eviction_rests())) {
        return;
    }
    const uint64_t deadline = timer_monotonic_ns() + SWAP_RESCUE_WAIT_NS;
    while (!balance_begin()) {
        if (timer_monotonic_ns() >= deadline) {
            return;
        }
        smp_tlb_poll();
        hal_cpu_pause();
    }
    (void)evict_pages(SWAP_BATCH, false, true, CGROUP_ROOT);
    balance_end();
}
