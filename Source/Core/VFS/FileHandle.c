#include "Core/VFS/FileHandle.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Random/Random.h"
#include "Core/Sync/Spinlock.h"

#define BUCKETS     4096u
#define HANDLES_MAX 65536u
#define HASH_START  2166136261u
#define HASH_STEP   16777619u

typedef struct entry {
    struct entry *next_by_path;
    struct entry *next_by_handle;
    struct entry *newer;
    struct entry *older;
    uint64_t handle;
    uint32_t hash;
    uint32_t length;
    char *path;
} entry_t;

typedef struct {
    entry_t *by_path[BUCKETS];
    entry_t *by_handle[BUCKETS];
    entry_t *newest;
    entry_t *oldest;
    uint32_t count;
    uint64_t next;
} table_t;

static table_t *g_table;
static spinlock_t g_lock;

static uint64_t hold_lock(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    return flags;
}

static void free_lock(uint64_t flags)
{
    spinlock_unlock(&g_lock);
    irq_restore(flags);
}

uint32_t file_handle_hash(const char *path, size_t length)
{
    uint32_t hash = HASH_START;
    for (size_t i = 0u; i < length; ++i) {
        hash = (hash ^ (uint8_t)path[i]) * HASH_STEP;
    }
    return hash;
}

static table_t *table_locked(void)
{
    if (g_table == NULL) {
        table_t *fresh = (table_t *)malloc(sizeof(*fresh));
        if (fresh != NULL) {
            memset(fresh, 0, sizeof(*fresh));
            kernel_random_bytes((uint8_t *)&fresh->next, sizeof(fresh->next));
            g_table = fresh;
        }
    }
    return g_table;
}

static void age_unlink(table_t *table, entry_t *entry)
{
    *(entry->newer != NULL ? &entry->newer->older : &table->newest) = entry->older;
    *(entry->older != NULL ? &entry->older->newer : &table->oldest) = entry->newer;
}

static void age_push(table_t *table, entry_t *entry)
{
    entry->newer = NULL;
    entry->older = table->newest;
    *(table->newest != NULL ? &table->newest->newer : &table->oldest) = entry;
    table->newest = entry;
}

static void path_unlink(table_t *table, entry_t *entry)
{
    entry_t **link = &table->by_path[entry->hash % BUCKETS];
    while (*link != entry) {
        link = &(*link)->next_by_path;
    }
    *link = entry->next_by_path;
}

static void path_push(table_t *table, entry_t *entry)
{
    entry->hash = file_handle_hash(entry->path, entry->length);
    entry->next_by_path = table->by_path[entry->hash % BUCKETS];
    table->by_path[entry->hash % BUCKETS] = entry;
}

static void forget(table_t *table, entry_t *entry)
{
    entry_t **link = &table->by_handle[entry->handle % BUCKETS];
    while (*link != entry) {
        link = &(*link)->next_by_handle;
    }
    *link = entry->next_by_handle;
    path_unlink(table, entry);
    age_unlink(table, entry);
    --table->count;
    free(entry->path);
    free(entry);
}

static entry_t *find_path(const table_t *table, const char *path, size_t length)
{
    const uint32_t hash = file_handle_hash(path, length);
    entry_t *entry = table->by_path[hash % BUCKETS];
    while (entry != NULL && (entry->hash != hash || entry->length != length ||
                             memcmp(entry->path, path, length) != 0)) {
        entry = entry->next_by_path;
    }
    return entry;
}

static entry_t *add(table_t *table, const char *path, size_t length)
{
    entry_t *entry = (entry_t *)malloc(sizeof(*entry));
    char *kept = (char *)malloc(length + 1u);
    if (entry == NULL || kept == NULL) {
        free(entry);
        free(kept);
        return NULL;
    }
    if (table->count >= HANDLES_MAX) {
        forget(table, table->oldest);
    }
    memset(entry, 0, sizeof(*entry));
    memcpy(kept, path, length);
    kept[length] = '\0';
    entry->path = kept;
    entry->length = (uint32_t)length;
    if (++table->next == FILE_HANDLE_NONE) {
        ++table->next;
    }
    entry->handle = table->next;
    entry->next_by_handle = table->by_handle[entry->handle % BUCKETS];
    table->by_handle[entry->handle % BUCKETS] = entry;
    path_push(table, entry);
    age_push(table, entry);
    ++table->count;
    return entry;
}

uint64_t file_handle_of(const char *real_path, size_t length)
{
    uint64_t handle = FILE_HANDLE_NONE;
    const uint64_t flags = hold_lock();
    table_t *table = table_locked();
    entry_t *entry = table != NULL ? find_path(table, real_path, length) : NULL;
    if (entry != NULL) {
        age_unlink(table, entry);
        age_push(table, entry);
    } else if (table != NULL) {
        entry = add(table, real_path, length);
    }
    if (entry != NULL) {
        handle = entry->handle;
    }
    free_lock(flags);
    return handle;
}

bool file_handle_find(uint64_t handle, char *real_path, size_t cap)
{
    bool found = false;
    const uint64_t flags = hold_lock();
    const entry_t *entry = g_table != NULL ? g_table->by_handle[handle % BUCKETS] : NULL;
    while (entry != NULL && entry->handle != handle) {
        entry = entry->next_by_handle;
    }
    if (entry != NULL && entry->length < cap) {
        memcpy(real_path, entry->path, (size_t)entry->length + 1u);
        found = true;
    }
    free_lock(flags);
    return found;
}

static bool is_within(const entry_t *entry, const char *path, size_t length)
{
    return entry->length >= length && memcmp(entry->path, path, length) == 0 &&
           (entry->length == length || entry->path[length] == '/');
}

static void forget_below(table_t *table, const char *path, size_t length)
{
    for (entry_t *entry = table->newest; entry != NULL;) {
        entry_t *const older = entry->older;
        if (is_within(entry, path, length)) {
            forget(table, entry);
        }
        entry = older;
    }
}

void file_handle_removed(const char *real_path)
{
    if (__atomic_load_n(&g_table, __ATOMIC_ACQUIRE) == NULL) {
        return;
    }
    const uint64_t flags = hold_lock();
    entry_t *entry = find_path(g_table, real_path, strlen(real_path));
    if (entry != NULL) {
        forget(g_table, entry);
    }
    free_lock(flags);
}

void file_handle_renamed(const char *from, const char *to)
{
    if (__atomic_load_n(&g_table, __ATOMIC_ACQUIRE) == NULL) {
        return;
    }
    const size_t from_length = strlen(from);
    const size_t to_length = strlen(to);
    const uint64_t flags = hold_lock();
    table_t *table = g_table;
    forget_below(table, to, to_length);
    for (entry_t *entry = table->newest; entry != NULL;) {
        entry_t *const older = entry->older;
        if (is_within(entry, from, from_length)) {
            const size_t rest = entry->length - from_length;
            char *moved = (char *)malloc(to_length + rest + 1u);
            if (moved == NULL) {
                forget(table, entry);
            } else {
                path_unlink(table, entry);
                memcpy(moved, to, to_length);
                memcpy(moved + to_length, entry->path + from_length, rest + 1u);
                free(entry->path);
                entry->path = moved;
                entry->length = (uint32_t)(to_length + rest);
                path_push(table, entry);
            }
        }
        entry = older;
    }
    free_lock(flags);
}
