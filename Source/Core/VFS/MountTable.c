#include "Core/VFS/MountTable.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "Core/VFS/VFS.h"
#include "Kernel/Status.h"

#define MOUNT_MAX       64u
#define ERROR_PERMISSION (-1)
#define ERROR_NOT_FOUND (-2)
#define ERROR_NO_MEMORY (-12)
#define ERROR_INVALID   (-22)
#define ERROR_NO_SPACE  (-28)
#define ERROR_TOO_LONG  (-36)

#define FIRST_ID        1000u

typedef struct {
    char     target[MOUNT_PATH_MAX];
    char     source[MOUNT_PATH_MAX];
    char     type[MOUNT_TYPE_MAX];
    char     device[MOUNT_DEVICE_MAX];
    uint32_t id;
    uint32_t volume;
    uint32_t owner;
    bool     read_only;
    bool     locked;
} mount_entry_t;

struct mount_table {
    uint32_t      references;
    uint32_t      count;
    bool          old_root_on_top;
    char          old_root[MOUNT_PATH_MAX];
    mount_table_t *next;
    uint32_t      user_namespace;
    mount_entry_t entries[MOUNT_MAX];
};

static mount_table_t g_shared_mounts = { .references = 1u };
static mount_table_t g_real_paths = { .references = 1u };
static mount_table_t *g_private_tables;
static mount_table_t *g_dead_tables;
static spinlock_t    g_mounts_lock;

static mount_table_t *current_table(void)
{
    if (process_uses_real_paths()) {
        return &g_real_paths;
    }
    mount_table_t *own = process_current_mounts();
    return own != NULL ? own : &g_shared_mounts;
}

static bool is_root(const char *path)
{
    return path[0] == '/' && path[1] == '\0';
}

static size_t match(const char *path, const char *target)
{
    if (is_root(target)) {
        return 1u;
    }
    const size_t length = strlen(target);
    return strncmp(path, target, length) == 0 &&
           (path[length] == '\0' || path[length] == '/') ? length : 0u;
}

static bool join(char *out, size_t cap, const char *base, const char *rest)
{
    const size_t first = is_root(base) ? 0u : strlen(base);
    while (*rest == '/' && rest[1] == '/') {
        ++rest;
    }
    if (is_root(rest)) {
        ++rest;
    }
    const size_t second = strlen(rest);
    if (first + second + 2u > cap) {
        return false;
    }
    memmove(out + first, rest, second + 1u);
    memcpy(out, base, first);
    if (first + second == 0u) {
        out[0] = '/';
        out[1] = '\0';
    }
    return true;
}

static const mount_entry_t *find_covering(const mount_table_t *table, const char *path)
{
    const mount_entry_t *best = NULL;
    size_t length = 0u;
    for (uint32_t i = 0u; i < table->count; ++i) {
        const size_t n = match(path, table->entries[i].target);
        if (n != 0u && n >= length) {
            best = &table->entries[i];
            length = n;
        }
    }
    return best;
}

static bool translate_locked(const mount_table_t *table, const char *path, char *out,
                             size_t cap, bool *read_only)
{
    const mount_entry_t *entry = find_covering(table, path);
    if (entry == NULL) {
        return false;
    }
    *read_only = entry->read_only;
    const char *rest = is_root(entry->target) ? path : path + strlen(entry->target);
    char joined[MOUNT_PATH_MAX];
    if (!join(joined, sizeof(joined), entry->source, rest) || strlen(joined) >= cap) {
        return false;
    }
    memcpy(out, joined, strlen(joined) + 1u);
    return true;
}

bool mount_translate(const char *path, char *out, size_t cap, bool *read_only)
{
    *read_only = false;
    const mount_table_t *table = current_table();
    if (path[0] != '/' || __atomic_load_n(&table->count, __ATOMIC_ACQUIRE) == 0u) {
        return false;
    }
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    const bool changed = translate_locked(table, path, out, cap, read_only);
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return changed;
}

uint32_t mount_id_of(const char *path)
{
    const mount_table_t *table = current_table();
    if (__atomic_load_n(&table->count, __ATOMIC_ACQUIRE) == 0u) {
        return 0u;
    }
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    const mount_entry_t *entry = find_covering(table, path);
    const uint32_t id = entry != NULL ? entry->id : 0u;
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return id;
}

static void copy_text(char *out, size_t cap, const char *text)
{
    size_t length = 0u;
    for (; text != NULL && text[length] != '\0' && length + 1u < cap; ++length) {
        out[length] = text[length];
    }
    out[length] = '\0';
}

static uint32_t next_id(void)
{
    static uint32_t last = FIRST_ID;
    return __atomic_add_fetch(&last, 1u, __ATOMIC_RELAXED);
}

static mount_entry_t *append(mount_table_t *table)
{
    mount_entry_t *entry = table->count < MOUNT_MAX ? &table->entries[table->count] : NULL;
    if (entry != NULL) {
        memset(entry, 0, sizeof(*entry));
        entry->id = next_id();
        __atomic_store_n(&table->count, table->count + 1u, __ATOMIC_RELEASE);
    }
    return entry;
}

static void remove_at(mount_table_t *table, uint32_t index)
{
    for (uint32_t i = index; i + 1u < table->count; ++i) {
        table->entries[i] = table->entries[i + 1u];
    }
    __atomic_store_n(&table->count, table->count - 1u, __ATOMIC_RELEASE);
}

static int32_t add_locked(mount_table_t *table, const mount_request_t *request)
{
    char physical[MOUNT_PATH_MAX];
    bool ignored = false;
    if (request->source_is_real ||
        !translate_locked(table, request->source, physical, sizeof(physical), &ignored)) {
        copy_text(physical, sizeof(physical), request->source);
    }
    for (uint32_t i = 0u; !request->recursive && !request->source_is_real && i < table->count;
         ++i) {
        const mount_entry_t *below = &table->entries[i];
        if (below->locked && strcmp(below->target, request->source) != 0 &&
            match(below->target, request->source) != 0u) {
            return ERROR_INVALID;
        }
    }
    const uint32_t before = table->count;
    mount_entry_t *entry = append(table);
    if (entry == NULL) {
        return ERROR_NO_SPACE;
    }
    copy_text(entry->target, sizeof(entry->target), request->target);
    copy_text(entry->source, sizeof(entry->source), physical);
    copy_text(entry->type, sizeof(entry->type), request->type);
    copy_text(entry->device, sizeof(entry->device), request->device);
    entry->read_only = request->read_only;
    entry->volume = request->volume;
    entry->owner = request->owner;
    for (uint32_t i = 0u; request->recursive && i < before; ++i) {
        const mount_entry_t *below = &table->entries[i];
        const size_t length = match(below->target, request->source);
        if (length == 0u || strcmp(below->target, request->source) == 0 ||
            match(below->target, request->target) != 0u) {
            continue;
        }
        const char *rest = is_root(request->source) ? below->target : below->target + length;
        mount_entry_t *copy = append(table);
        if (copy == NULL || !join(copy->target, sizeof(copy->target), request->target, rest)) {
            table->count = before;
            return ERROR_NO_SPACE;
        }
        memcpy(copy->source, below->source, sizeof(copy->source));
        memcpy(copy->type, below->type, sizeof(copy->type));
        memcpy(copy->device, below->device, sizeof(copy->device));
        copy->read_only = below->read_only || request->read_only;
        copy->locked = below->locked;
    }
    return 0;
}

static bool shows(const mount_table_t *table, const char *path, const char *real)
{
    char seen[MOUNT_PATH_MAX];
    bool read_only = false;
    return strcmp(translate_locked(table, path, seen, sizeof(seen), &read_only) ? seen : path,
                  real) == 0;
}

static void express_locked(const mount_table_t *table, const char *real, char *path, size_t cap)
{
    size_t best = 0u;
    if (shows(table, path, real)) {
        return;
    }
    if (table->old_root_on_top && strcmp(real, table->old_root) == 0) {
        copy_text(path, cap, "/");
        return;
    }
    if (shows(table, real, real)) {
        copy_text(path, cap, real);
        return;
    }
    for (uint32_t i = 0u; i < table->count; ++i) {
        const mount_entry_t *entry = &table->entries[i];
        const size_t length = match(real, entry->source);
        char candidate[MOUNT_PATH_MAX];
        if (length > best &&
            join(candidate, sizeof(candidate), entry->target,
                 is_root(entry->source) ? real : real + length) &&
            shows(table, candidate, real)) {
            copy_text(path, cap, candidate);
            best = length;
        }
    }
}

void mount_express_near(const char *real, const char *near, char *path, size_t cap)
{
    const mount_table_t *table = current_table();
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    const mount_entry_t *entry = find_covering(table, near);
    const size_t length = entry != NULL ? match(real, entry->source) : 0u;
    if (length == 0u || !join(path, cap, entry->target,
                              is_root(entry->source) ? real : real + length)) {
        copy_text(path, cap, real);
    }
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    mount_express(real, path, cap);
}

void mount_express(const char *real, char *path, size_t cap)
{
    const mount_table_t *table = current_table();
    if (real[0] != '/' || strlen(real) >= cap ||
        __atomic_load_n(&table->count, __ATOMIC_ACQUIRE) == 0u) {
        return;
    }
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    express_locked(table, real, path, cap);
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
}

static bool is_mounted_over(const mount_table_t *table, const char *target, const char *real)
{
    char parent[MOUNT_PATH_MAX];
    char below[MOUNT_PATH_MAX];
    char folder[MOUNT_PATH_MAX];
    bool read_only = false;
    const char *const name = strrchr(target, '/');
    if (name == NULL || is_root(target)) {
        return false;
    }
    const size_t length = (size_t)(name - target);
    memcpy(parent, target, length);
    parent[length] = '\0';
    if (length == 0u) {
        copy_text(parent, sizeof(parent), "/");
    }
    return join(below, sizeof(below),
                translate_locked(table, parent, folder, sizeof(folder), &read_only) ? folder
                                                                                    : parent,
                name) &&
           strcmp(below, real) == 0;
}

bool mount_find_over(const char *real, char *out, size_t cap)
{
    const mount_table_t *table = current_table();
    bool found = false;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    for (uint32_t i = table->count; i > 0u && !found; --i) {
        found = is_mounted_over(table, table->entries[i - 1u].target, real);
        if (found) {
            copy_text(out, cap, table->entries[i - 1u].target);
        }
    }
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return found;
}

bool mount_covers(const char *path)
{
    const mount_table_t *table = current_table();
    if (__atomic_load_n(&table->count, __ATOMIC_ACQUIRE) == 0u) {
        return false;
    }
    bool found = false;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    for (uint32_t i = 0u; i < table->count && !found; ++i) {
        const char *target = table->entries[i].target;
        found = !is_root(target) && match(path, target) != 0u;
    }
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return found;
}

int32_t mount_add(const mount_request_t *request)
{
    if (strlen(request->target) >= MOUNT_PATH_MAX || strlen(request->source) >= MOUNT_PATH_MAX) {
        return ERROR_TOO_LONG;
    }
    mount_table_t *table = current_table();
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    const int32_t rc = add_locked(table, request);
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return rc;
}

static int32_t index_of(const mount_table_t *table, const char *target)
{
    for (uint32_t i = table->count; i != 0u; --i) {
        if (strcmp(table->entries[i - 1u].target, target) == 0) {
            return (int32_t)(i - 1u);
        }
    }
    return -1;
}

bool mount_is_target(const char *path, bool *read_only)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    const int32_t index = index_of(&g_shared_mounts, path);
    if (index >= 0) {
        *read_only = g_shared_mounts.entries[index].read_only;
    }
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return index >= 0;
}

bool mount_is_owned_by(const char *target, uint32_t uid)
{
    const mount_table_t *table = current_table();
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    const int32_t index = index_of(table, target);
    const bool owned = index >= 0 && uid != 0u && table->entries[index].owner == uid;
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return owned;
}

uint32_t mount_count_of(uint32_t uid)
{
    const mount_table_t *table = current_table();
    uint32_t count = 0u;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    for (uint32_t i = 0u; i < table->count; ++i) {
        count += table->entries[i].owner == uid ? 1u : 0u;
    }
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return count;
}

void mount_remove_source(const char *source)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    for (uint32_t i = g_shared_mounts.count; i != 0u; --i) {
        if (strcmp(g_shared_mounts.entries[i - 1u].source, source) == 0) {
            remove_at(&g_shared_mounts, i - 1u);
        }
    }
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
}

bool mount_replaces_root(void)
{
    const mount_table_t *table = current_table();
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    const bool replaced = index_of(table, "/") >= 0;
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return replaced;
}

int32_t mount_remove(const char *target, mount_removed_t *removed)
{
    memset(removed, 0, sizeof(*removed));
    mount_table_t *table = current_table();
    int32_t rc = ERROR_INVALID;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    const int32_t index = index_of(table, target);
    if (is_root(target) && table->old_root_on_top) {
        table->old_root_on_top = false;
        if (strncmp(table->old_root, MOUNT_TMPFS_ROOT "/", sizeof(MOUNT_TMPFS_ROOT)) == 0) {
            copy_text(removed->source, sizeof(removed->source), table->old_root);
            copy_text(removed->type, sizeof(removed->type), "tmpfs");
        }
        rc = 0;
    } else if (index >= 0 && !table->entries[index].locked) {
        const mount_entry_t *entry = &table->entries[index];
        memcpy(removed->source, entry->source, sizeof(removed->source));
        memcpy(removed->type, entry->type, sizeof(removed->type));
        memcpy(removed->device, entry->device, sizeof(removed->device));
        removed->volume = entry->volume;
        removed->owner = entry->owner;
        removed->read_only = entry->read_only;
        remove_at(table, (uint32_t)index);
        for (uint32_t i = table->count; index_of(table, target) < 0 && i != 0u; --i) {
            if (match(table->entries[i - 1u].target, target) != 0u) {
                remove_at(table, i - 1u);
            }
        }
        rc = 0;
    }
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return rc;
}

int32_t mount_set_read_only(const char *target, bool read_only)
{
    mount_table_t *table = current_table();
    int32_t rc = 0;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    const int32_t index = index_of(table, target);
    if (index >= 0 && !read_only && table->entries[index].locked) {
        rc = ERROR_PERMISSION;
    } else if (index >= 0) {
        table->entries[index].read_only = read_only;
    } else if (read_only) {
        const mount_request_t itself = {
            .source = target, .target = target, .type = "none", .device = "none",
            .read_only = true,
        };
        rc = add_locked(table, &itself);
    }
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return rc;
}

int32_t mount_move(const char *from, const char *to)
{
    mount_table_t *table = current_table();
    int32_t rc = ERROR_INVALID;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    const int32_t index = index_of(table, from);
    if (index >= 0 && !table->entries[index].locked && match(to, from) == 0u) {
        rc = 0;
        for (uint32_t i = 0u; i < table->count && rc == 0; ++i) {
            mount_entry_t *entry = &table->entries[i];
            const size_t length = match(entry->target, from);
            char moved[MOUNT_PATH_MAX];
            if (length != 0u) {
                rc = join(moved, sizeof(moved), to, entry->target + length) ? 0 : ERROR_TOO_LONG;
                if (rc == 0) {
                    memcpy(entry->target, moved, strlen(moved) + 1u);
                }
            }
        }
    }
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return rc;
}

static int32_t pivot_into(const mount_table_t *old, mount_table_t *next, const char *new_root,
                          const char *put_old)
{
    char source[MOUNT_PATH_MAX];
    bool read_only = false;
    if (!translate_locked(old, new_root, source, sizeof(source), &read_only)) {
        copy_text(source, sizeof(source), new_root);
    }
    const size_t kept = strlen(new_root);
    const bool keep_old = strcmp(new_root, put_old) != 0;
    const char *old_at = put_old + kept;
    mount_entry_t *root = append(next);
    copy_text(root->target, sizeof(root->target), "/");
    copy_text(root->source, sizeof(root->source), source);
    copy_text(root->type, sizeof(root->type), "none");
    copy_text(root->device, sizeof(root->device), "none");
    root->read_only = read_only;
    root->locked = true;
    if (keep_old && index_of(old, "/") < 0) {
        mount_entry_t *was = append(next);
        copy_text(was->target, sizeof(was->target), old_at);
        copy_text(was->source, sizeof(was->source), "/");
        copy_text(was->type, sizeof(was->type), "rootfs");
        copy_text(was->device, sizeof(was->device), "rootfs");
    }
    for (uint32_t i = 0u; i < old->count; ++i) {
        const mount_entry_t *entry = &old->entries[i];
        const bool inside = match(entry->target, new_root) != 0u;
        if ((inside && entry->target[kept] == '\0') || (!inside && !keep_old)) {
            continue;
        }
        mount_entry_t *copy = append(next);
        if (copy == NULL) {
            return ERROR_NO_SPACE;
        }
        *copy = *entry;
        if (!join(copy->target, sizeof(copy->target), inside ? "/" : old_at,
                  inside ? entry->target + kept : entry->target)) {
            return ERROR_TOO_LONG;
        }
    }
    next->old_root_on_top = !keep_old;
    const mount_entry_t *was_root = keep_old ? NULL : find_covering(old, "/");
    copy_text(next->old_root, sizeof(next->old_root), was_root != NULL ? was_root->source : "/");
    return 0;
}

int32_t mount_pivot(const char *new_root, const char *put_old)
{
    mount_table_t *table = current_table();
    if (table == &g_shared_mounts || is_root(new_root) || match(put_old, new_root) == 0u) {
        return ERROR_INVALID;
    }
    mount_table_t *next = (mount_table_t *)calloc(1u, sizeof(*next));
    if (next == NULL) {
        return ERROR_NO_MEMORY;
    }
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    const int32_t rc = pivot_into(table, next, new_root, put_old);
    if (rc == 0) {
        next->references = table->references;
        next->next = table->next;
        next->user_namespace = table->user_namespace;
        *table = *next;
    }
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    free(next);
    return rc;
}

bool mount_table_is_ours(void)
{
    const namespace_set_t *set = process_namespaces();
    return set != NULL && set->user == current_table()->user_namespace;
}

mount_table_t *mount_table_copy(mount_table_t *table, uint32_t user_namespace)
{
    mount_table_t *copy = (mount_table_t *)malloc(sizeof(*copy));
    if (copy == NULL) {
        return NULL;
    }
    table = table != NULL ? table : &g_shared_mounts;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    *copy = *table;
    copy->references = 1u;
    for (uint32_t i = 0u; i < copy->count; ++i) {
        copy->entries[i].id = next_id();
        copy->entries[i].volume = MOUNT_NO_VOLUME;
        copy->entries[i].locked |= copy->user_namespace != user_namespace;
    }
    copy->user_namespace = user_namespace;
    copy->next = g_private_tables;
    g_private_tables = copy;
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return copy;
}

int32_t mount_unshare(void)
{
    const namespace_set_t *set = process_namespaces();
    mount_table_t *copy = mount_table_copy(process_current_mounts(),
                                           set != NULL ? set->user : 0u);
    if (copy == NULL) {
        return ERROR_NO_MEMORY;
    }
    process_replace_mounts(copy);
    return 0;
}

bool mount_is_private(void)
{
    return current_table() != &g_shared_mounts;
}

mount_table_t *mount_table_hold(mount_table_t *table)
{
    if (table != NULL) {
        (void)__atomic_add_fetch(&table->references, 1u, __ATOMIC_ACQ_REL);
    }
    return table;
}

void mount_table_drop(mount_table_t *table)
{
    if (table != NULL &&
        __atomic_sub_fetch(&table->references, 1u, __ATOMIC_ACQ_REL) == 0u) {
        const uint64_t flags = irq_save_disable();
        spinlock_lock(&g_mounts_lock);
        mount_table_t **at = &g_private_tables;
        while (*at != table) {
            at = &(*at)->next;
        }
        *at = table->next;
        if (table->old_root_on_top && table->count < MOUNT_MAX) {
            copy_text(table->entries[table->count++].source, MOUNT_PATH_MAX, table->old_root);
        }
        table->next = g_dead_tables;
        g_dead_tables = table;
        spinlock_unlock(&g_mounts_lock);
        irq_restore(flags);
    }
}

static bool uses_source(const mount_table_t *table, const char *source)
{
    for (uint32_t i = 0u; i < table->count; ++i) {
        if (match(table->entries[i].source, source) != 0u) {
            return true;
        }
    }
    return table->old_root_on_top && match(table->old_root, source) != 0u;
}

static bool in_use_locked(const char *source)
{
    bool used = uses_source(&g_shared_mounts, source);
    for (const mount_table_t *table = g_private_tables; !used && table != NULL;
         table = table->next) {
        used = uses_source(table, source);
    }
    return used;
}

bool mount_source_in_use(const char *source)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    const bool used = in_use_locked(source);
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return used;
}

static bool take_folder(mount_entry_t *entry, char *path, size_t cap)
{
    const size_t prefix = sizeof(MOUNT_TMPFS_ROOT);
    if (strncmp(entry->source, MOUNT_TMPFS_ROOT "/", prefix) != 0) {
        return false;
    }
    char *end = strchr(entry->source + prefix, '/');
    if (end != NULL) {
        *end = '\0';
    }
    copy_text(path, cap, entry->source);
    entry->source[0] = '\0';
    return !in_use_locked(path);
}

bool mount_take_unused(char *path, size_t cap)
{
    if (__atomic_load_n(&g_dead_tables, __ATOMIC_ACQUIRE) == NULL) {
        return false;
    }
    bool found = false;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    while (!found && g_dead_tables != NULL) {
        mount_table_t *table = g_dead_tables;
        while (!found && table->count != 0u) {
            found = take_folder(&table->entries[--table->count], path, cap);
        }
        if (!found) {
            g_dead_tables = table->next;
            free(table);
        }
    }
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return found;
}

uint32_t mount_describe(char *buf, uint32_t cap, bool as_mountinfo)
{
    const mount_table_t *table = current_table();
    uint32_t used = 0u;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_mounts_lock);
    for (uint32_t i = 0u; i < table->count && used + 1u < cap; ++i) {
        const mount_entry_t *entry = &table->entries[i];
        const char *mode = entry->read_only ? "ro" : "rw";
        const int n = as_mountinfo
            ? snprintf(buf + used, cap - used, "%u 1 0:%u / %s %s - %s %s %s\n", entry->id,
                       vfs_device_of_source(entry->source), entry->target, mode, entry->type, entry->device, mode)
            : snprintf(buf + used, cap - used, "%s %s %s %s 0 0\n", entry->device,
                       entry->target, entry->type, mode);
        used = n > 0 && (uint32_t)n < cap - used ? used + (uint32_t)n : cap;
    }
    spinlock_unlock(&g_mounts_lock);
    irq_restore(flags);
    return used < cap ? used : cap;
}
