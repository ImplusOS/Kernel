#include "FatVolume.h"

#include <string.h>

#define FATV_ID_TAG       0xFAull
#define FATV_RUN_SECTORS  128u
#define FATV_FAT_FILE_MAX 0xFFFFFFFFull

typedef struct {
    fatv_volume_t *volume;
    fatv_node_t   *node;
} fatv_handle_t;

typedef struct {
    bool           used;
    fatv_volume_t *volume;
    fatv_node_t   *node;
    uint32_t       slot;
} fatv_dir_handle_t;

typedef struct {
    const fatv_volume_t *volume;
    uint64_t position;
    uint64_t id;
} fatv_ident_t;

typedef struct {
    fatv_volume_t *volume;
    fatv_node_t   *parent;
    uint16_t       name[FATV_NAME_UNITS + 1u];
    uint32_t       length;
} fatv_place_t;

static fatv_volume_t     g_volumes[FATV_MAX_VOLUMES];
static fatv_dir_handle_t g_dirs[FATV_MAX_DIRS];
static fatv_ident_t      g_idents[FATV_IDENTS];
static uint32_t          g_ident_next;
static uint64_t          g_ident_serial;
static uint8_t           g_zero_run[FATV_RUN_SECTORS * FATV_SECTOR];

static fatv_ident_t *ident_find(const fatv_volume_t *v, uint64_t position)
{
    for (uint32_t i = 0; i < FATV_IDENTS; ++i) {
        if (g_idents[i].volume == v && g_idents[i].position == position) {
            return &g_idents[i];
        }
    }
    return NULL;
}

static uint64_t ident_of(const fatv_volume_t *v, uint64_t position)
{
    fatv_ident_t *found = ident_find(v, position);
    if (found == NULL) {
        found = &g_idents[g_ident_next];
        g_ident_next = (g_ident_next + 1u) % FATV_IDENTS;
        *found = (fatv_ident_t){ v, position, FATV_ID_TAG << 56 | ++g_ident_serial };
    }
    return found->id;
}

static void ident_drop(const fatv_volume_t *v, uint64_t position)
{
    fatv_ident_t *found = ident_find(v, position);
    if (found != NULL) {
        found->volume = NULL;
    }
}

static void ident_place(const fatv_volume_t *v, uint64_t position, uint64_t id)
{
    ident_drop(v, position);
    g_idents[g_ident_next] = (fatv_ident_t){ v, position, id };
    g_ident_next = (g_ident_next + 1u) % FATV_IDENTS;
}

static vfs_timespec_t time_now(void)
{
    const int64_t ns = fatv_plat_time_ns();
    return (vfs_timespec_t){ ns / 1000000000, (uint32_t)(ns % 1000000000) };
}

static fatv_node_t *node_get(fatv_volume_t *v, fatv_node_t *parent, const fatv_entry_t *e)
{
    for (fatv_node_t *n = v->nodes; n != NULL; n = n->next) {
        if (!n->deleted && n->parent == parent && n->slot == e->slot) {
            ++n->references;
            return n;
        }
    }
    fatv_node_t *n = (fatv_node_t *)fatv_plat_malloc(sizeof(*n));
    if (n == NULL) {
        return NULL;
    }
    *n = (fatv_node_t){
        .next = v->nodes,
        .parent = parent,
        .references = 1u,
        .slot = e->slot,
        .slot_count = e->slot_count,
        .attributes = e->attributes,
        .first_cluster = e->first_cluster,
        .size = e->size,
        .valid_size = e->valid_size,
        .times = e->times,
        .contiguous = e->contiguous,
        .id = ident_of(v, fatv_dir_position(v, parent, e->slot)),
    };
    ++parent->references;
    v->nodes = n;
    return n;
}

static void node_put(fatv_volume_t *v, fatv_node_t *n)
{
    while (n != NULL && n != &v->root && --n->references == 0u) {
        if (n->deleted) {
            (void)fatv_node_shrink(v, n, 0u);
            (void)fatv_cache_flush(v);
        } else if (n->dirty) {
            (void)fatv_dir_update(v, n);
            (void)fatv_cache_flush(v);
        }
        for (fatv_node_t **link = &v->nodes; *link != NULL; link = &(*link)->next) {
            if (*link == n) {
                *link = n->next;
                break;
            }
        }
        fatv_node_t *parent = n->parent;
        fatv_plat_free(n);
        n = parent;
    }
    if (n == &v->root && n->references > 1u) {
        --n->references;
    }
}

static const char *path_inside(const char *path)
{
    static const char prefix[] = VOLUME_MOUNT_ROOT;
    const size_t length = sizeof(prefix) - 1u;
    if (path == NULL || strncmp(path, prefix, length) != 0 ||
        (path[length] != '\0' && path[length] != '/')) {
        return NULL;
    }
    path += length;
    while (*path == '/') {
        ++path;
    }
    return path;
}

static size_t part_length(const char *path)
{
    size_t length = 0;
    while (path[length] != '\0' && path[length] != '/') {
        ++length;
    }
    return length;
}

static fatv_volume_t *volume_of(const char **path)
{
    const char *p = path_inside(*path);
    if (p == NULL || *p == '\0') {
        return NULL;
    }
    const size_t length = part_length(p);
    for (uint32_t i = 0; i < FATV_MAX_VOLUMES; ++i) {
        fatv_volume_t *v = &g_volumes[i];
        if (v->in_use && strlen(v->name) == length && memcmp(v->name, p, length) == 0) {
            *path = p + length;
            return v;
        }
    }
    return NULL;
}

static int step_into(fatv_volume_t *v, fatv_node_t *dir, const uint16_t *name,
                     uint32_t length, fatv_node_t **out)
{
    if (!fatv_is_dir(dir)) {
        return FATV_ENOTDIR;
    }
    fatv_entry_t *entry = (fatv_entry_t *)fatv_plat_malloc(sizeof(*entry));
    if (entry == NULL) {
        return FATV_ENOMEM;
    }
    int rc = fatv_dir_find(v, dir, name, length, entry);
    if (rc == FATV_OK) {
        *out = node_get(v, dir, entry);
        rc = *out != NULL ? FATV_OK : FATV_ENOMEM;
    }
    fatv_plat_free(entry);
    return rc;
}

static int walk(const char *path, bool to_parent, fatv_place_t *place, fatv_node_t **out)
{
    fatv_volume_t *v = volume_of(&path);
    if (v == NULL) {
        return path_inside(path) == NULL ? FATV_EXDEV : FATV_ENOENT;
    }
    place->volume = v;
    place->length = 0;
    fatv_node_t *node = &v->root;
    ++node->references;
    int rc = FATV_OK;
    for (;;) {
        while (*path == '/') {
            ++path;
        }
        if (*path == '\0') {
            break;
        }
        const size_t bytes = part_length(path);
        const char *part = path;
        path += bytes;
        if (bytes == 1u && part[0] == '.') {
            continue;
        }
        const uint32_t units = fatv_utf16_from_utf8(part, bytes, place->name, FATV_NAME_UNITS);
        if (units > FATV_NAME_UNITS) {
            rc = units == UINT32_MAX ? FATV_EINVAL : FATV_ENAMETOOLONG;
            break;
        }
        place->length = units;
        const char *rest = path;
        while (*rest == '/') {
            ++rest;
        }
        if (to_parent && *rest == '\0') {
            break;
        }
        fatv_node_t *next = NULL;
        rc = step_into(v, node, place->name, units, &next);
        if (rc != FATV_OK) {
            break;
        }
        node_put(v, node);
        node = next;
    }
    if (rc == FATV_OK && to_parent && place->length == 0u) {
        rc = FATV_EINVAL;
    }
    if (rc == FATV_OK && to_parent && !fatv_is_dir(node)) {
        rc = FATV_ENOTDIR;
    }
    if (rc != FATV_OK) {
        node_put(v, node);
        return rc;
    }
    place->parent = node;
    *out = node;
    return FATV_OK;
}

static int find_node(const char *path, fatv_volume_t **volume, fatv_node_t **node)
{
    fatv_place_t *place = (fatv_place_t *)fatv_plat_malloc(sizeof(*place));
    if (place == NULL) {
        return FATV_ENOMEM;
    }
    const int rc = walk(path, false, place, node);
    *volume = place->volume;
    fatv_plat_free(place);
    return rc;
}

static int run_io(fatv_volume_t *v, uint64_t sector, uint32_t skip, uint8_t *read_buffer,
                  const uint8_t *write_buffer, uint32_t *length, bool writing)
{
    uint8_t edge[FATV_SECTOR];
    const uint64_t at = v->first_sector + sector;
    if (skip == 0u && *length >= FATV_SECTOR) {
        const uint32_t sectors = fatv_min32(*length / FATV_SECTOR, FATV_RUN_SECTORS);
        write_buffer = write_buffer != NULL ? write_buffer : g_zero_run;
        *length = sectors * FATV_SECTOR;
        const bool ok = writing ? fatv_plat_write(v->disk, at, write_buffer, sectors)
                                : fatv_plat_read(v->disk, at, read_buffer, sectors);
        return ok ? FATV_OK : FATV_EIO;
    }
    *length = fatv_min32(*length, FATV_SECTOR - skip);
    const bool whole = writing && *length == FATV_SECTOR;
    if (!whole && !fatv_plat_read(v->disk, at, edge, 1u)) {
        return FATV_EIO;
    }
    if (!writing) {
        memcpy(read_buffer, edge + skip, *length);
        return FATV_OK;
    }
    if (write_buffer != NULL) {
        memcpy(edge + skip, write_buffer, *length);
    } else {
        memset(edge + skip, 0, *length);
    }
    return fatv_plat_write(v->disk, at, edge, 1u) ? FATV_OK : FATV_EIO;
}

static int data_io(fatv_volume_t *v, fatv_node_t *n, uint64_t offset, uint8_t *read_buffer,
                   const uint8_t *write_buffer, uint64_t length, bool writing)
{
    while (length != 0u) {
        const uint32_t inside = (uint32_t)(offset % v->cluster_bytes);
        uint32_t cluster = 0;
        uint32_t run = 0;
        int rc = fatv_node_cluster(v, n, (uint32_t)(offset / v->cluster_bytes), &cluster, &run);
        if (rc != FATV_OK) {
            return rc;
        }
        const uint64_t room = (uint64_t)run * v->cluster_bytes - inside;
        uint32_t part = (uint32_t)fatv_min64(fatv_min64(length, room),
                                             FATV_RUN_SECTORS * FATV_SECTOR);
        const uint64_t sector = fatv_cluster_sector(v, cluster) + inside / FATV_SECTOR;
        if (writing) {
            fatv_cache_drop(v, sector, part / FATV_SECTOR + 2u);
        }
        rc = run_io(v, sector, inside % FATV_SECTOR, read_buffer, write_buffer, &part, writing);
        if (rc != FATV_OK) {
            return rc;
        }
        offset += part;
        length -= part;
        read_buffer = read_buffer != NULL ? read_buffer + part : NULL;
        write_buffer = write_buffer != NULL ? write_buffer + part : NULL;
    }
    return FATV_OK;
}

static uint64_t file_limit(const fatv_volume_t *v)
{
    return v->kind == FATV_EXFAT ? (uint64_t)v->cluster_total * v->cluster_bytes
                                 : FATV_FAT_FILE_MAX;
}

static uint32_t clusters_for(const fatv_volume_t *v, uint64_t size)
{
    return (uint32_t)((size + v->cluster_bytes - 1u) / v->cluster_bytes);
}

static int file_reserve(fatv_volume_t *v, fatv_node_t *n, uint64_t size)
{
    if (size > file_limit(v)) {
        return v->kind == FATV_EXFAT ? FATV_ENOSPC : FATV_EFBIG;
    }
    int rc = fatv_node_count_clusters(v, n);
    if (rc != FATV_OK || clusters_for(v, size) <= n->cluster_count) {
        return rc;
    }
    const uint32_t before = n->cluster_count;
    rc = fatv_node_grow(v, n, clusters_for(v, size));
    if (rc != FATV_OK) {
        (void)fatv_node_shrink(v, n, before);
    }
    return rc;
}

static void node_modified(fatv_node_t *n)
{
    n->times.modified = time_now();
    n->times.accessed = n->times.modified;
    n->attributes |= FATV_ATTR_ARCHIVE;
    n->dirty = true;
}

static int file_write(fatv_volume_t *v, fatv_node_t *n, uint64_t offset, const uint8_t *data,
                      uint64_t length)
{
    if (length == 0u) {
        return FATV_OK;
    }
    if (offset + length < offset) {
        return FATV_EFBIG;
    }
    int rc = fatv_mark_dirty(v);
    if (rc == FATV_OK) {
        rc = file_reserve(v, n, offset + length > n->size ? offset + length : n->size);
    }
    if (rc == FATV_OK && offset > n->valid_size) {
        rc = data_io(v, n, n->valid_size, NULL, NULL, offset - n->valid_size, true);
    }
    if (rc == FATV_OK) {
        rc = data_io(v, n, offset, NULL, data, length, true);
    }
    if (rc == FATV_OK) {
        n->valid_size = offset + length > n->valid_size ? offset + length : n->valid_size;
        n->size = n->valid_size > n->size ? n->valid_size : n->size;
        node_modified(n);
    }
    return rc;
}

static int file_truncate(fatv_volume_t *v, fatv_node_t *n, uint64_t size)
{
    int rc = fatv_mark_dirty(v);
    if (rc != FATV_OK) {
        return rc;
    }
    if (size > n->size) {
        rc = file_reserve(v, n, size);
        if (rc == FATV_OK && v->kind != FATV_EXFAT) {
            rc = data_io(v, n, n->size, NULL, NULL, size - n->size, true);
            n->valid_size = size;
        }
    } else {
        rc = fatv_node_shrink(v, n, clusters_for(v, size));
        n->valid_size = fatv_min64(n->valid_size, size);
    }
    if (rc == FATV_OK) {
        n->size = size;
        node_modified(n);
    }
    return rc;
}

static int finish(fatv_volume_t *v, int rc)
{
    const int flushed = fatv_cache_flush(v);
    return rc != FATV_OK ? rc : flushed;
}

static int create_entry(fatv_place_t *place, uint32_t attributes, fatv_node_t **out)
{
    fatv_volume_t *v = place->volume;
    fatv_entry_t *entry = (fatv_entry_t *)fatv_plat_malloc(sizeof(*entry));
    if (entry == NULL) {
        return FATV_ENOMEM;
    }
    int rc = fatv_name_allowed(place->name, place->length) ? fatv_mark_dirty(v) : FATV_EINVAL;
    if (rc == FATV_OK) {
        memset(entry, 0, sizeof(*entry));
        entry->attributes = attributes;
        entry->contiguous = v->kind == FATV_EXFAT;
        entry->times.created = time_now();
        entry->times.modified = entry->times.created;
        entry->times.accessed = entry->times.created;
        if ((attributes & FATV_ATTR_DIRECTORY) != 0u) {
            rc = fatv_dir_start(v, entry, place->parent);
        }
    }
    if (rc == FATV_OK) {
        rc = fatv_dir_add(v, place->parent, place->name, place->length, entry);
        if (rc != FATV_OK && entry->first_cluster != 0u) {
            fatv_node_t orphan = { .first_cluster = entry->first_cluster,
                                   .contiguous = entry->contiguous,
                                   .size = entry->size };
            (void)fatv_node_shrink(v, &orphan, 0u);
        }
    }
    if (rc == FATV_OK) {
        ident_drop(v, fatv_dir_position(v, place->parent, entry->slot));
        *out = node_get(v, place->parent, entry);
        rc = *out != NULL ? FATV_OK : FATV_ENOMEM;
    }
    fatv_plat_free(entry);
    return rc;
}

static int dir_is_empty(fatv_volume_t *v, fatv_node_t *dir)
{
    fatv_entry_t *entry = (fatv_entry_t *)fatv_plat_malloc(sizeof(*entry));
    if (entry == NULL) {
        return FATV_ENOMEM;
    }
    uint32_t slot = 0;
    const int rc = fatv_dir_next(v, dir, &slot, entry);
    fatv_plat_free(entry);
    return rc > 0 ? FATV_ENOTEMPTY : rc;
}

static int remove_node(fatv_volume_t *v, fatv_node_t *n)
{
    int rc = fatv_is_dir(n) ? dir_is_empty(v, n) : FATV_OK;
    if (rc == FATV_OK) {
        rc = fatv_mark_dirty(v);
    }
    if (rc == FATV_OK) {
        ident_drop(v, fatv_dir_position(v, n->parent, n->slot));
        rc = fatv_dir_remove(v, n->parent, n->slot, n->slot_count);
        n->deleted = rc == FATV_OK;
    }
    return rc;
}

static int create_at(const char *path, uint32_t attributes, bool keep_existing,
                     fatv_volume_t **volume, fatv_node_t **out)
{
    fatv_place_t *place = (fatv_place_t *)fatv_plat_malloc(sizeof(*place));
    if (place == NULL) {
        return FATV_ENOMEM;
    }
    fatv_node_t *parent = NULL;
    int rc = walk(path, true, place, &parent);
    if (rc == FATV_OK) {
        fatv_node_t *existing = NULL;
        *volume = place->volume;
        rc = step_into(place->volume, parent, place->name, place->length, &existing);
        if (rc == FATV_OK && keep_existing) {
            *out = existing;
        } else if (rc == FATV_OK) {
            node_put(place->volume, existing);
            rc = FATV_EEXIST;
        } else if (rc == FATV_ENOENT) {
            rc = create_entry(place, attributes, out);
        }
        node_put(place->volume, parent);
    }
    fatv_plat_free(place);
    return rc;
}

static bool is_inside(const fatv_node_t *node, const fatv_node_t *ancestor)
{
    for (; node != NULL; node = node->parent) {
        if (node == ancestor) {
            return true;
        }
    }
    return false;
}

static int move_node(fatv_volume_t *v, fatv_node_t *n, fatv_place_t *to)
{
    fatv_entry_t *entry = (fatv_entry_t *)fatv_plat_malloc(sizeof(*entry));
    if (entry == NULL) {
        return FATV_ENOMEM;
    }
    memset(entry, 0, sizeof(*entry));
    entry->attributes = n->attributes;
    entry->first_cluster = n->first_cluster;
    entry->size = n->size;
    entry->valid_size = n->valid_size;
    entry->contiguous = n->contiguous;
    entry->times = n->times;
    int rc = fatv_dir_add(v, to->parent, to->name, to->length, entry);
    if (rc == FATV_OK) {
        ident_drop(v, fatv_dir_position(v, n->parent, n->slot));
        rc = fatv_dir_remove(v, n->parent, n->slot, n->slot_count);
    }
    if (rc == FATV_OK) {
        fatv_node_t *old_parent = n->parent;
        n->parent = to->parent;
        ++to->parent->references;
        n->slot = entry->slot;
        n->slot_count = entry->slot_count;
        n->dirty = false;
        ident_place(v, fatv_dir_position(v, n->parent, n->slot), n->id);
        if (fatv_is_dir(n) && old_parent != n->parent) {
            rc = fatv_dir_set_dotdot(v, n, n->parent == &v->root ? 0u
                                                                 : n->parent->first_cluster);
        }
        node_put(v, old_parent);
    }
    fatv_plat_free(entry);
    return rc;
}

static int rename_to(fatv_volume_t *v, fatv_node_t *n, fatv_place_t *to)
{
    if (n == &v->root) {
        return FATV_EBUSY;
    }
    if (!fatv_name_allowed(to->name, to->length) || is_inside(to->parent, n)) {
        return FATV_EINVAL;
    }
    int rc = fatv_mark_dirty(v);
    fatv_node_t *target = NULL;
    if (rc == FATV_OK) {
        rc = step_into(v, to->parent, to->name, to->length, &target);
    }
    if (rc == FATV_OK && target != n) {
        rc = fatv_is_dir(target) == fatv_is_dir(n) ? remove_node(v, target)
             : fatv_is_dir(target) ? FATV_EISDIR : FATV_ENOTDIR;
    }
    if (target != NULL) {
        node_put(v, target);
    }
    return rc == FATV_OK || rc == FATV_ENOENT ? move_node(v, n, to) : rc;
}

static fatv_handle_t *handle_check(void *handle)
{
    fatv_handle_t *h = (fatv_handle_t *)handle;
    return h != NULL && h->node != NULL && h->volume->in_use ? h : NULL;
}

static bool op_init(void)
{
    return true;
}

static bool op_find_file(const char *path, void *handle, uint64_t *out_id, uint64_t *out_size)
{
    fatv_handle_t *h = (fatv_handle_t *)handle;
    memset(h, 0, sizeof(*h));
    fatv_plat_lock();
    fatv_volume_t *v = NULL;
    fatv_node_t *n = NULL;
    int rc = find_node(path, &v, &n);
    if (rc == FATV_OK && fatv_is_dir(n)) {
        node_put(v, n);
        rc = FATV_EISDIR;
    }
    if (rc == FATV_OK) {
        h->volume = v;
        h->node = n;
        *out_id = n->id;
        *out_size = n->size;
    }
    fatv_plat_unlock();
    return rc == FATV_OK;
}

static void op_release(void *handle)
{
    fatv_plat_lock();
    fatv_handle_t *h = handle_check(handle);
    if (h != NULL) {
        node_put(h->volume, h->node);
        h->node = NULL;
    }
    fatv_plat_unlock();
}

static bool op_creat(const char *path)
{
    fatv_plat_lock();
    fatv_volume_t *v = NULL;
    fatv_node_t *n = NULL;
    int rc = create_at(path, FATV_ATTR_ARCHIVE, true, &v, &n);
    if (rc == FATV_OK) {
        rc = fatv_is_dir(n) ? FATV_EISDIR : n->size != 0u ? file_truncate(v, n, 0u) : FATV_OK;
        node_put(v, n);
    }
    if (v != NULL) {
        rc = finish(v, rc);
    }
    fatv_plat_unlock();
    return rc == FATV_OK;
}

static int32_t op_creat_excl(const char *path, const uint8_t *data, uint32_t size)
{
    if (data == NULL && size != 0u) {
        return FATV_EINVAL;
    }
    fatv_plat_lock();
    fatv_volume_t *v = NULL;
    fatv_node_t *n = NULL;
    int rc = create_at(path, FATV_ATTR_ARCHIVE, false, &v, &n);
    if (rc == FATV_OK) {
        rc = file_write(v, n, 0u, data, size);
        if (rc != FATV_OK) {
            (void)remove_node(v, n);
        }
        node_put(v, n);
    }
    if (v != NULL) {
        rc = finish(v, rc);
    }
    fatv_plat_unlock();
    return rc;
}

static bool op_mkdir(const char *path)
{
    fatv_plat_lock();
    fatv_volume_t *v = NULL;
    fatv_node_t *n = NULL;
    int rc = create_at(path, FATV_ATTR_DIRECTORY, false, &v, &n);
    if (rc == FATV_OK) {
        node_put(v, n);
    }
    if (v != NULL) {
        rc = finish(v, rc);
    }
    fatv_plat_unlock();
    return rc == FATV_OK;
}

static bool op_unlink(const char *path)
{
    fatv_plat_lock();
    fatv_volume_t *v = NULL;
    fatv_node_t *n = NULL;
    int rc = find_node(path, &v, &n);
    if (rc == FATV_OK) {
        rc = n == &v->root ? FATV_EBUSY : remove_node(v, n);
        node_put(v, n);
        rc = finish(v, rc);
    }
    fatv_plat_unlock();
    return rc == FATV_OK;
}

static int32_t op_rename(const char *old_path, const char *new_path)
{
    fatv_plat_lock();
    fatv_volume_t *v = NULL;
    fatv_node_t *n = NULL;
    fatv_place_t *to = (fatv_place_t *)fatv_plat_malloc(sizeof(*to));
    int rc = to != NULL ? find_node(old_path, &v, &n) : FATV_ENOMEM;
    if (rc == FATV_OK) {
        fatv_node_t *parent = NULL;
        rc = walk(new_path, true, to, &parent);
        if (rc == FATV_OK) {
            rc = to->volume == v ? rename_to(v, n, to) : FATV_EXDEV;
            node_put(to->volume, parent);
        }
        node_put(v, n);
        rc = finish(v, rc);
    }
    fatv_plat_free(to);
    fatv_plat_unlock();
    return rc;
}

static bool op_read_at(void *handle, uint64_t offset, uint8_t *buffer, uint32_t size)
{
    fatv_plat_lock();
    int rc = FATV_EINVAL;
    fatv_handle_t *h = handle_check(handle);
    if (h != NULL && offset <= h->node->size && size <= h->node->size - offset) {
        fatv_node_t *n = h->node;
        const uint64_t stored = offset < n->valid_size
                                    ? fatv_min64(size, n->valid_size - offset) : 0u;
        rc = data_io(h->volume, n, offset, buffer, NULL, stored, false);
        memset(buffer + stored, 0, size - stored);
    }
    fatv_plat_unlock();
    return rc == FATV_OK;
}

static bool op_write_at(void *handle, uint64_t offset, const uint8_t *buffer, uint32_t size)
{
    fatv_plat_lock();
    fatv_handle_t *h = handle_check(handle);
    const int rc = h != NULL ? file_write(h->volume, h->node, offset, buffer, size) : FATV_EINVAL;
    fatv_plat_unlock();
    return rc == FATV_OK;
}

static bool op_truncate(void *handle, uint64_t size)
{
    fatv_plat_lock();
    fatv_handle_t *h = handle_check(handle);
    const int rc = h == NULL ? FATV_EINVAL
                   : size == h->node->size ? FATV_OK : file_truncate(h->volume, h->node, size);
    fatv_plat_unlock();
    return rc == FATV_OK;
}

static uint64_t op_get_file_size(void *handle)
{
    fatv_plat_lock();
    const fatv_handle_t *h = handle_check(handle);
    const uint64_t size = h != NULL ? h->node->size : 0u;
    fatv_plat_unlock();
    return size;
}

static bool op_read_file(void *handle, uint8_t *buffer)
{
    const uint64_t size = op_get_file_size(handle);
    return size <= UINT32_MAX && op_read_at(handle, 0u, buffer, (uint32_t)size);
}

static bool op_write_file(void *handle, const uint8_t *buffer)
{
    const uint64_t size = op_get_file_size(handle);
    return size <= UINT32_MAX && op_write_at(handle, 0u, buffer, (uint32_t)size);
}

static int32_t op_opendir(const char *path)
{
    fatv_plat_lock();
    int32_t result = -1;
    for (int32_t i = 0; i < (int32_t)FATV_MAX_DIRS && result < 0; ++i) {
        result = g_dirs[i].used ? -1 : i;
    }
    const char *inside = path_inside(path);
    if (result >= 0 && inside != NULL) {
        fatv_dir_handle_t *d = &g_dirs[result];
        memset(d, 0, sizeof(*d));
        if (*inside != '\0') {
            int rc = find_node(path, &d->volume, &d->node);
            if (rc == FATV_OK && !fatv_is_dir(d->node)) {
                node_put(d->volume, d->node);
                rc = FATV_ENOTDIR;
            }
            result = rc == FATV_OK ? result : -1;
        }
        d->used = result >= 0;
    } else {
        result = -1;
    }
    fatv_plat_unlock();
    return result;
}

static int volume_list_next(fatv_dir_handle_t *d, vfs_dirent_t *out)
{
    while (d->slot < FATV_MAX_VOLUMES) {
        const fatv_volume_t *v = &g_volumes[d->slot++];
        if (v->in_use) {
            memcpy(out->name, v->name, strlen(v->name) + 1u);
            out->is_directory = true;
            return 1;
        }
    }
    return 0;
}

static int32_t op_readdir(int32_t handle, vfs_dirent_t *out)
{
    if (handle < 0 || handle >= (int32_t)FATV_MAX_DIRS || out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    fatv_entry_t *entry = (fatv_entry_t *)fatv_plat_malloc(sizeof(*entry));
    fatv_plat_lock();
    fatv_dir_handle_t *d = &g_dirs[handle];
    int rc = -1;
    if (entry != NULL && d->used && d->node == NULL) {
        rc = volume_list_next(d, out);
    } else if (entry != NULL && d->used && d->node->deleted) {
        rc = 0;
    } else if (entry != NULL && d->used) {
        rc = fatv_dir_next(d->volume, d->node, &d->slot, entry);
        if (rc > 0) {
            (void)fatv_utf16_to_utf8(entry->name, entry->name_length, out->name,
                                     (uint32_t)sizeof(out->name));
            out->is_directory = (entry->attributes & FATV_ATTR_DIRECTORY) != 0u;
            out->size = out->is_directory ? 0u : entry->size;
            for (const fatv_node_t *n = d->volume->nodes; n != NULL; n = n->next) {
                if (n->parent == d->node && n->slot == entry->slot && !n->deleted &&
                    !out->is_directory) {
                    out->size = n->size;
                }
            }
        }
    }
    fatv_plat_unlock();
    fatv_plat_free(entry);
    return rc < 0 ? -1 : rc;
}

static int32_t op_closedir(int32_t handle)
{
    if (handle < 0 || handle >= (int32_t)FATV_MAX_DIRS) {
        return -1;
    }
    fatv_plat_lock();
    fatv_dir_handle_t *d = &g_dirs[handle];
    const int32_t result = d->used ? 0 : -1;
    if (d->used && d->node != NULL) {
        node_put(d->volume, d->node);
    }
    memset(d, 0, sizeof(*d));
    fatv_plat_unlock();
    return result;
}

static int node_for(const char *path, void *handle, fatv_volume_t **v, fatv_node_t **n)
{
    if (handle == NULL) {
        return find_node(path, v, n);
    }
    fatv_handle_t *h = handle_check(handle);
    if (h == NULL) {
        return FATV_EINVAL;
    }
    *v = h->volume;
    *n = h->node;
    ++h->node->references;
    return FATV_OK;
}

static bool op_get_times(const char *path, void *handle, vfs_times_t *out)
{
    fatv_plat_lock();
    fatv_volume_t *v = NULL;
    fatv_node_t *n = NULL;
    const int rc = node_for(path, handle, &v, &n);
    if (rc == FATV_OK) {
        memset(out, 0, sizeof(*out));
        out->mtime = n->times.modified;
        out->atime = n->times.accessed;
        out->ctime = n->times.modified;
        out->btime = n->times.created;
        out->flags = VFS_TIMES_HAS_BTIME;
        node_put(v, n);
    }
    fatv_plat_unlock();
    return rc == FATV_OK;
}

static bool op_set_times(const char *path, void *handle, const vfs_timespec_t *atime,
                         const vfs_timespec_t *mtime)
{
    fatv_plat_lock();
    fatv_volume_t *v = NULL;
    fatv_node_t *n = NULL;
    int rc = node_for(path, handle, &v, &n);
    if (rc == FATV_OK) {
        rc = fatv_mark_dirty(v);
        if (rc == FATV_OK) {
            n->times.accessed = atime != NULL ? *atime : n->times.accessed;
            n->times.modified = mtime != NULL ? *mtime : n->times.modified;
            n->dirty = true;
        }
        node_put(v, n);
    }
    fatv_plat_unlock();
    return rc == FATV_OK;
}

static int32_t op_get_mode(const char *path, void *handle)
{
    fatv_plat_lock();
    fatv_volume_t *v = NULL;
    fatv_node_t *n = NULL;
    const int rc = node_for(path, handle, &v, &n);
    int32_t mode = -1;
    if (rc == FATV_OK) {
        const bool fixed = (n->attributes & FATV_ATTR_READ_ONLY) != 0u && !fatv_is_dir(n);
        mode = fixed || v->read_only ? 0555 : 0777;
        node_put(v, n);
    }
    fatv_plat_unlock();
    return mode;
}

static bool op_set_mode(const char *path, void *handle, uint32_t mode)
{
    fatv_plat_lock();
    fatv_volume_t *v = NULL;
    fatv_node_t *n = NULL;
    int rc = node_for(path, handle, &v, &n);
    if (rc == FATV_OK) {
        const uint32_t before = n->attributes;
        uint32_t after = before & ~FATV_ATTR_READ_ONLY;
        after |= (mode & 0222u) == 0u && !fatv_is_dir(n) ? FATV_ATTR_READ_ONLY : 0u;
        if (after != before) {
            rc = fatv_mark_dirty(v);
            n->attributes = rc == FATV_OK ? after : before;
            n->dirty = n->dirty || rc == FATV_OK;
        }
        node_put(v, n);
    }
    fatv_plat_unlock();
    return rc == FATV_OK;
}

static bool op_get_space(const char *path, void *handle, uint64_t *total, uint64_t *available)
{
    fatv_plat_lock();
    fatv_volume_t *v = NULL;
    if (handle != NULL) {
        const fatv_handle_t *h = handle_check(handle);
        v = h != NULL ? h->volume : NULL;
    } else {
        v = volume_of(&path);
    }
    const bool ok = v != NULL && fatv_count_free(v) == FATV_OK;
    if (ok) {
        *total = (uint64_t)v->cluster_total * v->cluster_bytes;
        *available = (uint64_t)v->free_clusters * v->cluster_bytes;
    }
    fatv_plat_unlock();
    return ok;
}

static int volume_sync(fatv_volume_t *v)
{
    int rc = FATV_OK;
    for (fatv_node_t *n = v->nodes; n != NULL; n = n->next) {
        if (n->dirty && !n->deleted) {
            const int one = fatv_dir_update(v, n);
            rc = rc != FATV_OK ? rc : one;
        }
    }
    const int clean = fatv_mark_clean(v);
    return rc != FATV_OK ? rc : clean;
}

static void op_sync(void)
{
    fatv_plat_lock();
    for (uint32_t i = 0; i < FATV_MAX_VOLUMES; ++i) {
        if (g_volumes[i].in_use) {
            (void)volume_sync(&g_volumes[i]);
        }
    }
    fatv_plat_unlock();
}

static bool op_volume_probe(const fs_volume_source_t *source, char type_out[VOLUME_TYPE_MAX],
                            char label_out[VOLUME_LABEL_MAX])
{
    fatv_plat_lock();
    const bool ok = fatv_volume_probe(source->disk, source->first_sector, source->sector_count,
                                      type_out, label_out);
    fatv_plat_unlock();
    return ok;
}

static int32_t op_volume_mount(const fs_volume_source_t *source, bool *read_only_out)
{
    fatv_plat_lock();
    int rc = FATV_ENOSPC;
    for (uint32_t i = 0; i < FATV_MAX_VOLUMES; ++i) {
        fatv_volume_t *v = &g_volumes[i];
        if (v->in_use) {
            continue;
        }
        rc = fatv_volume_open(v, source->disk, source->first_sector, source->sector_count,
                              source->writable);
        if (rc == FATV_OK) {
            memcpy(v->name, source->name, fatv_min64(strlen(source->name) + 1u, sizeof(v->name)));
            v->name[sizeof(v->name) - 1u] = '\0';
            *read_only_out = v->read_only;
            fatv_plat_report(v);
        }
        break;
    }
    fatv_plat_unlock();
    return rc;
}

static int32_t op_volume_unmount(const char *name)
{
    fatv_plat_lock();
    int rc = FATV_ENOENT;
    for (uint32_t i = 0; i < FATV_MAX_VOLUMES; ++i) {
        fatv_volume_t *v = &g_volumes[i];
        if (!v->in_use || strcmp(v->name, name) != 0) {
            continue;
        }
        rc = v->nodes != NULL || v->root.references > 1u ? FATV_EBUSY : volume_sync(v);
        if (rc == FATV_OK) {
            for (uint32_t k = 0; k < FATV_IDENTS; ++k) {
                g_idents[k].volume = g_idents[k].volume == v ? NULL : g_idents[k].volume;
            }
            fatv_volume_close(v);
        }
        break;
    }
    fatv_plat_unlock();
    return rc;
}

static int32_t op_volume_format(const fs_volume_source_t *source, const char *fs_type,
                                const char *label)
{
    fatv_plat_lock();
    const int rc = fatv_format(source->disk, source->first_sector, source->sector_count, fs_type,
                               label);
    fatv_plat_unlock();
    return rc;
}

static const fs_volume_ops_t g_fatv_volume_ops = {
    .probe   = op_volume_probe,
    .mount   = op_volume_mount,
    .unmount = op_volume_unmount,
    .format  = op_volume_format,
};

const fs_module_ops_t g_fatv_ops = {
    .fs_type       = "exfat",
    .media_kind    = VFS_MEDIA_KIND_DISK,
    .handle_size   = (uint32_t)sizeof(fatv_handle_t),
    .init          = op_init,
    .find_file     = op_find_file,
    .creat         = op_creat,
    .mkdir         = op_mkdir,
    .unlink        = op_unlink,
    .read_file     = op_read_file,
    .write_file    = op_write_file,
    .read_at       = op_read_at,
    .write_at      = op_write_at,
    .truncate      = op_truncate,
    .get_file_size = op_get_file_size,
    .release       = op_release,
    .opendir       = op_opendir,
    .readdir       = op_readdir,
    .closedir      = op_closedir,
    .get_times     = op_get_times,
    .set_times     = op_set_times,
    .mount_prefix  = VOLUME_MOUNT_ROOT,
    .set_mode      = op_set_mode,
    .get_mode      = op_get_mode,
    .rename        = op_rename,
    .creat_excl    = op_creat_excl,
    .sync          = op_sync,
    .get_space     = op_get_space,
    .volumes       = &g_fatv_volume_ops,
};
