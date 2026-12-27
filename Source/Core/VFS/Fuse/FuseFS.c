#include "Core/VFS/Fuse/FuseFS.h"
#include "Core/VFS/MountTable.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Core/Process/ProcessManager.h"
#include "Core/VFS/Fuse/FuseNodes.h"
#include "Core/VFS/VFS.h"

#define DIR_HANDLES     32u
#define DIR_BYTES       4096u
#define DIR_NAME_MAX    255u
#define TYPE_DIRECTORY  0040000u
#define TYPE_REGULAR    0100000u
#define TYPE_LINK       0120000u
#define MODE_BITS       07777u
#define FILE_MODE       0666u
#define DIR_MODE        0777u
#define ACCESS_MODES    3u
#define ACCESS_READ     0u
#define ACCESS_WRITE    1u
#define ACCESS_BOTH     2u
#define OPEN_FLAGS_KEPT 02003u
#define INODE_UNKNOWN   0xFFFFFFFFu
#define SECTOR          512u

#define ERROR_NOT_FOUND     (-2)
#define ERROR_IO            (-5)
#define ERROR_NOT_PERMITTED (-1)
#define ERROR_BUSY          (-16)
#define ERROR_EXISTS        (-17)
#define ERROR_INVALID       (-22)
#define ERROR_NOT_SUPPORTED (-38)

typedef struct {
    fuse_connection_t *connection;
    fuse_node_t       *node;
    uint64_t           handle;
    uint32_t           flags;
    bool               opened;
    bool               written;
    bool               keep_cache;
} fuse_file_t;

typedef struct {
    fuse_connection_t *connection;
    fuse_node_t       *node;
    uint64_t           handle;
    uint64_t           offset;
    uint32_t           at;
    uint32_t           size;
    bool               used;
    uint8_t            data[DIR_BYTES];
} fuse_dir_t;

typedef struct {
    fuse_connection_t *connection;
    fuse_node_t       *node;
    const char        *name;
    uint32_t           length;
} fuse_place_t;

static fuse_dir_t *g_dirs[DIR_HANDLES];
static spinlock_t  g_dirs_lock;

static bool may_enter(const fuse_connection_t *c)
{
    const uint32_t uid = process_access_uid(process_get_current_pid());
    return c->allow_other || uid == c->user_id || (uid == 0u && c->owner == 0u);
}

static fuse_connection_t *connection_of(const char *path, const char **rest)
{
    static const char prefix[] = FUSE_FS_PREFIX "/";
    if (path == NULL || strncmp(path, prefix, sizeof(prefix) - 1u) != 0) {
        return NULL;
    }
    const char *p = path + sizeof(prefix) - 1u;
    uint32_t index = 0u;
    if (*p < '0' || *p > '9') {
        return NULL;
    }
    while (*p >= '0' && *p <= '9' && index < 1000u) {
        index = index * 10u + (uint32_t)(*p++ - '0');
    }
    if (*p != '\0' && *p != '/') {
        return NULL;
    }
    *rest = p;
    fuse_connection_t *c = fuse_connection_at(index);
    if (c != NULL && (!c->mounted || !may_enter(c))) {
        fuse_connection_drop(c);
        return NULL;
    }
    return c;
}

static fuse_node_t *locate(const char *path, fuse_connection_t **c)
{
    const char *rest = NULL;
    *c = connection_of(path, &rest);
    if (*c == NULL) {
        return NULL;
    }
    int32_t error = 0;
    fuse_node_t *node = fuse_node_walk(*c, rest, &error);
    if (node == NULL) {
        fuse_connection_drop(*c);
        *c = NULL;
    }
    return node;
}

static void leave(fuse_connection_t *c, fuse_node_t *node)
{
    if (c != NULL) {
        fuse_node_put(c, node);
        fuse_connection_drop(c);
    }
}

static int32_t locate_parent(const char *path, fuse_place_t *place)
{
    const char *rest = NULL;
    memset(place, 0, sizeof(*place));
    fuse_connection_t *c = connection_of(path, &rest);
    if (c == NULL) {
        return ERROR_NOT_FOUND;
    }
    const char *slash = strrchr(rest, '/');
    const size_t length = slash != NULL ? strlen(slash + 1) : 0u;
    char *folder = length != 0u ? (char *)malloc((size_t)(slash - rest) + 1u) : NULL;
    int32_t error = ERROR_INVALID;
    if (folder != NULL) {
        memcpy(folder, rest, (size_t)(slash - rest));
        folder[slash - rest] = '\0';
        place->node = fuse_node_walk(c, folder, &error);
        free(folder);
    }
    if (place->node == NULL) {
        fuse_connection_drop(c);
        return error;
    }
    place->connection = c;
    place->name = slash + 1;
    place->length = (uint32_t)length;
    return 0;
}

static void leave_parent(const fuse_place_t *place)
{
    leave(place->connection, place->node);
}

static fuse_part_t name_part(const fuse_place_t *place)
{
    return (fuse_part_t){ place->name, place->length + 1u };
}

static uint32_t allowed(uint32_t mode)
{
    return mode & ~process_get_umask(process_get_current_pid());
}

static int32_t make_entry(const fuse_place_t *place, uint32_t opcode, fuse_part_t first,
                          fuse_part_t second)
{
    fuse_entry_out_t entry;
    fuse_call_t call = {
        .opcode = opcode, .node = place->node->id, .parts = { first, second },
        .reply = &entry, .reply_size = sizeof(entry),
    };
    const int32_t error = fuse_call(place->connection, &call);
    if (error == 0) {
        fuse_node_t *node = fuse_node_learn(place->connection, place->node->id, place->name,
                                            place->length, &entry);
        fuse_node_put(place->connection, node);
        fuse_node_stale(place->connection, place->node);
    }
    return error;
}

static uint64_t identity(const fuse_connection_t *c, const fuse_node_t *node,
                         const fuse_attr_t *attr)
{
    const uint64_t own = attr->ino != 0u && attr->ino != INODE_UNKNOWN ? attr->ino : node->id;
    const uint64_t id = own ^ ((uint64_t)c->serial << 40);
    return id != 0u ? id : 1u;
}

static fuse_file_t *file_of(const vfs_file_t *file)
{
    return file != NULL ? (fuse_file_t *)file->driver_data : NULL;
}

static bool file_find(const char *path, vfs_file_t *out)
{
    fuse_connection_t *c = NULL;
    fuse_node_t *node = locate(path, &c);
    fuse_attr_t attr;
    fuse_file_t *open = NULL;
    if (node != NULL && fuse_node_attr(c, node, &attr) && !fuse_attr_is(&attr, TYPE_DIRECTORY) &&
        !fuse_attr_is(&attr, TYPE_LINK)) {
        open = (fuse_file_t *)malloc(sizeof(*open));
    }
    if (open == NULL) {
        leave(c, node);
        return false;
    }
    *open = (fuse_file_t){ .connection = c, .node = node };
    out->internal_id = identity(c, node, &attr);
    out->size = attr.size;
    out->driver_data = open;
    return true;
}

static void file_release(fuse_file_t *open)
{
    if (!open->opened) {
        return;
    }
    open->opened = false;
    if (open->written) {
        const fuse_flush_in_t flush = { .fh = open->handle };
        fuse_post(open->connection, FUSE_FLUSH, open->node->id, &flush, sizeof(flush));
    }
    const fuse_release_in_t release = { .fh = open->handle, .flags = open->flags };
    fuse_post(open->connection, FUSE_RELEASE, open->node->id, &release, sizeof(release));
    __atomic_sub_fetch(&open->connection->open_files, 1u, __ATOMIC_ACQ_REL);
}

static bool file_close(vfs_file_t *file)
{
    fuse_file_t *open = file_of(file);
    if (open == NULL) {
        return false;
    }
    file->driver_data = NULL;
    file_release(open);
    leave(open->connection, open->node);
    free(open);
    return true;
}

static void file_drop(vfs_file_t *file)
{
    (void)file_close(file);
}

static bool open_as(fuse_file_t *open, uint32_t flags)
{
    const fuse_open_in_t in = { .flags = flags & OPEN_FLAGS_KEPT };
    fuse_open_out_t reply;
    fuse_call_t call = {
        .opcode = FUSE_OPEN, .node = open->node->id, .parts = { { &in, sizeof(in) } },
        .reply = &reply, .reply_size = sizeof(reply),
    };
    const int32_t error = fuse_call(open->connection, &call);
    if (error != 0 && error != ERROR_NOT_SUPPORTED) {
        return false;
    }
    file_release(open);
    open->handle = error == 0 ? reply.fh : 0u;
    open->flags = in.flags;
    open->opened = true;
    open->written = false;
    __atomic_add_fetch(&open->connection->open_files, 1u, __ATOMIC_ACQ_REL);
    open->keep_cache = error == 0 && (reply.open_flags & FUSE_KEEP_CACHE) != 0u;
    return true;
}

static bool file_open(vfs_file_t *file, uint64_t flags)
{
    fuse_file_t *open = file_of(file);
    if (open == NULL || !open_as(open, (uint32_t)flags)) {
        return false;
    }
    if (!open->keep_cache) {
        vfs_note_content_changed(file);
    }
    return true;
}

static bool ready_for(fuse_file_t *open, uint32_t access)
{
    const uint32_t now = open->flags & ACCESS_MODES;
    return open->opened && (now == access || now == ACCESS_BOTH)
               ? true
               : open_as(open, open->opened ? ACCESS_BOTH : access);
}

static bool file_read_at(vfs_file_t *file, uint64_t offset, uint8_t *buffer, uint32_t size)
{
    fuse_file_t *open = file_of(file);
    if (open == NULL || !ready_for(open, ACCESS_READ)) {
        return false;
    }
    fuse_connection_t *c = open->connection;
    while (size != 0u) {
        const uint32_t part = size < c->max_read ? size : c->max_read;
        const fuse_read_in_t in = {
            .fh = open->handle, .offset = offset, .size = part, .flags = open->flags,
        };
        const uint32_t in_size = c->minor < FUSE_MINOR_FH
                                     ? (uint32_t)offsetof(fuse_read_in_t, lock_owner)
                                     : (uint32_t)sizeof(in);
        fuse_call_t call = {
            .opcode = FUSE_READ, .node = open->node->id, .parts = { { &in, in_size } },
            .reply = buffer, .reply_size = part,
        };
        if (fuse_call(c, &call) != 0) {
            return false;
        }
        if (call.got < part) {
            memset(buffer + call.got, 0, size - call.got);
            return true;
        }
        offset += part;
        buffer += part;
        size -= part;
    }
    return true;
}

static bool file_write_at(vfs_file_t *file, uint64_t offset, const uint8_t *buffer,
                          uint32_t size)
{
    fuse_file_t *open = file_of(file);
    if (open == NULL || !ready_for(open, ACCESS_WRITE)) {
        return false;
    }
    fuse_connection_t *c = open->connection;
    while (size != 0u) {
        const uint32_t part = size < c->max_write ? size : c->max_write;
        const fuse_write_in_t in = {
            .fh = open->handle, .offset = offset, .size = part, .flags = open->flags,
        };
        const uint32_t in_size = c->minor < FUSE_MINOR_FH
                                     ? (uint32_t)offsetof(fuse_write_in_t, lock_owner)
                                     : (uint32_t)sizeof(in);
        fuse_write_out_t reply;
        fuse_call_t call = {
            .opcode = FUSE_WRITE, .node = open->node->id,
            .parts = { { &in, in_size }, { buffer, part } },
            .reply = &reply, .reply_size = sizeof(reply),
        };
        if (fuse_call(c, &call) != 0 || reply.size == 0u || reply.size > part) {
            return false;
        }
        open->written = true;
        offset += reply.size;
        buffer += reply.size;
        size -= reply.size;
        fuse_node_grow(c, open->node, offset);
    }
    return true;
}

static uint64_t file_size(vfs_file_t *file)
{
    const fuse_file_t *open = file_of(file);
    fuse_attr_t attr;
    return open != NULL && fuse_node_attr(open->connection, open->node, &attr) ? attr.size : 0u;
}

static bool file_read(vfs_file_t *file, uint8_t *buffer)
{
    return file_read_at(file, 0u, buffer, (uint32_t)file_size(file));
}

static bool file_write(vfs_file_t *file, const uint8_t *buffer)
{
    return file_write_at(file, 0u, buffer, (uint32_t)file_size(file));
}

static bool change_attr(fuse_connection_t *c, fuse_node_t *node, const fuse_setattr_in_t *in)
{
    fuse_attr_out_t reply;
    fuse_call_t call = {
        .opcode = FUSE_SETATTR, .node = node->id, .parts = { { in, sizeof(*in) } },
        .reply = &reply, .reply_size = sizeof(reply),
    };
    if (fuse_call(c, &call) != 0) {
        return false;
    }
    fuse_node_set_attr(c, node, &reply);
    return true;
}

static bool file_truncate(vfs_file_t *file, uint64_t size)
{
    fuse_file_t *open = file_of(file);
    if (open == NULL) {
        return false;
    }
    fuse_setattr_in_t in = { .valid = FUSE_SET_SIZE, .size = size };
    if (open->opened && (open->flags & ACCESS_MODES) != ACCESS_READ) {
        in.valid |= FUSE_SET_HANDLE;
        in.fh = open->handle;
    }
    if (!change_attr(open->connection, open->node, &in)) {
        return false;
    }
    file->size = size;
    return true;
}

static bool path_change(const char *path, vfs_file_t *file, const fuse_setattr_in_t *in)
{
    fuse_file_t *open = file_of(file);
    if (open != NULL) {
        return change_attr(open->connection, open->node, in);
    }
    fuse_connection_t *c = NULL;
    fuse_node_t *node = locate(path, &c);
    const bool ok = node != NULL && change_attr(c, node, in);
    leave(c, node);
    return ok;
}

static bool path_attr(const char *path, vfs_file_t *file, fuse_attr_t *attr)
{
    fuse_file_t *open = file_of(file);
    if (open != NULL) {
        return fuse_node_attr(open->connection, open->node, attr);
    }
    fuse_connection_t *c = NULL;
    fuse_node_t *node = locate(path, &c);
    const bool ok = node != NULL && fuse_node_attr(c, node, attr);
    leave(c, node);
    return ok;
}

static int32_t path_mode(const char *path, vfs_file_t *file)
{
    fuse_attr_t attr;
    return path_attr(path, file, &attr) ? (int32_t)(attr.mode & MODE_BITS) : -1;
}

static bool path_set_mode(const char *path, vfs_file_t *file, uint32_t mode)
{
    fuse_attr_t attr;
    if (!path_attr(path, file, &attr)) {
        return false;
    }
    const fuse_setattr_in_t in = {
        .valid = FUSE_SET_MODE, .mode = (attr.mode & ~MODE_BITS) | (mode & MODE_BITS),
    };
    return path_change(path, file, &in);
}

static bool path_owner(const char *path, vfs_file_t *file, uint32_t *uid, uint32_t *gid)
{
    fuse_attr_t attr;
    if (!path_attr(path, file, &attr)) {
        return false;
    }
    *uid = attr.uid;
    *gid = attr.gid;
    return true;
}

static bool path_set_owner(const char *path, vfs_file_t *file, uint32_t uid, uint32_t gid)
{
    fuse_attr_t attr;
    if (path_attr(path, file, &attr) && attr.uid == uid && attr.gid == gid) {
        return true;
    }
    const fuse_setattr_in_t in = {
        .valid = FUSE_SET_UID | FUSE_SET_GID, .uid = uid, .gid = gid,
    };
    return path_change(path, file, &in);
}

static bool path_times(const char *path, vfs_file_t *file, vfs_times_t *out)
{
    fuse_attr_t attr;
    if (!path_attr(path, file, &attr)) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->atime = (vfs_timespec_t){ (int64_t)attr.atime, attr.atimensec };
    out->mtime = (vfs_timespec_t){ (int64_t)attr.mtime, attr.mtimensec };
    out->ctime = (vfs_timespec_t){ (int64_t)attr.ctime, attr.ctimensec };
    return true;
}

static bool path_set_times(const char *path, vfs_file_t *file, const vfs_timespec_t *atime,
                           const vfs_timespec_t *mtime)
{
    fuse_setattr_in_t in = { 0 };
    if (atime != NULL) {
        in.valid |= FUSE_SET_ATIME;
        in.atime = (uint64_t)atime->sec;
        in.atimensec = atime->nsec;
    }
    if (mtime != NULL) {
        in.valid |= FUSE_SET_MTIME;
        in.mtime = (uint64_t)mtime->sec;
        in.mtimensec = mtime->nsec;
    }
    return in.valid == 0u || path_change(path, file, &in);
}

static uint32_t path_links(const char *path, vfs_file_t *file)
{
    fuse_attr_t attr;
    return path_attr(path, file, &attr) ? attr.nlink : 0u;
}

static bool path_space(const char *path, vfs_file_t *file, uint64_t *total, uint64_t *available)
{
    const char *rest = NULL;
    const fuse_file_t *open = file_of(file);
    fuse_connection_t *c = open != NULL ? open->connection : connection_of(path, &rest);
    if (c == NULL) {
        return false;
    }
    fuse_statfs_out_t reply;
    fuse_call_t call = {
        .opcode = FUSE_STATFS, .node = FUSE_ROOT_ID, .reply = &reply,
        .reply_size = sizeof(reply),
    };
    const bool ok = fuse_call(c, &call) == 0;
    if (ok) {
        const uint64_t unit = reply.frsize != 0u ? reply.frsize
                              : reply.bsize != 0u ? reply.bsize : SECTOR;
        *total = reply.blocks * unit;
        *available = reply.bavail * unit;
    }
    if (open == NULL) {
        fuse_connection_drop(c);
    }
    return ok;
}

static int32_t make_file(const fuse_place_t *place)
{
    const fuse_connection_t *c = place->connection;
    const fuse_mknod_in_t node = { .mode = TYPE_REGULAR | allowed(FILE_MODE) };
    const uint32_t old = 2u * (uint32_t)sizeof(uint32_t);
    const uint32_t node_size = c->minor < FUSE_MINOR_UMASK ? old : (uint32_t)sizeof(node);
    const int32_t error = make_entry(place, FUSE_MKNOD, (fuse_part_t){ &node, node_size },
                                     name_part(place));
    if (error != ERROR_NOT_SUPPORTED) {
        return error;
    }
    const fuse_create_in_t create = {
        .flags = ACCESS_BOTH | 0100u, .mode = TYPE_REGULAR | allowed(FILE_MODE),
    };
    const uint32_t create_size = c->minor < FUSE_MINOR_UMASK ? old : (uint32_t)sizeof(create);
    fuse_create_out_t reply;
    fuse_call_t call = {
        .opcode = FUSE_CREATE, .node = place->node->id,
        .parts = { { &create, create_size }, name_part(place) },
        .reply = &reply, .reply_size = sizeof(reply),
    };
    const int32_t rc = fuse_call(place->connection, &call);
    if (rc == 0) {
        const fuse_release_in_t release = { .fh = reply.open.fh, .flags = ACCESS_BOTH };
        fuse_post(place->connection, FUSE_RELEASE, reply.entry.nodeid, &release,
                  sizeof(release));
        fuse_node_put(place->connection,
                      fuse_node_learn(place->connection, place->node->id, place->name,
                                      place->length, &reply.entry));
        fuse_node_stale(place->connection, place->node);
    }
    return rc;
}

static bool path_creat(const char *path)
{
    fuse_place_t place;
    if (locate_parent(path, &place) != 0) {
        return false;
    }
    int32_t error = 0;
    fuse_node_t *there = fuse_node_lookup(place.connection, place.node->id, place.name,
                                          place.length, &error);
    if (there != NULL) {
        fuse_attr_t attr;
        error = fuse_node_attr(place.connection, there, &attr) &&
                fuse_attr_is(&attr, TYPE_REGULAR) ? 0 : ERROR_EXISTS;
        fuse_node_put(place.connection, there);
    } else {
        error = make_file(&place);
    }
    leave_parent(&place);
    return error == 0;
}

static int32_t path_creat_excl(const char *path, const uint8_t *data, uint32_t size)
{
    if (data == NULL && size != 0u) {
        return ERROR_NOT_PERMITTED;
    }
    fuse_place_t place;
    int32_t error = locate_parent(path, &place);
    if (error != 0) {
        return error;
    }
    fuse_node_t *there = fuse_node_lookup(place.connection, place.node->id, place.name,
                                          place.length, &error);
    if (there != NULL) {
        fuse_node_put(place.connection, there);
        error = ERROR_EXISTS;
    } else if (error == ERROR_NOT_FOUND) {
        error = make_file(&place);
    }
    leave_parent(&place);
    vfs_file_t file;
    if (error != 0 || size == 0u) {
        return error;
    }
    if (!file_find(path, &file)) {
        return ERROR_IO;
    }
    const bool ok = file_write_at(&file, 0u, data, size);
    file_drop(&file);
    return ok ? 0 : ERROR_IO;
}

static bool path_mkdir(const char *path)
{
    fuse_place_t place;
    if (locate_parent(path, &place) != 0) {
        return false;
    }
    const fuse_mkdir_in_t in = { .mode = allowed(DIR_MODE) };
    const int32_t error = make_entry(&place, FUSE_MKDIR, (fuse_part_t){ &in, sizeof(in) },
                                     name_part(&place));
    leave_parent(&place);
    return error == 0;
}

static bool path_symlink(const char *target, const char *path)
{
    fuse_place_t place;
    if (locate_parent(path, &place) != 0) {
        return false;
    }
    const int32_t error = make_entry(&place, FUSE_SYMLINK, name_part(&place),
                                     (fuse_part_t){ target, (uint32_t)strlen(target) + 1u });
    leave_parent(&place);
    return error == 0;
}

static bool path_unlink(const char *path)
{
    fuse_place_t place;
    if (locate_parent(path, &place) != 0) {
        return false;
    }
    fuse_connection_t *c = place.connection;
    int32_t error = 0;
    fuse_attr_t attr;
    fuse_node_t *victim = fuse_node_lookup(c, place.node->id, place.name, place.length, &error);
    if (victim != NULL && fuse_node_attr(c, victim, &attr)) {
        fuse_call_t call = {
            .opcode = fuse_attr_is(&attr, TYPE_DIRECTORY) ? FUSE_RMDIR : FUSE_UNLINK,
            .node = place.node->id, .parts = { name_part(&place) },
        };
        error = fuse_call(c, &call);
        if (error == 0) {
            fuse_nodes_expire(c, place.node->id, place.name, place.length);
            fuse_node_stale(c, victim);
            fuse_node_stale(c, place.node);
        }
    } else if (error == 0) {
        error = ERROR_IO;
    }
    fuse_node_put(c, victim);
    leave_parent(&place);
    return error == 0;
}

static int32_t path_rename(const char *from, const char *to)
{
    fuse_place_t source;
    fuse_place_t target;
    int32_t error = locate_parent(from, &source);
    if (error != 0) {
        return error;
    }
    error = locate_parent(to, &target);
    if (error == 0 && source.connection != target.connection) {
        leave_parent(&target);
        error = VFS_RENAME_NOT_MINE;
    } else if (error == 0) {
        fuse_call_t call = {
            .opcode = FUSE_RENAME, .node = source.node->id,
            .parts = { { &target.node->id, sizeof(uint64_t) }, name_part(&source),
                       name_part(&target) },
        };
        error = fuse_call(source.connection, &call);
        fuse_nodes_expire(source.connection, source.node->id, source.name, source.length);
        fuse_nodes_expire(target.connection, target.node->id, target.name, target.length);
        fuse_node_stale(source.connection, source.node);
        fuse_node_stale(target.connection, target.node);
        leave_parent(&target);
    }
    leave_parent(&source);
    return error;
}

static int32_t path_link(const char *from, const char *to)
{
    fuse_connection_t *c = NULL;
    fuse_node_t *node = locate(from, &c);
    if (node == NULL) {
        return ERROR_NOT_FOUND;
    }
    fuse_place_t place;
    int32_t error = locate_parent(to, &place);
    if (error == 0) {
        error = place.connection != c ? VFS_RENAME_NOT_MINE
                                      : make_entry(&place, FUSE_LINK,
                                                   (fuse_part_t){ &node->id, sizeof(uint64_t) },
                                                   name_part(&place));
        fuse_node_stale(c, node);
        leave_parent(&place);
    }
    leave(c, node);
    return error;
}

static int32_t path_readlink(const char *path, char *buffer, uint32_t size)
{
    fuse_connection_t *c = NULL;
    fuse_node_t *node = locate(path, &c);
    fuse_attr_t attr;
    int32_t length = -1;
    if (node != NULL && size != 0u && fuse_node_attr(c, node, &attr) &&
        fuse_attr_is(&attr, TYPE_LINK)) {
        fuse_call_t call = {
            .opcode = FUSE_READLINK, .node = node->id, .reply = buffer, .reply_size = size,
        };
        length = fuse_call(c, &call) == 0 ? (int32_t)call.got : -1;
    }
    leave(c, node);
    return length;
}

static int32_t dir_open(const char *path)
{
    fuse_connection_t *c = NULL;
    fuse_node_t *node = locate(path, &c);
    fuse_attr_t attr;
    fuse_dir_t *dir = NULL;
    if (node != NULL && fuse_node_attr(c, node, &attr) && fuse_attr_is(&attr, TYPE_DIRECTORY)) {
        dir = (fuse_dir_t *)malloc(sizeof(*dir));
    }
    if (dir == NULL) {
        leave(c, node);
        return -1;
    }
    memset(dir, 0, sizeof(*dir));
    dir->connection = c;
    dir->node = node;
    int32_t handle = -1;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_dirs_lock);
    for (uint32_t i = 0u; i < DIR_HANDLES && handle < 0; ++i) {
        if (g_dirs[i] == NULL) {
            g_dirs[i] = dir;
            handle = (int32_t)i;
        }
    }
    spinlock_unlock(&g_dirs_lock);
    irq_restore(flags);
    if (handle < 0) {
        leave(c, node);
        free(dir);
    }
    return handle;
}

static bool dir_begin(fuse_dir_t *dir)
{
    const fuse_open_in_t in = { 0 };
    fuse_open_out_t reply;
    fuse_call_t call = {
        .opcode = FUSE_OPENDIR, .node = dir->node->id, .parts = { { &in, sizeof(in) } },
        .reply = &reply, .reply_size = sizeof(reply),
    };
    const int32_t error = fuse_call(dir->connection, &call);
    dir->used = error == 0;
    dir->handle = error == 0 ? reply.fh : 0u;
    return error == 0 || error == ERROR_NOT_SUPPORTED;
}

static bool dir_fill(fuse_dir_t *dir)
{
    const fuse_read_in_t in = { .fh = dir->handle, .offset = dir->offset, .size = DIR_BYTES };
    fuse_call_t call = {
        .opcode = FUSE_READDIR, .node = dir->node->id,
        .parts = { { &in, dir->connection->minor < FUSE_MINOR_FH
                              ? (uint32_t)offsetof(fuse_read_in_t, lock_owner)
                              : (uint32_t)sizeof(in) } },
        .reply = dir->data, .reply_size = DIR_BYTES,
    };
    if (fuse_call(dir->connection, &call) != 0) {
        return false;
    }
    dir->at = 0u;
    dir->size = call.got;
    return true;
}

static bool is_dots(const char *name)
{
    return name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'));
}

static int32_t dir_read(int32_t handle, vfs_dirent_t *out)
{
    fuse_dir_t *dir = handle >= 0 && (uint32_t)handle < DIR_HANDLES ? g_dirs[handle] : NULL;
    if (dir == NULL || (!dir->used && dir->offset == 0u && dir->size == 0u && !dir_begin(dir))) {
        return -1;
    }
    for (;;) {
        fuse_dirent_t entry;
        if (dir->size - dir->at < sizeof(entry)) {
            if (!dir_fill(dir)) {
                return -1;
            }
            if (dir->size < sizeof(entry)) {
                return 0;
            }
        }
        memcpy(&entry, dir->data + dir->at, sizeof(entry));
        const uint32_t name_at = dir->at + (uint32_t)sizeof(entry);
        if (entry.namelen == 0u || entry.namelen > DIR_NAME_MAX ||
            entry.namelen > dir->size - name_at) {
            return -1;
        }
        memcpy(out->name, dir->data + name_at, entry.namelen);
        out->name[entry.namelen] = '\0';
        const uint32_t next = name_at + ((entry.namelen + 7u) & ~7u);
        dir->at = next < dir->size ? next : dir->size;
        dir->offset = entry.off;
        if (is_dots(out->name)) {
            continue;
        }
        out->is_directory = entry.type == TYPE_DIRECTORY >> 12u;
        out->size = 0u;
        int32_t error = 0;
        fuse_attr_t attr;
        fuse_node_t *node = fuse_node_lookup(dir->connection, dir->node->id, out->name,
                                             entry.namelen, &error);
        if (node != NULL && fuse_node_attr(dir->connection, node, &attr)) {
            out->is_directory = fuse_attr_is(&attr, TYPE_DIRECTORY);
            out->size = attr.size;
        }
        fuse_node_put(dir->connection, node);
        return 1;
    }
}

static int32_t dir_close(int32_t handle)
{
    if (handle < 0 || (uint32_t)handle >= DIR_HANDLES) {
        return -1;
    }
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_dirs_lock);
    fuse_dir_t *dir = g_dirs[handle];
    g_dirs[handle] = NULL;
    spinlock_unlock(&g_dirs_lock);
    irq_restore(flags);
    if (dir == NULL) {
        return -1;
    }
    if (dir->used) {
        const fuse_release_in_t release = { .fh = dir->handle };
        fuse_post(dir->connection, FUSE_RELEASEDIR, dir->node->id, &release, sizeof(release));
    }
    leave(dir->connection, dir->node);
    free(dir);
    return 0;
}

static void ignore_list_root(void)
{
}

static void ignore_case(bool enabled)
{
    (void)enabled;
}

static bool always_case_sensitive(void)
{
    return true;
}

static const vfs_driver_t g_fuse_driver = {
    .fs_type = "fuseblk",
    .media_kind = VFS_MEDIA_KIND_DISK,
    .find_file = file_find,
    .read_file = file_read,
    .write_file = file_write,
    .read_at = file_read_at,
    .write_at = file_write_at,
    .truncate = file_truncate,
    .get_file_size = file_size,
    .creat = path_creat,
    .creat_excl = path_creat_excl,
    .mkdir = path_mkdir,
    .opendir = dir_open,
    .readdir = dir_read,
    .closedir = dir_close,
    .open_file = file_open,
    .close_file = file_close,
    .release_lookup = file_drop,
    .unlink = path_unlink,
    .rename = path_rename,
    .link = path_link,
    .symlink = path_symlink,
    .readlink = path_readlink,
    .get_mode = path_mode,
    .set_mode = path_set_mode,
    .get_owner = path_owner,
    .set_owner = path_set_owner,
    .get_times = path_times,
    .set_times = path_set_times,
    .get_links = path_links,
    .get_space = path_space,
    .list_root = ignore_list_root,
    .set_case_sensitive = ignore_case,
    .get_case_sensitive = always_case_sensitive,
};

const vfs_driver_t *fuse_fs_get_vfs_driver(void)
{
    return &g_fuse_driver;
}

bool fuse_fs_type(const char *type)
{
    static const char block[] = "fuseblk";
    return (strncmp(type, block, 4u) == 0 && (type[4] == '\0' || type[4] == '.')) ||
           (strncmp(type, block, 7u) == 0 && (type[7] == '\0' || type[7] == '.'));
}

static bool option_number(const char *options, const char *name, uint32_t *out)
{
    const size_t length = strlen(name);
    for (const char *at = options; at != NULL; at = strchr(at, ',')) {
        at += *at == ',' ? 1 : 0;
        if (strncmp(at, name, length) != 0) {
            continue;
        }
        uint32_t value = 0u;
        const char *digit = at + length;
        while (*digit >= '0' && *digit <= '9') {
            value = value * 10u + (uint32_t)(*digit++ - '0');
        }
        *out = value;
        return true;
    }
    return false;
}

int64_t fuse_fs_mount(const vfs_file_t *device, const char *options, uint32_t owner, char *path,
                      uint32_t cap)
{
    if (device == NULL || device->fs_driver == NULL ||
        device->fs_driver->dev_wait != fuse_device_get_vfs_driver()->dev_wait ||
        device->driver_data == NULL) {
        return ERROR_INVALID;
    }
    fuse_connection_t *c = (fuse_connection_t *)device->driver_data;
    uint32_t value = 0u;
    const bool allow_other = option_number(options, "allow_other", &value);
    const uint32_t user_id = option_number(options, "user_id=", &value) ? value : 0u;
    if (owner != 0u && (allow_other || user_id != owner)) {
        return ERROR_NOT_PERMITTED;
    }
    if (c->mounted) {
        return ERROR_BUSY;
    }
    c->allow_other = allow_other;
    c->user_id = user_id;
    c->owner = owner;
    if (option_number(options, "max_read=", &value) && value >= FUSE_SMALL_WRITE &&
        value < FUSE_DATA_MAX) {
        c->max_read = value;
    }
    fuse_connection_hold(c);
    if (!fuse_connection_start(c)) {
        fuse_connection_drop(c);
        return ERROR_BUSY;
    }
    (void)snprintf(path, cap, FUSE_FS_PREFIX "/%u", c->index);
    return 0;
}

static fuse_connection_t *mounted_at(const char *path)
{
    static const char prefix[] = FUSE_FS_PREFIX "/";
    uint32_t index = 0u;
    if (strncmp(path, prefix, sizeof(prefix) - 1u) != 0) {
        return NULL;
    }
    for (const char *p = path + sizeof(prefix) - 1u; *p >= '0' && *p <= '9'; ++p) {
        index = index * 10u + (uint32_t)(*p - '0');
    }
    fuse_connection_t *c = fuse_connection_at(index);
    if (c != NULL && !c->mounted) {
        fuse_connection_drop(c);
        return NULL;
    }
    return c;
}

bool fuse_fs_allow_other(const char *path)
{
    fuse_connection_t *c = mounted_at(path);
    if (c == NULL) {
        return false;
    }
    c->allow_other = true;
    fuse_connection_drop(c);
    return true;
}

int64_t fuse_fs_unmount(const char *path, bool force)
{
    fuse_connection_t *c = mounted_at(path);
    if (c == NULL) {
        return ERROR_INVALID;
    }
    if (!force && c->connected && __atomic_load_n(&c->open_files, __ATOMIC_ACQUIRE) != 0u) {
        fuse_connection_drop(c);
        return ERROR_BUSY;
    }
    if (c->ready) {
        fuse_call_t call = { .opcode = FUSE_DESTROY };
        (void)fuse_call(c, &call);
    }
    const bool was_mounted = __atomic_exchange_n(&c->mounted, false, __ATOMIC_ACQ_REL);
    fuse_connection_abort(c);
    fuse_connection_drop(c);
    if (was_mounted) {
        fuse_connection_drop(c);
    }
    return 0;
}

void fuse_fs_daemon_gone(const vfs_file_t *device)
{
    fuse_connection_t *c = (fuse_connection_t *)device->driver_data;
    char path[32];
    if (c->owner == 0u || !__atomic_exchange_n(&c->mounted, false, __ATOMIC_ACQ_REL)) {
        return;
    }
    (void)snprintf(path, sizeof(path), FUSE_FS_PREFIX "/%u", c->index);
    mount_remove_source(path);
    fuse_connection_drop(c);
}
