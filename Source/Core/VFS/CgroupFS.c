#include "Core/VFS/CgroupFS.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Process/ProcessManager.h"
#include "Core/Sync/SleepLock.h"
#include "Core/VFS/CgroupFiles.h"
#include "Core/VFS/MountTable.h"
#include "Core/VFS/VFS_Access.h"
#include "Kernel/Status.h"

#define DIRECTORIES_MAX 1024u
#define PATH_BYTES      256u
#define WRITE_MAX       256u
#define POLL_IN         0x0001u
#define POLL_PRIORITY   0x0002u
#define POLL_OUT        0x0004u
#define POLL_ERROR      0x0008u
#define ID_KIND_BITS    8u
#define ID_GROUP_BITS   16u

typedef struct {
    uint32_t group;
    uint32_t serial;
    uint32_t kind;
    uint32_t seen;
    uint32_t uid;
    sleep_lock_t lock;
    cgroup_text_t text;
} opened_t;

typedef struct {
    bool used;
    uint32_t group;
    uint32_t serial;
    uint32_t cursor;
} directory_t;

static directory_t g_directories[DIRECTORIES_MAX];

static const char *inside_mount(const char *path)
{
    const size_t length = sizeof(CGROUP_MOUNT) - 1u;
    return strncmp(path, CGROUP_MOUNT, length) == 0 &&
                   (path[length] == '\0' || path[length] == '/')
               ? path + length : NULL;
}

static uint32_t group_at_path(const char *path)
{
    const char *inside = inside_mount(path);
    return inside != NULL ? cgroup_find(inside) : CGROUP_MAX;
}

uint32_t cgroupfs_group_of(const char *path)
{
    char real[PATH_BYTES];
    bool read_only = false;
    return group_at_path(mount_translate(path, real, sizeof(real), &read_only) ? real : path);
}

uint64_t cgroupfs_identity(uint32_t group)
{
    char path[PATH_BYTES] = CGROUP_MOUNT;
    if (group != CGROUP_ROOT) {
        cgroup_path(group, path + sizeof(CGROUP_MOUNT) - 1u, sizeof(path) - (uint32_t)sizeof(CGROUP_MOUNT) + 1u);
    }
    return vfs_directory_identity(path);
}

static uint32_t split(const char *path, const char **name)
{
    char folder[PATH_BYTES];
    const char *slash = strrchr(path, '/');
    const size_t length = slash != NULL ? (size_t)(slash - path) : 0u;
    if (inside_mount(path) == NULL || length == 0u || length >= sizeof(folder)) {
        return CGROUP_MAX;
    }
    memcpy(folder, path, length);
    folder[length] = '\0';
    *name = slash + 1;
    return group_at_path(folder);
}

static uint32_t file_at_path(const char *path, uint32_t *group)
{
    const char *name = NULL;
    *group = split(path, &name);
    for (uint32_t i = 0u; *group < CGROUP_MAX && i < cgroup_file_count(); ++i) {
        if (strcmp(cgroup_file_at(i)->name, name) == 0) {
            return cgroup_file_is_in(i, *group) ? i : CGROUP_FILE_KINDS;
        }
    }
    return CGROUP_FILE_KINDS;
}

static bool decode(const vfs_file_t *file, uint32_t *group, uint32_t *kind)
{
    const uint64_t id = file->internal_id;
    *kind = (uint32_t)(id & ((1u << ID_KIND_BITS) - 1u)) - 1u;
    *group = (uint32_t)(id >> ID_KIND_BITS) & ((1u << ID_GROUP_BITS) - 1u);
    return *kind < cgroup_file_count() && *group < cgroup_limit() &&
           cgroup_at(*group)->serial == (uint32_t)(id >> (ID_KIND_BITS + ID_GROUP_BITS));
}

static bool find_file(const char *path, vfs_file_t *out)
{
    uint32_t group;
    const uint32_t kind = out != NULL ? file_at_path(path, &group) : CGROUP_FILE_KINDS;
    if (kind == CGROUP_FILE_KINDS) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->internal_id = ((uint64_t)cgroup_at(group)->serial << (ID_KIND_BITS + ID_GROUP_BITS)) |
                       (group << ID_KIND_BITS) | (kind + 1u);
    return true;
}

static uint32_t event_count(const opened_t *opened)
{
    const cgroup_t *at = cgroup_at(opened->group);
    const char *name = cgroup_file_at(opened->kind)->name;
    if (strcmp(name, "cgroup.events") == 0) return at->event_seq;
    if (strcmp(name, "pids.events") == 0) return at->pids_seq;
    return strncmp(name, "memory.events", 13) == 0 ? at->memory_seq : 0u;
}

static bool open_file(vfs_file_t *file, uint64_t flags)
{
    uint32_t group, kind;
    (void)flags;
    if (!decode(file, &group, &kind)) {
        return false;
    }
    opened_t *opened = malloc(sizeof(*opened));
    char *text = malloc(CGROUP_TEXT_MAX);
    if (opened == NULL || text == NULL) {
        free(opened);
        free(text);
        return false;
    }
    memset(opened, 0, sizeof(*opened));
    opened->group = group;
    opened->serial = cgroup_at(group)->serial;
    opened->kind = kind;
    opened->uid = process_access_uid(process_get_current_pid());
    opened->text = (cgroup_text_t){ .text = text, .cap = CGROUP_TEXT_MAX };
    opened->seen = event_count(opened);
    file->driver_data = opened;
    return true;
}

static bool close_file(vfs_file_t *file)
{
    opened_t *opened = file->driver_data;
    if (opened != NULL) {
        free(opened->text.text);
        free(opened);
        file->driver_data = NULL;
    }
    return true;
}

static opened_t *live(const vfs_file_t *file)
{
    opened_t *opened = file != NULL ? file->driver_data : NULL;
    return opened != NULL && cgroup_is_live(opened->group) &&
                   cgroup_at(opened->group)->serial == opened->serial
               ? opened : NULL;
}

static uint64_t get_file_size(vfs_file_t *file)
{
    opened_t *opened = live(file);
    if (opened == NULL) {
        return VFS_SIZE_GONE;
    }
    const cgroup_file_t *kind = cgroup_file_at(opened->kind);
    sleep_lock_take(&opened->lock);
    opened->text.used = 0u;
    opened->seen = event_count(opened);
    if (kind->show != NULL) {
        kind->show(opened->group, kind->which, &opened->text);
    }
    const uint64_t size = opened->text.used;
    sleep_lock_drop(&opened->lock);
    return size;
}

static bool read_at(vfs_file_t *file, uint64_t offset, uint8_t *buffer, uint32_t size)
{
    opened_t *opened = file != NULL ? file->driver_data : NULL;
    if (opened == NULL) {
        return false;
    }
    sleep_lock_take(&opened->lock);
    const bool inside = offset <= opened->text.used && size <= opened->text.used - offset;
    if (inside) {
        memcpy(buffer, opened->text.text + offset, size);
    }
    sleep_lock_drop(&opened->lock);
    return inside;
}

static bool read_file(vfs_file_t *file, uint8_t *buffer)
{
    return read_at(file, 0u, buffer, file != NULL ? (uint32_t)file->size : 0u);
}

static int64_t dev_write(vfs_file_t *file, const uint8_t *buffer, uint64_t length,
                         uint32_t nonblock)
{
    char text[WRITE_MAX];
    const opened_t *opened = live(file);
    (void)nonblock;
    if (opened == NULL) {
        return OS_STATUS_NO_DEVICE;
    }
    const cgroup_file_t *kind = cgroup_file_at(opened->kind);
    if (kind->store == NULL || length >= sizeof(text)) {
        return CGROUP_ERROR_INVALID;
    }
    memcpy(text, buffer, length);
    text[length] = '\0';
    if (!cgroup_opener_may(opened->kind, opened->group, opened->uid, text)) {
        return CGROUP_ERROR_ACCESS;
    }
    const int32_t rc = kind->store(opened->group, kind->which, text);
    return rc == 0 ? (int64_t)length : rc;
}

static bool write_file(vfs_file_t *file, const uint8_t *buffer)
{
    (void)file;
    (void)buffer;
    return false;
}

static bool write_at(vfs_file_t *file, uint64_t offset, const uint8_t *buffer, uint32_t size)
{
    (void)offset;
    return dev_write(file, buffer, size, 0u) == (int64_t)size;
}

static uint32_t dev_poll(vfs_file_t *file, uint32_t events)
{
    const opened_t *opened = file != NULL ? file->driver_data : NULL;
    if (live(file) == NULL || opened->seen != event_count(opened)) {
        return POLL_ERROR | (events & (POLL_PRIORITY | POLL_IN | POLL_OUT));
    }
    return events & (POLL_IN | POLL_OUT);
}

static bool truncate_file(vfs_file_t *file, uint64_t size)
{
    (void)file;
    (void)size;
    return true;
}

static bool refuse_path(const char *path)
{
    (void)path;
    return false;
}

static bool make_directory(const char *path)
{
    const char *name = NULL;
    const uint32_t parent = split(path, &name);
    const int32_t self = process_get_current_pid();
    return parent < CGROUP_MAX &&
           cgroup_make(parent, name, process_access_uid(self), process_access_gid(self)) > 0;
}

static bool remove_directory(const char *path)
{
    const uint32_t group = group_at_path(path);
    return group < CGROUP_MAX && cgroup_remove(group) == 0;
}

static int32_t open_directory(const char *path)
{
    const uint32_t group = group_at_path(path);
    if (group >= CGROUP_MAX) {
        return -1;
    }
    for (uint32_t i = 0u; i < DIRECTORIES_MAX; ++i) {
        if (!__atomic_exchange_n(&g_directories[i].used, true, __ATOMIC_ACQ_REL)) {
            g_directories[i].group = group;
            g_directories[i].serial = cgroup_at(group)->serial;
            g_directories[i].cursor = 0u;
            return (int32_t)i;
        }
    }
    return -1;
}

static directory_t *directory_at(int32_t handle)
{
    return handle >= 0 && (uint32_t)handle < DIRECTORIES_MAX && g_directories[handle].used
               ? &g_directories[handle] : NULL;
}

static int32_t read_directory(int32_t handle, vfs_dirent_t *out)
{
    directory_t *directory = directory_at(handle);
    if (directory == NULL || out == NULL) {
        return -1;
    }
    if (!cgroup_is_live(directory->group) ||
        cgroup_at(directory->group)->serial != directory->serial) {
        return 0;
    }
    const uint32_t files = cgroup_file_count();
    while (directory->cursor < files + cgroup_limit()) {
        const uint32_t at = directory->cursor++;
        const uint32_t child = at - files;
        const char *name = NULL;
        if (at < files) {
            name = cgroup_file_is_in(at, directory->group) ? cgroup_file_at(at)->name : NULL;
        } else if (child != CGROUP_ROOT && cgroup_is_live(child) &&
                   cgroup_at(child)->parent == directory->group) {
            name = cgroup_at(child)->name;
        }
        if (name != NULL) {
            strncpy(out->name, name, sizeof(out->name) - 1u);
            out->name[sizeof(out->name) - 1u] = '\0';
            out->size = 0u;
            out->is_directory = at >= files;
            return 1;
        }
    }
    return 0;
}

static int32_t close_directory(int32_t handle)
{
    directory_t *directory = directory_at(handle);
    if (directory == NULL) {
        return -1;
    }
    __atomic_store_n(&directory->used, false, __ATOMIC_RELEASE);
    return 0;
}

static cgroup_owner_t *owner_of(const char *path, const vfs_file_t *file, uint16_t *mode)
{
    uint32_t group = CGROUP_MAX;
    uint32_t kind = CGROUP_FILE_KINDS;
    if (file != NULL && file->internal_id != 0u) {
        if (!decode(file, &group, &kind)) {
            return NULL;
        }
    } else if (path != NULL) {
        group = group_at_path(path);
        if (group < CGROUP_MAX) {
            *mode = cgroup_at(group)->folder.mode;
            return &cgroup_at(group)->folder;
        }
        kind = file_at_path(path, &group);
    }
    if (kind >= CGROUP_FILE_KINDS) {
        return NULL;
    }
    cgroup_owner_t *owner = &cgroup_at(group)->file[kind];
    *mode = owner->mode != 0u ? owner->mode : cgroup_file_at(kind)->mode;
    return owner;
}

static bool set_mode(const char *path, vfs_file_t *file, uint32_t mode)
{
    uint16_t current;
    cgroup_owner_t *owner = owner_of(path, file, &current);
    if (owner != NULL) {
        owner->mode = (uint16_t)(mode & 0777u);
    }
    return owner != NULL;
}

static int32_t get_mode(const char *path, vfs_file_t *file)
{
    uint16_t mode;
    return owner_of(path, file, &mode) != NULL ? (int32_t)mode : -1;
}

static bool get_owner(const char *path, vfs_file_t *file, uint32_t *uid, uint32_t *gid)
{
    uint16_t mode;
    const cgroup_owner_t *owner = owner_of(path, file, &mode);
    if (owner != NULL) {
        *uid = owner->uid;
        *gid = owner->gid;
    }
    return owner != NULL;
}

static bool set_owner(const char *path, vfs_file_t *file, uint32_t uid, uint32_t gid)
{
    uint16_t mode;
    cgroup_owner_t *owner = owner_of(path, file, &mode);
    if (owner != NULL) {
        owner->uid = uid != UINT32_MAX ? uid : owner->uid;
        owner->gid = gid != UINT32_MAX ? gid : owner->gid;
    }
    return owner != NULL;
}

static void list_root(void)
{
}

static void set_case_sensitive(bool enabled)
{
    (void)enabled;
}

static bool get_case_sensitive(void)
{
    return true;
}

static const vfs_driver_t g_driver = {
    .fs_type = "cgroup2",
    .media_kind = VFS_MEDIA_KIND_LIVE,
    .find_file = find_file,
    .read_file = read_file,
    .write_file = write_file,
    .read_at = read_at,
    .write_at = write_at,
    .truncate = truncate_file,
    .get_file_size = get_file_size,
    .creat = refuse_path,
    .mkdir = make_directory,
    .opendir = open_directory,
    .readdir = read_directory,
    .closedir = close_directory,
    .close_file = close_file,
    .unlink = remove_directory,
    .list_root = list_root,
    .set_case_sensitive = set_case_sensitive,
    .get_case_sensitive = get_case_sensitive,
    .dev_poll = dev_poll,
    .dev_write = dev_write,
    .open_file = open_file,
    .set_mode = set_mode,
    .get_mode = get_mode,
    .get_owner = get_owner,
    .set_owner = set_owner,
};

const vfs_driver_t *cgroupfs_vfs_get_driver(void)
{
    return &g_driver;
}
