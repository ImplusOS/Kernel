#include "Compat/Linux/Linux_Mount.h"

#include <stdio.h>
#include <string.h>

#include "Core/Process/Cgroup.h"
#include "Core/Hardening/Audit.h"
#include "Core/Process/ProcessManager.h"
#include "Core/VFS/Fuse/FuseFS.h"
#include "Core/VFS/MountTable.h"
#include "Core/VFS/VFS.h"
#include "Core/VFS/VFS_Access.h"
#include "Core/VFS/Volume.h"

#define MS_RDONLY      0x1u
#define MS_REMOUNT     0x20u
#define MS_BIND        0x1000u
#define MS_MOVE        0x2000u
#define MS_REC         0x4000u
#define MS_UNBINDABLE  0x20000u
#define MS_PRIVATE     0x40000u
#define MS_SLAVE       0x80000u
#define MS_SHARED      0x100000u
#define MNT_FORCE      0x1u
#define MNT_DETACH     0x2u
#define MS_PROPAGATION (MS_UNBINDABLE | MS_PRIVATE | MS_SLAVE | MS_SHARED)

#define ERROR_PERMISSION (-1)
#define ERROR_NOT_FOUND  (-2)
#define ERROR_ACCESS     (-13)
#define ERROR_NO_BLOCK   (-15)
#define ERROR_NO_DEVICE  (-19)
#define ERROR_NOT_DIR    (-20)
#define ERROR_INVALID    (-22)
#define ERROR_NO_SPACE   (-28)

#define REMOVE_DEPTH     32u
#define USER_MOUNTS_MAX  8u

typedef struct {
    const char *type;
    const char *path;
} known_source_t;

static const known_source_t g_known_sources[] = {
    { "proc", "/proc" },
    { "sysfs", "/sys" },
    { "devtmpfs", "/dev" },
    { "devpts", "/dev/pts" },
};

static uint32_t g_tmpfs_serial;

static bool may_mount(void)
{
    return process_has_capability(CAPABILITY_SYS_ADMIN) && mount_table_is_ours() &&
           (process_may_administer() || (process_in_userns() && mount_is_private()));
}

static bool is_directory(const char *path)
{
    const int32_t handle = vfs_opendir(path);
    if (handle < 0) {
        return false;
    }
    (void)vfs_closedir(handle);
    return true;
}

static bool is_there(const char *path)
{
    vfs_file_t file;
    if (vfs_find_file(path, &file)) {
        vfs_release_lookup(&file);
        return true;
    }
    return is_directory(path);
}

static void remove_tree(char path[MOUNT_PATH_MAX])
{
    const size_t base = strlen(path);
    size_t starts[REMOVE_DEPTH];
    uint32_t depth = 0u;
    for (;;) {
        const int32_t handle = vfs_opendir(path);
        vfs_dirent_t entry;
        const bool more = handle >= 0 && vfs_readdir(handle, &entry) > 0;
        if (handle >= 0) {
            (void)vfs_closedir(handle);
        }
        const size_t length = strlen(path);
        if (!more) {
            (void)vfs_unlink(path);
            if (depth == 0u) {
                return;
            }
            path[starts[--depth]] = '\0';
            continue;
        }
        const size_t name = strlen(entry.name);
        if (length + name + 2u > MOUNT_PATH_MAX || depth == REMOVE_DEPTH) {
            path[base] = '\0';
            return;
        }
        path[length] = '/';
        memcpy(path + length + 1u, entry.name, name + 1u);
        if (entry.is_directory) {
            starts[depth++] = length;
            continue;
        }
        const bool removed = vfs_unlink(path);
        path[length] = '\0';
        if (!removed) {
            path[base] = '\0';
            return;
        }
    }
}

static void remove_folder(char path[MOUNT_PATH_MAX])
{
    process_use_real_paths(true);
    remove_tree(path);
    process_use_real_paths(false);
}

void linux_mount_collect(void)
{
    char path[MOUNT_PATH_MAX];
    while (mount_take_unused(path, sizeof(path))) {
        remove_folder(path);
    }
}

static bool make_folder(const char *path, uint32_t uid)
{
    process_use_real_paths(true);
    (void)vfs_mkdir(MOUNT_TMPFS_ROOT);
    const bool made = vfs_mkdir(path);
    if (made) {
        (void)vfs_set_owner(path, NULL, uid, uid);
    }
    process_use_real_paths(false);
    return made;
}

static int64_t mount_empty(const char *target, bool read_only)
{
    char path[MOUNT_PATH_MAX];
    linux_mount_collect();
    (void)snprintf(path, sizeof(path), MOUNT_TMPFS_ROOT "/%u",
                   __atomic_add_fetch(&g_tmpfs_serial, 1u, __ATOMIC_RELAXED));
    if (!make_folder(path, process_access_uid(process_get_current_pid()))) {
        return ERROR_NO_SPACE;
    }
    const mount_request_t request = {
        .source = path, .target = target, .type = "tmpfs", .device = "tmpfs",
        .read_only = read_only, .source_is_real = true,
    };
    const int32_t rc = mount_add(&request);
    if (rc != 0) {
        remove_folder(path);
    }
    return rc;
}

static int64_t mount_volume(const char *source, const char *target, const char *type,
                            bool read_only)
{
    if (!process_may_administer()) {
        return ERROR_PERMISSION;
    }
    volume_info_t volume;
    if (strncmp(source, "/dev/", 5u) != 0 || !volume_find_name(source + 5, &volume)) {
        return ERROR_NO_BLOCK;
    }
    if ((volume.flags & VOLUME_FLAG_MOUNTED) == 0u) {
        const os_status_t status =
            volume_mount(volume.id, read_only ? VOLUME_MOUNT_READ_ONLY : 0u);
        if (status != OS_STATUS_OK) {
            return status == OS_STATUS_NOT_SUPPORTED ? ERROR_INVALID : (int64_t)status;
        }
        (void)volume_find_name(source + 5, &volume);
    }
    char path[MOUNT_PATH_MAX];
    (void)snprintf(path, sizeof(path), VOLUME_MOUNT_ROOT "/%s", volume.name);
    if (strcmp(path, target) == 0) {
        return 0;
    }
    const mount_request_t request = {
        .source = path, .target = target, .type = type, .device = source,
        .read_only = read_only, .volume = volume.id,
    };
    return mount_add(&request);
}

static int32_t mount_cgroups(const char *target, bool read_only)
{
    char inside[CGROUP_PATH_MAX];
    char source[MOUNT_PATH_MAX];
    const namespace_set_t *here = process_namespaces();
    cgroup_path(here != NULL ? here->cgroup_root : CGROUP_ROOT, inside, sizeof(inside));
    (void)snprintf(source, sizeof(source), CGROUP_MOUNT "%s", inside[1] != '\0' ? inside : "");
    const mount_request_t request = {
        .source = source, .target = target, .type = "cgroup2",
        .device = "cgroup2", .read_only = read_only, .source_is_real = true,
    };
    return mount_add(&request);
}

int64_t linux_mount(const char *source, const char *target, const char *type, uint64_t flags)
{
    if (!may_mount()) {
        audit_denied("mount", target);
        return ERROR_PERMISSION;
    }
    if (!vfs_may_reach(target)) {
        return ERROR_ACCESS;
    }
    if (!is_there(target)) {
        return ERROR_NOT_FOUND;
    }
    const bool read_only = (flags & MS_RDONLY) != 0u;
    if ((flags & MS_REMOUNT) != 0u) {
        if (!read_only && process_in_userns() && vfs_is_read_only(target)) {
            return ERROR_PERMISSION;
        }
        return mount_set_read_only(target, read_only);
    }
    if ((flags & MS_PROPAGATION) != 0u && (flags & MS_BIND) == 0u) {
        return 0;
    }
    if ((flags & MS_MOVE) != 0u) {
        return mount_move(source, target);
    }
    if ((flags & MS_BIND) != 0u) {
        if (!vfs_may_reach(source)) {
            return ERROR_ACCESS;
        }
        if (!is_there(source)) {
            return ERROR_NOT_FOUND;
        }
        if (is_directory(source) != is_directory(target)) {
            return ERROR_NOT_DIR;
        }
        const mount_request_t request = {
            .source = source, .target = target, .type = "none", .device = source,
            .recursive = (flags & MS_REC) != 0u, .read_only = vfs_is_read_only(source),
        };
        return mount_add(&request);
    }
    if (!is_directory(target)) {
        return ERROR_NOT_DIR;
    }
    if (strcmp(type, "tmpfs") == 0 || strcmp(type, "ramfs") == 0) {
        return mount_empty(target, read_only);
    }
    for (uint32_t i = 0u; i < sizeof(g_known_sources) / sizeof(g_known_sources[0]); ++i) {
        if (strcmp(type, g_known_sources[i].type) == 0) {
            if (process_in_userns() && strcmp(type, "devtmpfs") == 0) {
                return ERROR_PERMISSION;
            }
            const mount_request_t request = {
                .source = g_known_sources[i].path, .target = target, .type = type,
                .device = type, .read_only = read_only, .source_is_real = true,
            };
            return mount_add(&request);
        }
    }
    if (strcmp(type, "cgroup2") == 0) {
        return mount_cgroups(target, read_only);
    }
    return source[0] == '/' ? mount_volume(source, target, type, read_only) : ERROR_NO_DEVICE;
}

static bool may_mount_own(const char *target, uint32_t uid)
{
    char path[MOUNT_PATH_MAX];
    bool read_only = false;
    vfs_identity_t folder;
    if (!mount_translate(target, path, sizeof(path), &read_only)) {
        (void)snprintf(path, sizeof(path), "%s", target);
    }
    return vfs_may(target, VFS_MAY_WRITE | VFS_MAY_EXECUTE) && vfs_identify(target, &folder) &&
           folder.uid == uid;
}

int64_t linux_mount_fuse(const vfs_file_t *device, const char *source, const char *target,
                         const char *type, const char *options, uint64_t flags)
{
    if (!is_directory(target)) {
        return is_there(target) ? ERROR_NOT_DIR : ERROR_NOT_FOUND;
    }
    const uint32_t owner = process_may_administer()
                               ? 0u : process_access_uid(process_get_current_pid());
    if (owner != 0u && !may_mount_own(target, owner)) {
        audit_denied("mount", target);
        return ERROR_PERMISSION;
    }
    if (owner != 0u && mount_count_of(owner) >= USER_MOUNTS_MAX) {
        return ERROR_NO_SPACE;
    }
    char path[MOUNT_PATH_MAX];
    int64_t rc = fuse_fs_mount(device, options, owner, path, sizeof(path));
    if (rc != 0) {
        return rc;
    }
    const mount_request_t request = {
        .source = path, .target = target, .type = type, .device = source,
        .read_only = (flags & MS_RDONLY) != 0u, .owner = owner, .source_is_real = true,
    };
    rc = mount_add(&request);
    if (rc != 0) {
        (void)fuse_fs_unmount(path, true);
    }
    return rc;
}

int64_t linux_mount_share(const char *target)
{
    char path[MOUNT_PATH_MAX];
    bool read_only = false;
    if (!process_may_administer()) {
        audit_denied("mount", target);
        return ERROR_PERMISSION;
    }
    return mount_translate(target, path, sizeof(path), &read_only) && fuse_fs_allow_other(path)
               ? 0 : ERROR_INVALID;
}

int64_t linux_umount(const char *target, uint64_t flags)
{
    if (!may_mount() &&
        !mount_is_owned_by(target, process_access_uid(process_get_current_pid()))) {
        audit_denied("unmount", target);
        return ERROR_PERMISSION;
    }
    const size_t prefix = sizeof(VOLUME_MOUNT_ROOT);
    mount_removed_t removed;
    const int32_t rc = mount_remove(target, &removed);
    if (rc == 0) {
        if (strcmp(removed.type, "tmpfs") == 0 && !mount_source_in_use(removed.source)) {
            remove_folder(removed.source);
        }
        const bool fuse = strncmp(removed.source, FUSE_FS_PREFIX "/", sizeof(FUSE_FS_PREFIX)) == 0;
        const os_status_t status =
            removed.volume != MOUNT_NO_VOLUME ? volume_unmount(removed.volume)
            : fuse ? (os_status_t)fuse_fs_unmount(removed.source,
                                                  (flags & (MNT_FORCE | MNT_DETACH)) != 0u)
                   : OS_STATUS_OK;
        if (status != OS_STATUS_OK) {
            const mount_request_t again = {
                .source = removed.source, .target = target, .type = removed.type,
                .device = removed.device, .read_only = removed.read_only,
                .volume = removed.volume, .owner = removed.owner,
                .source_is_real = true,
            };
            (void)mount_add(&again);
        }
        return (int64_t)status;
    }
    volume_info_t volume;
    if (process_may_administer() && strncmp(target, VOLUME_MOUNT_ROOT "/", prefix) == 0 &&
        volume_find_name(target + prefix, &volume)) {
        return (int64_t)volume_unmount(volume.id);
    }
    return rc;
}

int64_t linux_pivot_root(const char *new_root, const char *put_old)
{
    if (!may_mount()) {
        return ERROR_PERMISSION;
    }
    char cwd[MOUNT_PATH_MAX];
    const int32_t rc = mount_pivot(new_root, put_old);
    if (rc != 0) {
        return rc;
    }
    const size_t length = strlen(new_root);
    if (process_get_current_cwd(cwd, sizeof(cwd)) == 0) {
        const bool inside = strncmp(cwd, new_root, length) == 0 &&
                            (cwd[length] == '\0' || cwd[length] == '/');
        (void)process_set_current_cwd(inside && cwd[length] == '/' ? cwd + length : "/");
    }
    (void)process_set_current_root("/");
    return 0;
}
