#include "Core/VFS/BpfFS.h"

#include <string.h>

#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "Core/VFS/MountTable.h"
#include "Core/VFS/VFS_Access.h"
#include "Interfaces/HAL_CPU.h"

#define NODES_MAX       256u
#define NODE_PATH_MAX   160u
#define DIRECTORIES_MAX 16u
#define MODE_FOLDER     0755u
#define MODE_PIN        0600u
#define NOWHERE         UINT32_MAX

typedef struct {
    bool           used;
    bool           is_folder;
    uint16_t       mode;
    uint32_t       uid;
    uint32_t       gid;
    uint32_t       serial;
    ebpf_object_t *object;
    char           path[NODE_PATH_MAX];
} node_t;

typedef struct {
    bool     used;
    uint32_t cursor;
    char     path[NODE_PATH_MAX];
} directory_t;

static spinlock_t g_lock;
static node_t g_nodes[NODES_MAX];
static directory_t g_directories[DIRECTORIES_MAX];
static node_t g_root = { .used = true, .is_folder = true, .mode = 0700u };
static uint32_t g_serial;

static uint64_t nodes_lock(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    return flags;
}

static void nodes_unlock(uint64_t flags)
{
    spinlock_unlock(&g_lock);
    irq_restore(flags);
}

static const char *inside(const char *path)
{
    const size_t length = strlen(BPF_FS_MOUNT);
    if (path == NULL || strncmp(path, BPF_FS_MOUNT, length) != 0) return NULL;
    path += length;
    while (path[0] == '/' && path[1] == '/') ++path;
    if (path[0] == '/' && path[1] == '\0') ++path;
    return path[0] == '\0' || path[0] == '/' ? path : NULL;
}

static node_t *node_at(const char *path)
{
    if (path == NULL) return NULL;
    if (path[0] == '\0') return &g_root;
    for (uint32_t i = 0u; i < NODES_MAX; ++i) {
        if (g_nodes[i].used && strcmp(g_nodes[i].path, path) == 0) return &g_nodes[i];
    }
    return NULL;
}

static node_t *parent_of(const char *path)
{
    char parent[NODE_PATH_MAX];
    const char *slash = strrchr(path, '/');
    const size_t length = slash != NULL ? (size_t)(slash - path) : sizeof(parent);
    if (length >= sizeof(parent)) return NULL;
    memcpy(parent, path, length);
    parent[length] = '\0';
    node_t *found = node_at(parent);
    return found != NULL && found->is_folder ? found : NULL;
}

static const char *child_name(const node_t *node, const char *folder)
{
    const size_t length = strlen(folder);
    if (!node->used || strncmp(node->path, folder, length) != 0 || node->path[length] != '/') return NULL;
    const char *name = node->path + length + 1u;
    return strchr(name, '/') == NULL ? name : NULL;
}

static int32_t add(const char *path, ebpf_object_t *object)
{
    const char *name = inside(path);
    const int32_t self = process_get_current_pid();
    if (name == NULL || name[0] == '\0' || strlen(name) >= NODE_PATH_MAX) return EBPF_ERROR_PERMISSION;
    if (object != NULL && strchr(strrchr(name, '/'), '.') != NULL) return EBPF_ERROR_PERMISSION;
    int32_t rc = EBPF_ERROR_NO_SPACE;
    const uint64_t flags = nodes_lock();
    if (node_at(name) != NULL) {
        rc = EBPF_ERROR_EXISTS;
    } else if (parent_of(name) == NULL) {
        rc = EBPF_ERROR_NOT_FOUND;
    }
    for (uint32_t i = 0u; rc == EBPF_ERROR_NO_SPACE && i < NODES_MAX; ++i) {
        if (g_nodes[i].used) continue;
        g_nodes[i] = (node_t){ .used = true, .is_folder = object == NULL, .object = object,
                               .mode = object == NULL ? MODE_FOLDER : MODE_PIN, .serial = ++g_serial,
                               .uid = process_access_uid(self), .gid = process_access_gid(self) };
        strncpy(g_nodes[i].path, name, NODE_PATH_MAX - 1u);
        rc = 0;
    }
    nodes_unlock(flags);
    return rc;
}

static const char *real_of(const char *path, char moved[MOUNT_PATH_MAX])
{
    bool read_only = false;
    return mount_translate(path, moved, MOUNT_PATH_MAX, &read_only) ? moved : path;
}

int32_t bpf_fs_pin(const char *path, ebpf_object_t *object)
{
    char moved[MOUNT_PATH_MAX];
    if (!vfs_may_change_entry(path)) return EBPF_ERROR_ACCESS;
    const int32_t rc = add(real_of(path, moved), object);
    if (rc == 0) ebpf_object_hold(object, true);
    return rc;
}

int32_t bpf_fs_open(const char *path, ebpf_object_t **out)
{
    char moved[MOUNT_PATH_MAX];
    if (!vfs_may(path, VFS_MAY_READ | VFS_MAY_WRITE)) return EBPF_ERROR_ACCESS;
    const char *name = inside(real_of(path, moved));
    const uint64_t flags = nodes_lock();
    const node_t *node = node_at(name);
    ebpf_object_t *object = node != NULL ? node->object : NULL;
    if (object != NULL) ebpf_object_hold(object, true);
    nodes_unlock(flags);
    *out = object;
    return object != NULL ? 0 : name == NULL || node != NULL ? EBPF_ERROR_ACCESS : EBPF_ERROR_NOT_FOUND;
}

static bool find_file(const char *path, vfs_file_t *out)
{
    const uint64_t flags = nodes_lock();
    const node_t *node = node_at(inside(path));
    const bool found = node != NULL && !node->is_folder && out != NULL;
    if (found) {
        memset(out, 0, sizeof(*out));
        out->internal_id = node->serial;
    }
    nodes_unlock(flags);
    return found;
}

static bool open_file(vfs_file_t *file, uint64_t flags)
{
    (void)file;
    (void)flags;
    return false;
}

static bool refuse_read(vfs_file_t *file, uint8_t *buffer)
{
    (void)file;
    (void)buffer;
    return false;
}

static bool refuse_write(vfs_file_t *file, const uint8_t *buffer)
{
    (void)file;
    (void)buffer;
    return false;
}

static bool refuse_create(const char *path)
{
    (void)path;
    return false;
}

static bool make_directory(const char *path)
{
    return add(path, NULL) == 0;
}

static bool remove_node(const char *path)
{
    const uint64_t flags = nodes_lock();
    node_t *node = node_at(inside(path));
    bool removable = node != NULL && node != &g_root;
    for (uint32_t i = 0u; removable && node->is_folder && i < NODES_MAX; ++i) {
        removable = child_name(&g_nodes[i], node->path) == NULL;
    }
    ebpf_object_t *object = removable ? node->object : NULL;
    if (removable) node->used = false;
    nodes_unlock(flags);
    ebpf_object_drop(object, true);
    return removable;
}

static int32_t open_directory(const char *path)
{
    int32_t handle = -1;
    const uint64_t flags = nodes_lock();
    const node_t *node = node_at(inside(path));
    for (uint32_t i = 0u; node != NULL && node->is_folder && handle < 0 && i < DIRECTORIES_MAX; ++i) {
        if (g_directories[i].used) continue;
        g_directories[i].used = true;
        g_directories[i].cursor = 0u;
        memcpy(g_directories[i].path, node->path, sizeof(g_directories[i].path));
        handle = (int32_t)i;
    }
    nodes_unlock(flags);
    return handle;
}

static directory_t *directory_at(int32_t handle)
{
    return handle >= 0 && (uint32_t)handle < DIRECTORIES_MAX && g_directories[handle].used
               ? &g_directories[handle] : NULL;
}

static int32_t read_directory(int32_t handle, vfs_dirent_t *out)
{
    directory_t *directory = directory_at(handle);
    if (directory == NULL || out == NULL) return -1;
    int32_t found = 0;
    const uint64_t flags = nodes_lock();
    while (found == 0 && directory->cursor < NODES_MAX) {
        const node_t *node = &g_nodes[directory->cursor++];
        const char *name = child_name(node, directory->path);
        if (name == NULL) continue;
        strncpy(out->name, name, sizeof(out->name) - 1u);
        out->name[sizeof(out->name) - 1u] = '\0';
        out->size = 0u;
        out->is_directory = node->is_folder;
        found = 1;
    }
    nodes_unlock(flags);
    return found;
}

static int32_t close_directory(int32_t handle)
{
    directory_t *directory = directory_at(handle);
    if (directory == NULL) return -1;
    __atomic_store_n(&directory->used, false, __ATOMIC_RELEASE);
    return 0;
}

static node_t *node_of(const char *path, const vfs_file_t *file)
{
    for (uint32_t i = 0u; file != NULL && file->internal_id != 0u && i < NODES_MAX; ++i) {
        if (g_nodes[i].used && g_nodes[i].serial == file->internal_id) return &g_nodes[i];
    }
    return node_at(inside(path));
}

static bool set_mode(const char *path, vfs_file_t *file, uint32_t mode)
{
    const uint64_t flags = nodes_lock();
    node_t *node = node_of(path, file);
    if (node != NULL) node->mode = (uint16_t)(mode & 07777u);
    nodes_unlock(flags);
    return node != NULL;
}

static int32_t get_mode(const char *path, vfs_file_t *file)
{
    const uint64_t flags = nodes_lock();
    const node_t *node = node_of(path, file);
    const int32_t mode = node != NULL ? (int32_t)node->mode : -1;
    nodes_unlock(flags);
    return mode;
}

static bool get_owner(const char *path, vfs_file_t *file, uint32_t *uid, uint32_t *gid)
{
    const uint64_t flags = nodes_lock();
    const node_t *node = node_of(path, file);
    if (node != NULL) {
        *uid = node->uid;
        *gid = node->gid;
    }
    nodes_unlock(flags);
    return node != NULL;
}

static bool set_owner(const char *path, vfs_file_t *file, uint32_t uid, uint32_t gid)
{
    const uint64_t flags = nodes_lock();
    node_t *node = node_of(path, file);
    if (node != NULL) {
        node->uid = uid != UINT32_MAX ? uid : node->uid;
        node->gid = gid != UINT32_MAX ? gid : node->gid;
    }
    nodes_unlock(flags);
    return node != NULL;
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
    .fs_type = "bpf",
    .media_kind = VFS_MEDIA_KIND_PSEUDO,
    .find_file = find_file,
    .open_file = open_file,
    .read_file = refuse_read,
    .write_file = refuse_write,
    .creat = refuse_create,
    .mkdir = make_directory,
    .unlink = remove_node,
    .opendir = open_directory,
    .readdir = read_directory,
    .closedir = close_directory,
    .list_root = list_root,
    .set_case_sensitive = set_case_sensitive,
    .get_case_sensitive = get_case_sensitive,
    .set_mode = set_mode,
    .get_mode = get_mode,
    .get_owner = get_owner,
    .set_owner = set_owner,
};

const vfs_driver_t *bpf_fs_get_driver(void)
{
    return &g_driver;
}
