#include "VFS_Access.h"
#include "Core/Process/Cgroup.h"
#include "Core/VFS/Volume.h"

#include <stddef.h>
#include <string.h>

#include "../Hardening/Audit.h"
#include "MountTable.h"
#include "../Process/ProcessManager.h"
#include "../Sync/Spinlock.h"

#define ACCESS_PATH_MAX   256u
#define ASSIGNED_TREE_MAX 128u
#define MODE_DEFAULT      0755u
#define MODE_STICKY       01000u
#define MODE_ANY_EXECUTE  0111u

typedef struct {
    char path[ACCESS_PATH_MAX];
    vfs_identity_t identity;
} assigned_tree_t;

static assigned_tree_t g_trees[ASSIGNED_TREE_MAX];
static uint32_t g_tree_count;
static spinlock_t g_tree_lock;

static bool is_inside(const char *path, const char *tree)
{
    const size_t length = strlen(tree);
    return strncmp(path, tree, length) == 0 &&
           (path[length] == '\0' || path[length] == '/');
}

static char folded(char c)
{
    return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

static bool is_assigned(const char *path, const char *tree)
{
    size_t i = 0u;
    while (tree[i] != '\0' && folded(path[i]) == folded(tree[i])) ++i;
    return tree[i] == '\0' && (path[i] == '\0' || path[i] == '/');
}

static bool is_generated(const char *path)
{
    return is_inside(path, "/proc") || (is_inside(path, "/sys") && !is_inside(path, CGROUP_MOUNT));
}

static bool is_shared_memory(const char *path)
{
    return is_inside(path, "/dev/shm");
}

static vfs_identity_t assigned_identity(const char *path)
{
    vfs_identity_t found = {0u, 0u, MODE_DEFAULT};
    size_t best = 0u;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_tree_lock);
    for (uint32_t i = 0u; i < g_tree_count; ++i) {
        const size_t length = strlen(g_trees[i].path);
        if (length > best && is_assigned(path, g_trees[i].path)) {
            best = length;
            found = g_trees[i].identity;
        }
    }
    spinlock_unlock(&g_tree_lock);
    irq_restore(flags);
    return found;
}

static bool copy_canonical(char *out, const char *path)
{
    const size_t length = strlen(path);
    if (path[0] != '/' || length >= ACCESS_PATH_MAX) return false;
    memcpy(out, path, length + 1u);
    vfs_canonicalize_path(out);
    return true;
}

static const char *behind_mounts(const char *path, char *out)
{
    bool read_only = false;
    return mount_translate(path, out, ACCESS_PATH_MAX, &read_only) ? out : path;
}

static bool shows_generated(const char *path)
{
    char real[ACCESS_PATH_MAX];
    return is_generated(behind_mounts(path, real));
}

bool vfs_is_read_only(const char *path)
{
    char clean[ACCESS_PATH_MAX];
    bool read_only = false;
    if (path == NULL || path[0] != '/' || strlen(path) >= ACCESS_PATH_MAX) return false;
    memcpy(clean, path, strlen(path) + 1u);
    vfs_canonicalize_path(clean);
    (void)mount_translate(clean, clean, ACCESS_PATH_MAX, &read_only);
    return read_only || volume_path_is_read_only(clean);
}

os_status_t vfs_refusal(const char *path)
{
    return vfs_is_read_only(path) ? OS_STATUS_READ_ONLY : OS_STATUS_ACCESS_DENIED;
}

bool vfs_assign_tree(const char *path, uint32_t uid, uint32_t gid, uint32_t mode)
{
    char clean[ACCESS_PATH_MAX];
    char real[ACCESS_PATH_MAX];
    if (!copy_canonical(clean, path)) return false;
    if (behind_mounts(clean, real) == real) memcpy(clean, real, sizeof(clean));
    if (clean[1] == '\0') return false;
    if (mode == 0u) {
        const vfs_identity_t current = assigned_identity(clean);
        if (current.uid == uid && current.gid == gid) return true;
        mode = MODE_DEFAULT;
    }
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_tree_lock);
    uint32_t slot = 0u;
    while (slot < g_tree_count && strcmp(g_trees[slot].path, clean) != 0) ++slot;
    const bool fits = slot < ASSIGNED_TREE_MAX;
    if (fits) {
        memcpy(g_trees[slot].path, clean, sizeof(clean));
        g_trees[slot].identity = (vfs_identity_t){uid, gid, mode & 0777u};
        if (slot == g_tree_count) ++g_tree_count;
    }
    spinlock_unlock(&g_tree_lock);
    irq_restore(flags);
    return fits;
}

bool vfs_identify(const char *path, vfs_identity_t *out)
{
    char moved[ACCESS_PATH_MAX];
    const char *real = behind_mounts(path, moved);
    if (is_generated(real)) return false;
    const int32_t mode = vfs_get_mode(path);
    if (vfs_get_owner(path, NULL, &out->uid, &out->gid)) {
        out->mode = mode >= 0 ? (uint32_t)mode : MODE_DEFAULT;
        return true;
    }
    if (is_inside(real, "/dev") && !is_shared_memory(real) && mode >= 0) {
        *out = (vfs_identity_t){0u, 0u, (uint32_t)mode};
        return true;
    }
    *out = assigned_identity(real);
    return true;
}

static bool permits(const vfs_identity_t *node, uint32_t uid, uint32_t want)
{
    if (uid == 0u) {
        return (want & VFS_MAY_EXECUTE) == 0u || (node->mode & MODE_ANY_EXECUTE) != 0u;
    }
    uint32_t bits = node->mode;
    if (node->uid == uid) bits >>= 6u;
    else if (process_in_group(node->gid)) bits >>= 3u;
    return (bits & want) == want;
}

static bool path_permits(const char *path, uint32_t uid, uint32_t want)
{
    vfs_identity_t node;
    return !vfs_identify(path, &node) || permits(&node, uid, want);
}

static bool ancestors_permit(char *path, uint32_t uid)
{
    for (char *at = strchr(path + 1, '/'); at != NULL; at = strchr(at + 1, '/')) {
        *at = '\0';
        const bool open = path_permits(path, uid, VFS_MAY_EXECUTE);
        *at = '/';
        if (!open) return false;
    }
    return true;
}

static bool is_there(const char *path)
{
    vfs_file_t file;
    if (vfs_find_file(path, &file)) {
        vfs_release_lookup(&file);
        return true;
    }
    const int32_t dir = vfs_opendir(path);
    if (dir < 0) return false;
    (void)vfs_closedir(dir);
    return true;
}

static bool denied(const char *action, const char *path)
{
    audit_denied(action, path);
    return false;
}

bool vfs_may_reach(const char *path)
{
    const uint32_t uid = process_access_uid(process_get_current_pid());
    char clean[ACCESS_PATH_MAX];
    if (uid == 0u || !copy_canonical(clean, path) || shows_generated(clean)) return true;
    return ancestors_permit(clean, uid) || denied("search", path);
}

bool vfs_may(const char *path, uint32_t want)
{
    if ((want & VFS_MAY_WRITE) != 0u && vfs_is_read_only(path)) return false;
    const uint32_t uid = process_access_uid(process_get_current_pid());
    char clean[ACCESS_PATH_MAX];
    if (uid == 0u || !copy_canonical(clean, path) || shows_generated(clean)) return true;
    if (!ancestors_permit(clean, uid)) return denied("search", path);
    return path_permits(clean, uid, want) ||
           denied((want & VFS_MAY_WRITE) != 0u ? "write" : "read", path);
}

bool vfs_may_change_entry(const char *path)
{
    if (vfs_is_read_only(path)) return false;
    const uint32_t uid = process_access_uid(process_get_current_pid());
    char clean[ACCESS_PATH_MAX];
    if (uid == 0u || !copy_canonical(clean, path) || shows_generated(clean)) return true;
    if (!ancestors_permit(clean, uid)) return denied("search", path);

    vfs_identity_t node, folder;
    const bool stored = vfs_get_owner(clean, NULL, &node.uid, &node.gid);
    char *slash = strrchr(clean, '/');
    slash[slash == clean ? 1 : 0] = '\0';
    if (!vfs_identify(clean, &folder)) return true;
    if (!permits(&folder, uid, VFS_MAY_WRITE | VFS_MAY_EXECUTE)) {
        return denied("change", path);
    }
    if ((folder.mode & MODE_STICKY) != 0u && folder.uid != uid && stored && node.uid != uid) {
        return denied("replace", path);
    }
    return true;
}

bool vfs_may_change_node(const char *path, vfs_file_t *file)
{
    if (file == NULL && vfs_is_read_only(path)) return false;
    const uint32_t uid = process_access_uid(process_get_current_pid());
    if (uid == 0u) return true;
    vfs_identity_t node;
    if (file != NULL) {
        uint32_t gid;
        return !vfs_get_owner(NULL, file, &node.uid, &gid) || node.uid == uid;
    }
    char clean[ACCESS_PATH_MAX];
    if (!copy_canonical(clean, path) || shows_generated(clean)) return true;
    if (!ancestors_permit(clean, uid)) return denied("search", path);
    if (!vfs_identify(clean, &node) || node.uid == uid || !is_there(clean)) return true;
    return denied("own", path);
}
