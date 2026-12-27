#include "FS_VFS_Bridge.h"

#include "Drivers/Module/DriverBinary.h"
#include "Drivers/Module/DriverManager.h"
#include "Drivers/Module/DeviceRegistry.h"
#include "Core/VFS/VFS.h"
#include "Core/VFS/Volume.h"
#include "Kernel/Interfaces/FS_ModuleOps.h"
#include "Debug/Serial/Serial.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define FS_BRIDGE_MAX 8

typedef struct {
    const char            *name;
    const device_t        *dev;
    const fs_module_ops_t *ops;
    bool                   initialized;
    bool                   init_failed;
    bool                   mounted;
    vfs_driver_t           vfs;
} fs_bridge_state_t;

static fs_bridge_state_t g_fs_bridges[FS_BRIDGE_MAX];
static uint32_t          g_fs_bridge_count = 0u;

typedef struct {
    fs_bridge_state_t *state;
    void              *handle;
} fs_open_t;

static bool fs_bridge_ensure(fs_bridge_state_t *state)
{
    const device_t *device =
        driver_manager_find(DEVICE_TYPE_FILESYSTEM, state->name);
    const fs_module_ops_t *ops =
        device ? (const fs_module_ops_t *)device->ops : NULL;

    if (ops == NULL) {
        state->ops = NULL;
        state->initialized = false;
        return false;
    }

    if (state->ops != ops) {
        state->ops = ops;
        state->initialized = false;
        state->init_failed = false;
    }

    if (state->init_failed) {
        return false;
    }
    if (state->initialized) {
        if (state->mounted && ops->volumes != NULL) {
            volume_ensure_scanned();
        }
        return true;
    }
    if (ops->init == NULL || !ops->init()) {
        state->init_failed = true;
        return false;
    }
    state->initialized = true;
    return true;
}

static fs_open_t *fs_open_of(vfs_file_t *file)
{
    return (file && file->driver_data) ? (fs_open_t *)file->driver_data : NULL;
}

static void fs_open_refresh_size(fs_open_t *open, vfs_file_t *file)
{
    if (open->state->ops->get_file_size) {
        file->size = open->state->ops->get_file_size(open->handle);
    }
}

static bool thunk_read_file(vfs_file_t *file, uint8_t *buffer)
{
    fs_open_t *open = fs_open_of(file);
    if (!open || !fs_bridge_ensure(open->state) || !open->state->ops->read_file) {
        return false;
    }
    return open->state->ops->read_file(open->handle, buffer);
}

static bool thunk_write_file(vfs_file_t *file, const uint8_t *buffer)
{
    fs_open_t *open = fs_open_of(file);
    if (!open || !fs_bridge_ensure(open->state) || !open->state->ops->write_file) {
        return false;
    }
    bool ok = open->state->ops->write_file(open->handle, buffer);
    if (ok) {
        fs_open_refresh_size(open, file);
    }
    return ok;
}

static bool thunk_read_at(vfs_file_t *file, uint64_t offset,
                          uint8_t *buffer, uint32_t size)
{
    fs_open_t *open = fs_open_of(file);
    if (!open || !fs_bridge_ensure(open->state) || !open->state->ops->read_at) {
        return false;
    }
    return open->state->ops->read_at(open->handle, offset, buffer, size);
}

static bool thunk_write_at(vfs_file_t *file, uint64_t offset,
                           const uint8_t *buffer, uint32_t size)
{
    fs_open_t *open = fs_open_of(file);
    if (!open || !fs_bridge_ensure(open->state) || !open->state->ops->write_at) {
        return false;
    }
    bool ok = open->state->ops->write_at(open->handle, offset, buffer, size);
    if (ok) {
        fs_open_refresh_size(open, file);
    }
    return ok;
}

static bool thunk_truncate(vfs_file_t *file, uint64_t new_size)
{
    fs_open_t *open = fs_open_of(file);
    if (!open || !fs_bridge_ensure(open->state) || !open->state->ops->truncate) {
        return false;
    }
    bool ok = open->state->ops->truncate(open->handle, new_size);
    if (ok) {
        fs_open_refresh_size(open, file);
    }
    return ok;
}

static uint64_t thunk_get_file_size(vfs_file_t *file)
{
    fs_open_t *open = fs_open_of(file);
    if (!open || !fs_bridge_ensure(open->state) || !open->state->ops->get_file_size) {
        return 0;
    }
    return open->state->ops->get_file_size(open->handle);
}

static bool thunk_open_file(vfs_file_t *file, uint64_t flags)
{
    fs_open_t *open = fs_open_of(file);
    if (!open || !fs_bridge_ensure(open->state)) {
        return false;
    }
    return open->state->ops->open == NULL || open->state->ops->open(open->handle, flags);
}

static bool thunk_close_file(vfs_file_t *file)
{
    fs_open_t *open = fs_open_of(file);
    if (!open) {
        return false;
    }
    if (open->state->ops && open->state->ops->release_id) {

        if (open->state->ops->release_id(open->handle)) {
            vfs_note_content_changed(file);
        }
    } else if (open->state->ops && open->state->ops->release) {
        open->state->ops->release(open->handle);
    }
    free(open->handle);
    free(open);
    file->driver_data = NULL;
    return true;
}

static void thunk_release_lookup(vfs_file_t *file)
{
    (void)thunk_close_file(file);
}

static bool bridge_find_file(fs_bridge_state_t *state,
                             const char *path, vfs_file_t *out_file)
{
    if (!fs_bridge_ensure(state) || !state->ops->find_file ||
        state->ops->handle_size == 0u) {
        return false;
    }

    fs_open_t *open = (fs_open_t *)malloc(sizeof(*open));
    if (!open) {
        return false;
    }
    open->state = state;
    open->handle = malloc(state->ops->handle_size);
    if (!open->handle) {
        free(open);
        return false;
    }

    uint64_t internal_id = 0;
    uint64_t size = 0;
    if (!state->ops->find_file(path, open->handle, &internal_id, &size)) {
        free(open->handle);
        free(open);
        return false;
    }

    out_file->internal_id = internal_id;
    out_file->size = size;
    out_file->driver_data = open;
    return true;
}

static bool bridge_get_times(fs_bridge_state_t *state, const char *path,
                             vfs_file_t *file, vfs_times_t *out)
{
    fs_open_t *open = fs_open_of(file);
    if (open != NULL) {
        state = open->state;
    } else if (file != NULL) {
        return false;
    }
    if (!fs_bridge_ensure(state) || state->ops->get_times == NULL) {
        return false;
    }
    return state->ops->get_times(open != NULL ? NULL : path,
                                 open != NULL ? open->handle : NULL, out);
}

static bool bridge_set_times(fs_bridge_state_t *state, const char *path,
                             vfs_file_t *file, const vfs_timespec_t *atime,
                             const vfs_timespec_t *mtime)
{
    fs_open_t *open = fs_open_of(file);
    if (open != NULL) {
        state = open->state;
    } else if (file != NULL) {
        return false;
    }
    if (!fs_bridge_ensure(state) || state->ops->set_times == NULL) {
        return false;
    }
    return state->ops->set_times(open != NULL ? NULL : path,
                                 open != NULL ? open->handle : NULL,
                                 atime, mtime);
}

static int32_t bridge_get_mode(fs_bridge_state_t *state, const char *path,
                               vfs_file_t *file)
{
    fs_open_t *open = fs_open_of(file);
    if (open != NULL) {
        state = open->state;
    } else if (file != NULL) {
        return -1;
    }
    if (!fs_bridge_ensure(state) || state->ops->get_mode == NULL) {
        return -1;
    }
    return state->ops->get_mode(open != NULL ? NULL : path,
                                open != NULL ? open->handle : NULL);
}

static bool bridge_symlink(fs_bridge_state_t *state, const char *target,
                           const char *linkpath)
{
    return fs_bridge_ensure(state) && state->ops->symlink &&
           state->ops->symlink(target, linkpath);
}

static int32_t bridge_readlink(fs_bridge_state_t *state, const char *path,
                               char *buf, uint32_t size)
{
    return (fs_bridge_ensure(state) && state->ops->readlink)
               ? state->ops->readlink(path, buf, size) : -1;
}

static bool bridge_set_mode(fs_bridge_state_t *state, const char *path,
                            vfs_file_t *file, uint32_t mode)
{
    fs_open_t *open = fs_open_of(file);
    if (open != NULL) {
        state = open->state;
    } else if (file != NULL) {
        return false;
    }
    return fs_bridge_ensure(state) && state->ops->set_mode &&
           state->ops->set_mode(open != NULL ? NULL : path,
                                open != NULL ? open->handle : NULL, mode);
}

static bool bridge_get_owner(fs_bridge_state_t *state, const char *path,
                             vfs_file_t *file, uint32_t *uid_out, uint32_t *gid_out)
{
    fs_open_t *open = fs_open_of(file);
    if (open != NULL) {
        state = open->state;
    } else if (file != NULL) {
        return false;
    }
    return fs_bridge_ensure(state) && state->ops->get_owner &&
           state->ops->get_owner(open != NULL ? NULL : path,
                                 open != NULL ? open->handle : NULL,
                                 uid_out, gid_out);
}

static bool bridge_set_owner(fs_bridge_state_t *state, const char *path,
                             vfs_file_t *file, uint32_t uid, uint32_t gid)
{
    fs_open_t *open = fs_open_of(file);
    if (open != NULL) {
        state = open->state;
    } else if (file != NULL) {
        return false;
    }
    return fs_bridge_ensure(state) && state->ops->set_owner &&
           state->ops->set_owner(open != NULL ? NULL : path,
                                 open != NULL ? open->handle : NULL, uid, gid);
}

static bool bridge_get_space(fs_bridge_state_t *state, const char *path,
                             vfs_file_t *file, uint64_t *total_bytes,
                             uint64_t *free_bytes)
{
    fs_open_t *open = fs_open_of(file);
    if (open != NULL) {
        state = open->state;
    } else if (file != NULL) {
        return false;
    }
    return fs_bridge_ensure(state) && state->ops->get_space &&
           state->ops->get_space(open != NULL ? NULL : path,
                                 open != NULL ? open->handle : NULL,
                                 total_bytes, free_bytes);
}

static int32_t bridge_rename(fs_bridge_state_t *state, const char *old_path,
                             const char *new_path)
{
    return (fs_bridge_ensure(state) && state->ops->rename)
               ? state->ops->rename(old_path, new_path) : VFS_RENAME_NOT_MINE;
}

static int32_t bridge_creat_excl(fs_bridge_state_t *state, const char *path,
                                 const uint8_t *data, uint32_t size)
{
    return (fs_bridge_ensure(state) && state->ops->creat_excl)
               ? state->ops->creat_excl(path, data, size) : -5;
}

static void bridge_sync(fs_bridge_state_t *state)
{
    if (fs_bridge_ensure(state) && state->ops->sync) {
        state->ops->sync();
    }
}

static bool bridge_creat(fs_bridge_state_t *state, const char *path)
{
    return fs_bridge_ensure(state) && state->ops->creat && state->ops->creat(path);
}

static bool bridge_mkdir(fs_bridge_state_t *state, const char *path)
{
    return fs_bridge_ensure(state) && state->ops->mkdir && state->ops->mkdir(path);
}

static bool bridge_unlink(fs_bridge_state_t *state, const char *path)
{
    return fs_bridge_ensure(state) && state->ops->unlink && state->ops->unlink(path);
}

static int32_t bridge_opendir(fs_bridge_state_t *state, const char *path)
{
    return (fs_bridge_ensure(state) && state->ops->opendir)
               ? state->ops->opendir(path) : -1;
}

static int32_t bridge_readdir(fs_bridge_state_t *state, int32_t handle,
                              vfs_dirent_t *out_entry)
{
    return (fs_bridge_ensure(state) && state->ops->readdir)
               ? state->ops->readdir(handle, out_entry) : -1;
}

static int32_t bridge_closedir(fs_bridge_state_t *state, int32_t handle)
{
    return (fs_bridge_ensure(state) && state->ops->closedir)
               ? state->ops->closedir(handle) : -1;
}

static void bridge_list_root(fs_bridge_state_t *state)
{
    if (fs_bridge_ensure(state) && state->ops->list_root) {
        state->ops->list_root();
    }
}

static void bridge_set_case_sensitive(fs_bridge_state_t *state, bool enabled)
{
    if (fs_bridge_ensure(state) && state->ops->set_case_sensitive) {
        state->ops->set_case_sensitive(enabled);
    }
}

static bool bridge_get_case_sensitive(fs_bridge_state_t *state)
{
    return (fs_bridge_ensure(state) && state->ops->get_case_sensitive)
               ? state->ops->get_case_sensitive() : false;
}

#define FS_BRIDGE_DEFINE_ENTRY(tag, id)                                             \
    static bool    tag##_find_file(const char *p, vfs_file_t *f)                     \
    { return bridge_find_file(&g_fs_bridges[id], p, f); }                            \
    static bool    tag##_creat(const char *p)                                       \
    { return bridge_creat(&g_fs_bridges[id], p); }                                  \
    static bool    tag##_mkdir(const char *p)                                       \
    { return bridge_mkdir(&g_fs_bridges[id], p); }                                  \
    static bool    tag##_unlink(const char *p)                                      \
    { return bridge_unlink(&g_fs_bridges[id], p); }                                 \
    static int32_t tag##_opendir(const char *p)                                     \
    { return bridge_opendir(&g_fs_bridges[id], p); }                                \
    static int32_t tag##_readdir(int32_t h, vfs_dirent_t *e)                        \
    { return bridge_readdir(&g_fs_bridges[id], h, e); }                             \
    static int32_t tag##_closedir(int32_t h)                                        \
    { return bridge_closedir(&g_fs_bridges[id], h); }                               \
    static void    tag##_list_root(void)                                            \
    { bridge_list_root(&g_fs_bridges[id]); }                                        \
    static void    tag##_set_case_sensitive(bool e)                                 \
    { bridge_set_case_sensitive(&g_fs_bridges[id], e); }                            \
    static bool    tag##_get_case_sensitive(void)                                   \
    { return bridge_get_case_sensitive(&g_fs_bridges[id]); }                        \
    static bool    tag##_get_times(const char *p, vfs_file_t *f, vfs_times_t *t)   \
    { return bridge_get_times(&g_fs_bridges[id], p, f, t); }                         \
    static bool    tag##_set_times(const char *p, vfs_file_t *f,                    \
                                   const vfs_timespec_t *a,                          \
                                   const vfs_timespec_t *m)                          \
    { return bridge_set_times(&g_fs_bridges[id], p, f, a, m); }                      \
    static int32_t tag##_get_mode(const char *p, vfs_file_t *f)                    \
    { return bridge_get_mode(&g_fs_bridges[id], p, f); }                             \
    static bool    tag##_symlink(const char *t, const char *l)                      \
    { return bridge_symlink(&g_fs_bridges[id], t, l); }                              \
    static int32_t tag##_readlink(const char *p, char *b, uint32_t n)               \
    { return bridge_readlink(&g_fs_bridges[id], p, b, n); }                          \
    static bool    tag##_set_mode(const char *p, vfs_file_t *f, uint32_t m)         \
    { return bridge_set_mode(&g_fs_bridges[id], p, f, m); }                          \
    static bool    tag##_get_owner(const char *p, vfs_file_t *f, uint32_t *u,       \
                                   uint32_t *g)                                     \
    { return bridge_get_owner(&g_fs_bridges[id], p, f, u, g); }                      \
    static bool    tag##_set_owner(const char *p, vfs_file_t *f, uint32_t u,        \
                                   uint32_t g)                                      \
    { return bridge_set_owner(&g_fs_bridges[id], p, f, u, g); }                      \
    static bool    tag##_get_space(const char *p, vfs_file_t *f, uint64_t *t,       \
                                   uint64_t *a)                                     \
    { return bridge_get_space(&g_fs_bridges[id], p, f, t, a); }                      \
    static int32_t tag##_rename(const char *o, const char *n)                       \
    { return bridge_rename(&g_fs_bridges[id], o, n); }                               \
    static int32_t tag##_creat_excl(const char *p, const uint8_t *d, uint32_t n)    \
    { return bridge_creat_excl(&g_fs_bridges[id], p, d, n); }                        \
    static void    tag##_sync(void)                                                 \
    { bridge_sync(&g_fs_bridges[id]); }                                              \
    static void    tag##_install_vfs(void)                                          \
    {                                                                              \
        fs_bridge_state_t *s = &g_fs_bridges[id];                                   \
        const fs_module_ops_t *o = s->ops;                                          \
        s->vfs.fs_type    = s->ops ? s->ops->fs_type : #tag;                        \
        s->vfs.prefix     = NULL;                                                   \
        s->vfs.media_kind = s->ops ? s->ops->media_kind : VFS_MEDIA_KIND_UNKNOWN;   \
        s->vfs.max_file_size = s->ops ? s->ops->max_file_size : 0u;                 \
        s->vfs.find_file      = tag##_find_file;                                    \
        s->vfs.read_file      = thunk_read_file;                                    \
        s->vfs.write_file     = thunk_write_file;                                   \
        s->vfs.read_at        = thunk_read_at;                                      \
        s->vfs.write_at       = thunk_write_at;                                     \
        s->vfs.truncate       = thunk_truncate;                                     \
        s->vfs.get_file_size  = thunk_get_file_size;                                \
        s->vfs.creat          = tag##_creat;                                        \
        s->vfs.mkdir          = tag##_mkdir;                                        \
        s->vfs.opendir        = tag##_opendir;                                      \
        s->vfs.readdir        = tag##_readdir;                                      \
        s->vfs.closedir       = tag##_closedir;                                     \
        s->vfs.close_file     = thunk_close_file;                                   \
        s->vfs.release_lookup = thunk_release_lookup;                               \
        s->vfs.unlink         = tag##_unlink;                                       \
        s->vfs.list_root      = tag##_list_root;                                    \
        s->vfs.set_case_sensitive = tag##_set_case_sensitive;                       \
        s->vfs.get_case_sensitive = tag##_get_case_sensitive;                       \
        s->vfs.get_times      = tag##_get_times;                                    \
        s->vfs.set_times      = tag##_set_times;                                    \
        s->vfs.open_file  = (o && o->open)       ? thunk_open_file     : NULL;      \
        s->vfs.get_mode   = (o && o->get_mode)   ? tag##_get_mode      : NULL;      \
        s->vfs.symlink    = (o && o->symlink)    ? tag##_symlink       : NULL;      \
        s->vfs.readlink   = (o && o->readlink)   ? tag##_readlink      : NULL;      \
        s->vfs.set_mode   = (o && o->set_mode)   ? tag##_set_mode      : NULL;      \
        s->vfs.rename     = (o && o->rename)     ? tag##_rename        : NULL;      \
        s->vfs.creat_excl = (o && o->creat_excl) ? tag##_creat_excl    : NULL;      \
        s->vfs.sync       = (o && o->sync)       ? tag##_sync          : NULL;      \
        s->vfs.get_space  = (o && o->get_space)  ? tag##_get_space     : NULL;      \
        s->vfs.get_owner  = (o && o->get_owner)  ? tag##_get_owner     : NULL;      \
        s->vfs.set_owner  = (o && o->set_owner)  ? tag##_set_owner     : NULL;      \
    }

FS_BRIDGE_DEFINE_ENTRY(fs_slot0, 0)
FS_BRIDGE_DEFINE_ENTRY(fs_slot1, 1)
FS_BRIDGE_DEFINE_ENTRY(fs_slot2, 2)
FS_BRIDGE_DEFINE_ENTRY(fs_slot3, 3)
FS_BRIDGE_DEFINE_ENTRY(fs_slot4, 4)
FS_BRIDGE_DEFINE_ENTRY(fs_slot5, 5)
FS_BRIDGE_DEFINE_ENTRY(fs_slot6, 6)
FS_BRIDGE_DEFINE_ENTRY(fs_slot7, 7)

static void fs_bridge_install_vfs(uint32_t id)
{
    switch (id) {
    case 0: fs_slot0_install_vfs(); break;
    case 1: fs_slot1_install_vfs(); break;
    case 2: fs_slot2_install_vfs(); break;
    case 3: fs_slot3_install_vfs(); break;
    case 4: fs_slot4_install_vfs(); break;
    case 5: fs_slot5_install_vfs(); break;
    case 6: fs_slot6_install_vfs(); break;
    case 7: fs_slot7_install_vfs(); break;
    default:                        break;
    }
}

static void fs_bridge_discover(void)
{
    for (uint32_t i = 0;; ++i) {
        const device_t *dev =
            device_registry_find_by_index(DEVICE_TYPE_FILESYSTEM, i);
        if (dev == NULL) {
            break;
        }

        bool known = false;
        for (uint32_t s = 0; s < g_fs_bridge_count; ++s) {
            if (g_fs_bridges[s].dev == dev) {
                known = true;
                break;
            }
        }
        if (known) {
            continue;
        }
        if (g_fs_bridge_count >= FS_BRIDGE_MAX) {
            break;
        }

        fs_bridge_state_t *st = &g_fs_bridges[g_fs_bridge_count];
        memset(st, 0, sizeof(*st));
        st->dev  = dev;
        st->name = dev->name;
        ++g_fs_bridge_count;
    }
}

bool fs_bridge_mount_all(void)
{
    fs_bridge_discover();

    bool any = false;

    for (int pass = 0; pass < 2; ++pass) {
        for (uint32_t i = 0; i < g_fs_bridge_count; ++i) {
            fs_bridge_state_t *st = &g_fs_bridges[i];
            if (st->mounted) {
                continue;
            }

            bool ready = fs_bridge_ensure(st);
            fs_bridge_install_vfs(i);
            if (!ready) {
                continue;
            }

            bool writable = (st->ops->write_at != NULL);
            if ((pass == 0) != writable) {
                continue;
            }

            const char *prefix = (st->ops->mount_prefix != NULL)
                                     ? st->ops->mount_prefix : "";

            serial_write_string("[fs] ");
            serial_write_string(st->ops->fs_type != NULL ? st->ops->fs_type : st->name);
            serial_write_string(" at ");
            serial_write_string(prefix[0] != '\0' ? prefix : "/ (root candidate)");
            const bool placed = st->ops->volumes != NULL
                                    ? vfs_mount_overlay(prefix, &st->vfs)
                                    : vfs_mount(prefix, &st->vfs);
            if (placed) {
                st->mounted = true;
                any = true;
                serial_write_string("\n");
            } else {
                serial_write_string(": not mounted, the VFS mount table is full\n");
            }
        }
    }

    if (!any) {
        return false;
    }

    if (!vfs_set_default_fs_by_kind(VFS_MEDIA_KIND_OPTICAL)) {
        (void)vfs_set_default_fs_by_kind(VFS_MEDIA_KIND_DISK);
    }
    volume_enable_scan();

    return true;
}

const fs_volume_ops_t *fs_bridge_volume_ops(uint32_t index)
{
    for (uint32_t i = 0; i < g_fs_bridge_count; ++i) {
        const fs_bridge_state_t *st = &g_fs_bridges[i];
        if (st->mounted && st->ops != NULL && st->ops->volumes != NULL && index-- == 0u) {
            return st->ops->volumes;
        }
    }
    return NULL;
}

bool fs_bridge_restart_root(void)
{
    for (uint32_t i = 0; i < g_fs_bridge_count; ++i) {
        const fs_bridge_state_t *st = &g_fs_bridges[i];
        if (st->mounted && st->ops != NULL && st->ops->root_first_sector != NULL) {
            return st->ops->init();
        }
    }
    return false;
}

bool fs_bridge_root_first_sector(uint64_t *out_sector)
{
    for (uint32_t i = 0; i < g_fs_bridge_count; ++i) {
        const fs_bridge_state_t *st = &g_fs_bridges[i];
        if (st->mounted && st->ops != NULL && st->ops->root_first_sector != NULL) {
            return st->ops->root_first_sector(out_sector);
        }
    }
    return false;
}
