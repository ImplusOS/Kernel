#include "Compat/Linux/Linux_CoreDump.h"
#include "Core/Process/Cgroup.h"
#include "Core/VFS/BlockFS.h"
#include "Core/VFS/BpfFS.h"
#include "Core/VFS/CgroupFS.h"
#include "VFS_Pseudo.h"

#include "MountTable.h"
#include "VFS.h"
#include "DevFS.h"
#include "MemfdFS.h"
#include "Fuse/FuseFS.h"
#include "TmpFS.h"
#include "ProcFS.h"
#include "SysFS.h"
#include "Core/DRM/DRM_Kms.h"
#include "Network/Tun.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    void                     (*init)(void);
    const char                *prefix;
    const vfs_driver_t *(*get_driver)(void);
    bool                       overlay;
    bool                       only_without_disk;
} vfs_pseudo_fs_t;

static const vfs_pseudo_fs_t g_vfs_pseudo_table[] = {
    { devfs_init,   NULL,       NULL, false, false },
    { drm_kms_init, NULL,       NULL, false, false },

    { sysfs_init,   "/sys",     sysfs_vfs_get_driver, false, false },
    { NULL,         CGROUP_MOUNT, cgroupfs_vfs_get_driver, false, false },
    { NULL,         BPF_FS_MOUNT, bpf_fs_get_driver, false, false },
    { NULL,         "/dev",     devfs_vfs_get_driver, false, false },
    { NULL,         BLOCKFS_PREFIX, blockfs_get_vfs_driver, false, false },
    { NULL,         FUSE_DEVICE_PREFIX, fuse_device_get_vfs_driver, false, false },
    { NULL,         TUN_DEVICE_PATH, tun_get_vfs_driver, false, false },
    { NULL,         FUSE_FS_PREFIX, fuse_fs_get_vfs_driver, false, false },
    { NULL,         MEMFD_FS_PREFIX, memfd_fs_get_vfs_driver, false, false },
    { tmpfs_init,   "/dev/shm", tmpfs_vfs_get_driver, false, false },
    { NULL,         "/tmp",     tmpfs_vfs_get_driver, false, false },
    { NULL,         "/run",     tmpfs_vfs_get_driver, false, false },
    { NULL,         "/var",     tmpfs_vfs_get_driver, false, true },
    { procfs_init,  "/proc",    procfs_vfs_get_driver, false, false },
    { NULL,         "/etc",     tmpfs_vfs_get_driver, true, true },
};

static void keep_state_on_disk(void)
{
    static const mount_request_t volatile_parts[] = {
        { .source = "/run", .target = "/var/run", .type = "tmpfs", .device = "tmpfs" },
        { .source = "/run/lock", .target = "/var/lock", .type = "tmpfs", .device = "tmpfs" },
    };
    (void)vfs_mkdir("/var");
    for (uint32_t i = 0; i < sizeof(volatile_parts) / sizeof(volatile_parts[0]); ++i) {
        (void)mount_add(&volatile_parts[i]);
    }
}

void vfs_mount_pseudo_filesystems(void)
{
    const bool disk = vfs_dir_is_writable("/");
    const uint32_t count =
        (uint32_t)(sizeof(g_vfs_pseudo_table) / sizeof(g_vfs_pseudo_table[0]));

    for (uint32_t i = 0; i < count; ++i) {
        const vfs_pseudo_fs_t *entry = &g_vfs_pseudo_table[i];

        if (entry->init != NULL) {
            entry->init();
        }
        if (entry->prefix != NULL && entry->get_driver != NULL &&
            !(disk && entry->only_without_disk)) {
            if (entry->overlay) {
                (void)vfs_mount_overlay(entry->prefix, entry->get_driver());
            } else {
                (void)vfs_mount(entry->prefix, entry->get_driver());
            }
        }
    }
    if (disk) {
        keep_state_on_disk();
    }
    linux_core_init();
}
