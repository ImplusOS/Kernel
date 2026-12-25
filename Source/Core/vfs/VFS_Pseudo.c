#include "VFS_Pseudo.h"

#include "VFS.h"
#include "DevFS.h"
#include "TmpFS.h"
#include "ProcFS.h"
#include "SysFS.h"
#include "Core/drm/DRM_Kms.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

 
















typedef struct {
    void                     (*init)(void);
    const char                *prefix;
    const vfs_driver_t *(*get_driver)(void);
    bool                       overlay;
} vfs_pseudo_fs_t;

static const vfs_pseudo_fs_t g_vfs_pseudo_table[] = {
    { devfs_init,   NULL,       NULL, false },
    { drm_kms_init, NULL,       NULL, false },
     


    { sysfs_init,   "/sys",     sysfs_vfs_get_driver, false },
    { NULL,         "/dev",     devfs_vfs_get_driver, false },
    { tmpfs_init,   "/dev/shm", tmpfs_vfs_get_driver, false },
    { NULL,         "/tmp",     tmpfs_vfs_get_driver, false },
    { NULL,         "/run",     tmpfs_vfs_get_driver, false },
    { NULL,         "/var",     tmpfs_vfs_get_driver, false },
    { procfs_init,  "/proc",    procfs_vfs_get_driver, false },
    { NULL,         "/etc",     tmpfs_vfs_get_driver, true },
};

void vfs_mount_pseudo_filesystems(void)
{
    const uint32_t count =
        (uint32_t)(sizeof(g_vfs_pseudo_table) / sizeof(g_vfs_pseudo_table[0]));

    for (uint32_t i = 0; i < count; ++i) {
        const vfs_pseudo_fs_t *entry = &g_vfs_pseudo_table[i];

        if (entry->init != NULL) {
            entry->init();
        }
        if (entry->prefix != NULL && entry->get_driver != NULL) {
            if (entry->overlay) {
                (void)vfs_mount_overlay(entry->prefix, entry->get_driver());
            } else {
                (void)vfs_mount(entry->prefix, entry->get_driver());
            }
        }
    }
}
