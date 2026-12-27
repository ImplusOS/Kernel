#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Kernel/Status.h"
#include "VFS.h"

#define VFS_MAY_EXECUTE 1u
#define VFS_MAY_WRITE   2u
#define VFS_MAY_READ    4u

typedef struct {
    uint32_t uid;
    uint32_t gid;
    uint32_t mode;
} vfs_identity_t;

bool vfs_identify(const char *path, vfs_identity_t *out);

bool vfs_is_read_only(const char *path);
os_status_t vfs_refusal(const char *path);
bool vfs_may_reach(const char *path);
bool vfs_may(const char *path, uint32_t want);
bool vfs_may_change_entry(const char *path);
bool vfs_may_change_node(const char *path, vfs_file_t *file);

bool vfs_assign_tree(const char *path, uint32_t uid, uint32_t gid, uint32_t mode);
