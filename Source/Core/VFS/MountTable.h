#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MOUNT_PATH_MAX   256u
#define MOUNT_TYPE_MAX   16u
#define MOUNT_DEVICE_MAX 64u
#define MOUNT_NO_VOLUME  0u
#define MOUNT_TMPFS_ROOT "/run/.mounts"

typedef struct mount_table mount_table_t;

typedef struct {
    const char *source;
    const char *target;
    const char *type;
    const char *device;
    bool        recursive;
    bool        source_is_real;
    bool        read_only;
    uint32_t    volume;
    uint32_t    owner;
} mount_request_t;

typedef struct {
    char     source[MOUNT_PATH_MAX];
    char     type[MOUNT_TYPE_MAX];
    char     device[MOUNT_DEVICE_MAX];
    uint32_t volume;
    uint32_t owner;
    bool     read_only;
} mount_removed_t;

bool mount_translate(const char *path, char *out, size_t cap, bool *read_only);
void mount_express(const char *real, char *path, size_t cap);
void mount_express_near(const char *real, const char *near, char *path, size_t cap);
bool mount_covers(const char *path);
uint32_t mount_id_of(const char *path);
bool mount_replaces_root(void);
bool mount_find_over(const char *real, char *out, size_t cap);
bool mount_is_target(const char *path, bool *read_only);
int32_t mount_add(const mount_request_t *request);
bool mount_is_owned_by(const char *target, uint32_t uid);
uint32_t mount_count_of(uint32_t uid);
void mount_remove_source(const char *source);
int32_t mount_remove(const char *target, mount_removed_t *removed);
int32_t mount_set_read_only(const char *target, bool read_only);
int32_t mount_move(const char *from, const char *to);
int32_t mount_pivot(const char *new_root, const char *put_old);
int32_t mount_unshare(void);
bool mount_is_private(void);
uint32_t mount_describe(char *buf, uint32_t cap, bool as_mountinfo);

bool mount_source_in_use(const char *source);
bool mount_take_unused(char *path, size_t cap);

bool mount_table_is_ours(void);
mount_table_t *mount_table_copy(mount_table_t *table, uint32_t user_namespace);
mount_table_t *mount_table_hold(mount_table_t *table);
void mount_table_drop(mount_table_t *table);
