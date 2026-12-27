#pragma once

#include <stdint.h>
#include <stdbool.h>
#include "Kernel/Interfaces/VFS_Types.h"

#define VFS_SIZE_GONE UINT64_MAX

bool vfs_init(void);

bool vfs_mount(const char *prefix, const vfs_driver_t *driver);

bool vfs_mount_overlay(const char *prefix, const vfs_driver_t *driver);
bool vfs_set_default_fs_for_file(const char *path,
                                 uint32_t min_size,
                                 const uint8_t *magic,
                                 uint32_t magic_size);

bool vfs_set_default_fs_by_kind(vfs_media_kind_t kind);
bool vfs_find_file(const char *path, vfs_file_t *out_file);

void vfs_canonicalize_path(char *path);
uint64_t vfs_directory_identity(const char *path);
bool vfs_read_file(vfs_file_t *file, uint8_t *buffer);
bool vfs_write_file(vfs_file_t *file, const uint8_t *buffer);
bool vfs_read_at(vfs_file_t *file, uint64_t offset, uint8_t *buffer, uint32_t size);
bool vfs_write_at(vfs_file_t *file, uint64_t offset, const uint8_t *buffer, uint32_t size);

bool     vfs_file_is_chardev(const vfs_file_t *file);
int64_t  vfs_dev_ioctl(vfs_file_t *file, uint64_t request, uint64_t arg);
int64_t  vfs_dev_read(vfs_file_t *file, uint8_t *buffer, uint64_t length,
                      uint32_t nonblock);
uint32_t vfs_dev_poll(vfs_file_t *file, uint32_t events);
bool     vfs_file_takes_messages(const vfs_file_t *file);
int64_t  vfs_dev_wait(vfs_file_t *file);
int64_t  vfs_dev_mmap(vfs_file_t *file, uint64_t offset, uint64_t length,
                      uint64_t prot, uint64_t flags);
int64_t  vfs_dev_write(vfs_file_t *file, const uint8_t *buffer,
                       uint64_t length, uint32_t nonblock);
bool     vfs_file_has_dev_write(const vfs_file_t *file);

bool     vfs_open_file(vfs_file_t *file, uint64_t flags);
bool vfs_truncate(vfs_file_t *file, uint64_t new_size);
uint64_t vfs_get_file_size(vfs_file_t *file);
uint64_t vfs_max_file_size(const vfs_file_t *file);
bool vfs_close_file(vfs_file_t *file);

void vfs_release_lookup(vfs_file_t *file);

bool vfs_file_get_space(vfs_file_t *file, uint64_t *total_bytes,
                        uint64_t *free_bytes);
bool vfs_get_space(const char *path, uint64_t *total_bytes,
                   uint64_t *free_bytes);
void vfs_list_root(void);
bool vfs_creat(const char *path);

int32_t vfs_creat_excl(const char *path, const uint8_t *data, uint32_t size);
bool vfs_mkdir(const char *path);
int32_t vfs_opendir(const char *path);

bool vfs_dir_is_writable(const char *path);
bool vfs_has_mount(const char *prefix);
const vfs_driver_t *vfs_driver_of_path(const char *path);

bool vfs_dir_takes_symlinks(const char *path);
int32_t vfs_readdir(int32_t handle, vfs_dirent_t *out_entry);
int32_t vfs_closedir(int32_t handle);
bool vfs_unlink(const char *path);

bool vfs_symlink(const char *target, const char *linkpath);
int32_t vfs_readlink(const char *path, char *buf, uint32_t size);

#define VFS_TYPE_MASK   0170000u
#define VFS_TYPE_PIPE   0010000u
#define VFS_TYPE_LINK   VFS_DIRENT_LINK
#define VFS_TYPE_SOCKET 0140000u

int32_t vfs_create_special(const char *path, uint32_t mode);
uint32_t vfs_special_type(const char *path, vfs_file_t *file);

bool vfs_set_mode(const char *path, uint32_t mode);
int32_t vfs_get_mode(const char *path);

bool vfs_set_file_mode(vfs_file_t *file, uint32_t mode);

int32_t vfs_get_file_mode(vfs_file_t *file);

bool vfs_get_owner(const char *path, vfs_file_t *file,
                   uint32_t *uid_out, uint32_t *gid_out);
int32_t vfs_link(const char *old_path, const char *new_path);
uint32_t vfs_get_links(const char *path, vfs_file_t *file);
bool vfs_set_owner(const char *path, vfs_file_t *file, uint32_t uid, uint32_t gid);

int32_t vfs_rename(const char *old_path, const char *new_path);

void vfs_sync(void);

typedef struct vfs_content_watch {
    bool (*watching)(const vfs_driver_t *drv);
    void (*changed)(const vfs_driver_t *drv, uint64_t internal_id);
    void (*written)(const vfs_driver_t *drv, uint64_t internal_id,
                    uint64_t offset, uint32_t size);
    bool (*read)(vfs_file_t *file, uint64_t offset, uint8_t *buffer, uint32_t size);
} vfs_content_watch_t;
void vfs_set_content_watch(const vfs_content_watch_t *watch);

void vfs_note_content_changed(const vfs_file_t *file);

typedef struct vfs_mapped_files {
    bool  (*any)(const vfs_driver_t *drv);
    bool  (*is_mapped)(const vfs_driver_t *drv, uint64_t internal_id);
    void *(*begin)(const vfs_driver_t *drv, uint64_t internal_id);
    void  (*read)(void *handle, uint64_t offset, uint8_t *buffer, uint32_t size);
    void  (*wrote)(void *handle, uint64_t offset, const uint8_t *buffer, uint32_t size);
    void  (*truncated)(void *handle, uint64_t new_size);
    void  (*end)(void *handle);
} vfs_mapped_files_t;
void vfs_set_mapped_files(const vfs_mapped_files_t *ops);

bool vfs_read_at_direct(vfs_file_t *file, uint64_t offset, uint8_t *buffer, uint32_t size);
bool vfs_write_at_direct(vfs_file_t *file, uint64_t offset, const uint8_t *buffer, uint32_t size);

uint32_t vfs_content_generation(const vfs_file_t *file);
void vfs_forget_content(void);

bool vfs_get_times(const char *path, vfs_file_t *file, vfs_times_t *out);
bool vfs_set_times(const char *path, vfs_file_t *file,
                   const vfs_timespec_t *atime, const vfs_timespec_t *mtime);

void vfs_time_now(vfs_timespec_t *out);

void vfs_boot_times(vfs_times_t *out);
void vfs_set_case_sensitive(bool enabled);
bool vfs_get_case_sensitive(void);
bool vfs_set_default_fs(const char *fs_type);
int vfs_driver_count_get(void);
uint32_t vfs_device_number(const char *path);
uint32_t vfs_device_of_source(const char *path);
uint32_t vfs_mount_id(const char *path);
const vfs_driver_t *vfs_driver_get_by_index(int index);
