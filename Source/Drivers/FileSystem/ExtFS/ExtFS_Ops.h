#pragma once

 






#include <stdint.h>
#include <stdbool.h>

#include "kernel/interfaces/vfs_dirent.h"
#include "kernel/interfaces/vfs_times.h"

#define EXTFS_HANDLE_MAGIC  0x45585446u    

 
typedef struct {
    uint32_t magic;
    uint32_t ino;
    uint32_t gen;        
    uint8_t  vol;
    uint8_t  opened;     
    uint16_t reserved;
} extfs_handle_t;

bool     extfs_op_init(void);
bool     extfs_op_find_file(const char *path, void *handle, uint64_t *out_id,
                            uint32_t *out_size);
bool     extfs_op_open(void *handle, uint64_t flags);
void     extfs_op_release(void *handle);
bool     extfs_op_read_file(void *handle, uint8_t *buffer);
bool     extfs_op_write_file(void *handle, const uint8_t *buffer);
bool     extfs_op_read_at(void *handle, uint32_t offset, uint8_t *buffer,
                          uint32_t size);
bool     extfs_op_write_at(void *handle, uint32_t offset, const uint8_t *buffer,
                           uint32_t size);
bool     extfs_op_truncate(void *handle, uint32_t new_size);
uint32_t extfs_op_get_file_size(void *handle);

bool     extfs_op_creat(const char *path);
int32_t  extfs_op_creat_excl(const char *path, const uint8_t *data, uint32_t size);
bool     extfs_op_mkdir(const char *path);
bool     extfs_op_unlink(const char *path);
int32_t  extfs_op_rename(const char *old_path, const char *new_path);
bool     extfs_op_symlink(const char *target, const char *linkpath);
int32_t  extfs_op_readlink(const char *path, char *buf, uint32_t size);
bool     extfs_op_set_mode(const char *path, void *handle, uint32_t mode);
int32_t  extfs_op_get_mode(const char *path, void *handle);
bool     extfs_op_get_times(const char *path, void *handle, vfs_times_t *out);
bool     extfs_op_set_times(const char *path, void *handle,
                            const vfs_timespec_t *atime, const vfs_timespec_t *mtime);

int32_t  extfs_op_opendir(const char *path);
int32_t  extfs_op_readdir(int32_t handle, vfs_dirent_t *out_entry);
int32_t  extfs_op_closedir(int32_t handle);

bool     extfs_op_get_space(const char *path, void *handle,
                            uint64_t *total_bytes, uint64_t *free_bytes);
void     extfs_op_sync(void);
 
void     extfs_op_shutdown(void);

 
int      extfs_op_last_error(void);
