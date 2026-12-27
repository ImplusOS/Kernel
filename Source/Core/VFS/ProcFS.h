#pragma once

#include "Kernel/Interfaces/VFS_Types.h"

void procfs_init(void);
const vfs_driver_t *procfs_vfs_get_driver(void);

bool procfs_file_is_memory(const vfs_file_t *file);
uint64_t procfs_read_memory(const vfs_file_t *file, uint64_t address, uint8_t *buffer,
                            uint32_t size);

int procfs_readlink(const char *path, char *out, uint32_t capacity);

int32_t procfs_parse_fd_path(const char *path);
bool procfs_is_process_folder(const char *path, int32_t *pid_out);
bool procfs_parse_namespace_path(const char *path, int32_t *pid_out, uint32_t *option_out);

void procfs_set_fd_hooks(int32_t (*translate)(int32_t pid, int32_t fd),
                         int32_t (*next)(int32_t pid, int32_t after));

void procfs_set_nofile_hook(int (*get)(int32_t pid, uint32_t *cur, uint32_t *max));

void procfs_set_net_hook(bool (*gen)(const char *name, char *buf, uint32_t cap,
                                     uint32_t *size_out));
