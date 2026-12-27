#pragma once

#include "Core/Ebpf/EbpfTypes.h"
#include "Kernel/Interfaces/VFS_Types.h"

#define BPF_FS_MOUNT "/sys/fs/bpf"

const vfs_driver_t *bpf_fs_get_driver(void);
int32_t bpf_fs_pin(const char *path, ebpf_object_t *object);
int32_t bpf_fs_open(const char *path, ebpf_object_t **out);
