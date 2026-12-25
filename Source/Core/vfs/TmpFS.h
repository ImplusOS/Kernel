#pragma once

 










#include "kernel/interfaces/vfs_types.h"

void tmpfs_init(void);
const vfs_driver_t *tmpfs_vfs_get_driver(void);

 




int32_t tmpfs_share_mapping(vfs_file_t *file, uint64_t length);

 





bool tmpfs_file_size_now(const vfs_file_t *file, uint32_t *size_out);

 



uint64_t tmpfs_debug_bytes(uint32_t *files_out, uint64_t *shared_bytes_out);
