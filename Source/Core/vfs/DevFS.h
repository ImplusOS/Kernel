#pragma once

 











#include "kernel/interfaces/vfs_types.h"

void devfs_init(void);
const vfs_driver_t *devfs_vfs_get_driver(void);

 





int32_t devfs_prime_fd(int32_t slot, uint32_t size);

 
int32_t devfs_prime_slot(const vfs_file_t *file);
 

int32_t devfs_sync_fd(int32_t slot);
int32_t devfs_sync_slot(const vfs_file_t *file);

 


bool devfs_path_is_device(const char *path);

 






#define DEVFS_DRM_MAJOR        226u
#define DEVFS_DRM_CARD_MINOR   0u
#define DEVFS_DRM_RENDER_MINOR 128u

 


#define DEVFS_INPUT_MAJOR       13u
#define DEVFS_INPUT_EVENT0_MINOR 64u
#define DEVFS_INPUT_EVENT1_MINOR 65u

 









uint64_t devfs_path_rdev(const char *path);
uint64_t devfs_file_rdev(const vfs_file_t *file);

 

bool devfs_file_is_pty(const vfs_file_t *file);
