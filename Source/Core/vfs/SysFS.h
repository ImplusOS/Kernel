#pragma once

 


























#include "kernel/interfaces/vfs_types.h"

void sysfs_init(void);
const vfs_driver_t *sysfs_vfs_get_driver(void);

 





void sysfs_publish_drm_nodes(void);
