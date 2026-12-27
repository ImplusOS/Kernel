#pragma once

#include "Kernel/Interfaces/VFS_Types.h"

#define TUN_DEVICE_PATH "/dev/net/tun"

const vfs_driver_t *tun_get_vfs_driver(void);
void tun_wake_readers(void);
bool tun_has(uint32_t interface);
int32_t tun_delete(uint32_t interface);
