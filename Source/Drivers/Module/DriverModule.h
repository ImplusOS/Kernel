#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "DriverBinary.h"
#include "DriverManager.h"
#include "kernel/boot_info.h"

void driver_module_manager_init(const BOOT_INFO *boot_info);
bool driver_module_manager_register_from_memory(const char *name, const void *data, uint32_t size);
const driver_binary_t *driver_module_manager_kernel_api(void);

 



uint32_t driver_module_manager_count(void);
const driver_module_descriptor_t *driver_module_manager_descriptor_at(uint32_t index);

 

bool driver_module_manager_load_from_vfs(const char *path);
void *driver_module_manager_get_driver(const char *name);
bool driver_module_init_all(void);
bool driver_module_init_critical(void);
bool driver_module_init_deferred(void);
bool driver_module_manager_unload_by_name(const char *name);
bool driver_module_manager_reload_by_name(const char *name);
