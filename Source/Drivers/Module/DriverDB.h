#pragma once

#include "DriverBinary.h"

#include <stdbool.h>
#include <stdint.h>

#define DRIVER_DB_PATH "/Kernel/Driver/DriverDB.txt"
#define DRIVER_DB_MODULE_NAME_MAX 64u

 






bool driver_db_lookup(const bus_device_t *dev, char *out_name, uint32_t out_name_cap);
