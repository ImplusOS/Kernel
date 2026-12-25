#pragma once

#include "DriverBinary.h"

#include <stdbool.h>

 












void bus_registry_init(void);

 


bool bus_registry_report_device(const bus_device_t *dev);

void bus_registry_report_device_removed(const bus_device_t *dev);

 













void bus_registry_retry_unclaimed(void);
