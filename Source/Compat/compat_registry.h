#pragma once
#include <stdbool.h>
#include "compat_types.h"

 







void compat_registry_init(void);
bool compat_registry_register(const compat_layer_t *layer);
const compat_layer_t *compat_registry_find(process_abi_t abi);
