#pragma once

#include <stdbool.h>

#include "Kernel/VolumeInfo.h"
#include "Kernel/Interfaces/FS_ModuleOps.h"

bool volume_foreign_probe(const fs_volume_source_t *source, char type[VOLUME_TYPE_MAX],
                          char label[VOLUME_LABEL_MAX], bool *can_mount);
