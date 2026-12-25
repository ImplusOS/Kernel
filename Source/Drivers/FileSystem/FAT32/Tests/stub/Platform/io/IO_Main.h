#pragma once
#include <stdbool.h>
#include <stdint.h>
 
bool disk_read(uint64_t lba, uint8_t *buffer, uint32_t sectors);
bool disk_write(uint64_t lba, const uint8_t *buffer, uint32_t sectors);
uint64_t disk_get_partition_lba(void);
