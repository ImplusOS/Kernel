#pragma once

#include <stdbool.h>
#include <stdint.h>

 




















 
#define BLOCK_CACHE_LINE_SECTORS 8u
#define BLOCK_CACHE_LINE_BYTES   (BLOCK_CACHE_LINE_SECTORS * 512u)

 



#define BLOCK_CACHE_BYPASS_SECTORS 256u

 


void block_cache_init(void);

 
void block_cache_flush(void);

 





 


bool block_cache_read(uint64_t device_key, uint64_t lba, uint8_t *buffer,
                      uint32_t sectors,
                      bool (*fill)(uint64_t lba, uint8_t *buf, uint32_t n));

 


void block_cache_invalidate(uint64_t device_key, uint64_t lba,
                            uint32_t sectors);

 
void block_cache_stats(uint64_t *out_hits, uint64_t *out_misses,
                       uint32_t *out_lines);
