#pragma once

 

























#include <stdint.h>

 





void *shared_file_mmap(int32_t fd, uint64_t addr, uint64_t offset,
                       uint64_t length, int writable);

 


void *shared_file_mremap(uint64_t addr, uint64_t old_length, uint64_t new_length);

 

void shared_file_msync(uint64_t addr, uint64_t length);

 



void shared_file_unmapped(void);

 
uint32_t shared_file_count(void);
