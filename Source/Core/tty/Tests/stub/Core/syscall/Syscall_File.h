#pragma once
#include <stdint.h>
 
int32_t syscall_file_open(const char *path, uint64_t flags);
