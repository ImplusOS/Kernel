#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FILE_HANDLE_NONE 0u

uint32_t file_handle_hash(const char *path, size_t length);
uint64_t file_handle_of(const char *real_path, size_t length);
bool file_handle_find(uint64_t handle, char *real_path, size_t cap);
void file_handle_removed(const char *real_path);
void file_handle_renamed(const char *from, const char *to);
