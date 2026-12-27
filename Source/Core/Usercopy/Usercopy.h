#pragma once

#include <stdbool.h>
#include <stdint.h>

uint64_t usercopy_fixup(uint64_t pc);

uint64_t copy_from_user(void *kernel_dst, const void *user_src, uint64_t bytes);
uint64_t copy_to_user(void *user_dst, const void *kernel_src, uint64_t bytes);
uint64_t copy_from_user_trusted(void *kernel_dst, const void *user_src, uint64_t bytes);
uint64_t copy_to_user_trusted(void *user_dst, const void *kernel_src, uint64_t bytes);
int copy_user_cstring_s(char *dst, uint64_t dst_size, const char *user_src);

bool user_copy_must_not_wait(void);
bool user_space_peek(void *dst, uint64_t user_address, uint64_t bytes);
bool user_space_read(void *dst, uint64_t user_address, uint64_t bytes);
bool user_space_write(uint64_t user_address, const void *src, uint64_t bytes);

void user_guard_enable(void);
bool user_guard_is_on(void);
bool user_guard_forgives(uint64_t pc, uint64_t caller, uint64_t address);
