#pragma once

#include <stdint.h>

int64_t linux_mbind(uint64_t start, uint64_t length, uint64_t mode, uint64_t mask_at, uint64_t bits,
                    uint64_t flags);
int64_t linux_set_mempolicy(uint64_t mode, uint64_t mask_at, uint64_t bits);
int64_t linux_get_mempolicy(uint64_t mode_at, uint64_t mask_at, uint64_t bits, uint64_t address,
                            uint64_t flags);
int64_t linux_migrate_pages(uint64_t pid, uint64_t bits, uint64_t old_at, uint64_t new_at);
int64_t linux_move_pages(uint64_t pid, uint64_t count, uint64_t pages_at, uint64_t nodes_at,
                         uint64_t status_at, uint64_t flags);
int64_t linux_set_home_node(uint64_t start, uint64_t length, uint64_t node, uint64_t flags);
