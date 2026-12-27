#pragma once

#include <stdbool.h>
#include <stdint.h>

#define SWAP_NONE UINT64_MAX
#define SWAP_NO_ROOM (UINT64_MAX - 1u)
#define SWAP_ZERO_SLOT 0ULL

typedef struct {
    uint64_t total_pages;
    uint64_t used_pages;
    uint64_t pool_pages;
    uint64_t pages_out;
    uint64_t pages_in;
} swap_stats_t;

void swap_init(void);

uint64_t swap_store(const void *page, uint64_t frame);
void swap_take_frame(uint64_t frame);
int swap_load(uint64_t slot, void *page);
bool swap_may_drop_file_page(uint64_t va);
void swap_retain(uint64_t slot);
void swap_release(uint64_t slot);

void swap_balance(void);
void swap_make_room(uint64_t pages);
void swap_rescue(void);
uint64_t swap_shrink_group(uint32_t group, uint64_t pages);
bool swap_memory_is_short(void);
bool swap_wants_frame(uint64_t phys);
bool swap_last_effort(void);
bool swap_exclusive_begin(void);
void swap_exclusive_end(void);
void swap_visit_movable(uint64_t (*visit)(void *, uint64_t), void *context);
bool swap_visit_process(int32_t pid, uint64_t (*visit)(void *, uint64_t), void *context);
bool swap_cpu_is_waiting(uint32_t cpu);
void swap_wait_for_space(uint64_t space);

void swap_get_stats(swap_stats_t *out);
