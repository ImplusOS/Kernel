#pragma once

#include <stdint.h>

typedef struct {
    volatile uint32_t owner;
} sleep_lock_t;

void sleep_lock_take(sleep_lock_t *lock);
void sleep_lock_drop(sleep_lock_t *lock);
