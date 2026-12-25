#pragma once

#include <stdint.h>

 












































 
uint64_t poll_wait_generation(void);

 







int poll_wait_park(uint64_t generation, uint32_t ms);

 

void poll_wait_notify(void);

 







#include "kernel/config.h"
typedef struct {
    uint64_t seq;
    uint64_t mask[(OS_CONFIG_PROCESS_MAX_COUNT + 63) / 64];
} poll_wait_chan_t;

 
uint64_t poll_wait_chan_seq(const poll_wait_chan_t *ch);
 

int poll_wait_park_chan(poll_wait_chan_t *ch, uint64_t seq, uint32_t ms);
 
void poll_wait_notify_chan(poll_wait_chan_t *ch);

 

 


















uint32_t poll_wait_idle_slice(uint32_t base_ms, uint32_t max_ms);

 

void poll_wait_idle_reset(void);
