#pragma once

 


















#include <stdint.h>

#include "kernel/interfaces/vfs_file.h"

 


#define ALSA_WOULD_BLOCK (-512)

int alsa_card_present(void);

int alsa_ctl_open(void);
void alsa_ctl_close(void);
int64_t alsa_ctl_ioctl(uint64_t request, uint64_t arg);

 

int alsa_pcm_open(void);
void alsa_pcm_close(int32_t index);
int64_t alsa_pcm_ioctl(int32_t index, uint64_t request, uint64_t arg);
uint32_t alsa_pcm_poll(int32_t index, uint32_t events);

 

void alsa_timer_tick(void);
 


void alsa_timer_tick_backup(void);
