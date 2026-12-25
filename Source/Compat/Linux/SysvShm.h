#pragma once

#include <stdint.h>

 












int64_t linux_sysv_shmget(uint64_t key, uint64_t size, uint64_t shmflg);
int64_t linux_sysv_shmat(uint64_t shmid, uint64_t shmaddr, uint64_t shmflg);
int64_t linux_sysv_shmdt(uint64_t shmaddr);
int64_t linux_sysv_shmctl(uint64_t shmid, uint64_t cmd, uint64_t buf);

 


void linux_sysv_shm_cleanup_process(int32_t pid);
