#include "Core/Sync/SleepLock.h"

#include <stdbool.h>

#include "Core/Process/ProcessManager.h"
#include "Interfaces/HAL_CPU.h"

#define OWNER_FREE     0u
#define OWNER_NO_TASK  UINT32_MAX
#define SPINS_AT_FIRST 2000u
#define RETRY_MS       1u

void smp_tlb_poll(void);

static uint32_t owner_mark(void)
{
    const int32_t tid = process_get_current_tid();
    return tid >= 0 ? (uint32_t)tid + 1u : OWNER_NO_TASK;
}

static bool owner_is_gone(uint32_t owner)
{
    return owner != OWNER_FREE && owner != OWNER_NO_TASK &&
           !process_task_is_live((int32_t)(owner - 1u));
}

void sleep_lock_take(sleep_lock_t *lock)
{
    const uint32_t mine = owner_mark();
    for (uint32_t spins = 0u;; ++spins) {
        uint32_t seen = OWNER_FREE;
        if (__atomic_compare_exchange_n(&lock->owner, &seen, mine, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return;
        }
        if (spins < SPINS_AT_FIRST) {
            smp_tlb_poll();
            hal_cpu_pause();
            continue;
        }
        if (owner_is_gone(seen) &&
            __atomic_compare_exchange_n(&lock->owner, &seen, mine, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return;
        }
        if (mine == OWNER_NO_TASK || process_sleep_current_ms(RETRY_MS) != 0 ||
            process_park_current() != 0) {
            smp_tlb_poll();
            hal_cpu_pause();
        }
    }
}

void sleep_lock_drop(sleep_lock_t *lock)
{
    __atomic_store_n(&lock->owner, OWNER_FREE, __ATOMIC_RELEASE);
}
