#include "Poll_Wait.h"

#include <stdint.h>

#include "Core/process/ProcessManager.h"
#include "Core/sync/Spinlock.h"
#include "kernel/config.h"

#define POLL_WAIT_MASK_WORDS ((OS_CONFIG_PROCESS_MAX_COUNT + 63) / 64)

 











#ifndef POLL_WAIT_MAX_DECLINES
#define POLL_WAIT_MAX_DECLINES 1u
#endif

static uint64_t  g_parked[POLL_WAIT_MASK_WORDS];
static uint8_t   g_declines[OS_CONFIG_PROCESS_MAX_COUNT];
static uint64_t  g_generation;
 






static spinlock_t g_poll_lock;

 


static inline uint64_t poll_lock_irq(void)
{
    uint64_t flags = irq_save_disable();
    spinlock_lock(&g_poll_lock);
    return flags;
}

static inline void poll_unlock_irq(uint64_t flags)
{
    spinlock_unlock(&g_poll_lock);
    irq_restore(flags);
}

uint64_t poll_wait_generation(void)
{
#if !OS_CONFIG_POLL_WAIT_WAKEUPS
    return 0u;
#else
     





    return __atomic_load_n(&g_generation, __ATOMIC_ACQUIRE);
#endif
}

int poll_wait_park(uint64_t generation, uint32_t ms)
{
#if !OS_CONFIG_POLL_WAIT_WAKEUPS
    (void)generation;
    return process_sleep_current_ms(ms) == 0 ? 1 : 0;
#else
     








    int32_t pid = process_get_current_tid();
    if (pid < 0 || (uint32_t)pid >= (uint32_t)OS_CONFIG_PROCESS_MAX_COUNT ||
        ms == 0u) {
        return 0;
    }
    uint32_t word = (uint32_t)pid / 64u;
    uint64_t bit  = 1ULL << ((uint32_t)pid % 64u);

    uint64_t flags = poll_lock_irq();
     








    g_parked[word] &= ~bit;

     






    int forced = (g_declines[pid] >= POLL_WAIT_MAX_DECLINES);
    if (!forced &&
        __atomic_load_n(&g_generation, __ATOMIC_ACQUIRE) != generation) {
        ++g_declines[pid];
        poll_unlock_irq(flags);
         






        return 0;
    }
    g_parked[word] |= bit;
    poll_unlock_irq(flags);

    (void)forced;
    int slept = (process_sleep_current_ms(ms) == 0);

    int missed = 0;
    flags = poll_lock_irq();
    if (slept) {
         











        missed = ((g_parked[word] & bit) == 0u);
        g_declines[pid] = 0u;
    } else {
        g_parked[word] &= ~bit;
        if (g_declines[pid] < 0xFFu) {
            ++g_declines[pid];
        }
    }
    poll_unlock_irq(flags);

    if (missed) {
        (void)process_wake_pid(pid);
    }
    return 1;
#endif
}

 


#define POLL_WAIT_WAKE_BATCH 32u

 

uint64_t poll_wait_chan_seq(const poll_wait_chan_t *ch)
{
    return __atomic_load_n(&ch->seq, __ATOMIC_ACQUIRE);
}

int poll_wait_park_chan(poll_wait_chan_t *ch, uint64_t seq, uint32_t ms)
{
    int32_t pid = process_get_current_tid();
    if (ch == NULL || pid < 0 || (uint32_t)pid >= (uint32_t)OS_CONFIG_PROCESS_MAX_COUNT ||
        ms == 0u) {
        return 0;
    }
    const uint32_t word = (uint32_t)pid / 64u;
    const uint64_t bit = 1ULL << ((uint32_t)pid % 64u);

    uint64_t flags = poll_lock_irq();
    if (__atomic_load_n(&ch->seq, __ATOMIC_ACQUIRE) != seq) {
         
        ch->mask[word] &= ~bit;
        poll_unlock_irq(flags);
        return 0;
    }
    ch->mask[word] |= bit;
    poll_unlock_irq(flags);

    const int slept = (process_sleep_current_ms(ms) == 0);

    int missed = 0;
    flags = poll_lock_irq();
    if (slept) {
         


        missed = ((ch->mask[word] & bit) == 0u);
    } else {
        ch->mask[word] &= ~bit;
    }
    poll_unlock_irq(flags);
    if (missed) {
        (void)process_wake_pid(pid);
    }
    return 1;
}

void poll_wait_notify_chan(poll_wait_chan_t *ch)
{
    if (ch == NULL) {
        return;
    }
    int32_t batch[POLL_WAIT_WAKE_BATCH];
    uint32_t count;
    __atomic_add_fetch(&ch->seq, 1u, __ATOMIC_RELEASE);
    do {
        count = 0u;
        uint64_t flags = poll_lock_irq();
        for (uint32_t word = 0;
             word < POLL_WAIT_MASK_WORDS && count < POLL_WAIT_WAKE_BATCH; ++word) {
            while (ch->mask[word] != 0u && count < POLL_WAIT_WAKE_BATCH) {
                const uint32_t bit = (uint32_t)__builtin_ctzll(ch->mask[word]);
                ch->mask[word] &= ch->mask[word] - 1u;
                batch[count++] = (int32_t)(word * 64u + bit);
            }
        }
        poll_unlock_irq(flags);
        for (uint32_t i = 0; i < count; ++i) {
            (void)process_wake_pid(batch[i]);
        }
    } while (count == POLL_WAIT_WAKE_BATCH);
}

 

 




#define POLL_WAIT_IDLE_SHIFT_MAX 3u
static uint8_t g_idle_shift[OS_CONFIG_PROCESS_MAX_COUNT];

uint32_t poll_wait_idle_slice(uint32_t base_ms, uint32_t max_ms)
{
    int32_t tid = process_get_current_tid();
    uint32_t shift = 0u;

    if (tid >= 0 && (uint32_t)tid < (uint32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        shift = g_idle_shift[tid];
        if (g_idle_shift[tid] < POLL_WAIT_IDLE_SHIFT_MAX) {
            ++g_idle_shift[tid];
        }
    }

    uint32_t slice = base_ms << shift;
    if (slice > max_ms) {
        slice = max_ms;
    }
    return slice;
}

void poll_wait_idle_reset(void)
{
    int32_t tid = process_get_current_tid();
    if (tid >= 0 && (uint32_t)tid < (uint32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        g_idle_shift[tid] = 0u;
    }
}

void poll_wait_notify(void)
{
#if !OS_CONFIG_POLL_WAIT_WAKEUPS
    return;
#else
    int32_t  batch[POLL_WAIT_WAKE_BATCH];
    uint32_t count;

     



    __atomic_add_fetch(&g_generation, 1u, __ATOMIC_RELEASE);

    do {
        count = 0u;
        uint64_t flags = poll_lock_irq();
        for (uint32_t word = 0;
             word < POLL_WAIT_MASK_WORDS && count < POLL_WAIT_WAKE_BATCH;
             ++word) {
            while (g_parked[word] != 0u && count < POLL_WAIT_WAKE_BATCH) {
                uint32_t bit = (uint32_t)__builtin_ctzll(g_parked[word]);
                g_parked[word] &= g_parked[word] - 1u;
                batch[count++] = (int32_t)(word * 64u + bit);
            }
        }
        poll_unlock_irq(flags);

         
        for (uint32_t i = 0; i < count; ++i) {
            (void)process_wake_pid(batch[i]);
        }
    } while (count == POLL_WAIT_WAKE_BATCH);
#endif
}
