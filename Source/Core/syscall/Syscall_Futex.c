#include "Syscall_Main.h"
#include "Core/memory/SharedMemory.h"
#include "Core/process/ProcessManager.h"
#include "Core/process/ProcessScheduler.h"
#include "Core/usercopy/Usercopy.h"
#include "Core/timer/Timer.h"
#include "Core/sync/Spinlock.h"
#include "kernel/config.h"

#include <stddef.h>
#include <stdint.h>

 


#define FUTEX_WAIT_QUEUE_SIZE  OS_CONFIG_PROCESS_MAX_COUNT

 




#define FUTEX_EINTR       (-4LL)

#define FUTEX_WAIT        0
#define FUTEX_WAKE        1
#define FUTEX_REQUEUE     3
#define FUTEX_CMP_REQUEUE 4
#define FUTEX_WAKE_OP     5
#define FUTEX_LOCK_PI     6
#define FUTEX_UNLOCK_PI   7
#define FUTEX_TRYLOCK_PI  8
#define FUTEX_WAIT_BITSET 9
#define FUTEX_WAKE_BITSET 10
#define FUTEX_LOCK_PI2    13
#define FUTEX_PRIVATE     128
#define FUTEX_CMD_MASK    0x7f

 
#define FUTEX_TID_MASK    0x3FFFFFFFu
#define FUTEX_WAITERS     0x80000000u
#define FUTEX_OWNER_DIED  0x40000000u

#define FUTEX_EPERM       (-1LL)
#define FUTEX_EDEADLK     (-35LL)
#define FUTEX_EAGAIN_     (-11LL)
#define FUTEX_EOWNERDEAD  (-130LL)

 
#define FUTEX_OP_SET  0
#define FUTEX_OP_ADD  1
#define FUTEX_OP_OR   2
#define FUTEX_OP_ANDN 3
#define FUTEX_OP_XOR  4
#define FUTEX_OP_OPARG_SHIFT 8
#define FUTEX_OP_CMP_EQ 0
#define FUTEX_OP_CMP_NE 1
#define FUTEX_OP_CMP_LT 2
#define FUTEX_OP_CMP_LE 3
#define FUTEX_OP_CMP_GT 4
#define FUTEX_OP_CMP_GE 5

typedef struct {
    uint8_t   used;
    int32_t   tid;
    int32_t   owner_pid;
    uint64_t  uaddr;
    uint32_t  bitset;
    uint64_t  deadline_ms;
     

    uint32_t  word_tid;
} futex_waiter_t;

static futex_waiter_t g_futex_waiters[FUTEX_WAIT_QUEUE_SIZE];
static spinlock_t     g_futex_lock;
 

static uint8_t        g_futex_timed_out[FUTEX_WAIT_QUEUE_SIZE];
 

static int16_t        g_futex_linux_slot[FUTEX_WAIT_QUEUE_SIZE];
 

static uint64_t       g_futex_linux_uaddr[FUTEX_WAIT_QUEUE_SIZE];

 







static inline uint64_t futex_lock_irq(void)
{
    uint64_t flags = irq_save_disable();
    spinlock_lock(&g_futex_lock);
    return flags;
}

 





#define FUTEX_SHARED_KEY_PID (-2)

static void futex_key_for(uint64_t uaddr, int shared, int32_t *key_pid,
                          uint64_t *key_addr)
{
    *key_pid = process_get_current_pid();
    *key_addr = uaddr;
    if (shared) {
        uint64_t k = shared_memory_addr_key(uaddr);
        if (k != 0u) {
            *key_pid = FUTEX_SHARED_KEY_PID;
            *key_addr = k;
        }
    }
}

static inline void futex_unlock_irq(uint64_t flags)
{
    spinlock_unlock(&g_futex_lock);
    irq_restore(flags);
}

static int            g_futex_initialized = 0;

static void futex_ensure_init(void)
{
    if (!g_futex_initialized) {
        spinlock_init(&g_futex_lock);
        for (int i = 0; i < FUTEX_WAIT_QUEUE_SIZE; ++i) {
            g_futex_waiters[i].used = 0;
            g_futex_linux_slot[i] = -1;
        }
        g_futex_initialized = 1;
    }
}

 


static uint64_t futex_uptime_ms(void)
{
    return timer_monotonic_ns() / 1000000ULL;
}

 





static void futex_gc_locked(void)
{
    for (int i = 0; i < FUTEX_WAIT_QUEUE_SIZE; ++i) {
        if (g_futex_waiters[i].used && !process_is_alive(g_futex_waiters[i].tid)) {
            g_futex_waiters[i].used = 0;
        }
    }
}

static int64_t futex_wait_common(uint64_t uaddr, int32_t expected,
                                 uint64_t timeout_ns, uint32_t bitset,
                                 int *restart_out, int shared)
{
    uint64_t futex_flags = 0;
    futex_ensure_init();

    if (uaddr == 0) {
        return -14;
    }
    
    int32_t *ptr = (int32_t *)(uintptr_t)uaddr;
    if (!process_user_buffer_is_valid(ptr, sizeof(int32_t))) {
        return -14;
    }

    int32_t current_value = 0;
    if (copy_from_user_trusted(&current_value, ptr, sizeof(current_value)) != 0u) {
        return -14;
    }

    if (current_value != expected) {
        return -11;
    }

    int32_t tid = process_get_current_tid();
    int32_t owner_pid = process_get_current_pid();
    if (tid < 0 || owner_pid < 0) {
        return FUTEX_EINTR;
    }

    uint64_t deadline = 0;
    if (timeout_ns > 0) {
        uint64_t timeout_ms = (timeout_ns + 999999ULL) / 1000000ULL;
        deadline = futex_uptime_ms() + timeout_ms;
    }

    futex_flags = futex_lock_irq();
    current_value = 0;
    if (copy_from_user_trusted(&current_value, ptr, sizeof(current_value)) != 0u) {
        futex_unlock_irq(futex_flags);
        return -14;
    }
    if (current_value != expected) {
        futex_unlock_irq(futex_flags);
        return -11;
    }
    int slot = -1;
    for (int i = 0; i < FUTEX_WAIT_QUEUE_SIZE; ++i) {
        if (!g_futex_waiters[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        futex_gc_locked();
        for (int i = 0; i < FUTEX_WAIT_QUEUE_SIZE; ++i) {
            if (!g_futex_waiters[i].used) {
                slot = i;
                break;
            }
        }
    }
    if (slot < 0) {
        futex_unlock_irq(futex_flags);
        return FUTEX_EINTR;  
    }
    int32_t key_pid;
    uint64_t key_addr;
    futex_key_for(uaddr, shared, &key_pid, &key_addr);
    g_futex_waiters[slot].used        = 1;
    g_futex_waiters[slot].tid         = tid;
    g_futex_waiters[slot].owner_pid   = key_pid;
    g_futex_waiters[slot].uaddr       = key_addr;
    g_futex_waiters[slot].bitset      = bitset ? bitset : 0xFFFFFFFFu;
    g_futex_waiters[slot].deadline_ms = deadline;
    if (tid < FUTEX_WAIT_QUEUE_SIZE) {
        g_futex_timed_out[tid] = 0u;
        if (restart_out != NULL) {
            g_futex_linux_slot[tid] = (int16_t)slot;
            g_futex_linux_uaddr[tid] = uaddr;
        }
    }
    futex_unlock_irq(futex_flags);
    if (process_block_current() < 0) {
        futex_flags = futex_lock_irq();
        g_futex_waiters[slot].used = 0;
        if (tid < FUTEX_WAIT_QUEUE_SIZE) {
            g_futex_linux_slot[tid] = -1;
        }
        futex_unlock_irq(futex_flags);
        return FUTEX_EINTR;
    }
    if (restart_out != NULL && tid < FUTEX_WAIT_QUEUE_SIZE) {
        *restart_out = 1;
    }
    return 0;
}

int64_t syscall_futex_wait(uint64_t uaddr, int32_t expected,
                           uint64_t timeout_ns, uint32_t bitset)
{
    return futex_wait_common(uaddr, expected, timeout_ns, bitset, NULL, 1);
}

 


int64_t syscall_futex_wait_linux(uint64_t uaddr, int32_t expected,
                                 uint64_t timeout_ns, uint32_t bitset,
                                 int *restart_out, int shared)
{
    if (restart_out != NULL) {
        *restart_out = 0;
    }
    return futex_wait_common(uaddr, expected, timeout_ns, bitset,
                             restart_out, shared);
}

 



















int syscall_futex_linux_resume(uint64_t uaddr, int64_t *result_out,
                               int *restart_out)
{
    futex_ensure_init();
    *restart_out = 0;
    int32_t tid = process_get_current_tid();
    if (tid < 0 || tid >= FUTEX_WAIT_QUEUE_SIZE) {
        return 0;
    }

    uint64_t futex_flags = futex_lock_irq();
    int16_t slot = g_futex_linux_slot[tid];
    if (slot < 0) {
        futex_unlock_irq(futex_flags);
        return 0;
    }
    if (g_futex_linux_uaddr[tid] != uaddr) {
         






        if (g_futex_waiters[slot].used && g_futex_waiters[slot].tid == tid) {
            g_futex_waiters[slot].used = 0;
        }
        g_futex_linux_slot[tid] = -1;
        g_futex_timed_out[tid] = 0u;
        futex_unlock_irq(futex_flags);
        return 0;
    }
    if (g_futex_waiters[slot].used && g_futex_waiters[slot].tid == tid) {
        futex_unlock_irq(futex_flags);
         


        if (process_block_current() < 0) {
            futex_flags = futex_lock_irq();
            if (g_futex_waiters[slot].used && g_futex_waiters[slot].tid == tid) {
                g_futex_waiters[slot].used = 0;
            }
            g_futex_linux_slot[tid] = -1;
            futex_unlock_irq(futex_flags);
            *result_out = FUTEX_EINTR;
            return 1;
        }
        *restart_out = 1;
        *result_out = 0;
        return 1;
    }
    g_futex_linux_slot[tid] = -1;
    uint8_t timed_out = g_futex_timed_out[tid];
    g_futex_timed_out[tid] = 0u;
    futex_unlock_irq(futex_flags);
    *result_out = timed_out ? -110   : 0;
    return 1;
}

static int64_t futex_wake_key(uint64_t uaddr, int32_t count, uint32_t bitset,
                              int shared);

int64_t syscall_futex_wake(uint64_t uaddr, int32_t count, uint32_t bitset)
{
    return futex_wake_key(uaddr, count, bitset, 1);
}

static int64_t futex_wake_key(uint64_t uaddr, int32_t count, uint32_t bitset,
                              int shared)
{
    uint64_t futex_flags = 0;
    futex_ensure_init();

    if (count <= 0) {
        return 0;
    }
    if (bitset == 0) {
        bitset = 0xFFFFFFFFu;
    }
    if (!process_user_buffer_is_valid((const void *)(uintptr_t)uaddr,
                                      sizeof(int32_t))) {
        return -14;
    }

    int32_t owner_pid;
    uint64_t key_addr;
    futex_key_for(uaddr, shared, &owner_pid, &key_addr);
    int32_t tids[FUTEX_WAIT_QUEUE_SIZE];
    int32_t woken = 0;
    futex_flags = futex_lock_irq();
    for (int i = 0; i < FUTEX_WAIT_QUEUE_SIZE && woken < count; ++i) {
        if (g_futex_waiters[i].used &&
            g_futex_waiters[i].owner_pid == owner_pid &&
            g_futex_waiters[i].uaddr == key_addr &&
            (g_futex_waiters[i].bitset & bitset) != 0) {
            tids[woken] = g_futex_waiters[i].tid;
            g_futex_waiters[i].used = 0;
            ++woken;
        }
    }
    futex_unlock_irq(futex_flags);
    for (int32_t i = 0; i < woken; ++i) {
        (void)process_wake_pid(tids[i]);
    }
    return (int64_t)woken;
}

void syscall_futex_on_timer_tick(void)
{
    uint64_t futex_flags = 0;
    if (!g_futex_initialized) {
        return;
    }

    uint64_t now = futex_uptime_ms();
    int32_t tids[FUTEX_WAIT_QUEUE_SIZE];
    int32_t count = 0;

    futex_flags = futex_lock_irq();
    for (int i = 0; i < FUTEX_WAIT_QUEUE_SIZE; ++i) {
        if (g_futex_waiters[i].used &&
            g_futex_waiters[i].deadline_ms != 0 &&
            g_futex_waiters[i].deadline_ms <= now) {
            tids[count++] = g_futex_waiters[i].tid;
            if (g_futex_waiters[i].tid >= 0 &&
                g_futex_waiters[i].tid < FUTEX_WAIT_QUEUE_SIZE) {
                g_futex_timed_out[g_futex_waiters[i].tid] = 1u;
            }
            g_futex_waiters[i].used = 0;
        }
    }
    futex_unlock_irq(futex_flags);

    for (int32_t i = 0; i < count; ++i) {
        (void)process_wake_pid(tids[i]);
    }
}

 







static int64_t syscall_futex_requeue(uint64_t uaddr, int32_t nr_wake,
                                     int32_t nr_requeue, uint64_t uaddr2,
                                     const int32_t *expected, int shared)
{
    uint64_t futex_flags = 0;
    futex_ensure_init();
    if (!process_user_buffer_is_valid((const void *)(uintptr_t)uaddr,
                                      sizeof(int32_t))) {
        return -14;
    }

    int32_t owner_pid;
    uint64_t key1;
    futex_key_for(uaddr, shared, &owner_pid, &key1);
    int32_t owner2;
    uint64_t key2;
    futex_key_for(uaddr2, shared, &owner2, &key2);
    int32_t tids[FUTEX_WAIT_QUEUE_SIZE];
    int32_t woken = 0;
    int32_t moved = 0;

    futex_flags = futex_lock_irq();
    if (expected != NULL) {
        int32_t current_value = 0;
        if (copy_from_user_trusted(&current_value,
                                   (const void *)(uintptr_t)uaddr,
                                   sizeof(current_value)) != 0u) {
            futex_unlock_irq(futex_flags);
            return -14;
        }
        if (current_value != *expected) {
            futex_unlock_irq(futex_flags);
            return -11;
        }
    }
    for (int i = 0; i < FUTEX_WAIT_QUEUE_SIZE && woken < nr_wake; ++i) {
        if (g_futex_waiters[i].used &&
            g_futex_waiters[i].owner_pid == owner_pid &&
            g_futex_waiters[i].uaddr == key1) {
            tids[woken] = g_futex_waiters[i].tid;
            g_futex_waiters[i].used = 0;
            ++woken;
        }
    }
    for (int i = 0; i < FUTEX_WAIT_QUEUE_SIZE && moved < nr_requeue; ++i) {
        if (g_futex_waiters[i].used &&
            g_futex_waiters[i].owner_pid == owner_pid &&
            g_futex_waiters[i].uaddr == key1) {
            g_futex_waiters[i].owner_pid = owner2;
            g_futex_waiters[i].uaddr = key2;
            ++moved;
        }
    }
    futex_unlock_irq(futex_flags);

    for (int32_t i = 0; i < woken; ++i) {
        (void)process_wake_pid(tids[i]);
    }
    return (int64_t)(woken + moved);
}

 



static int64_t syscall_futex_wake_op(uint64_t uaddr, int32_t nr_wake,
                                     int32_t nr_wake2, uint64_t uaddr2,
                                     uint32_t val3, int shared)
{
    uint64_t futex_flags = 0;
    futex_ensure_init();

    int32_t op = (int32_t)((val3 >> 28) & 0xFu);
    int32_t cmp = (int32_t)((val3 >> 24) & 0xFu);
    int32_t oparg = (int32_t)((val3 >> 12) & 0xFFFu);
    if ((oparg & 0x800) != 0) oparg -= 4096;  
    int32_t cmparg = (int32_t)(val3 & 0xFFFu);
    if ((cmparg & 0x800) != 0) cmparg -= 4096;
    int use_shift = (op & FUTEX_OP_OPARG_SHIFT) != 0;
    op &= 0x7;

    if (uaddr2 == 0u ||
        !process_user_buffer_is_valid((void *)(uintptr_t)uaddr2, sizeof(int32_t))) {
        return -14;
    }
    if (use_shift && (oparg < 0 || oparg > 31)) {
        return -22;  
    }

    int32_t *ptr2 = (int32_t *)(uintptr_t)uaddr2;
    futex_flags = futex_lock_irq();
    int32_t oldval = 0;
    if (copy_from_user_trusted(&oldval, ptr2, sizeof(oldval)) != 0u) {
        futex_unlock_irq(futex_flags);
        return -14;
    }
    int32_t arg = use_shift ? (int32_t)(1 << oparg) : oparg;
    int32_t newval;
    switch (op) {
        case FUTEX_OP_SET:  newval = arg; break;
        case FUTEX_OP_ADD:  newval = oldval + arg; break;
        case FUTEX_OP_OR:   newval = oldval | arg; break;
        case FUTEX_OP_ANDN: newval = oldval & ~arg; break;
        case FUTEX_OP_XOR:  newval = oldval ^ arg; break;
        default:             newval = oldval; break;
    }
    if (copy_to_user_trusted(ptr2, &newval, sizeof(newval)) != 0u) {
        futex_unlock_irq(futex_flags);
        return -14;
    }
    futex_unlock_irq(futex_flags);

    int cmp_result;
    switch (cmp) {
        case FUTEX_OP_CMP_EQ: cmp_result = (oldval == cmparg); break;
        case FUTEX_OP_CMP_NE: cmp_result = (oldval != cmparg); break;
        case FUTEX_OP_CMP_LT: cmp_result = (oldval < cmparg); break;
        case FUTEX_OP_CMP_LE: cmp_result = (oldval <= cmparg); break;
        case FUTEX_OP_CMP_GT: cmp_result = (oldval > cmparg); break;
        case FUTEX_OP_CMP_GE: cmp_result = (oldval >= cmparg); break;
        default: cmp_result = 0; break;
    }

    int64_t woken1 = futex_wake_key(uaddr, nr_wake, 0xFFFFFFFFu, shared);
    if (woken1 < 0) {
        return woken1;
    }
    int64_t woken2 = 0;
    if (cmp_result && nr_wake2 > 0) {
        woken2 = futex_wake_key(uaddr2, nr_wake2, 0xFFFFFFFFu, shared);
        if (woken2 < 0) {
            woken2 = 0;
        }
    }
    return woken1 + woken2;
}

 














static int futex_uaddr_has_waiter_locked(int32_t owner_pid, uint64_t uaddr,
                                         int32_t except_slot)
{
    for (int i = 0; i < FUTEX_WAIT_QUEUE_SIZE; ++i) {
        if (i == except_slot) {
            continue;
        }
        if (g_futex_waiters[i].used &&
            g_futex_waiters[i].owner_pid == owner_pid &&
            g_futex_waiters[i].uaddr == uaddr) {
            return 1;
        }
    }
    return 0;
}

static int64_t syscall_futex_lock_pi(uint64_t uaddr, int try_only)
{
    uint64_t futex_flags = 0;
    futex_ensure_init();

    int32_t *ptr = (int32_t *)(uintptr_t)uaddr;
    if (uaddr == 0u || !process_user_buffer_is_valid(ptr, sizeof(int32_t))) {
        return -14;
    }
    int32_t tid = process_get_current_tid();
    int32_t owner_pid = process_get_current_pid();
    if (tid < 0 || owner_pid < 0) {
        return -3;
    }
     





    uint32_t self_word = (uint32_t)process_pid_as_seen_by_current(tid);

    futex_flags = futex_lock_irq();
    uint32_t word = 0;
    if (copy_from_user_trusted(&word, ptr, sizeof(word)) != 0u) {
        futex_unlock_irq(futex_flags);
        return -14;
    }
    uint32_t cur_owner = word & FUTEX_TID_MASK;

    if (cur_owner == 0u) {
        uint32_t newword = self_word;
        if (futex_uaddr_has_waiter_locked(owner_pid, uaddr, -1)) {
            newword |= FUTEX_WAITERS;
        }
        int rc = (copy_to_user_trusted(ptr, &newword, sizeof(newword)) != 0u);
        int died = (word & FUTEX_OWNER_DIED) != 0u;
        futex_unlock_irq(futex_flags);
        if (rc) return -14;
        return died ? FUTEX_EOWNERDEAD : 0;
    }
    if (cur_owner == self_word) {
        futex_unlock_irq(futex_flags);
        return FUTEX_EDEADLK;
    }
    if (try_only) {
        futex_unlock_irq(futex_flags);
        return FUTEX_EAGAIN_;
    }

    uint32_t newword = word | FUTEX_WAITERS;
    if (copy_to_user_trusted(ptr, &newword, sizeof(newword)) != 0u) {
        futex_unlock_irq(futex_flags);
        return -14;
    }
    int slot = -1;
    for (int i = 0; i < FUTEX_WAIT_QUEUE_SIZE; ++i) {
        if (!g_futex_waiters[i].used) { slot = i; break; }
    }
    if (slot < 0) {
        futex_gc_locked();
        for (int i = 0; i < FUTEX_WAIT_QUEUE_SIZE; ++i) {
            if (!g_futex_waiters[i].used) { slot = i; break; }
        }
    }
    if (slot < 0) {
        futex_unlock_irq(futex_flags);
         

        return FUTEX_EAGAIN_;
    }
    g_futex_waiters[slot].used        = 1;
    g_futex_waiters[slot].tid         = tid;
    g_futex_waiters[slot].owner_pid   = owner_pid;
    g_futex_waiters[slot].uaddr       = uaddr;
    g_futex_waiters[slot].bitset      = 0xFFFFFFFFu;
    g_futex_waiters[slot].deadline_ms = 0;
    g_futex_waiters[slot].word_tid    = self_word;
    futex_unlock_irq(futex_flags);

    if (process_block_current() < 0) {
        futex_flags = futex_lock_irq();
        g_futex_waiters[slot].used = 0;
        futex_unlock_irq(futex_flags);
        return -3;
    }

     


    futex_flags = futex_lock_irq();
    g_futex_waiters[slot].used = 0;
    word = 0;
    if (copy_from_user_trusted(&word, ptr, sizeof(word)) != 0u) {
        futex_unlock_irq(futex_flags);
        return -14;
    }
    int owned = ((word & FUTEX_TID_MASK) == self_word);
    int died = (word & FUTEX_OWNER_DIED) != 0u;
    futex_unlock_irq(futex_flags);
    if (owned) {
        return died ? FUTEX_EOWNERDEAD : 0;
    }
    return FUTEX_EAGAIN_;
}

 

static uint64_t g_futex_pi_pending[FUTEX_WAIT_QUEUE_SIZE];

 
















int64_t syscall_futex_lock_pi_linux(uint64_t uaddr, int try_only,
                                    int *restart_out)
{
    *restart_out = 0;
    futex_ensure_init();

    int32_t *ptr = (int32_t *)(uintptr_t)uaddr;
    if (uaddr == 0u || (uaddr & 3u) != 0u ||
        !process_user_buffer_is_valid(ptr, sizeof(int32_t))) {
        return -14;
    }
    int32_t tid = process_get_current_tid();
    int32_t owner_pid = process_get_current_pid();
    if (tid < 0 || owner_pid < 0 || tid >= FUTEX_WAIT_QUEUE_SIZE) {
        return -3;
    }
    uint32_t self_word = (uint32_t)process_pid_as_seen_by_current(tid);
    int resuming = g_futex_pi_pending[tid] == uaddr;

    uint64_t futex_flags = futex_lock_irq();
    int slot = -1;
    for (int i = 0; i < FUTEX_WAIT_QUEUE_SIZE; ++i) {
        if (g_futex_waiters[i].used && g_futex_waiters[i].tid == tid &&
            g_futex_waiters[i].uaddr == uaddr) {
            slot = i;
            break;
        }
    }
    uint32_t word = 0;
    if (copy_from_user_trusted(&word, ptr, sizeof(word)) != 0u) {
        if (slot >= 0) g_futex_waiters[slot].used = 0;
        g_futex_pi_pending[tid] = 0u;
        futex_unlock_irq(futex_flags);
        return -14;
    }
    uint32_t cur_owner = word & FUTEX_TID_MASK;

    if (cur_owner == self_word && resuming) {
         
        if (slot >= 0) g_futex_waiters[slot].used = 0;
        g_futex_pi_pending[tid] = 0u;
        futex_unlock_irq(futex_flags);
        return 0;  
    }
    if (cur_owner == self_word) {
        futex_unlock_irq(futex_flags);
        return FUTEX_EDEADLK;
    }
    if (cur_owner == 0u) {
        if (slot >= 0) g_futex_waiters[slot].used = 0;
        uint32_t newword = self_word;
        if (futex_uaddr_has_waiter_locked(owner_pid, uaddr, -1)) {
            newword |= FUTEX_WAITERS;
        }
        int rc = (copy_to_user_trusted(ptr, &newword, sizeof(newword)) != 0u);
        g_futex_pi_pending[tid] = 0u;
        futex_unlock_irq(futex_flags);
        if (rc) return -14;
        return 0;  
    }
    if (try_only) {
        if (slot >= 0) g_futex_waiters[slot].used = 0;
        g_futex_pi_pending[tid] = 0u;
        futex_unlock_irq(futex_flags);
        return FUTEX_EAGAIN_;
    }

     
    if ((word & FUTEX_WAITERS) == 0u) {
        uint32_t newword = word | FUTEX_WAITERS;
        if (copy_to_user_trusted(ptr, &newword, sizeof(newword)) != 0u) {
            if (slot >= 0) g_futex_waiters[slot].used = 0;
            g_futex_pi_pending[tid] = 0u;
            futex_unlock_irq(futex_flags);
            return -14;
        }
    }
    if (slot < 0) {
        for (int i = 0; i < FUTEX_WAIT_QUEUE_SIZE; ++i) {
            if (!g_futex_waiters[i].used) { slot = i; break; }
        }
        if (slot < 0) {
            futex_gc_locked();
            for (int i = 0; i < FUTEX_WAIT_QUEUE_SIZE; ++i) {
                if (!g_futex_waiters[i].used) { slot = i; break; }
            }
        }
        if (slot < 0) {
             
            futex_unlock_irq(futex_flags);
            (void)process_sleep_current_ms(1u);
            g_futex_pi_pending[tid] = uaddr;
            *restart_out = 1;
            return 0;
        }
        g_futex_waiters[slot].used        = 1;
        g_futex_waiters[slot].tid         = tid;
        g_futex_waiters[slot].owner_pid   = owner_pid;
        g_futex_waiters[slot].uaddr       = uaddr;
        g_futex_waiters[slot].bitset      = 0xFFFFFFFFu;
        g_futex_waiters[slot].deadline_ms = 0;
        g_futex_waiters[slot].word_tid    = self_word;
    }
    g_futex_pi_pending[tid] = uaddr;
    futex_unlock_irq(futex_flags);

    if (process_block_current() < 0) {
        futex_flags = futex_lock_irq();
        if (g_futex_waiters[slot].used && g_futex_waiters[slot].tid == tid) {
            g_futex_waiters[slot].used = 0;
        }
        g_futex_pi_pending[tid] = 0u;
        futex_unlock_irq(futex_flags);
        return FUTEX_EINTR;
    }
    *restart_out = 1;
    return 0;
}

static int64_t syscall_futex_unlock_pi(uint64_t uaddr)
{
    uint64_t futex_flags = 0;
    futex_ensure_init();

    int32_t *ptr = (int32_t *)(uintptr_t)uaddr;
    if (uaddr == 0u || !process_user_buffer_is_valid(ptr, sizeof(int32_t))) {
        return -14;
    }
    int32_t tid = process_get_current_tid();
    int32_t owner_pid = process_get_current_pid();
    if (tid < 0 || owner_pid < 0) {
        return -3;
    }
     





    uint32_t self_word = (uint32_t)process_pid_as_seen_by_current(tid);

    futex_flags = futex_lock_irq();
    uint32_t word = 0;
    if (copy_from_user_trusted(&word, ptr, sizeof(word)) != 0u) {
        futex_unlock_irq(futex_flags);
        return -14;
    }
    if ((word & FUTEX_TID_MASK) != self_word) {
        futex_unlock_irq(futex_flags);
        return FUTEX_EPERM;
    }

    int next = -1;
    for (int i = 0; i < FUTEX_WAIT_QUEUE_SIZE; ++i) {
        if (g_futex_waiters[i].used &&
            g_futex_waiters[i].owner_pid == owner_pid &&
            g_futex_waiters[i].uaddr == uaddr) {
            next = i;
            break;
        }
    }

    uint32_t newword;
    int32_t wake_tid = -1;
    if (next < 0) {
        newword = 0u;
    } else {
        wake_tid = g_futex_waiters[next].tid;
        g_futex_waiters[next].used = 0;
        newword = g_futex_waiters[next].word_tid;
        if (futex_uaddr_has_waiter_locked(owner_pid, uaddr, next)) {
            newword |= FUTEX_WAITERS;
        }
    }
    if (copy_to_user_trusted(ptr, &newword, sizeof(newword)) != 0u) {
        futex_unlock_irq(futex_flags);
        return -14;
    }
    futex_unlock_irq(futex_flags);

    if (wake_tid >= 0) {
        (void)process_wake_pid(wake_tid);
    }
    return 0;
}

static int64_t syscall_futex_impl(uint64_t uaddr, uint64_t op, uint64_t val,
                                  uint64_t timeout_or_val2, uint64_t uaddr2,
                                  uint64_t val3);

int64_t syscall_futex(uint64_t uaddr, uint64_t op, uint64_t val,
                      uint64_t timeout_or_val2, uint64_t uaddr2,
                      uint64_t val3)
{
    return syscall_futex_impl(uaddr, op, val, timeout_or_val2, uaddr2, val3);
}

static int64_t syscall_futex_impl(uint64_t uaddr, uint64_t op, uint64_t val,
                                  uint64_t timeout_or_val2, uint64_t uaddr2,
                                  uint64_t val3)
{
    int cmd = (int)(op & FUTEX_CMD_MASK);
    int shared = (op & 128u  ) == 0u;

    switch (cmd) {
        case FUTEX_WAIT:
            futex_ensure_init();
            return futex_wait_common(uaddr, (int32_t)val, timeout_or_val2,
                                     0xFFFFFFFFu, NULL, shared);
        case FUTEX_WAKE:
            return futex_wake_key(uaddr, (int32_t)val, 0xFFFFFFFFu, shared);
        case FUTEX_WAIT_BITSET:
            futex_ensure_init();
            return futex_wait_common(uaddr, (int32_t)val, timeout_or_val2,
                                     (uint32_t)val3, NULL, shared);
        case FUTEX_WAKE_BITSET:
            return futex_wake_key(uaddr, (int32_t)val, (uint32_t)val3, shared);
        case FUTEX_REQUEUE:
            return syscall_futex_requeue(uaddr, (int32_t)val,
                                         (int32_t)timeout_or_val2, uaddr2,
                                         NULL, shared);
        case FUTEX_CMP_REQUEUE: {
            int32_t expected = (int32_t)val3;
            return syscall_futex_requeue(uaddr, (int32_t)val,
                                         (int32_t)timeout_or_val2, uaddr2,
                                         &expected, shared);
        }
        case FUTEX_WAKE_OP:
            return syscall_futex_wake_op(uaddr, (int32_t)val,
                                         (int32_t)timeout_or_val2, uaddr2,
                                         (uint32_t)val3, shared);
        case FUTEX_LOCK_PI:
        case FUTEX_LOCK_PI2:
            return syscall_futex_lock_pi(uaddr, 0);
        case FUTEX_TRYLOCK_PI:
            return syscall_futex_lock_pi(uaddr, 1);
        case FUTEX_UNLOCK_PI:
            return syscall_futex_unlock_pi(uaddr);
        default:
            return -38;
    }
}
