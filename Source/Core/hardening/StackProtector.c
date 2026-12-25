#include "StackProtector.h"
#include "Debug/panic/Panic.h"

 




















uintptr_t __stack_chk_guard = 0x595E9FBD94FDA766ULL;

void __attribute__((noreturn)) __stack_chk_fail(void)
{
    kernel_panic("stack_protector", "stack smashing detected");
     



    for (;;) { }
}

static inline uint64_t stack_protector_read_cycles(void)
{
#if defined(PLATFORM_X86_64)
    uint32_t lo = 0, hi = 0;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
#elif defined(PLATFORM_ARM64)
    uint64_t cntvct = 0;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(cntvct));
    return cntvct;
#else
    return 0;
#endif
}

void stack_protector_reseed(uint64_t extra_entropy)
{
    uintptr_t mixed = (uintptr_t)stack_protector_read_cycles() ^
                       (uintptr_t)extra_entropy ^
                       (uintptr_t)&__stack_chk_guard;
    __stack_chk_guard ^= mixed;

     


    if (__stack_chk_guard == 0 || __stack_chk_guard == 0x595E9FBD94FDA766ULL) {
        __stack_chk_guard = mixed | 0x1u;
    }
}
