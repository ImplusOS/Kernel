#include "StackProtector.h"
#include "Debug/panic/Panic.h"
#include "interfaces/hal_cpu.h"

uintptr_t __stack_chk_guard = 0x595E9FBD94FDA766ULL;

void __attribute__((noreturn)) __stack_chk_fail(void)
{
    kernel_panic("stack_protector", "stack smashing detected");

    for (;;) { }
}

static inline uint64_t stack_protector_read_cycles(void)
{
    return hal_cpu_read_cycles();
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
