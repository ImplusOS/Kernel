#include "Interfaces/HAL_CPU.h"
#include "CPU/EntryData.h"
#include <stdint.h>

#define HAL_STR2(x) #x
#define HAL_STR(x)  HAL_STR2(x)

/* With PCIDs, invlpg and CR3 loads in the kernel leave the translations of the
   user half alone. Mark them so the next return to user mode drops them. GS has
   to point at the per-CPU state first. */
static uint8_t g_user_tlb_tracked;

void hal_cpu_user_tlb_tracking_start(void)
{
    g_user_tlb_tracked = g_kpti_noflush != 0u;
}

static inline void user_tlb_note_flush(void)
{
    if (g_user_tlb_tracked) {
        __asm__ volatile("movq $1, %%gs:" HAL_STR(HAL_PERCPU_USER_FLUSH) ::: "memory");
    }
}

uint16_t hal_arch_get_elf_machine(void) { return 62u; }
uint64_t hal_arch_get_mmio_mapping_granule(void) { return 2ULL * 1024ULL * 1024ULL; }
void hal_arch_sync_instruction_cache(uintptr_t start, uintptr_t end)
{
    (void)start;
    (void)end;
    __asm__ volatile("mfence" ::: "memory");
}
uint64_t hal_cpu_read_cycles(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

void hal_cpu_halt(void)
{
    __asm__ volatile("hlt");
}

void hal_cpu_pause(void)
{
    __asm__ volatile("pause");
}

void hal_cpu_enable_interrupts(void)
{
    __asm__ volatile("sti" ::: "memory");
}

void hal_cpu_disable_interrupts(void)
{
    __asm__ volatile("cli" ::: "memory");
}

uint64_t hal_cpu_save_interrupts(void)
{
    uint64_t flags;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
    return flags;
}

void hal_cpu_restore_interrupts(uint64_t state)
{
    if (state & (1ull << 9)) {
        __asm__ volatile("sti" ::: "memory");
    }
}

void hal_mmu_invalidate_tlb(uintptr_t addr)
{
    __asm__ volatile("invlpg (%0)" :: "r"(addr) : "memory");
    user_tlb_note_flush();
}

uint64_t hal_cpu_read_cr(int reg)
{
    uint64_t val = 0;
    switch (reg) {
        case 0: __asm__ volatile("mov %%cr0, %0" : "=r"(val)); break;
        case 2: __asm__ volatile("mov %%cr2, %0" : "=r"(val)); break;
        case 3: __asm__ volatile("mov %%cr3, %0" : "=r"(val)); break;
        case 4: __asm__ volatile("mov %%cr4, %0" : "=r"(val)); break;
        default: break;
    }
    return val;
}

void hal_cpu_write_cr(int reg, uint64_t value)
{
    switch (reg) {
        case 0: __asm__ volatile("mov %0, %%cr0" :: "r"(value) : "memory"); break;
        case 3:
            __asm__ volatile("mov %0, %%cr3" :: "r"(value) : "memory");
            user_tlb_note_flush();
            break;
        case 4: __asm__ volatile("mov %0, %%cr4" :: "r"(value) : "memory"); break;
        default: break;
    }
}

void hal_cpu_memory_barrier(void)
{
    __asm__ volatile("mfence" ::: "memory");
}

void hal_io_delay(void)
{
    __asm__ volatile("outb %%al, $0x80" :: "a"((uint8_t)0));
}

void hal_cpu_get_gdt_ptr(void *ptr)
{
    __asm__ volatile("sgdt %0" : "=m"(*(uint8_t *)ptr));
}

void hal_cpu_invalidate_caches(void)
{
    __asm__ volatile("wbinvd" ::: "memory");
}

uint64_t hal_cpu_read_msr(uint32_t msr)
{
    uint32_t low, high;
    __asm__ volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(msr));
    return ((uint64_t)high << 32) | low;
}

void hal_cpu_write_msr(uint32_t msr, uint64_t value)
{
    uint32_t low = (uint32_t)value;
    uint32_t high = (uint32_t)(value >> 32);
    __asm__ volatile("wrmsr" :: "c"(msr), "a"(low), "d"(high) : "memory");
}

void hal_cpu_get_id(uint32_t leaf, uint32_t subleaf, uint32_t *eax, uint32_t *ebx, uint32_t *ecx, uint32_t *edx)
{
    uint32_t a, b, c, d;
    __asm__ volatile("cpuid"
                     : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                     : "a"(leaf), "c"(subleaf));
    if (eax) *eax = a;
    if (ebx) *ebx = b;
    if (ecx) *ecx = c;
    if (edx) *edx = d;
}

bool hal_cpu_random_u64(uint64_t *value_out)
{
    if (value_out == NULL) {
        return false;
    }

    uint32_t max_leaf = 0u;
    uint32_t ecx = 0u;
    hal_cpu_get_id(0u, 0u, &max_leaf, NULL, NULL, NULL);
    if (max_leaf < 1u) {
        return false;
    }
    hal_cpu_get_id(1u, 0u, NULL, NULL, &ecx, NULL);
    if ((ecx & (1u << 30u)) == 0u) {
        return false;
    }

    for (uint32_t attempt = 0u; attempt < 10u; ++attempt) {
        uint64_t value = 0u;
        unsigned char ready = 0u;
        __asm__ volatile("rdrand %0; setc %1"
                         : "=&r"(value), "=qm"(ready)
                         :
                         : "cc");
        if (ready != 0u) {
            *value_out = value;
            return true;
        }
    }
    return false;
}

void hal_arch_switch_stack(uintptr_t sp)
{
    __asm__ volatile("mov %0, %%rsp" :: "r"(sp) : "memory");
}

__attribute__((noreturn))
void hal_arch_switch_stack_and_jump(uintptr_t sp,
                                    void (*entry)(BOOT_INFO *),
                                    BOOT_INFO *boot_info)
{
    __asm__ volatile(
        "mov %[stack], %%rsp\n\t"
        "andq $-16, %%rsp\n\t"
        "subq $8, %%rsp\n\t"
        "movq $0, (%%rsp)\n\t"
        "xorq %%rbp, %%rbp\n\t"
        "mov %[boot], %%rdi\n\t"
        "jmp *%[entry]\n\t"
        :
        : [stack] "r"(sp),
          [entry] "r"(entry),
          [boot] "r"(boot_info)
        : "rdi", "memory"
    );
    __builtin_unreachable();
}

uint64_t hal_cpu_get_current_el(void)
{
    return 0;
}

void hal_cpu_set_vbar(void *vbar)
{
    (void)vbar;
}

uint64_t hal_cpu_read_fs_base(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(0xC0000100U));
    return ((uint64_t)hi << 32) | lo;
}

void hal_cpu_write_fs_base(uint64_t val)
{
    uint32_t lo = (uint32_t)(val & 0xFFFFFFFFU);
    uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" :: "c"(0xC0000100U), "a"(lo), "d"(hi) : "memory");
}

uint64_t hal_cpu_read_gs_base(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(0xC0000101U));
    return ((uint64_t)hi << 32) | lo;
}

void hal_cpu_write_gs_base(uint64_t val)
{
    uint32_t lo = (uint32_t)(val & 0xFFFFFFFFU);
    uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" :: "c"(0xC0000101U), "a"(lo), "d"(hi) : "memory");
}

void hal_cpu_save_fpu(uint8_t *state)
{
    __asm__ volatile("fxsave64 %0" : "=m"(*(uint8_t (*)[512])state) :: "memory");
}

void hal_cpu_restore_fpu(uint8_t *state)
{
    __asm__ volatile("fxrstor64 %0" :: "m"(*(uint8_t (*)[512])state) : "memory");
}
