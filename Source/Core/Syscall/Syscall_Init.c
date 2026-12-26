#include "Syscall.h"
#include "CPU/GDT.h"
#include "CPU/EntryData.h"
#include "Kernel/Config.h"
#include "SMP/SMP.h"
#include "Compat/CompatRegistry.h"
#include "Compat/Linux/Syscall_LinuxCompat.h"
#include "Interfaces/HAL_CPU.h"
#include <stdint.h>

#define SYSCALL_MAX_CPUS OS_CONFIG_SMP_MAX_CPUS

#define IA32_EFER           0xC0000080
#define IA32_STAR           0xC0000081
#define IA32_LSTAR          0xC0000082
#define IA32_CSTAR          0xC0000083
#define IA32_FMASK          0xC0000084
#define IA32_GS_BASE        0xC0000101
#define IA32_KERNEL_GS_BASE 0xC0000102
#define EFER_SCE            (1ULL << 0)
#define RFLAGS_TF           (1ULL << 8)
#define RFLAGS_IF           (1ULL << 9)
#define RFLAGS_DF           (1ULL << 10)
#define RFLAGS_IOPL         (3ULL << 12)
#define RFLAGS_NT           (1ULL << 14)
#define RFLAGS_AC           (1ULL << 18)

#define CR0_MP              (1ULL << 1)
#define CR0_EM              (1ULL << 2)
#define CR0_TS              (1ULL << 3)
#define CR0_NE              (1ULL << 5)
#define CR4_OSFXSR          (1ULL << 9)
#define CR4_OSXMMEXCPT      (1ULL << 10)

static void syscall_init_fpu_for_cpu(void)
{
#if defined(__aarch64__)
    uint64_t cpacr = (3ULL << 20) | (3ULL << 22);
    __asm__ volatile("msr CPACR_EL1, %0; isb" :: "r"(cpacr) : "memory");
#else
    uint64_t cr0 = 0;
    uint64_t cr4 = 0;
    uint32_t mxcsr = 0x1F80U;

    cr0 = hal_cpu_read_cr(0);
    cr0 &= ~(CR0_EM | CR0_TS);
    cr0 |= (CR0_MP | CR0_NE);
    hal_cpu_write_cr(0, cr0);

    cr4 = hal_cpu_read_cr(4);
    cr4 |= (CR4_OSFXSR | CR4_OSXMMEXCPT);
    hal_cpu_write_cr(4, cr4);

    __asm__ volatile("fninit");
    __asm__ volatile("ldmxcsr %0" :: "m"(mxcsr));
#endif
}

typedef struct {
    uint64_t user_rsp;
    uint64_t kernel_rsp;

    uint64_t full_restore;
    uint64_t full_rcx;
    uint64_t full_r11;
    uint64_t cpu_index_plus1;

    uint64_t user_cs;
    uint64_t user_ss;

    uint64_t int80_entry;
#if defined(__aarch64__)
    uint64_t entry_ttbr0;
#else
    uint64_t user_flush;
    uint64_t entry_rsp;
    uint64_t scratch;
#endif
} syscall_cpu_state_t;

_Static_assert(__builtin_offsetof(syscall_cpu_state_t, user_cs) == 48,
               "Syscall_Entry.asm PERCPU_USER_CS");
_Static_assert(__builtin_offsetof(syscall_cpu_state_t, user_ss) == 56,
               "Syscall_Entry.asm PERCPU_USER_SS");
_Static_assert(__builtin_offsetof(syscall_cpu_state_t, int80_entry) == 64,
               "Syscall_Entry.asm PERCPU_INT80");

#if defined(__aarch64__)
_Static_assert(__builtin_offsetof(syscall_cpu_state_t, entry_ttbr0) ==
               ARM64_PERCPU_TTBR0, "ExceptionVectors.S ARM64_PERCPU_TTBR0");
#else
_Static_assert(__builtin_offsetof(syscall_cpu_state_t, user_flush) ==
               HAL_PERCPU_USER_FLUSH, "Entry.inc PERCPU_USER_FLUSH");
_Static_assert(__builtin_offsetof(syscall_cpu_state_t, entry_rsp) == 80,
               "Entry.inc PERCPU_ENTRY_RSP");
_Static_assert(__builtin_offsetof(syscall_cpu_state_t, scratch) == 88,
               "Entry.inc PERCPU_SCRATCH");
#endif

static ENTRY_DATA syscall_cpu_state_t g_syscall_cpu_state[SYSCALL_MAX_CPUS];

#if defined(__aarch64__)
void syscall_note_address_space(uint32_t cpu_id, uint64_t ttbr0)
{
    if (cpu_id < SYSCALL_MAX_CPUS) {
        g_syscall_cpu_state[cpu_id].entry_ttbr0 = ttbr0;
    }
}
#endif

static inline uint32_t syscall_current_cpu_id(void)
{
    return smp_get_current_cpu_id();
}

static inline syscall_cpu_state_t *syscall_cpu_state_current(void)
{
    uint32_t cpu_id = syscall_current_cpu_id();
    if (cpu_id >= SYSCALL_MAX_CPUS) {
        cpu_id = 0;
    }
    return &g_syscall_cpu_state[cpu_id];
}

static void syscall_init_cpu(uint32_t cpu_id)
{
    if (cpu_id >= SYSCALL_MAX_CPUS) {
        cpu_id = 0;
    }

    g_syscall_cpu_state[cpu_id].user_rsp = 0;
    g_syscall_cpu_state[cpu_id].kernel_rsp = 0;
    g_syscall_cpu_state[cpu_id].full_restore = 0;
    g_syscall_cpu_state[cpu_id].cpu_index_plus1 = (uint64_t)cpu_id + 1u;
    g_syscall_cpu_state[cpu_id].user_cs = (uint64_t)GDT_USER_CODE | 3u;
    g_syscall_cpu_state[cpu_id].user_ss = (uint64_t)GDT_USER_DATA | 3u;
    g_syscall_cpu_state[cpu_id].int80_entry = 0;
#if !defined(__aarch64__)
    g_syscall_cpu_state[cpu_id].user_flush = 1;
    g_syscall_cpu_state[cpu_id].entry_rsp = gdt_entry_stack_top(cpu_id);
#endif
    syscall_init_fpu_for_cpu();
}

extern void syscall_entry(void);

uint64_t syscall_get_user_rsp(void)
{
    return syscall_cpu_state_current()->user_rsp;
}

void syscall_set_user_rsp(uint64_t user_rsp)
{
    syscall_cpu_state_current()->user_rsp = user_rsp;
}

uint64_t syscall_get_kernel_rsp(void)
{
    return syscall_cpu_state_current()->kernel_rsp;
}

void syscall_set_kernel_rsp(uint64_t kernel_rsp)
{
    syscall_cpu_state_current()->kernel_rsp = kernel_rsp & ~0xFULL;
}

void syscall_percpu_bind(uint32_t cpu_id)
{
    if (cpu_id >= SYSCALL_MAX_CPUS) {
        return;
    }
    g_syscall_cpu_state[cpu_id].cpu_index_plus1 = (uint64_t)cpu_id + 1u;
#if !defined(__aarch64__)
    hal_cpu_write_msr(IA32_GS_BASE, (uint64_t)&g_syscall_cpu_state[cpu_id]);
#endif
}

void syscall_set_full_restore(int enabled, uint64_t rcx, uint64_t r11)
{
    syscall_cpu_state_t *st = syscall_cpu_state_current();
    st->full_rcx = rcx;
    st->full_r11 = r11;
    st->full_restore = enabled ? 1u : 0u;
}

int syscall_get_full_restore(uint64_t *rcx, uint64_t *r11)
{
    const syscall_cpu_state_t *st = syscall_cpu_state_current();
    *rcx = st->full_rcx;
    *r11 = st->full_r11;
    return st->full_restore != 0u;
}

void syscall_set_user_segments(int compat32)
{
    syscall_cpu_state_t *st = syscall_cpu_state_current();
    st->user_cs = (uint64_t)(compat32 ? GDT_USER_COMPAT_CODE : GDT_USER_CODE) | 3u;
    st->user_ss = (uint64_t)GDT_USER_DATA | 3u;
}

int syscall_consume_int80_entry(void)
{
    syscall_cpu_state_t *st = syscall_cpu_state_current();
    int was = st->int80_entry != 0u;
    st->int80_entry = 0;
    return was;
}

void syscall_init_per_cpu(void) {
    uint32_t cpu_id = syscall_current_cpu_id();
    if (cpu_id >= SYSCALL_MAX_CPUS) {
        cpu_id = 0;
    }
    syscall_init_cpu(cpu_id);

#if defined(__aarch64__)
    __asm__ volatile("msr TPIDR_EL1, %0" :: "r"(&g_syscall_cpu_state[cpu_id]) : "memory");
#else
    uint64_t efer = hal_cpu_read_msr(IA32_EFER);
    efer |= EFER_SCE;
    hal_cpu_write_msr(IA32_EFER, efer);

    hal_cpu_write_msr(IA32_LSTAR, (uint64_t)syscall_entry);

    hal_cpu_write_msr(IA32_CSTAR, (uint64_t)syscall_entry);
    uint64_t star =
        ((uint64_t)GDT_KERNEL_CODE << 32) |
        ((uint64_t)GDT_USER_COMPAT_CODE << 48);
    hal_cpu_write_msr(IA32_STAR, star);

    hal_cpu_write_msr(IA32_GS_BASE, (uint64_t)&g_syscall_cpu_state[cpu_id]);
    hal_cpu_write_msr(IA32_KERNEL_GS_BASE, 0);
    hal_cpu_write_msr(IA32_FMASK, RFLAGS_TF | RFLAGS_IF | RFLAGS_DF |
                      RFLAGS_IOPL | RFLAGS_NT | RFLAGS_AC);
#endif
}

void syscall_init(void) {
    syscall_init_per_cpu();
#if !defined(__aarch64__)
    hal_cpu_user_tlb_tracking_start();
#endif

    compat_registry_init();
    linux_compat_layer_register();
}
