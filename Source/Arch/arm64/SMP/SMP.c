#include "SMP_Main.h"
#include "PSCI.h"

#include "Kernel/config.h"
#include "CPU/CPU.h"
#include "CPU/Exception.h"
#include "CPU/IDT_Main.h"
#include "Interrupt/GIC.h"
#include "MMU/Paging_Main.h"
#include "MemoryManagement/KernelImage.h"
#include "MemoryManagement/Memory_Main.h"
#include "Platform/ACPI/ACPI.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessScheduler.h"
#include "Core/Syscall/Syscall_Main.h"
#include "Core/Timer/Timer.h"
#include "Debug/Serial/Serial.h"
#include "Interfaces/hal_cpu.h"

#include <stdbool.h>
#include <stdint.h>

#define ARM64_SGI_RESCHED 1u

#define AP_KERNEL_STACK_SIZE (64u * 1024u)
#define SMP_MAX_TRACKED      64u

typedef struct {
    uint64_t stack_top;
    uint64_t ttbr;
    uint64_t tcr;
    uint64_t mair;
    uint64_t sctlr;
    uint64_t entry;
    uint64_t cpacr;
    uint64_t cpu_index;
    uint64_t ttbr1;
} __attribute__((aligned(64))) arm64_ap_boot_t;

extern void arm64_secondary_entry(void);
extern void generic_timer_ap_init(void);
extern uint64_t arm64_boot_identity_l0[];
extern char _kernel_start[];
extern char _kernel_end[];

static volatile uint32_t g_cpu_count = 1;
static volatile uint32_t g_cpu_possible = 1;
static volatile int32_t g_current_pid[SMP_MAX_TRACKED];
static volatile uint64_t g_cpu_mpidr[SMP_MAX_TRACKED];
static uint32_t g_cpu_iface[SMP_MAX_TRACKED];
static arm64_ap_boot_t g_ap_boot[OS_CONFIG_SMP_MAX_CPUS];

static inline uint64_t read_mpidr(void)
{
    uint64_t mpidr;
    __asm__ volatile("mrs %0, MPIDR_EL1" : "=r"(mpidr));
    return mpidr;
}

static inline uint64_t mpidr_affinity(uint64_t mpidr)
{
    return mpidr & 0xFF00FFFFFFULL;
}

static void dcache_clean_poc(const void *start, const void *end)
{
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uintptr_t line = (uintptr_t)4u << ((ctr >> 16) & 0xFu);
    for (uintptr_t p = (uintptr_t)start & ~(line - 1u); p < (uintptr_t)end; p += line) {
        __asm__ volatile("dc cvac, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

static void smp_delay_spin(uint32_t iterations)
{
    for (volatile uint32_t i = 0; i < iterations; ++i) {
        hal_cpu_pause();
    }
}

static void arm64_resched_sgi_handler(void)
{

    process_scheduler_request_reschedule();
}

__attribute__((noreturn)) void arm64_ap_entry_c(arm64_ap_boot_t *boot);
__attribute__((noreturn)) void arm64_ap_entry_c(arm64_ap_boot_t *boot)
{
    (void)boot;

    arm64_cpu_early_init();
    /* Off the boot identity map, which is writable and executable. */
    paging_switch_cr3(paging_get_kernel_cr3());
    syscall_init_per_cpu();
    (void)arm64_gic_init_secondary();

    __atomic_fetch_add(&g_cpu_count, 1u, __ATOMIC_SEQ_CST);

    generic_timer_ap_init();
    hal_cpu_enable_interrupts();

    for (;;) {
        if (process_run_next_on_current_cpu() != 0) {
            continue;
        }
        uint64_t idle_start_ns = timer_monotonic_ns();
        process_scheduler_idle_wait();
        process_scheduler_add_idle_ns(timer_monotonic_ns() - idle_start_ns);
    }
}

/* The map the CPUs start on is writable and executable. */
static void drop_boot_identity_map(void)
{
    arm64_boot_identity_l0[0] = 0;
    arm64_boot_identity_l0[1] = 0;
    __asm__ volatile("dsb ish; tlbi vmalle1is; dsb ish; isb" ::: "memory");
}

void smp_init(void)
{
    for (uint32_t i = 0; i < SMP_MAX_TRACKED; ++i) {
        g_current_pid[i] = -1;
        g_cpu_mpidr[i] = 0;
        g_cpu_iface[i] = 0;
    }

    uint64_t self = mpidr_affinity(read_mpidr());
    g_cpu_count = 1;
    g_cpu_possible = 1;
    g_cpu_mpidr[0] = self;

    const acpi_info_t *info = acpi_get_info();
    if (info != NULL) {
        arm64_psci_set_conduit_hvc(info->psci_use_hvc != 0u ||
                                   info->psci_compliant == 0u);
    }

    uint32_t possible = 1;
    if (info != NULL) {
        for (uint32_t i = 0; i < info->cpu_count && i < ACPI_MAX_CPUS; ++i) {
            uint64_t aff = mpidr_affinity(info->cpu_mpidr[i]);
            if (aff == self) {
                g_cpu_iface[0] = info->cpu_apic_ids[i];
                continue;
            }
            if (possible >= (uint32_t)OS_CONFIG_SMP_MAX_CPUS) {
                break;
            }
            g_cpu_mpidr[possible] = aff;
            g_cpu_iface[possible] = info->cpu_apic_ids[i];
            ++possible;
        }
    }
    if (!OS_CONFIG_SMP_ENABLED) {
        possible = 1;
    }
    __atomic_store_n(&g_cpu_possible, possible, __ATOMIC_SEQ_CST);

    register_interrupt_handler((int)ARM64_SGI_RESCHED, arm64_resched_sgi_handler);

    if (possible <= 1u) {
        drop_boot_identity_map();
        return;
    }

    uint64_t ttbr, ttbr1, tcr, mair, sctlr;
    paging_get_secondary_config(&ttbr, &ttbr1, &tcr, &mair, &sctlr);
    uint64_t cpacr;
    __asm__ volatile("mrs %0, cpacr_el1" : "=r"(cpacr));

    dcache_clean_poc(_kernel_start, _kernel_end);

    uint32_t started = 0, refused = 0;
    for (uint32_t cpu = 1; cpu < possible; ++cpu) {
        arm64_ap_boot_t *boot = &g_ap_boot[cpu];
        void *stack = alloc_contiguous_pages(AP_KERNEL_STACK_SIZE / PAGE_SIZE, 1);
        if (stack == NULL) {
            serial_write_string("[SMP] no memory for a CPU's stack\n");
            break;
        }
        boot->stack_top = (uint64_t)(uintptr_t)stack + AP_KERNEL_STACK_SIZE;
        boot->ttbr = ttbr;
        boot->ttbr1 = ttbr1;
        boot->tcr = tcr;
        boot->mair = mair;
        boot->sctlr = sctlr;
        boot->entry = (uint64_t)(uintptr_t)arm64_ap_entry_c;
        boot->cpacr = cpacr;
        boot->cpu_index = cpu;
        dcache_clean_poc(boot, boot + 1);

        uint32_t expected = __atomic_load_n(&g_cpu_count, __ATOMIC_ACQUIRE) + 1u;
        int64_t rc = arm64_psci_cpu_on(g_cpu_mpidr[cpu],
                                       kernel_image_to_phys(
                                           (const void *)(uintptr_t)arm64_secondary_entry),
                                       kernel_image_to_phys(boot));
        if (rc != PSCI_SUCCESS) {
            serial_write_string("[SMP] PSCI CPU_ON failed for cpu ");
            serial_write_uint32(cpu);
            serial_write_string("\n");
            free_contiguous_pages(stack, AP_KERNEL_STACK_SIZE / PAGE_SIZE);
            ++refused;
            continue;
        }
        for (uint32_t spin = 0; spin < 2000u; ++spin) {
            if (__atomic_load_n(&g_cpu_count, __ATOMIC_ACQUIRE) >= expected) {
                break;
            }
            smp_delay_spin(10000u);
        }
        if (__atomic_load_n(&g_cpu_count, __ATOMIC_ACQUIRE) >= expected) {
            ++started;
        }
    }

    serial_write_string("[SMP] arm64: ");
    serial_write_uint32(__atomic_load_n(&g_cpu_count, __ATOMIC_ACQUIRE));
    serial_write_string(" CPU(s) online of ");
    serial_write_uint32(possible);
    serial_write_string("\n");
    if (started + refused + 1u == possible) {
        /* A CPU that is merely late would still need it. */
        drop_boot_identity_map();
    }
}

uint32_t smp_get_cpu_count(void)
{
    return g_cpu_count;
}

uint32_t smp_get_possible_cpu_count(void)
{
    return g_cpu_possible;
}

uint32_t smp_get_current_cpu_id(void)
{
    uint64_t current = mpidr_affinity(read_mpidr());
    uint32_t limit = g_cpu_possible;
    if (limit > SMP_MAX_TRACKED) {
        limit = SMP_MAX_TRACKED;
    }

    for (uint32_t i = 0; i < limit; ++i) {
        if (g_cpu_mpidr[i] == current) {
            return i;
        }
    }

    return 0;
}

void smp_send_resched_ipi(uint32_t cpu)
{
    if (cpu >= g_cpu_possible || cpu >= SMP_MAX_TRACKED) {
        return;
    }
    arm64_gic_send_sgi(g_cpu_mpidr[cpu], g_cpu_iface[cpu], ARM64_SGI_RESCHED);
}

void smp_tlb_shootdown(uint64_t vaddr, uint64_t pages)
{
    if (pages == 0u) {
        __asm__ volatile("dsb ishst; tlbi vmalle1is; dsb ish; isb" ::: "memory");
        return;
    }

    uint64_t page = vaddr >> 12;
    __asm__ volatile("dsb ishst" ::: "memory");
    for (uint64_t i = 0; i < pages; ++i) {
        uint64_t operand = page + i;
        __asm__ volatile("tlbi vaae1is, %0" :: "r"(operand) : "memory");
    }
    __asm__ volatile("dsb ish; isb" ::: "memory");
}

void smp_tlb_shootdown_handler(void)
{
    __asm__ volatile("dsb ishst; tlbi vmalle1is; dsb ish; isb" ::: "memory");
}

int32_t smp_get_current_pid(void)
{
    uint32_t cpu = smp_get_current_cpu_id();
    if (cpu >= SMP_MAX_TRACKED) return -1;
    return g_current_pid[cpu];
}

void smp_set_current_pid(int32_t pid)
{
    uint32_t cpu = smp_get_current_cpu_id();
    if (cpu < SMP_MAX_TRACKED) g_current_pid[cpu] = pid;
}

void smp_tlb_shootdown_cr3(uint64_t cr3, uint64_t vaddr, uint64_t pages)
{
    (void)cr3;
    smp_tlb_shootdown(vaddr, pages);
}

void smp_note_cr3(uint64_t cr3)
{
    (void)cr3;
}

void smp_tlb_poll(void)
{
}
