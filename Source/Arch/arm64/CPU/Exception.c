#include "Core/Process/ProcessTrace.h"
#include "Core/Memory/Swap.h"
#include "Exception.h"
#include "CPU.h"
#include "EntryData.h"
#include "IDT.h"
#include "Arch/arm64/Interrupt/GIC.h"
#include "Arch/arm64/MMU/Paging.h"
#include "Core/Memory/FileMap.h"
#include "Core/Perf/PerfEvents.h"
#include "Core/Memory/Vma.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessScheduler.h"
#include "Core/Syscall/Syscall.h"
#include "Debug/Panic/Panic.h"
#include "Core/Usercopy/Usercopy.h"
#include "Debug/Serial/Serial.h"
#include "Drivers/Module/InterruptManager.h"
#include "Interfaces/HAL_CPU.h"
#include "Kernel/Config.h"
#include "SMP/SMP.h"

static volatile int g_fault_print_owner = -1;

static int fault_print_enter(uint32_t cpu)
{
    for (uint32_t i = 0; i < 50000000u; ++i) {
        int expected = -1;
        if (__atomic_compare_exchange_n(&g_fault_print_owner, &expected, (int)cpu, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return 1;
        }
        if (expected == (int)cpu) {
            return 0;
        }
        __asm__ volatile("yield");
    }
    return 0;
}

static void fault_print_leave(int taken)
{
    if (taken) {
        __atomic_store_n(&g_fault_print_owner, -1, __ATOMIC_RELEASE);
    }
}

int process_signal_deliver_trap_now_arm64(arm64_exception_frame_t *f,
                                          int32_t signum, int32_t si_code,
                                          uint64_t si_addr);

#define ESR_EC_SHIFT 26
#define ESR_EC_MASK  0x3FU

#define ESR_EC_UNKNOWN      0x00U
#define ESR_EC_FP_ACCESS    0x07U
#define ESR_EC_ILLEGAL      0x0EU
#define ESR_EC_SVC64        0x15U
#define ESR_EC_SYSREG       0x18U
#define ESR_EC_IABT_LOWER   0x20U
#define ESR_EC_IABT_CUR     0x21U
#define ESR_EC_PC_ALIGN     0x22U
#define ESR_EC_DABT_LOWER   0x24U
#define ESR_EC_DABT_CUR     0x25U
#define ESR_EC_SP_ALIGN     0x26U
#define ESR_EC_FP_EXC64     0x2CU
#define ESR_EC_SERROR       0x2FU
#define ESR_EC_STEP      0x32u
#define ESR_EC_BRK64        0x3CU

#define ESR_ISS_WNR         (1ULL << 6)
#define ESR_ISS_FSC_MASK    0x3FULL

#define VEC_GROUP(type)     ((type) >> 2)
#define VEC_KIND(type)      ((type) & 3u)
#define VEC_KIND_SYNC       0u
#define VEC_KIND_IRQ        1u
#define VEC_GROUP_LOWER64   2u

#define PF_ERR_PRESENT      (1ULL << 0)
#define PF_ERR_WRITE        (1ULL << 1)
#define PF_ERR_USER         (1ULL << 2)
#define PF_ERR_INSTR        (1ULL << 4)

static interrupt_handler_t g_interrupt_handlers[1024];

extern void process_preempt_from_user_irq_arm64(arm64_exception_frame_t *frame);
extern const char *process_get_current_name_str(void);
extern void process_record_page_fault(int32_t pid, uint64_t fault_addr,
                                      uint64_t rip, uint32_t error_code,
                                      int is_guard);

void arm64_exception_init(void)
{
    arm64_set_exception_vector(g_kpti_on != 0u
                                   ? (void *)arm64_exception_vector_table_kpti
                                   : (void *)arm64_exception_vector_table);
}

static void handle_irq(arm64_exception_frame_t *frame)
{
    (void)frame;
    uint32_t iar = arm64_gic_read_iar();
    uint32_t irq = iar & 0x3FFu;

    if (irq < 1020) {
        interrupt_manager_dispatch(irq);
        if (g_interrupt_handlers[irq]) {
            g_interrupt_handlers[irq]();
        }
    }

    arm64_gic_eoi(iar);
}

static const char *exception_class_name(uint32_t ec)
{
    switch (ec) {
    case ESR_EC_UNKNOWN:    return "undefined instruction";
    case ESR_EC_FP_ACCESS:  return "FP/SIMD access trap";
    case ESR_EC_ILLEGAL:    return "illegal execution state";
    case ESR_EC_SVC64:      return "svc";
    case ESR_EC_SYSREG:     return "system register access";
    case ESR_EC_IABT_LOWER:
    case ESR_EC_IABT_CUR:   return "instruction abort";
    case ESR_EC_PC_ALIGN:   return "PC alignment fault";
    case ESR_EC_DABT_LOWER:
    case ESR_EC_DABT_CUR:   return "data abort";
    case ESR_EC_SP_ALIGN:   return "SP alignment fault";
    case ESR_EC_FP_EXC64:   return "floating-point exception";
    case ESR_EC_SERROR:     return "SError";
    case ESR_EC_BRK64:      return "brk";
    default:                return "exception";
    }
}

static void dump_frame(const arm64_exception_frame_t *frame, uint64_t type)
{
    serial_write_string("[OS] [EXC] type=");
    serial_write_uint64(type);
    serial_write_string(" ESR=");
    serial_write_uint64(frame->esr_el1);
    serial_write_string(" FAR=");
    serial_write_uint64(frame->far_el1);
    serial_write_string(" ELR=");
    serial_write_uint64(frame->elr_el1);
    serial_write_string(" SPSR=");
    serial_write_uint64(frame->spsr_el1);
    serial_write_string(" SP_EL0=");
    serial_write_uint64(frame->sp_el0);
    serial_write_string("\n[OS] [EXC] regs:");
    for (uint32_t i = 0; i < 31u; ++i) {
        char name[5] = { 'x', 0, 0, '=', 0 };
        if (i < 10u) {
            name[1] = (char)('0' + i);
            name[2] = '=';
            name[3] = 0;
        } else {
            name[1] = (char)('0' + i / 10u);
            name[2] = (char)('0' + i % 10u);
        }
        serial_write_string(i % 4u == 0u ? "\n  " : " ");
        serial_write_string(name);
        serial_write_uint64(frame->x[i]);
    }
    serial_write_string("\n");
}

static bool tracer_takes(int32_t signum, int32_t code, uint64_t address,
                         arm64_exception_frame_t *frame)
{
    if (!process_trace_takes_fault(signum, code, address) &&
        !process_core_takes_fault(signum, code, address)) {
        return false;
    }
    process_preempt_from_user_irq_arm64(frame);
    return true;
}

static void terminate_current_and_reschedule(int32_t signum)
{
    if (process_get_current_pid() >= 0 || process_get_current_tid() >= 0) {
        process_exit_current_signaled(signum);
    }
    while (!process_run_next_on_current_cpu()) {
        process_scheduler_idle_wait();
        hal_cpu_disable_interrupts();
    }
}

#define ABORT_REPEAT_REPORT 20000u
static struct {
    int32_t  tid;
    uint32_t count;
    uint64_t page;
    uint64_t elr;
} g_abort_repeat[OS_CONFIG_SMP_MAX_CPUS];

static void abort_note_repeat(uint32_t cpu, int32_t pid, uint64_t far,
                              const arm64_exception_frame_t *frame,
                              uint64_t error_code)
{
    if (cpu >= (uint32_t)OS_CONFIG_SMP_MAX_CPUS) {
        return;
    }
    const int32_t tid = process_get_current_tid();
    const uint64_t page = far & ~0xFFFULL;
    if (g_abort_repeat[cpu].tid != tid || g_abort_repeat[cpu].page != page ||
        g_abort_repeat[cpu].elr != frame->elr_el1) {
        g_abort_repeat[cpu].tid = tid;
        g_abort_repeat[cpu].page = page;
        g_abort_repeat[cpu].elr = frame->elr_el1;
        g_abort_repeat[cpu].count = 0u;
    }
    if (++g_abort_repeat[cpu].count != ABORT_REPEAT_REPORT) {
        return;
    }
    serial_write_string("[OS] [PF] the same abort keeps coming back: pid=");
    serial_write_uint64((uint64_t)(uint32_t)pid);
    serial_write_string(" tid=");
    serial_write_uint64((uint64_t)(uint32_t)tid);
    serial_write_string(" far=");
    serial_write_uint64(far);
    serial_write_string(" elr=");
    serial_write_uint64(frame->elr_el1);
    serial_write_string(" esr=");
    serial_write_uint64(frame->esr_el1);
    serial_write_string(" err=");
    serial_write_uint64(error_code);
    serial_write_string(" pte=");
    serial_write_uint64(paging_debug_leaf_pte(process_get_current_cr3(), far));
    serial_write_string(" filemap=");
    serial_write_uint64((uint64_t)filemap_addr_is_file_backed(pid, far));
    serial_write_string("\n");
}

#define SPSR_PAN (1ULL << 22)

static void handle_abort(arm64_exception_frame_t *frame, uint64_t type,
                         uint32_t ec)
{
    int from_user = (VEC_GROUP(type) == VEC_GROUP_LOWER64);
    int is_instr = (ec == ESR_EC_IABT_LOWER || ec == ESR_EC_IABT_CUR);
    uint64_t fsc = frame->esr_el1 & ESR_ISS_FSC_MASK;
    uint64_t far = frame->far_el1;

    uint64_t error_code = 0;

    if ((fsc & 0x3CULL) != 0x04ULL) {
        error_code |= PF_ERR_PRESENT;
    }
    if (!is_instr && (frame->esr_el1 & ESR_ISS_WNR) != 0) {
        error_code |= PF_ERR_WRITE;
    }
    if (from_user) {
        error_code |= PF_ERR_USER;
    }
    if (is_instr) {
        error_code |= PF_ERR_INSTR;
    }

    const int align = !is_instr && fsc == 0x21ULL;
    if (align && from_user &&
        process_signal_deliver_trap_now_arm64(frame, 7, 1, far)) {
        return;
    }

    if (!from_user && !is_instr && (fsc & 0x3CULL) == 0x0CULL &&
        (frame->spsr_el1 & SPSR_PAN) != 0u && paging_addr_is_user(far) &&
        user_guard_forgives(frame->elr_el1, ((const uint64_t *)(uintptr_t)frame->x[29])[1], far)) {
        frame->spsr_el1 &= ~SPSR_PAN;
        return;
    }
    const int guarded = !from_user && !is_instr && (fsc & 0x3CULL) == 0x0CULL &&
                        (frame->spsr_el1 & SPSR_PAN) != 0u && paging_addr_is_user(far);

    if ((fsc & 0x3CULL) == 0x08ULL &&
        paging_handle_access_flag(paging_get_active_cr3(), far) > 0) {
        return;
    }

    if (!from_user && !is_instr && user_copy_must_not_wait()) {
        const uint64_t resume = usercopy_fixup(frame->elr_el1);
        if (resume != 0u) {
            frame->elr_el1 = resume;
            return;
        }
    }

    int32_t pid = process_get_current_pid();

    static volatile uint8_t g_abort_depth[OS_CONFIG_SMP_MAX_CPUS];
    uint32_t cpu = smp_get_current_cpu_id();
    int reentrant = 0;
    if (cpu < (uint32_t)OS_CONFIG_SMP_MAX_CPUS) {
        reentrant = (g_abort_depth[cpu] != 0);
        g_abort_depth[cpu] = (uint8_t)(g_abort_depth[cpu] + 1u);
    }

    const uint64_t disk_mark = perf_events_disk_mark();
    int serviced = 0;
    if (pid >= 0 && !reentrant && !align && from_user && g_kpti_on != 0u &&
        paging_addr_is_user(far)) {
        serviced = paging_fault_sync(process_get_current_cr3(), far) > 0;
    }
    if (!serviced && !guarded && pid >= 0 && !reentrant && !align && paging_addr_is_user(far)) {
        uint64_t space = process_get_current_cr3();
        if (from_user) {
            swap_balance();
        } else {
            swap_rescue();
        }
        if ((error_code & PF_ERR_PRESENT) == 0 && paging_swap_in(space, far) > 0) {
            serviced = 1;
        }

        if (!serviced && (error_code & (PF_ERR_WRITE | PF_ERR_PRESENT)) ==
                (PF_ERR_WRITE | PF_ERR_PRESENT) &&
            paging_handle_cow_fault(space, far) > 0) {
            serviced = 1;
        }

        const int own_page = (error_code & PF_ERR_PRESENT) != 0 &&
                             paging_is_user_range_mapped(space, far, 1u);
        const int refused = !serviced && (error_code & PF_ERR_PRESENT) == 0 &&
                            vma_refuses(pid, far, error_code);
        if (!serviced && !own_page && !refused && filemap_handle_fault(pid, space, far) > 0) {
            serviced = 1;
        }
        if (!serviced &&
            paging_access_is_now_permitted(space, far, error_code)) {
            paging_invalidate_page(far);
            serviced = 1;
        }
        if (!serviced && !own_page && !refused && vma_fault_in(pid, space, far) > 0) {
            process_record_page_fault(pid, far, frame->elr_el1,
                                      (uint32_t)error_code, 0);
            serviced = 1;
        }
        if (!serviced && from_user && process_free_memory_by_kill(pid, far, error_code)) {
            serviced = 1;
        }
    }

    if (cpu < (uint32_t)OS_CONFIG_SMP_MAX_CPUS && g_abort_depth[cpu] != 0) {
        g_abort_depth[cpu]--;
    }
    if (serviced && perf_events_watching()) {
        perf_registers_t registers;
        perf_registers_take(frame, &registers);
        perf_events_fault(&registers, far, disk_mark);
    }
    if (serviced) {
        abort_note_repeat(cpu, pid, far, frame, error_code);
        return;
    }
    if (!from_user && !is_instr) {
        const uint64_t resume = usercopy_fixup(frame->elr_el1);
        if (resume != 0u) {
            frame->elr_el1 = resume;
            return;
        }
    }
    if (reentrant) {
        serial_write_string("[OS] [PF] nested abort not serviced\n");
    }

    if (from_user && pid >= 0 &&
        tracer_takes(align ? 7 : 11,
                     align || (error_code & PF_ERR_PRESENT) != 0u || vma_covers(pid, far, 1u)
                         ? align ? 1 : 2 : 1, far, frame)) {
        return;
    }

    const int print_lock = fault_print_enter(cpu);

    dump_frame(frame, type);
    if (!from_user) {

        if (!paging_addr_is_user(far)) {
            kernel_panic("PAGE_FAULT", "Abort in kernel mode");
        }
    }
    const char *name = process_get_current_name_str();
    serial_write_string("[OS] [PF] ");
    serial_write_string(is_instr ? "instruction" : "data");
    serial_write_string(" abort pid=");
    serial_write_uint64((uint64_t)(uint32_t)pid);
    serial_write_string(" tid=");
    serial_write_uint64((uint64_t)(uint32_t)process_get_current_tid());
    serial_write_string(" name=");
    serial_write_string(name ? name : "?");
    serial_write_string(" mode=");
    serial_write_string(from_user ? "user" : "kernel");
    serial_write_string(" access=");
    serial_write_string((error_code & PF_ERR_WRITE) ? "write" : "read");
    serial_write_string(" fsc=");
    serial_write_uint64(fsc);
    serial_write_string(" pte=");
    serial_write_uint64(paging_debug_leaf_pte(process_get_current_cr3(), far));
    serial_write_string("\n");

    if (from_user) {
        int guard = process_is_guard_page_fault(far);
        if (guard) {
            serial_write_string("[OS] [PF] guard page hit (stack overflow)\n");
        }
        process_record_page_fault(pid, far, frame->elr_el1,
                                  (uint32_t)error_code, guard);

        if (!align && process_signal_deliver_trap_now_arm64(
                frame, 11,
                ((error_code & PF_ERR_PRESENT) || vma_covers(pid, far, 1u)) ? 2 : 1, far)) {
            fault_print_leave(print_lock);
            return;
        }
        if (pid >= 0) {
            process_debug_dump_pid(pid);
        }
        serial_write_string("[OS] [PF] Terminating process (mode=user)\n");
        fault_print_leave(print_lock);
        terminate_current_and_reschedule(align ? 7   : 11  );
        return;
    }
    fault_print_leave(print_lock);

    if (paging_addr_is_user(far) &&
        (pid >= 0 || process_get_current_tid() >= 0)) {
        serial_write_string("[OS] [PF] refused user buffer -> terminating process\n");
        terminate_current_and_reschedule(11  );
        return;
    }

    kernel_panic("PAGE_FAULT", "Abort in kernel mode");
}

static void handle_user_trap(arm64_exception_frame_t *frame, uint64_t type,
                             uint32_t ec)
{
    int32_t signum;
    switch (ec) {
    case ESR_EC_UNKNOWN:
    case ESR_EC_ILLEGAL:
    case ESR_EC_SYSREG:    signum = 4;  break;
    case ESR_EC_PC_ALIGN:
    case ESR_EC_SP_ALIGN:  signum = 7;  break;
    case ESR_EC_FP_EXC64:  signum = 8;  break;
    case ESR_EC_STEP:
    case ESR_EC_BRK64:     signum = 5;  break;
    default:               signum = 11; break;
    }

    {
        int32_t si_code = signum == 4 ? 1 : signum == 7 ? 1 :
                          signum == 8 ? 7 : signum == 5 ? 1 : 1;
        uint64_t si_addr = (signum == 7 || signum == 11) ? frame->far_el1
                                                         : frame->elr_el1;
        if (tracer_takes(signum, ec == ESR_EC_STEP ? TRACE_CODE_STEP : si_code, si_addr, frame)) {
            return;
        }
        if (process_signal_deliver_trap_now_arm64(frame, signum, si_code,
                                                  si_addr)) {
            return;
        }
    }
    const char *name = process_get_current_name_str();
    serial_write_string("[OS] [EXC] user ");
    serial_write_string(exception_class_name(ec));
    serial_write_string(" -> signal ");
    serial_write_uint32((uint32_t)signum);
    serial_write_string(" pid=");
    serial_write_uint64((uint64_t)(uint32_t)process_get_current_pid());
    serial_write_string(" tid=");
    serial_write_uint64((uint64_t)(uint32_t)process_get_current_tid());
    serial_write_string(" name=");
    serial_write_string(name ? name : "?");
    serial_write_string("\n");
    dump_frame(frame, type);
    terminate_current_and_reschedule(signum);
}

arm64_exception_frame_t *arm64_exception_dispatch(arm64_exception_frame_t *frame, uint64_t type)
{
    uint32_t kind = VEC_KIND(type);
    uint32_t group = VEC_GROUP(type);

    if (kind == VEC_KIND_IRQ) {
        handle_irq(frame);
        perf_events_interrupted(frame);
        if (group == VEC_GROUP_LOWER64) {

            process_preempt_from_user_irq_arm64(frame);
        }
        return frame;
    }

    if (kind == VEC_KIND_SYNC) {
        uint32_t ec = (uint32_t)((frame->esr_el1 >> ESR_EC_SHIFT) & ESR_EC_MASK);

        if (ec == ESR_EC_SVC64 && group == VEC_GROUP_LOWER64) {
            uint64_t nr = frame->x[8];
            syscall_set_user_rsp(frame->sp_el0);
            uint64_t next_frame_addr =
                syscall_dispatch((uint64_t)(uintptr_t)frame, nr,
                                 frame->x[0], frame->x[1], frame->x[2],
                                 frame->x[3], frame->x[4], frame->x[5]);
            arm64_exception_frame_t *next_frame =
                (arm64_exception_frame_t *)(uintptr_t)next_frame_addr;
            if (next_frame == NULL) {
                next_frame = frame;
            }
            next_frame->sp_el0 = syscall_get_user_rsp();
            return next_frame;
        }

        if (ec == ESR_EC_DABT_LOWER || ec == ESR_EC_DABT_CUR ||
            ec == ESR_EC_IABT_LOWER || ec == ESR_EC_IABT_CUR) {
            handle_abort(frame, type, ec);
            return frame;
        }

        if (group == VEC_GROUP_LOWER64) {
            handle_user_trap(frame, type, ec);
            return frame;
        }

        serial_write_string("\n[OS] [EXC] kernel ");
        serial_write_string(exception_class_name(ec));
        serial_write_string("\n");
    } else {
        serial_write_string("\n[OS] [EXC] unexpected FIQ/SError\n");
    }

    dump_frame(frame, type);
    kernel_panic("Unhandled arm64 exception", "arm64_exception_dispatch");
    return frame;
}

void init_idt(void)
{
    arm64_exception_init();
}

void init_idt_per_cpu(void)
{
    arm64_exception_init();
}

void register_interrupt_handler(int vector, interrupt_handler_t handler)
{
    if (vector >= 0 && vector < 1024) {
        g_interrupt_handlers[vector] = handler;
    }
}

void init_gdt(void)
{
}

void gdt_set_kernel_rsp0(uint64_t rsp0)
{
    (void)rsp0;
}
