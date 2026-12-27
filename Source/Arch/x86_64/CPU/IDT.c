#include "Core/Process/ProcessTrace.h"
#include <string.h>
#include "Core/Memory/Swap.h"
#include "IDT.h"
#include "EntryData.h"

#include "Interfaces/HAL_CPU.h"
#include "Kernel/Config.h"

#include "Platform/IO/IO.h"
#include "MemoryManagement/Memory.h"
#include "MemoryManagement/KernelImage.h"
#include "MMU/Paging.h"
#include "Core/Memory/FileMap.h"
#include "Core/Perf/PerfEvents.h"
#include "Core/Memory/Vma.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessScheduler.h"
#include "Platform/Interrupt/Interrupts.h"
#include "Platform/Interrupt/LAPIC.h"
#include "SMP/SMP.h"
#include "Debug/Serial/Serial.h"
#include "Core/Debug/FlightRec.h"
#include "Debug/Panic/Panic.h"
#include "Core/Usercopy/Usercopy.h"
#include "Drivers/Module/InterruptManager.h"

#include <stdint.h>

#define MAX_IRQS 256
#define PANIC_STACK_DUMP_QWORDS 8

static ENTRY_PAGE_DATA IDT_Entry idt[IDT_ENTRIES];
static IDT_Ptr idt_ptr;
static isr_t irq_routines[MAX_IRQS] = {0};

extern void isr_default(void);
extern void isr_irq0(void);
extern void isr_page_fault(void);
extern void isr_double_fault(void);
extern void isr_nmi(void);
extern void isr_general_protection(void);
extern void isr_machine_check(void);
extern void isr_tlb_shootdown(void);
extern void (*isr_driver_table[])(void);
extern void load_idt(IDT_Ptr *idt_ptr);
extern void syscall_enter_user_from_frame(uint64_t next_saved_rsp,
                                          uint64_t next_user_rsp);

static int panic_addr_readable(uint64_t addr)
{
    if (addr == 0 || (addr & 0x7ULL) != 0) {
        return 0;
    }
    uint64_t cr3 = hal_cpu_read_cr(3);
    if (paging_virt_to_phys(cr3, addr) == 0) {
        return 0;
    }

    if (((addr + 7u) & ~0xFFFULL) != (addr & ~0xFFFULL) &&
        paging_virt_to_phys(cr3, addr + 7u) == 0) {
        return 0;
    }
    return 1;
}

static void panic_dump_stack_words(uint64_t rsp)
{
    serial_write_string("[OS] [PANIC] Stack snapshot:\n");
    if (rsp == 0) {
        serial_write_string("[OS] [PANIC]  <invalid rsp>\n");
        return;
    }

    const uint64_t *stack = (const uint64_t *)(uintptr_t)rsp;
    for (uint32_t i = 0; i < PANIC_STACK_DUMP_QWORDS; ++i) {
        if (!panic_addr_readable(rsp + ((uint64_t)i * sizeof(uint64_t)))) {
            serial_write_string("[OS] [PANIC]  <unmapped, stopping>\n");
            return;
        }
        serial_write_string("[OS] [PANIC]  [");
        serial_write_uint32(i);
        serial_write_string("] @ ");
        serial_write_uint64(rsp + ((uint64_t)i * sizeof(uint64_t)));
        serial_write_string(" = ");
        serial_write_uint64(stack[i]);
        serial_write_string("\n");
    }
}

static void panic_dump_stack_trace(uint64_t rbp)
{
    serial_write_string("[OS] [PANIC] Stack trace:\n");
    if (rbp == 0 || (rbp & 0x7ULL) != 0) {
        serial_write_string("[OS] [PANIC]  <invalid rbp>\n");
        return;
    }

    const uint64_t max_depth = 16;
    uint64_t current_rbp = rbp;
    for (uint64_t depth = 0; depth < max_depth; ++depth) {
        if (!panic_addr_readable(current_rbp) ||
            !panic_addr_readable(current_rbp + sizeof(uint64_t))) {
            serial_write_string("[OS] [PANIC]  <unmapped rbp, stopping>\n");
            break;
        }
        const uint64_t *frame = (const uint64_t *)(uintptr_t)current_rbp;
        uint64_t next_rbp = frame[0];
        uint64_t return_rip = frame[1];

        serial_write_string("[OS] [PANIC]  #");
        serial_write_uint64(depth);
        serial_write_string(" rbp=");
        serial_write_uint64(current_rbp);
        serial_write_string(" rip=");
        serial_write_uint64(return_rip);
        serial_write_string("\n");
        if (next_rbp <= current_rbp || (next_rbp & 0x7ULL) != 0 ||
            (next_rbp - current_rbp) > 0x10000ULL) {
            break;
        }
        current_rbp = next_rbp;
    }
}

__attribute__((noreturn))
static void panic_exception(const char *name,
                            uint64_t vector,
                            uint64_t error_code,
                            uint64_t rip,
                            uint64_t rsp,
                            uint64_t rbp,
                            uint64_t cr2)
{
    uint64_t cr0 = hal_cpu_read_cr(0);
    uint64_t cr3 = hal_cpu_read_cr(3);
    uint64_t cr4 = hal_cpu_read_cr(4);

    {
        extern void serial_write_string(const char *str);
        extern void serial_write_uint64(uint64_t value);
        extern int32_t process_get_current_pid(void);
        extern const char *process_get_current_name_str(void);
        extern uint64_t process_get_current_kernel_stack_base(void);
        extern void process_debug_dump_slot_no_lock(int32_t pid);
        extern void process_scheduler_debug_dump_cpus(void);
        int32_t p = process_get_current_pid();
        serial_write_string("\n[OS] [PANIC] Fatal exception\n");
        kernel_image_log_slide();
        process_scheduler_debug_dump_cpus();
        if (p >= 0) {
            const char *pn = process_get_current_name_str();
            serial_write_string("[OS] [PANIC] proc pid=");
            serial_write_uint64((uint64_t)(uint32_t)p);
            serial_write_string(" name=");
            serial_write_string(pn ? pn : "?");
            serial_write_string(" kstack=");
            serial_write_uint64(process_get_current_kernel_stack_base());
            serial_write_string("\n");
            process_debug_dump_slot_no_lock(p);
        }
    }
    serial_write_string("[OS] [PANIC] name: ");
    serial_write_string(name);
    serial_write_string("\n");
    serial_write_string("[OS] [PANIC] vector: ");
    serial_write_uint64(vector);
    serial_write_string("\n");
    serial_write_string("[OS] [PANIC] error: ");
    serial_write_uint64(error_code);
    serial_write_string("\n");
    serial_write_string("[OS] [PANIC] RIP: ");
    serial_write_uint64(rip);
    serial_write_string("\n");
    serial_write_string("[OS] [PANIC] RSP: ");
    serial_write_uint64(rsp);
    serial_write_string("\n");
    serial_write_string("[OS] [PANIC] RBP: ");
    serial_write_uint64(rbp);
    serial_write_string("\n");
    uint64_t user_rsp = 0;
    uint64_t cs = 0;
    if (error_code == 0 || error_code <= 0x12) {

        cs = *(uint64_t *)(uintptr_t)(rsp + 16);
        if ((cs & 3) == 3) {
            user_rsp = *(uint64_t *)(uintptr_t)(rsp + 32);
        }
    } else if (vector == 14) {

    }
    serial_write_string("[OS] [PANIC] User RSP: ");
    serial_write_uint64(user_rsp);
    serial_write_string("\n");
    serial_write_string("[OS] [PANIC] CS: ");
    serial_write_uint64(cs);
    serial_write_string("\n");
    serial_write_string("[OS] [PANIC] CR0: ");
    serial_write_uint64(cr0);
    serial_write_string("\n");
    serial_write_string("[OS] [PANIC] CR3: ");
    serial_write_uint64(cr3);
    serial_write_string("\n");
    serial_write_string("[OS] [PANIC] CR4: ");
    serial_write_uint64(cr4);
    serial_write_string("\n");
    if (cr2 != 0) {
        serial_write_string("[OS] [PANIC] CR2: ");
        serial_write_uint64(cr2);
        serial_write_string("\n");
    }

    memory_dump_virtual((const void *)(uintptr_t)rsp,
                        PANIC_STACK_DUMP_QWORDS * (uint32_t)sizeof(uint64_t));
    panic_dump_stack_words(rsp);
    panic_dump_stack_trace(rbp);

    {
        extern void serial_write_string(const char *str);
        extern void serial_write_uint64(uint64_t value);
        serial_write_string("[OS] [PANIC] rip bytes:");
        uint8_t code[16];
        if (user_space_read(code, rip & ~0x7ULL, sizeof(code))) {
            for (uint32_t b = 0; b < sizeof(code); ++b) {
                serial_write_string(" ");
                serial_write_uint64(code[b]);
            }
        } else {
            serial_write_string(" unmapped");
        }
        serial_write_string("\n");
    }

    kernel_panic("cpu_exception", name);
}

IDT_Ptr *idt_get_ptr(void)
{
    return &idt_ptr;
}

void register_interrupt_handler(uint16_t irq, isr_t handler)
{
    if (irq < MAX_IRQS) {
        irq_routines[irq] = handler;
    }
}

static int pic_check_spurious(uint16_t irq_num)
{
    if (irq_num == 39) {
        outb(0x20, 0x0B);
        uint8_t isr = inb(0x20);
        if ((isr & 0x80) == 0) {
            return 1;
        }
    }
    if (irq_num == 47) {
        outb(0xA0, 0x0B);
        uint8_t isr = inb(0xA0);
        if ((isr & 0x80) == 0) {
            outb(0x20, 0x20);
            return 1;
        }
    }
    return 0;
}

void irq_handler(uint16_t irq_num)
{
    if (irq_num == VECTOR_TLB_SHOOTDOWN) {
        smp_tlb_shootdown_handler();
        return;
    }

    if (irq_num >= 32 && irq_num < 48) {
        if (pic_check_spurious(irq_num)) {
            return;
        }
    }

    if (irq_num < MAX_IRQS && irq_routines[irq_num]) {
        irq_routines[irq_num]();
    }
    interrupt_manager_dispatch(irq_num);

    if (irq_num >= 32) {
        platform_interrupts_eoi(irq_num);
    }
}

void double_fault_handler(uint64_t error_code, uint64_t rip, uint64_t rsp, uint64_t rbp)
{
    panic_exception("double_fault", 8, error_code, rip, rsp, rbp, 0);
}

void nmi_handler(uint64_t rip, uint64_t rsp, uint64_t rbp)
{
    panic_exception("nmi", 2, 0, rip, rsp, rbp, 0);
}

#define SAVED_REGISTERS 15u
#define INTERRUPT_WORDS 5u

static void note_fault(const uint64_t *gpregs, const uint64_t *frame, uint64_t address,
                       uint64_t disk_mark)
{
    uint64_t words[SAVED_REGISTERS + INTERRUPT_WORDS];
    perf_registers_t registers;
    memcpy(words, gpregs, SAVED_REGISTERS * sizeof(uint64_t));
    memcpy(words + SAVED_REGISTERS, frame + 1, INTERRUPT_WORDS * sizeof(uint64_t));
    perf_registers_take(words, &registers);
    perf_events_fault(&registers, address, disk_mark);
}

static bool tracer_takes(int32_t signum, int32_t code, uint64_t address,
                         const uint64_t *gpregs, const uint64_t *frame)
{
    if (!process_trace_takes_fault(signum, code, address) &&
        !process_core_takes_fault(signum, code, address)) {
        return false;
    }
    uint64_t registers[SAVED_REGISTERS + INTERRUPT_WORDS];
    memcpy(registers, gpregs, SAVED_REGISTERS * sizeof(uint64_t));
    memcpy(registers + SAVED_REGISTERS, frame + 1, INTERRUPT_WORDS * sizeof(uint64_t));
    process_preempt_from_user_irq(registers);
    return true;
}

void general_protection_fault_handler(const uint64_t *gpregs,
                                      uint64_t error_code,
                                      uint64_t rip,
                                      const uint64_t *frame,
                                      uint64_t rbp)
{
    flight_rec(FR_TAG_GP, rip, error_code);

    int from_user = (frame != NULL) && ((frame[2] & 0x3ULL) == 0x3ULL);
    int32_t pid = process_get_current_pid();

    int32_t tid = process_get_current_tid();

    if (from_user && pid >= 0 && tracer_takes(11, 0x80, 0u, gpregs, frame)) {
        return;
    }
    if (from_user && pid >= 0 &&
        process_signal_deliver_trap_now(pid, 11  ,
                                        0x80  , 0, 13u,
                                        (uint64_t *)(uintptr_t)gpregs,
                                        (uint64_t *)(uintptr_t)frame)) {

        return;
    }
    if (from_user) {
        extern const char *process_get_current_name_str(void);
        extern void process_debug_dump_pid(int32_t pid);
        extern void process_exit_current_signaled(int32_t signum);

        serial_write_string("[OS] [#GP] user-mode #GP -> terminating pid=");
        serial_write_uint64((uint64_t)(uint32_t)pid);
        serial_write_string(" tid=");
        serial_write_uint64((uint64_t)(uint32_t)tid);
        serial_write_string(" name=");
        const char *pn = process_get_current_name_str();
        serial_write_string(pn ? pn : "?");
        serial_write_string(" rip=");
        serial_write_uint64(rip);
        serial_write_string(" err=");
        serial_write_uint64(error_code);

        serial_write_string(" cs=");
        serial_write_uint64(frame[2]);
        serial_write_string(" rflags=");
        serial_write_uint64(frame[3]);
        serial_write_string(" user_rsp=");
        serial_write_uint64(frame[4]);
        serial_write_string(" user_ss=");
        serial_write_uint64(frame[5]);
        serial_write_string("\n");

        if (gpregs != NULL) {
            static const char *const gp_name[] = {
                "r15", "r14", "r13", "r12", "r11", "r10", "r9",
                "r8", "rbp", "rdi", "rsi", "rdx", "rcx", "rbx", "rax",
            };
            serial_write_string("[OS] [#GP] gpr:");
            for (int i = 0; i < 15; ++i) {
                if ((i & 1) == 0) serial_write_string("\n[OS] [#GP]   ");
                serial_write_string(gp_name[i]);
                serial_write_string("=");
                serial_write_uint64(gpregs[i]);
                serial_write_string(" ");
            }
            serial_write_string("\n");
        }

        uint8_t code[16];
        if (rip >= 0x1000u &&
            process_user_buffer_is_valid((const void *)(uintptr_t)rip, sizeof(code)) &&
            user_space_read(code, rip, sizeof(code))) {
            serial_write_string("[OS] [#GP] code:");
            for (int i = 0; i < 16; ++i) {
                serial_write_string(" ");
                serial_write_uint32((uint32_t)code[i]);
            }
            serial_write_string("\n");
        }
        {

            uint64_t urs = frame[4];
            uint64_t ustack[64];
            if (urs >= 0x1000u && (urs & 7u) == 0u &&
                process_user_buffer_is_valid((const void *)(uintptr_t)urs,
                                             sizeof(ustack)) &&
                user_space_read(ustack, urs, sizeof(ustack))) {
                for (int i = 0; i < 64; ++i) {
                    if ((i & 7) == 0) {
                        serial_write_string("[OS] [#GP] ustack+");
                        serial_write_uint32((uint32_t)(i * 8));
                        serial_write_string(":");
                    }
                    serial_write_string(" ");
                    serial_write_uint64(ustack[i]);
                    if ((i & 7) == 7) serial_write_string("\n");
                }
            }
        }
        if (pid >= 0) {
            process_debug_dump_pid(pid);
        }

        if (pid >= 0 || tid >= 0) {
            process_exit_current_signaled(11  );
        } else {
            serial_write_string("[OS] [#GP] no current thread on this CPU; "
                                "parking instead of panicking\n");
        }

        while (!process_run_next_on_current_cpu()) {
            process_scheduler_idle_wait();
        }
        return;
    }

    panic_exception("general_protection", 13, error_code, rip,
                    (uint64_t)(uintptr_t)frame, rbp, 0);
}

static const char *cpu_exception_name(uint64_t vector)
{
    switch (vector) {
    case 0:  return "divide_error";
    case 1:  return "debug";
    case 3:  return "breakpoint";
    case 4:  return "overflow";
    case 5:  return "bound_range";
    case 6:  return "invalid_opcode";
    case 7:  return "device_not_available";
    case 10: return "invalid_tss";
    case 11: return "segment_not_present";
    case 12: return "stack_segment";
    case 16: return "x87_fpu_error";
    case 17: return "alignment_check";
    case 19: return "simd_fp_error";
    default: return "cpu_exception";
    }
}

static int32_t simd_fpe_code(void)
{
    uint32_t mxcsr = 0;
    __asm__ volatile("stmxcsr %0" : "=m"(mxcsr));
    uint32_t pending = mxcsr & ~(mxcsr >> 7) & 0x3Fu;
    if (pending & 0x01u) return 7;
    if (pending & 0x04u) return 3;
    if (pending & 0x08u) return 4;
    if (pending & 0x10u) return 5;
    if (pending & 0x20u) return 6;
    if (pending & 0x02u) return 7;
    return 0;
}

void cpu_exception_handler(uint64_t *gpregs, uint64_t vector, uint64_t *frame)
{
    flight_rec(FR_TAG_GP, frame[1], vector);
    if ((frame[2] & 0x3ULL) != 0x3ULL) {
        panic_exception(cpu_exception_name(vector), vector, frame[0], frame[1],
                        (uint64_t)(uintptr_t)frame, gpregs[8], 0);
    }

    int32_t signum;
    int32_t si_code;
    uint64_t si_addr = frame[1];
    switch (vector) {
    case 0:  signum = 8;  si_code = 1;    break;
    case 1:  signum = 5;  si_code = 2;    break;
    case 3:  signum = 5;  si_code = 0x80; si_addr = 0; break;
    case 6:  signum = 4;  si_code = 2;    break;
    case 16: signum = 8;  si_code = 0;    break;
    case 19: signum = 8;  si_code = simd_fpe_code(); break;
    case 17: signum = 7;  si_code = 1;    break;
    case 12: signum = 7;  si_code = 0x80; si_addr = 0; break;
    default: signum = 11; si_code = 0x80; si_addr = 0; break;
    }
    if (vector == 1) {
        frame[3] &= ~0x100ULL;
    }

    int32_t pid = process_get_current_pid();
    if (pid >= 0 && tracer_takes(signum, si_code, si_addr, gpregs, frame)) {
        return;
    }
    if (pid >= 0 &&
        process_signal_deliver_trap_now(pid, signum, si_code, si_addr, vector,
                                        gpregs, frame)) {
        return;
    }

    {
        extern const char *process_get_current_name_str(void);
        extern void process_exit_current_signaled(int32_t signum);
        const char *pn = process_get_current_name_str();
        serial_write_string("[OS] [EXC] user ");
        serial_write_string(cpu_exception_name(vector));
        serial_write_string(" -> signal ");
        serial_write_uint32((uint32_t)signum);
        serial_write_string(" pid=");
        serial_write_uint64((uint64_t)(uint32_t)pid);
        serial_write_string(" tid=");
        serial_write_uint64((uint64_t)(uint32_t)process_get_current_tid());
        serial_write_string(" name=");
        serial_write_string(pn ? pn : "?");
        serial_write_string(" rip=");
        serial_write_uint64(frame[1]);
        serial_write_string(" rsp=");
        serial_write_uint64(frame[4]);
        serial_write_string("\n");
        if (pid >= 0 || process_get_current_tid() >= 0) {
            process_exit_current_signaled(signum);
        }
    }

    while (!process_run_next_on_current_cpu()) {
        process_scheduler_idle_wait();
    }
}

void resched_ipi_handler(void)
{
    lapic_eoi();

    process_scheduler_request_reschedule();
}

void machine_check_handler(uint64_t rip, uint64_t rsp, uint64_t rbp)
{
    panic_exception("machine_check", 18, 0, rip, rsp, rbp, 0);
}

void set_interrupt_handler_with_ist(uint16_t n, void (*handler)(void), uint8_t ist)
{
    uint64_t addr = (uint64_t)handler;

    idt[n].offset_low  = (uint16_t)(addr & 0xFFFF);
    idt[n].selector    = 0x08;
    idt[n].ist         = (uint8_t)(ist & 0x7u);
    idt[n].type_attr   = 0x8E;
    idt[n].offset_mid  = (uint16_t)((addr >> 16) & 0xFFFF);
    idt[n].offset_high = (uint32_t)((addr >> 32) & 0xFFFFFFFF);
    idt[n].zero        = 0;
}

void set_interrupt_handler(uint16_t n, void (*handler)(void))
{
    set_interrupt_handler_with_ist(n, handler, 0);
}

static void pic_remap(void)
{
    outb(0x20, 0x11);
    outb(0xA0, 0x11);
    outb(0x21, 0x20);
    outb(0xA1, 0x28);
    outb(0x21, 0x04);
    outb(0xA1, 0x02);
    outb(0x21, 0x01);
    outb(0xA1, 0x01);
    outb(0x21, 0xFF);
    outb(0xA1, 0xFF);
}

void init_idt(void)
{
    static bool initialized = false;
    if (initialized) {
        load_idt(&idt_ptr);
        return;
    }

    pic_remap();

    for (int i = 0; i < IDT_ENTRIES; i++) {
        set_interrupt_handler((uint16_t)i, isr_default);
    }

    set_interrupt_handler(32, isr_irq0);
    for (uint16_t vector = 64u; vector <= 127u; ++vector) {
        set_interrupt_handler(vector, isr_driver_table[vector - 64u]);
    }
    set_interrupt_handler_with_ist(2, isr_nmi, 2);
    set_interrupt_handler_with_ist(8, isr_double_fault, 1);
    set_interrupt_handler(13, isr_general_protection);
    {
        extern void isr_exc_0(void);  extern void isr_exc_1(void);
        extern void isr_exc_3(void);  extern void isr_exc_4(void);
        extern void isr_exc_5(void);  extern void isr_exc_6(void);
        extern void isr_exc_7(void);  extern void isr_exc_10(void);
        extern void isr_exc_11(void); extern void isr_exc_12(void);
        extern void isr_exc_16(void); extern void isr_exc_17(void);
        extern void isr_exc_19(void);
        set_interrupt_handler(0, isr_exc_0);
        set_interrupt_handler(1, isr_exc_1);
        set_interrupt_handler(3, isr_exc_3);

        idt[3].type_attr = 0xEE;
        set_interrupt_handler(4, isr_exc_4);
        set_interrupt_handler(5, isr_exc_5);
        set_interrupt_handler(6, isr_exc_6);
        set_interrupt_handler(7, isr_exc_7);
        set_interrupt_handler(10, isr_exc_10);
        set_interrupt_handler(11, isr_exc_11);
        set_interrupt_handler(12, isr_exc_12);
        set_interrupt_handler(16, isr_exc_16);
        set_interrupt_handler(17, isr_exc_17);
        set_interrupt_handler(19, isr_exc_19);
    }
    set_interrupt_handler(14, isr_page_fault);
    set_interrupt_handler_with_ist(18, isr_machine_check, 2);
    {

        extern void isr_int80(void);
        set_interrupt_handler(0x80, isr_int80);
        idt[0x80].type_attr = 0xEE;
    }
    set_interrupt_handler(VECTOR_TLB_SHOOTDOWN, isr_tlb_shootdown);
    {
        extern void isr_resched(void);
        set_interrupt_handler(VECTOR_RESCHED, isr_resched);
    }

    idt_ptr.limit = sizeof(idt) - 1;
    idt_ptr.base  = (uint64_t)&idt;

    load_idt(&idt_ptr);
    initialized = true;
}

void init_idt_per_cpu(void)
{
    load_idt(&idt_ptr);
}

#define RFLAGS_AC (1ULL << 18)

int32_t page_fault_handler(uint64_t error_code,
                           uint64_t rip,
                           uint64_t frame_rsp,
                           uint64_t kernel_rsp,
                           uint64_t cr2,
                           uint64_t rbp)
{
    flight_rec(FR_TAG_PF, cr2, rip);
    const uint64_t PF_WRITE = (1ULL << 1);
    const uint64_t PF_USER  = (1ULL << 2);
    const uint64_t PF_RSVD  = (1ULL << 3);
    const uint64_t PF_INSTR = (1ULL << 4);
    uint64_t user_rsp = 0;

    if (frame_rsp != 0) {
        const uint64_t *frame = (const uint64_t *)(uintptr_t)frame_rsp;
        uint64_t cs = frame[2];
        if ((cs & 0x3ULL) == 0x3ULL) {
            user_rsp = frame[4];
        } else {
            user_rsp = frame_rsp;
        }
    }

    const bool guarded = (error_code & (PF_USER | PF_INSTR)) == 0u && (error_code & 1u) != 0u &&
                         frame_rsp != 0u && user_guard_is_on() && paging_addr_is_user(cr2) &&
                         (((uint64_t *)(uintptr_t)frame_rsp)[3] & RFLAGS_AC) == 0u;
    if (guarded && user_guard_forgives(rip, *(uint64_t *)(uintptr_t)((uint64_t *)(uintptr_t)frame_rsp)[4], cr2)) {
        ((uint64_t *)(uintptr_t)frame_rsp)[3] |= RFLAGS_AC;
        return 0;
    }

    if ((error_code & PF_USER) == 0u && frame_rsp != 0u && user_copy_must_not_wait()) {
        const uint64_t resume = usercopy_fixup(rip);
        if (resume != 0u) {
            ((uint64_t *)(uintptr_t)frame_rsp)[1] = resume;
            return 0;
        }
    }

    int32_t pid = process_get_current_pid();

    static volatile uint8_t g_pf_depth[OS_CONFIG_SMP_MAX_CPUS];
    uint32_t pf_cpu = smp_get_current_cpu_id();
    int pf_reentrant = 0;
    if (pf_cpu < (uint32_t)OS_CONFIG_SMP_MAX_CPUS) {
        pf_reentrant = (g_pf_depth[pf_cpu] != 0);
        g_pf_depth[pf_cpu] = (uint8_t)(g_pf_depth[pf_cpu] + 1u);
    }

    const uint64_t disk_mark = perf_events_disk_mark();
    int pf_serviced = 0;
    if (pid >= 0 && !pf_reentrant && !guarded) {
        uint64_t cr3 = process_get_current_cr3();
        if ((error_code & PF_USER) != 0) {
            swap_balance();
        } else {
            swap_rescue();
        }
        (void)paging_fault_sync(cr3, cr2);
        if ((error_code & 1u) == 0u && paging_swap_in(cr3, cr2) > 0) {
            pf_serviced = 1;
        }
#if KERNEL_COW_FORK
        if (!pf_serviced && (error_code & PF_WRITE) != 0) {
            extern int paging_handle_cow_fault(uint64_t cr3, uint64_t fault_addr);
            if (paging_handle_cow_fault(cr3, cr2) > 0) {
                pf_serviced = 1;
            }
        }
#endif

        const bool refused = !pf_serviced && (error_code & 1u) == 0u &&
                             vma_refuses(pid, cr2, error_code);
        if (!pf_serviced && !refused && filemap_handle_fault(pid, cr3, cr2) > 0) {
            pf_serviced = 1;
        }

        if (!pf_serviced &&
            paging_access_is_now_permitted(cr3, cr2, error_code)) {
            paging_invalidate_page(cr2);
            pf_serviced = 1;
        }
        if (!pf_serviced && !refused && vma_fault_in(pid, cr3, cr2) > 0) {
            extern void process_record_page_fault(int32_t pid, uint64_t fault_addr,
                                                  uint64_t rip, uint32_t error_code,
                                                  int is_guard);
            process_record_page_fault(pid, cr2, rip, (uint32_t)error_code, 0);
            pf_serviced = 1;
        }

        if (!pf_serviced &&
            paging_access_is_now_permitted(cr3, cr2, error_code)) {
            paging_invalidate_page(cr2);
            pf_serviced = 1;
        }
    }

    if (!pf_serviced && !pf_reentrant && (error_code & PF_USER) != 0 &&
        process_free_memory_by_kill(pid, cr2, error_code)) {
        pf_serviced = 1;
    }

    if (pf_cpu < (uint32_t)OS_CONFIG_SMP_MAX_CPUS && g_pf_depth[pf_cpu] != 0) {
        g_pf_depth[pf_cpu]--;
    }
    if (pf_serviced) {
        if (perf_events_watching() && frame_rsp != 0u) {
            note_fault((const uint64_t *)(uintptr_t)(kernel_rsp + 8u),
                       (const uint64_t *)(uintptr_t)frame_rsp, cr2, disk_mark);
        }
        return 0;
    }
    if ((error_code & PF_USER) == 0 && frame_rsp != 0) {
        const uint64_t resume = usercopy_fixup(rip);
        if (resume != 0) {
            ((uint64_t *)(uintptr_t)frame_rsp)[1] = resume;
            return 0;
        }
    }

    if ((error_code & PF_USER) != 0 && pid >= 0 &&
        tracer_takes(11, (error_code & 1u) != 0u || vma_covers(pid, cr2, 1u) ? 2 : 1, cr2,
                     (const uint64_t *)(uintptr_t)(kernel_rsp + 8u),
                     (const uint64_t *)(uintptr_t)frame_rsp)) {
        return 0;
    }

    serial_write_string("[OS] [PF] Page fault pid=");
    serial_write_uint64((uint64_t)(uint32_t)pid);
    serial_write_string("\n");

    serial_write_string("[OS] [PF] cr3=");
    serial_write_uint64(paging_get_active_cr3());
    serial_write_string(" proc_cr3=");
    serial_write_uint64(process_get_current_cr3());
    serial_write_string("\n");
    serial_write_string("[OS] [PF] CR2: ");
    serial_write_uint64(cr2);
    serial_write_string("\n");
    serial_write_string("[OS] [PF] RIP: ");
    serial_write_uint64(rip);

    serial_write_string(" ref(serial_write_string)=");
    serial_write_uint64((uint64_t)(uintptr_t)&serial_write_string);
    serial_write_string("\n");
    serial_write_string("[OS] [PF] UserRSP: ");
    serial_write_uint64(user_rsp);
    serial_write_string("\n");
    serial_write_string("[OS] [PF] KernelRSP: ");
    serial_write_uint64(kernel_rsp);
    serial_write_string("\n");
    serial_write_string("[OS] [PF] RBP: ");
    serial_write_uint64(rbp);
    serial_write_string("\n");
    serial_write_string("[OS] [PF] Error: ");
    serial_write_uint64(error_code);
    serial_write_string("\n");

    serial_write_string("[OS] [PF] Access: ");
    serial_write_string((error_code & PF_WRITE) ? "write" : "read");
    serial_write_string(", mode: ");
    serial_write_string((error_code & PF_USER) ? "user" : "kernel");
    serial_write_string(", reserved: ");
    serial_write_string((error_code & PF_RSVD) ? "yes" : "no");
    serial_write_string(", exec: ");
    serial_write_string((error_code & PF_INSTR) ? "yes" : "no");
    serial_write_string("\n");

    {
        extern uint64_t paging_debug_leaf_pte(uint64_t cr3, uint64_t virt);
        uint64_t leaf = paging_debug_leaf_pte(process_get_current_cr3(), cr2);
        serial_write_string("[OS] [PF] pte=");
        serial_write_uint64(leaf);
        serial_write_string(" P=");
        serial_write_uint64(leaf & 1u);
        serial_write_string(" RW=");
        serial_write_uint64((leaf >> 1) & 1u);
        serial_write_string(" U=");
        serial_write_uint64((leaf >> 2) & 1u);
        serial_write_string(" EXT=");
        serial_write_uint64((leaf >> 10) & 1u);
        serial_write_string(" COW=");
        serial_write_uint64((leaf >> 11) & 1u);
        serial_write_string("\n");
    }

    if ((error_code & PF_USER)) {
        if (process_is_guard_page_fault(cr2)) {
            serial_write_string("[OS][PF] Guard page hit (stack/heap overflow) pid=");
            serial_write_uint32((uint32_t)pid);
            serial_write_string("\n");
        } else {
            serial_write_string("[OS] [PF] Terminating process pid=");
            serial_write_uint32((uint32_t)pid);
            serial_write_string(" (mode=user)\n");
        }

        uint64_t ustack[PANIC_STACK_DUMP_QWORDS];
        if (user_rsp >= 0x1000u && (user_rsp & 7u) == 0u &&
            process_user_buffer_is_valid((const void *)(uintptr_t)user_rsp,
                                         sizeof(ustack)) &&
            user_space_read(ustack, user_rsp, sizeof(ustack))) {
            serial_write_string("[OS] [PF] user stack:");
            for (int i = 0; i < PANIC_STACK_DUMP_QWORDS; ++i) {
                serial_write_string(" ");
                serial_write_uint64(ustack[i]);
            }
            serial_write_string("\n");

            if (cr2 < 0x1000u &&
                ((error_code & PF_INSTR) != 0u ||
                 (error_code & PF_WRITE) != 0u)) {
                static const char *const regname[15] = {
                    "r15", "r14", "r13", "r12", "r11", "r10", "r9", "r8",
                    "rbp", "rdi", "rsi", "rdx", "rcx", "rbx", "rax"
                };
                const uint64_t *kregs =
                    (const uint64_t *)(uintptr_t)(kernel_rsp + 8u);
                serial_write_string("[OS] [PF] fault-regs fsbase=");
                serial_write_uint64(hal_cpu_read_fs_base());
                serial_write_string("\n");
                serial_write_string("[OS] [PF] regs:");
                for (int i = 0; i < 15; ++i) {
                    serial_write_string(" ");
                    serial_write_string(regname[i]);
                    serial_write_string("=");
                    serial_write_uint64(kregs[i]);
                }
                serial_write_string("\n");
                uint8_t insn[16];
                if (process_user_buffer_is_valid((const void *)(uintptr_t)rip,
                                                 sizeof(insn)) &&
                    user_space_read(insn, rip, sizeof(insn))) {
                    serial_write_string("[OS] [PF] insn:");
                    for (uint32_t i = 0; i < 16u; ++i) {
                        serial_write_string(" ");
                        serial_write_uint64((uint64_t)insn[i]);
                    }
                    serial_write_string("\n");
                }
            }
        }

        {
            extern void process_record_page_fault(int32_t pid, uint64_t fault_addr,
                                                  uint64_t rip, uint32_t error_code,
                                                  int is_guard);
            process_record_page_fault(pid, cr2, rip, (uint32_t)error_code,
                                      process_is_guard_page_fault(cr2));
        }

        {
            extern int process_signal_deliver_fault_now(
                int32_t pid, int32_t signum, uint64_t fault_addr,
                uint64_t *kernel_regs, uint64_t *cpu_frame);
            const int32_t sigsegv = 11;
            uint64_t *kernel_regs = (uint64_t *)(uintptr_t)(kernel_rsp + 8u);
            uint64_t *cpu_frame = (uint64_t *)(uintptr_t)frame_rsp;
            if (pid >= 0 &&
                process_signal_deliver_fault_now(pid, sigsegv, cr2,
                                                 kernel_regs, cpu_frame)) {
                return 0;
            }
        }

        extern void process_debug_dump_pid(int32_t pid);
        if (pid >= 0) {
            process_debug_dump_pid(pid);
        }

        extern void process_exit_current_signaled(int32_t signum);
        if (pid >= 0 || process_get_current_tid() >= 0) {
            process_exit_current_signaled(11);
        } else {
            serial_write_string("[OS] [PF] no current thread on this CPU; "
                                "parking instead of panicking\n");
        }

        serial_write_string("[OS] [PF] Idle-waiting for scheduler...\n");

        while (!process_run_next_on_current_cpu()) {
            process_scheduler_idle_wait();
        }

        return -1;
    } else {

        {
            extern uint64_t paging_debug_leaf_pte(uint64_t cr3, uint64_t virt);
            extern uint32_t linux_heartbeat_last_num(int32_t pid);
            extern int filemap_addr_is_file_backed(int32_t pid, uint64_t addr);
            uint64_t pte = paging_debug_leaf_pte(process_get_current_cr3(), cr2);
            int32_t tid = process_get_current_tid();
            serial_write_string("[OS] [PF] kernel-mode at user addr: pte=");
            serial_write_uint64(pte);
            serial_write_string(" P=");
            serial_write_uint64(pte & 1u);
            serial_write_string(" RW=");
            serial_write_uint64((pte >> 1) & 1u);
            serial_write_string(" U=");
            serial_write_uint64((pte >> 2) & 1u);
            serial_write_string(" filebacked=");
            serial_write_uint64((uint64_t)(pid >= 0 ?
                filemap_addr_is_file_backed(pid, cr2) : -1));
            serial_write_string(" lastsys=");
            serial_write_uint64(tid >= 0 ? linux_heartbeat_last_num(tid) : 0xFFFFu);
            serial_write_string(" tid=");
            serial_write_uint64((uint64_t)(uint32_t)tid);
            serial_write_string("\n");
        }

        if (paging_addr_is_user(cr2) &&
            (pid >= 0 || process_get_current_tid() >= 0)) {
            serial_write_string("[OS] [PF] refused user buffer -> "
                                "terminating process\n");
            extern void process_exit_current_signaled(int32_t signum);
            process_exit_current_signaled(11  );
            while (!process_run_next_on_current_cpu()) {
                process_scheduler_idle_wait();
            }
            return -1;
        }

        kernel_panic("PAGE_FAULT", "Page fault in kernel mode");
        serial_write_string("[OS] [PF] Page fault in kernel mode, halting\n");
    }

    panic_exception("page_fault", 14, error_code, rip, frame_rsp, rbp, cr2);
    return -1;
}

void unregister_interrupt_handler(uint16_t irq)
{
    if (irq < MAX_IRQS) {
        irq_routines[irq] = 0;
    }
}

void set_exception_handler(uint16_t exception_num, void (*handler)(void))
{
    if (exception_num < 32) {
        set_interrupt_handler(exception_num, handler);
    }
}

void set_irq_handler(uint16_t irq, void (*handler)(void))
{
    if (irq < 16) {
        set_interrupt_handler((uint16_t)(32 + irq), handler);
    }
}
