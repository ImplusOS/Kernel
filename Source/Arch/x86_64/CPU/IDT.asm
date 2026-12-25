BITS 64

%include "Arch/x86_64/CPU/Entry.inc"

global load_idt
global isr_default
global isr_irq0
global isr_page_fault
global isr_double_fault
global isr_nmi
global isr_general_protection
global isr_machine_check
global isr_tlb_shootdown
global isr_resched
global isr_driver_table
global isr_exc_0
global isr_exc_1
global isr_exc_3
global isr_exc_4
global isr_exc_5
global isr_exc_6
global isr_exc_7
global isr_exc_10
global isr_exc_11
global isr_exc_12
global isr_exc_16
global isr_exc_17
global isr_exc_19

extern double_fault_handler
extern nmi_handler
extern general_protection_fault_handler
extern machine_check_handler
extern page_fault_handler
extern irq_handler
extern smp_tlb_shootdown_handler
extern process_preempt_from_user_irq
extern cpu_exception_handler
extern resched_ipi_handler

%macro SAVE_REGS 0
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
%endmacro

%macro RESTORE_REGS 0
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
%endmacro

; First thing in every handler that can interrupt user mode. %1 is the offset of
; the saved CS: 8 without an error code, 16 with one, 24 with a vector as well.
; From user mode with isolation on, the frame arrives on the per-CPU entry stack
; under the user page tables; it is copied to the thread's kernel stack, where
; TSS.rsp0 puts it directly when isolation is off.
%macro ENTER 1
    cld
    test qword [rsp + %1], 3
    jz %%done
    swapgs
    cmp qword [rel g_kpti_user_bits], 0
    je %%done
    push rax
    mov rax, cr3
    and rax, CR3_KERNEL_MASK
    or  rax, [rel g_kpti_noflush]
    mov cr3, rax
    mov rax, rsp
    mov rsp, [gs:PERCPU_KERNEL_RSP]
%assign %%i (%1 / 8 + 4)
%rep (%1 / 8 + 4)
    push qword [rax + 8 * %%i]
%assign %%i %%i - 1
%endrep
    mov rax, [rax]
%%done:
%endmacro

; NMI, double fault and machine check never return. They can hit anywhere, also
; between a CR3 load and its swapgs, so neither GS nor CR3 can be told from the
; saved CS. The handlers get one large stack; a second CPU that dies meanwhile
; just stops.
%macro FATAL_ENTER 0
    cli
    cld
    mov r8, rdx
    mov ecx, 0xC0000101
    rdmsr
    test edx, edx
    js %%gs_ok
    swapgs
%%gs_ok:
    mov rdx, r8
    cmp qword [rel g_kpti_user_bits], 0
    je %%cr3_ok
    mov rax, cr3
    and rax, CR3_KERNEL_MASK
    mov cr3, rax
%%cr3_ok:
%endmacro

%macro FATAL_STACK 0
    mov eax, 1
    xchg eax, [rel fatal_stack_busy]
    test eax, eax
    jnz fatal_stop
    lea rsp, [rel fatal_stack_top]
%endmacro

SECTION .entry.text progbits alloc exec nowrite align=16

; Common way out for a frame at rsp: rip, cs, rflags, rsp, ss.
global iret_exit
iret_exit:
    cli
    test qword [rsp + 8], 3
    jz .iret

    ; iretq to a non-canonical rip faults in ring 0. No such address is
    ; mappable, so send the thread to 0 and let it fault in user mode.
    push rax
    mov rax, [rsp + 8]
    shr rax, 47
    jz .rip_ok
    mov qword [rsp + 8], 0
.rip_ok:
    pop rax

    cmp qword [rel g_kpti_user_bits], 0
    je .swapgs
    mov [gs:PERCPU_SCRATCH], rax
    mov rax, [gs:PERCPU_ENTRY_RSP]
    pop qword [rax - 40]
    pop qword [rax - 32]
    pop qword [rax - 24]
    pop qword [rax - 16]
    pop qword [rax - 8]
    lea rsp, [rax - 40]
    mov rax, cr3
    or  rax, [rel g_kpti_user_bits]
    cmp qword [gs:PERCPU_USER_FLUSH], 0
    mov qword [gs:PERCPU_USER_FLUSH], 0
    jne .load_user_cr3
    or  rax, [rel g_kpti_noflush]
.load_user_cr3:
    mov cr3, rax
    mov rax, [gs:PERCPU_SCRATCH]
.swapgs:
    swapgs
.iret:
    iretq

isr_default:
    ENTER 8
    SAVE_REGS

    mov al, 0x20
    out 0x20, al

    RESTORE_REGS
    jmp iret_exit

isr_irq0:
    ENTER 8
    SAVE_REGS

    mov rdi, 32
    call irq_handler

    test qword [rsp + 16 * 8], 3
    jz .irq0_no_preempt
    mov rdi, rsp
    call process_preempt_from_user_irq
.irq0_no_preempt:

    RESTORE_REGS
    jmp iret_exit

%assign driver_vector 64
%rep 64
isr_driver_%+driver_vector:
    push qword driver_vector
    jmp isr_driver_common
%assign driver_vector driver_vector + 1
%endrep

isr_driver_common:
    ENTER 16
    SAVE_REGS

    mov rdi, [rsp + 15 * 8]
    sub rsp, 8
    call irq_handler
    add rsp, 8

    RESTORE_REGS
    add rsp, 8
    jmp iret_exit

%macro EXC_NOERR 1
isr_exc_%1:
    push qword 0
    push qword %1
    jmp isr_exc_common
%endmacro

%macro EXC_ERR 1
isr_exc_%1:
    push qword %1
    jmp isr_exc_common
%endmacro

EXC_NOERR 0
EXC_NOERR 1
EXC_NOERR 3
EXC_NOERR 4
EXC_NOERR 5
EXC_NOERR 6
EXC_NOERR 7
EXC_ERR 10
EXC_ERR 11
EXC_ERR 12
EXC_NOERR 16
EXC_ERR 17
EXC_NOERR 19

isr_exc_common:
    ENTER 24
    SAVE_REGS

    mov rdi, rsp
    mov rsi, [rsp + 15 * 8]
    lea rdx, [rsp + 16 * 8]
    call cpu_exception_handler
    RESTORE_REGS
    add rsp, 16
    jmp iret_exit

isr_resched:
    ENTER 8
    SAVE_REGS
    call resched_ipi_handler
    test qword [rsp + 16 * 8], 3
    jz .resched_kernel
    mov rdi, rsp
    call process_preempt_from_user_irq
.resched_kernel:
    RESTORE_REGS
    jmp iret_exit

isr_tlb_shootdown:
    ENTER 8
    SAVE_REGS

    call smp_tlb_shootdown_handler

    RESTORE_REGS
    jmp iret_exit

isr_page_fault:
    cli
    ENTER 16
    SAVE_REGS
    sub rsp, 8

    mov rdi, [rsp + 16 * 8]
    mov rsi, [rsp + 17 * 8]
    lea rdx, [rsp + 16 * 8]
    mov rcx, rsp
    mov r8, cr2
    mov r9, rbp

    call page_fault_handler

    add rsp, 8
    test eax, eax
    jz .pf_resume

.pf_hang:
    sti
    hlt
    jmp .pf_hang

.pf_resume:
    RESTORE_REGS
    add rsp, 8
    jmp iret_exit

isr_double_fault:
    FATAL_ENTER
    mov rdi, [rsp]
    mov rsi, [rsp + 8]
    mov rdx, rsp
    mov rcx, rbp
    FATAL_STACK
    call double_fault_handler
    jmp fatal_stop

isr_nmi:
    FATAL_ENTER
    mov rdi, [rsp]
    mov rsi, rsp
    mov rdx, rbp
    FATAL_STACK
    call nmi_handler
    jmp fatal_stop

isr_general_protection:
    cli
    ENTER 16
    SAVE_REGS
    sub rsp, 8

    mov rdi, rsp
    add rdi, 8
    mov rsi, [rsp + 16 * 8]
    mov rdx, [rsp + 17 * 8]
    lea rcx, [rsp + 16 * 8]
    mov r8, rbp
    call general_protection_fault_handler

    add rsp, 8
    RESTORE_REGS
    add rsp, 8
    jmp iret_exit

isr_machine_check:
    FATAL_ENTER
    mov rdi, [rsp]
    mov rsi, rsp
    mov rdx, rbp
    FATAL_STACK
    call machine_check_handler

fatal_stop:
    cli
    hlt
    jmp fatal_stop

SECTION .bss
align 16
fatal_stack:
    resb 64 * 1024
fatal_stack_top:
fatal_stack_busy:
    resd 1

SECTION .text
load_idt:
    lidt [rdi]
    ret

SECTION .rodata
align 8
isr_driver_table:
%assign driver_vector 64
%rep 64
    dq isr_driver_%+driver_vector
%assign driver_vector driver_vector + 1
%endrep

section .note.GNU-stack noalloc noexec nowrite progbits
