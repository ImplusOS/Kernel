BITS 64

%include "Arch/x86_64/cpu/Entry.inc"

section .entry.text progbits alloc exec nowrite align=16
global syscall_entry
global syscall_enter_user_from_frame
global isr_int80
extern syscall_dispatch
extern iret_exit
extern process_scheduler_clear_leaving_pid


%define USER_CS64   (0x28 | 3)
%define USER_DS     (0x20 | 3)

syscall_entry:
    swapgs

    mov [gs:PERCPU_USER_RSP], rsp
    cmp qword [rel g_kpti_user_bits], 0
    je .kernel_cr3
    mov rsp, cr3
    and rsp, CR3_KERNEL_MASK
    or  rsp, [rel g_kpti_noflush]
    mov cr3, rsp
.kernel_cr3:
    mov rsp, [gs:PERCPU_KERNEL_RSP]

    push r11
    push rcx
    push rbp
    push rbx
    push r15
    push r14
    push r13
    push r12
    push r10
    push r9
    push r8
    push rdi
    push rsi
    push rdx
    push rax

    mov rdi, rsp
    mov rsi, rax
    mov rdx, [rsp + 24]
    mov rcx, [rsp + 16]
    mov r8,  [rsp + 8]
    mov r9,  [rsp + 48]

    mov rax, [rsp + 40]
    mov r10, [rsp + 32]

    sub rsp, 8
    push rax
    push r10

    call syscall_dispatch
    jmp syscall_exit_common

isr_int80:
    swapgs
    cld
    mov [gs:PERCPU_FULL_RCX], rcx
    mov [gs:PERCPU_FULL_R11], r11
    mov rcx, [rsp + 0]
    mov r11, [rsp + 16]
    push rax
    mov rax, [rsp + 8 + 24]
    mov [gs:PERCPU_USER_RSP], rax
    cmp qword [rel g_kpti_user_bits], 0
    je .kernel_cr3
    mov rax, cr3
    and rax, CR3_KERNEL_MASK
    or  rax, [rel g_kpti_noflush]
    mov cr3, rax
.kernel_cr3:
    pop rax
    mov rsp, [gs:PERCPU_KERNEL_RSP]

    push r11
    push rcx
    push rbp
    push rbx
    push r15
    push r14
    push r13
    push r12
    push r10
    push r9
    push r8
    push rdi
    push rsi
    push rdx
    push rax

    mov qword [gs:PERCPU_FULL_RESTORE], 1
    mov qword [gs:PERCPU_INT80], 1

    mov rdi, rsp
    mov esi, eax
    mov edx, ebx
    mov ecx, [gs:PERCPU_FULL_RCX]
    mov r8d, [rsp + 1 * 8]
    mov r9d, [rsp + 2 * 8]
    mov eax, [rsp + 12 * 8]
    mov r10d, [rsp + 3 * 8]

    sub rsp, 8
    push rax
    push r10

    call syscall_dispatch

syscall_exit_common:
    mov rsp, rax

    sub rsp, 8
    call process_scheduler_clear_leaving_pid
    add rsp, 8

    cmp qword [gs:PERCPU_FULL_RESTORE], 0
    jne .full_restore
    cmp qword [gs:PERCPU_USER_CS], USER_CS64
    jne .full_restore

    ; sysret to a non-canonical rcx faults in ring 0 on the user's stack.
    ; Leave through iretq, which checks rip.
    mov rcx, [rsp + 13 * 8]
    mov r11, [rsp + 14 * 8]
    mov rax, rcx
    shr rax, 47
    jz .sysret_ok
    mov [gs:PERCPU_FULL_RCX], rcx
    mov [gs:PERCPU_FULL_R11], r11
    jmp .full_restore
.sysret_ok:

    pop rax
    pop rdx
    pop rsi
    pop rdi
    pop r8
    pop r9
    pop r10
    pop r12
    pop r13
    pop r14
    pop r15
    pop rbx
    pop rbp
    pop rcx
    pop r11

    cli
    cmp qword [rel g_kpti_user_bits], 0
    je .user_cr3
    mov rsp, cr3
    or  rsp, [rel g_kpti_user_bits]
    cmp qword [gs:PERCPU_USER_FLUSH], 0
    mov qword [gs:PERCPU_USER_FLUSH], 0
    jne .load_user_cr3
    or  rsp, [rel g_kpti_noflush]
.load_user_cr3:
    mov cr3, rsp
.user_cr3:
    mov rsp, [gs:PERCPU_USER_RSP]

    swapgs
    o64 sysret

.full_restore:
    mov qword [gs:PERCPU_FULL_RESTORE], 0
    mov r15, [rsp + 10 * 8]
    mov rbx, [rsp + 11 * 8]
    mov rbp, [rsp + 12 * 8]
    mov rcx, [rsp + 13 * 8]
    mov r11, [rsp + 14 * 8]
    mov rax, [gs:PERCPU_USER_RSP]
    mov [rsp + 10 * 8], rcx
    mov rdx, [gs:PERCPU_USER_CS]
    mov [rsp + 11 * 8], rdx
    mov [rsp + 12 * 8], r11
    mov [rsp + 13 * 8], rax
    mov rdx, [gs:PERCPU_USER_SS]
    mov [rsp + 14 * 8], rdx
    cmp qword [gs:PERCPU_USER_CS], USER_CS64
    je .full_restore_regs
    mov edx, USER_DS
    mov ds, dx
    mov es, dx
.full_restore_regs:
    mov rax, [rsp + 0 * 8]
    mov rdx, [rsp + 1 * 8]
    mov rsi, [rsp + 2 * 8]
    mov rdi, [rsp + 3 * 8]
    mov r8,  [rsp + 4 * 8]
    mov r9,  [rsp + 5 * 8]
    mov r10, [rsp + 6 * 8]
    mov r12, [rsp + 7 * 8]
    mov r13, [rsp + 8 * 8]
    mov r14, [rsp + 9 * 8]
    mov rcx, [gs:PERCPU_FULL_RCX]
    mov r11, [gs:PERCPU_FULL_R11]
    add rsp, 10 * 8
    jmp iret_exit

syscall_enter_user_from_frame:
    cli
    cld
    mov rbx, rdi
    mov r12, rsi

    mov rsp, rbx
    and rsp, ~0xF
    call process_scheduler_clear_leaving_pid
    mov rsp, rbx
    mov rsi, r12

    mov rax, [rbx + (13 * 8)]
    mov rdx, [rbx + (14 * 8)]

    push qword [gs:PERCPU_USER_SS]
    push rsi
    push rdx
    push qword [gs:PERCPU_USER_CS]
    push rax

    cmp qword [gs:PERCPU_USER_CS], USER_CS64
    je .enter_regs
    mov eax, USER_DS
    mov ds, ax
    mov es, ax
.enter_regs:
    mov rax, [rbx + (0 * 8)]
    mov rdx, [rbx + (1 * 8)]
    mov rsi, [rbx + (2 * 8)]
    mov rdi, [rbx + (3 * 8)]
    mov r8,  [rbx + (4 * 8)]
    mov r9,  [rbx + (5 * 8)]
    mov r10, [rbx + (6 * 8)]
    mov r12, [rbx + (7 * 8)]
    mov r13, [rbx + (8 * 8)]
    mov r14, [rbx + (9 * 8)]
    mov r15, [rbx + (10 * 8)]
    mov rbp, [rbx + (12 * 8)]
    mov rcx, [rbx + (13 * 8)]
    mov r11, [rbx + (14 * 8)]
    cmp qword [gs:PERCPU_FULL_RESTORE], 0
    je .enter_plain
    mov qword [gs:PERCPU_FULL_RESTORE], 0
    mov rcx, [gs:PERCPU_FULL_RCX]
    mov r11, [gs:PERCPU_FULL_R11]
.enter_plain:
    mov rbx, [rbx + (11 * 8)]

    jmp iret_exit

section .note.GNU-stack noalloc noexec nowrite progbits
