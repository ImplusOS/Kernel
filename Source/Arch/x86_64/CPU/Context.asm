BITS 64

section .text
global x86_64_park_context
global x86_64_resume_context

x86_64_park_context:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov [rdi], rsp
    sub rsp, 8
    call rsi
    ud2

x86_64_resume_context:
    mov rsp, rdi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

section .note.GNU-stack noalloc noexec nowrite progbits
