#include "Compat/Linux/Linux_Registers.h"

#include "Core/Process/ProcessScheduler.h"
#include "Core/Syscall/Syscall.h"

#if defined(__aarch64__)
#include "CPU/Exception.h"
#endif

#include <string.h>

#define ERROR_IO      (-5)
#define ERROR_NO_NOTE (-22)
#define RESTART_LATER (-512)
#define NOT_A_CALL    (-38)

#if defined(__x86_64__)

#define USER_LIMIT        0x0000800000000000ull
#define FLAGS_FOR_USER    0x0000000000250DD5ull
#define FLAG_ALWAYS       0x0000000000000202ull
#define SYSCALL_BYTES     2u
#define USER_CODE_SEGMENT 0x33u
#define USER_DATA_SEGMENT 0x2Bu
#define MXCSR_AT          24u
#define MXCSR_USER        0x0000FFFFu

enum {
    R_R15, R_R14, R_R13, R_R12, R_RBP, R_RBX, R_R11, R_R10, R_R9, R_R8, R_RAX, R_RCX,
    R_RDX, R_RSI, R_RDI, R_ORIG_RAX, R_RIP, R_CS, R_EFLAGS, R_RSP, R_SS, R_FS_BASE,
    R_GS_BASE, R_DS, R_ES, R_FS, R_GS,
};

static uint64_t *frame_of(const process_t *proc)
{
    return (uint64_t *)(uintptr_t)proc->saved_rsp;
}

static bool is_rewound(const process_t *proc)
{
    return proc->trace.view == TRACE_VIEW_ENTRY || proc->trace.view == TRACE_VIEW_INTERRUPTED;
}

uint64_t linux_registers_place(const process_t *proc)
{
    return frame_of(proc)[SYSCALL_FRAME_RCX] + (is_rewound(proc) ? SYSCALL_BYTES : 0u);
}

uint64_t linux_registers_stack(const process_t *proc)
{
    return proc->saved_user_rsp;
}

int64_t linux_registers_result(const process_t *proc)
{
    return proc->trace.view == TRACE_VIEW_ENTRY         ? NOT_A_CALL
           : proc->trace.view == TRACE_VIEW_INTERRUPTED ? RESTART_LATER
                                                        : (int64_t)frame_of(proc)[SYSCALL_FRAME_RAX];
}

void linux_registers_read(process_t *proc, uint64_t words[LINUX_GENERAL_WORDS])
{
    const uint64_t *frame = frame_of(proc);
    const uint64_t flags = frame[SYSCALL_FRAME_R11];
    memset(words, 0, LINUX_GENERAL_WORDS * sizeof(uint64_t));
    words[R_R15] = frame[SYSCALL_FRAME_R15];
    words[R_R14] = frame[SYSCALL_FRAME_R14];
    words[R_R13] = frame[SYSCALL_FRAME_R13];
    words[R_R12] = frame[SYSCALL_FRAME_R12];
    words[R_RBP] = frame[SYSCALL_FRAME_RBP];
    words[R_RBX] = frame[SYSCALL_FRAME_RBX];
    words[R_R10] = frame[SYSCALL_FRAME_R10];
    words[R_R9] = frame[SYSCALL_FRAME_R9];
    words[R_R8] = frame[SYSCALL_FRAME_R8];
    words[R_RDX] = frame[SYSCALL_FRAME_RDX];
    words[R_RSI] = frame[SYSCALL_FRAME_RSI];
    words[R_RDI] = frame[SYSCALL_FRAME_RDI];
    words[R_RIP] = linux_registers_place(proc);
    words[R_R11] = proc->full_restore != 0u ? proc->full_r11 : flags;
    words[R_RCX] = proc->full_restore != 0u ? proc->full_rcx : words[R_RIP];
    words[R_RAX] = (uint64_t)linux_registers_result(proc);
    words[R_ORIG_RAX] = is_rewound(proc) ? frame[SYSCALL_FRAME_RAX]
                        : proc->trace.view == TRACE_VIEW_EXIT ? proc->trace.number : UINT64_MAX;
    words[R_CS] = USER_CODE_SEGMENT;
    words[R_SS] = USER_DATA_SEGMENT;
    words[R_EFLAGS] = flags;
    words[R_RSP] = proc->saved_user_rsp;
    words[R_FS_BASE] = proc->fs_base;
    words[R_GS_BASE] = proc->gs_base;
}

int32_t linux_registers_write(process_t *proc, const uint64_t words[LINUX_GENERAL_WORDS])
{
    if (words[R_RIP] >= USER_LIMIT || words[R_RSP] >= USER_LIMIT ||
        words[R_FS_BASE] >= USER_LIMIT || words[R_GS_BASE] >= USER_LIMIT) {
        return ERROR_IO;
    }
    uint64_t *frame = frame_of(proc);
    const bool calls_again = is_rewound(proc) && words[R_RIP] == linux_registers_place(proc) &&
                             (int64_t)words[R_RAX] == linux_registers_result(proc);
    frame[SYSCALL_FRAME_R15] = words[R_R15];
    frame[SYSCALL_FRAME_R14] = words[R_R14];
    frame[SYSCALL_FRAME_R13] = words[R_R13];
    frame[SYSCALL_FRAME_R12] = words[R_R12];
    frame[SYSCALL_FRAME_RBP] = words[R_RBP];
    frame[SYSCALL_FRAME_RBX] = words[R_RBX];
    frame[SYSCALL_FRAME_R10] = words[R_R10];
    frame[SYSCALL_FRAME_R9] = words[R_R9];
    frame[SYSCALL_FRAME_R8] = words[R_R8];
    frame[SYSCALL_FRAME_RDX] = words[R_RDX];
    frame[SYSCALL_FRAME_RSI] = words[R_RSI];
    frame[SYSCALL_FRAME_RDI] = words[R_RDI];
    frame[SYSCALL_FRAME_R11] = (words[R_EFLAGS] & FLAGS_FOR_USER) | FLAG_ALWAYS;
    if (calls_again) {
        frame[SYSCALL_FRAME_RAX] = words[R_ORIG_RAX];
    } else {
        frame[SYSCALL_FRAME_RAX] = words[R_RAX];
        frame[SYSCALL_FRAME_RCX] = words[R_RIP];
        proc->trace.view = is_rewound(proc) ? TRACE_VIEW_PLAIN : proc->trace.view;
        proc->full_restore = 1u;
    }
    proc->full_rcx = words[R_RCX];
    proc->full_r11 = words[R_R11];
    proc->saved_user_rsp = words[R_RSP];
    proc->fs_base = words[R_FS_BASE];
    proc->gs_base = words[R_GS_BASE];
    return 0;
}

int32_t linux_register_set_read(process_t *proc, uint32_t type, uint8_t *bytes, uint32_t *size)
{
    if (type == NOTE_PRSTATUS) {
        uint64_t words[LINUX_GENERAL_WORDS];
        linux_registers_read(proc, words);
        memcpy(bytes, words, sizeof(words));
        *size = sizeof(words);
        return 0;
    }
    if (type == NOTE_PRFPREG) {
        memcpy(bytes, proc->fpu_state, LINUX_FP_BYTES);
        *size = LINUX_FP_BYTES;
        return 0;
    }
    return ERROR_NO_NOTE;
}

int32_t linux_register_set_write(process_t *proc, uint32_t type, const uint8_t *bytes,
                                 uint32_t size)
{
    if (type == NOTE_PRSTATUS) {
        uint64_t words[LINUX_GENERAL_WORDS];
        linux_registers_read(proc, words);
        memcpy(words, bytes, size < sizeof(words) ? size : sizeof(words));
        return linux_registers_write(proc, words);
    }
    if (type == NOTE_PRFPREG && size == LINUX_FP_BYTES) {
        memcpy(proc->fpu_state, bytes, LINUX_FP_BYTES);
        uint32_t mxcsr;
        memcpy(&mxcsr, proc->fpu_state + MXCSR_AT, sizeof(mxcsr));
        mxcsr &= MXCSR_USER;
        memcpy(proc->fpu_state + MXCSR_AT, &mxcsr, sizeof(mxcsr));
        return 0;
    }
    return ERROR_NO_NOTE;
}

#else

#define SYSCALL_BYTES   4u
#define FLAGS_FOR_USER  0x00000000F0000000ull
#define FP_WORDS_BYTES  512u
#define FP_CONTROL_AT   520u
#define WORD_SP         31u
#define WORD_PC         32u
#define WORD_PSTATE     33u
#define DEBUG_BYTES     8u
#define DEBUG_ARCH_VERSION 6u

static arm64_exception_frame_t *frame_of(const process_t *proc)
{
    return (arm64_exception_frame_t *)(uintptr_t)proc->saved_rsp;
}

static bool is_rewound(const process_t *proc)
{
    return proc->trace.view == TRACE_VIEW_ENTRY || proc->trace.view == TRACE_VIEW_INTERRUPTED;
}

uint64_t linux_registers_place(const process_t *proc)
{
    return frame_of(proc)->elr_el1 + (is_rewound(proc) ? SYSCALL_BYTES : 0u);
}

uint64_t linux_registers_stack(const process_t *proc)
{
    return proc->saved_user_rsp;
}

int64_t linux_registers_result(const process_t *proc)
{
    return proc->trace.view == TRACE_VIEW_ENTRY         ? NOT_A_CALL
           : proc->trace.view == TRACE_VIEW_INTERRUPTED ? RESTART_LATER
                                                        : (int64_t)frame_of(proc)->x[0];
}

void linux_registers_read(process_t *proc, uint64_t words[LINUX_GENERAL_WORDS])
{
    const arm64_exception_frame_t *frame = frame_of(proc);
    memcpy(words, frame->x, sizeof(uint64_t) * WORD_SP);
    if (proc->trace.view == TRACE_VIEW_INTERRUPTED) {
        words[0] = (uint64_t)linux_registers_result(proc);
    }
    words[WORD_SP] = proc->saved_user_rsp;
    words[WORD_PC] = linux_registers_place(proc);
    words[WORD_PSTATE] = frame->spsr_el1 & FLAGS_FOR_USER;
}

int32_t linux_registers_write(process_t *proc, const uint64_t words[LINUX_GENERAL_WORDS])
{
    arm64_exception_frame_t *frame = frame_of(proc);
    const uint64_t first = frame->x[0];
    const bool interrupted = proc->trace.view == TRACE_VIEW_INTERRUPTED;
    const bool calls_again = is_rewound(proc) && words[WORD_PC] == linux_registers_place(proc) &&
                             (!interrupted ||
                              (int64_t)words[0] == linux_registers_result(proc));
    memcpy(frame->x, words, sizeof(uint64_t) * WORD_SP);
    if (calls_again) {
        frame->x[0] = interrupted ? first : words[0];
    } else {
        frame->elr_el1 = words[WORD_PC];
        proc->trace.view = is_rewound(proc) ? TRACE_VIEW_PLAIN : proc->trace.view;
    }
    frame->spsr_el1 = (frame->spsr_el1 & ~FLAGS_FOR_USER) | (words[WORD_PSTATE] & FLAGS_FOR_USER);
    frame->sp_el0 = words[WORD_SP];
    proc->saved_user_rsp = words[WORD_SP];
    return 0;
}

int32_t linux_register_set_read(process_t *proc, uint32_t type, uint8_t *bytes, uint32_t *size)
{
    uint64_t words[LINUX_GENERAL_WORDS];
    switch (type) {
    case NOTE_PRSTATUS:
        linux_registers_read(proc, words);
        memcpy(bytes, words, sizeof(words));
        *size = sizeof(words);
        return 0;
    case NOTE_PRFPREG:
        memset(bytes, 0, LINUX_FP_BYTES);
        memcpy(bytes, proc->fpu_state, FP_WORDS_BYTES);
        memcpy(bytes + FP_WORDS_BYTES, proc->fpu_state + FP_WORDS_BYTES, sizeof(uint32_t));
        memcpy(bytes + FP_WORDS_BYTES + sizeof(uint32_t), proc->fpu_state + FP_CONTROL_AT,
               sizeof(uint32_t));
        *size = LINUX_FP_BYTES;
        return 0;
    case NOTE_ARM_TLS:
        memcpy(bytes, &proc->fs_base, sizeof(proc->fs_base));
        *size = sizeof(proc->fs_base);
        return 0;
    case NOTE_ARM_SYSTEM_CALL: {
        const int32_t number = proc->trace.view == TRACE_VIEW_PLAIN ? -1
                                                                    : (int32_t)proc->trace.number;
        memcpy(bytes, &number, sizeof(number));
        *size = sizeof(number);
        return 0;
    }
    case NOTE_ARM_HW_BREAK:
    case NOTE_ARM_HW_WATCH:
        memset(bytes, 0, DEBUG_BYTES);
        bytes[1] = DEBUG_ARCH_VERSION;
        *size = DEBUG_BYTES;
        return 0;
    default:
        return ERROR_NO_NOTE;
    }
}

int32_t linux_register_set_write(process_t *proc, uint32_t type, const uint8_t *bytes,
                                 uint32_t size)
{
    uint64_t words[LINUX_GENERAL_WORDS];
    switch (type) {
    case NOTE_PRSTATUS:
        linux_registers_read(proc, words);
        memcpy(words, bytes, size < sizeof(words) ? size : sizeof(words));
        return linux_registers_write(proc, words);
    case NOTE_PRFPREG:
        if (size != LINUX_FP_BYTES) {
            return ERROR_NO_NOTE;
        }
        memcpy(proc->fpu_state, bytes, FP_WORDS_BYTES + sizeof(uint32_t));
        memcpy(proc->fpu_state + FP_CONTROL_AT, bytes + FP_WORDS_BYTES + sizeof(uint32_t),
               sizeof(uint32_t));
        return 0;
    case NOTE_ARM_TLS:
        if (size < sizeof(proc->fs_base)) {
            return ERROR_NO_NOTE;
        }
        memcpy(&proc->fs_base, bytes, sizeof(proc->fs_base));
        return 0;
    case NOTE_ARM_SYSTEM_CALL:
        if (size < sizeof(int32_t) || proc->trace.view != TRACE_VIEW_ENTRY) {
            return ERROR_NO_NOTE;
        }
        frame_of(proc)->x[8] = 0u;
        memcpy(&frame_of(proc)->x[8], bytes, sizeof(int32_t));
        return 0;
    default:
        return ERROR_NO_NOTE;
    }
}

#endif
