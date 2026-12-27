#include "Compat/Linux/Linux_Ptrace.h"

#include "Compat/Linux/Linux_CompatCore.h"
#include "Compat/Linux/Linux_Registers.h"
#include "Core/Process/ProcessMemory.h"
#include "Core/Process/ProcessScheduler.h"
#include "Core/Process/ProcessTrace.h"
#include "Core/Syscall/Syscall.h"
#include "Core/Usercopy/Usercopy.h"

#if defined(__aarch64__)
#include "CPU/Exception.h"
#endif

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#define ERROR_PERMISSION (-1)
#define ERROR_NO_PROCESS (-3)
#define ERROR_IO         (-5)
#define ERROR_NO_MEMORY  (-12)
#define ERROR_FAULT      (-14)
#define ERROR_INVALID    (-22)

#define REQUEST_TRACE_ME     0u
#define REQUEST_PEEK_TEXT    1u
#define REQUEST_PEEK_DATA    2u
#define REQUEST_PEEK_USER    3u
#define REQUEST_POKE_TEXT    4u
#define REQUEST_POKE_DATA    5u
#define REQUEST_POKE_USER    6u
#define REQUEST_CONT         7u
#define REQUEST_KILL         8u
#define REQUEST_STEP         9u
#define REQUEST_GET_REGS     12u
#define REQUEST_SET_REGS     13u
#define REQUEST_GET_FP_REGS  14u
#define REQUEST_SET_FP_REGS  15u
#define REQUEST_ATTACH       16u
#define REQUEST_DETACH       17u
#define REQUEST_SYSCALL      24u
#define REQUEST_SET_OPTIONS  0x4200u
#define REQUEST_GET_MESSAGE  0x4201u
#define REQUEST_GET_SIGINFO  0x4202u
#define REQUEST_SET_SIGINFO  0x4203u
#define REQUEST_GET_REG_SET  0x4204u
#define REQUEST_SET_REG_SET  0x4205u
#define REQUEST_SEIZE        0x4206u
#define REQUEST_INTERRUPT    0x4207u
#define REQUEST_LISTEN       0x4208u
#define REQUEST_GET_MASK     0x420Au
#define REQUEST_SET_MASK     0x420Bu
#define REQUEST_SYSCALL_INFO 0x420Eu

#define SIGNAL_KILL     9
#define SIGNAL_CHILD    17u
#define SIGINFO_BYTES   128u
#define USER_AREA_BYTES 912u
#define CODE_MASK       0x7F

#define CLONE_SIGNAL    0x000000FFu
#define CLONE_VFORK     0x00004000u
#define CLONE_THREAD    0x00010000u
#define CLONE_UNTRACED  0x00800000u

#define SYSCALL_INFO_NONE  0u
#define SYSCALL_INFO_ENTRY 1u
#define SYSCALL_INFO_EXIT  2u
#define ERROR_RANGE        4095

#define VECTORS_MAX  1024u
#define PIECE_BYTES  65536u

typedef struct {
    uint32_t type;
    uint32_t size;
    uint8_t bytes[LINUX_REGISTER_BYTES];
} register_set_t;

typedef struct {
    uint64_t base;
    uint64_t length;
} user_vector_t;

typedef struct {
    uint8_t operation;
    uint8_t padding[3];
    uint32_t arch;
    uint64_t place;
    uint64_t stack;
    union {
        struct {
            uint64_t number;
            uint64_t arguments[6];
        } entry;
        struct {
            int64_t value;
            uint8_t is_error;
        } exit;
    };
} syscall_info_t;

typedef struct {
    int32_t signum;
    process_siginfo_t info;
} signal_copy_t;

static bool to_user(uint64_t address, const void *bytes, uint64_t size)
{
    return copy_to_user((void *)(uintptr_t)address, bytes, size) == 0u;
}

static bool from_user(void *bytes, uint64_t address, uint64_t size)
{
    return copy_from_user(bytes, (const void *)(uintptr_t)address, size) == 0u;
}

static int32_t read_set(process_t *proc, void *context)
{
    register_set_t *set = context;
    return linux_register_set_read(proc, set->type, set->bytes, &set->size);
}

static int32_t write_set(process_t *proc, void *context)
{
    const register_set_t *set = context;
    return linux_register_set_write(proc, set->type, set->bytes, set->size);
}

static int64_t get_set(int32_t tid, uint32_t type, uint64_t address, uint64_t *size)
{
    register_set_t set = { .type = type };
    const int32_t rc = process_trace_with_stopped(tid, read_set, &set);
    if (rc != 0) {
        return rc;
    }
    *size = *size < set.size ? *size : set.size;
    return to_user(address, set.bytes, *size) ? 0 : ERROR_FAULT;
}

static int64_t put_set(int32_t tid, uint32_t type, uint64_t address, uint64_t size)
{
    register_set_t set = { .type = type };
    if (size > sizeof(set.bytes) || size % sizeof(uint32_t) != 0u) {
        return ERROR_INVALID;
    }
    set.size = (uint32_t)size;
    if (!from_user(set.bytes, address, size)) {
        return ERROR_FAULT;
    }
    return process_trace_with_stopped(tid, write_set, &set);
}

static int64_t transfer_set(int32_t tid, uint32_t type, uint64_t vector_at, bool writes)
{
    user_vector_t vector;
    if (!from_user(&vector, vector_at, sizeof(vector))) {
        return ERROR_FAULT;
    }
    const int64_t rc = writes ? put_set(tid, type, vector.base, vector.length)
                              : get_set(tid, type, vector.base, &vector.length);
    return rc == 0 && !to_user(vector_at, &vector, sizeof(vector)) ? ERROR_FAULT : rc;
}

static int32_t do_nothing(process_t *proc, void *context)
{
    (void)proc;
    (void)context;
    return 0;
}

static int64_t peek_word(int32_t tid, uint64_t address, uint64_t result_at)
{
    uint64_t word = 0;
    const int32_t rc = process_trace_with_stopped(tid, do_nothing, NULL);
    if (rc != 0) {
        return rc;
    }
    if (process_memory_read(tid, address, &word, sizeof(word)) != sizeof(word)) {
        return ERROR_IO;
    }
    return to_user(result_at, &word, sizeof(word)) ? 0 : ERROR_FAULT;
}

static int64_t poke_word(int32_t tid, uint64_t address, uint64_t word)
{
    const int32_t rc = process_trace_with_stopped(tid, do_nothing, NULL);
    if (rc != 0) {
        return rc;
    }
    return process_memory_write(tid, address, &word, sizeof(word), true) == sizeof(word)
               ? 0 : ERROR_IO;
}

#if defined(__x86_64__)
typedef struct {
    uint64_t index;
    uint64_t word;
} user_word_t;

static int32_t read_user_word(process_t *proc, void *context)
{
    user_word_t *wanted = context;
    uint64_t words[LINUX_GENERAL_WORDS];
    linux_registers_read(proc, words);
    wanted->word = wanted->index < LINUX_GENERAL_WORDS ? words[wanted->index] : 0u;
    return 0;
}

static int32_t write_user_word(process_t *proc, void *context)
{
    const user_word_t *wanted = context;
    uint64_t words[LINUX_GENERAL_WORDS];
    if (wanted->index >= LINUX_GENERAL_WORDS) {
        return wanted->word == 0u ? 0 : ERROR_IO;
    }
    linux_registers_read(proc, words);
    words[wanted->index] = wanted->word;
    return linux_registers_write(proc, words);
}

static int64_t user_area(uint64_t request, int32_t tid, uint64_t address, uint64_t data)
{
    user_word_t wanted = { .index = address / sizeof(uint64_t), .word = data };
    if (address % sizeof(uint64_t) != 0u || address >= USER_AREA_BYTES) {
        return ERROR_IO;
    }
    if (request == REQUEST_POKE_USER) {
        return process_trace_with_stopped(tid, write_user_word, &wanted);
    }
    const int32_t rc = process_trace_with_stopped(tid, read_user_word, &wanted);
    return rc != 0 ? rc : to_user(data, &wanted.word, sizeof(wanted.word)) ? 0 : ERROR_FAULT;
}
#endif

static int32_t read_message(process_t *proc, void *context)
{
    memcpy(context, &proc->trace.message, sizeof(uint64_t));
    return 0;
}

static int64_t get_message(int32_t tid, uint64_t result_at)
{
    uint64_t message = 0;
    const int32_t rc = process_trace_with_stopped(tid, read_message, &message);
    if (rc != 0) {
        return rc;
    }
    return to_user(result_at, &message, sizeof(message)) ? 0 : ERROR_FAULT;
}

static int32_t read_signal(process_t *proc, void *context)
{
    signal_copy_t *copy = context;
    if (proc->trace.group_stop != 0u) {
        return ERROR_INVALID;
    }
    copy->signum = proc->trace.code & CODE_MASK;
    copy->info = proc->trace.info;
    return 0;
}

static int32_t write_signal(process_t *proc, void *context)
{
    const signal_copy_t *copy = context;
    proc->trace.info = copy->info;
    return 0;
}

static int64_t get_signal(int32_t tid, uint64_t result_at)
{
    signal_copy_t copy;
    uint8_t raw[SIGINFO_BYTES] = { 0 };
    const int32_t rc = process_trace_with_stopped(tid, read_signal, &copy);
    if (rc != 0) {
        return rc;
    }
    memcpy(raw, &copy.signum, sizeof(copy.signum));
    memcpy(raw + 8, &copy.info.code, sizeof(copy.info.code));
    memcpy(raw + 16, &copy.info.pid, sizeof(copy.info.pid));
    memcpy(raw + 20, &copy.info.uid, sizeof(copy.info.uid));
    memcpy(raw + 24, &copy.info.value, sizeof(copy.info.value));
    return to_user(result_at, raw, sizeof(raw)) ? 0 : ERROR_FAULT;
}

static int64_t put_signal(int32_t tid, uint64_t address)
{
    signal_copy_t copy = { 0 };
    uint8_t raw[SIGINFO_BYTES];
    if (!from_user(raw, address, sizeof(raw))) {
        return ERROR_FAULT;
    }
    memcpy(&copy.info.code, raw + 8, sizeof(copy.info.code));
    memcpy(&copy.info.pid, raw + 16, sizeof(copy.info.pid));
    memcpy(&copy.info.uid, raw + 20, sizeof(copy.info.uid));
    memcpy(&copy.info.value, raw + 24, sizeof(copy.info.value));
    return process_trace_with_stopped(tid, write_signal, &copy);
}

static int32_t read_mask(process_t *proc, void *context)
{
    memcpy(context, &proc->signal_mask, sizeof(uint64_t));
    return 0;
}

static int32_t write_mask(process_t *proc, void *context)
{
    memcpy(&proc->signal_mask, context, sizeof(uint64_t));
    return 0;
}

static int64_t signal_mask(uint64_t request, int32_t tid, uint64_t size, uint64_t address)
{
    uint64_t mask = 0;
    if (size != sizeof(mask)) {
        return ERROR_INVALID;
    }
    if (request == REQUEST_SET_MASK) {
        return from_user(&mask, address, sizeof(mask))
                   ? process_trace_with_stopped(tid, write_mask, &mask) : ERROR_FAULT;
    }
    const int32_t rc = process_trace_with_stopped(tid, read_mask, &mask);
    return rc != 0 ? rc : to_user(address, &mask, sizeof(mask)) ? 0 : ERROR_FAULT;
}

static int32_t read_syscall_info(process_t *proc, void *context)
{
    syscall_info_t *info = context;
    info->arch = LINUX_AUDIT_ARCH;
    info->place = linux_registers_place(proc);
    info->stack = linux_registers_stack(proc);
    if (proc->trace.view == TRACE_VIEW_ENTRY) {
        info->operation = SYSCALL_INFO_ENTRY;
        info->entry.number = proc->trace.number;
        memcpy(info->entry.arguments, proc->trace.arguments, sizeof(info->entry.arguments));
    } else if (proc->trace.view != TRACE_VIEW_PLAIN) {
        info->operation = SYSCALL_INFO_EXIT;
        info->exit.value = linux_registers_result(proc);
        info->exit.is_error = info->exit.value < 0 && info->exit.value >= -ERROR_RANGE ? 1u : 0u;
    }
    return 0;
}

static int64_t get_syscall_info(int32_t tid, uint64_t size, uint64_t address)
{
    syscall_info_t info;
    memset(&info, 0, sizeof(info));
    const int32_t rc = process_trace_with_stopped(tid, read_syscall_info, &info);
    if (rc != 0) {
        return rc;
    }
    const uint64_t known = info.operation == SYSCALL_INFO_ENTRY  ? sizeof(info)
                           : info.operation == SYSCALL_INFO_EXIT ? offsetof(syscall_info_t, exit) + 9u
                                                                 : offsetof(syscall_info_t, entry);
    return to_user(address, &info, size < known ? size : known) ? (int64_t)known : ERROR_FAULT;
}

static int64_t end_traced(int32_t tid)
{
    const int32_t rc = process_trace_with_stopped(tid, do_nothing, NULL);
    return rc != 0 ? rc : process_signal_send(tid, SIGNAL_KILL, NULL, 1);
}

int64_t linux_ptrace(uint64_t request, uint64_t tid_arg, uint64_t address, uint64_t data)
{
    const int32_t tid = (int32_t)tid_arg;
    switch (request) {
    case REQUEST_TRACE_ME:     return process_trace_me();
    case REQUEST_ATTACH:       return process_trace_attach(tid, false, 0u);
    case REQUEST_SEIZE:
        return address != 0u ? ERROR_IO : process_trace_attach(tid, true, (uint32_t)data);
    case REQUEST_INTERRUPT:    return process_trace_interrupt(tid);
    case REQUEST_LISTEN:       return process_trace_listen(tid);
    case REQUEST_CONT:         return process_trace_resume(tid, TRACE_RUN, (int32_t)data);
    case REQUEST_SYSCALL:      return process_trace_resume(tid, TRACE_RUN_TO_SYSCALL, (int32_t)data);
    case REQUEST_STEP:         return process_trace_resume(tid, TRACE_RUN_ONE_STEP, (int32_t)data);
    case REQUEST_DETACH:       return process_trace_detach(tid, (int32_t)data);
    case REQUEST_KILL:         return end_traced(tid);
    case REQUEST_PEEK_TEXT:
    case REQUEST_PEEK_DATA:    return peek_word(tid, address, data);
    case REQUEST_POKE_TEXT:
    case REQUEST_POKE_DATA:    return poke_word(tid, address, data);
    case REQUEST_SET_OPTIONS:  return process_trace_set_options(tid, (uint32_t)data);
    case REQUEST_GET_MESSAGE:  return get_message(tid, data);
    case REQUEST_GET_SIGINFO:  return get_signal(tid, data);
    case REQUEST_SET_SIGINFO:  return put_signal(tid, data);
    case REQUEST_GET_MASK:
    case REQUEST_SET_MASK:     return signal_mask(request, tid, address, data);
    case REQUEST_GET_REG_SET:  return transfer_set(tid, (uint32_t)address, data, false);
    case REQUEST_SET_REG_SET:  return transfer_set(tid, (uint32_t)address, data, true);
    case REQUEST_SYSCALL_INFO: return get_syscall_info(tid, address, data);
#if defined(__x86_64__)
    case REQUEST_PEEK_USER:
    case REQUEST_POKE_USER:    return user_area(request, tid, address, data);
    case REQUEST_GET_REGS: {
        uint64_t size = LINUX_GENERAL_WORDS * sizeof(uint64_t);
        return get_set(tid, NOTE_PRSTATUS, data, &size);
    }
    case REQUEST_SET_REGS:
        return put_set(tid, NOTE_PRSTATUS, data, LINUX_GENERAL_WORDS * sizeof(uint64_t));
    case REQUEST_GET_FP_REGS: {
        uint64_t size = LINUX_FP_BYTES;
        return get_set(tid, NOTE_PRFPREG, data, &size);
    }
    case REQUEST_SET_FP_REGS:  return put_set(tid, NOTE_PRFPREG, data, LINUX_FP_BYTES);
#endif
    default:                   return ERROR_IO;
    }
}

static int64_t copy_piece(bool writes, int32_t pid, uint64_t local, uint64_t remote,
                          uint64_t size, uint8_t *bounce)
{
    if (writes) {
        return !from_user(bounce, local, size)
                   ? ERROR_FAULT : (int64_t)process_memory_write(pid, remote, bounce, size, false);
    }
    const uint64_t got = process_memory_read(pid, remote, bounce, size);
    return got != 0u && !to_user(local, bounce, got) ? ERROR_FAULT : (int64_t)got;
}

static int64_t copy_vectors(bool writes, int32_t pid, user_vector_t *local,
                            uint64_t local_count, user_vector_t *remote, uint64_t remote_count,
                            uint8_t *bounce)
{
    int64_t total = 0;
    uint64_t l = 0;
    uint64_t r = 0;
    while (l < local_count && r < remote_count) {
        uint64_t size = local[l].length < remote[r].length ? local[l].length : remote[r].length;
        size = size > PIECE_BYTES ? PIECE_BYTES : size;
        if (size != 0u) {
            const int64_t got = copy_piece(writes, pid, local[l].base, remote[r].base, size, bounce);
            total += got > 0 ? got : 0;
            if (got != (int64_t)size) {
                return total != 0 ? total : ERROR_FAULT;
            }
        }
        local[l].base += size;
        local[l].length -= size;
        remote[r].base += size;
        remote[r].length -= size;
        l += local[l].length == 0u ? 1u : 0u;
        r += remote[r].length == 0u ? 1u : 0u;
    }
    return total;
}

int64_t linux_process_vm(bool writes, uint64_t pid, uint64_t local, uint64_t local_count,
                         uint64_t remote, uint64_t remote_count, uint64_t flags)
{
    uint32_t uid = 0;
    if (flags != 0u || local_count > VECTORS_MAX || remote_count > VECTORS_MAX) {
        return ERROR_INVALID;
    }
    if (process_get_credentials((int32_t)pid, &uid, NULL) < 0) {
        return ERROR_NO_PROCESS;
    }
    if (!process_may_inspect((int32_t)pid)) {
        return ERROR_PERMISSION;
    }
    const uint64_t local_bytes = local_count * sizeof(user_vector_t);
    const uint64_t remote_bytes = remote_count * sizeof(user_vector_t);
    uint8_t *memory = malloc(PIECE_BYTES + local_bytes + remote_bytes);
    if (memory == NULL) {
        return ERROR_NO_MEMORY;
    }
    user_vector_t *mine = (user_vector_t *)(void *)(memory + PIECE_BYTES);
    user_vector_t *theirs = mine + local_count;
    const int64_t result =
        from_user(mine, local, local_bytes) && from_user(theirs, remote, remote_bytes)
            ? copy_vectors(writes, (int32_t)pid, mine, local_count, theirs, remote_count, memory)
            : ERROR_FAULT;
    free(memory);
    return result;
}

void linux_trace_expect_child(uint64_t clone_flags)
{
    process_trace_expect_child((clone_flags & CLONE_UNTRACED) != 0u ? 0
                               : (clone_flags & CLONE_VFORK) != 0u ? TRACE_EVENT_VFORK
                               : (clone_flags & CLONE_THREAD) == 0u &&
                                       (clone_flags & CLONE_SIGNAL) == SIGNAL_CHILD
                                   ? TRACE_EVENT_FORK : TRACE_EVENT_CLONE);
}

uint64_t linux_trace_place(uint64_t saved_rsp)
{
#if defined(__x86_64__)
    return ((const uint64_t *)(uintptr_t)saved_rsp)[SYSCALL_FRAME_RCX];
#else
    return ((const arm64_exception_frame_t *)(uintptr_t)saved_rsp)->elr_el1;
#endif
}

bool linux_trace_begins(uint64_t saved_rsp, uint64_t number, const uint64_t arguments[6])
{
    if (!process_trace_syscall_begins(number, arguments)) {
        return false;
    }
    linux_frame_restart(saved_rsp, number);
    return true;
}

void linux_trace_ended(uint64_t saved_rsp, uint64_t called_from)
{
#if defined(__x86_64__)
    const uint64_t rewound = called_from - 2u;
#else
    const uint64_t rewound = called_from - 4u;
#endif
    if (linux_trace_place(saved_rsp) != rewound) {
        process_trace_syscall_ended();
    }
}
