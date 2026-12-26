#include "Linux_Seccomp.h"

#include "Compat/Linux/Linux_CompatCore.h"
#include "Core/Hardening/Audit.h"
#include "Core/Hardening/Seccomp.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Usercopy/Usercopy.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

#define ARCH_X86_64  0xC000003Eu
#define ARCH_AARCH64 0xC00000B7u
#define ARCH_I386    0x40000003u

#define EPERM_  (-1)
#define ESRCH_  (-3)
#define ENOMEM_ (-12)
#define EACCES_ (-13)
#define EFAULT_ (-14)
#define EINVAL_ (-22)
#define ENOSYS_ (-38)
#define EOPNOTSUPP_ (-95)

#define SET_MODE_STRICT  0u
#define SET_MODE_FILTER  1u
#define GET_ACTION_AVAIL 2u

#define FLAG_TSYNC       1u
#define FLAG_LOG         2u
#define FLAG_SPEC_ALLOW  4u
#define FLAG_TSYNC_ESRCH 16u

#define SIGNAL_KILL 9
#define SIGNAL_SYS  31
#define SYS_SECCOMP 1
#define ERRNO_MAX   4095u

static uint32_t audit_arch(uint8_t abi)
{
    return abi == PROCESS_ABI_LINUX_ARM64 ? ARCH_AARCH64 :
           abi == PROCESS_ABI_LINUX_I386 ? ARCH_I386 : ARCH_X86_64;
}

static bool strict_mode_allows(uint8_t abi, uint64_t number)
{
    static const uint8_t numbers[3][4] = {
        {0u, 1u, 60u, 15u},
        {3u, 4u, 1u, 173u},
        {63u, 64u, 93u, 139u},
    };
    const uint8_t *allowed = numbers[abi == PROCESS_ABI_LINUX_ARM64 ? 2 :
                                     abi == PROCESS_ABI_LINUX_I386 ? 1 : 0];
    for (uint32_t i = 0u; i < 4u; ++i) {
        if (number == allowed[i]) return true;
    }
    return false;
}

static void raise_trap(uint8_t abi, const seccomp_data_t *data, uint32_t verdict, bool fatal)
{
    if (fatal) {
        char object[96];
        snprintf(object, sizeof(object), "seccomp filter, call=%d arch=0x%x arg0=0x%llx",
                 (int)data->number, (unsigned)data->arch, (unsigned long long)data->args[0]);
        audit_denied("system call", object);
    }
    process_siginfo_t info = {
        .code = SYS_SECCOMP,
        .errnum = (int32_t)(verdict & SECCOMP_RET_DATA),
        .pid = (int32_t)(uint32_t)data->ip,
        .uid = (uint32_t)(data->ip >> 32),
        .value = (uint32_t)data->number | (uint64_t)data->arch << 32,
    };
    if (abi == PROCESS_ABI_LINUX_I386) {
        info.uid = (uint32_t)data->number;
        info.value = data->arch;
    }
    process_signal_force_current(SIGNAL_SYS, &info, fatal);
}

bool linux_seccomp_allows(uint64_t saved_rsp, uint8_t abi, uint64_t number,
                          const uint64_t args[6])
{
    const uint8_t mode = process_seccomp_mode();
    if (mode == SECCOMP_MODE_OFF) return true;
    if (mode == SECCOMP_MODE_STRICT) {
        if (strict_mode_allows(abi, number)) return true;
        audit_denied("system call", "seccomp strict mode");
        process_signal_force_current(SIGNAL_KILL, NULL, true);
        return false;
    }
    uint64_t unused, ip = 0u;
    linux_frame_wait_key(saved_rsp, &unused, &ip);
    seccomp_data_t data = {
        .number = (int32_t)number,
        .arch = audit_arch(abi),
        .ip = abi == PROCESS_ABI_LINUX_I386 ? (uint32_t)ip : ip,
    };
    for (uint32_t i = 0u; i < 6u; ++i) {
        data.args[i] = abi == PROCESS_ABI_LINUX_I386 ? (uint32_t)args[i] : args[i];
    }
    const uint32_t verdict = seccomp_filter_run(process_seccomp_filter(), &data);
    const uint32_t value = verdict & SECCOMP_RET_DATA;
    switch (verdict & SECCOMP_RET_ACTION) {
    case SECCOMP_RET_ALLOW:
        return true;
    case SECCOMP_RET_LOG:
        audit_denied("system call", "logged by a seccomp filter, but allowed");
        return true;
    case SECCOMP_RET_ERRNO:
        linux_frame_set_result(saved_rsp, abi, -(int64_t)(value > ERRNO_MAX ? ERRNO_MAX : value));
        return false;
    case SECCOMP_RET_TRACE:
    case SECCOMP_RET_USER_NOTIF:
        linux_frame_set_result(saved_rsp, abi, ENOSYS_);
        return false;
    case SECCOMP_RET_TRAP:
        raise_trap(abi, &data, verdict, false);
        return false;
    default:
        raise_trap(abi, &data, verdict, true);
        return false;
    }
}

static int64_t read_program(uint64_t argument, seccomp_insn_t **program_out, uint32_t *count_out)
{
    struct {
        uint16_t count;
        uint16_t padding[3];
        uint64_t program;
    } wide = {0};
    if (PROCESS_ABI_IS_COMPAT32(process_get_current_abi_mode())) {
        struct {
            uint16_t count;
            uint16_t padding;
            uint32_t program;
        } narrow;
        if (copy_from_user(&narrow, (const void *)(uintptr_t)argument, sizeof(narrow)) != 0u) {
            return EFAULT_;
        }
        wide.count = narrow.count;
        wide.program = narrow.program;
    } else if (copy_from_user(&wide, (const void *)(uintptr_t)argument, sizeof(wide)) != 0u) {
        return EFAULT_;
    }
    if (wide.count == 0u || wide.count > SECCOMP_FILTER_MAX_INSNS) return EINVAL_;
    const uint64_t bytes = (uint64_t)wide.count * sizeof(seccomp_insn_t);
    seccomp_insn_t *program = (seccomp_insn_t *)malloc((size_t)bytes);
    if (program == NULL) return ENOMEM_;
    const bool copied = copy_from_user(program, (const void *)(uintptr_t)wide.program, bytes) == 0u;
    if (!copied || !seccomp_program_is_valid(program, wide.count)) {
        free(program);
        return copied ? EINVAL_ : EFAULT_;
    }
    *program_out = program;
    *count_out = wide.count;
    return 0;
}

static int64_t install_filter(uint64_t flags, uint64_t argument)
{
    if ((flags & ~(uint64_t)(FLAG_TSYNC | FLAG_LOG | FLAG_SPEC_ALLOW | FLAG_TSYNC_ESRCH)) != 0u) {
        return EINVAL_;
    }
    if (!process_no_new_privs() && process_access_uid(process_get_current_pid()) != 0u) {
        return EACCES_;
    }
    seccomp_insn_t *program = NULL;
    uint32_t count = 0u;
    const int64_t rc = read_program(argument, &program, &count);
    if (rc < 0) return rc;
    seccomp_filter_t *previous = process_seccomp_filter();
    seccomp_filter_t *filter = seccomp_filter_total(previous) + count > SECCOMP_CHAIN_MAX_INSNS ?
        NULL : seccomp_filter_create(program, count, previous);
    free(program);
    if (filter == NULL) return ENOMEM_;
    const int32_t blocker = process_seccomp_install(filter, (flags & FLAG_TSYNC) != 0u);
    if (blocker == 0) return 0;
    seccomp_filter_drop(filter);
    return blocker < 0 ? EINVAL_ : (flags & FLAG_TSYNC_ESRCH) != 0u ? ESRCH_ : blocker;
}

int64_t linux_seccomp(uint64_t operation, uint64_t flags, uint64_t argument)
{
    switch (operation) {
    case SET_MODE_STRICT:
        return flags == 0u && argument == 0u && process_seccomp_set_strict() == 0 ? 0 : EINVAL_;
    case SET_MODE_FILTER:
        return install_filter(flags, argument);
    case GET_ACTION_AVAIL: {
        uint32_t action;
        if (flags != 0u) return EINVAL_;
        if (copy_from_user(&action, (const void *)(uintptr_t)argument, sizeof(action)) != 0u) {
            return EFAULT_;
        }
        return action == SECCOMP_RET_KILL_PROCESS || action == SECCOMP_RET_KILL_THREAD ||
               action == SECCOMP_RET_TRAP || action == SECCOMP_RET_ERRNO ||
               action == SECCOMP_RET_LOG || action == SECCOMP_RET_ALLOW ? 0 : EOPNOTSUPP_;
    }
    default:
        return EINVAL_;
    }
}

int64_t linux_seccomp_mode(void)
{
    return process_seccomp_mode();
}

int64_t linux_no_new_privs(uint64_t option, uint64_t arg2, uint64_t arg3, uint64_t arg4,
                           uint64_t arg5)
{
    const bool set = option == 38u;
    if (arg2 != (set ? 1u : 0u) || arg3 != 0u || arg4 != 0u || arg5 != 0u) return EINVAL_;
    if (!set) return process_no_new_privs() ? 1 : 0;
    process_set_no_new_privs();
    return 0;
}
