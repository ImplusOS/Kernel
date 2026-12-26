#include "Compat/Linux/Linux_FrontEnd.h"
#include "Compat/CompatRegistry.h"

#if defined(__x86_64__)

#define X64_ARCH_SET_GS 0x1001u
#define X64_ARCH_SET_FS 0x1002u
#define X64_ARCH_GET_FS 0x1003u
#define X64_ARCH_GET_GS 0x1004u

#define X64_SYSCALL_INSN_BYTES 2u

void linux_frame_set_result(uint64_t saved_rsp, uint8_t abi, int64_t value)
{
    uint64_t *frame = (uint64_t *)(uintptr_t)saved_rsp;

    frame[SYSCALL_FRAME_RAX] = abi == PROCESS_ABI_LINUX_I386 ?
        (uint64_t)(uint32_t)value : (uint64_t)value;
}

void linux_frame_restart(uint64_t saved_rsp, uint64_t num)
{
    uint64_t *frame = (uint64_t *)(uintptr_t)saved_rsp;
    frame[SYSCALL_FRAME_RAX] = num;
    frame[SYSCALL_FRAME_RCX] -= X64_SYSCALL_INSN_BYTES;
}

void linux_frame_wait_key(uint64_t saved_rsp, uint64_t *num, uint64_t *pc)
{
    const uint64_t *frame = (const uint64_t *)(uintptr_t)saved_rsp;
    *num = frame[SYSCALL_FRAME_RAX];
    *pc = frame[SYSCALL_FRAME_RCX];
}

int64_t syscall_arch_prctl(uint64_t code, uint64_t addr)
{
    uint64_t value;

    switch (code) {
    case X64_ARCH_SET_FS:
        process_set_current_fs_base(addr);
        return 0;
    case X64_ARCH_SET_GS:
        process_set_current_gs_base(addr);
        return 0;
    case X64_ARCH_GET_FS:
        value = process_get_current_fs_base();
        break;
    case X64_ARCH_GET_GS:
        value = process_get_current_gs_base();
        break;
    default:
        return LX_EINVAL;
    }
    return copy_to_user((void *)(uintptr_t)addr, &value, sizeof(value)) == 0u ?
        0 : LX_EFAULT;
}

int64_t linux_x64_clone_thread(uint64_t saved_rsp, uint64_t flags,
                               uint64_t stack, uint64_t parent_tid,
                               uint64_t child_tid, uint64_t tls,
                               uint64_t child_arg3, uint64_t child_arg4)
{
    if (stack == 0u) {
        return LX_EINVAL;
    }
    const uint64_t *frame = (const uint64_t *)(uintptr_t)saved_rsp;
    uint64_t return_rip = frame[SYSCALL_FRAME_RCX];
    if (return_rip < 0x1000u) {
        return LX_EFAULT;
    }
    int has_tls = (flags & LX_CLONE_SETTLS) != 0u;

    int32_t tid = process_create_thread_ex(return_rip, flags, stack,
                                           child_arg3, child_arg4,
                                           has_tls, tls, stack);
    if (tid < 0) {
        return LX_EAGAIN;
    }
    if ((flags & LX_CLONE_PARENT_SETTID) != 0u && parent_tid != 0u) {
        if (copy_to_user_trusted((void *)(uintptr_t)parent_tid,
                                 &tid, sizeof(tid)) != 0u) {
            (void)process_terminate(tid);
            return LX_EFAULT;
        }
    }
    if ((flags & LX_CLONE_CHILD_SETTID) != 0u && child_tid != 0u) {
        if (copy_to_user_trusted((void *)(uintptr_t)child_tid,
                                 &tid, sizeof(tid)) != 0u) {
            (void)process_terminate(tid);
            return LX_EFAULT;
        }
    }
    if ((flags & LX_CLONE_CHILD_CLEARTID) != 0u && child_tid != 0u) {
        (void)process_set_clear_child_tid_for(tid, child_tid);
    }
    return (int64_t)tid;
}

static uint64_t linux_x64_syscall_dispatch(uint64_t saved_rsp, uint64_t num,
                                           uint64_t a1, uint64_t a2,
                                           uint64_t a3, uint64_t a4,
                                           uint64_t a5, uint64_t a6)
{
    linux_call_t call = {
        .abi = PROCESS_ABI_LINUX,
        .orig_num = num,
    };
    uint64_t request_switch = linux_syscall_core(saved_rsp, &call, num,
                                                 a1, a2, a3, a4, a5, a6);
    if (!call.restarted) {
        linux_frame_set_result(saved_rsp, PROCESS_ABI_LINUX, call.result);
    }
    return request_switch;
}

static const compat_layer_t g_linux_x64_layer = {
    .abi = PROCESS_ABI_LINUX,
    .name = "Linux x86_64",
    .dispatch = linux_x64_syscall_dispatch,
};

void linux_x64_compat_layer_register(void)
{
    (void)compat_registry_register(&g_linux_x64_layer);
}

#else

int64_t syscall_arch_prctl(uint64_t code, uint64_t addr)
{
    (void)code;
    (void)addr;
    return LX_EINVAL;
}

int64_t linux_x64_clone_thread(uint64_t saved_rsp, uint64_t flags,
                               uint64_t stack, uint64_t parent_tid,
                               uint64_t child_tid, uint64_t tls,
                               uint64_t child_arg3, uint64_t child_arg4)
{
    (void)saved_rsp;
    (void)flags;
    (void)stack;
    (void)parent_tid;
    (void)child_tid;
    (void)tls;
    (void)child_arg3;
    (void)child_arg4;
    return LX_EINVAL;
}

void linux_x64_compat_layer_register(void)
{
}

#endif
