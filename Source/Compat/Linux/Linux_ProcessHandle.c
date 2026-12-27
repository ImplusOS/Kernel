#include "Compat/Linux/Linux_ProcessHandle.h"

#include <stdio.h>
#include <string.h>

#include "Compat/Linux/Linux_FdTable.h"
#include "Compat/Linux/Syscall_LinuxCompat.h"
#include "Core/Memory/SharedMemory.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessMemory.h"
#include "Core/Process/ProcessScheduler.h"
#include "Core/Syscall/Syscall_Epoll.h"
#include "Core/Syscall/Syscall_File.h"
#include "Core/Syscall/Syscall_Socket.h"
#include "Core/Usercopy/Usercopy.h"
#include "Core/VFS/ProcFS.h"
#include "IPC/UnixSocket.h"
#include "Kernel/Status.h"

#define ERROR_PERMISSION (-1)
#define ERROR_NO_PROCESS (-3)
#define ERROR_BAD_FILE   (-9)
#define ERROR_FAULT      (-14)
#define ERROR_INVALID    (-22)
#define ERROR_NOT_ENTRY  (-2)
#define ERROR_TOO_MANY   (-24)
#define ERROR_NOT_TTY    (-25)

#define OPEN_READ_WRITE  02u
#define OPEN_NONBLOCK    04000u
#define OPEN_THREAD      0200u

#define SIGNAL_THREAD    1u
#define SIGNAL_PROCESS   2u
#define SIGNAL_GROUP     4u

#define IOCTL_TYPE       0xFFu
#define IOCTL_INFO       11u
#define IOCTL_READ_WRITE 3u
#define IOCTL_SIZE_MASK  0x3FFFu

#define INFO_PID         0x1u
#define INFO_CREDENTIALS 0x2u
#define INFO_EXIT        0x8u
#define INFO_FIRST_SIZE  64u

typedef struct {
    uint64_t mask;
    uint64_t cgroup;
    uint32_t pid;
    uint32_t process;
    uint32_t parent;
    uint32_t real_uid;
    uint32_t real_gid;
    uint32_t effective_uid;
    uint32_t effective_gid;
    uint32_t saved_uid;
    uint32_t saved_gid;
    uint32_t file_uid;
    uint32_t file_gid;
    int32_t  wait_status;
} info_t;

_Static_assert(sizeof(info_t) == INFO_FIRST_SIZE, "process info size");

typedef struct {
    int32_t  signum;
    int32_t  error;
    int32_t  code;
    int32_t  reserved;
    int32_t  pid;
    uint32_t uid;
    uint64_t value;
} siginfo_t;

static bool is_thread_descriptor(int32_t fd)
{
    return ((uint32_t)syscall_file_get_status_flags(fd) & OPEN_THREAD) != 0u;
}

static int64_t give(int32_t handle, uint32_t flags)
{
    const int32_t global = syscall_file_create_process(handle, OPEN_READ_WRITE | flags);
    if (global < 0) {
        return ERROR_TOO_MANY;
    }
    const int32_t fd = lxfd_install(global, 1, 0);
    if (fd < 0) {
        linux_close_number(global);
    }
    return fd;
}

int64_t linux_pidfd_give(int32_t handle, bool thread)
{
    return give(handle, thread ? OPEN_THREAD : 0u);
}

static int64_t open_process(int32_t pid, uint32_t flags)
{
    const int32_t handle = process_handle_open(pid, (flags & OPEN_THREAD) != 0u);
    switch (handle) {
        case OS_STATUS_NOT_FOUND:     return ERROR_NO_PROCESS;
        case OS_STATUS_INVALID_ARG:   return ERROR_NOT_ENTRY;
        case OS_STATUS_LIMIT_REACHED: return ERROR_TOO_MANY;
        default:                      return give(handle, flags);
    }
}

int64_t linux_pidfd_open(uint64_t pid, uint64_t flags)
{
    if ((flags & ~(uint64_t)(OPEN_NONBLOCK | OPEN_THREAD)) != 0u || (int32_t)pid <= 0) {
        return ERROR_INVALID;
    }
    return open_process(process_pid_from_current_view((int32_t)pid), (uint32_t)flags);
}

int64_t linux_pidfd_reserve(uint64_t number_ptr)
{
    int32_t number = 0;
    if (copy_from_user(&number, (const void *)(uintptr_t)number_ptr, sizeof(number)) != 0u ||
        copy_to_user((void *)(uintptr_t)number_ptr, &number, sizeof(number)) != 0u) {
        return ERROR_FAULT;
    }
    const int32_t handle = process_handle_of_current(false);
    const int64_t fd = handle != PROCESS_HANDLE_NONE ? give(handle, 0u) : ERROR_TOO_MANY;
    int32_t global = -1;
    if (fd >= 0 && lxfd_remove((int32_t)fd, &global) > 0) {
        linux_close_number(global);
    }
    return fd < 0 ? fd : 0;
}

int64_t linux_pidfd_give_child(int32_t pid, bool thread, uint64_t number_ptr)
{
    const int64_t fd = open_process(pid, thread ? OPEN_THREAD : 0u);
    const int32_t number = (int32_t)fd;
    if (fd >= 0 && copy_to_user((void *)(uintptr_t)number_ptr, &number, sizeof(number)) != 0u) {
        int32_t global = -1;
        if (lxfd_remove(number, &global) > 0) {
            linux_close_number(global);
        }
        return ERROR_FAULT;
    }
    return fd;
}

static int64_t find_target(uint64_t fd, int32_t *pid_out, bool *thread_out)
{
    const int32_t number = (int32_t)fd;
    if (number == LINUX_PIDFD_SELF_THREAD || number == LINUX_PIDFD_SELF_PROCESS) {
        *thread_out = number == LINUX_PIDFD_SELF_THREAD;
        *pid_out = *thread_out ? process_get_current_tid() : process_get_current_pid();
        return 0;
    }
    const int32_t handle = syscall_file_process_handle(number);
    if (handle != PROCESS_HANDLE_NONE) {
        *thread_out = is_thread_descriptor(number);
        *pid_out = process_handle_pid(handle);
        return *pid_out >= 0 ? 0 : ERROR_NO_PROCESS;
    }
    char path[256];
    *thread_out = false;
    if (syscall_file_get_dir_path(number, path, sizeof(path)) != 0 ||
        !procfs_is_process_folder(path, pid_out)) {
        return ERROR_BAD_FILE;
    }
    return *pid_out >= 0 ? 0 : ERROR_NO_PROCESS;
}

static int64_t read_siginfo(uint64_t info_ptr, int32_t signum, int32_t target,
                            process_siginfo_t *out)
{
    siginfo_t raw;
    if (copy_from_user(&raw, (const void *)(uintptr_t)info_ptr, sizeof(raw)) != 0u) {
        return ERROR_FAULT;
    }
    if (raw.signum != signum) {
        return ERROR_INVALID;
    }
    if (target != process_get_current_pid() && (raw.code >= 0 || raw.code == PROCESS_SI_TKILL)) {
        return ERROR_PERMISSION;
    }
    out->code = raw.code;
    out->pid = raw.pid;
    out->uid = raw.uid;
    out->value = raw.value;
    return 0;
}

int64_t linux_pidfd_send_signal(uint64_t fd, uint64_t signum, uint64_t info_ptr, uint64_t flags,
                                int32_t *target_out)
{
    if (flags != 0u && flags != SIGNAL_THREAD && flags != SIGNAL_PROCESS && flags != SIGNAL_GROUP) {
        return ERROR_INVALID;
    }
    int32_t pid = -1;
    bool thread = false;
    int64_t rc = find_target(fd, &pid, &thread);
    if (rc != 0) {
        return rc;
    }
    if (signum >= PROCESS_SIGNAL_MAX) {
        return ERROR_INVALID;
    }
    process_siginfo_t info;
    memset(&info, 0, sizeof(info));
    if (info_ptr != 0u) {
        rc = read_siginfo(info_ptr, (int32_t)signum, pid, &info);
        if (rc != 0) {
            return rc;
        }
    }
    if (flags == SIGNAL_GROUP) {
        return pid > 1 && process_signal_deliver_pgrp(-pid, (int32_t)signum) == 0
                   ? 0 : ERROR_NO_PROCESS;
    }
    if (!process_may_signal(pid)) {
        return ERROR_PERMISSION;
    }
    const bool whole = flags == SIGNAL_PROCESS || (flags == 0u && !thread);
    *target_out = pid;
    return process_signal_send(pid, (int32_t)signum, info_ptr != 0u ? &info : NULL, whole ? 1 : 0);
}

static int64_t share_number(int32_t global, int32_t from)
{
    const int32_t self = process_get_current_pid();
    if (unix_socket_fd_in_range(global)) {
        return unix_socket_share(global, from, self) ? global : ERROR_BAD_FILE;
    }
    if (syscall_eventfd_is_valid(global)) {
        syscall_eventfd_addref(global);
        return global;
    }
    if (syscall_epoll_is_valid(global)) {
        syscall_epoll_addref(global);
        return global;
    }
    if (syscall_socket_fd_in_range(global)) {
        return syscall_socket_share(global, from, self) ? global : ERROR_BAD_FILE;
    }
    if (syscall_file_pass_hold(global) < 0) {
        return ERROR_BAD_FILE;
    }
    const int32_t own = syscall_file_pass_adopt(global, self);
    const int32_t memory = own >= 0 ? syscall_memfd_shm_handle(own) : -1;
    if (memory >= 0) {
        (void)shared_memory_grant(memory, self);
    }
    return own >= 0 ? own : ERROR_BAD_FILE;
}

int64_t linux_pidfd_getfd(uint64_t fd, uint64_t number, uint64_t flags)
{
    process_handle_info_t info;
    if (flags != 0u) {
        return ERROR_INVALID;
    }
    if (!process_handle_describe(syscall_file_process_handle((int32_t)fd), &info)) {
        return ERROR_BAD_FILE;
    }
    if (info.state != PROCESS_HANDLE_RUNNING || !process_is_alive(info.pid)) {
        return ERROR_NO_PROCESS;
    }
    if (!process_may_inspect(info.pid)) {
        return ERROR_PERMISSION;
    }
    const int32_t global = lxfd_get_for(info.pid, (int32_t)number);
    if (global < 0) {
        return ERROR_BAD_FILE;
    }
    const bool known = global <= 2 || lxfd_count(global) != 0;
    const int64_t shared = known ? global : share_number(global, info.pid);
    if (shared < 0) {
        return shared;
    }
    const int32_t own = lxfd_install((int32_t)shared, 1, 0);
    if (own < 0 && !known) {
        linux_close_number((int32_t)shared);
    }
    return own;
}

static int64_t open_namespace(int32_t pid, uint32_t which)
{
    static const char *const names[] = {
        NULL, "cgroup", "ipc", "mnt", "net", "pid", "pid_for_children",
        "time", "time_for_children", "user", "uts",
    };
    char path[64];
    (void)snprintf(path, sizeof(path), "/proc/%d/ns/%s", (int)process_pid_as_seen_by_current(pid),
                   names[which]);
    if (!process_may_inspect(pid)) {
        return ERROR_PERMISSION;
    }
    const int32_t global = syscall_file_open_quietly(path, 0u);
    if (global < 0) {
        return ERROR_INVALID;
    }
    const int32_t fd = lxfd_install(global, 1, 0);
    if (fd < 0) {
        linux_close_number(global);
    }
    return fd;
}

static void describe_owner(int32_t pid, info_t *out)
{
    const int32_t parent = process_get_parent_pid(pid);
    const int32_t seen = parent > 0 ? process_pid_as_seen_by_current(parent) : 0;
    out->pid = (uint32_t)process_pid_as_seen_by_current(pid);
    out->process = (uint32_t)process_pid_as_seen_by_current(process_memory_owner_pid_of(pid));
    out->parent = (uint32_t)(seen > 0 ? seen : 0);
    process_ids_t ids = {0};
    (void)process_get_ids(pid, &ids);
    out->real_uid = ids.uid[0];
    out->real_gid = ids.gid[0];
    out->effective_uid = ids.uid[1];
    out->effective_gid = ids.gid[1];
    out->saved_uid = ids.uid[2];
    out->saved_gid = ids.gid[2];
    out->file_uid = ids.file_uid;
    out->file_gid = ids.file_gid;
    out->mask |= INFO_PID | INFO_CREDENTIALS;
}

static int64_t get_info(const process_handle_info_t *process, uint64_t arg, uint32_t size)
{
    info_t info;
    uint64_t wanted = 0u;
    if (arg == 0u || size < INFO_FIRST_SIZE) {
        return ERROR_INVALID;
    }
    if (copy_from_user(&wanted, (const void *)(uintptr_t)arg, sizeof(wanted)) != 0u) {
        return ERROR_FAULT;
    }
    memset(&info, 0, sizeof(info));
    if (process->state != PROCESS_HANDLE_COLLECTED) {
        describe_owner(process->pid, &info);
    } else if ((wanted & INFO_EXIT) != 0u) {
        info.mask = INFO_EXIT;
        info.wait_status = process->wait_status;
    } else {
        return ERROR_NO_PROCESS;
    }
    return copy_to_user((void *)(uintptr_t)arg, &info, sizeof(info)) != 0u ? ERROR_FAULT : 0;
}

int64_t linux_pidfd_ioctl(int32_t fd, uint64_t request, uint64_t arg)
{
    const uint32_t number = (uint32_t)request & 0xFFu;
    const uint32_t direction = (uint32_t)(request >> 30) & 3u;
    process_handle_info_t process;
    if (((request >> 8) & 0xFFu) != IOCTL_TYPE || number == 0u || number > IOCTL_INFO ||
        !process_handle_describe(syscall_file_process_handle(fd), &process)) {
        return ERROR_NOT_TTY;
    }
    if (number == IOCTL_INFO) {
        return direction == IOCTL_READ_WRITE
                   ? get_info(&process, arg, (uint32_t)(request >> 16) & IOCTL_SIZE_MASK)
                   : ERROR_NOT_TTY;
    }
    if (direction != 0u) {
        return ERROR_NOT_TTY;
    }
    if (arg != 0u) {
        return ERROR_INVALID;
    }
    return process.state == PROCESS_HANDLE_COLLECTED ? ERROR_NO_PROCESS
                                                     : open_namespace(process.pid, number);
}
