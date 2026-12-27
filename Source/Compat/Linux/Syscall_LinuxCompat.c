#include "Network/Ethernet/Ethernet.h"
#include "Core/VFS/CgroupFS.h"
#include "Core/Process/Cgroup.h"
#include "Network/IPv6/IPv6.h"
#include "Network/IPv6/NetAddress.h"
#include "Network/Interface.h"
#include "Core/Power/PowerManager.h"
#include "Network/TCP/TCP.h"
#include "Core/Sound/ALSA.h"
#include "Core/DRM/DRM_Kms.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#include "Compat/Linux/Syscall_LinuxCompat.h"
#include "Compat/Linux/Linux_CompatCore.h"
#include "Compat/Linux/SysvShm.h"
#include "Compat/Linux/Linux_NetIf.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessMemory.h"
#include "Core/Process/ProcessScheduler.h"
#include "Core/Syscall/Syscall_File.h"
#include "Core/Syscall/FileLock.h"
#include "Core/Syscall/Syscall_Socket.h"
#include "Core/Syscall/Syscall_Epoll.h"
#include "Core/Syscall/Syscall_Clock.h"
#include "Core/Syscall/Syscall_Futex.h"
#include "Core/Syscall/Poll_Wait.h"
#include "Core/Syscall/Syscall_VM.h"
#include "Core/Syscall/Syscall.h"
#include "Compat/Linux/Linux_Capability.h"
#include "Compat/Linux/Linux_Seccomp.h"
#include "Core/Memory/Vma.h"
#include "Core/Memory/SharedFile.h"
#include "Core/Memory/SharedMemory.h"
#include "Core/Debug/FlightRec.h"
#include "Core/Memory/FileMap.h"
#include "Core/Timer/Timer.h"
#include "Core/Usercopy/Usercopy.h"
#include "Compat/Linux/Linux_Mount.h"
#include "Compat/Linux/Linux_Ptrace.h"
#include "Core/Process/ProcessTrace.h"
#include "Compat/Linux/Linux_Timers.h"
#include "Core/Process/ProcessTimers.h"
#include "Core/VFS/Fuse/FuseFS.h"
#include "Core/VFS/MountTable.h"
#include "Core/VFS/BlockFS.h"
#include "Core/VFS/VFS.h"
#include "Core/VFS/MemfdFS.h"
#include "Core/VFS/VFS_Access.h"
#include "Core/VFS/FsNotify.h"
#include "Core/VFS/DevFS.h"
#include "Core/VFS/ProcFS.h"
#include "IPC/UnixSocket.h"
#include "Compat/Linux/Linux_FdTable.h"
#include "Crypto/Crypto.h"
#include "Compat/Linux/Linux_Fanotify.h"
#include "Compat/Linux/Linux_ProcessHandle.h"
#include "Core/Random/Random.h"
#include "Compat/Linux/Linux_Limits.h"
#include "Compat/Linux/Linux_Bpf.h"
#include "Core/Ebpf/EbpfCgroup.h"
#include "Compat/Linux/Linux_Numa.h"
#include "Compat/Linux/Linux_Perf.h"
#include "Compat/Linux/Linux_Uring.h"
#include "Core/Perf/PerfEvents.h"
#include "Debug/Serial/Serial.h"
#include "Kernel/Config.h"

int64_t write(int fd, const void *buf, uint64_t count);
#include "Kernel/Status.h"
#include "MMU/Paging.h"
#include "MemoryManagement/Memory.h"
#include "SMP/SMP.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Memory/Swap.h"

#define LINUX_EBADF  (-9LL)
#define LINUX_ENOMEM (-12LL)
#define LINUX_EFAULT (-14LL)
#define LINUX_EBUSY  (-16LL)
#define LINUX_ENODEV (-19LL)
#define LINUX_EINVAL (-22LL)
#define LINUX_ESPIPE (-29LL)
#define LINUX_EROFS  (-30LL)
#define LINUX_ESRCH  (-3LL)
#define LINUX_ENODATA (-61LL)
#define LINUX_ENOTSUP (-95LL)
#define LINUX_ENOTCONN (-107LL)
#define LINUX_ECONNREFUSED (-111LL)
#define LINUX_EADDRINUSE (-98LL)
#define LINUX_ENOTTY (-25LL)
#define LINUX_EINPROGRESS (-115LL)
#define LINUX_EALREADY (-114LL)
#define LINUX_ACCEPT4_FLAGS 0x80800u

#define LINUX_RSEQ_FLAG_UNREGISTER 1u

#define LINUX_RLIM_INFINITY  (~0ULL)

#define LINUX_F_DUPFD  0
#define LINUX_F_GETFD  1
#define LINUX_F_SETFD  2
#define LINUX_F_GETFL  3
#define LINUX_F_ADD_SEALS 1033
#define LINUX_F_GET_SEALS 1034
#define LINUX_F_SETFL  4
#define LINUX_F_DUPFD_CLOEXEC 1030

#define LINUX_F_GETLK      5
#define LINUX_F_SETLK      6
#define LINUX_F_SETLKW     7
#define LINUX_F_OFD_GETLK  36
#define LINUX_F_OFD_SETLK  37
#define LINUX_F_OFD_SETLKW 38
#define LINUX_F_RDLCK      0
#define LINUX_F_WRLCK      1
#define LINUX_F_UNLCK      2

typedef struct {
    int16_t l_type;
    int16_t l_whence;
    int32_t __pad;
    int64_t l_start;
    int64_t l_len;
    int32_t l_pid;
    int32_t __pad2;
} linux_flock_t;
#define LINUX_FD_CLOEXEC 1u

#define LINUX_FIONREAD 0x541Bu
#define LINUX_SIOCOUTQ 0x5411u
#define LINUX_FIONBIO  0x5421u

typedef struct {
    uint64_t base;
    uint64_t length;
} linux_iovec_t;

static int64_t linux_inet_readv(int32_t fd, uint64_t iov, int32_t iovcnt);
static int64_t linux_inet_writev(int32_t fd, uint64_t iov, int32_t iovcnt);
static int64_t linux_unix_vector(int32_t fd, uint64_t iov, int32_t iovcnt, int sending);

typedef struct {
    uint64_t handler;
    uint64_t flags;
    uint64_t restorer;
    uint64_t mask;
} linux_sigaction_t;

int64_t syscall_gettid(void)
{
    return (int64_t)process_get_current_tid();
}

int64_t syscall_set_tid_address(uint64_t tidptr)
{
    int rc = process_set_clear_child_tid(tidptr);
    if (rc < 0) return rc;
    return syscall_gettid();
}

static int linux_sched_pid_is_self(uint64_t pid);

int64_t syscall_prlimit64(uint64_t pid, uint64_t resource, uint64_t new_limit, uint64_t old_limit)
{
    return linux_sched_pid_is_self(pid) ? linux_limit(resource, new_limit, old_limit)
                                        : LINUX_ESRCH;
}

int64_t syscall_getrandom(uint64_t buffer, uint64_t length, uint64_t flags)
{
    if ((flags & ~3u) != 0u) return LINUX_EINVAL;
    if (length == 0u) return 0;
    if (buffer == 0u ||
        !process_user_buffer_is_valid((void *)(uintptr_t)buffer, length)) {
        return LINUX_EFAULT;
    }

    uint8_t random[64];
    uint64_t produced = 0u;
    while (produced < length) {
        uint64_t chunk = length - produced;
        if (chunk > sizeof(random)) chunk = sizeof(random);
        kernel_random_bytes(random, (size_t)chunk);
        if (copy_to_user_trusted((uint8_t *)(uintptr_t)buffer + produced,
                                 random, chunk) != 0u) {
            memset(random, 0, sizeof(random));
            return produced != 0u ? (int64_t)produced : LINUX_EFAULT;
        }
        produced += chunk;
    }
    memset(random, 0, sizeof(random));
    return (int64_t)produced;
}

int64_t syscall_readv(int32_t fd, uint64_t iov, int32_t iovcnt)
{
    if (iovcnt < 0 || iovcnt > 1024 || (iovcnt != 0 && iov == 0u)) {
        return LINUX_EINVAL;
    }
    uint8_t chunk[4096];
    uint64_t total = 0;

    if (unix_socket_fd_in_range(fd)) {
        return linux_unix_vector(fd, iov, iovcnt, 0);
    }

    if (syscall_socket_fd_in_range(fd)) {
        return linux_inet_readv(fd, iov, iovcnt);
    }

    int stdio_is_console = (fd <= 2) &&
                           (syscall_file_get_file_info(fd, NULL, NULL) != 0);

    for (int32_t index = 0; index < iovcnt; ++index) {
        linux_iovec_t vector;
        if (copy_from_user(&vector,
                           (const linux_iovec_t *)(uintptr_t)iov + index,
                           sizeof(vector)) != 0u) {
            return total != 0u ? (int64_t)total : LINUX_EFAULT;
        }
        if (vector.length != 0u &&
            !process_user_buffer_is_valid((void *)(uintptr_t)vector.base,
                                          vector.length)) {
            return total != 0u ? (int64_t)total : LINUX_EFAULT;
        }
        uint64_t offset = 0;
        while (offset < vector.length) {
            uint64_t want = vector.length - offset;
            if (want > sizeof(chunk)) want = sizeof(chunk);
            if (stdio_is_console) {
                return (int64_t)total;
            }
            int64_t count = syscall_file_read(fd, chunk, want);
            if (count < 0) return total != 0u ? (int64_t)total : count;
            if (count == 0) return (int64_t)total;
            if (copy_to_user_trusted((uint8_t *)(uintptr_t)vector.base + offset,
                                     chunk, (uint64_t)count) != 0u) {
                return total != 0u ? (int64_t)total : LINUX_EFAULT;
            }
            offset += (uint64_t)count;
            total += (uint64_t)count;
            if ((uint64_t)count < want) return (int64_t)total;
        }
    }
    return (int64_t)total;
}

static int64_t linux_writev_from(int32_t fd, uint64_t iov, int32_t iovcnt,
                                 uint64_t skip);

int64_t syscall_writev(int32_t fd, uint64_t iov, int32_t iovcnt)
{
    return linux_writev_from(fd, iov, iovcnt, 0u);
}

#define LINUX_MESSAGE_MAX (64ULL * 1024ULL)

static int64_t linux_writev_message(int32_t fd, uint64_t iov, int32_t iovcnt)
{
    uint8_t *message = (uint8_t *)malloc(LINUX_MESSAGE_MAX);
    if (message == NULL) {
        return LINUX_ENOMEM;
    }
    uint64_t size = 0u;
    int64_t rc = 0;
    for (int32_t index = 0; index < iovcnt && rc == 0; ++index) {
        linux_iovec_t vector;
        if (copy_from_user(&vector, (const linux_iovec_t *)(uintptr_t)iov + index,
                           sizeof(vector)) != 0u) {
            rc = LINUX_EFAULT;
        } else if (vector.length > LINUX_MESSAGE_MAX - size) {
            rc = LINUX_EINVAL;
        } else if (copy_from_user(message + size, (const void *)(uintptr_t)vector.base,
                                  vector.length) != 0u) {
            rc = LINUX_EFAULT;
        } else {
            size += vector.length;
        }
    }
    if (rc == 0) {
        rc = syscall_file_write(fd, message, size);
    }
    free(message);
    return rc;
}

static int64_t linux_writev_from(int32_t fd, uint64_t iov, int32_t iovcnt,
                                 uint64_t skip)
{

    int stdio_is_console = (fd <= 2) &&
                           (syscall_file_get_file_info(fd, NULL, NULL) != 0);

    if (iovcnt < 0 || iovcnt > 1024 || (iovcnt != 0 && iov == 0u)) {
        return LINUX_EINVAL;
    }
    uint8_t chunk[4096];
    uint64_t total = 0;

    if (unix_socket_fd_in_range(fd)) {
        return linux_unix_vector(fd, iov, iovcnt, 1);
    }

    if (syscall_socket_fd_in_range(fd)) {
        return linux_inet_writev(fd, iov, iovcnt);
    }

    if (!stdio_is_console && syscall_file_takes_messages(fd)) {
        return linux_writev_message(fd, iov, iovcnt);
    }

    uint64_t cap = sizeof(chunk);
    uint8_t *bounce = stdio_is_console ? NULL : syscall_io_bounce_get(&cap);
    uint8_t *data = chunk;
    if (bounce != NULL) {
        data = bounce;
    } else {
        cap = sizeof(chunk);
    }
    int64_t error = 0;
    for (int32_t index = 0; index < iovcnt && error == 0; ++index) {
        linux_iovec_t vector;
        if (copy_from_user(&vector,
                           (const linux_iovec_t *)(uintptr_t)iov + index,
                           sizeof(vector)) != 0u) {
            error = LINUX_EFAULT;
            break;
        }
        if (vector.length != 0u &&
            !process_user_buffer_is_valid((const void *)(uintptr_t)vector.base,
                                          vector.length)) {
            error = LINUX_EFAULT;
            break;
        }
        uint64_t offset = 0;
        if (skip != 0u) {
            const uint64_t s = skip < vector.length ? skip : vector.length;
            offset = s;
            skip -= s;
        }
        while (offset < vector.length) {
            uint64_t want = vector.length - offset;
            if (want > cap) want = cap;
            if (copy_from_user_trusted(data,
                                       (const uint8_t *)(uintptr_t)vector.base + offset,
                                       want) != 0u) {
                error = LINUX_EFAULT;
                break;
            }
            int64_t count;
            if (stdio_is_console) {
                for (uint64_t i = 0; i < want; ++i) {
                    serial_write_char((char)data[i]);
                }
                count = (int64_t)want;
            } else {
                count = syscall_file_write(fd, data, want);
            }
            if (count < 0) {
                error = count;
                break;
            }
            offset += (uint64_t)count;
            total += (uint64_t)count;
            if ((uint64_t)count < want) {
                syscall_io_bounce_put(bounce);
                return (int64_t)total;
            }
        }
    }
    syscall_io_bounce_put(bounce);
    return total != 0u ? (int64_t)total : error;
}

int64_t syscall_ftruncate(int32_t fd, int64_t length)
{
    if (length < 0) return LINUX_EINVAL;
    return syscall_file_truncate(fd, (uint64_t)length);
}

#define LINUX_FALLOC_FL_KEEP_SIZE 0x01u

static int64_t linux_fallocate(int32_t fd, uint32_t mode, int64_t offset,
                               int64_t len)
{
    if (offset < 0 || len <= 0) return LINUX_EINVAL;
    if ((mode & ~LINUX_FALLOC_FL_KEEP_SIZE) != 0u) return LINUX_ENOTSUP;

    if (len > INT64_MAX - offset) return (int64_t)OS_STATUS_FILE_TOO_LARGE;

    uint64_t need = (uint64_t)offset + (uint64_t)len;

    int64_t saved = syscall_file_seek(fd, 0, 1  );
    if (saved < 0) return saved;
    int64_t end = syscall_file_seek(fd, 0, 2  );
    (void)syscall_file_seek(fd, saved, 0  );
    if (end < 0) return end;
    if ((uint64_t)end >= need) return 0;
    if ((mode & LINUX_FALLOC_FL_KEEP_SIZE) != 0u) return LINUX_ENOTSUP;

    int32_t rc = syscall_file_truncate(fd, need);
    return (rc < 0) ? (int64_t)rc : 0;
}

#define LINUX_TCGETS     0x5401u
#define LINUX_TCSETS     0x5402u
#define LINUX_TCSETSW    0x5403u
#define LINUX_TCSETSF    0x5404u
#define LINUX_TCGETA     0x5405u
#define LINUX_TCSETA     0x5406u
#define LINUX_TCSETAW    0x5407u
#define LINUX_TCSETAF    0x5408u
#define LINUX_TCFLSH     0x540Bu
#define LINUX_TIOCGPGRP  0x540Fu
#define LINUX_TIOCSPGRP  0x5410u
#define LINUX_TIOCGWINSZ 0x5413u
#define LINUX_TIOCSWINSZ 0x5414u
#define LINUX_TIOCSCTTY  0x540Eu
#define LINUX_TIOCNOTTY  0x5422u
#define LINUX_TIOCGPTN   0x80045430u
#define LINUX_TIOCSPTLCK 0x40045431u
#define LINUX_TIOCGPTPEER 0x5441u
#define LINUX_O_CLOEXEC   0x80000u

static int64_t linux_ioctl_tty(int32_t fd, uint64_t request, uint64_t arg)
{
    switch (request) {
        case LINUX_TCGETS:
        case LINUX_TCSETS:
        case LINUX_TCSETSW:
        case LINUX_TCSETSF:
        case LINUX_TCGETA:
        case LINUX_TCSETA:
        case LINUX_TCSETAW:
        case LINUX_TCSETAF:
        case LINUX_TCFLSH:
        case LINUX_TIOCSCTTY:
        case LINUX_TIOCNOTTY:
        case LINUX_TIOCGPTN:
        case LINUX_TIOCSPTLCK:
            return LINUX_ENOTTY;
        case LINUX_TIOCGPGRP:
        case LINUX_TIOCSPGRP:

            return LINUX_ENOTTY;
        case LINUX_TIOCGWINSZ: {
            struct {
                uint16_t ws_row;
                uint16_t ws_col;
                uint16_t ws_xpixel;
                uint16_t ws_ypixel;
            } ws = { 24u, 80u, 0u, 0u };
            if (fd < 0 || fd > 2) {
                return LINUX_ENOTTY;
            }
            if (arg == 0u ||
                copy_to_user((void *)(uintptr_t)arg, &ws, sizeof(ws)) != 0u) {
                return LINUX_EFAULT;
            }
            return 0;
        }
        case LINUX_TIOCSWINSZ:
            return (fd >= 0 && fd <= 2) ? 0 : LINUX_ENOTTY;
        default:
            return LINUX_ENOTSUP;
    }
}

#define LX_DRM_IOCTL_BASE  0x64u
#define LX_DRM_PRIME_H2F   0x2Du
#define LX_DRM_PRIME_F2H   0x2Eu
#define LX_PRIME_FD_OFF    8u
#define LX_PRIME_FLAGS_OFF 4u
#define LX_PRIME_CLOEXEC   0x80000u

static int64_t linux_close_global(int32_t g);

static int lx_prime_is(uint64_t request, uint32_t nr)
{
    return (uint32_t)(request & 0xffu) == nr &&
           (uint32_t)((request >> 8) & 0xffu) == LX_DRM_IOCTL_BASE;
}

static int lx_prime_get(uint64_t arg, uint32_t offset, uint32_t *out)
{
    if (arg == 0u) return -1;
    return copy_from_user(out, (const void *)(uintptr_t)(arg + offset),
                          sizeof(*out)) == 0u ? 0 : -1;
}

static int lx_prime_set(uint64_t arg, uint32_t offset, uint32_t value)
{
    if (arg == 0u) return -1;
    return copy_to_user((void *)(uintptr_t)(arg + offset), &value,
                        sizeof(value)) == 0u ? 0 : -1;
}

static int64_t lx_prime_publish(uint64_t arg)
{
    uint32_t gfd;
    if (lx_prime_get(arg, LX_PRIME_FD_OFF, &gfd) < 0) return LINUX_EFAULT;
    if ((int32_t)gfd < 0) return 0;

    uint32_t flags = 0u;
    (void)lx_prime_get(arg, LX_PRIME_FLAGS_OFF, &flags);

    int32_t u = lxfd_install((int32_t)gfd, (flags & LX_PRIME_CLOEXEC) != 0u, 0);
    if (u < 0) {
        (void)linux_close_global((int32_t)gfd);
        return (u == -24) ? (-24LL) : LINUX_EBADF;
    }
    if (lx_prime_set(arg, LX_PRIME_FD_OFF, (uint32_t)u) < 0) {
        int32_t back = -1;
        if (lxfd_remove(u, &back) == 1 && back >= 0) {
            (void)linux_close_global(back);
        }
        return LINUX_EFAULT;
    }
    return 0;
}

#define LX_SYNC_IOC_TYPE         0x3Eu
#define LX_SYNC_MERGE_NR         3u
#define LX_SYNC_MERGE_FD2_OFF    32u
#define LX_SYNC_MERGE_FENCE_OFF  36u
#define LX_DMABUF_TYPE           0x62u
#define LX_DMABUF_EXPORT_SYNC_NR 2u
#define LX_DMABUF_IMPORT_SYNC_NR 3u
#define LX_DMABUF_SYNC_FD_OFF    4u

static int lx_ioctl_is(uint64_t request, uint32_t type, uint32_t nr)
{
    return (uint32_t)(request & 0xffu) == nr &&
           (uint32_t)((request >> 8) & 0xffu) == type;
}

static int64_t lx_ioctl_fd_in(uint64_t arg, uint32_t off, uint32_t *saved)
{
    uint32_t given;
    if (lx_prime_get(arg, off, &given) < 0) return LINUX_EFAULT;
    int32_t g = lxfd_get((int32_t)given);
    if (g < 0) return LINUX_EBADF;
    *saved = given;
    return lx_prime_set(arg, off, (uint32_t)g) < 0 ? LINUX_EFAULT : 0;
}

static int64_t lx_ioctl_fd_out(uint64_t arg, uint32_t off)
{
    uint32_t gfd;
    if (lx_prime_get(arg, off, &gfd) < 0) return LINUX_EFAULT;
    if ((int32_t)gfd < 0) return 0;
    int32_t u = lxfd_install((int32_t)gfd, 1, 0);
    if (u < 0) {
        (void)linux_close_global((int32_t)gfd);
        return (u == -24) ? (-24LL) : LINUX_EBADF;
    }
    if (lx_prime_set(arg, off, (uint32_t)u) < 0) {
        int32_t back = -1;
        if (lxfd_remove(u, &back) == 1 && back >= 0) {
            (void)linux_close_global(back);
        }
        return LINUX_EFAULT;
    }
    return 0;
}

static int64_t lx_ioctl_fence_fds(int32_t fd, uint64_t request, uint64_t arg,
                                  int *handled)
{
    *handled = 1;
    uint32_t saved = 0u;
    int64_t rc;
    if (lx_ioctl_is(request, LX_SYNC_IOC_TYPE, LX_SYNC_MERGE_NR)) {
        rc = lx_ioctl_fd_in(arg, LX_SYNC_MERGE_FD2_OFF, &saved);
        if (rc < 0) return rc;
        rc = syscall_file_ioctl(fd, request, arg);
        (void)lx_prime_set(arg, LX_SYNC_MERGE_FD2_OFF, saved);
        if (rc == 0) return lx_ioctl_fd_out(arg, LX_SYNC_MERGE_FENCE_OFF);
        return rc;
    }
    if (lx_ioctl_is(request, LX_DMABUF_TYPE, LX_DMABUF_EXPORT_SYNC_NR)) {
        rc = syscall_file_ioctl(fd, request, arg);
        if (rc == 0) return lx_ioctl_fd_out(arg, LX_DMABUF_SYNC_FD_OFF);
        return rc;
    }
    if (lx_ioctl_is(request, LX_DMABUF_TYPE, LX_DMABUF_IMPORT_SYNC_NR)) {
        rc = lx_ioctl_fd_in(arg, LX_DMABUF_SYNC_FD_OFF, &saved);
        if (rc < 0) return rc;
        rc = syscall_file_ioctl(fd, request, arg);
        (void)lx_prime_set(arg, LX_DMABUF_SYNC_FD_OFF, saved);
        return rc;
    }
    *handled = 0;
    return 0;
}

static int lx_current_is_linux(void);

static int64_t lx_publish_fd(int32_t global, uint64_t open_flags)
{
    if (!lx_current_is_linux()) {
        return global;
    }
    const int32_t u = lxfd_install(global, (open_flags & LINUX_O_CLOEXEC) != 0u, 0);
    if (u < 0) {
        (void)linux_close_global(global);
    }
    return u;
}

int64_t syscall_ioctl_ex(int32_t fd, uint64_t request, uint64_t arg)
{
    if (request == LINUX_FIONBIO && !unix_socket_fd_in_range(fd) &&
        !syscall_eventfd_is_valid(fd)) {
        int32_t enabled = 0;
        if (copy_from_user(&enabled, (const void *)(uintptr_t)arg,
                           sizeof(enabled)) != 0u) {
            return LINUX_EFAULT;
        }
        if (syscall_socket_fd_in_range(fd)) {
            return syscall_socket_set_nonblocking(fd, enabled);
        }
        int32_t flags = syscall_file_get_status_flags(fd);
        if (flags < 0) return flags;
        if (enabled) flags |= 0x0800;
        else flags &= ~0x0800;
        return syscall_file_set_status_flags(fd, (uint32_t)flags);
    }
    if (syscall_file_is_pty(fd) || syscall_file_is_block(fd)) {
        const int64_t rc = syscall_file_ioctl(fd, request, arg);
        return (uint32_t)request == LINUX_TIOCGPTPEER && rc >= 0 ? lx_publish_fd((int32_t)rc, arg)
                                                                : rc;
    }
    int64_t tty_rc = linux_ioctl_tty(fd, request, arg);
    if (tty_rc != LINUX_ENOTSUP) {
        return tty_rc;
    }

    if (syscall_file_is_chardev(fd)) {
        int fence_handled = 0;
        int64_t fence_rc = lx_ioctl_fence_fds(fd, request, arg, &fence_handled);
        if (fence_handled) return fence_rc;

        uint32_t prime_ufd = 0u;
        int prime_import = lx_prime_is(request, LX_DRM_PRIME_F2H);
        if (prime_import) {
            uint32_t given;
            if (lx_prime_get(arg, LX_PRIME_FD_OFF, &given) < 0) {
                return LINUX_EFAULT;
            }
            int32_t g = lxfd_get((int32_t)given);
            if (g < 0) return LINUX_EBADF;
            prime_ufd = given;
            if (lx_prime_set(arg, LX_PRIME_FD_OFF, (uint32_t)g) < 0) {
                return LINUX_EFAULT;
            }
        }

        int64_t rc = syscall_file_ioctl(fd, request, arg);

        if (prime_import) {

            (void)lx_prime_set(arg, LX_PRIME_FD_OFF, prime_ufd);
            return rc;
        }
        if (rc == 0 && lx_prime_is(request, LX_DRM_PRIME_H2F)) {
            return lx_prime_publish(arg);
        }
        return rc;
    }
    if (arg == 0u) return LINUX_EFAULT;

    if (syscall_socket_fd_in_range(fd) || unix_socket_fd_in_range(fd)) {
        int64_t netif_rc = 0;
        if (linux_netif_ioctl(request, arg, &netif_rc)) {
            return netif_rc;
        }
    }

    if (unix_socket_fd_in_range(fd)) {
        if (request == LINUX_FIONREAD) {
            int64_t available = unix_socket_available(fd);
            if (available < 0) return available;
            int32_t value = available > INT32_MAX ? INT32_MAX : (int32_t)available;
            return copy_to_user((void *)(uintptr_t)arg, &value, sizeof(value)) == 0u ?
                0 : LINUX_EFAULT;
        }
        if (request == LINUX_FIONBIO) {
            int32_t enabled = 0;
            if (copy_from_user(&enabled, (const void *)(uintptr_t)arg,
                               sizeof(enabled)) != 0u) {
                return LINUX_EFAULT;
            }
            return unix_socket_set_nonblock(fd, enabled != 0) < 0 ? LINUX_EBADF : 0;
        }
    }
    if (request == LINUX_SIOCOUTQ && syscall_socket_fd_in_range(fd)) {
        const int64_t unsent = syscall_socket_unsent(fd);
        const int32_t value = (int32_t)unsent;
        if (unsent < 0) return unsent;
        return copy_to_user((void *)(uintptr_t)arg, &value, sizeof(value)) == 0u ?
            0 : LINUX_EFAULT;
    }
    if (request == LINUX_FIONREAD) {
        int64_t available = syscall_file_available(fd);
        if (available < 0) available = syscall_socket_available(fd);
        if (available < 0) return available;
        int32_t value = available > INT32_MAX ? INT32_MAX : (int32_t)available;
        return copy_to_user((void *)(uintptr_t)arg, &value, sizeof(value)) == 0u ?
            0 : LINUX_EFAULT;
    }
    return LINUX_ENOTSUP;
}

static int64_t linux_record_lock(int32_t fd, int32_t cmd, uint64_t arg)
{
    const int ofd = cmd >= LINUX_F_OFD_GETLK;
    const int query = cmd == LINUX_F_GETLK || cmd == LINUX_F_OFD_GETLK;
    linux_flock_t lk;
    if (arg == 0u || copy_from_user(&lk, (const void *)(uintptr_t)arg,
                                    sizeof(lk)) != 0u) {
        return LINUX_EFAULT;
    }
    if ((lk.l_type != LINUX_F_RDLCK && lk.l_type != LINUX_F_WRLCK &&
         (lk.l_type != LINUX_F_UNLCK || query)) ||
        (ofd && lk.l_pid != 0)) {
        return LINUX_EINVAL;
    }

    file_lock_target_t file;
    const int known = syscall_file_lock_target(fd, &file);
    if (known < 0) return LINUX_EBADF;
    file_lock_t found;
    int held = 0;
    if (known > 0) {
        int64_t start = lk.l_start;
        int64_t base = 0;
        if (lk.l_whence == 1) base = (int64_t)file.offset;
        else if (lk.l_whence == 2) base = (int64_t)file.size;
        else if (lk.l_whence != 0) return LINUX_EINVAL;
        if (__builtin_add_overflow(start, base, &start)) return LINUX_EINVAL;
        int64_t end = 0;
        if (lk.l_len < 0) {

            end = start - 1;
            if (__builtin_add_overflow(start, lk.l_len, &start)) {
                return LINUX_EINVAL;
            }
        } else if (lk.l_len > 0 &&
                   __builtin_add_overflow(start, lk.l_len - 1, &end)) {
            return LINUX_EINVAL;
        }
        if (start < 0) return LINUX_EINVAL;

        const int32_t pid = process_get_current_pid();
        const file_lock_t lock = {
            .mount = file.mount,
            .id = file.id,
            .kind = ofd ? FILE_LOCK_OFD : FILE_LOCK_POSIX,
            .owner = ofd ? file.description : pid,
            .pid = ofd ? -1 : pid,
            .exclusive = lk.l_type == LINUX_F_WRLCK,
            .start = (uint64_t)start,
            .end = lk.l_len == 0 ? FILE_LOCK_END : (uint64_t)end,
        };
        if (!query) {
            return lk.l_type == LINUX_F_UNLCK ? file_lock_release(&lock)
                                              : file_lock_acquire(&lock);
        }
        held = file_lock_find_conflict(&lock, &found);
    }
    if (!query) return 0;

    if (held) {
        lk.l_type = found.exclusive ? LINUX_F_WRLCK : LINUX_F_RDLCK;
        lk.l_whence = 0;
        lk.l_start = (int64_t)found.start;
        lk.l_len = found.end == FILE_LOCK_END
                       ? 0 : (int64_t)(found.end - found.start + 1u);
        lk.l_pid = found.pid;
    } else {

        lk.l_type = LINUX_F_UNLCK;
    }
    return copy_to_user_trusted((void *)(uintptr_t)arg, &lk, sizeof(lk)) != 0u
               ? LINUX_EFAULT : 0;
}

#define LINUX_LOCK_SH 1u
#define LINUX_LOCK_EX 2u
#define LINUX_LOCK_NB 4u
#define LINUX_LOCK_UN 8u

static int64_t linux_flock(int32_t fd, uint32_t op)
{
    const uint32_t what = op & ~LINUX_LOCK_NB;
    if (what != LINUX_LOCK_SH && what != LINUX_LOCK_EX && what != LINUX_LOCK_UN) {
        return LINUX_EINVAL;
    }
    file_lock_target_t file;
    const int known = syscall_file_lock_target(fd, &file);
    if (known <= 0) return known < 0 ? LINUX_EBADF : 0;
    const file_lock_t lock = {
        .mount = file.mount,
        .id = file.id,
        .kind = FILE_LOCK_FLOCK,
        .owner = file.description,
        .pid = process_get_current_pid(),
        .exclusive = what == LINUX_LOCK_EX,
        .start = 0u,
        .end = FILE_LOCK_END,
    };
    if (what == LINUX_LOCK_UN) return file_lock_release(&lock);
    const int rc = file_lock_acquire(&lock);

    if (rc == FILE_LOCK_BUSY) (void)file_lock_release(&lock);
    return rc;
}

int64_t syscall_fcntl_ex(int32_t fd, int32_t cmd, uint64_t arg)
{
    switch (cmd) {
        case LINUX_F_DUPFD:
            return syscall_file_dup_at_least(fd, (int32_t)arg);
        case LINUX_F_DUPFD_CLOEXEC: {
            int32_t duplicated = syscall_file_dup_at_least(fd, (int32_t)arg);
            if (duplicated >= 0) {
                int32_t rc = syscall_file_set_descriptor_flags(
                    duplicated, LINUX_FD_CLOEXEC);
                if (rc < 0) {
                    (void)syscall_file_close(duplicated);
                    return rc;
                }
            }
            return duplicated;
        }
        case LINUX_F_GETFD:

            if (syscall_socket_fd_in_range(fd)) {
                return 0;
            }
            {
                int32_t r = syscall_file_get_descriptor_flags(fd);
                return r < 0 ? 0 : r;
            }
        case LINUX_F_SETFD:
            if (syscall_socket_fd_in_range(fd)) {
                return 0;
            }
            {
                int32_t r = syscall_file_set_descriptor_flags(fd, (uint32_t)arg);
                return r < 0 ? 0 : r;
            }
        case LINUX_F_GETFL:

            if (syscall_socket_fd_in_range(fd)) {
                int32_t sflags = syscall_socket_get_status_flags(fd);
                if (sflags < 0) return sflags;
                return 0x0002 | sflags;
            }
            if (unix_socket_fd_in_range(fd)) {
                return 0x0002 | (unix_socket_is_nonblock(fd) ? 0x0800 : 0);
            }
            if (syscall_eventfd_is_valid(fd)) {
                return syscall_eventfd_get_status_flags(fd);
            }
            {
                int32_t fl = syscall_file_get_status_flags(fd);
                if (fl >= 0) return fl;

                if (syscall_file_std_is_console(fd)) return 0x0002;
                return LINUX_EBADF;
            }
        case LINUX_F_ADD_SEALS: {

            int32_t rc = syscall_memfd_add_seals(fd, (uint32_t)arg);
            if (rc == (int32_t)OS_STATUS_NOT_PERMITTED) return rc;
            return (rc < 0) ? LINUX_EINVAL : 0;
        }
        case LINUX_F_GET_SEALS: {
            int32_t seals = syscall_memfd_get_seals(fd);
            return (seals < 0) ? LINUX_EINVAL : seals;
        }
        case LINUX_F_SETFL:
            if (syscall_socket_fd_in_range(fd)) {
                return syscall_socket_set_nonblocking(
                    fd, ((uint32_t)arg & 0x0800u) != 0u);
            }
            if (unix_socket_fd_in_range(fd)) {
                return unix_socket_set_nonblock(fd,
                                                ((uint32_t)arg & 0x0800u) != 0u);
            }
            if (syscall_eventfd_is_valid(fd)) {
                return syscall_eventfd_set_status_flags(fd, (uint32_t)arg);
            }
            return syscall_file_set_status_flags(fd, (uint32_t)arg);

        case LINUX_F_SETLK:
        case LINUX_F_SETLKW:
        case LINUX_F_OFD_SETLK:
        case LINUX_F_OFD_SETLKW:
        case LINUX_F_GETLK:
        case LINUX_F_OFD_GETLK:
            return linux_record_lock(fd, cmd, arg);
        default:
            return LINUX_ENOTSUP;
    }
}

int64_t syscall_rt_sigaction(uint64_t signum, uint64_t act, uint64_t oldact, uint64_t sigsetsize)
{
    if (signum == 0u || signum > 64u || signum == 9u || signum == 19u ||
        sigsetsize != sizeof(uint64_t)) {
        return LINUX_EINVAL;
    }

    linux_sigaction_t action = {0};
    int has_new = (act != 0u);
    if (has_new &&
        copy_from_user(&action, (const void *)(uintptr_t)act,
                       sizeof(action)) != 0u) {
        return LINUX_EFAULT;
    }

    uint64_t old_handler = 0, old_flags = 0, old_mask = 0, old_restorer = 0;
    if (has_new) {
        if (process_signal_set_handler_ex((int32_t)signum, action.handler,
                                          action.flags, action.mask,
                                          action.restorer, &old_handler,
                                          &old_flags, &old_mask,
                                          &old_restorer) < 0) {
            return LINUX_EINVAL;
        }
    } else if (process_signal_get_action((int32_t)signum, &old_handler, &old_flags,
                                         &old_mask, &old_restorer) < 0) {
        return LINUX_EINVAL;
    }

    if (oldact != 0u) {
        linux_sigaction_t old_action = {0};
        old_action.handler = old_handler;
        old_action.flags = old_flags;
        old_action.mask = old_mask;
        old_action.restorer = old_restorer;
        if (copy_to_user((void *)(uintptr_t)oldact,
                         &old_action, sizeof(old_action)) != 0u) {
            return LINUX_EFAULT;
        }
    }
    return 0;
}

int64_t syscall_rt_sigprocmask(uint64_t how, uint64_t set, uint64_t oldset, uint64_t sigsetsize)
{
    if (sigsetsize != sizeof(uint64_t)) return LINUX_EINVAL;
    uint64_t current = process_signal_get_mask();
    if (oldset != 0u &&
        copy_to_user((void *)(uintptr_t)oldset,
                     &current, sizeof(current)) != 0u) {
        return LINUX_EFAULT;
    }
    if (set != 0u) {
        uint64_t requested;
        if (copy_from_user(&requested, (const void *)(uintptr_t)set,
                           sizeof(requested)) != 0u) {
            return LINUX_EFAULT;
        }
        switch (how) {
            case 0u: current |= requested; break;
            case 1u: current &= ~requested; break;
            case 2u: current = requested; break;
            default: return LINUX_EINVAL;
        }
        return process_signal_set_mask(current);
    }
    return 0;
}

int64_t syscall_access(const char *path, int32_t mode)
{
    if (path == NULL || (mode & ~7) != 0) return LINUX_EINVAL;
    if (!vfs_may_reach(path)) return (int64_t)OS_STATUS_ACCESS_DENIED;
    vfs_file_t file;
    if (vfs_find_file(path, &file)) {

        bool read_only = file.fs_driver == NULL || file.fs_driver->write_at == NULL;
        vfs_release_lookup(&file);
        if ((mode & 2) != 0 && read_only) {
            return -13;
        }
        return vfs_may(path, (uint32_t)mode) ? 0 : (int64_t)OS_STATUS_ACCESS_DENIED;
    }
    int32_t dir_handle = vfs_opendir(path);
    if (dir_handle >= 0) {
        (void)vfs_closedir(dir_handle);

        if ((mode & 2) != 0 && !vfs_dir_is_writable(path)) {
            return -13;
        }
        return vfs_may(path, (uint32_t)mode) ? 0 : (int64_t)OS_STATUS_ACCESS_DENIED;
    }
    return -2;
}

static int64_t linux_inet_stream_io(int32_t fd, uint64_t buf, uint64_t len,
                                    int sending);

int64_t write(int fd, const void *buf, uint64_t count)
{
    if (count == 0u && buf == NULL) {
        return 0;
    }
    if (count != 0u && (buf == NULL || !process_user_buffer_is_valid(buf, count))) {
        return LINUX_EFAULT;
    }

    if (syscall_eventfd_is_valid(fd)) {
        uint8_t staged[8];
        if (count < sizeof(staged)) {
            return LINUX_EINVAL;
        }
        if (copy_from_user_trusted(staged, buf, sizeof(staged)) != 0u) {
            return LINUX_EFAULT;
        }
        return syscall_eventfd_write(fd, staged, sizeof(staged));
    }

    uint8_t chunk[512];
    uint64_t total = 0;

    if (unix_socket_fd_in_range(fd)) {
        return unix_socket_send_user(fd, (uint64_t)(uintptr_t)buf, count, NULL);
    }

    if (syscall_socket_fd_in_range(fd)) {
        return linux_inet_stream_io(fd, (uint64_t)(uintptr_t)buf, count, 1);
    }

    if ((fd == 1 || fd == 2) &&
        syscall_file_get_file_info(fd, NULL, NULL) != 0) {

        while (total < count) {
            uint64_t n = count - total;
            if (n > sizeof(chunk)) {
                n = sizeof(chunk);
            }
            if (copy_from_user_trusted(chunk, (const uint8_t *)buf + total, n) != 0u) {
                return total != 0u ? (int64_t)total : LINUX_EFAULT;
            }
            serial_write_buffer((const char *)chunk, (uint32_t)n);
            total += n;
        }
        return (int64_t)count;
    }

    uint64_t cap = sizeof(chunk);
    uint8_t *bounce = count > sizeof(chunk) ? syscall_io_bounce_get(&cap) : NULL;
    uint8_t *data = chunk;
    if (bounce != NULL) {
        data = bounce;
    } else {
        cap = sizeof(chunk);
    }
    int64_t error = 0;
    while (total < count) {
        uint64_t n = count - total;
        if (n > cap) {
            n = cap;
        }
        if (copy_from_user_trusted(data, (const uint8_t *)buf + total, n) != 0u) {
            error = -1;
            break;
        }
        int64_t written = syscall_file_write(fd, data, n);
        if (written < 0) {
            error = written;
            break;
        }
        total += (uint64_t)written;
        if ((uint64_t)written < n) {
            break;
        }
    }
    syscall_io_bounce_put(bounce);
    return total != 0u ? (int64_t)total : error;
}

#define LINUX_SYS_READ           0u
#define LINUX_SYS_WRITE          1u
#define LINUX_SYS_OPEN           2u
#define LINUX_SYS_CLOSE          3u
#define LINUX_SYS_FSTAT          5u
#define LINUX_SYS_LSEEK          8u
#define LINUX_SYS_MMAP           9u
#define LINUX_SYS_MPROTECT      10u
#define LINUX_SYS_MUNMAP        11u
#define LINUX_SYS_BRK           12u
#define LINUX_SYS_SHMGET        29u
#define LINUX_SYS_SHMAT         30u
#define LINUX_SYS_SHMCTL        31u
#define LINUX_SYS_SHMDT         67u
#define LINUX_SYS_RT_SIGACTION  13u
#define LINUX_SYS_RT_SIGPROCMASK 14u
#define LINUX_SYS_RT_SIGRETURN  15u
#define LINUX_SYS_IOCTL         16u
#define LINUX_SYS_READV         19u
#define LINUX_SYS_WRITEV        20u
#define LINUX_SYS_SELECT        23u
#define LINUX_SYS_PSELECT6     270u
#define LINUX_SYS_ACCESS        21u
#define LINUX_SYS_PIPE          22u
#define LINUX_SYS_SCHED_YIELD   24u
#define LINUX_SYS_MREMAP        25u
#define LINUX_SYS_MINCORE       27u
#define LINUX_SYS_MADVISE       28u
#define LINUX_SYS_DUP           32u
#define LINUX_SYS_DUP2          33u
#define LINUX_SYS_NANOSLEEP     35u
#define LINUX_SYS_GETITIMER     36u
#define LINUX_SYS_SETITIMER     38u
#define LINUX_SYS_TIMER_CREATE     222u
#define LINUX_SYS_TIMER_SETTIME    223u
#define LINUX_SYS_TIMER_GETTIME    224u
#define LINUX_SYS_TIMER_GETOVERRUN 225u
#define LINUX_SYS_TIMER_DELETE     226u
#define LINUX_SYS_GETPID        39u
#define LINUX_SYS_SENDFILE      40u
#define LINUX_SYS_CLONE         56u
#define LINUX_SYS_CLONE3       435u
#define LINUX_SYS_FORK          57u
#define LINUX_SYS_VFORK         58u
#define LINUX_SYS_EXECVE        59u
#define LINUX_SYS_EXIT          60u
#define LINUX_SYS_WAIT4         61u
#define LINUX_SYS_KILL          62u
#define LINUX_SYS_UNAME         63u
#define LINUX_SYS_FCNTL         72u
#define LINUX_SYS_FTRUNCATE     77u
#define LINUX_SYS_FALLOCATE     285u
#define LINUX_SYS_GETCWD        79u
#define LINUX_SYS_CHDIR         80u
#define LINUX_SYS_FCHDIR        81u
#define LINUX_SYS_RENAME        82u
#define LINUX_SYS_MKDIR         83u
#define LINUX_SYS_RMDIR         84u
#define LINUX_SYS_CREAT         85u
#define LINUX_SYS_LINK          86u
#define LINUX_SYS_UNLINK        87u
#define LINUX_SYS_READLINK      89u
#define LINUX_SYS_SYMLINK       88u
#define LINUX_SYS_SYMLINKAT    266u
#define LINUX_SYS_LINKAT       265u
#define LINUX_SYS_GETTIMEOFDAY  96u
#define LINUX_SYS_GETRLIMIT     97u
#define LINUX_SYS_SYSINFO       99u
#define LINUX_SYS_GETUID       102u
#define LINUX_SYS_GETGID       104u
#define LINUX_SYS_GETEUID      107u
#define LINUX_SYS_GETEGID      108u
#define LINUX_SYS_GETPPID      110u
#define LINUX_SYS_STATFS       137u
#define LINUX_SYS_SETXATTR      188u
#define LINUX_SYS_FREMOVEXATTR  199u
#define LINUX_SYS_FSTATFS      138u
#define LINUX_SYS_SIGALTSTACK  131u
#define LINUX_SYS_PRCTL        157u
#define LINUX_SYS_ARCH_PRCTL   158u
#define LINUX_SYS_SETRLIMIT    160u
#define LINUX_SYS_GETTID       186u
#define LINUX_SYS_TKILL        200u
#define LINUX_SYS_TIME         201u
#define LINUX_SYS_FUTEX        202u
#define LINUX_SYS_SCHED_SETAFFINITY 203u
#define LINUX_SYS_SCHED_GETAFFINITY 204u
#define LINUX_SYS_GETDENTS64   217u
#define LINUX_SYS_SET_TID_ADDRESS 218u
#define LINUX_SYS_CLOCK_GETTIME 228u
#define LINUX_SYS_CLOCK_GETRES  229u
#define LINUX_SYS_EXIT_GROUP   231u
#define LINUX_SYS_EPOLL_WAIT   232u
#define LINUX_SYS_EPOLL_CTL    233u
#define LINUX_SYS_TGKILL       234u
#define LINUX_SYS_RT_SIGQUEUEINFO   129u
#define LINUX_SYS_RT_TGSIGQUEUEINFO 297u
#define LINUX_SYS_OPENAT       257u
#define LINUX_SYS_NEWFSTATAT   262u
#define LINUX_SYS_SET_ROBUST_LIST 273u
#define LINUX_SYS_READLINKAT   267u
#define LINUX_SYS_TIMERFD_CREATE 283u
#define LINUX_SYS_EVENTFD      284u
#define LINUX_SYS_TIMERFD_SETTIME 286u
#define LINUX_SYS_TIMERFD_GETTIME 287u
#define LINUX_SYS_SIGNALFD4    289u
#define LINUX_SYS_EVENTFD2     290u
#define LINUX_SYS_EPOLL_CREATE1 291u
#define LINUX_SYS_PRLIMIT64    302u
#define LINUX_SYS_GETCPU       309u
#define LINUX_SYS_GETRANDOM    318u
#define LINUX_SYS_MEMFD_CREATE 319u
#define LINUX_SYS_EXECVEAT     322u
#define LINUX_NO_DIRECTORY     (-1)
#define LINUX_SYS_STATX        332u

#define LINUX_SYS_PTRACE       101u
#define LINUX_SYS_PROCESS_VM_READV  310u
#define LINUX_SYS_PROCESS_VM_WRITEV 311u
#define LINUX_SYS_PIVOT_ROOT   155u
#define LINUX_SYS_CHROOT       161u
#define LINUX_SYS_MOUNT        165u
#define LINUX_SYS_UMOUNT2      166u
#define LINUX_SYS_SETHOSTNAME  170u
#define LINUX_SYS_SETDOMAINNAME 171u
#define LINUX_SYS_UNSHARE      272u
#define LINUX_SYS_SETNS        308u
#define LINUX_SYS_SECCOMP      317u
#define LINUX_SYS_NAME_TO_HANDLE_AT 303u
#define LINUX_SYS_OPEN_BY_HANDLE_AT 304u
#define LINUX_SYS_PIDFD_SEND_SIGNAL 424u
#define LINUX_SYS_PIDFD_OPEN   434u
#define LINUX_SYS_PIDFD_GETFD  438u
#define LINUX_SYS_FANOTIFY_INIT 300u
#define LINUX_SYS_FANOTIFY_MARK 301u
#define LINUX_SYS_RSEQ         334u

#define LINUX_SYS_PREAD64       17u
#define LINUX_SYS_PREADV        295u
#define LINUX_SYS_PWRITEV       296u
#define LINUX_SYS_PREADV2       327u
#define LINUX_SYS_PWRITEV2      328u
#define LINUX_SYS_PERF_EVENT_OPEN   298u
#define LINUX_SYS_BPF               321u
#define LINUX_SYS_MBIND             237u
#define LINUX_SYS_SET_MEMPOLICY     238u
#define LINUX_SYS_GET_MEMPOLICY     239u
#define LINUX_SYS_MIGRATE_PAGES     256u
#define LINUX_SYS_MOVE_PAGES        279u
#define LINUX_SYS_SET_HOME_NODE     450u
#define LINUX_SYS_IO_URING_SETUP    425u
#define LINUX_SYS_IO_URING_ENTER    426u
#define LINUX_SYS_IO_URING_REGISTER 427u
#define LINUX_SYS_PWRITE64      18u
#define LINUX_SYS_SYNC          162u
#define LINUX_SYS_FSYNC         74u
#define LINUX_SYS_FDATASYNC     75u
#define LINUX_SYS_SYNCFS        306u
#define LINUX_SYS_FLOCK         73u
#define LINUX_SYS_FADVISE64     221u
#define LINUX_SYS_GETRUSAGE     98u
#define LINUX_SYS_TIMES         100u
#define LINUX_SYS_UMASK         95u
#define LINUX_SYS_GETPGID       121u
#define LINUX_SYS_SETPGID       109u
#define LINUX_SYS_GETPGRP       111u
#define LINUX_SYS_SETSID        112u
#define LINUX_SYS_GETSID        124u
#define LINUX_SYS_PERSONALITY   135u
#define LINUX_PERSONALITY_QUERY 0xFFFFFFFFu
#define LINUX_SYS_GETPRIORITY   140u
#define LINUX_SYS_SETPRIORITY   141u
#define LINUX_SYS_SCHED_GETPARAM        143u
#define LINUX_SYS_SCHED_SETPARAM        142u
#define LINUX_SYS_SCHED_SETSCHEDULER    144u
#define LINUX_SYS_SCHED_GETSCHEDULER    145u
#define LINUX_SYS_SCHED_GET_PRIORITY_MAX 146u
#define LINUX_SYS_SCHED_GET_PRIORITY_MIN 147u
#define LINUX_SYS_SCHED_SETATTR 314u
#define LINUX_SYS_SCHED_GETATTR 315u
#define LINUX_SYS_MLOCK        149u
#define LINUX_SYS_MUNLOCK      150u
#define LINUX_SYS_MLOCKALL     151u
#define LINUX_SYS_MUNLOCKALL   152u
#define LINUX_SYS_MLOCK2       325u
#define LINUX_SYS_MEMBARRIER   324u
#define LINUX_SYS_GETSOCKNAME  51u
#define LINUX_SYS_GETPEERNAME  52u
#define LINUX_SYS_CLOCK_NANOSLEEP 230u
#define LINUX_SYS_EPOLL_PWAIT  281u
#define LINUX_SYS_EPOLL_PWAIT2 441u
#define LINUX_SYS_POLL          7u
#define LINUX_SYS_PPOLL        271u
#define LINUX_SYS_FACCESSAT    269u
#define LINUX_SYS_FACCESSAT2   439u
#define LINUX_SYS_CLOSE_RANGE  436u
#define LINUX_SYS_OPENAT2      437u
#define LINUX_SYS_PIPE2        293u
#define LINUX_SYS_DUP3         292u
#define LINUX_SYS_WAITID       247u
#define LINUX_SYS_INOTIFY_INIT  253u
#define LINUX_SYS_INOTIFY_ADD_WATCH 254u
#define LINUX_SYS_INOTIFY_RM_WATCH  255u
#define LINUX_SYS_INOTIFY_INIT1 294u
#define LINUX_SYS_SENDMMSG     307u
#define LINUX_SYS_RECVMMSG     299u
#define LINUX_SYS_UTIMENSAT    280u
#define LINUX_SYS_MKDIRAT     258u
#define LINUX_SYS_MKNODAT     259u
#define LINUX_SYS_MKNOD       133u
#define LINUX_SYS_TRUNCATE     76u
#define LINUX_SYS_SETTIMEOFDAY 164u
#define LINUX_SYS_REBOOT       169u
#define LINUX_SYS_CLOCK_SETTIME 227u
#define LINUX_SYS_COPY_FILE_RANGE 326u
#define LINUX_SYS_UNLINKAT    263u
#define LINUX_SYS_RENAMEAT    264u
#define LINUX_SYS_RENAMEAT2   316u
#define LINUX_SYS_FCHMOD      91u
#define LINUX_SYS_FCHMODAT    268u
#define LINUX_SYS_CHMOD       90u
#define LINUX_SYS_FCHOWN      93u
#define LINUX_SYS_CHOWN       92u
#define LINUX_SYS_LCHOWN      94u
#define LINUX_SYS_FCHOWNAT    260u
#define LINUX_SYS_RT_SIGSUSPEND 130u
#define LINUX_SYS_RT_SIGTIMEDWAIT 128u
#define LINUX_SYS_RT_SIGPENDING 127u
#define LINUX_SYS_PAUSE       34u
#define LINUX_SYS_ALARM       37u
#define LINUX_SYS_SETUID      105u
#define LINUX_SYS_SETGID      106u
#define LINUX_SYS_SETREUID    113u
#define LINUX_SYS_SETREGID    114u
#define LINUX_SYS_SETRESUID   117u
#define LINUX_SYS_SETRESGID   119u
#define LINUX_SYS_GETRESUID   118u
#define LINUX_SYS_GETRESGID   120u
#define LINUX_SYS_SETGROUPS   116u
#define LINUX_SYS_SETFSUID    122u
#define LINUX_SYS_SETFSGID    123u
#define LINUX_ID_KEEP         0xFFFFFFFFu
#define LINUX_SYS_GETGROUPS   115u
#define LINUX_SYS_CAPGET      125u
#define LINUX_SYS_CAPSET      126u
#define LINUX_SYS_SYSLOG      103u
#define LINUX_SYS_PRLIMIT64_  302u

#define LINUX_EPERM   (-1LL)
#define LINUX_ECHILD  (-10LL)
#define LINUX_EEXIST  (-17LL)
#define LINUX_ERANGE  (-34LL)

#define LINUX_SYS_SOCKET        41u
#define LINUX_SYS_CONNECT       42u
#define LINUX_SYS_ACCEPT        43u
#define LINUX_SYS_SENDTO        44u
#define LINUX_SYS_RECVFROM      45u
#define LINUX_SYS_SENDMSG       46u
#define LINUX_SYS_RECVMSG       47u
#define LINUX_SYS_SHUTDOWN      48u
#define LINUX_SYS_BIND          49u
#define LINUX_SYS_LISTEN        50u
#define LINUX_SYS_SOCKETPAIR    53u
#define LINUX_SYS_SETSOCKOPT    54u
#define LINUX_SYS_GETSOCKOPT    55u

#define LINUX_SYS_STAT          4u
#define LINUX_SYS_LSTAT         6u

#define LINUX_MAP_SHARED       0x01u
#define LINUX_MAP_PRIVATE      0x02u
#define LINUX_MAP_FIXED        0x10u
#define LINUX_MAP_ANONYMOUS    0x20u
#define LINUX_MAP_32BIT        0x40u
#define LINUX_MAP_FIXED_NOREPLACE 0x100000u
#define LINUX_USER_MAP_LIMIT   USER_MMAP_FIXED_LIMIT

#define LINUX_MMAP_LAZY_MIN_BYTES (1024u * 1024u)

static uint32_t g_linux_mmap_eager_count;
static uint64_t g_linux_mmap_eager_bytes;

void linux_mmap_debug_eager_stats(uint32_t *count_out, uint64_t *bytes_out)
{
    if (count_out != NULL) {
        *count_out = __atomic_load_n(&g_linux_mmap_eager_count, __ATOMIC_RELAXED);
    }
    if (bytes_out != NULL) {
        *bytes_out = __atomic_load_n(&g_linux_mmap_eager_bytes, __ATOMIC_RELAXED);
    }
}

#define LINUX_PROT_READ        0x1u
#define LINUX_PROT_WRITE       0x2u
#define LINUX_PROT_EXEC        0x4u

#define LINUX_SEEK_SET         0u
#define LINUX_SEEK_CUR         1u
#define LINUX_SEEK_END         2u

#define LINUX_O_CREAT          0x40u
#define LINUX_O_DIRECTORY      0x10000u

#define LINUX_AT_FDCWD         (-100)
#define LINUX_AT_SYMLINK_FOLLOW 0x400u
#define LINUX_AT_SYMLINK_NOFOLLOW 0x100u
#define LINUX_AT_EMPTY_PATH       0x1000u

#define LINUX_WNOHANG          1u

#define LINUX_WAIT_POLL_SLICE_MS 10u

#define LINUX_PR_SET_NAME      15u
#define LINUX_PR_TASK_PERF_EVENTS_DISABLE 31u
#define LINUX_PR_TASK_PERF_EVENTS_ENABLE  32u
#define LINUX_PR_GET_NAME      16u

#define LINUX_CLONE_VM              0x00000100u
#define LINUX_CLONE_FS              0x00000200u

#define LINUX_CLONE_PIDFD           0x00001000u
#define LINUX_SIGKILL               9
#define LINUX_CLONE_PARENT_SETTID   0x00100000u
#define LINUX_CLONE_CHILD_CLEARTID  0x00200000u
#define LINUX_CLONE_VFORK           0x00004000u
#define LINUX_CLONE_THREAD          0x00010000u
#define LINUX_CLONE_CHILD_SETTID    0x01000000u

#define LINUX_S_IFMT   0xF000u
#define LINUX_S_IFDIR  0x4000u
#define LINUX_S_IFCHR  0x2000u
#define LINUX_S_IFBLK  0x6000u
#define LINUX_S_IFREG  0x8000u
#define LINUX_S_IFIFO  0x1000u
#define LINUX_S_IFSOCK 0xC000u

#define LINUX_AF_UNIX       1u
#define LINUX_AF_NETLINK    16u
#define LINUX_AF_INET       2u
#define LINUX_AF_INET6      10u
#define LINUX_AF_PACKET     17u
#define LINUX_SOCK_RAW      3u
#define LINUX_PROTOCOL_ICMP 1u
#define LINUX_PROTOCOL_TCP  6u
#define LINUX_PROTOCOL_UDP  17u
#define LINUX_PROTOCOL_ICMPV6 58u
#define LINUX_SO_ATTACH_FILTER 26u
#define LINUX_SO_ATTACH_BPF 50u
#define LINUX_SOCK_STREAM   1u
#define LINUX_SOCK_DGRAM    2u
#define LINUX_SOL_SOCKET    1u
#define LINUX_SO_TYPE       3u
#define LINUX_SO_ERROR      4u
#define LINUX_SO_SNDBUF     7u
#define LINUX_SO_RCVBUF     8u
#define LINUX_SO_PASSCRED   16u
#define LINUX_SO_PEERCRED   17u
#define LINUX_SO_PASSPIDFD  76u
#define LINUX_SO_PEERPIDFD  77u
#define LINUX_SO_RCVTIMEO   20u
#define LINUX_SO_SNDTIMEO   21u
#define LINUX_SO_ACCEPTCONN 30u
#define LINUX_SO_PROTOCOL   38u
#define LINUX_SO_DOMAIN     39u
#define LINUX_SO_RCVTIMEO_NEW 66u
#define LINUX_SO_SNDTIMEO_NEW 67u
#define LINUX_SHUT_RD       0
#define LINUX_SHUT_WR       1
#define LINUX_SHUT_RDWR     2
#define LINUX_EAFNOSUPPORT  (-97LL)
#define LINUX_EPROTONOSUPPORT (-93LL)
#define LINUX_ESOCKTNOSUPPORT (-94LL)
#define LINUX_ENXIO (-6LL)
#define LINUX_ENOPROTOOPT   (-92LL)

#define LINUX_ENOSYS (-38LL)
#define LINUX_ENOENT (-2LL)
#define LINUX_EACCES (-13LL)
#define LINUX_EAGAIN (-11LL)
#define LINUX_EBUSY  (-16LL)
#define LINUX_ENOTDIR (-20LL)
#define LINUX_EISDIR (-21LL)
#define LINUX_ENOTEMPTY (-39LL)
#define LINUX_ENAMETOOLONG (-36LL)
#define LINUX_EMSGSIZE (-90LL)

#define LINUX_UTSNAME_LEN 65u

#define LINUX_MAX_IO_BYTES (4ULL * 1024ULL * 1024ULL)
#define LINUX_MESSAGE_RDEV 0x0AE5u
#define LINUX_O_WRONLY     0x001u
#define LINUX_O_TRUNC      0x200u
#define LINUX_O_APPEND     0x400u
#define LINUX_O_NONBLOCK   0x800u

#define LINUX_MAX_RW_COUNT (0x7FFFF000ULL)

static uint16_t g_lx_wait_num[OS_CONFIG_PROCESS_MAX_COUNT];
static uint64_t g_lx_wait_rip[OS_CONFIG_PROCESS_MAX_COUNT];

static uint8_t  g_lx_wait_restarts[OS_CONFIG_PROCESS_MAX_COUNT];
static uint64_t g_lx_sleep_until_ns[OS_CONFIG_PROCESS_MAX_COUNT];
static uint64_t g_lx_sleep_remain_ptr[OS_CONFIG_PROCESS_MAX_COUNT];
static uint8_t  g_lx_mask_swapped[OS_CONFIG_PROCESS_MAX_COUNT];

#define LX_WAIT_SLOTS OS_CONFIG_PROCESS_MAX_COUNT
#define LX_WAIT_KEY_SOCKET 0x50C7u
static uint64_t g_lxw_deadline_ns[LX_WAIT_SLOTS];
static uint64_t g_lxw_key[LX_WAIT_SLOTS][3];

enum {
    LX_WAIT_NOT_INTERRUPTIBLE,
    LX_WAIT_INTERRUPTIBLE,
    LX_WAIT_RESTARTABLE,
};

static int lx_wait_interruption(uint64_t num)
{
    switch (num) {
    case LINUX_SYS_POLL: case LINUX_SYS_PPOLL:
    case LINUX_SYS_SELECT: case LINUX_SYS_PSELECT6:
    case LINUX_SYS_EPOLL_WAIT: case LINUX_SYS_EPOLL_PWAIT:
    case LINUX_SYS_EPOLL_PWAIT2:
    case LINUX_SYS_RT_SIGSUSPEND: case LINUX_SYS_RT_SIGTIMEDWAIT:
    case LINUX_SYS_PAUSE: case LINUX_SYS_NANOSLEEP:
    case LINUX_SYS_CLOCK_NANOSLEEP:
        return LX_WAIT_INTERRUPTIBLE;
    case LINUX_SYS_READ: case LINUX_SYS_WRITE:
    case LINUX_SYS_READV: case LINUX_SYS_WRITEV:
    case LINUX_SYS_WAIT4: case LINUX_SYS_WAITID: case LINUX_SYS_SENDFILE:
    case LINUX_SYS_OPEN: case LINUX_SYS_OPENAT: case LINUX_SYS_OPENAT2: case LINUX_SYS_CREAT:
    case LINUX_SYS_FCNTL: case LINUX_SYS_FUTEX:
    case LINUX_SYS_CONNECT: case LINUX_SYS_ACCEPT: case 288u:
    case LINUX_SYS_SENDTO: case LINUX_SYS_RECVFROM:
    case LINUX_SYS_SENDMSG: case LINUX_SYS_RECVMSG:
    case LINUX_SYS_SENDMMSG: case LINUX_SYS_RECVMMSG:
        return LX_WAIT_RESTARTABLE;
    default:
        return LX_WAIT_NOT_INTERRUPTIBLE;
    }
}

int linux_signal_interrupts_wait(int32_t tid, uint64_t frame_num,
                                 uint64_t frame_rip, int restartable);
int linux_signal_interrupts_wait(int32_t tid, uint64_t frame_num,
                                 uint64_t frame_rip, int restartable)
{
    if (tid < 0 || tid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT ||
        g_lx_wait_rip[tid] == 0u) {
        return 0;
    }
    int match = frame_num == (uint64_t)g_lx_wait_num[tid] &&
                frame_rip == g_lx_wait_rip[tid];
    if (match) {
        g_lxw_deadline_ns[tid] = 0u;
    }
    if (match && restartable && g_lx_wait_restarts[tid] != 0u) {
        match = 0;
    }
    g_lx_wait_num[tid] = 0u;
    g_lx_wait_rip[tid] = 0u;
    return match;
}

uint64_t linux_signal_sleep_remainder(int32_t tid, int64_t remain_out[2]);
uint64_t linux_signal_sleep_remainder(int32_t tid, int64_t remain_out[2])
{
    if (tid < 0 || tid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        return 0u;
    }
    const uint64_t ptr = g_lx_sleep_remain_ptr[tid];
    const uint64_t until = g_lx_sleep_until_ns[tid];
    const uint64_t now = timer_monotonic_ns();
    const uint64_t left = until > now ? until - now : 0u;
    g_lx_sleep_remain_ptr[tid] = 0u;
    g_lx_sleep_until_ns[tid] = 0u;
    remain_out[0] = (int64_t)(left / 1000000000ull);
    remain_out[1] = (int64_t)(left % 1000000000ull);
    return ptr;
}

static int64_t linux_copy_cstring(char *out, uint64_t capacity,
                                  const char *user_ptr)
{
    if (user_ptr == NULL) {
        return LINUX_EFAULT;
    }
    uint64_t len = 0;
    if (process_user_cstring_length(user_ptr, capacity - 1u, &len) < 0) {
        return process_user_buffer_is_valid(user_ptr, capacity) ? LINUX_ENAMETOOLONG
                                                                : LINUX_EFAULT;
    }
    if (copy_from_user_trusted(out, user_ptr, len + 1u) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

static int64_t linux_realtime_seconds(void)
{
    return clock_realtime_ns() / 1000000000LL;
}

static int64_t linux_brk(uint64_t addr)
{

    uint64_t cursor = process_get_brk();
    if (addr == 0u) {
        return (int64_t)cursor;
    }
    if (process_set_brk(addr) < 0) {
        return (int64_t)cursor;
    }
    return (int64_t)addr;
}

#define LINUX_MSHARED_MAX 96
typedef struct {
    int32_t  in_use;
    int32_t  owner_pid;
    int32_t  fd;
    uint64_t uaddr;
    uint64_t length;
    uint64_t file_offset;
    uint64_t writeback_len;
    uint64_t file_key;
    uint64_t cr3;
    int32_t  writable;
} linux_mshared_t;

static linux_mshared_t g_linux_mshared[LINUX_MSHARED_MAX];
static spinlock_t g_linux_mshared_lock;
static int g_linux_mshared_ready;

static int64_t linux_pwrite64(uint64_t fd, uint64_t buf, uint64_t count,
                              uint64_t offset);

static void linux_mshared_init_once(void)
{
    if (!g_linux_mshared_ready) {
        spinlock_init(&g_linux_mshared_lock);
        g_linux_mshared_ready = 1;
    }
}

static void linux_mshared_note_write(int32_t fd, uint64_t offset,
                                     const uint8_t *data, uint64_t len)
{
    if (!g_linux_mshared_ready || data == NULL || len == 0u) {
        return;
    }
    uint64_t key = syscall_file_identity(fd);
    uint64_t cr3 = process_get_current_cr3();
    if (key == 0u || cr3 == 0u) {
        return;
    }
    uint64_t w_lo = offset;
    uint64_t w_hi = w_lo + len;
    for (int i = 0; i < LINUX_MSHARED_MAX; ++i) {
        uint64_t uaddr = 0u, foff = 0u, mlen = 0u;
        int match = 0;
        spinlock_lock(&g_linux_mshared_lock);
        const linux_mshared_t *e = &g_linux_mshared[i];
        if (e->in_use && e->file_key == key && e->cr3 == cr3) {
            uaddr = e->uaddr;
            foff = e->file_offset;
            mlen = e->length;
            match = 1;
        }
        spinlock_unlock(&g_linux_mshared_lock);
        if (!match) {
            continue;
        }
        uint64_t lo = w_lo > foff ? w_lo : foff;
        uint64_t hi = w_hi < foff + mlen ? w_hi : foff + mlen;
        if (lo >= hi) {
            continue;
        }
        (void)copy_to_user_trusted((void *)(uintptr_t)(uaddr + (lo - foff)),
                                   data + (lo - w_lo), hi - lo);
    }
}

static void linux_mshared_register(int32_t owner_pid, int32_t src_fd,
                                   uint64_t uaddr, uint64_t length,
                                   uint64_t file_offset, uint64_t writeback_len,
                                   int32_t writable)
{
    linux_mshared_init_once();
    syscall_file_set_write_observer(linux_mshared_note_write);
    uint64_t file_key = syscall_file_identity(src_fd);
    int32_t dup_fd = syscall_file_dup(src_fd);
    if (dup_fd < 0) {
        return;
    }
    spinlock_lock(&g_linux_mshared_lock);
    for (int i = 0; i < LINUX_MSHARED_MAX; ++i) {
        if (!g_linux_mshared[i].in_use) {
            g_linux_mshared[i].in_use = 1;
            g_linux_mshared[i].owner_pid = owner_pid;
            g_linux_mshared[i].fd = dup_fd;
            g_linux_mshared[i].uaddr = uaddr;
            g_linux_mshared[i].length = length;
            g_linux_mshared[i].file_offset = file_offset;
            g_linux_mshared[i].writeback_len = writeback_len;
            g_linux_mshared[i].file_key = file_key;
            g_linux_mshared[i].cr3 = process_get_current_cr3();
            g_linux_mshared[i].writable = writable;
            spinlock_unlock(&g_linux_mshared_lock);
            return;
        }
    }
    spinlock_unlock(&g_linux_mshared_lock);
    (void)syscall_file_close(dup_fd);
}

static void linux_mshared_flush_range(int32_t owner_pid, uint64_t lo,
                                      uint64_t hi, int unregister)
{
    if (!g_linux_mshared_ready) {
        return;
    }
    for (int i = 0; i < LINUX_MSHARED_MAX; ++i) {
        int32_t fd = -1;
        uint64_t uaddr = 0, wlen = 0, foff = 0;
        int do_unreg = 0;
        int writable = 0;

        spinlock_lock(&g_linux_mshared_lock);
        linux_mshared_t *e = &g_linux_mshared[i];
        if (e->in_use && e->owner_pid == owner_pid &&
            e->uaddr < hi && (e->uaddr + e->length) > lo) {
            fd = e->fd;
            uaddr = e->uaddr;
            wlen = e->writeback_len;
            foff = e->file_offset;
            writable = e->writable;
            if (unregister) {
                e->in_use = 0;
                do_unreg = 1;
            }
        }
        spinlock_unlock(&g_linux_mshared_lock);

        if (fd < 0) {
            continue;
        }
        uint64_t done = 0;
        while (writable && done < wlen) {
            uint64_t want = wlen - done;
            if (want > LINUX_MAX_IO_BYTES) want = LINUX_MAX_IO_BYTES;
            int64_t w = linux_pwrite64((uint64_t)fd, uaddr + done, want,
                                       foff + done);
            if (w <= 0) break;
            done += (uint64_t)w;
        }
        if (do_unreg) {
            (void)syscall_file_close(fd);
        }
    }
}

void linux_compat_mshared_release_pid(int32_t pid)
{
    if (!g_linux_mshared_ready) {
        return;
    }
    for (int i = 0; i < LINUX_MSHARED_MAX; ++i) {
        int32_t fd = -1;
        spinlock_lock(&g_linux_mshared_lock);
        if (g_linux_mshared[i].in_use && g_linux_mshared[i].owner_pid == pid) {
            fd = g_linux_mshared[i].fd;
            g_linux_mshared[i].in_use = 0;
        }
        spinlock_unlock(&g_linux_mshared_lock);
        if (fd >= 0) {
            (void)syscall_file_close(fd);
        }
    }
}

static bool linux_range_in_shadow_window(uint64_t addr, uint64_t length)
{
    const uint64_t end = addr + length;
    if (length == 0u || end < addr) {
        return false;
    }
    for (uint64_t va = addr & ~(uint64_t)(PAGE_SIZE - 1u); va < end; va += PAGE_SIZE) {
        if (!paging_is_user_shadow_window(va)) {
            return false;
        }
    }
    return true;
}

static void linux_mmap_replaces(uint64_t addr, uint64_t length)
{
    const int32_t self = process_get_current_pid();
    if (self < 0 || addr == 0u || length == 0u || addr + length < addr) {
        return;
    }
    linux_mshared_flush_range(self, addr, addr + length, 1);
    if (shared_memory_replace_range(addr, length)) {
        shared_file_unmapped();
    }
}

static int linux_range_in_display_window(uint64_t addr, uint64_t length)
{
    return addr < USER_DISPLAY_FB_LIMIT && length > 0u &&
           (addr >= USER_DISPLAY_FB_BASE || length > USER_DISPLAY_FB_BASE - addr);
}

static int linux_map_populated(uint64_t cr3, uint64_t addr, uint64_t length)
{
    swap_make_room(length / PAGE_SIZE);
    if (cr3 == 0u || length / PAGE_SIZE >= memory_free_pages()) {
        return -1;
    }
    return paging_map_user_range_alloc(cr3, addr, length, PAGE_RW | PAGE_USER);
}

static void *linux_map_shared_memory(int32_t handle, uint64_t offset, uint64_t length)
{
    if (offset + length < offset || offset + length > UINT32_MAX ||
        (offset + length > shared_memory_size(handle) &&
         shared_memory_grow(handle, offset + length) < 0)) {
        return NULL;
    }
    void *base = process_user_reserve(length);
    if (base == NULL) {
        return NULL;
    }
    if (shared_memory_map_fixed(handle, (uint64_t)(uintptr_t)base, offset, length) == NULL) {
        (void)process_user_munmap(base, length);
        return NULL;
    }
    return base;
}

static void *linux_move_shared_memory(uint64_t address, uint64_t length, uint64_t wanted)
{
    uint64_t offset = 0u;
    const int32_t handle = shared_memory_at(address, length, &offset);
    void *moved = handle > 0 ? linux_map_shared_memory(handle, offset, wanted) : NULL;
    vma_t area;
    if (moved != NULL && vma_next(process_get_current_pid(), address, &area)) {
        (void)vma_set(process_get_current_pid(), (uint64_t)(uintptr_t)moved, wanted, area.flags);
        (void)paging_protect_user_range(process_get_current_cr3(), (uint64_t)(uintptr_t)moved,
                                        wanted, vma_page_flags(area.flags));
        vma_clear(process_get_current_pid(), address, length);
        (void)shared_memory_unmap_range((void *)(uintptr_t)address, length);
        (void)process_user_munmap((void *)(uintptr_t)address, length);
    }
    return moved;
}

static int64_t linux_place_mapping(uint64_t addr, uint64_t length, uint64_t prot,
                                   uint64_t flags, uint64_t fd, uint64_t offset)
{
    if (length == 0u) {
        return LINUX_EINVAL;
    }

    if ((flags & (LINUX_MAP_FIXED | LINUX_MAP_FIXED_NOREPLACE)) != 0u &&
        linux_range_in_display_window(addr, length)) {
        return LINUX_ENOMEM;
    }

    if ((flags & (LINUX_MAP_FIXED | LINUX_MAP_FIXED_NOREPLACE)) != 0u &&
        !paging_user_fixed_range_allowed(addr, length)) {

        if ((flags & LINUX_MAP_FIXED_NOREPLACE) != 0u && addr < 0x100000000ULL) {
            return LINUX_EEXIST;
        }
        return LINUX_ENOMEM;
    }

    if ((flags & (LINUX_MAP_FIXED | LINUX_MAP_FIXED_NOREPLACE)) != 0u &&
        process_user_arena_fixed(addr, length,
                                 (flags & LINUX_MAP_FIXED_NOREPLACE) != 0u) < 0) {
        return LINUX_EEXIST;
    }

    if ((flags & LINUX_MAP_FIXED_NOREPLACE) != 0u) {
        if (addr == 0u || addr < 0x1000u ||
            (addr & (PAGE_SIZE - 1u)) != 0u) {
            return LINUX_EINVAL;
        }
        if (addr >= LINUX_USER_MAP_LIMIT ||
            length > LINUX_USER_MAP_LIMIT - addr) {
            return LINUX_ENOMEM;
        }
        uint64_t cr3 = process_get_current_cr3();
        if (cr3 == 0u) {
            return LINUX_ENOMEM;
        }
        uint64_t end = addr + length;
        uint64_t aligned_end =
            (end + PAGE_SIZE - 1u) & ~(PAGE_SIZE - 1u);
        if (aligned_end < end) {
            return LINUX_ENOMEM;
        }
        uint64_t next_page = 0;
        for (uint64_t page = addr; page < aligned_end; page = next_page) {
            next_page = page + PAGE_SIZE;
            uint64_t pte = paging_debug_leaf_pte(cr3, page);
            if (pte == 0u) {

                if (paging_shadow_page_reserved(cr3, page)) {
                    return LINUX_EEXIST;
                }
                next_page = paging_unmapped_span_end(cr3, page);
                continue;
            }
            uint64_t mapped_phys = pte & PAGE_FRAME_MASK;
            if ((pte & PAGE_PS) != 0u) {
                mapped_phys =
                    (mapped_phys & ~(0x200000ULL - 1u)) |
                    (page & (0x200000ULL - 1u));
            }

            int identity_mapping_available =
                (pte & (PAGE_PRESENT | PAGE_USER)) == PAGE_PRESENT &&
                mapped_phys == page &&
                paging_is_user_shadow_window(page);
            if (identity_mapping_available == 0) {
                return LINUX_EEXIST;
            }
        }
        flags |= LINUX_MAP_FIXED;
    } else if ((flags & LINUX_MAP_FIXED) != 0u &&
               (addr & (PAGE_SIZE - 1u)) == 0u) {
        linux_mmap_replaces(addr, length);
    }
    if ((flags & LINUX_MAP_ANONYMOUS) != 0u) {
        if ((flags & LINUX_MAP_FIXED) != 0u) {
            if (addr == 0u || addr < 0x1000u ||
                (addr & (PAGE_SIZE - 1u)) != 0u) {
                return LINUX_EINVAL;
            }

            if (process_user_addr_in_mmap_arena(addr, length)) {

                uint64_t cr3 = process_get_current_cr3();
                if (cr3 != 0u) {
                    (void)paging_unmap_range(cr3, addr, length);
                }

                int32_t self = process_get_current_pid();
                if (self >= 0) {
                    (void)filemap_register_zero(self, addr, length);
                }
                return (int64_t)addr;
            }
            if (addr >= LINUX_USER_MAP_LIMIT ||
                length > LINUX_USER_MAP_LIMIT - addr) {
                return LINUX_ENOMEM;
            }
            uint64_t cr3 = process_get_current_cr3();

            if (cr3 != 0u && linux_range_in_shadow_window(addr, length) &&
                paging_reserve_shadow_range(cr3, addr, length, (prot & 7u) != 0u) == 0) {
                int32_t self = process_get_current_pid();
                if (self >= 0) {
                    (void)filemap_register_zero(self, addr, length);
                }
                return (int64_t)addr;
            }
            if (linux_map_populated(cr3, addr, length) < 0) {
                return LINUX_ENOMEM;
            }
            return (int64_t)addr;
        }

        void *mapped = process_user_reserve(length);
        if (mapped == NULL) {
            return LINUX_ENOMEM;
        }
        return (int64_t)(uintptr_t)mapped;
    }

    if ((flags & LINUX_MAP_SHARED) != 0u && (flags & LINUX_MAP_FIXED) != 0u &&
        (offset & (PAGE_SIZE - 1u)) == 0u && (addr & (PAGE_SIZE - 1u)) == 0u &&
        addr != 0u) {
        int32_t fixed_handle = syscall_memfd_shm_handle((int32_t)fd);
        if (fixed_handle < 0 &&
            syscall_file_is_shareable((int32_t)fd)) {
            fixed_handle = syscall_file_share_pages((int32_t)fd, offset + length);
        }
        if (fixed_handle > 0 && offset + length > shared_memory_size(fixed_handle) &&
            (offset + length < offset || shared_memory_grow(fixed_handle, offset + length) < 0)) {
            return LINUX_ENOMEM;
        }
        if (fixed_handle > 0) {
            (void)shared_memory_set_public(fixed_handle);
            int32_t self = process_get_current_pid();
            if (self >= 0) {
                filemap_unregister_range(self, addr, length);
            }
            (void)shared_memory_unmap_range((void *)(uintptr_t)addr, length);
            if (shared_memory_map_fixed(fixed_handle, addr, offset, length) != NULL) {
                return (int64_t)addr;
            }
        }
    }

    const int32_t memfd_handle = syscall_memfd_shm_handle((int32_t)fd);
    if (memfd_handle >= 0) {
        if ((offset & (PAGE_SIZE - 1u)) != 0u) {
            return LINUX_EINVAL;
        }
        (void)shared_memory_set_public(memfd_handle);
        void *p = linux_map_shared_memory(memfd_handle, offset, length);
        return p != NULL ? (int64_t)(uintptr_t)p : LINUX_ENOMEM;
    }

    if ((flags & LINUX_MAP_SHARED) != 0u && (flags & LINUX_MAP_FIXED) == 0u &&
        (offset & (PAGE_SIZE - 1u)) == 0u) {
        const int32_t share_handle = syscall_file_share_pages((int32_t)fd, offset + length);
        void *p = share_handle > 0 ? linux_map_shared_memory(share_handle, offset, length) : NULL;
        if (p != NULL) {
            return (int64_t)(uintptr_t)p;
        }
    }

    if ((flags & LINUX_MAP_SHARED) != 0u && (flags & LINUX_MAP_32BIT) == 0u) {
        const int fixed = (flags & LINUX_MAP_FIXED) != 0u;
        if (!fixed || (addr != 0u && addr < LINUX_USER_MAP_LIMIT &&
                       length <= LINUX_USER_MAP_LIMIT - addr)) {
            int32_t self = process_get_current_pid();
            void *p = shared_file_mmap((int32_t)fd, fixed ? addr : 0u, offset,
                                       length, (prot & LINUX_PROT_WRITE) != 0u);
            if (p != NULL) {

                if (fixed && self >= 0) {
                    filemap_unregister_range(self, addr, length);
                }
                return (int64_t)(uintptr_t)p;
            }
        }
    }

    if (syscall_file_is_chardev((int32_t)fd)) {
        return syscall_file_dev_mmap((int32_t)fd, offset, length, prot, flags);
    }

    vfs_file_t vf;
    if (syscall_file_get_file_info((int32_t)fd, &vf, NULL) < 0) {
        return LINUX_EBADF;
    }
    if ((offset & (PAGE_SIZE - 1u)) != 0u) {
        return LINUX_EINVAL;
    }

    if (offset < (uint64_t)vf.size &&
        syscall_file_seek((int32_t)fd, 0, LINUX_SEEK_CUR) < 0) {
        return LINUX_ENODEV;
    }
    uint64_t read_len = 0;
    if (offset < (uint64_t)vf.size) {
        read_len = length;
        uint64_t remaining = (uint64_t)vf.size - offset;
        if (read_len > remaining) {
            read_len = remaining;
        }
    }

    if (length >= LINUX_MMAP_LAZY_MIN_BYTES &&
        ((flags & LINUX_MAP_SHARED) == 0u || (prot & LINUX_PROT_WRITE) == 0u)) {
        int32_t pid = process_get_current_pid();
        int32_t handle = syscall_file_mmap_acquire((int32_t)fd);
        uint64_t ro_mount = 0, ro_id = 0;
        if (handle >= 0 && (flags & LINUX_MAP_SHARED) != 0u &&
            !syscall_file_mmap_identity(handle, &ro_mount, &ro_id)) {
            syscall_file_mmap_release(handle);
            handle = -1;
        }
        if (handle >= 0) {
            void *reserved;
            if ((flags & LINUX_MAP_FIXED) != 0u) {
                if (addr == 0u || addr < 0x1000u ||
                    addr >= LINUX_USER_MAP_LIMIT ||
                    length > LINUX_USER_MAP_LIMIT - addr) {
                    syscall_file_mmap_release(handle);
                    return LINUX_EINVAL;
                }
                reserved = (void *)(uintptr_t)addr;

                if (process_user_addr_in_mmap_arena(addr, length) ||
                    linux_range_in_shadow_window(addr, length)) {
                    uint64_t fixed_cr3 = process_get_current_cr3();
                    if (fixed_cr3 != 0u) {
                        (void)paging_unmap_range(fixed_cr3, addr, length);
                    }
                }
            } else {
                reserved = process_user_reserve(length);
            }
            if (reserved != NULL &&
                filemap_register(pid, (uint64_t)(uintptr_t)reserved, length,
                                 handle, offset,
                                 PAGE_RW | PAGE_USER) == 0) {
                return (int64_t)(uintptr_t)reserved;
            }

            syscall_file_mmap_release(handle);
            __atomic_add_fetch(&g_linux_mmap_eager_count, 1u, __ATOMIC_RELAXED);
            __atomic_add_fetch(&g_linux_mmap_eager_bytes, length, __ATOMIC_RELAXED);
        }
    }

    void *mapped;
    if ((flags & LINUX_MAP_FIXED) != 0u) {
        if (addr == 0u || addr < 0x1000u) {
            return LINUX_EINVAL;
        }
        if (addr >= LINUX_USER_MAP_LIMIT ||
            length > LINUX_USER_MAP_LIMIT - addr) {
            return LINUX_ENOMEM;
        }
        uint64_t cr3 = process_get_current_cr3();
        if (linux_map_populated(cr3, addr, length) < 0) {
            return LINUX_ENOMEM;
        }
        mapped = (void *)(uintptr_t)addr;
    } else {
        mapped = process_user_mmap(length, flags);
        if (mapped == NULL) {
            return LINUX_ENOMEM;
        }
    }

    uint64_t total = 0;
    uint8_t chunk[4096];
    while (total < read_len) {
        uint64_t want = read_len - total;
        if (want > sizeof(chunk)) want = sizeof(chunk);
        int64_t count = syscall_file_pread((int32_t)fd, chunk, want,
                                           offset + total);
        if (count <= 0) break;
        if (copy_to_user_trusted((uint8_t *)(uintptr_t)mapped + total,
                                 chunk, (uint64_t)count) != 0u) {
            return LINUX_EFAULT;
        }
        total += (uint64_t)count;
    }

    if ((flags & LINUX_MAP_SHARED) != 0u) {
        int32_t self = process_get_current_pid();
        if (self >= 0) {
            linux_mshared_register(self, (int32_t)fd,
                                   (uint64_t)(uintptr_t)mapped, length,
                                   offset, read_len,
                                   (prot & 0x2u  ) != 0u);
        }
    }
    return (int64_t)(uintptr_t)mapped;
}

static bool linux_share_anonymous(uint64_t start, uint64_t length)
{
    const int32_t handle = shared_memory_create_anonymous(length);
    if (handle <= 0) {
        return false;
    }
    const bool mapped = shared_memory_map_fixed(handle, start, 0u, length) != NULL;
    (void)shared_memory_release(handle);
    return mapped;
}

static vma_file_t *linux_mapped_file(int32_t fd)
{
    char path[VMA_PATH_MAX];
    vfs_file_t file;
    if (!syscall_file_get_path(fd, path, sizeof(path))) {
        return syscall_memfd_shm_handle(fd) >= 0 ? vma_file_create("/memfd: (deleted)", 1u, 1u)
                                                 : NULL;
    }
    const bool known = syscall_file_get_file_info(fd, &file, NULL) >= 0;
    return vma_file_create(path, vfs_device_number(path), known ? file.internal_id : 0u);
}

static int64_t linux_mmap(uint64_t addr, uint64_t length, uint64_t prot,
                          uint64_t flags, uint64_t fd, uint64_t offset)
{
    const int64_t placed = linux_place_mapping(addr, length, prot, flags, fd, offset);
    if (placed < 0 && placed > -4096) {
        return placed;
    }
    if ((flags & (LINUX_MAP_ANONYMOUS | LINUX_MAP_SHARED)) ==
            (LINUX_MAP_ANONYMOUS | LINUX_MAP_SHARED) &&
        !linux_share_anonymous((uint64_t)placed, length)) {
        (void)process_user_munmap((void *)(uintptr_t)placed, length);
        return LINUX_ENOMEM;
    }
    uint32_t area = (uint32_t)prot & VMA_PROT;
    if ((area & VMA_READ) != 0u && PROCESS_ABI_IS_COMPAT32(process_get_current_abi_mode())) {
        area |= VMA_EXEC;
    }
    if ((flags & LINUX_MAP_SHARED) != 0u) {
        area |= VMA_SHARED;
    }
    vma_file_t *file = (flags & LINUX_MAP_ANONYMOUS) == 0u ? linux_mapped_file((int32_t)fd) : NULL;
    const int noted = vma_set_file(process_get_current_pid(), (uint64_t)placed, length, area,
                                   file, offset);
    vma_file_drop(file);
    if (noted < 0) {
        (void)process_user_munmap((void *)(uintptr_t)placed, length);
        return LINUX_ENOMEM;
    }
    if ((area & VMA_PROT) != VMA_PROT) {
        (void)paging_protect_user_range(process_get_current_cr3(), (uint64_t)placed, length,
                                        vma_page_flags(area));
    }
    perf_events_mapped(process_get_current_tid(), (uint64_t)placed);
    return placed;
}

static int64_t linux_epoll_ctl(uint64_t epfd, uint64_t op, uint64_t fd, uint64_t name,
                               uint64_t event_ptr)
{
    if (event_ptr == 0u &&
        (op == 1u || op == 3u)) {
        return LINUX_EFAULT;
    }
    if (event_ptr != 0u &&
        !process_user_buffer_is_valid((const void *)(uintptr_t)event_ptr,
                                      sizeof(epoll_event_t))) {
        return LINUX_EFAULT;
    }
    return (int64_t)syscall_epoll_ctl((int32_t)epfd, (int32_t)op,
                                      (int32_t)fd, (int32_t)name,
                                      (const epoll_event_t *)(uintptr_t)event_ptr);
}


static int64_t lx_wait_remaining_ms(uint64_t k0, uint64_t k1, uint64_t k2,
                                    int64_t timeout_ms)
{
    int32_t tid = process_get_current_tid();
    uint64_t now = timer_monotonic_ns();
    if (tid < 0 || tid >= (int32_t)LX_WAIT_SLOTS) {
        return timeout_ms;
    }
    if (g_lxw_deadline_ns[tid] == 0u || g_lxw_key[tid][0] != k0 ||
        g_lxw_key[tid][1] != k1 || g_lxw_key[tid][2] != k2) {
        g_lxw_key[tid][0] = k0;
        g_lxw_key[tid][1] = k1;
        g_lxw_key[tid][2] = k2;
        g_lxw_deadline_ns[tid] = now + (uint64_t)timeout_ms * 1000000ull;
        return timeout_ms;
    }
    if (now >= g_lxw_deadline_ns[tid]) {
        return 0;
    }
    return (int64_t)((g_lxw_deadline_ns[tid] - now + 999999ull) / 1000000ull);
}

static void lx_wait_done(void)
{
    int32_t tid = process_get_current_tid();
    if (tid >= 0 && tid < (int32_t)LX_WAIT_SLOTS) {
        g_lxw_deadline_ns[tid] = 0u;
    }
}

#define LX_WAIT_SLICE_MS 4u
#define LX_WAIT_SLICE_MAX_MS 32u

static int64_t linux_epoll_wait(uint64_t epfd, uint64_t events,
                                uint64_t maxevents, uint64_t timeout_ms,
                                int *should_switch_out, int *restart_out)
{
    if (maxevents == 0u || maxevents > 4096u) {
        return LINUX_EINVAL;
    }
    if (!process_user_buffer_is_valid((const void *)(uintptr_t)events,
                                      maxevents * sizeof(epoll_event_t))) {
        return LINUX_EFAULT;
    }
    int32_t tmo = (int32_t)timeout_ms;
    int finite = tmo > 0;
    if (finite) {
        int64_t left = lx_wait_remaining_ms(0xE9u, epfd, events, tmo);
        tmo = (int32_t)(left > (int64_t)LX_WAIT_SLICE_MAX_MS
                            ? (int64_t)LX_WAIT_SLICE_MAX_MS
                            : left);
    }
    int64_t rc = (int64_t)syscall_epoll_wait_ex((int32_t)epfd,
                                                (epoll_event_t *)(uintptr_t)events,
                                                (int32_t)maxevents,
                                                tmo,
                                                should_switch_out);
    if (finite) {
        if (rc == 0 && tmo > 0 && restart_out != NULL) {

            *restart_out = 1;
            return 0;
        }
        lx_wait_done();
    }

    if (rc == 0 && (int32_t)timeout_ms < 0 && restart_out != NULL) {
        *restart_out = 1;
    }
    return rc;
}

#define LINUX_POLLIN   0x0001
#define LINUX_POLLPRI  0x0002
#define LINUX_POLLOUT  0x0004
#define LINUX_POLLRDNORM 0x0040u
#define LINUX_POLLWRNORM 0x0100u
#define LINUX_POLLRDHUP  0x2000u
#define LINUX_POLLERR  0x0008
#define LINUX_POLLHUP  0x0010
#define LINUX_POLLNVAL 0x0020

#define LINUX_POLL_MAX_FDS  ((uint64_t)LXFD_MAX)
#define LINUX_POLL_BATCH    64u

#define LINUX_POLL_SLICE_MS 4u

typedef struct {
    int32_t fd;
    int16_t events;
    int16_t revents;
} linux_pollfd_t;

static int64_t linux_poll_common(uint64_t fds_ptr, uint64_t nfds,
                                 int64_t timeout_ms, int *should_switch_out,
                                 int *restart_out)
{

    if (nfds > LINUX_POLL_MAX_FDS) {
        return LINUX_EINVAL;
    }

    uint32_t slice_ms = LINUX_POLL_SLICE_MS;
    int finite = timeout_ms > 0;
    if (finite) {
        timeout_ms = lx_wait_remaining_ms(0x507Eu, fds_ptr, nfds, timeout_ms);
        if (timeout_ms == 0) {
            lx_wait_done();
        }
    }

    uint64_t generation = poll_wait_generation();

    if (nfds == 0u) {

        slice_ms = poll_wait_idle_slice(LINUX_POLL_SLICE_MS,
                                        LX_WAIT_SLICE_MAX_MS);
        if (timeout_ms > 0 && (uint32_t)timeout_ms < slice_ms) {
            slice_ms = (uint32_t)timeout_ms;
        }
        if (timeout_ms != 0 &&
            poll_wait_park(generation, slice_ms) != 0 &&
            should_switch_out != NULL) {
            *should_switch_out = 1;
        }
        if ((timeout_ms < 0 || (finite && timeout_ms > 0)) &&
            restart_out != NULL) {
            *restart_out = 1;
        }
        return 0;
    }

    uint64_t bytes = nfds * sizeof(linux_pollfd_t);
    if (fds_ptr == 0u ||
        !process_user_buffer_is_valid((void *)(uintptr_t)fds_ptr, bytes)) {
        return LINUX_EFAULT;
    }

    int64_t ready_count = 0;
    uint64_t nearest_timerfd = 0u;
    for (uint64_t base = 0; base < nfds;) {
        linux_pollfd_t pfds[LINUX_POLL_BATCH];
        const uint64_t count = nfds - base < LINUX_POLL_BATCH ? nfds - base
                                                              : LINUX_POLL_BATCH;
        const uint64_t at = fds_ptr + base * sizeof(linux_pollfd_t);
        if (copy_from_user(pfds, (const void *)(uintptr_t)at,
                           count * sizeof(linux_pollfd_t)) != 0u) {
            return LINUX_EFAULT;
        }
        for (uint64_t i = 0; i < count; ++i) {
            pfds[i].revents = 0;
            if (pfds[i].fd < 0) {
                continue;
            }
            uint32_t want = 0u;
            const uint16_t asked = (uint16_t)pfds[i].events;
            if ((asked & (LINUX_POLLIN | LINUX_POLLRDNORM)) != 0) want |= 0x1u;
            if ((asked & (LINUX_POLLOUT | LINUX_POLLWRNORM)) != 0) want |= 0x4u;
            if ((asked & LINUX_POLLPRI) != 0) want |= LINUX_POLLPRI;
            if ((asked & LINUX_POLLRDHUP) != 0) want |= LINUX_POLLRDHUP;

            int32_t global = lxfd_get(pfds[i].fd);
            uint32_t r = (global < 0) ? 0x20u
                                      : syscall_poll_one_fd(global,
                                            want != 0u ? want : (0x1u | 0x4u));
            uint16_t rev = 0;
            if ((r & 0x1u) != 0u)  rev |= LINUX_POLLIN | LINUX_POLLRDNORM;
            if ((r & 0x4u) != 0u)  rev |= LINUX_POLLOUT | LINUX_POLLWRNORM;
            if ((r & LINUX_POLLPRI) != 0u) rev |= LINUX_POLLPRI;
            if ((r & LINUX_POLLRDHUP) != 0u) rev |= LINUX_POLLRDHUP;
            if ((r & 0x8u) != 0u)  rev |= LINUX_POLLERR;
            if ((r & 0x10u) != 0u) rev |= LINUX_POLLHUP;
            if ((r & 0x20u) != 0u) rev |= LINUX_POLLNVAL;
            rev &= (uint16_t)(pfds[i].events |
                              LINUX_POLLERR | LINUX_POLLHUP | LINUX_POLLNVAL);
            if (rev != 0) {
                pfds[i].revents = (int16_t)rev;
                ++ready_count;
            }
            uint64_t deadline = 0u;
            if (timeout_ms != 0 && global >= 0 &&
                syscall_timerfd_deadline_ms(global, &deadline) &&
                (nearest_timerfd == 0u || deadline < nearest_timerfd)) {
                nearest_timerfd = deadline;
            }
        }

        if (copy_to_user((void *)(uintptr_t)at, pfds,
                         count * sizeof(linux_pollfd_t)) != 0u) {
            return LINUX_EFAULT;
        }
        base += count;
    }
    if (ready_count > 0 || timeout_ms == 0) {
        if (ready_count > 0) {
            poll_wait_idle_reset();
        }
        if (finite) {
            lx_wait_done();
        }
        return ready_count;
    }

    slice_ms = poll_wait_idle_slice(LINUX_POLL_SLICE_MS, LX_WAIT_SLICE_MAX_MS);
    if (timeout_ms > 0 && (uint32_t)timeout_ms < slice_ms) {
        slice_ms = (uint32_t)timeout_ms;
    }
    if (nearest_timerfd != 0u) {
        uint64_t now_ms = timer_monotonic_ns() / 1000000ULL;
        uint64_t wait_ms = nearest_timerfd > now_ms ? nearest_timerfd - now_ms : 1u;
        if (wait_ms < (uint64_t)slice_ms) {
            slice_ms = (uint32_t)wait_ms;
        }
    }
    if (poll_wait_park(generation, slice_ms) != 0 && should_switch_out != NULL) {
        *should_switch_out = 1;
    }
    if ((timeout_ms < 0 || finite) && restart_out != NULL) {
        *restart_out = 1;
    }
    return 0;
}

static int64_t linux_ppoll(uint64_t fds_ptr, uint64_t nfds, uint64_t tmo_ptr,
                           int *should_switch_out, int *restart_out)
{
    int64_t timeout_ms = -1;
    if (tmo_ptr != 0u) {
        struct { int64_t sec; int64_t nsec; } ts;
        if (copy_from_user(&ts, (const void *)(uintptr_t)tmo_ptr,
                           sizeof(ts)) != 0u) {
            return LINUX_EFAULT;
        }
        timeout_ms = (ts.sec >= 0 && ts.nsec >= 0)
                         ? (ts.sec * 1000 + (ts.nsec + 999999) / 1000000)
                         : 0;
    }
    return linux_poll_common(fds_ptr, nfds, timeout_ms, should_switch_out,
                             restart_out);
}


static int64_t linux_rt_sigaction(uint64_t signum, uint64_t act,
                                  uint64_t oldact, uint64_t sigsetsize)
{
    return syscall_rt_sigaction(signum, act, oldact, sigsetsize);
}

static int64_t linux_rt_sigprocmask(uint64_t how, uint64_t set,
                                    uint64_t oldset, uint64_t sigsetsize)
{
    return syscall_rt_sigprocmask(how, set, oldset, sigsetsize);
}

typedef struct {
    uint64_t ss_sp;
    int32_t ss_flags;
    int32_t __pad;
    uint64_t ss_size;
} linux_stack_arg_t;

static int64_t linux_sigaltstack(uint64_t new_ss_ptr, uint64_t old_ss_ptr)
{
    linux_stack_arg_t new_ss = {0};
    int has_new = (new_ss_ptr != 0u);
    if (has_new &&
        copy_from_user(&new_ss, (const void *)(uintptr_t)new_ss_ptr,
                       sizeof(new_ss)) != 0u) {
        return LINUX_EFAULT;
    }
    uint64_t old_sp = 0, old_size = 0;
    uint32_t old_flags = 0;
    if (process_sigaltstack(new_ss.ss_sp, new_ss.ss_size,
                            (uint32_t)new_ss.ss_flags, has_new,
                            &old_sp, &old_size, &old_flags) < 0) {
        return LINUX_EINVAL;
    }
    if (old_ss_ptr != 0u) {
        linux_stack_arg_t old_ss = {0};
        old_ss.ss_sp = old_sp;
        old_ss.ss_flags = (int32_t)old_flags;
        old_ss.ss_size = old_size;
        if (copy_to_user((void *)(uintptr_t)old_ss_ptr, &old_ss,
                         sizeof(old_ss)) != 0u) {
            return LINUX_EFAULT;
        }
    }
    return 0;
}

static int64_t linux_gettimeofday(uint64_t tv_ptr)
{
    if (tv_ptr == 0u) {
        return 0;
    }
    if (!process_user_buffer_is_valid((const void *)(uintptr_t)tv_ptr,
                                      sizeof(int64_t) * 2u)) {
        return LINUX_EFAULT;
    }
    int64_t now_ns = clock_realtime_ns();
    int64_t tv[2];
    tv[0] = now_ns / 1000000000LL;
    tv[1] = (now_ns % 1000000000LL) / 1000LL;
    if (copy_to_user_trusted((void *)(uintptr_t)tv_ptr, tv, sizeof(tv)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

static int64_t linux_uname(uint64_t uts_ptr)
{
    const uint64_t uts_size = 6u * LINUX_UTSNAME_LEN;
    if (!process_user_buffer_is_valid((const void *)(uintptr_t)uts_ptr,
                                      uts_size)) {
        return LINUX_EFAULT;
    }
    char uts[6 * LINUX_UTSNAME_LEN];
    memset(uts, 0, sizeof(uts));
    memcpy(uts + 0u, "Linux", 5u);
    namespace_uts_read(process_namespaces(), UTS_HOST_NAME, uts + 1u * LINUX_UTSNAME_LEN);
    namespace_uts_read(process_namespaces(), UTS_DOMAIN_NAME, uts + 5u * LINUX_UTSNAME_LEN);
    memcpy(uts + 2u * LINUX_UTSNAME_LEN, "6.1.0-implus", 12u);
    memcpy(uts + 3u * LINUX_UTSNAME_LEN, "#1 SMP ImplusOS", 15u);

    switch (process_get_current_abi_mode()) {
    case PROCESS_ABI_LINUX_I386:
        memcpy(uts + 4u * LINUX_UTSNAME_LEN, "i686", 4u);
        break;
    case PROCESS_ABI_LINUX_ARM64:
        memcpy(uts + 4u * LINUX_UTSNAME_LEN, "aarch64", 7u);
        break;
    default:
        memcpy(uts + 4u * LINUX_UTSNAME_LEN, "x86_64", 6u);
        break;
    }
    if (copy_to_user_trusted((void *)(uintptr_t)uts_ptr, uts, sizeof(uts)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

static int64_t linux_getcpu(uint64_t cpu_ptr, uint64_t node_ptr)
{
    const uint32_t cpu = smp_get_current_cpu_id();
    const uint32_t node = numa_node_of_cpu(cpu);
    if ((cpu_ptr != 0u &&
         copy_to_user((void *)(uintptr_t)cpu_ptr, &cpu, sizeof(cpu)) != 0u) ||
        (node_ptr != 0u &&
         copy_to_user((void *)(uintptr_t)node_ptr, &node, sizeof(node)) != 0u)) {
        return LINUX_EFAULT;
    }
    return 0;
}

#define LINUX_CLONE_NEWNS     0x00020000u
#define LINUX_CLONE_NEWUSER   0x10000000u
#define LINUX_CLONE_NEWCGROUP 0x02000000u
#define LINUX_CLONE_NEWUTS    0x04000000u
#define LINUX_CLONE_NEWIPC    0x08000000u
#define LINUX_CLONE_NEWPID    0x20000000u
#define LINUX_CLONE_NEWNET    0x40000000u

static int64_t linux_namespace_options(uint64_t flags, uint32_t *options_out)
{
    static const struct {
        uint32_t flag;
        uint32_t option;
    } known[] = {
        { LINUX_CLONE_NEWNS, PROCESS_FORK_NEWNS },   { LINUX_CLONE_NEWUSER, PROCESS_FORK_NEWUSER },
        { LINUX_CLONE_NEWUTS, PROCESS_FORK_NEWUTS }, { LINUX_CLONE_NEWIPC, PROCESS_FORK_NEWIPC },
        { LINUX_CLONE_NEWPID, PROCESS_FORK_NEWPID }, { LINUX_CLONE_NEWNET, PROCESS_FORK_NEWNET },
        { LINUX_CLONE_NEWCGROUP, PROCESS_FORK_NEWCGROUP },
    };
    uint32_t options = 0u;
    for (uint32_t i = 0u; i < sizeof(known) / sizeof(known[0]); ++i) {
        if ((flags & known[i].flag) != 0u) options |= known[i].option;
    }
    *options_out = options;
    return options == 0u || (options & PROCESS_FORK_NEWUSER) != 0u ||
           (process_has_capability(CAPABILITY_SYS_ADMIN) &&
            (process_may_administer() || process_in_userns())) ? 0 : LINUX_EPERM;
}

static int64_t linux_clone(uint64_t saved_rsp, uint64_t flags, uint64_t stack,
                           uint64_t parent_tid, uint64_t child_tid,
                           uint64_t tls, uint64_t pidfd_ptr, int *should_switch)
{
    uint32_t fork_opts = 0u;
    const int64_t allowed = linux_namespace_options(flags, &fork_opts);
    if (allowed != 0) {
        return allowed;
    }

    const bool wants_pidfd = (flags & LINUX_CLONE_PIDFD) != 0u;
    if (wants_pidfd && (flags & LINUX_CLONE_PARENT_SETTID) != 0u && pidfd_ptr == parent_tid) {
        return LINUX_EINVAL;
    }

    if ((flags & LINUX_CLONE_THREAD) == 0u) {
        const int64_t room = wants_pidfd ? linux_pidfd_reserve(pidfd_ptr) : 0;
        if (room != 0) {
            return room;
        }
        if ((flags & LINUX_CLONE_FS) != 0u) fork_opts |= PROCESS_FORK_SHARE_FS;
        int32_t child_pid = process_fork_ex_tid(
            stack, fork_opts,
            (flags & LINUX_CLONE_CHILD_SETTID) != 0u ? child_tid : 0u,
            (flags & LINUX_CLONE_CHILD_CLEARTID) != 0u ? child_tid : 0u);
        if (child_pid < 0) {
            return LINUX_EAGAIN;
        }

        if ((flags & LINUX_CLONE_PARENT_SETTID) != 0u && parent_tid != 0u) {
            int32_t pid32 = process_pid_as_seen_by_current(child_pid);
            (void)copy_to_user_trusted((void *)(uintptr_t)parent_tid,
                                       &pid32, sizeof(pid32));
        }

        if (should_switch != NULL) {
            *should_switch = 1;
        }
        if (wants_pidfd) {
            const int64_t given = linux_pidfd_give_child(child_pid, false, pidfd_ptr);
            if (given < 0) {
                (void)process_signal_deliver_group(child_pid, LINUX_SIGKILL);
                return given;
            }
        }
        return (int64_t)child_pid;
    }

    return linux_x64_clone_thread(saved_rsp, flags, stack, parent_tid, child_tid, tls,
                                  pidfd_ptr);
}

#define LINUX_CLONE_INTO_CGROUP 0x200000000ull

static int64_t linux_choose_child_cgroup(uint64_t flags, uint64_t fd)
{
    char path[256];
    char members[sizeof(path) + sizeof("/cgroup.procs")];
    if ((flags & LINUX_CLONE_THREAD) != 0u) {
        return LINUX_ENOTSUP;
    }
    if (fd > INT32_MAX) {
        return LINUX_EINVAL;
    }
    if (syscall_file_get_dir_path(lxfd_get((int32_t)fd), path, sizeof(path)) != 0) {
        return LINUX_EBADF;
    }
    const uint32_t group = cgroupfs_group_of(path);
    if (group >= CGROUP_MAX) {
        return LINUX_EBADF;
    }
    (void)snprintf(members, sizeof(members), "%s/cgroup.procs", path);
    return vfs_may(members, VFS_MAY_WRITE) ? cgroup_set_for_child(group) : LINUX_EACCES;
}

static int64_t linux_clone3(uint64_t saved_rsp, uint64_t args_ptr,
                            uint64_t args_size, int *should_switch)
{
    struct linux_clone_args {
        uint64_t flags;
        uint64_t pidfd;
        uint64_t child_tid;
        uint64_t parent_tid;
        uint64_t exit_signal;
        uint64_t stack;
        uint64_t stack_size;
        uint64_t tls;
        uint64_t set_tid;
        uint64_t set_tid_size;
        uint64_t cgroup;
    } args;

    if (args_ptr == 0u || args_size < 64u || args_size > sizeof(args) ||
        copy_from_user(&args, (const void *)(uintptr_t)args_ptr,
                       (size_t)args_size) != 0u) {
        return LINUX_EFAULT;
    }

    if ((args.flags & LINUX_CLONE_INTO_CGROUP) != 0u) {
        const int64_t rc = linux_choose_child_cgroup(args.flags, args.cgroup);
        if (rc != 0) {
            return rc;
        }
    }

    uint64_t flags = (args.flags & UINT32_MAX) | (args.exit_signal & 0x7fu);
    uint64_t child_stack = args.stack;
    if (child_stack != 0u) {

        if (args.stack_size == 0u) {
            child_stack = args.stack;
        } else if (child_stack > UINT64_MAX - args.stack_size) {
            return LINUX_EINVAL;
        } else {

            child_stack += args.stack_size;
        }
    }

    return linux_clone(saved_rsp, flags, child_stack, args.parent_tid,
                       args.child_tid, args.tls, args.pidfd, should_switch);
}

#define LINUX_INOTIFY_READ_MAX 65536u

#define LINUX_LARGE_READ (256u * PAGE_SIZE)

static void linux_make_room_for_read(uint64_t buf, uint64_t count)
{
    if (count < LINUX_LARGE_READ || buf + count < buf ||
        memory_free_pages() > get_total_memory_pages() / 8u + count / PAGE_SIZE) {
        return;
    }
    const uint64_t space = process_get_current_cr3();
    uint64_t missing = 0;
    for (uint64_t at = 0; at < count; at += PAGE_SIZE) {
        missing += paging_page_is_held(space, buf + at) ? 0u : 1u;
    }
    if (missing != 0u) {
        swap_make_room(missing);
    }
}

static int64_t linux_read(uint64_t fd, uint64_t buf, uint64_t count)
{
    if (count == 0u && syscall_file_inotify_instance((int32_t)fd) < 0 &&
        syscall_file_fanotify_instance((int32_t)fd) < 0) {
        return 0;
    }
    if (count > LINUX_MAX_RW_COUNT) {
        count = LINUX_MAX_RW_COUNT;
    }
    linux_make_room_for_read(buf, count);

    if (count != 0u &&
        !process_user_buffer_is_writable((const void *)(uintptr_t)buf, count)) {
        return LINUX_EFAULT;
    }
    if (syscall_eventfd_is_valid((int32_t)fd)) {
        uint8_t staged[8];
        if (count < sizeof(staged)) {
            return LINUX_EINVAL;
        }
        int64_t rc = syscall_eventfd_read((int32_t)fd, staged, sizeof(staged));
        if (rc < 0) {
            return rc;
        }
        if (copy_to_user_trusted((void *)(uintptr_t)buf, staged, sizeof(staged)) != 0u) {
            return LINUX_EFAULT;
        }
        return rc;
    }

    const uint64_t piece = count < LINUX_MAX_IO_BYTES ? count : LINUX_MAX_IO_BYTES;
    if (unix_socket_fd_in_range((int32_t)fd)) {
        return unix_socket_recv_user((int32_t)fd, buf, piece, 0u, NULL);
    }

    if (syscall_socket_fd_in_range((int32_t)fd)) {
        return linux_inet_stream_io((int32_t)fd, buf, count, 0);
    }

    const int32_t kfd = (int32_t)fd;
    if (syscall_file_fanotify_instance(kfd) >= 0) {
        return linux_fanotify_read(kfd, buf, count);
    }
    if (syscall_file_inotify_instance(kfd) >= 0) {
        const uint64_t staged_bytes = count < LINUX_INOTIFY_READ_MAX ? count
                                                                    : LINUX_INOTIFY_READ_MAX;
        uint8_t *staged = (uint8_t *)malloc((size_t)staged_bytes + 1u);
        if (staged == NULL) {
            return LINUX_ENOMEM;
        }
        int64_t rc = syscall_file_read(kfd, staged, staged_bytes);
        if (rc > 0 && copy_to_user_trusted((void *)(uintptr_t)buf, staged,
                                           (uint64_t)rc) != 0u) {
            rc = LINUX_EFAULT;
        }
        free(staged);
        return rc;
    }
    if (syscall_file_takes_messages(kfd)) {
        return syscall_file_read_message(kfd, (void *)(uintptr_t)buf, count);
    }
    const int whole = !syscall_file_is_event_source(kfd) &&
                      !syscall_file_is_pipe(kfd) && !syscall_file_is_pty(kfd);
    uint8_t chunk[4096];
    uint64_t cap = sizeof(chunk);
    uint8_t *bounce = count > sizeof(chunk) && !syscall_file_is_pty(kfd)
                          ? syscall_io_bounce_get(&cap) : NULL;
    uint8_t *data = bounce != NULL ? bounce : chunk;
    uint64_t total = 0;
    int64_t error = 0;
    while (total < count) {
        const uint64_t want = count - total < cap ? count - total : cap;
        const int64_t rc = syscall_file_read(kfd, data, want);
        if (rc < 0) {
            error = rc;
            break;
        }
        if (copy_to_user_trusted((uint8_t *)(uintptr_t)buf + total, data,
                                 (uint64_t)rc) != 0u) {
            error = LINUX_EFAULT;
            break;
        }
        total += (uint64_t)rc;
        if ((uint64_t)rc < want || !whole) {
            break;
        }
    }
    syscall_io_bounce_put(bounce);
    return total != 0u ? (int64_t)total : error;
}

static int64_t linux_resolve_path(char *path, uint64_t capacity);
static int64_t linux_follow_links(char *path, uint64_t cap, int follow_last);
static bool linux_path_exists(const char *path);

static int64_t linux_apply_root(char *path, uint64_t capacity)
{
    char root[256];
    int root_len = process_get_current_root(root, sizeof(root));
    if (root_len <= 0 || root[0] == '\0') {
        return 0;
    }
    uint64_t path_len = strlen(path);

    if (path_len == 1u) {
        if ((uint64_t)root_len + 1u > capacity) {
            return LINUX_ENAMETOOLONG;
        }
        memcpy(path, root, (uint64_t)root_len + 1u);
        return 0;
    }
    if ((uint64_t)root_len + path_len + 1u > capacity) {
        return LINUX_ENAMETOOLONG;
    }
    memmove(path + root_len, path, path_len + 1u);
    memcpy(path, root, (uint64_t)root_len);
    return 0;
}

static const char *linux_next_parent(const char *path)
{
    const char *at = strstr(path, "/..");
    while (at != NULL && at[3] != '\0' && at[3] != '/') {
        at = strstr(at + 3, "/..");
    }
    return at;
}

static int64_t linux_resolve_parents(char *path, uint64_t capacity)
{
    char before[256];
    char root[256];
    const char *at = linux_next_parent(path);
    if (at == NULL || process_get_current_root(root, sizeof(root)) > 0) {
        return 0;
    }
    for (uint32_t steps = 0u; at != NULL && at != path && steps < 128u; ++steps) {
        const size_t length = (size_t)(at - path);
        if (length >= sizeof(before)) {
            return LINUX_ENAMETOOLONG;
        }
        memcpy(before, path, length);
        before[length] = '\0';
        vfs_canonicalize_path(before);
        const int64_t rc = linux_follow_links(before, sizeof(before), 1);
        if (rc < 0) {
            return rc;
        }
        vfs_file_t file;
        if (vfs_find_file(before, &file)) {
            vfs_release_lookup(&file);
            return LINUX_ENOTDIR;
        }
        if (!linux_path_exists(before)) {
            return LINUX_ENOENT;
        }
        char *last = strrchr(before, '/');
        const size_t kept = last != NULL ? (size_t)(last - before) : 0u;
        const char *rest = at + 3;
        const size_t rest_length = strlen(rest);
        if (kept + rest_length + 2u > capacity) {
            return LINUX_ENAMETOOLONG;
        }
        memmove(path + kept, rest, rest_length + 1u);
        memcpy(path, before, kept);
        if (path[0] == '\0') {
            path[0] = '/';
            path[1] = '\0';
        }
        at = linux_next_parent(path);
    }
    return 0;
}

static int64_t linux_absolute_path(char *path, uint64_t capacity)
{
    const int64_t rc = linux_resolve_parents(path, capacity);
    if (rc < 0) {
        return rc;
    }
    char root[256];
    char over[256];
    const bool above = strncmp(path, "/..", 3u) == 0 && (path[3] == '\0' || path[3] == '/');
    vfs_canonicalize_path(path);
    if (above && process_get_current_root(root, sizeof(root)) > 0 &&
        mount_find_over(root, over, sizeof(over))) {
        const size_t length = strlen(over);
        const size_t rest = path[1] != '\0' ? strlen(path) : 0u;
        if (length + rest >= capacity) {
            return LINUX_ENAMETOOLONG;
        }
        memmove(path + length, path, rest);
        memcpy(path, over, length);
        path[length + rest] = '\0';
        return 0;
    }
    return linux_apply_root(path, capacity);
}

#define LINUX_ELOOP_RC (-40LL)
#define LINUX_O_NOFOLLOW 0x20000u
#define LINUX_O_EXCL     0x80u

static bool path_is_below(const char *path, const char *folder)
{
    const size_t length = strlen(folder);
    return strncmp(path, folder, length) == 0 && (path[length] == '/' || path[length] == '\0');
}

static int linux_path_may_hold_links(const char *p)
{
    static const char *const plain[] = { "/proc", "/dev", "/sys" };
    static const char *const linked[] = { "/dev/shm",   "/sys/class",  "/sys/dev/block",
                                          "/dev/fd",    "/dev/stdin",  "/dev/stdout",
                                          "/dev/stderr", "/sys/devices/system" };
    for (uint32_t i = 0u; i < sizeof(linked) / sizeof(linked[0]); ++i) {
        if (path_is_below(p, linked[i])) {
            return 1;
        }
    }
    for (uint32_t i = 0u; i < sizeof(plain) / sizeof(plain[0]); ++i) {
        if (path_is_below(p, plain[i])) {
            return mount_covers(p);
        }
    }
    return 1;
}

static void linux_follow_program_link(char *path, uint64_t cap)
{
    char target[256];
    const char *const last = strrchr(path, '/');
    if (last == NULL || strcmp(last, "/exe") != 0 || !path_is_below(path, "/proc") ||
        procfs_readlink(path, target, sizeof(target)) != 0 || target[0] != '/') {
        return;
    }
    const uint64_t length = strlen(target);
    if (length < cap) {
        memcpy(path, target, length + 1u);
    }
}

static const char *linux_after_descriptor(const char *path)
{
    if (!path_is_below(path, "/proc")) {
        return NULL;
    }
    const char *const owner = path + sizeof("/proc/") - 1u;
    const char *at = path[sizeof("/proc") - 1u] == '/' ? strchr(owner, '/') : NULL;
    if (at != NULL && strncmp(at, "/task/", 6u) == 0) {
        at = strchr(at + 6, '/');
    }
    if (at == NULL || strncmp(at, "/fd/", 4u) != 0 || at[4] < '0' || at[4] > '9') {
        return NULL;
    }
    at += 4;
    while (*at >= '0' && *at <= '9') {
        ++at;
    }
    return *at == '\0' || *at == '/' ? at : NULL;
}

static int64_t linux_follow_descriptor_link(char *path, uint64_t cap)
{
    const char *const rest = linux_after_descriptor(path);
    if (rest == NULL) {
        return 0;
    }
    char link[256];
    char target[256];
    const size_t head = (size_t)(rest - path);
    if (head >= sizeof(link)) {
        return LINUX_ENAMETOOLONG;
    }
    memcpy(link, path, head);
    link[head] = '\0';
    if (procfs_readlink(link, target, sizeof(target)) != 0 || target[0] != '/') {
        return *rest == '\0' ? 0 : LINUX_ENOENT;
    }
    const size_t length = strlen(target);
    const size_t tail = strlen(rest);
    if (length + tail >= cap) {
        return LINUX_ENAMETOOLONG;
    }
    memmove(path + length, rest, tail + 1u);
    memcpy(path, target, length);
    vfs_canonicalize_path(path);
    return 0;
}

static int64_t linux_follow_links(char *path, uint64_t cap, int follow_last)
{
    if (path[0] != '/') {
        return 0;
    }
    if (follow_last) {
        linux_follow_program_link(path, cap);
    }
    for (uint32_t hops = 0u; hops < 40u; ++hops) {
        const char *const beyond = linux_after_descriptor(path);
        if (beyond != NULL && *beyond == '/') {
            const int64_t rc = linux_follow_descriptor_link(path, cap);
            if (rc < 0) {
                return rc;
            }
        }
        if (!linux_path_may_hold_links(path)) {
            return 0;
        }
        uint64_t len = strlen(path);
        uint64_t i = 1u;
        int replaced = 0;
        while (i < len) {
            uint64_t end = i;
            while (end < len && path[end] != '/') {
                ++end;
            }
            if (end >= len && !follow_last) {
                break;
            }
            char save = path[end];
            path[end] = '\0';
            char target[256];
            int32_t n = linux_path_may_hold_links(path)
                ? vfs_readlink(path, target, (uint32_t)sizeof(target) - 1u)
                : -1;
            path[end] = save;
            if (n > 0) {
                target[n] = '\0';
                char out[512];
                uint64_t o = 0u;
                if (target[0] != '/') {

                    uint64_t parent = i - 1u;
                    memcpy(out, path, parent + 1u);
                    o = parent + 1u;
                }
                uint64_t tl = (uint64_t)n;
                uint64_t rest = len - end;
                if (o + tl + rest + 1u > sizeof(out)) {
                    return LINUX_ENAMETOOLONG;
                }
                memcpy(out + o, target, tl);
                o += tl;
                memcpy(out + o, path + end, rest);
                o += rest;
                out[o] = '\0';
                vfs_canonicalize_path(out);
                uint64_t ol = strlen(out);
                if (ol + 1u > cap) {
                    return LINUX_ENAMETOOLONG;
                }
                memcpy(path, out, ol + 1u);
                replaced = 1;
                break;
            }
            i = end + 1u;
        }
        if (!replaced) {
            return 0;
        }
    }
    return LINUX_ELOOP_RC;
}

static int64_t linux_follow_to_node(char *path, uint64_t cap)
{
    const int64_t rc = linux_follow_links(path, cap, 1);
    const char *const rest = rc >= 0 ? linux_after_descriptor(path) : NULL;
    char named[256];
    if (rest == NULL || *rest != '\0') {
        return rc;
    }
    const int32_t own = procfs_parse_fd_path(path);
    const bool known = own >= 0
        ? syscall_file_current_path(own, named, sizeof(named))
        : procfs_readlink(path, named, sizeof(named)) == 0 && named[0] == '/' &&
              linux_path_exists(named);
    if (!known) {
        return 0;
    }
    const size_t length = strlen(named);
    if (length >= cap) {
        return LINUX_ENAMETOOLONG;
    }
    memcpy(path, named, length + 1u);
    return 0;
}

static int64_t linux_finish_joined_path(char *path, uint64_t capacity)
{
    vfs_canonicalize_path(path);
    char root[256];
    int root_len = process_get_current_root(root, sizeof(root));
    if (root_len <= 1 || root[0] == '\0') {
        return 0;
    }
    while (root_len > 1 && root[root_len - 1] == '/') {
        root[--root_len] = '\0';
    }
    uint64_t rl = (uint64_t)root_len;
    if (strncmp(path, root, rl) == 0 && (path[rl] == '\0' || path[rl] == '/')) {
        return 0;
    }
    if (rl + 1u > capacity) {
        return LINUX_ENAMETOOLONG;
    }
    memcpy(path, root, rl + 1u);
    return 0;
}

static int linux_path_under_root(const char *dir)
{
    char root[256];
    int root_len = process_get_current_root(root, sizeof(root));
    if (root_len <= 1 || root[0] == '\0') {
        return 1;
    }
    while (root_len > 1 && root[root_len - 1] == '/') {
        root[--root_len] = '\0';
    }
    size_t rl = (size_t)root_len;
    return strncmp(dir, root, rl) == 0 && (dir[rl] == '\0' || dir[rl] == '/');
}

static int64_t linux_finish_from(const char *start, char *path, uint64_t capacity)
{
    if (linux_path_under_root(start)) {
        return linux_finish_joined_path(path, capacity);
    }
    const int64_t rc = linux_resolve_parents(path, capacity);
    if (rc < 0) {
        return rc;
    }
    vfs_canonicalize_path(path);
    return 0;
}

static int64_t linux_resolve_at_raw(uint64_t dirfd, char *path,
                                    uint64_t capacity);

static int64_t linux_resolve_at(uint64_t dirfd, char *path, uint64_t capacity)
{
    if (path[0] == '\0') {
        return LINUX_ENOENT;
    }
    int64_t rc = linux_resolve_at_raw(dirfd, path, capacity);
    if (rc < 0) {
        return rc;
    }
    return linux_follow_links(path, capacity, 0);
}

static int64_t linux_resolve_at_raw(uint64_t dirfd, char *path,
                                    uint64_t capacity)
{
    if (path[0] == '/') {
        return linux_absolute_path(path, capacity);
    }
    if ((int32_t)dirfd == LINUX_AT_FDCWD) {
        return linux_resolve_path(path, capacity);
    }
    char dir[256];
    if (syscall_file_get_dir_path((int32_t)dirfd, dir, sizeof(dir)) != 0) {
        return LINUX_EBADF;
    }
    uint64_t dir_len = strlen(dir);
    while (dir_len > 1u && dir[dir_len - 1u] == '/') {
        dir[--dir_len] = '\0';
    }
    uint64_t path_len = strlen(path);

    if (path_len == 1u && path[0] == '.') {
        if (dir_len + 1u > capacity) {
            return LINUX_ENAMETOOLONG;
        }
        memcpy(path, dir, dir_len + 1u);
        return 0;
    }
    if (dir_len + 1u + path_len + 1u > capacity) {
        return LINUX_ENAMETOOLONG;
    }
    memmove(path + dir_len + 1u, path, path_len + 1u);
    memcpy(path, dir, dir_len);
    path[dir_len] = '/';

    return linux_finish_from(dir, path, capacity);
}

static int64_t linux_resolve_path_raw(char *path, uint64_t capacity);

static int64_t linux_resolve_path(char *path, uint64_t capacity)
{
    if (path[0] == '\0') {
        return LINUX_ENOENT;
    }
    int64_t rc = linux_resolve_path_raw(path, capacity);
    if (rc < 0) {
        return rc;
    }
    return linux_follow_links(path, capacity, 0);
}

static int64_t linux_resolve_path_raw(char *path, uint64_t capacity)
{
    if (path[0] == '/') {
        return linux_absolute_path(path, capacity);
    }
    char cwd[256];
    if (process_get_current_cwd(cwd, sizeof(cwd)) != 0) {
        cwd[0] = '/';
        cwd[1] = '\0';
    }
    uint64_t cwd_len = strlen(cwd);
    while (cwd_len > 1u && cwd[cwd_len - 1u] == '/') {
        cwd[cwd_len - 1u] = '\0';
        --cwd_len;
    }
    uint64_t path_len = strlen(path);
    if (cwd_len == 1u && cwd[0] == '/') {
        if (path_len + 2u > capacity) {
            return LINUX_ENAMETOOLONG;
        }
        memmove(path + 1u, path, path_len + 1u);
        path[0] = '/';
        return linux_finish_from(cwd, path, capacity);
    }
    if (cwd_len + path_len + 2u > capacity) {
        return LINUX_ENAMETOOLONG;
    }
    memmove(path + cwd_len + 1u, path, path_len + 1u);
    memcpy(path, cwd, cwd_len);
    path[cwd_len] = '/';
    return linux_finish_from(cwd, path, capacity);
}

static int64_t linux_open_resolved(char *path, uint64_t flags, uint64_t mode);
static bool linux_names_folder(const char *path);
static bool linux_device_is_allowed(const char *path, uint64_t flags);
static void linux_apply_create_mode(const char *path, uint64_t mode);
static bool linux_path_exists(const char *path);

#define LINUX_PARENT_BYTES 256u

static int64_t linux_open_path(uint64_t path_ptr, uint64_t flags,
                               uint64_t mode)
{
    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path),
                                    (const char *)(uintptr_t)path_ptr);
    if (rc < 0) {
        return rc;
    }
    const bool folder = linux_names_folder(path);
    rc = linux_resolve_path(path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    if (folder && (flags & LINUX_O_CREAT) != 0u) {
        return LINUX_EISDIR;
    }
    return linux_open_resolved(path, folder ? flags | LINUX_O_DIRECTORY : flags, mode);
}

static int64_t linux_parent_error(const char *path)
{
    char parent[LINUX_PARENT_BYTES];
    const char *const last = strrchr(path, '/');
    const size_t length = last != NULL ? (size_t)(last - path) : 0u;
    if (length == 0u || length >= sizeof(parent)) {
        return 0;
    }
    memcpy(parent, path, length);
    parent[length] = '\0';
    vfs_file_t file;
    if (vfs_find_file(parent, &file)) {
        vfs_release_lookup(&file);
        return LINUX_ENOTDIR;
    }
    return linux_path_exists(parent) ? 0 : LINUX_ENOENT;
}

static int64_t linux_make_directory(const char *path, uint64_t mode)
{
    int64_t result = linux_parent_error(path);
    if (result == 0) {
        result = (int64_t)syscall_file_mkdir(path);
    }
    if (result == 0) {
        linux_apply_create_mode(path, mode);
    }
    return result;
}

static bool linux_path_is_file(const char *path)
{
    vfs_file_t file;
    if (!vfs_find_file(path, &file)) {
        return false;
    }
    vfs_release_lookup(&file);
    return true;
}

static bool linux_names_folder(const char *path)
{
    const size_t length = strlen(path);
    return length > 1u && path[length - 1u] == '/';
}

static int64_t linux_open_resolved(char *path, uint64_t flags, uint64_t mode)
{
    int64_t result;
    const bool exclusive =
        (flags & (LINUX_O_CREAT | LINUX_O_EXCL)) == (LINUX_O_CREAT | LINUX_O_EXCL);
    if ((flags & LINUX_O_NOFOLLOW) == 0u) {

        int64_t frc = linux_follow_links(path, 256u, exclusive ? 0 : 1);
        if (frc < 0) {
            return frc;
        }
    }
    if (!linux_device_is_allowed(path, flags)) {
        return LINUX_EPERM;
    }
    if ((flags & LINUX_O_DIRECTORY) != 0u) {
        const int64_t rc = linux_follow_descriptor_link(path, 256u);
        if (rc < 0) {
            return rc;
        }
        result = (int64_t)syscall_file_register_dir(path);
        if (result == LINUX_ENOENT && linux_path_is_file(path)) {
            result = LINUX_ENOTDIR;
        }
    } else if (exclusive) {
        result = linux_parent_error(path);
        if (result == 0) {
            result = (int64_t)syscall_file_creat_excl(path, flags);
        }
        if (result >= 0) {
            linux_apply_create_mode(path, mode);
        }
    } else {
        result = (int64_t)syscall_file_open(path, flags);
        if (result == LINUX_ENOENT && (flags & LINUX_O_CREAT) != 0u && !linux_path_exists(path)) {
            result = linux_parent_error(path);
            if (result == 0) {
                result = (int64_t)syscall_file_creat_ex(path, flags);
            }
            if (result >= 0) {

                linux_apply_create_mode(path, mode);
            }
        } else if (result == LINUX_ENOENT && (flags & 3u) != 0u && linux_path_exists(path)) {
            result = LINUX_EISDIR;
        } else if (result == LINUX_ENOENT && (flags & 3u) == 0u) {

            int32_t dir_fd = syscall_file_register_dir(path);
            if (dir_fd >= 0 || dir_fd == (int32_t)LINUX_EACCES) {
                result = (int64_t)dir_fd;
            }
        }
    }
    return result;
}

int64_t linux_executable_path(char *path, uint64_t capacity)
{
    if (!lx_current_is_linux()) {
        return 0;
    }
    const int64_t rc = linux_resolve_path(path, capacity);
    return rc < 0 ? rc : linux_follow_links(path, capacity, 1);
}

static int64_t linux_execve(uint64_t path_ptr, uint64_t argv_ptr,
                            uint64_t envp_ptr)
{
    return (int64_t)process_execve(
        (const char *)(uintptr_t)path_ptr,
        (const char *const *)(uintptr_t)argv_ptr,
        (const char *const *)(uintptr_t)envp_ptr);
}

typedef struct {
    uint64_t st_dev;
    uint64_t st_ino;
    uint64_t st_nlink;
    uint32_t st_mode;
    uint32_t st_uid;
    uint32_t st_gid;
    uint32_t __pad0;
    uint64_t st_rdev;
    int64_t st_size;
    int64_t st_blksize;
    int64_t st_blocks;
    int64_t st_atime;
    int64_t st_atime_nsec;
    int64_t st_mtime;
    int64_t st_mtime_nsec;
    int64_t st_ctime;
    int64_t st_ctime_nsec;
    int64_t __unused[3];
} linux_stat64_t;

static uint64_t linux_public_ino(uint64_t ino)
{
    static uint64_t secret;
    if (ino <= INT64_MAX) {
        return ino != 0u ? ino : 1u;
    }
    uint64_t key = __atomic_load_n(&secret, __ATOMIC_ACQUIRE);
    if (key == 0u) {
        uint64_t fresh = 0u;
        kernel_random_bytes((uint8_t *)&fresh, sizeof(fresh));
        fresh = (fresh & (uint64_t)INT64_MAX) | 1u;
        key = __atomic_compare_exchange_n(&secret, &key, fresh, false, __ATOMIC_ACQ_REL,
                                          __ATOMIC_ACQUIRE) ? fresh : key;
    }
    return ino ^ key;
}

static void linux_stat_fill_common_ino(linux_stat64_t *st, uint64_t size,
                                       uint64_t ino)
{
    st->st_dev = 1u;
    st->st_ino = linux_public_ino(ino);
    st->st_nlink = 1;

    {
        uint32_t cu = 0, cg = 0;
        (void)process_get_credentials(process_get_current_pid(), &cu, &cg);
        st->st_uid = cu;
        st->st_gid = cg;
    }
    st->st_size = (int64_t)size;
    st->st_blksize = 512;
    st->st_blocks = (int64_t)((size + 511u) / 512u);
}

static void linux_stat_set_times(linux_stat64_t *st, const vfs_times_t *t)
{
    st->st_atime = t->atime.sec;
    st->st_atime_nsec = (int64_t)t->atime.nsec;
    st->st_mtime = t->mtime.sec;
    st->st_mtime_nsec = (int64_t)t->mtime.nsec;
    st->st_ctime = t->ctime.sec;
    st->st_ctime_nsec = (int64_t)t->ctime.nsec;
}

static void linux_stat_set_owner(linux_stat64_t *st, const char *path, vfs_file_t *file)
{
    uint32_t uid, gid;
    vfs_identity_t assigned;
    if (vfs_get_owner(path, file, &uid, &gid)) {
        st->st_uid = uid;
        st->st_gid = gid;
    } else if (path != NULL && vfs_identify(path, &assigned)) {
        st->st_uid = assigned.uid;
        st->st_gid = assigned.gid;
        st->st_mode &= ~0777u | assigned.mode;
    }
    id_map_t map;
    if (process_get_id_map(process_get_current_pid(), false, &map)) {
        st->st_uid = id_map_show(&map, st->st_uid);
    }
    if (process_get_id_map(process_get_current_pid(), true, &map)) {
        st->st_gid = id_map_show(&map, st->st_gid);
    }
    if ((st->st_mode & LINUX_S_IFMT) != LINUX_S_IFDIR) {
        st->st_nlink = vfs_get_links(path, file);
    }
}

static void linux_stat_set_file_owner(linux_stat64_t *st, int32_t fd, vfs_file_t *file)
{
    uint32_t uid, gid;
    char path[256];
    const bool named = !vfs_get_owner(NULL, file, &uid, &gid) &&
                       syscall_file_get_path(fd, path, sizeof(path));
    linux_stat_set_owner(st, named ? path : NULL, file);
}

static void linux_stat_fill_common(linux_stat64_t *st, uint64_t size)
{
    linux_stat_fill_common_ino(st, size, 0u);
}

static int64_t linux_fill_stat_for_fd(int32_t fd, linux_stat64_t *st,
                                      vfs_times_t *times);

static int32_t linux_proc_task_dir_pid(const char *path)
{
    if (path == NULL || strncmp(path, "/proc/", 6) != 0) {
        return -1;
    }
    const char *rest = path + 6;
    int32_t pid;
    if (strncmp(rest, "self/", 5) == 0) {
        pid = process_get_current_pid();
        rest += 5;
    } else {
        pid = 0;
        int digits = 0;
        while (*rest >= '0' && *rest <= '9') {
            pid = pid * 10 + (*rest - '0');
            ++rest;
            ++digits;
        }
        if (digits == 0 || *rest != '/') {
            return -1;
        }
        ++rest;
    }
    if (strcmp(rest, "task") != 0 && strcmp(rest, "task/") != 0) {
        return -1;
    }
    return pid;
}

static uint32_t linux_unstored_file_mode(const vfs_file_t *vf, bool writable)
{
    uint32_t mode = writable ? 0644u : 0444u;
    if (vf->fs_driver != NULL &&
        (vf->fs_driver->media_kind == VFS_MEDIA_KIND_DISK ||
         vf->fs_driver->media_kind == VFS_MEDIA_KIND_OPTICAL)) {
        mode |= 0111u;
    }
    return mode;
}

static uint32_t linux_node_type(vfs_file_t *file)
{
    const uint32_t special = vfs_special_type(NULL, file);
    return special != 0u ? special : LINUX_S_IFREG;
}

static int64_t linux_fill_stat_for_path_node(const char *path, linux_stat64_t *st,
                                             vfs_times_t *times)
{
    memset(st, 0, sizeof(*st));

    char moved[256];
    bool read_only = false;
    const char *real = mount_translate(path, moved, sizeof(moved), &read_only) ? moved : path;

    if (linux_path_may_hold_links(path)) {
        char target[256];
        int32_t n = vfs_readlink(path, target, (uint32_t)sizeof(target));
        if (n > 0) {
            linux_stat_fill_common_ino(st, (uint64_t)n, vfs_directory_identity(real));
            st->st_mode = 0xA000u | 0x1FFu;
            linux_stat_set_owner(st, path, NULL);
            (void)vfs_get_times(path, NULL, times);
            return 0;
        }
    }

    vfs_file_t vf;
    uint64_t rdev = 0u;
    if (vfs_find_file(path, &vf)) {
        linux_stat_fill_common_ino(st, vf.size, vf.internal_id);
        (void)vfs_get_times(path, &vf, times);
        if (blockfs_file_rdev(&vf, &rdev)) {
            st->st_mode = LINUX_S_IFBLK | (uint32_t)vfs_get_mode(path);
            st->st_size = 0;
            st->st_rdev = rdev;
        } else if (vfs_file_takes_messages(&vf)) {
            st->st_mode = LINUX_S_IFCHR | (uint32_t)vfs_get_mode(path);
            st->st_size = 0;
            st->st_rdev = LINUX_MESSAGE_RDEV;
        } else if (devfs_path_is_device(real)) {
            st->st_mode = LINUX_S_IFCHR | (uint32_t)vfs_get_mode(path);
            st->st_size = 0;
            st->st_rdev = devfs_path_rdev(real);
        } else {
            int32_t stored = vfs_get_mode(path);
            st->st_mode = linux_node_type(&vf) |
                          (stored >= 0 ? (uint32_t)stored
                                       : linux_unstored_file_mode(&vf, true));
        }
        linux_stat_set_owner(st, path, NULL);
        vfs_release_lookup(&vf);
        return 0;
    }

    {
        int32_t proc_fd = procfs_parse_fd_path(path);
        if (proc_fd >= 0) {
            return linux_fill_stat_for_fd(proc_fd, st, times);
        }
    }

    int32_t dir_handle = vfs_opendir(path);
    if (dir_handle < 0) {

        if (unix_socket_path_bound(real)) {
            linux_stat_fill_common(st, 0);
            st->st_mode = LINUX_S_IFSOCK | 0x1EDu;
            return 0;
        }
        return LINUX_ENOENT;
    }
    (void)vfs_closedir(dir_handle);
    linux_stat_fill_common_ino(st, 0, vfs_directory_identity(real));
    (void)vfs_get_times(path, NULL, times);

    int32_t stored = vfs_get_mode(path);
    st->st_mode = LINUX_S_IFDIR | (uint32_t)(stored >= 0 ? stored : 0x1ED);
    linux_stat_set_owner(st, path, NULL);

    {
        int32_t task_pid = linux_proc_task_dir_pid(real);
        if (task_pid >= 0) {
            int32_t threads = process_count_threads(task_pid);
            if (threads < 1) {
                threads = 1;
            }
            st->st_nlink = 2u + (uint64_t)(uint32_t)threads;
        }
    }
    return 0;
}

static int64_t linux_fill_stat_for_path(const char *path, linux_stat64_t *st,
                                        vfs_times_t *times)
{
    vfs_boot_times(times);
    int64_t rc = linux_fill_stat_for_path_node(path, st, times);
    if (rc == 0) {
        st->st_dev = vfs_device_number(path);
        linux_stat_set_times(st, times);
    }
    return rc;
}

#define LINUX_LINK_MODE      0xA1FFu
#define LINUX_PROC_LINK_SIZE 64u

static int64_t linux_fill_stat_for_link(const char *path, linux_stat64_t *st,
                                        vfs_times_t *times)
{
    char target[256];
    if (!path_is_below(path, "/proc") || procfs_readlink(path, target, sizeof(target)) != 0) {
        return linux_fill_stat_for_path(path, st, times);
    }
    memset(st, 0, sizeof(*st));
    vfs_boot_times(times);
    linux_stat_fill_common_ino(st, LINUX_PROC_LINK_SIZE, vfs_directory_identity(path));
    st->st_mode = LINUX_LINK_MODE;
    st->st_dev = vfs_device_number(path);
    linux_stat_set_owner(st, path, NULL);
    linux_stat_set_times(st, times);
    return 0;
}

static int64_t linux_stat_path(const char *path, bool follows, uint64_t statbuf_ptr)
{
    if (statbuf_ptr == 0u ||
        !process_user_buffer_is_valid((const void *)(uintptr_t)statbuf_ptr,
                                      sizeof(linux_stat64_t))) {
        return LINUX_EFAULT;
    }
    linux_stat64_t st;
    vfs_times_t times;
    int64_t rc = follows ? linux_fill_stat_for_path(path, &st, &times)
                         : linux_fill_stat_for_link(path, &st, &times);
    if (rc != 0) {
        return rc;
    }
    if (copy_to_user_trusted((void *)(uintptr_t)statbuf_ptr, &st, sizeof(st)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

#define LINUX_KIND_DEVICE 0xF000u

static bool linux_fill_stat_for_kind(int32_t fd, linux_stat64_t *st)
{
    uint64_t number = 0u;
    uint64_t size = 0u;
    uint32_t mode = 0x180u;
    const descriptor_kind_t kind = syscall_file_kind(fd, &number);
    switch (kind) {
        case DESCRIPTOR_OTHER:   return false;
        case DESCRIPTOR_PIPE:    mode = LINUX_S_IFIFO | 0x180u; break;
        case DESCRIPTOR_SOCKET:  mode = LINUX_S_IFSOCK | 0x1FFu; break;
        case DESCRIPTOR_PROCESS: mode = 0x1C0u; break;
        case DESCRIPTOR_MEMORY: {
            vfs_file_t file;
            mode = LINUX_S_IFREG | 0x1FFu;
            size = syscall_file_get_file_info(fd, &file, NULL) == 0 ? file.size : 0u;
            break;
        }
        default: break;
    }
    linux_stat_fill_common_ino(st, size, number);
    st->st_dev = LINUX_KIND_DEVICE + (uint64_t)kind;
    st->st_ino = number + 1u;
    st->st_mode = mode;
    st->st_blksize = 4096;
    return true;
}

static int64_t linux_fill_stat_for_fd_node(int32_t fd, linux_stat64_t *st,
                                           vfs_times_t *times)
{
    memset(st, 0, sizeof(*st));

    if (linux_fill_stat_for_kind(fd, st)) {
        return 0;
    }

    vfs_file_t vf;
    uint32_t writable = 0;
    if (syscall_file_get_file_info(fd, &vf, &writable) == 0) {
        linux_stat_fill_common_ino(st, vf.size, vf.internal_id);
        (void)vfs_get_times(NULL, &vf, times);

        uint64_t rdev = 0u;
        if (blockfs_file_rdev(&vf, &rdev)) {
            st->st_mode = LINUX_S_IFBLK | (uint32_t)vfs_get_file_mode(&vf);
            st->st_size = 0;
            st->st_rdev = rdev;
            linux_stat_set_owner(st, NULL, &vf);
        } else if (syscall_file_is_chardev(fd)) {
            const int32_t mode = vfs_get_file_mode(&vf);
            st->st_mode = LINUX_S_IFCHR | (mode >= 0 ? (uint32_t)mode : 0x1B6u);
            linux_stat_set_owner(st, NULL, &vf);

            st->st_rdev = vfs_file_takes_messages(&vf) ? LINUX_MESSAGE_RDEV
                                                       : devfs_file_rdev(&vf);
        } else {

            int32_t stored = vfs_get_file_mode(&vf);
            uint32_t perm;
            if (stored >= 0) {
                perm = (uint32_t)stored;
            } else {
                perm = linux_unstored_file_mode(
                    &vf, writable != 0u || (vf.fs_driver != NULL &&
                                            vf.fs_driver->write_at != NULL));
            }
            st->st_mode = linux_node_type(&vf) | perm;
            linux_stat_set_file_owner(st, fd, &vf);
        }
        return 0;
    }
    if (syscall_file_is_dir(fd)) {
        char dpath[256];
        uint64_t dino = 0u;
        int32_t stored = -1;
        if (syscall_file_get_dir_path(fd, dpath, sizeof(dpath)) == 0) {
            dino = vfs_directory_identity(dpath);
            (void)vfs_get_times(dpath, NULL, times);
            stored = vfs_get_mode(dpath);
        }
        linux_stat_fill_common_ino(st, 0, dino);
        st->st_mode = LINUX_S_IFDIR | (uint32_t)(stored >= 0 ? stored : 0x1ED);
        if (dino != 0u) {
            linux_stat_set_owner(st, dpath, NULL);
        }
        st->st_blksize = 4096;
        return 0;
    }

    if (syscall_file_std_is_console(fd)) {
        linux_stat_fill_common_ino(st, 0, 0x434F4E534F4C4500ULL + (uint64_t)(uint32_t)fd);
        st->st_mode = LINUX_S_IFCHR | 0x190u;
        st->st_rdev = 0x0501u;
        return 0;
    }
    return LINUX_EBADF;
}

static int64_t linux_fill_stat_for_fd(int32_t fd, linux_stat64_t *st,
                                      vfs_times_t *times)
{
    vfs_boot_times(times);
    int64_t rc = linux_fill_stat_for_fd_node(fd, st, times);
    if (rc == 0) {
        char path[256];
        if (syscall_file_get_path(fd, path, sizeof(path)) ||
            syscall_file_get_dir_path(fd, path, sizeof(path)) == 0) {
            st->st_dev = vfs_device_number(path);
        }
        linux_stat_set_times(st, times);
    }
    return rc;
}

static int64_t linux_stat_fd(int32_t fd, uint64_t statbuf_ptr)
{
    if (statbuf_ptr == 0u ||
        !process_user_buffer_is_valid((const void *)(uintptr_t)statbuf_ptr,
                                      sizeof(linux_stat64_t))) {
        return LINUX_EFAULT;
    }
    linux_stat64_t st;
    vfs_times_t times;
    int64_t rc = linux_fill_stat_for_fd(fd, &st, &times);
    if (rc != 0) {
        return rc;
    }
    if (copy_to_user_trusted((void *)(uintptr_t)statbuf_ptr, &st, sizeof(st)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

typedef struct {
    uint64_t d_ino;
    int64_t d_off;
    uint16_t d_reclen;
    uint8_t d_type;
    char d_name[256];
} linux_dirent64_t;

static uint64_t linux_entry_ino(const char *dir, const vfs_dirent_t *entry)
{
    if (entry->id != 0u) {
        return linux_public_ino(entry->id);
    }
    uint64_t length = strlen(dir);
    while (length > 0u && dir[length - 1u] == '/') --length;
    if (strcmp(entry->name, "..") == 0) {
        while (length > 0u && dir[length - 1u] != '/') --length;
        while (length > 0u && dir[length - 1u] == '/') --length;
    }
    char path[520];
    const bool is_dots = strcmp(entry->name, ".") == 0 || strcmp(entry->name, "..") == 0;
    (void)snprintf(path, sizeof(path), "%.*s%s%s", (int)length, dir,
                   is_dots && length != 0u ? "" : "/", is_dots ? "" : entry->name);
    return vfs_directory_identity(path);
}

static void linux_ask_for_entry(const char *dir, linux_dirent64_t *out)
{
    char path[520];
    linux_stat64_t st;
    vfs_times_t times;
    (void)snprintf(path, sizeof(path), "%s/%s", dir, out->d_name);
    vfs_canonicalize_path(path);
    if (linux_fill_stat_for_path(path, &st, &times) == 0) {
        out->d_ino = st.st_ino;
        out->d_type = (uint8_t)((st.st_mode & VFS_TYPE_MASK) >> 12u);
    }
}

static int64_t linux_getdents64(int32_t fd, uint64_t buf_ptr, uint64_t count)
{
    if (buf_ptr == 0u || count == 0u ||
        !process_user_buffer_is_valid((const void *)(uintptr_t)buf_ptr,
                                      count)) {
        return LINUX_EFAULT;
    }
    if (!syscall_file_may_list(fd)) {
        return LINUX_EPERM;
    }
    char dir_path[256];
    char moved[256];
    bool read_only = false;
    if (syscall_file_get_dir_path(fd, dir_path, sizeof(dir_path)) != 0) {
        return LINUX_ENOTDIR;
    }
    const char *real_dir = mount_translate(dir_path, moved, sizeof(moved), &read_only) ? moved
                                                                                       : dir_path;
    const bool holds_devices = path_is_below(real_dir, "/dev");
    uint64_t written = 0;
    for (;;) {
        vfs_dirent_t entry;
        int32_t rc = syscall_file_get_dir_dirent(fd, &entry);
        if (rc <= 0) {
            break;
        }
        uint64_t name_len = 0;
        while (name_len < sizeof(entry.name) && entry.name[name_len] != '\0') {
            ++name_len;
        }
        uint16_t reclen =
            (uint16_t)((offsetof(linux_dirent64_t, d_name) + name_len + 1u + 7u) &
                       ~7ULL);
        if (written + reclen > count) {

            (void)syscall_file_unget_dir_dirent(fd, &entry);
            if (written == 0u) {
                return LINUX_EINVAL;
            }
            break;
        }
        linux_dirent64_t d;
        memset(&d, 0, sizeof(d));
        d.d_ino = linux_entry_ino(real_dir, &entry);
        d.d_reclen = reclen;
        d.d_type = (uint8_t)((entry.type != 0u     ? entry.type
                              : entry.is_directory ? LINUX_S_IFDIR : LINUX_S_IFREG) >> 12u);
        memcpy(d.d_name, entry.name, name_len);
        d.d_name[name_len] = '\0';
        if (entry.type == 0u && entry.id == 0u && !entry.is_directory && holds_devices) {
            linux_ask_for_entry(dir_path, &d);
        }
        d.d_off = syscall_file_dir_position(fd);
        if (copy_to_user_trusted((uint8_t *)(uintptr_t)buf_ptr + written,
                                 &d, reclen) != 0u) {
            return LINUX_EFAULT;
        }
        written += reclen;
    }
    syscall_file_notify_listing(fd);
    return (int64_t)written;
}

static int64_t linux_rseq(uint64_t rseq, uint64_t length, uint64_t flags,
                          uint32_t sig)
{
    if ((flags & LINUX_RSEQ_FLAG_UNREGISTER) != 0u) {
        return (int64_t)process_rseq_unregister();
    }
    if (flags != 0u) {
        return LINUX_EINVAL;
    }
    if (rseq == 0u) {
        return LINUX_EINVAL;
    }
    if (length != (uint64_t)PROCESS_RSEQ_AREA_SIZE) {
        return LINUX_EINVAL;
    }
    if (!process_user_buffer_is_valid((void *)(uintptr_t)rseq,
                                      PROCESS_RSEQ_AREA_SIZE)) {
        return LINUX_EFAULT;
    }
    return (int64_t)process_rseq_register(rseq, sig);
}

#define LINUX_MS_REMOUNT      0x0020u
#define LINUX_MS_BIND         0x1000u
#define LINUX_MS_MOVE         0x2000u
#define LINUX_CLONE_NEW_ANY   (LINUX_CLONE_NEWNS | LINUX_CLONE_NEWCGROUP | \
                               LINUX_CLONE_NEWUTS | LINUX_CLONE_NEWIPC | \
                               LINUX_CLONE_NEWUSER | LINUX_CLONE_NEWPID | \
                               LINUX_CLONE_NEWNET)

static int64_t linux_unshare(uint64_t flags)
{

    const uint64_t known = LINUX_CLONE_NEW_ANY | LINUX_CLONE_FS |
                           0x00000400u   |
                           0x00040000u  ;
    if ((flags & ~known) != 0u) {
        return LINUX_EINVAL;
    }
    uint32_t options = 0u;
    const int64_t allowed = linux_namespace_options(flags, &options);
    if (allowed != 0) {
        return allowed;
    }
    if (!process_split_namespaces(options)) {
        return LINUX_ENOMEM;
    }
    if ((options & PROCESS_FORK_NEWNS) != 0u && mount_unshare() != 0) {
        return LINUX_ENOMEM;
    }
    if ((options & PROCESS_FORK_NEWUSER) != 0u) process_enter_userns();
    return 0;
}

#define LINUX_CLONE_NEW_KNOWN (LINUX_CLONE_NEWNS | LINUX_CLONE_NEWUSER | LINUX_CLONE_NEWCGROUP | \
                               LINUX_CLONE_NEWUTS | LINUX_CLONE_NEWIPC | LINUX_CLONE_NEWPID | \
                               LINUX_CLONE_NEWNET)

static int64_t linux_join_process(int32_t pid, uint64_t kinds)
{
    uint32_t wanted = 0u;
    if (kinds == 0u || (kinds & ~(uint64_t)LINUX_CLONE_NEW_KNOWN) != 0u ||
        (kinds & LINUX_CLONE_NEWUSER) != 0u) {
        return LINUX_EINVAL;
    }
    if (pid < 0 || !process_is_alive(pid)) {
        return LINUX_ESRCH;
    }
    if (!process_may_inspect(pid)) {
        return LINUX_EPERM;
    }
    int64_t rc = linux_namespace_options(kinds, &wanted);
    for (uint32_t option = 1u; rc == 0 && wanted != 0u; option <<= 1) {
        if ((wanted & option) != 0u) {
            wanted &= ~option;
            rc = process_join_namespace(pid, option);
        }
    }
    return rc;
}

static int64_t linux_setns(uint64_t fd, uint64_t kind)
{
    char path[64];
    int32_t pid = 0;
    uint32_t option = 0u;
    if (!process_may_administer()) {
        return LINUX_EPERM;
    }
    const int32_t file = lxfd_get((int32_t)fd);
    const int32_t handle = syscall_file_process_handle(file);
    if (handle != PROCESS_HANDLE_NONE) {
        return linux_join_process(process_handle_pid(handle), kind);
    }
    if (file < 0 || !syscall_file_get_path(file, path, sizeof(path))) {
        return LINUX_EBADF;
    }
    if (!procfs_parse_namespace_path(path, &pid, &option)) {
        return LINUX_EINVAL;
    }
    uint32_t wanted = 0u;
    const int64_t rc = linux_namespace_options(kind, &wanted);
    if (rc != 0 || (wanted != 0u && wanted != option)) {
        return rc != 0 ? rc : LINUX_EINVAL;
    }
    return process_join_namespace(pid, option);
}

static int64_t linux_set_host_name(uts_name_t which, uint64_t name_ptr, uint64_t length)
{
    char name[NAMESPACE_NAME_MAX];
    if (!process_has_capability(CAPABILITY_SYS_ADMIN) ||
        (!process_may_administer() &&
         !(process_in_userns() && process_namespaces()->uts_id != 0u))) {
        return LINUX_EPERM;
    }
    if (length >= sizeof(name)) {
        return LINUX_EINVAL;
    }
    memset(name, 0, sizeof(name));
    if (length != 0u &&
        copy_from_user(name, (const void *)(uintptr_t)name_ptr, (size_t)length) != 0u) {
        return LINUX_EFAULT;
    }
    namespace_uts_write(process_namespaces(), which, name);
    return 0;
}

static int64_t linux_find_place(char *path, uint64_t capacity)
{
    int64_t rc = linux_resolve_path(path, capacity);
    if (rc >= 0) {
        rc = linux_follow_descriptor_link(path, capacity);
    }
    return rc < 0 ? rc : linux_follow_links(path, capacity, 1);
}

static int64_t linux_describe_place(linux_place_t *place)
{
    linux_stat64_t st;
    vfs_times_t times;
    const int64_t rc = linux_fill_stat_for_path(place->path, &st, &times);
    place->is_folder = rc == 0 && (st.st_mode & 0xF000u) == LINUX_S_IFDIR;
    return rc;
}

int64_t linux_locate(uint64_t dirfd, uint64_t path_ptr, bool follow, linux_place_t *out)
{
    const uint64_t cap = sizeof(out->path);
    int64_t rc = linux_copy_cstring(out->path, cap, (const char *)(uintptr_t)path_ptr);
    if (rc >= 0) {
        rc = out->path[0] != '\0' ? linux_resolve_at(dirfd, out->path, cap) : LINUX_ENOENT;
    }
    if (rc >= 0 && follow) {
        rc = linux_follow_descriptor_link(out->path, cap);
    }
    if (rc >= 0 && follow) {
        rc = linux_follow_links(out->path, cap, 1);
    }
    return rc < 0 ? rc : linux_describe_place(out);
}

int64_t linux_locate_descriptor(int32_t fd, linux_place_t *out)
{
    if (fd == LINUX_AT_FDCWD) {
        out->path[0] = '.';
        out->path[1] = '\0';
        const int64_t rc = linux_resolve_path(out->path, sizeof(out->path));
        return rc < 0 ? rc : linux_describe_place(out);
    }
    if (syscall_file_get_dir_path(fd, out->path, sizeof(out->path)) != 0 &&
        !syscall_file_get_path(fd, out->path, sizeof(out->path))) {
        return LINUX_EBADF;
    }
    return linux_describe_place(out);
}

int64_t linux_open_place(linux_place_t *place, uint64_t flags)
{
    return linux_open_resolved(place->path, flags & ~(uint64_t)LINUX_O_CREAT, 0u);
}

static int64_t linux_copy_place(char *out, uint64_t capacity, uint64_t path_ptr)
{
    const int64_t rc = linux_copy_cstring(out, capacity, (const char *)(uintptr_t)path_ptr);
    return rc < 0 ? rc : linux_find_place(out, capacity);
}

static int64_t linux_mount_fuse_user(const char *source, const char *target,
                                     const char *type, uint64_t flags, uint64_t data_ptr)
{
    char options[512];
    const int64_t rc = linux_copy_cstring(options, sizeof(options),
                                          (const char *)(uintptr_t)data_ptr);
    if (rc < 0) {
        return rc;
    }
    const char *at = options;
    while (at != NULL && strncmp(at, "fd=", 3u) != 0) {
        at = strchr(at, ',');
        at = at != NULL ? at + 1 : NULL;
    }
    int32_t given = 0;
    for (const char *p = at != NULL ? at + 3 : ""; *p >= '0' && *p <= '9' && given < 1000000; ++p) {
        given = given * 10 + (*p - '0');
    }
    const int32_t fd = at != NULL ? lxfd_get(given) : -1;
    vfs_file_t device;
    if (fd < 0 || syscall_file_get_file_info(fd, &device, NULL) < 0) {
        return LINUX_EINVAL;
    }
    return linux_mount_fuse(&device, source, target, type, options, flags);
}

static int64_t linux_mount_user(uint64_t source_ptr, uint64_t target_ptr, uint64_t type_ptr,
                                uint64_t flags, uint64_t data_ptr)
{
    char source[256] = "none";
    char target[256];
    char type[32] = "";
    int64_t rc = linux_copy_place(target, sizeof(target), target_ptr);
    if (rc >= 0 && source_ptr != 0u) {
        rc = linux_copy_cstring(source, sizeof(source), (const char *)(uintptr_t)source_ptr);
        const bool is_path = source[0] == '/' || (flags & (LINUX_MS_BIND | LINUX_MS_MOVE)) != 0u;
        if (rc >= 0 && is_path) {
            rc = linux_find_place(source, sizeof(source));
        }
    }
    if (rc >= 0 && type_ptr != 0u) {
        rc = linux_copy_cstring(type, sizeof(type), (const char *)(uintptr_t)type_ptr);
    }
    if (rc >= 0 && data_ptr != 0u && fuse_fs_type(type) &&
        (flags & (LINUX_MS_BIND | LINUX_MS_MOVE | LINUX_MS_REMOUNT)) == 0u) {
        return linux_mount_fuse_user(source, target, type, flags, data_ptr);
    }
    char options[64];
    if (rc >= 0 && data_ptr != 0u && (flags & LINUX_MS_REMOUNT) != 0u &&
        linux_copy_cstring(options, sizeof(options), (const char *)(uintptr_t)data_ptr) >= 0 &&
        strcmp(options, "allow_other") == 0) {
        return linux_mount_share(target);
    }
    return rc < 0 ? rc : linux_mount(source, target, type, flags);
}

static int64_t linux_umount_user(uint64_t target_ptr, uint64_t flags)
{
    char target[256];
    const int64_t rc = linux_copy_place(target, sizeof(target), target_ptr);
    return rc < 0 ? rc : linux_umount(target, flags);
}

static int64_t linux_pivot_root_user(uint64_t new_ptr, uint64_t old_ptr)
{
    char new_root[256];
    char put_old[256];
    int64_t rc = linux_copy_place(new_root, sizeof(new_root), new_ptr);
    if (rc >= 0) {
        rc = linux_copy_place(put_old, sizeof(put_old), old_ptr);
    }
    return rc < 0 ? rc : linux_pivot_root(new_root, put_old);
}

static int64_t linux_chroot(uint64_t path_ptr)
{
    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path),
                                    (const char *)(uintptr_t)path_ptr);
    if (rc < 0) {
        return rc;
    }

    rc = linux_resolve_path(path, sizeof(path));
    if (rc < 0) {
        return rc;
    }

    if (strncmp(path, "/proc/self/", 11) == 0 || strcmp(path, "/proc/self") == 0) {
        char pinned[256];
        int n = snprintf(pinned, sizeof(pinned), "/proc/%d%s",
                         (int)process_memory_owner_pid_of(process_get_current_pid()),
                         path + 10);
        if (n <= 0 || (size_t)n >= sizeof(pinned)) {
            return LINUX_ENAMETOOLONG;
        }
        memcpy(path, pinned, (size_t)n + 1u);
    }

    int32_t handle = vfs_opendir(path);
    if (handle < 0) {
        return LINUX_ENOENT;
    }
    (void)vfs_closedir(handle);
    if (process_set_current_root(path) != 0) {
        return LINUX_EINVAL;
    }
    return 0;
}

static int64_t linux_prctl_ext(uint64_t option, uint64_t arg2, uint64_t arg3,
                               uint64_t arg4, uint64_t arg5);

static int64_t linux_prctl(uint64_t option, uint64_t arg2, uint64_t arg3,
                           uint64_t arg4, uint64_t arg5)
{
    (void)arg3;
    (void)arg4;
    (void)arg5;
    switch (option) {
        case LINUX_PR_TASK_PERF_EVENTS_DISABLE:
        case LINUX_PR_TASK_PERF_EVENTS_ENABLE:
            perf_events_control_task(process_get_current_tid(),
                                     option == LINUX_PR_TASK_PERF_EVENTS_ENABLE);
            return 0;
        case LINUX_PR_SET_NAME: {

            char name[16];
            uint64_t i = 0;
            for (; i < sizeof(name) - 1u; ++i) {
                char ch = '\0';
                if (copy_from_user(&ch, (const char *)(uintptr_t)arg2 + i,
                                   1u) != 0u) {
                    return (i == 0u) ? LINUX_EFAULT : 0;
                }
                if (ch == '\0') {
                    break;
                }
                name[i] = ch;
            }
            name[i] = '\0';
            return (int64_t)process_set_current_name(name, 15u);
        }
        case LINUX_PR_GET_NAME: {
            char name[16];
            if (process_get_current_name(name, sizeof(name)) < 0) {
                return -1;
            }
            name[15] = '\0';
            if (!process_user_buffer_is_valid((void *)(uintptr_t)arg2, 16u)) {
                return LINUX_EFAULT;
            }
            return copy_to_user_trusted((void *)(uintptr_t)arg2,
                                        name, 16u) != 0u ? LINUX_EFAULT : 0;
        }
        default:
            return linux_prctl_ext(option, arg2, arg3, arg4, arg5);
    }
}

static int64_t linux_getcwd(uint64_t buf, uint64_t size)
{
    if (buf == 0u || size == 0u) {
        return LINUX_EINVAL;
    }
    if (!process_user_buffer_is_valid((void *)(uintptr_t)buf, size)) {
        return LINUX_EFAULT;
    }
    char cwd[256];
    if (process_get_current_cwd(cwd, sizeof(cwd)) < 0) {
        return -1;
    }
    char root[256];
    const int root_length = process_get_current_root(root, sizeof(root));
    const char *shown = cwd;
    if (root_length > 1 && path_is_below(cwd, root)) {
        shown = cwd[root_length] != '\0' ? cwd + root_length : "/";
    }
    uint64_t len = strlen(shown) + 1u;
    if (len > size) {
        return LINUX_ERANGE;
    }
    return copy_to_user_trusted((void *)(uintptr_t)buf, shown, len) != 0u ?
        LINUX_EFAULT : (int64_t)len;
}

static int64_t linux_chdir(uint64_t path_ptr)
{
    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path),
                                    (const char *)(uintptr_t)path_ptr);
    if (rc < 0) {
        return rc;
    }
    rc = linux_resolve_path(path, sizeof(path));
    if (rc == 0) {
        rc = linux_follow_links(path, sizeof(path), 1);
    }
    if (rc < 0) {
        return rc;
    }
    vfs_file_t vf;
    if (vfs_find_file(path, &vf)) {
        vfs_release_lookup(&vf);
        return LINUX_ENOTDIR;
    }
    int32_t dir_handle = vfs_opendir(path);
    if (dir_handle < 0) {
        return LINUX_ENOENT;
    }
    (void)vfs_closedir(dir_handle);
    return (int64_t)process_set_current_cwd(path);
}

typedef struct {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t sin_zero[8];
} linux_sockaddr_in_t;

typedef struct {
    uint16_t sin6_family;
    uint16_t sin6_port;
    uint32_t sin6_flowinfo;
    uint8_t sin6_addr[NET_ADDRESS_BYTES];
    uint32_t sin6_scope_id;
} linux_sockaddr_in6_t;

typedef union {
    linux_sockaddr_in_t v4;
    linux_sockaddr_in6_t v6;
} linux_sockaddr_inet_t;

typedef struct {
    uint16_t sll_family;
    uint16_t sll_protocol;
    int32_t  sll_ifindex;
    uint16_t sll_hatype;
    uint8_t  sll_pkttype;
    uint8_t  sll_halen;
    uint8_t  sll_addr[8];
} linux_sockaddr_ll_t;
#define LINUX_SOCKADDR_LL_MIN 12u
#define LINUX_ARPHRD_ETHER 1u

#define LINUX_SOCKADDR_IN6_MIN 24u
#define LINUX_ENETUNREACH      (-101)
#define LINUX_ENOBUFS          (-105)

static inline uint16_t linux_be16_to_host(uint16_t value)
{
    return (uint16_t)((value >> 8) | (uint16_t)(value << 8));
}

static inline uint32_t linux_be32_to_host(uint32_t value)
{
    return ((value & 0xFFu) << 24) | ((value & 0xFF00u) << 8) |
           ((value >> 8) & 0xFF00u) | ((value >> 24) & 0xFFu);
}

static inline uint32_t linux_host_to_be32(uint32_t value)
{
    return ((value & 0xFFu) << 24) | ((value & 0xFF00u) << 8) |
           ((value >> 8) & 0xFF00u) | ((value >> 24) & 0xFFu);
}

typedef struct {
    uint16_t sun_family;
    char sun_path[108];
} linux_sockaddr_un_t;

static int64_t linux_sockaddr_family(uint64_t addr_ptr, uint16_t *family_out)
{
    if (addr_ptr == 0u) {
        return LINUX_EFAULT;
    }
    if (copy_from_user(family_out, (const void *)(uintptr_t)addr_ptr,
                       sizeof(*family_out)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

#define LINUX_PRIVATE_NAME_PREFIX 7u
#define LINUX_NAME_ESCAPE         '\002'
#define LINUX_UN_FAMILY_SIZE      2u

static int32_t linux_abstract_prefix(char *out, size_t capacity)
{
    const namespace_set_t *spaces = process_namespaces();
    const uint32_t network = spaces != NULL ? spaces->net : 0u;
    return network == 0u ? snprintf(out, capacity, "@")
                         : snprintf(out, capacity, "@\001%05x", network);
}

static void linux_encode_abstract(const char *raw, size_t length, char *out)
{
    size_t used = 0u;
    for (size_t i = 0u; i < length; ++i) {
        if ((uint8_t)raw[i] <= (uint8_t)LINUX_NAME_ESCAPE) {
            out[used++] = LINUX_NAME_ESCAPE;
            out[used++] = (char)(raw[i] + 1);
        } else {
            out[used++] = raw[i];
        }
    }
    out[used] = '\0';
}

static uint32_t linux_make_sockaddr_un(const char *name, linux_sockaddr_un_t *out)
{
    memset(out, 0, sizeof(*out));
    out->sun_family = LINUX_AF_UNIX;
    if (name[0] == '\0') {
        return LINUX_UN_FAMILY_SIZE;
    }
    const size_t room = sizeof(out->sun_path);
    if (name[0] != '@') {
        const size_t length = strlen(name);
        const size_t part = length < room ? length : room;
        memcpy(out->sun_path, name, part);
        return (uint32_t)(LINUX_UN_FAMILY_SIZE + (part < room ? part + 1u : part));
    }
    size_t used = 1u;
    for (const char *at = name + (name[1] == '\001' ? LINUX_PRIVATE_NAME_PREFIX : 1u);
         *at != '\0' && used < room; ++at) {
        if (*at == LINUX_NAME_ESCAPE && at[1] != '\0') {
            ++at;
            out->sun_path[used++] = (char)(*at - 1);
        } else {
            out->sun_path[used++] = *at;
        }
    }
    return (uint32_t)(LINUX_UN_FAMILY_SIZE + used);
}

static int64_t linux_copy_sockaddr_un(uint64_t addr_ptr, uint64_t addr_len, char *path_out,
                                      uint64_t path_cap)
{
    linux_sockaddr_un_t addr;
    char path[sizeof(addr.sun_path) + 1u];
    if (addr_ptr == 0u) {
        return LINUX_EFAULT;
    }
    if (addr_len <= LINUX_UN_FAMILY_SIZE || addr_len > sizeof(addr)) {
        return LINUX_EINVAL;
    }
    memset(&addr, 0, sizeof(addr));
    if (copy_from_user(&addr, (const void *)(uintptr_t)addr_ptr, addr_len) != 0u) {
        return LINUX_EFAULT;
    }
    if (addr.sun_family != LINUX_AF_UNIX) {
        return LINUX_EINVAL;
    }
    const size_t length = addr_len - LINUX_UN_FAMILY_SIZE;
    if (path_cap < LINUX_PRIVATE_NAME_PREFIX + 2u * sizeof(addr.sun_path)) {
        return LINUX_ENAMETOOLONG;
    }
    if (addr.sun_path[0] == '\0') {
        const int32_t prefix = linux_abstract_prefix(path_out, path_cap);
        linux_encode_abstract(addr.sun_path + 1, length - 1u, path_out + prefix);
        return 0;
    }
    memcpy(path, addr.sun_path, length);
    path[length] = '\0';
    (void)snprintf(path_out, path_cap, "%s%s", path[0] == '@' ? "./" : "", path);
    return 0;
}

static int64_t linux_inet6_address(int32_t fd, const linux_sockaddr_in6_t *addr, int only_v6,
                                   uint32_t *ip_out)
{
    static const uint8_t mapped[12] = { [10] = 0xFFu, [11] = 0xFFu };
    if (memcmp(addr->sin6_addr, mapped, sizeof(mapped)) == 0) {
        uint32_t ip;
        memcpy(&ip, addr->sin6_addr + sizeof(mapped), sizeof(ip));
        *ip_out = linux_be32_to_host(ip);
        return only_v6 || net_address_is_v6(*ip_out) ? LINUX_ENETUNREACH : 0;
    }
    const uint32_t scope = addr->sin6_scope_id != 0u
                               ? addr->sin6_scope_id
                               : syscall_socket_scope(fd, addr->sin6_addr[0] == 0xFFu);
    *ip_out = net_address_intern_on(addr->sin6_addr, scope);
    if (*ip_out == NET_ANY_V6 && !only_v6) {
        *ip_out = NET_ANY_DUAL;
    }
    return *ip_out != 0u ? 0 : LINUX_ENOBUFS;
}

static int64_t linux_copy_sockaddr_inet(uint64_t fd, uint64_t addr_ptr,
                                        uint64_t addr_len, uint32_t *ip_out,
                                        uint16_t *port_out)
{
    uint16_t family = 0u;
    const int64_t rc = linux_sockaddr_family(addr_ptr, &family);
    if (rc < 0) {
        return rc;
    }
    int only_v6 = 0;
    const int32_t own = syscall_socket_get_family((int32_t)fd, &only_v6);
    if (own < 0) {
        return LINUX_EBADF;
    }
    if (family == LINUX_AF_INET6 && own == SOCKET_FAMILY_INET6) {
        linux_sockaddr_in6_t addr;
        memset(&addr, 0, sizeof(addr));
        if (addr_len < LINUX_SOCKADDR_IN6_MIN) {
            return LINUX_EINVAL;
        }
        if (copy_from_user(&addr, (const void *)(uintptr_t)addr_ptr,
                           addr_len < sizeof(addr) ? addr_len : sizeof(addr)) != 0u) {
            return LINUX_EFAULT;
        }
        *port_out = linux_be16_to_host(addr.sin6_port);
        return linux_inet6_address((int32_t)fd, &addr, only_v6, ip_out);
    }
    if (family != LINUX_AF_INET ||
        (own == SOCKET_FAMILY_INET6 &&
         (only_v6 || syscall_socket_get_type((int32_t)fd) == (int32_t)LINUX_SOCK_STREAM))) {
        return LINUX_EAFNOSUPPORT;
    }
    linux_sockaddr_in_t addr;
    if (addr_len < sizeof(addr)) {
        return LINUX_EINVAL;
    }
    if (copy_from_user(&addr, (const void *)(uintptr_t)addr_ptr, sizeof(addr)) != 0u) {
        return LINUX_EFAULT;
    }
    *ip_out = linux_be32_to_host(addr.sin_addr);
    *port_out = linux_be16_to_host(addr.sin_port);
    return net_address_is_v6(*ip_out) ? LINUX_ENETUNREACH : 0;
}

static uint32_t linux_make_sockaddr_inet(int32_t fd, uint32_t ip, uint16_t port,
                                         linux_sockaddr_inet_t *out)
{
    memset(out, 0, sizeof(*out));
    if (syscall_socket_get_family(fd, NULL) != SOCKET_FAMILY_INET6) {
        out->v4.sin_family = LINUX_AF_INET;
        out->v4.sin_port = linux_be16_to_host(port);
        out->v4.sin_addr = linux_host_to_be32(ip);
        return (uint32_t)sizeof(out->v4);
    }
    out->v6.sin6_family = LINUX_AF_INET6;
    out->v6.sin6_port = linux_be16_to_host(port);
    (void)net_address_get(ip, out->v6.sin6_addr);
    out->v6.sin6_scope_id = net_address_interface(ip);
    return (uint32_t)sizeof(out->v6);
}

static int64_t linux_copy_sockaddr_link(uint64_t addr_ptr, uint64_t addr_len,
                                        linux_sockaddr_ll_t *out)
{
    memset(out, 0, sizeof(*out));
    if (addr_len < LINUX_SOCKADDR_LL_MIN) {
        return LINUX_EINVAL;
    }
    if (copy_from_user(out, (const void *)(uintptr_t)addr_ptr,
                       addr_len < sizeof(*out) ? addr_len : sizeof(*out)) != 0u) {
        return LINUX_EFAULT;
    }
    return out->sll_family == LINUX_AF_PACKET ? 0 : LINUX_EINVAL;
}

static int linux_is_packet_socket(uint64_t fd)
{
    return syscall_socket_get_family((int32_t)fd, NULL) == SOCKET_FAMILY_PACKET;
}

static int64_t linux_copy_destination(uint64_t fd, uint64_t addr_ptr, uint64_t addr_len,
                                      socket_message_t *message)
{
    if (!linux_is_packet_socket(fd)) {
        return linux_copy_sockaddr_inet(fd, addr_ptr, addr_len, &message->remote_ip,
                                        &message->remote_port);
    }
    linux_sockaddr_ll_t addr;
    const int64_t rc = linux_copy_sockaddr_link(addr_ptr, addr_len, &addr);
    if (rc == 0 && addr.sll_ifindex != 0 && !ethernet_has((uint32_t)addr.sll_ifindex)) {
        return LINUX_ENXIO;
    }
    message->link.interface = (uint32_t)addr.sll_ifindex;
    message->link.type = linux_be16_to_host(addr.sll_protocol);
    memcpy(message->link.address, addr.sll_addr, sizeof(message->link.address));
    return rc;
}

static uint32_t linux_interface_holding(uint32_t address)
{
    const uint32_t found = net_address_is_v6(address) ? ipv6_interface_of(address)
                                                      : interface_with_address(address);
    if (address == NET_LOOPBACK_V6 || (address >> 24) == 127u) {
        return INTERFACE_LOOPBACK;
    }
    return found != INTERFACE_NONE ? found : ethernet_main();
}

static uint32_t linux_make_sockaddr_link(const raw_link_t *link, linux_sockaddr_ll_t *out)
{
    memset(out, 0, sizeof(*out));
    out->sll_family = LINUX_AF_PACKET;
    out->sll_protocol = linux_be16_to_host(link->type);
    out->sll_ifindex = (int32_t)link->interface;
    out->sll_hatype = LINUX_ARPHRD_ETHER;
    out->sll_pkttype = link->direction;
    out->sll_halen = sizeof(link->address);
    memcpy(out->sll_addr, link->address, sizeof(link->address));
    return (uint32_t)sizeof(*out);
}

static int64_t linux_socketpair(uint64_t domain, uint64_t type,
                                uint64_t protocol, uint64_t fds_ptr)
{
    (void)protocol;
    if (domain != LINUX_AF_UNIX) {
        return LINUX_EAFNOSUPPORT;
    }
    uint64_t base_type = type & 0xFu;
    if (base_type != LINUX_SOCK_STREAM && base_type != 5u && base_type != 2u) {
        return LINUX_EPROTONOSUPPORT;
    }
    if (!process_user_buffer_is_valid((void *)(uintptr_t)fds_ptr,
                                      sizeof(int32_t) * 2u)) {
        return LINUX_EFAULT;
    }
    int32_t fds[2];

    int64_t rc = unix_socket_pair_typed((int32_t)base_type, fds);
    if (rc < 0) {

        return rc == -23 ? rc : LINUX_ENOMEM;
    }
    if ((type & LINUX_O_NONBLOCK) != 0u) {
        (void)unix_socket_set_nonblock(fds[0], 1);
        (void)unix_socket_set_nonblock(fds[1], 1);
    }
    if (copy_to_user_trusted((void *)(uintptr_t)fds_ptr, fds, sizeof(fds)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

static int64_t linux_socket_create(uint64_t domain, uint64_t type,
                                   uint64_t protocol)
{
    uint64_t base_type = type & 0xFu;
    if (domain == LINUX_AF_NETLINK) {
        return linux_netlink_socket(type, protocol);
    }
    (void)protocol;
    if (domain == LINUX_AF_UNIX) {

        if (base_type != LINUX_SOCK_STREAM && base_type != 5u && base_type != 2u) {
            return LINUX_EPROTONOSUPPORT;
        }
        int64_t fd = unix_socket_create((int32_t)base_type);
        if (fd < 0) return fd == -23 ? fd : LINUX_ENOMEM;
        if ((type & LINUX_O_NONBLOCK) != 0u) {
            (void)unix_socket_set_nonblock((int32_t)fd, 1);
        }
        return fd;
    }
    if (domain != LINUX_AF_INET && domain != LINUX_AF_INET6 && domain != LINUX_AF_PACKET) {
        return LINUX_EAFNOSUPPORT;
    }
    const uint32_t icmp = domain == LINUX_AF_INET ? LINUX_PROTOCOL_ICMP : LINUX_PROTOCOL_ICMPV6;
    int32_t fd;
    if (domain == LINUX_AF_PACKET) {
        if (base_type != LINUX_SOCK_RAW && base_type != LINUX_SOCK_DGRAM) {
            return LINUX_ESOCKTNOSUPPORT;
        }
        fd = syscall_socket_create_raw((int32_t)domain,
                                       base_type == LINUX_SOCK_RAW ? RAW_FRAME : RAW_FRAME_COOKED,
                                       linux_be16_to_host((uint16_t)protocol));
    } else if (base_type == LINUX_SOCK_RAW) {
        if (protocol == 0u || protocol > RAW_PROTOCOL_HEADER) {
            return LINUX_EPROTONOSUPPORT;
        }
        fd = syscall_socket_create_raw((int32_t)domain, RAW_IP, (uint16_t)protocol);
    } else if (base_type == LINUX_SOCK_DGRAM && protocol == icmp) {
        fd = syscall_socket_create_raw((int32_t)domain, RAW_PING, (uint16_t)protocol);
    } else if ((base_type == LINUX_SOCK_STREAM &&
                (protocol == 0u || protocol == LINUX_PROTOCOL_TCP)) ||
               (base_type == LINUX_SOCK_DGRAM &&
                (protocol == 0u || protocol == LINUX_PROTOCOL_UDP))) {
        fd = syscall_socket_create_family((int32_t)domain, (int32_t)base_type);
    } else {
        return LINUX_EPROTONOSUPPORT;
    }
    if (fd < 0) {
        return fd == LINUX_EPERM ? LINUX_EPERM : -23;
    }

    if ((type & 0x800u) != 0u) {
        (void)syscall_socket_set_nonblocking(fd, 1);
    }
    return (int64_t)fd;
}

static int64_t linux_netlink_bind(uint64_t fd, uint64_t addr_ptr, uint64_t addr_len)
{
    uint32_t nl[3];
    if (addr_len < sizeof(nl)) {
        return LINUX_EINVAL;
    }
    if (copy_from_user(nl, (const void *)(uintptr_t)addr_ptr, sizeof(nl)) != 0u) {
        return LINUX_EFAULT;
    }
    if ((nl[0] & 0xFFFFu) != LINUX_AF_NETLINK) {
        return LINUX_EINVAL;
    }
    return unix_socket_netlink_bind((int32_t)fd, nl[1], nl[2]) == 0 ? 0 : LINUX_EBADF;
}

static const char *linux_socket_name(const char *path, char *real, size_t capacity)
{
    bool read_only = false;
    return path[0] == '/' && mount_translate(path, real, capacity, &read_only) ? real : path;
}

static int64_t linux_unix_bind_any(int32_t fd)
{
    static uint32_t next;
    char name[UNIX_SOCK_PATH_MAX];
    if (unix_socket_name(fd, 0, name, sizeof(name))) {
        return 0;
    }
    int64_t rc = LINUX_EADDRINUSE;
    for (uint32_t tries = 0u; tries < 4096u && rc == LINUX_EADDRINUSE; ++tries) {
        const uint32_t number = __atomic_add_fetch(&next, 1u, __ATOMIC_RELAXED) & 0xFFFFFu;
        const int32_t prefix = linux_abstract_prefix(name, sizeof(name));
        (void)snprintf(name + prefix, sizeof(name) - (size_t)prefix, "%05x", number);
        rc = unix_socket_bind(fd, name, true);
    }
    return rc;
}

static int64_t linux_unix_bind(int32_t fd, uint64_t addr_ptr, uint64_t addr_len)
{
    char path[UNIX_SOCK_PATH_MAX];
    char real[UNIX_SOCK_PATH_MAX];
    if (!unix_socket_fd_in_range(fd)) {
        return LINUX_EINVAL;
    }
    int64_t rc = linux_copy_sockaddr_un(addr_ptr, addr_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    if (path[0] == '@') {
        return unix_socket_bind(fd, path, true);
    }
    if (unix_socket_name(fd, 0, real, sizeof(real))) {
        return LINUX_EINVAL;
    }
    rc = linux_resolve_path(path, sizeof(path));
    if (rc >= 0) {
        rc = linux_parent_error(path);
    }
    if (rc < 0) {
        return rc;
    }
    if (!vfs_may_change_entry(path)) {
        return LINUX_EACCES;
    }
    const uint32_t umask = process_get_umask(process_get_current_pid());
    const int32_t made = syscall_file_make_special(path, VFS_TYPE_SOCKET | (0777u & ~umask));
    if (made == LINUX_EEXIST) {
        return LINUX_EADDRINUSE;
    }
    if (made < 0 && made != LINUX_EPERM && made != LINUX_ENOTSUP) {
        return made;
    }
    rc = unix_socket_bind(fd, linux_socket_name(path, real, sizeof(real)), true);
    if (rc < 0 && made == 0) {
        (void)syscall_file_unlink(path);
    } else if (rc == 0 && made != 0) {
        syscall_file_notify_path(path, FSNOTIFY_CREATE);
    }
    return rc;
}

static int64_t linux_unix_destination(uint64_t addr_ptr, uint64_t addr_len, char *name)
{
    char path[UNIX_SOCK_PATH_MAX];
    int64_t rc = linux_copy_sockaddr_un(addr_ptr, addr_len, path, sizeof(path));
    if (rc >= 0 && path[0] != '@') {
        rc = linux_resolve_path(path, sizeof(path));
    }
    if (rc < 0) {
        return rc;
    }
    vfs_file_t file;
    if (path[0] == '/' && !vfs_may_reach(path)) {
        return LINUX_EACCES;
    }
    if (path[0] == '/' && vfs_find_file(path, &file)) {
        const bool allowed = vfs_may(path, VFS_MAY_WRITE);
        vfs_release_lookup(&file);
        if (!allowed) {
            return LINUX_EACCES;
        }
    }
    const char *const real = linux_socket_name(path, name, UNIX_SOCK_PATH_MAX);
    if (real != name) {
        (void)strcpy(name, real);
    }
    return 0;
}

static int64_t linux_unix_refusal(int64_t rc, const char *name)
{
    vfs_file_t file;
    if (rc != LINUX_ECONNREFUSED || name[0] != '/' || unix_socket_path_bound(name)) {
        return rc;
    }
    if (vfs_find_file(name, &file)) {
        vfs_release_lookup(&file);
        return rc;
    }
    return linux_path_exists(name) ? rc : LINUX_ENOENT;
}

static int64_t linux_socket_bind(uint64_t fd, uint64_t addr_ptr,
                                 uint64_t addr_len)
{
    if (unix_socket_is_netlink((int32_t)fd)) {
        return linux_netlink_bind(fd, addr_ptr, addr_len);
    }
    uint16_t family = 0;
    int64_t rc = linux_sockaddr_family(addr_ptr, &family);
    if (rc < 0) {
        return rc;
    }
    if (family == LINUX_AF_UNIX) {
        return addr_len == LINUX_UN_FAMILY_SIZE ? linux_unix_bind_any((int32_t)fd)
                                                : linux_unix_bind((int32_t)fd, addr_ptr, addr_len);
    }
    if (linux_is_packet_socket(fd)) {
        linux_sockaddr_ll_t link;
        rc = linux_copy_sockaddr_link(addr_ptr, addr_len, &link);
        return rc < 0 ? rc : (int64_t)syscall_socket_bind_addr(
                                 (int32_t)fd, (uint32_t)link.sll_ifindex,
                                 linux_be16_to_host(link.sll_protocol));
    }
    uint32_t ip;
    uint16_t port;
    rc = linux_copy_sockaddr_inet(fd, addr_ptr, addr_len, &ip, &port);
    if (rc < 0) {
        return rc;
    }
    return (int64_t)syscall_socket_bind_addr((int32_t)fd, ip, port);
}

static int64_t linux_socket_connect(uint64_t fd, uint64_t addr_ptr,
                                    uint64_t addr_len)
{
    if (unix_socket_is_netlink((int32_t)fd)) {
        return 0;
    }
    uint16_t family = 0;
    int64_t rc = linux_sockaddr_family(addr_ptr, &family);
    if (rc < 0) {
        return rc;
    }
    if (unix_socket_fd_in_range((int32_t)fd) && family == 0u) {
        return unix_socket_connect((int32_t)fd, NULL);
    }
    if (family == LINUX_AF_UNIX) {
        char name[UNIX_SOCK_PATH_MAX];
        rc = linux_unix_destination(addr_ptr, addr_len, name);
        return rc < 0 ? rc : linux_unix_refusal(unix_socket_connect((int32_t)fd, name), name);
    }
    if (family == 0u) {
        return syscall_socket_disconnect((int32_t)fd) == 0 ? 0 : LINUX_EINVAL;
    }
    uint32_t ip;
    uint16_t port;
    rc = linux_copy_sockaddr_inet(fd, addr_ptr, addr_len, &ip, &port);
    if (rc < 0) {
        return rc;
    }
    return (int64_t)syscall_socket_connect((int32_t)fd, ip, port);
}

static int64_t linux_getsockname_common(uint64_t fd, uint64_t addr_ptr,
                                        uint64_t addr_len_ptr, int want_peer);

static int64_t linux_socket_accept(uint64_t fd, uint64_t addr_ptr,
                                   uint64_t addr_len_ptr)
{
    if (unix_socket_fd_in_range((int32_t)fd)) {
        int64_t accepted = unix_socket_accept((int32_t)fd);
        if (accepted < 0) return accepted;
        if (addr_ptr != 0u && addr_len_ptr != 0u) {
            const int64_t named = linux_getsockname_common((uint64_t)accepted, addr_ptr,
                                                           addr_len_ptr, 1);
            if (named < 0) {
                (void)unix_socket_close((int32_t)accepted);
                return named;
            }
        }
        return accepted;
    }
    if (addr_ptr != 0u && addr_len_ptr != 0u) {
        int32_t addr_len = 0;
        if (copy_from_user(&addr_len, (const void *)(uintptr_t)addr_len_ptr,
                           sizeof(addr_len)) != 0u) {
            return LINUX_EFAULT;
        }
        if (addr_len < 0) {
            return LINUX_EINVAL;
        }
        int32_t accepted = syscall_socket_accept((int32_t)fd);
        if (accepted < 0) {
            return (int64_t)accepted;
        }
        syscall_socket_info_t info;
        if (syscall_socket_get_info(accepted, &info) != 0) {
            return LINUX_EBADF;
        }
        linux_sockaddr_inet_t addr;
        const uint32_t whole = linux_make_sockaddr_inet(accepted, info.remote_ip,
                                                        info.remote_port, &addr);
        const uint64_t room = (uint64_t)addr_len < whole ? (uint64_t)addr_len : whole;
        addr_len = (int32_t)whole;
        if (room != 0u && copy_to_user((void *)(uintptr_t)addr_ptr, &addr,
                                       room) != 0u) {
            return LINUX_EFAULT;
        }
        if (copy_to_user((void *)(uintptr_t)addr_len_ptr,
                         &addr_len, sizeof(addr_len)) != 0u) {
            return LINUX_EFAULT;
        }
        return accepted;
    }
    return (int64_t)syscall_socket_accept((int32_t)fd);
}

static int64_t linux_socket_accept4(uint64_t fd, uint64_t addr_ptr,
                                    uint64_t addr_len_ptr, uint64_t flags)
{
    int64_t accepted = linux_socket_accept(fd, addr_ptr, addr_len_ptr);
    if (accepted >= 0 && (flags & 0x800u) != 0u) {
        if (syscall_socket_fd_in_range((int32_t)accepted)) {
            (void)syscall_socket_set_nonblocking((int32_t)accepted, 1);
        } else if (unix_socket_fd_in_range((int32_t)accepted)) {
            (void)unix_socket_set_nonblock((int32_t)accepted, 1);
        }
    }
    return accepted;
}

typedef struct {
    uint64_t msg_name;
    uint32_t msg_namelen;
    uint32_t pad0;
    uint64_t msg_iov;
    uint64_t msg_iovlen;
    uint64_t msg_control;
    uint64_t msg_controllen;
    int32_t  msg_flags;
    uint32_t pad1;
} linux_msghdr_inet_t;

typedef struct {
    uint64_t cmsg_len;
    int32_t  cmsg_level;
    int32_t  cmsg_type;
} linux_cmsghdr_t;

#define LINUX_MSG_OOB          0x1u
#define LINUX_MSG_PEEK         0x2u
#define LINUX_MSG_CTRUNC       0x8u
#define LINUX_MSG_TRUNC        0x20u
#define LINUX_MSG_DONTWAIT     0x40u
#define LINUX_MSG_WAITALL      0x100u
#define LINUX_MSG_ERRQUEUE     0x2000u
#define LINUX_MSG_NOSIGNAL     0x4000u
#define LINUX_MSG_MORE         0x8000u
#define LINUX_MSG_FASTOPEN     0x20000000u

#define LINUX_IP_TOS     1
#define LINUX_IP_TTL     2
#define LINUX_IP_PKTINFO 8
#define LINUX_SOL_IPV6       41
#define LINUX_IPV6_PKTINFO   50
#define LINUX_IPV6_HOPLIMIT  52
#define LINUX_IPV6_TCLASS    67

typedef struct {
    uint8_t ipi6_addr[NET_ADDRESS_BYTES];
    uint32_t ipi6_ifindex;
} linux_in6_pktinfo_t;

#define LINUX_INET_PIECE 65536u
#define LINUX_INET_MAX_IOV 1024u
#define LINUX_INET_MAX_CONTROL 512u
#define LINUX_INET_MAX_DATAGRAM 65507u

typedef struct {
    linux_iovec_t one;
    linux_iovec_t *vectors;
    uint32_t count;
    uint64_t total;
} linux_io_t;

static void linux_io_single(linux_io_t *io, uint64_t buf, uint64_t len)
{
    io->one.base = buf;
    io->one.length = len;
    io->vectors = &io->one;
    io->count = 1u;
    io->total = len;
}

static int64_t linux_io_load(linux_io_t *io, uint64_t iov, uint64_t count)
{
    io->vectors = &io->one;
    io->count = 0u;
    io->total = 0u;
    if (count == 0u) {
        return 0;
    }
    if (count > LINUX_INET_MAX_IOV) {
        return LINUX_EMSGSIZE;
    }
    if (count > 1u) {
        io->vectors = (linux_iovec_t *)malloc(count * sizeof(linux_iovec_t));
        if (io->vectors == NULL) {
            io->vectors = &io->one;
            return LINUX_ENOMEM;
        }
    }
    if (copy_from_user(io->vectors, (const void *)(uintptr_t)iov,
                       count * sizeof(linux_iovec_t)) != 0u) {
        return LINUX_EFAULT;
    }
    io->count = (uint32_t)count;
    for (uint32_t i = 0; i < io->count; ++i) {
        if (io->vectors[i].length > LINUX_MAX_RW_COUNT ||
            io->total + io->vectors[i].length > LINUX_MAX_RW_COUNT) {
            return LINUX_EINVAL;
        }
        io->total += io->vectors[i].length;
    }
    return 0;
}

static void linux_io_free(linux_io_t *io)
{
    if (io->vectors != &io->one) {
        free(io->vectors);
        io->vectors = &io->one;
    }
}

static int linux_io_copy(const linux_io_t *io, uint64_t offset, uint8_t *data,
                         uint64_t length, int to_user)
{
    uint64_t skip = offset;
    uint64_t done = 0u;
    for (uint32_t i = 0; i < io->count && done < length; ++i) {
        const linux_iovec_t *v = &io->vectors[i];
        if (skip >= v->length) {
            skip -= v->length;
            continue;
        }
        uint64_t n = v->length - skip;
        if (n > length - done) n = length - done;
        void *user = (void *)(uintptr_t)(v->base + skip);
        const uint64_t missed = to_user ? copy_to_user(user, data + done, n)
                                        : copy_from_user(data + done, user, n);
        if (missed != 0u) {
            return -1;
        }
        done += n;
        skip = 0u;
    }
    return 0;
}

static uint8_t *linux_inet_staging(uint64_t length, uint8_t *small,
                                   uint64_t small_bytes)
{
    return length <= small_bytes ? small : (uint8_t *)malloc(length);
}

static int64_t linux_inet_send_now(int32_t fd, const linux_io_t *io,
                                   uint64_t offset,
                                   const socket_message_t *message,
                                   uint64_t flags)
{
    const int stream = syscall_socket_get_type(fd) == (int32_t)LINUX_SOCK_STREAM;
    const uint64_t left = io->total - offset;
    if (!stream && left > LINUX_INET_MAX_DATAGRAM) {
        return LINUX_EMSGSIZE;
    }
    uint8_t small[1024];
    const uint64_t piece = left < LINUX_INET_PIECE ? left : LINUX_INET_PIECE;
    uint8_t *data = linux_inet_staging(piece, small, sizeof(small));
    if (data == NULL) {
        return LINUX_ENOMEM;
    }
    uint64_t done = 0u;
    int64_t result = 0;
    do {
        const uint64_t n = left - done < piece ? left - done : piece;
        if (linux_io_copy(io, offset + done, data, n, 0) != 0) {
            result = LINUX_EFAULT;
            break;
        }
        const uint32_t more = (flags & LINUX_MSG_MORE) != 0u ||
                              done + n < left ? SOCKET_MSG_MORE : 0u;
        result = syscall_socket_send_message(fd, data, (uint32_t)n, message,
                                             stream ? more : 0u);
        if (result < 0) {
            break;
        }
        done += (uint64_t)result;
        if ((uint64_t)result < n) {
            break;
        }
    } while (stream && done < left);
    if (data != small) {
        free(data);
    }
    return done != 0u ? (int64_t)done : result;
}

static int64_t linux_inet_receive_now(int32_t fd, const linux_io_t *io,
                                      uint64_t offset,
                                      socket_message_t *message,
                                      uint64_t flags)
{
    const int stream = syscall_socket_get_type(fd) == (int32_t)LINUX_SOCK_STREAM;
    const uint32_t how = (flags & LINUX_MSG_PEEK) != 0u ? SOCKET_MSG_PEEK : 0u;
    const uint64_t left = io->total - offset;
    if (left == 0u && stream) {
        return 0;
    }
    uint64_t piece = left < LINUX_INET_PIECE ? left : LINUX_INET_PIECE;
    const int64_t waiting = syscall_socket_available(fd);
    if (waiting >= 0 && (uint64_t)waiting < piece) {
        piece = waiting > 1024 ? (uint64_t)waiting : (piece < 1024u ? piece : 1024u);
    }
    uint8_t small[1024];
    uint8_t *data = linux_inet_staging(piece, small, sizeof(small));
    if (data == NULL) {
        return LINUX_ENOMEM;
    }
    uint64_t done = 0u;
    int64_t result = 0;
    do {
        const uint64_t n = left - done < piece ? left - done : piece;
        result = syscall_socket_receive_message(fd, data, (uint32_t)n, message, how);
        if (result <= 0) {
            break;
        }
        if (linux_io_copy(io, offset + done, data, (uint64_t)result, 1) != 0) {
            result = LINUX_EFAULT;
            break;
        }
        done += (uint64_t)result;
        if ((uint64_t)result < n) {
            break;
        }
    } while (stream && how == 0u && done < left);
    if (data != small) {
        free(data);
    }
    return done != 0u ? (int64_t)done : result;
}

typedef struct {
    uint64_t num;
    uint64_t key1;
    uint64_t key2;
    uint64_t generation;
    int *should_switch;
    int *restart;
} linux_socket_wait_t;

static int linux_socket_wait(const linux_socket_wait_t *wait, int32_t fd,
                             int sending)
{
    const uint32_t timeout = unix_socket_fd_in_range(fd)
                                 ? unix_socket_timeout_ms(fd, sending)
                                 : syscall_socket_timeout_ms(fd, sending);
    uint32_t slice = LINUX_WAIT_POLL_SLICE_MS;
    if (timeout != 0u) {
        const int64_t left = lx_wait_remaining_ms(LX_WAIT_KEY_SOCKET,
                                                  (uint64_t)(uint32_t)fd ^
                                                      (wait->num << 32),
                                                  wait->key1 ^ (wait->key2 << 1),
                                                  (int64_t)timeout);
        if (left == 0) {
            return 0;
        }
        if (left < (int64_t)slice) {
            slice = (uint32_t)left;
        }
    }
    if (poll_wait_park(wait->generation, slice) != 0) {
        *wait->should_switch = 1;
    }
    *wait->restart = 1;
    return 1;
}

static int64_t linux_broken_pipe(int64_t result, uint64_t flags)
{
    if (result == -32 && (flags & LINUX_MSG_NOSIGNAL) == 0u) {
        const int32_t self = process_get_current_pid();
        if (self >= 0) {
            (void)process_signal_deliver(self, 13);
        }
    }
    return result;
}

static uint64_t linux_write_key(uint64_t num, int32_t fd, uint64_t a2, uint64_t a3);

static int64_t linux_inet_send(const linux_socket_wait_t *wait, int32_t fd,
                               const linux_io_t *io,
                               const socket_message_t *message, uint64_t flags)
{
    if ((flags & LINUX_MSG_OOB) != 0u ||
        (flags & LINUX_MSG_FASTOPEN) != 0u) {
        return LINUX_ENOTSUP;
    }
    const int stream = syscall_socket_get_type(fd) == (int32_t)LINUX_SOCK_STREAM;
    const int blocking = wait != NULL && (flags & LINUX_MSG_DONTWAIT) == 0u &&
                         !syscall_socket_is_nonblocking(fd);
    if (stream && io->total == 0u) {
        return 0;
    }
    const uint64_t key = blocking && stream
                             ? linux_write_key(wait->num, fd, wait->key1,
                                               wait->key2) : 0u;
    uint64_t done = key != 0u ? process_take_current_write_progress(key) : 0u;
    if (done > io->total) {
        done = 0u;
    }
    const int64_t result = linux_inet_send_now(fd, io, done, message, flags);
    if (result < 0 && result != LINUX_EAGAIN) {
        return done != 0u ? (int64_t)done : linux_broken_pipe(result, flags);
    }
    if (result >= 0) {
        done += (uint64_t)result;
        if (!stream || done >= io->total || !blocking) {
            return (int64_t)done;
        }
    }
    if (!blocking || !linux_socket_wait(wait, fd, 1)) {
        return done != 0u ? (int64_t)done : LINUX_EAGAIN;
    }
    if (done != 0u) {
        process_set_current_write_progress(key, done);
    }
    return 0;
}

static int64_t linux_inet_receive(const linux_socket_wait_t *wait, int32_t fd,
                                  const linux_io_t *io,
                                  socket_message_t *message, uint64_t flags)
{
    if ((flags & LINUX_MSG_OOB) != 0u) {
        return LINUX_EINVAL;
    }
    if ((flags & LINUX_MSG_ERRQUEUE) != 0u) {
        return LINUX_EAGAIN;
    }
    const int stream = syscall_socket_get_type(fd) == (int32_t)LINUX_SOCK_STREAM;
    const int blocking = wait != NULL && (flags & LINUX_MSG_DONTWAIT) == 0u &&
                         !syscall_socket_is_nonblocking(fd);
    const int all = blocking && stream && (flags & LINUX_MSG_WAITALL) != 0u &&
                    (flags & LINUX_MSG_PEEK) == 0u;
    const uint64_t key = all ? linux_write_key(wait->num, fd, wait->key1,
                                               wait->key2) : 0u;
    uint64_t done = all ? process_take_current_write_progress(key) : 0u;
    if (done > io->total) {
        done = 0u;
    }
    const int64_t result = linux_inet_receive_now(fd, io, done, message, flags);
    if (result != LINUX_EAGAIN) {
        if (result <= 0) {
            return done != 0u ? (int64_t)done : result;
        }
        done += (uint64_t)result;
        if (!all || done >= io->total) {
            return (int64_t)done;
        }
    }
    if (!blocking || !linux_socket_wait(wait, fd, 0)) {
        return done != 0u ? (int64_t)done : LINUX_EAGAIN;
    }
    if (done != 0u) {
        process_set_current_write_progress(key, done);
    }
    return 0;
}

static int linux_unix_stream_blocks(const linux_socket_wait_t *wait, int32_t fd,
                                    uint64_t flags)
{
    unix_socket_state_t state;
    return wait != NULL && (flags & LINUX_MSG_DONTWAIT) == 0u &&
           unix_socket_get_state(fd, &state) == 0 && state.type == 1 &&
           state.netlink == 0u && !unix_socket_is_nonblock(fd);
}

static int64_t linux_unix_vector(int32_t fd, uint64_t iov, int32_t iovcnt, int sending)
{
    linux_io_t io;
    unix_socket_state_t state;
    if (iovcnt < 0) {
        return LINUX_EINVAL;
    }
    int64_t rc = unix_socket_get_state(fd, &state) != 0 ? LINUX_EBADF : 0;
    if (rc != 0) {
        return rc;
    }
    const int stream = state.type == 1 && state.netlink == 0u;
    rc = linux_io_load(&io, iov, (uint64_t)(uint32_t)iovcnt);
    if (rc == 0 && sending && !stream && io.total > UNIX_SOCK_BUF_SIZE) {
        rc = LINUX_EMSGSIZE;
    }
    if (rc != 0 || (stream && io.total == 0u)) {
        linux_io_free(&io);
        return rc;
    }
    const uint64_t size = io.total < UNIX_SOCK_BUF_SIZE ? io.total : UNIX_SOCK_BUF_SIZE;
    uint8_t small[1024];
    uint8_t *data = linux_inet_staging(size, small, sizeof(small));
    if (data == NULL) {
        rc = LINUX_ENOMEM;
    } else if (!sending) {
        rc = unix_socket_recv(fd, data, size);
        if (rc > 0 && linux_io_copy(&io, 0u, data, (uint64_t)rc, 1) != 0) {
            rc = LINUX_EFAULT;
        }
    } else if (linux_io_copy(&io, 0u, data, size, 0) != 0) {
        rc = LINUX_EFAULT;
    } else {
        rc = unix_socket_send(fd, data, size);
    }
    if (data != small) {
        free(data);
    }
    linux_io_free(&io);
    return rc;
}

static int64_t linux_unix_send_wait(const linux_socket_wait_t *wait, int32_t fd,
                                    uint64_t key, uint64_t done)
{
    if (!linux_socket_wait(wait, fd, 1)) {
        return done != 0u ? (int64_t)done : LINUX_EAGAIN;
    }
    if (done != 0u) {
        process_set_current_write_progress(key, done);
    }
    return 0;
}

static int64_t linux_unix_send_all(const linux_socket_wait_t *wait, int32_t fd,
                                   const linux_io_t *io, uint64_t done,
                                   uint64_t flags)
{
    const uint64_t key = linux_write_key(wait->num, fd, wait->key1, wait->key2);
    if (io->total == 0u) {
        return 0;
    }
    const uint64_t left = io->total - done;
    const uint64_t piece = left < UNIX_SOCK_BUF_SIZE ? left : UNIX_SOCK_BUF_SIZE;
    uint8_t small[1024];
    uint8_t *data = linux_inet_staging(piece, small, sizeof(small));
    if (data == NULL) {
        return done != 0u ? (int64_t)done : LINUX_ENOMEM;
    }
    int64_t result = LINUX_EAGAIN;
    while (done < io->total) {
        const uint64_t n = io->total - done < piece ? io->total - done : piece;
        if (linux_io_copy(io, done, data, n, 0) != 0) {
            result = LINUX_EFAULT;
            break;
        }
        result = unix_socket_send(fd, data, n);
        if (result <= 0) {
            break;
        }
        done += (uint64_t)result;
    }
    if (data != small) {
        free(data);
    }
    if (done >= io->total) {
        return (int64_t)done;
    }
    if (result == LINUX_EAGAIN) {
        return linux_unix_send_wait(wait, fd, key, done);
    }
    return done != 0u ? (int64_t)done : linux_broken_pipe(result, flags);
}

static int64_t linux_unix_send_resumed(const linux_socket_wait_t *wait,
                                       int32_t fd, const linux_io_t *io,
                                       uint64_t flags)
{
    uint64_t done = process_take_current_write_progress(
        linux_write_key(wait->num, fd, wait->key1, wait->key2));
    if (done > io->total) {
        done = 0u;
    }
    return linux_unix_send_all(wait, fd, io, done, flags);
}

static int64_t linux_unix_sendmsg(const linux_socket_wait_t *wait, int32_t fd,
                                  uint64_t msg_ptr, uint64_t flags)
{
    char to[UNIX_SOCK_PATH_MAX];
    linux_msghdr_inet_t msg;
    if (copy_from_user(&msg, (const void *)(uintptr_t)msg_ptr, sizeof(msg)) != 0u) {
        return LINUX_EFAULT;
    }
    const bool addressed = msg.msg_name != 0u && msg.msg_namelen != 0u &&
                           !unix_socket_is_netlink(fd);
    if (addressed) {
        const int64_t bad = linux_unix_destination(msg.msg_name, msg.msg_namelen, to);
        if (bad < 0) {
            return bad;
        }
    }
    if (addressed || !linux_unix_stream_blocks(wait, fd, flags)) {
        int64_t sent = unix_socket_sendmsg(fd, msg_ptr, addressed ? to : NULL);
        if (addressed) {
            sent = linux_unix_refusal(sent, to);
        }
        if (sent == LINUX_EAGAIN && wait != NULL &&
            (flags & LINUX_MSG_DONTWAIT) == 0u &&
            !unix_socket_is_nonblock(fd) && linux_socket_wait(wait, fd, 1)) {
            return 0;
        }
        return linux_broken_pipe(sent, flags);
    }
    linux_io_t io;
    int64_t rc = linux_io_load(&io, msg.msg_iov, msg.msg_iovlen);
    if (rc == 0) {
        const uint64_t key = linux_write_key(wait->num, fd, wait->key1, wait->key2);
        uint64_t done = process_take_current_write_progress(key);
        if (done == 0u) {
            rc = unix_socket_sendmsg(fd, msg_ptr, NULL);
            done = rc > 0 ? (uint64_t)rc : 0u;
        }
        if (done != 0u && done < io.total) {
            rc = linux_unix_send_all(wait, fd, &io, done, flags);
        } else if (rc == LINUX_EAGAIN) {
            rc = linux_unix_send_wait(wait, fd, key, 0u);
        } else {
            rc = linux_broken_pipe(rc, flags);
        }
    }
    linux_io_free(&io);
    return rc;
}

static int64_t linux_socket_sendto(const linux_socket_wait_t *wait,
                                   uint64_t fd, uint64_t buf, uint64_t len,
                                   uint64_t flags, uint64_t addr_ptr,
                                   uint64_t addr_len)
{
    if (len > LINUX_MAX_RW_COUNT) {
        len = LINUX_MAX_RW_COUNT;
    }
    if (len != 0u &&
        !process_user_buffer_is_valid((const void *)(uintptr_t)buf, len)) {
        return LINUX_EFAULT;
    }
    if (unix_socket_fd_in_range((int32_t)fd)) {
        char to[UNIX_SOCK_PATH_MAX];
        const bool addressed = addr_ptr != 0u && addr_len != 0u &&
                               !unix_socket_is_netlink((int32_t)fd);
        if (addressed) {
            const int64_t bad = linux_unix_destination(addr_ptr, addr_len, to);
            if (bad < 0) {
                return bad;
            }
        }
        if (!addressed && linux_unix_stream_blocks(wait, (int32_t)fd, flags)) {
            linux_io_t whole;
            linux_io_single(&whole, buf, len);
            return linux_unix_send_resumed(wait, (int32_t)fd, &whole, flags);
        }
        int64_t sent = unix_socket_send_user((int32_t)fd, buf, len, addressed ? to : NULL);
        if (addressed) {
            sent = linux_unix_refusal(sent, to);
        }
        if (sent == LINUX_EAGAIN && wait != NULL &&
            (flags & LINUX_MSG_DONTWAIT) == 0u &&
            !unix_socket_is_nonblock((int32_t)fd) &&
            linux_socket_wait(wait, (int32_t)fd, 1)) {
            return 0;
        }
        return linux_broken_pipe(sent, flags);
    }

    socket_message_t message;
    memset(&message, 0, sizeof(message));
    if (addr_ptr != 0u && addr_len != 0u) {
        const int64_t rc = linux_copy_destination(fd, addr_ptr, addr_len, &message);
        if (rc < 0) {
            return rc;
        }
    }
    linux_io_t io;
    linux_io_single(&io, buf, len);
    return linux_inet_send(wait, (int32_t)fd, &io, &message, flags);
}

static int64_t linux_store_source(int32_t fd, uint64_t addr_ptr, uint32_t room,
                                  const socket_message_t *message, uint32_t *len_out)
{
    union {
        linux_sockaddr_inet_t inet;
        linux_sockaddr_ll_t   link;
    } addr;
    const uint32_t whole =
        linux_is_packet_socket((uint64_t)fd)
            ? linux_make_sockaddr_link(&message->link, &addr.link)
            : linux_make_sockaddr_inet(fd, message->remote_ip, message->remote_port, &addr.inet);
    if (room > whole) {
        room = whole;
    }
    *len_out = whole;
    return room == 0u || copy_to_user((void *)(uintptr_t)addr_ptr, &addr,
                                      room) == 0u ? 0 : LINUX_EFAULT;
}

static int64_t linux_socket_recvfrom(const linux_socket_wait_t *wait,
                                     uint64_t fd, uint64_t buf, uint64_t len,
                                     uint64_t flags, uint64_t addr_ptr,
                                     uint64_t addr_len_ptr)
{
    if (len > LINUX_MAX_RW_COUNT) {
        len = LINUX_MAX_RW_COUNT;
    }
    if (len != 0u &&
        !process_user_buffer_is_valid((const void *)(uintptr_t)buf, len)) {
        return LINUX_EFAULT;
    }
    if (unix_socket_fd_in_range((int32_t)fd)) {
        char from[UNIX_SOCK_PATH_MAX];
        int64_t got = unix_socket_recv_user((int32_t)fd, buf, len, flags, from);
        if (got == LINUX_EAGAIN && wait != NULL &&
            (flags & LINUX_MSG_DONTWAIT) == 0u &&
            !unix_socket_is_nonblock((int32_t)fd) &&
            linux_socket_wait(wait, (int32_t)fd, 0)) {
            return 0;
        }

        if (got < 0) return got;
        if (addr_len_ptr != 0u) {
            int32_t addr_len = 0;
            if (addr_ptr != 0u && unix_socket_is_netlink((int32_t)fd)) {

                const uint32_t nl[3] = { LINUX_AF_NETLINK, 0u, 0u };
                int32_t room = 0;
                if (copy_from_user(&room, (const void *)(uintptr_t)addr_len_ptr,
                                   sizeof(room)) == 0u &&
                    room >= (int32_t)sizeof(nl) &&
                    copy_to_user((void *)(uintptr_t)addr_ptr, nl, sizeof(nl)) == 0u) {
                    addr_len = (int32_t)sizeof(nl);
                }
            } else if (addr_ptr != 0u && from[0] != '\0') {
                linux_sockaddr_un_t un;
                int32_t room = 0;
                addr_len = (int32_t)linux_make_sockaddr_un(from, &un);
                if (copy_from_user(&room, (const void *)(uintptr_t)addr_len_ptr,
                                   sizeof(room)) != 0u || room < 0 ||
                    copy_to_user((void *)(uintptr_t)addr_ptr, &un,
                                 (uint64_t)(room < addr_len ? room : addr_len)) != 0u) {
                    return LINUX_EFAULT;
                }
            }
            (void)copy_to_user((void *)(uintptr_t)addr_len_ptr, &addr_len,
                               sizeof(addr_len));
        }
        return got;
    }

    int32_t room = 0;
    if (addr_ptr != 0u && addr_len_ptr != 0u) {
        if (copy_from_user(&room, (const void *)(uintptr_t)addr_len_ptr,
                           sizeof(room)) != 0u) {
            return LINUX_EFAULT;
        }
        if (room < 0) {
            return LINUX_EINVAL;
        }
    }
    linux_io_t io;
    linux_io_single(&io, buf, len);
    socket_message_t message;
    memset(&message, 0, sizeof(message));
    int64_t result = linux_inet_receive(wait, (int32_t)fd, &io, &message, flags);
    if (result < 0 || (wait != NULL && *wait->restart != 0)) {
        return result;
    }
    const int stream = syscall_socket_get_type((int32_t)fd) ==
                       (int32_t)LINUX_SOCK_STREAM;
    if (addr_ptr != 0u && addr_len_ptr != 0u) {
        uint32_t stored = 0u;
        if (!stream && linux_store_source((int32_t)fd, addr_ptr, (uint32_t)room,
                                          &message, &stored) != 0) {
            return LINUX_EFAULT;
        }
        if (copy_to_user((void *)(uintptr_t)addr_len_ptr, &stored,
                         sizeof(stored)) != 0u) {
            return LINUX_EFAULT;
        }
    }
    if (!stream && (flags & LINUX_MSG_TRUNC) != 0u) {
        result = (int64_t)message.full_length;
    }
    return result;
}

typedef struct {
    uint8_t bytes[LINUX_INET_MAX_CONTROL];
    uint64_t room;
    uint64_t used;
    int truncated;
} linux_control_t;

static void linux_control_add(linux_control_t *control, int32_t level, int32_t type,
                              const void *value, uint64_t length)
{
    const uint64_t need = sizeof(linux_cmsghdr_t) + length;
    const uint64_t space = (need + 7u) & ~7ull;
    if (control->used + need > control->room ||
        control->used + space > sizeof(control->bytes)) {
        control->truncated = 1;
        return;
    }
    const linux_cmsghdr_t header = { need, level, type };
    memset(control->bytes + control->used, 0, space);
    memcpy(control->bytes + control->used, &header, sizeof(header));
    memcpy(control->bytes + control->used + sizeof(header), value, length);
    control->used += space;
    if (control->used > control->room) {
        control->used = control->room;
    }
}

static int64_t linux_inet_recvmsg(const linux_socket_wait_t *wait, uint64_t fd,
                                  uint64_t msg_ptr, uint64_t flags)
{
    linux_msghdr_inet_t msg;
    if (copy_from_user(&msg, (const void *)(uintptr_t)msg_ptr, sizeof(msg)) != 0u) {
        return LINUX_EFAULT;
    }
    linux_io_t io;
    socket_message_t message;
    memset(&message, 0, sizeof(message));
    int64_t got = linux_io_load(&io, msg.msg_iov, msg.msg_iovlen);
    if (got == 0) {
        got = linux_inet_receive(wait, (int32_t)fd, &io, &message, flags);
    }
    linux_io_free(&io);
    if (got < 0 || (wait != NULL && *wait->restart != 0)) {
        return got;
    }

    const int stream = syscall_socket_get_type((int32_t)fd) ==
                       (int32_t)LINUX_SOCK_STREAM;
    msg.msg_flags = 0;
    uint32_t namelen = 0u;
    if (!stream && msg.msg_name != 0u &&
        linux_store_source((int32_t)fd, msg.msg_name, msg.msg_namelen, &message,
                           &namelen) != 0) {
        return LINUX_EFAULT;
    }
    msg.msg_namelen = namelen;

    linux_control_t control;
    control.room = msg.msg_control != 0u ? msg.msg_controllen : 0u;
    control.used = 0u;
    control.truncated = 0;
    if (!stream) {
        socket_ancillary_t wanted;
        syscall_socket_ancillary((int32_t)fd, &wanted);
        const int v6 = syscall_socket_get_family((int32_t)fd, NULL) == SOCKET_FAMILY_INET6;
        const int32_t level = v6 ? LINUX_SOL_IPV6 : 0;
        if (wanted.packet_info != 0u && v6) {
            linux_in6_pktinfo_t info = {
                .ipi6_ifindex = linux_interface_holding(message.local_ip),
            };
            (void)net_address_get(message.local_ip, info.ipi6_addr);
            linux_control_add(&control, level, LINUX_IPV6_PKTINFO, &info, sizeof(info));
        } else if (wanted.packet_info != 0u) {
            const uint32_t local = linux_host_to_be32(message.local_ip);
            const uint32_t info[3] = { linux_interface_holding(message.local_ip), local, local };
            linux_control_add(&control, level, LINUX_IP_PKTINFO, info, sizeof(info));
        }
        if (wanted.ttl != 0u) {
            const int32_t ttl = message.ttl;
            linux_control_add(&control, level, v6 ? LINUX_IPV6_HOPLIMIT : LINUX_IP_TTL,
                              &ttl, sizeof(ttl));
        }
        if (wanted.tos != 0u && v6) {
            const int32_t class = message.tos;
            linux_control_add(&control, level, LINUX_IPV6_TCLASS, &class, sizeof(class));
        } else if (wanted.tos != 0u) {
            linux_control_add(&control, level, LINUX_IP_TOS, &message.tos,
                              sizeof(message.tos));
        }
        if (message.full_length > (uint32_t)got) {
            msg.msg_flags |= (int32_t)LINUX_MSG_TRUNC;
            if ((flags & LINUX_MSG_TRUNC) != 0u) {
                got = (int64_t)message.full_length;
            }
        }
    }
    if (control.truncated) {
        msg.msg_flags |= (int32_t)LINUX_MSG_CTRUNC;
    }
    if (control.used != 0u &&
        copy_to_user((void *)(uintptr_t)msg.msg_control, control.bytes,
                     control.used) != 0u) {
        return LINUX_EFAULT;
    }
    msg.msg_controllen = control.used;
    if (copy_to_user((void *)(uintptr_t)msg_ptr, &msg, sizeof(msg)) != 0u) {
        return LINUX_EFAULT;
    }
    return got;
}

#define LINUX_CONTROL_V6 0x10000

static int64_t linux_inet_read_control(const linux_msghdr_inet_t *msg,
                                       socket_message_t *message)
{
    uint8_t bytes[LINUX_INET_MAX_CONTROL];
    if (msg->msg_control == 0u || msg->msg_controllen < sizeof(linux_cmsghdr_t)) {
        return 0;
    }
    if (msg->msg_controllen > sizeof(bytes)) {
        return -105;
    }
    if (copy_from_user(bytes, (const void *)(uintptr_t)msg->msg_control,
                       msg->msg_controllen) != 0u) {
        return LINUX_EFAULT;
    }
    uint64_t at = 0u;
    while (at + sizeof(linux_cmsghdr_t) <= msg->msg_controllen) {
        linux_cmsghdr_t header;
        memcpy(&header, bytes + at, sizeof(header));
        if (header.cmsg_len < sizeof(header) ||
            header.cmsg_len > msg->msg_controllen - at) {
            return LINUX_EINVAL;
        }
        const uint8_t *value = bytes + at + sizeof(header);
        const uint64_t length = header.cmsg_len - sizeof(header);
        int32_t number = 0;
        if (length >= sizeof(number)) {
            memcpy(&number, value, sizeof(number));
        } else if (length >= 1u) {
            number = value[0];
        }
        if (header.cmsg_level != 0 && header.cmsg_level != LINUX_SOL_IPV6) {
            return LINUX_EINVAL;
        }
        const int32_t v6 = header.cmsg_level == LINUX_SOL_IPV6 ? LINUX_CONTROL_V6 : 0;
        switch (header.cmsg_type | v6) {
        case LINUX_CONTROL_V6 | LINUX_IPV6_PKTINFO:
            if (length < sizeof(linux_in6_pktinfo_t)) return LINUX_EINVAL;
            message->local_ip = net_address_intern_on(
                value, ((const linux_in6_pktinfo_t *)(const void *)value)->ipi6_ifindex);
            break;
        case LINUX_CONTROL_V6 | LINUX_IPV6_HOPLIMIT:
            if (number < -1 || number > 255) return LINUX_EINVAL;
            message->ttl = (uint8_t)(number == -1 ? 64 : number);
            message->has_ttl = 1u;
            break;
        case LINUX_CONTROL_V6 | LINUX_IPV6_TCLASS:
            if (number < -1 || number > 255) return LINUX_EINVAL;
            message->tos = (uint8_t)(number == -1 ? 0 : number);
            message->has_tos = 1u;
            break;
        case LINUX_IP_TTL:
            if (number < 1 || number > 255) return LINUX_EINVAL;
            message->ttl = (uint8_t)number;
            message->has_ttl = 1u;
            break;
        case LINUX_IP_TOS:
            message->tos = (uint8_t)number;
            message->has_tos = 1u;
            break;
        case LINUX_IP_PKTINFO:
            if (length < 12u) return LINUX_EINVAL;
            break;
        default:
            return LINUX_EINVAL;
        }
        at += (header.cmsg_len + 7u) & ~7ull;
    }
    return 0;
}

static int64_t linux_inet_sendmsg(const linux_socket_wait_t *wait, uint64_t fd,
                                  uint64_t msg_ptr, uint64_t flags)
{
    linux_msghdr_inet_t msg;
    if (copy_from_user(&msg, (const void *)(uintptr_t)msg_ptr, sizeof(msg)) != 0u) {
        return LINUX_EFAULT;
    }
    socket_message_t message;
    memset(&message, 0, sizeof(message));
    int64_t rc = 0;
    if (syscall_socket_get_type((int32_t)fd) != (int32_t)LINUX_SOCK_STREAM) {
        if (msg.msg_name != 0u && msg.msg_namelen != 0u) {
            rc = linux_copy_destination(fd, msg.msg_name, msg.msg_namelen, &message);
        }
        if (rc == 0) {
            rc = linux_inet_read_control(&msg, &message);
        }
        if (rc < 0) {
            return rc;
        }
    }
    linux_io_t io;
    rc = linux_io_load(&io, msg.msg_iov, msg.msg_iovlen);
    if (rc == 0) {
        rc = linux_inet_send(wait, (int32_t)fd, &io, &message, flags);
    }
    linux_io_free(&io);
    return rc;
}

static int64_t linux_inet_vector(const linux_socket_wait_t *wait, int32_t fd,
                                 uint64_t iov, int32_t iovcnt, int sending)
{
    if (iovcnt < 0) {
        return LINUX_EINVAL;
    }
    linux_io_t io;
    int64_t rc = linux_io_load(&io, iov, (uint64_t)(uint32_t)iovcnt);
    if (rc == 0) {
        rc = sending ? linux_inet_send(wait, fd, &io, NULL, 0u)
                     : linux_inet_receive(wait, fd, &io, NULL, 0u);
    }
    linux_io_free(&io);
    return rc;
}

static int64_t linux_inet_stream_io(int32_t fd, uint64_t buf, uint64_t len,
                                    int sending)
{
    linux_io_t io;
    linux_io_single(&io, buf, len);
    return sending ? linux_inet_send(NULL, fd, &io, NULL, 0u)
                   : linux_inet_receive(NULL, fd, &io, NULL, 0u);
}

static int64_t linux_inet_readv(int32_t fd, uint64_t iov, int32_t iovcnt)
{
    return linux_inet_vector(NULL, fd, iov, iovcnt, 0);
}

static int64_t linux_inet_writev(int32_t fd, uint64_t iov, int32_t iovcnt)
{
    return linux_inet_vector(NULL, fd, iov, iovcnt, 1);
}

#define LINUX_SOCKOPT_BYTES 256u

static int64_t linux_unix_setsockopt(int32_t fd, uint64_t level, uint64_t option,
                                     const uint8_t *value, uint32_t length)
{
    int32_t number = 0;
    if (length >= sizeof(number)) {
        memcpy(&number, value, sizeof(number));
    }
    if (level == 270u && unix_socket_is_netlink(fd)) {
        if (length < sizeof(number)) return LINUX_EINVAL;
        if (option == 1u || option == 2u) {
            uint32_t portid = 0u, groups = 0u;
            if (number < 1) return LINUX_EINVAL;
            if (number > 32) return 0;
            (void)unix_socket_netlink_get(fd, &portid, &groups);
            const uint32_t bit = 1u << ((uint32_t)number - 1u);
            groups = option == 1u ? (groups | bit) : (groups & ~bit);
            return unix_socket_netlink_bind(fd, portid, groups) == 0
                       ? 0 : LINUX_EBADF;
        }
        return option >= 3u && option <= 12u ? 0 : LINUX_ENOPROTOOPT;
    }
    if (level != LINUX_SOL_SOCKET) {
        return LINUX_ENOPROTOOPT;
    }
    switch (option) {
    case LINUX_SO_PASSCRED:
        if (length < sizeof(number)) return LINUX_EINVAL;
        return unix_socket_set_passcred(fd, number != 0) < 0 ? LINUX_EBADF : 0;
    case LINUX_SO_PASSPIDFD:
        if (length < sizeof(number)) return LINUX_EINVAL;
        return unix_socket_set_pass_process(fd, number != 0) < 0 ? LINUX_EBADF : 0;
    case LINUX_SO_RCVTIMEO: case LINUX_SO_RCVTIMEO_NEW:
    case LINUX_SO_SNDTIMEO: case LINUX_SO_SNDTIMEO_NEW: {
        int64_t wide[2];
        if (length >= sizeof(wide)) {
            memcpy(wide, value, sizeof(wide));
        } else if (length >= 8u) {
            int32_t narrow[2];
            memcpy(narrow, value, sizeof(narrow));
            wide[0] = narrow[0];
            wide[1] = narrow[1];
        } else {
            return LINUX_EINVAL;
        }
        if (wide[1] < 0 || wide[1] >= 1000000) return -33;
        uint32_t ms = 0u;
        if (wide[0] < 0) {
            ms = 1u;
        } else if (wide[0] < 2000000) {
            ms = (uint32_t)(wide[0] * 1000 + (wide[1] + 999) / 1000);
        }
        unix_socket_set_timeout(fd, option == LINUX_SO_SNDTIMEO ||
                                        option == LINUX_SO_SNDTIMEO_NEW, ms);
        return 0;
    }
    case 1u: case 2u: case 5u: case 6u: case LINUX_SO_SNDBUF:
    case LINUX_SO_RCVBUF: case 9u: case 10u: case 12u: case 13u: case 18u:
    case 32u: case 33u:
        return length < sizeof(number) ? LINUX_EINVAL : 0;
    default:
        return LINUX_ENOPROTOOPT;
    }
}

static int64_t linux_attach_filter(int32_t fd, const uint8_t *value, uint32_t length)
{
    uint16_t count = 0u;
    uint64_t program_ptr = 0u;
    if (length >= 16u) {
        memcpy(&program_ptr, value + 8u, sizeof(program_ptr));
    } else if (length >= 8u) {
        memcpy(&program_ptr, value + 4u, sizeof(uint32_t));
    } else {
        return LINUX_EINVAL;
    }
    memcpy(&count, value, sizeof(count));
    if (count == 0u || count > BPF_MAX_INSNS) {
        return LINUX_EINVAL;
    }
    const size_t bytes = (size_t)count * sizeof(bpf_insn_t);
    bpf_insn_t *program = malloc(bytes);
    if (program == NULL) {
        return LINUX_ENOMEM;
    }
    const int64_t rc =
        copy_from_user(program, (const void *)(uintptr_t)program_ptr, bytes) != 0u
            ? LINUX_EFAULT : syscall_socket_attach_filter(fd, program, count);
    free(program);
    return rc;
}

static int64_t linux_attach_program(int32_t fd, const uint8_t *value, uint32_t length)
{
    int32_t program_fd = -1;
    if (length != sizeof(program_fd)) {
        return LINUX_EINVAL;
    }
    memcpy(&program_fd, value, sizeof(program_fd));
    ebpf_program_t *program = linux_bpf_program_of(program_fd);
    if (program == NULL) {
        return LINUX_EBADF;
    }
    const int64_t rc = program->shape.type == EBPF_PROGRAM_SOCKET_FILTER
                           ? syscall_socket_attach_program(fd, program) : LINUX_EINVAL;
    ebpf_object_drop(&program->object, false);
    return rc;
}

static bool linux_device_is_allowed(const char *path, uint64_t flags)
{
    linux_stat64_t st;
    vfs_times_t times;
    if (!ebpf_cgroups_watch(EBPF_ATTACH_DEVICE) ||
        linux_fill_stat_for_path_node(path, &st, &times) != 0) {
        return true;
    }
    const uint32_t type = st.st_mode & 0xF000u;
    if (type != LINUX_S_IFBLK && type != LINUX_S_IFCHR) {
        return true;
    }
    const uint32_t mode = (uint32_t)flags & 3u;
    const uint32_t access = (mode != 1u ? EBPF_DEVICE_READ : 0u) | (mode != 0u ? EBPF_DEVICE_WRITE : 0u);
    const uint32_t major = (uint32_t)(st.st_rdev >> 8) & 0xFFFu;
    const uint32_t minor = ((uint32_t)st.st_rdev & 0xFFu) | ((uint32_t)(st.st_rdev >> 12) & 0xFFFFF00u);
    return ebpf_cgroup_allows_device(type == LINUX_S_IFBLK, major, minor, access);
}

static int64_t linux_socket_setsockopt(uint64_t fd, uint64_t level,
                                       uint64_t option, uint64_t value_ptr,
                                       uint64_t value_len)
{
    if ((int32_t)value_len < 0) {
        return LINUX_EINVAL;
    }
    uint8_t value[LINUX_SOCKOPT_BYTES];
    const uint32_t length = value_len < sizeof(value) ? (uint32_t)value_len
                                                      : (uint32_t)sizeof(value);
    if (length != 0u && copy_from_user(value, (const void *)(uintptr_t)value_ptr,
                                       length) != 0u) {
        return LINUX_EFAULT;
    }
    if (unix_socket_fd_in_range((int32_t)fd)) {
        return linux_unix_setsockopt((int32_t)fd, level, option, value, length);
    }
    if (level == LINUX_SOL_SOCKET && option == LINUX_SO_ATTACH_FILTER) {
        return linux_attach_filter((int32_t)fd, value, length);
    }
    if (level == LINUX_SOL_SOCKET && option == LINUX_SO_ATTACH_BPF) {
        return linux_attach_program((int32_t)fd, value, length);
    }
    return syscall_socket_setsockopt((int32_t)fd, (int32_t)level,
                                     (int32_t)option, value, length);
}

static int64_t linux_unix_getsockopt(int32_t fd, uint64_t option, uint8_t *value,
                                     uint32_t *length)
{
    int32_t words[4] = { 0, 0, 0, 0 };
    uint32_t bytes = sizeof(words[0]);
    unix_socket_state_t state;
    if (unix_socket_get_state(fd, &state) != 0) {
        return LINUX_EBADF;
    }
    switch (option) {
    case LINUX_SO_TYPE:       words[0] = state.type; break;
    case LINUX_SO_DOMAIN:
        words[0] = state.netlink ? (int32_t)LINUX_AF_NETLINK
                                 : (int32_t)LINUX_AF_UNIX;
        break;
    case LINUX_SO_ACCEPTCONN: words[0] = state.listening; break;
    case LINUX_SO_PASSCRED:   words[0] = state.passcred; break;
    case LINUX_SO_PASSPIDFD:  words[0] = state.pass_process; break;
    case LINUX_SO_SNDBUF: case LINUX_SO_RCVBUF:
        words[0] = (int32_t)UNIX_SOCK_BUF_SIZE;
        break;
    case LINUX_SO_PROTOCOL: case LINUX_SO_ERROR:
    case 1u: case 2u: case 5u: case 6u: case 9u: case 10u: case 12u: case 15u:
        break;
    case 18u: case 19u:
        words[0] = 1;
        break;
    case 13u:
        bytes = 2u * sizeof(words[0]);
        break;
    case LINUX_SO_RCVTIMEO: case LINUX_SO_RCVTIMEO_NEW:
    case LINUX_SO_SNDTIMEO: case LINUX_SO_SNDTIMEO_NEW: {
        const uint32_t ms = unix_socket_timeout_ms(
            fd, option == LINUX_SO_SNDTIMEO || option == LINUX_SO_SNDTIMEO_NEW);
        const int64_t wide[2] = { ms / 1000u, (ms % 1000u) * 1000u };
        if (*length >= sizeof(wide)) {
            memcpy(words, wide, sizeof(wide));
            bytes = sizeof(wide);
        } else {
            words[0] = (int32_t)wide[0];
            words[1] = (int32_t)wide[1];
            bytes = 2u * sizeof(words[0]);
        }
        break;
    }
    case LINUX_SO_PEERPIDFD: {
        int32_t pid = 0;
        if (*length < sizeof(words[0])) {
            return LINUX_EINVAL;
        }
        if (!state.connected || unix_socket_peer_pid(fd, &pid) != 0 || pid == 0) {
            return LINUX_ENODATA;
        }
        const int32_t handle = process_handle_open(pid, false);
        const int64_t given = handle > PROCESS_HANDLE_NONE ? linux_pidfd_give(handle, false)
                                                           : LINUX_ESRCH;
        if (given < 0) {
            return given;
        }
        words[0] = (int32_t)given;
        break;
    }
    case LINUX_SO_PEERCRED: {
        int32_t pid = 0;
        uint32_t uid = 0xFFFFFFFFu, gid = 0xFFFFFFFFu;
        if (state.connected && unix_socket_peer_pid(fd, &pid) == 0 && pid != 0) {
            (void)process_get_credentials(pid, &uid, &gid);
            words[0] = process_pid_as_seen_by_current(pid);
        }
        words[1] = (int32_t)uid;
        words[2] = (int32_t)gid;
        bytes = 3u * sizeof(words[0]);
        break;
    }
    default:
        return LINUX_ENOPROTOOPT;
    }
    if (*length > bytes) {
        *length = bytes;
    }
    memcpy(value, words, *length);
    return 0;
}

static int64_t linux_socket_getsockopt(uint64_t fd, uint64_t level,
                                       uint64_t option, uint64_t value_ptr,
                                       uint64_t value_len_ptr)
{
    int32_t asked = 0;
    if (copy_from_user(&asked, (const void *)(uintptr_t)value_len_ptr,
                       sizeof(asked)) != 0u) {
        return LINUX_EFAULT;
    }
    if (asked < 0) {
        return LINUX_EINVAL;
    }
    uint8_t value[LINUX_SOCKOPT_BYTES];
    uint32_t length = (uint32_t)asked < sizeof(value) ? (uint32_t)asked
                                                      : (uint32_t)sizeof(value);
    int64_t rc;
    if (unix_socket_fd_in_range((int32_t)fd)) {
        rc = level == LINUX_SOL_SOCKET
                 ? linux_unix_getsockopt((int32_t)fd, option, value, &length)
                 : LINUX_ENOPROTOOPT;
    } else {
        rc = syscall_socket_getsockopt((int32_t)fd, (int32_t)level,
                                       (int32_t)option, value, &length);
    }
    if (rc < 0) {
        return rc;
    }
    if ((length != 0u && copy_to_user((void *)(uintptr_t)value_ptr, value,
                                      length) != 0u) ||
        copy_to_user((void *)(uintptr_t)value_len_ptr, &length,
                     sizeof(length)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

static bool linux_path_exists(const char *path)
{
    vfs_file_t vf;
    if (vfs_find_file(path, &vf)) {
        vfs_release_lookup(&vf);
        return true;
    }
    int32_t dir_handle = vfs_opendir(path);
    if (dir_handle < 0) {
        return false;
    }
    (void)vfs_closedir(dir_handle);
    return true;
}

static int64_t linux_readlink_common(const char *path, uint64_t buf,
                                     uint64_t bufsiz)
{
    if (bufsiz == 0u) {
        return LINUX_EINVAL;
    }
    if (!process_user_buffer_is_valid((void *)(uintptr_t)buf, bufsiz)) {
        return LINUX_EFAULT;
    }
    char target[256];
    uint64_t len = 0u;
    if (procfs_readlink(path, target, sizeof(target)) >= 0) {
        len = strlen(target);
    } else {

        int32_t rc = vfs_readlink(path, target, (uint32_t)sizeof(target));
        if (rc < 0) {

            return linux_path_exists(path) ? LINUX_EINVAL : LINUX_ENOENT;
        }
        len = (uint64_t)rc;
    }
    if (len > bufsiz) {
        len = bufsiz;
    }
    if (copy_to_user_trusted((void *)(uintptr_t)buf, target, len) != 0u) {
        return LINUX_EFAULT;
    }
    return (int64_t)len;
}

static bool linux_dir_has_entries(const char *path)
{
    int32_t h = vfs_opendir(path);
    if (h < 0) {
        return false;
    }
    bool any = false;
    vfs_dirent_t e;
    while (vfs_readdir(h, &e) > 0) {
        if (strcmp(e.name, ".") != 0 && strcmp(e.name, "..") != 0) {
            any = true;
            break;
        }
    }
    (void)vfs_closedir(h);
    return any;
}

#define LINUX_REMOVE_LINK_BYTES 256u
#define LINUX_AT_REMOVEDIR      0x200u

static int64_t linux_rename_node(const char *from, const char *to)
{
    char real_from[UNIX_SOCK_PATH_MAX];
    char real_to[UNIX_SOCK_PATH_MAX];
    const int64_t rc = (int64_t)syscall_file_rename(from, to);
    if (rc == 0) {
        unix_socket_rename_path(linux_socket_name(from, real_from, sizeof(real_from)),
                                linux_socket_name(to, real_to, sizeof(real_to)));
    }
    return rc;
}

static int64_t linux_remove_path(const char *path)
{
    char real[UNIX_SOCK_PATH_MAX];
    int64_t rc = (int64_t)syscall_file_unlink(path);
    if ((rc == 0 || rc == LINUX_ENOENT) &&
        unix_socket_forget_path(linux_socket_name(path, real, sizeof(real)))) {
        return 0;
    }
    if (rc < 0 && rc != LINUX_EBUSY && linux_dir_has_entries(path)) {
        return LINUX_ENOTEMPTY;
    }
    return rc;
}

static int64_t linux_remove_resolved(const char *path, bool directory)
{
    char target[LINUX_REMOVE_LINK_BYTES];
    vfs_file_t file;
    bool is_directory = false;
    if (vfs_readlink(path, target, (uint32_t)sizeof(target)) < 0) {
        if (vfs_find_file(path, &file)) {
            vfs_release_lookup(&file);
        } else if (linux_path_exists(path)) {
            is_directory = true;
        } else {
            return LINUX_ENOENT;
        }
    }
    if (is_directory != directory) {
        return directory ? LINUX_ENOTDIR : LINUX_EISDIR;
    }
    return linux_remove_path(path);
}

static void linux_apply_create_mode(const char *path, uint64_t mode)
{
    const uint32_t umask = process_get_umask(process_get_current_pid());
    (void)vfs_set_mode(path, (uint32_t)(mode & 07777u) & ~umask);
}

static int64_t linux_symlink_at(uint64_t target_ptr, uint64_t dirfd,
                                uint64_t linkpath_ptr)
{
    char target[256];
    char linkpath[256];
    int64_t rc = linux_copy_cstring(target, sizeof(target),
                                    (const char *)(uintptr_t)target_ptr);
    if (rc < 0) return rc;
    rc = linux_copy_cstring(linkpath, sizeof(linkpath),
                            (const char *)(uintptr_t)linkpath_ptr);
    if (rc < 0) return rc;
    rc = linux_resolve_at(dirfd, linkpath, sizeof(linkpath));
    if (rc < 0) return rc;

    vfs_file_t vf;
    if (vfs_find_file(linkpath, &vf)) {
        vfs_release_lookup(&vf);
        return LINUX_EEXIST;
    }
    rc = linux_parent_error(linkpath);
    if (rc != 0) return rc;
    if (!vfs_may_change_entry(linkpath)) return vfs_refusal(linkpath);
    if (!vfs_symlink(target, linkpath)) {
        return LINUX_EPERM;
    }
    syscall_file_notify_path(linkpath, FSNOTIFY_CREATE);
    return 0;
}

static int64_t linux_readlink(uint64_t path_ptr, uint64_t buf, uint64_t bufsiz)
{
    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path),
                                    (const char *)(uintptr_t)path_ptr);
    if (rc < 0) return rc;
    rc = linux_resolve_path(path, sizeof(path));
    if (rc < 0) return rc;
    return linux_readlink_common(path, buf, bufsiz);
}

static int64_t linux_readlinkat(uint64_t dirfd, uint64_t path_ptr,
                                uint64_t buf, uint64_t bufsiz)
{
    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path),
                                    (const char *)(uintptr_t)path_ptr);
    if (rc < 0) return rc;
    rc = linux_resolve_at(dirfd, path, sizeof(path));
    if (rc < 0) return rc;
    return linux_readlink_common(path, buf, bufsiz);
}

#define LINUX_AT_FDCWD_U64 ((uint64_t)(int64_t)LINUX_AT_FDCWD)

static int64_t linux_fchmod(int32_t fd, uint64_t mode);

static int64_t linux_chmod_at(uint64_t dirfd, uint64_t path_ptr, uint64_t mode)
{
    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path),
                                    (const char *)(uintptr_t)path_ptr);
    if (rc < 0) return rc;
    rc = linux_resolve_at(dirfd, path, sizeof(path));
    if (rc == 0) {
        rc = linux_follow_to_node(path, sizeof(path));
    }
    if (rc < 0) return rc;
    const int32_t lost = procfs_parse_fd_path(path);
    if (lost >= 0) return linux_fchmod(lost, mode);
    if (!vfs_may_change_node(path, NULL)) return LINUX_EPERM;
    if (vfs_set_mode(path, (uint32_t)(mode & 07777u))) {
        syscall_file_notify_path(path, FSNOTIFY_ATTRIB);
        return 0;
    }
    return linux_path_exists(path) ? 0 : LINUX_ENOENT;
}

static int64_t linux_fchown(int32_t fd, uint32_t uid, uint32_t gid);

static int64_t linux_change_owner(const char *path, vfs_file_t *file,
                                  uint32_t uid, uint32_t gid)
{
    const uint32_t keep = 0xFFFFFFFFu;
    const uint32_t my_uid = process_access_uid(process_get_current_pid());
    const uint32_t my_gid = process_access_gid(process_get_current_pid());
    id_map_t map;
    if (process_get_id_map(process_get_current_pid(), false, &map)) {
        uid = id_map_real(&map, uid);
    }
    if (process_get_id_map(process_get_current_pid(), true, &map)) {
        gid = id_map_real(&map, gid);
    }

    uint32_t old_uid = my_uid, old_gid = my_gid;
    vfs_identity_t assigned;
    if (path != NULL && vfs_identify(path, &assigned)) {
        old_uid = assigned.uid;
        old_gid = assigned.gid;
    }
    const bool stored = vfs_get_owner(path, file, &old_uid, &old_gid);
    const uint32_t new_uid = uid == keep ? old_uid : uid;
    const uint32_t new_gid = gid == keep ? old_gid : gid;
    if (my_uid != 0u &&
        (new_uid != old_uid ||
         (gid != keep && (old_uid != my_uid || !process_in_group(new_gid))))) {
        return LINUX_EPERM;
    }
    if (!stored) {
        return new_uid == old_uid && new_gid == old_gid ? 0 : LINUX_EPERM;
    }
    if (uid == keep && gid == keep) {
        return 0;
    }
    if (!vfs_set_owner(path, file, new_uid, new_gid)) {
        return LINUX_EPERM;
    }
    const int32_t mode = file != NULL ? vfs_get_file_mode(file) : vfs_get_mode(path);
    if (mode >= 0 && (mode & 06000) != 0) {
        vfs_file_t found;
        const bool regular = file != NULL || vfs_find_file(path, &found);
        if (file == NULL && regular) {
            vfs_release_lookup(&found);
        }
        const uint32_t plain = (uint32_t)mode & ~06000u;
        if (regular) {
            (void)(file != NULL ? vfs_set_file_mode(file, plain)
                                : vfs_set_mode(path, plain));
        }
    }
    return 0;
}

static int64_t linux_execveat(uint64_t dirfd, uint64_t path_ptr, uint64_t argv_ptr,
                              uint64_t envp_ptr, uint64_t flags)
{
    if ((flags & ~(uint64_t)(LINUX_AT_SYMLINK_NOFOLLOW | LINUX_AT_EMPTY_PATH)) != 0u) {
        return LINUX_EINVAL;
    }
    const char *const *argv = (const char *const *)(uintptr_t)argv_ptr;
    const char *const *envp = (const char *const *)(uintptr_t)envp_ptr;
    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path),
                                    (const char *)(uintptr_t)path_ptr);
    if (rc < 0) return rc;
    if (path[0] == '\0') {
        const int32_t fd = (int32_t)dirfd;
        if ((flags & LINUX_AT_EMPTY_PATH) == 0u) return LINUX_ENOENT;
        if (fd == LINUX_AT_FDCWD) return LINUX_EACCES;
        if (fd == LINUX_NO_DIRECTORY) return LINUX_EBADF;
        if (syscall_file_is_memfd(fd) || syscall_file_left_its_path(fd)) {
            const int32_t self = process_get_current_pid();
            if (memfd_fs_publish(fd, path, sizeof(path)) != 0) return LINUX_ENOMEM;
            rc = (int64_t)process_execve_located(path, argv, envp);
            memfd_fs_settle(self);
            return rc;
        }
        return syscall_file_get_path(fd, path, sizeof(path))
                   ? (int64_t)process_execve_located(path, argv, envp)
                   : LINUX_EACCES;
    }
    rc = linux_resolve_at(dirfd, path, sizeof(path));
    if (rc < 0) return rc;
    char target[256];
    if ((flags & LINUX_AT_SYMLINK_NOFOLLOW) != 0u) {
        if (vfs_readlink(path, target, (uint32_t)sizeof(target)) >= 0) return LINUX_ELOOP_RC;
    } else {
        rc = linux_follow_links(path, sizeof(path), 1);
        if (rc < 0) return rc;
    }
    return (int64_t)process_execve_located(path, argv, envp);
}

static int64_t linux_chown_at(uint64_t dirfd, uint64_t path_ptr, uint32_t uid,
                              uint32_t gid, uint64_t flags)
{
    if ((flags & ~(uint64_t)(LINUX_AT_SYMLINK_NOFOLLOW | LINUX_AT_EMPTY_PATH)) != 0u) {
        return LINUX_EINVAL;
    }
    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path),
                                    (const char *)(uintptr_t)path_ptr);
    if (rc < 0) return rc;
    if (path[0] == '\0') {
        if ((flags & LINUX_AT_EMPTY_PATH) == 0u) return LINUX_ENOENT;
        if ((int32_t)dirfd != LINUX_AT_FDCWD) {
            return linux_fchown((int32_t)dirfd, uid, gid);
        }
    }
    rc = linux_resolve_at(dirfd, path, sizeof(path));
    if (rc == 0 && (flags & LINUX_AT_SYMLINK_NOFOLLOW) == 0u) {
        rc = linux_follow_to_node(path, sizeof(path));
    }
    if (rc < 0) return rc;
    const int32_t lost = (flags & LINUX_AT_SYMLINK_NOFOLLOW) == 0u ? procfs_parse_fd_path(path) : -1;
    if (lost >= 0) return linux_fchown(lost, uid, gid);
    if (!linux_path_exists(path)) return LINUX_ENOENT;
    rc = linux_change_owner(path, NULL, uid, gid);
    if (rc == 0) {
        syscall_file_notify_path(path, FSNOTIFY_ATTRIB);
    }
    return rc;
}

static int64_t linux_fchown(int32_t fd, uint32_t uid, uint32_t gid)
{
    vfs_file_t vf;
    if (syscall_file_get_file_info(fd, &vf, NULL) == 0) {
        const int64_t rc = linux_change_owner(NULL, &vf, uid, gid);
        if (rc == 0) {
            syscall_file_notify_fd(fd, FSNOTIFY_ATTRIB);
        }
        return rc;
    }
    char path[256];
    if (syscall_file_is_dir(fd) &&
        syscall_file_get_dir_path(fd, path, sizeof(path)) == 0) {
        return linux_change_owner(path, NULL, uid, gid);
    }
    linux_stat64_t st;
    vfs_times_t times;
    return linux_fill_stat_for_fd(fd, &st, &times);
}

static int64_t linux_fchmod(int32_t fd, uint64_t mode)
{
    vfs_file_t vf;
    if (syscall_file_get_file_info(fd, &vf, NULL) == 0) {
        if (!vfs_may_change_node(NULL, &vf)) return LINUX_EPERM;
        (void)vfs_set_file_mode(&vf, (uint32_t)(mode & 07777u));
        syscall_file_notify_fd(fd, FSNOTIFY_ATTRIB);
        return 0;
    }
    char path[256];
    if (syscall_file_is_dir(fd) &&
        syscall_file_get_dir_path(fd, path, sizeof(path)) == 0) {
        if (!vfs_may_change_node(path, NULL)) return LINUX_EPERM;
        (void)vfs_set_mode(path, (uint32_t)(mode & 07777u));
        return 0;
    }

    linux_stat64_t st;
    vfs_times_t times;
    return linux_fill_stat_for_fd(fd, &st, &times);
}

typedef struct {
    int64_t tv_sec;
    uint32_t tv_nsec;
    int32_t __reserved;
} linux_statx_timestamp_t;

typedef struct {
    uint32_t stx_mask;
    uint32_t stx_blksize;
    uint64_t stx_attributes;
    uint32_t stx_nlink;
    uint32_t stx_uid;
    uint32_t stx_gid;
    uint16_t stx_mode;
    uint16_t __spare0;
    uint64_t stx_ino;
    uint64_t stx_size;
    uint64_t stx_blocks;
    uint64_t stx_attributes_mask;
    linux_statx_timestamp_t stx_atime;
    linux_statx_timestamp_t stx_btime;
    linux_statx_timestamp_t stx_ctime;
    linux_statx_timestamp_t stx_mtime;
    uint32_t stx_rdev_major;
    uint32_t stx_rdev_minor;
    uint32_t stx_dev_major;
    uint32_t stx_dev_minor;
    uint64_t stx_mnt_id;
    uint64_t __spare2;
    uint64_t __spare3[12];
} linux_statx_t;

#define LINUX_STATX_BASIC_STATS 0x000007ffu
#define LINUX_STATX_BTIME       0x00000800u

#define LINUX_STATX_MNT_ID 0x1000u

static int64_t linux_statx(uint64_t dirfd, uint64_t path_ptr, uint64_t flags,
                           uint64_t mask, uint64_t statxbuf_ptr)
{
    (void)mask;
    if (statxbuf_ptr == 0u ||
        !process_user_buffer_is_valid((void *)(uintptr_t)statxbuf_ptr,
                                      sizeof(linux_statx_t))) {
        return LINUX_EFAULT;
    }

    linux_stat64_t st;
    vfs_times_t times;
    linux_place_t place;
    uint32_t mount = 0u;
    memset(&st, 0, sizeof(st));

    if ((flags & LINUX_AT_EMPTY_PATH) != 0u) {
        char empty[1];
        if (copy_from_user(empty, (const void *)(uintptr_t)path_ptr, 1u) == 0u &&
            empty[0] == '\0') {
            int64_t rc = linux_fill_stat_for_fd((int32_t)dirfd, &st, &times);
            if (rc != 0) {
                return rc;
            }
            mount = linux_locate_descriptor((int32_t)dirfd, &place) == 0 ? vfs_mount_id(place.path)
                                                                         : 0u;
        } else {
            return LINUX_ENOTSUP;
        }
    } else {
        char path[256];
        int64_t rc = linux_copy_cstring(path, sizeof(path),
                                        (const char *)(uintptr_t)path_ptr);
        if (rc < 0) return rc;

        rc = linux_resolve_at(dirfd, path, sizeof(path));
        if (rc == 0 && (flags & LINUX_AT_SYMLINK_NOFOLLOW) == 0u) {
            rc = linux_follow_links(path, sizeof(path), 1);
        }
        if (rc < 0) return rc;

        rc = (flags & LINUX_AT_SYMLINK_NOFOLLOW) == 0u
                 ? linux_fill_stat_for_path(path, &st, &times)
                 : linux_fill_stat_for_link(path, &st, &times);
        if (rc != 0) {
            return rc;
        }
        mount = vfs_mount_id(path);
    }

    linux_statx_t sx;
    memset(&sx, 0, sizeof(sx));
    sx.stx_mask = LINUX_STATX_BASIC_STATS | (mount != 0u ? LINUX_STATX_MNT_ID : 0u);
    sx.stx_mnt_id = mount;
    sx.stx_blksize = (uint32_t)st.st_blksize;
    sx.stx_nlink = (uint32_t)st.st_nlink;
    sx.stx_uid = st.st_uid;
    sx.stx_gid = st.st_gid;
    sx.stx_mode = (uint16_t)st.st_mode;
    sx.stx_ino = st.st_ino;
    sx.stx_dev_major = (uint32_t)(st.st_dev >> 8) & 0xFFFu;
    sx.stx_dev_minor = (uint32_t)st.st_dev & 0xFFu;
    sx.stx_rdev_major = (uint32_t)(st.st_rdev >> 8) & 0xFFFu;
    sx.stx_rdev_minor = (uint32_t)st.st_rdev & 0xFFu;
    sx.stx_size = (uint64_t)st.st_size;
    sx.stx_blocks = (uint64_t)st.st_blocks;
    sx.stx_atime.tv_sec = times.atime.sec;
    sx.stx_atime.tv_nsec = times.atime.nsec;
    sx.stx_ctime.tv_sec = times.ctime.sec;
    sx.stx_ctime.tv_nsec = times.ctime.nsec;
    sx.stx_mtime.tv_sec = times.mtime.sec;
    sx.stx_mtime.tv_nsec = times.mtime.nsec;

    if ((times.flags & VFS_TIMES_HAS_BTIME) != 0u) {
        sx.stx_btime.tv_sec = times.btime.sec;
        sx.stx_btime.tv_nsec = times.btime.nsec;
        sx.stx_mask |= LINUX_STATX_BTIME;
    }

    if (copy_to_user_trusted((void *)(uintptr_t)statxbuf_ptr, &sx, sizeof(sx)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

#define LINUX_UTIME_NOW  ((1LL << 30) - 1LL)
#define LINUX_UTIME_OMIT ((1LL << 30) - 2LL)

typedef struct {
    int64_t tv_sec;
    int64_t tv_nsec;
} linux_utimespec_t;

static int64_t linux_utimensat(uint64_t dirfd, uint64_t path_ptr,
                               uint64_t times_ptr, uint64_t flags)
{
    if ((flags & ~(uint64_t)(LINUX_AT_SYMLINK_NOFOLLOW | LINUX_AT_EMPTY_PATH)) != 0u) {
        return LINUX_EINVAL;
    }
    vfs_timespec_t when[2];
    vfs_time_now(&when[0]);
    when[1] = when[0];
    bool set[2] = { true, true };
    bool chosen = false;
    if (times_ptr != 0u) {
        linux_utimespec_t ts[2];
        if (copy_from_user(ts, (const void *)(uintptr_t)times_ptr, sizeof(ts)) != 0u) {
            return LINUX_EFAULT;
        }
        for (int i = 0; i < 2; ++i) {
            if (ts[i].tv_nsec == LINUX_UTIME_OMIT) {
                set[i] = false;
            } else if (ts[i].tv_nsec != LINUX_UTIME_NOW) {
                if (ts[i].tv_nsec < 0 || ts[i].tv_nsec >= 1000000000LL) {
                    return LINUX_EINVAL;
                }
                when[i].sec = ts[i].tv_sec;
                when[i].nsec = (uint32_t)ts[i].tv_nsec;
                chosen = true;
            }
            chosen = chosen || !set[i];
        }
    }
    const vfs_timespec_t *atime = set[0] ? &when[0] : NULL;
    const vfs_timespec_t *mtime = set[1] ? &when[1] : NULL;

    char path[256];
    bool by_fd = path_ptr == 0u;
    if (!by_fd) {
        int64_t rc = linux_copy_cstring(path, sizeof(path),
                                        (const char *)(uintptr_t)path_ptr);
        if (rc < 0) {
            return rc;
        }
        if (path[0] == '\0') {
            if ((flags & LINUX_AT_EMPTY_PATH) == 0u) {
                return LINUX_ENOENT;
            }
            by_fd = (int32_t)dirfd != LINUX_AT_FDCWD;
            if (!by_fd) {
                path[0] = '.';
                path[1] = '\0';
            }
        }
    } else if ((int32_t)dirfd == LINUX_AT_FDCWD) {
        return LINUX_EFAULT;
    }

    int32_t fd = by_fd ? (int32_t)dirfd : -1;
    if (!by_fd) {
        int64_t rc = linux_resolve_at(dirfd, path, sizeof(path));
        if (rc == 0 && (flags & LINUX_AT_SYMLINK_NOFOLLOW) == 0u) {
            rc = linux_follow_to_node(path, sizeof(path));
            fd = rc >= 0 ? procfs_parse_fd_path(path) : -1;
        }
        if (rc < 0) {
            return rc;
        }
    }

    if (fd >= 0) {
        vfs_file_t vf;
        uint32_t writable = 0u;
        if (syscall_file_get_file_info(fd, &vf, &writable) == 0) {
            if ((atime == NULL && mtime == NULL) || vf.fs_driver == NULL) {
                return 0;
            }
            if (!vfs_may_change_node(NULL, &vf) && (chosen || writable == 0u)) {
                return chosen ? LINUX_EPERM : LINUX_EACCES;
            }
            if (!vfs_set_times(NULL, &vf, atime, mtime)) {
                return LINUX_EROFS;
            }
            syscall_file_notify_fd(fd, FSNOTIFY_ATTRIB);
            return 0;
        }
        if (!syscall_file_is_dir(fd) ||
            syscall_file_get_dir_path(fd, path, sizeof(path)) != 0) {

            linux_stat64_t st;
            vfs_times_t t;
            return linux_fill_stat_for_fd(fd, &st, &t);
        }
    }

    if ((atime != NULL || mtime != NULL) && !vfs_may_change_node(path, NULL) &&
        (chosen || !vfs_may(path, VFS_MAY_WRITE))) {
        return chosen ? LINUX_EPERM : LINUX_EACCES;
    }
    if ((atime != NULL || mtime != NULL) &&
        vfs_set_times(path, NULL, atime, mtime)) {
        syscall_file_notify_path(path, FSNOTIFY_ATTRIB);
        return 0;
    }
    linux_stat64_t st;
    vfs_times_t t;
    int64_t rc = linux_fill_stat_for_path(path, &st, &t);
    if (rc != 0 || (atime == NULL && mtime == NULL)) {
        return rc;
    }

    return (st.st_mode & 0xF000u) == LINUX_S_IFSOCK ? 0 : LINUX_EROFS;
}

typedef struct {
    int64_t uptime;
    uint64_t loads[3];
    uint64_t totalram;
    uint64_t freeram;
    uint64_t sharedram;
    uint64_t bufferram;
    uint64_t totalswap;
    uint64_t freeswap;
    uint16_t procs;
    uint16_t pad;
    uint64_t totalhigh;
    uint64_t freehigh;
    uint32_t mem_unit;
} linux_sysinfo_t;

static int64_t linux_xattr(uint32_t number, uint64_t target)
{
    const uint32_t form = (number - LINUX_SYS_SETXATTR) % 3u;
    const bool lists = (number - LINUX_SYS_SETXATTR) / 3u == 2u;
    linux_stat64_t st;
    vfs_times_t times;
    int64_t rc;
    if (form == 2u) {
        const int32_t fd = lxfd_get((int32_t)target);
        rc = fd >= 0 ? linux_fill_stat_for_fd(fd, &st, &times) : LINUX_EBADF;
    } else {
        char path[256];
        rc = linux_copy_cstring(path, sizeof(path), (const char *)(uintptr_t)target);
        if (rc >= 0) {
            rc = linux_resolve_at((uint64_t)(int64_t)LINUX_AT_FDCWD, path, sizeof(path));
        }
        if (rc >= 0) {
            rc = linux_fill_stat_for_path(path, &st, &times);
        }
    }
    if (rc < 0) {
        return rc;
    }
    return lists ? 0 : LINUX_ENOTSUP;
}

static int64_t linux_sysinfo(uint64_t info_ptr)
{
    if (info_ptr == 0u ||
        !process_user_buffer_is_valid((void *)(uintptr_t)info_ptr,
                                      sizeof(linux_sysinfo_t))) {
        return LINUX_EFAULT;
    }
    linux_sysinfo_t info;
    memset(&info, 0, sizeof(info));
    info.uptime = (int64_t)(timer_ticks() / (timer_hz() != 0u ? timer_hz() : 60u));
    info.totalram = get_total_memory_pages() * PAGE_SIZE;
    uint64_t free_bytes = memory_free_pages() * PAGE_SIZE;
    info.freeram = free_bytes < info.totalram ? free_bytes : info.totalram;
    swap_stats_t swap;
    swap_get_stats(&swap);
    info.totalswap = swap.total_pages * PAGE_SIZE;
    info.freeswap = (swap.total_pages - swap.used_pages) * PAGE_SIZE;
    info.procs = (uint16_t)process_get_capacity();
    info.mem_unit = 1u;
    if (copy_to_user_trusted((void *)(uintptr_t)info_ptr, &info, sizeof(info)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

typedef struct {
    int64_t f_type;
    int64_t f_bsize;
    uint64_t f_blocks;
    uint64_t f_bfree;
    uint64_t f_bavail;
    uint64_t f_files;
    uint64_t f_ffree;
    struct { int32_t val[2]; } f_fsid;
    int64_t f_namelen;
    int64_t f_frsize;
    int64_t f_flags;
    int64_t f_spare[4];
} linux_statfs64_t;

#define LINUX_TMPFS_MAGIC 0x01021994L
#define LINUX_ISO9660_MAGIC 0x9660L
#define LINUX_ST_RDONLY     0x1L
#define LINUX_ST_VALID      0x20L

static int64_t linux_statfs_magic(const vfs_driver_t *driver)
{
    static const struct {
        const char *type;
        int64_t magic;
    } known[] = {
        { "cgroup2", 0x63677270L }, { "procfs", 0x9fa0L }, { "sysfs", 0x62656572L },
        { "bpf", 0xcafe4a11L },
    };
    for (uint32_t i = 0u; driver != NULL && i < sizeof(known) / sizeof(known[0]); ++i) {
        if (strcmp(driver->fs_type, known[i].type) == 0) {
            return known[i].magic;
        }
    }
    return LINUX_TMPFS_MAGIC;
}

static void linux_statfs_fill(linux_statfs64_t *out, const vfs_driver_t *driver, const char *path,
                              int have_space, uint64_t total_bytes, uint64_t free_bytes)
{
    memset(out, 0, sizeof(*out));
    out->f_type = linux_statfs_magic(driver);
    out->f_bsize = 4096;
    if (!have_space) {
        total_bytes = get_total_memory_pages() * PAGE_SIZE;
        free_bytes = memory_free_pages() * PAGE_SIZE;
    }
    uint64_t total_blocks = total_bytes / 4096u;
    uint64_t free_blocks = free_bytes / 4096u;
    out->f_blocks = total_blocks;
    out->f_bfree = free_blocks < total_blocks ? free_blocks : total_blocks;
    out->f_bavail = out->f_bfree;
    out->f_files = 65536u;
    out->f_ffree = 65536u;
    out->f_namelen = 255;
    out->f_frsize = 4096;
    const bool read_only = path != NULL && vfs_is_read_only(path);
    out->f_fsid.val[0] = path != NULL ? (int32_t)vfs_device_number(path) : 0;
    out->f_flags = LINUX_ST_VALID | (read_only ? LINUX_ST_RDONLY : 0L);
}

static int64_t linux_statfs_put(uint64_t buf_ptr, const vfs_driver_t *driver, const char *path,
                                int have_space, uint64_t total_bytes, uint64_t free_bytes)
{
    if (buf_ptr == 0u ||
        !process_user_buffer_is_valid((void *)(uintptr_t)buf_ptr,
                                      sizeof(linux_statfs64_t))) {
        return LINUX_EFAULT;
    }
    linux_statfs64_t out;
    linux_statfs_fill(&out, driver, path, have_space, total_bytes, free_bytes);
    if (copy_to_user_trusted((void *)(uintptr_t)buf_ptr, &out, sizeof(out)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

static int64_t linux_statfs(uint64_t path_ptr, uint64_t buf_ptr)
{
    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path),
                                    (const char *)(uintptr_t)path_ptr);
    if (rc >= 0) rc = linux_resolve_path(path, sizeof(path));
    if (rc >= 0) rc = linux_follow_to_node(path, sizeof(path));
    if (rc < 0) return rc;
    uint64_t total = 0, available = 0;
    int have = vfs_get_space(path, &total, &available);
    if (!have && !linux_path_exists(path)) return LINUX_ENOENT;
    return linux_statfs_put(buf_ptr, vfs_driver_of_path(path), path, have, total, available);
}

static int64_t linux_fstatfs(uint64_t fd, uint64_t buf_ptr)
{
    uint64_t total = 0, available = 0;
    int have = 0;
    char path[256];
    vfs_file_t file;
    const vfs_driver_t *driver = NULL;
    if (syscall_file_get_dir_path((int32_t)fd, path, sizeof(path)) == 0) {
        driver = vfs_driver_of_path(path);
        have = vfs_get_space(path, &total, &available);
    } else if (syscall_file_get_file_info((int32_t)fd, &file, NULL) >= 0) {
        driver = file.fs_driver;
        have = vfs_file_get_space(&file, &total, &available);
    }
    const bool named = syscall_file_get_link((int32_t)fd, path, sizeof(path)) && path[0] == '/';
    return linux_statfs_put(buf_ptr, driver, named ? path : NULL, have, total, available);
}

static int linux_sched_pid_is_self(uint64_t pid)
{
    if (pid == 0u) {
        return 1;
    }
    int32_t target = (int32_t)pid;
    if (target < 0) {
        return 0;
    }
    if (target == process_get_current_tid() ||
        target == process_get_current_pid()) {
        return 1;
    }

    int32_t owner = process_memory_owner_pid_of(target);
    return (owner >= 0 && owner == process_get_current_pid());
}

static int32_t linux_sched_target(uint64_t pid)
{
    return (int32_t)pid == 0 ? process_get_current_tid()
                             : process_pid_from_current_view((int32_t)pid);
}

static int64_t linux_sched_getaffinity(uint64_t pid, uint64_t cpusetsize,
                                       uint64_t mask_ptr)
{
    uint64_t mask = 0u;
    if (cpusetsize < sizeof(mask) || (cpusetsize % sizeof(mask)) != 0u) {
        return LINUX_EINVAL;
    }
    if (process_get_affinity(linux_sched_target(pid), &mask) < 0) {
        return LINUX_ESRCH;
    }
    if (copy_to_user((void *)(uintptr_t)mask_ptr, &mask, sizeof(mask)) != 0u) {
        return LINUX_EFAULT;
    }
    return (int64_t)sizeof(mask);
}

static int64_t linux_sched_setaffinity(uint64_t pid, uint64_t cpusetsize,
                                       uint64_t mask_ptr)
{
    uint64_t mask = 0u;
    const uint64_t size = cpusetsize < sizeof(mask) ? cpusetsize : sizeof(mask);
    if (copy_from_user(&mask, (const void *)(uintptr_t)mask_ptr, size) != 0u) {
        return LINUX_EFAULT;
    }
    return process_set_affinity(linux_sched_target(pid), mask);
}

static int64_t linux_priority_target(uint64_t which, uint64_t *who)
{
    if (which > (uint64_t)PROCESS_NICE_OF_USER) {
        return LINUX_EINVAL;
    }
    const int32_t id = (int32_t)*who;
    if (which == (uint64_t)PROCESS_NICE_OF_THREAD) {
        *who = (uint64_t)(uint32_t)linux_sched_target((uint64_t)(uint32_t)id);
    } else if (which == (uint64_t)PROCESS_NICE_OF_GROUP) {
        *who = (uint64_t)(uint32_t)(id == 0 ? process_get_pgid(0)
                                            : process_pid_from_current_view(id));
    } else if (id == 0) {
        *who = process_access_uid(process_get_current_pid());
    }
    return 0;
}

static int64_t linux_mlock(uint64_t addr, uint64_t length, bool lock, bool fault_in)
{
    const uint64_t start = addr & ~((uint64_t)PAGE_SIZE - 1u);
    const uint64_t end = (addr + length + PAGE_SIZE - 1u) & ~((uint64_t)PAGE_SIZE - 1u);
    if (addr + length < addr || end < start) {
        return LINUX_EINVAL;
    }
    const int32_t self = process_get_current_pid();
    if (start >= USER_MMAP_BASE && end > start && !vma_covers(self, start, end - start)) {
        return LINUX_ENOMEM;
    }
    (void)vma_mark(self, start, end - start, lock ? VMA_LOCKED : 0u, VMA_LOCKED);
    if (!fault_in) {
        return 0;
    }
    for (uint64_t page = start; page < end; page += PAGE_SIZE) {
        uint8_t touched;
        if (copy_from_user(&touched, (const void *)(uintptr_t)page, 1u) != 0u) {
            return LINUX_ENOMEM;
        }
    }
    return 0;
}

static int64_t linux_setgroups(uint64_t count, uint64_t list_ptr)
{
    uint32_t groups[PROCESS_GROUPS_MAX];
    if (count > PROCESS_GROUPS_MAX) {
        return LINUX_EINVAL;
    }
    if (count != 0u && copy_from_user(groups, (const void *)(uintptr_t)list_ptr,
                                      count * sizeof(groups[0])) != 0u) {
        return LINUX_EFAULT;
    }
    return process_set_groups(groups, (uint32_t)count);
}

static int64_t linux_getgroups(uint64_t capacity, uint64_t list_ptr)
{
    uint32_t groups[PROCESS_GROUPS_MAX];
    const uint32_t count = process_get_groups(process_get_current_pid(), groups,
                                              PROCESS_GROUPS_MAX);
    if ((int32_t)capacity == 0) {
        return (int64_t)count;
    }
    if ((int32_t)capacity < (int32_t)count) {
        return LINUX_EINVAL;
    }
    if (count != 0u && copy_to_user((void *)(uintptr_t)list_ptr, groups,
                                    count * sizeof(groups[0])) != 0u) {
        return LINUX_EFAULT;
    }
    return (int64_t)count;
}

#define LINUX_MADV_DONTNEED 4u
#define LINUX_MADV_REMOVE    9u
#define LINUX_MADV_FREE      8u

static int64_t linux_madvise(uint64_t addr, uint64_t length, uint64_t advice)
{

    if (advice != LINUX_MADV_DONTNEED && advice != LINUX_MADV_FREE &&
        advice != LINUX_MADV_REMOVE) {
        (void)addr; (void)length;
        return 0;
    }
    if (length == 0u) {
        return 0;
    }
    if ((addr & (PAGE_SIZE - 1u)) != 0u) {
        return LINUX_EINVAL;
    }

    uint64_t cr3 = process_get_current_cr3();
    int32_t self = process_get_current_pid();
    if (cr3 == 0u || self < 0) {
        return 0;
    }
    uint64_t end = addr + ((length + PAGE_SIZE - 1u) & ~(uint64_t)(PAGE_SIZE - 1u));
    if (end <= addr) {
        return LINUX_EINVAL;
    }

    if (addr < USER_MMAP_BASE || end > USER_MMAP_FIXED_LIMIT) {
        return 0;
    }

    uint64_t run_start = 0u;
    uint64_t run_end = 0u;
    for (uint64_t page = addr; page <= end; page += PAGE_SIZE) {
        int eligible = 0;
        if (page < end && paging_page_is_held(cr3, page)) {

            eligible = !filemap_addr_is_file_backed(self, page) &&
                       !shared_memory_addr_is_mapped(page);
        }

        if (eligible) {
            if (run_end == 0u) {
                run_start = page;
            }
            run_end = page + PAGE_SIZE;
            continue;
        }
        if (run_end != 0u) {
            (void)paging_unmap_range(cr3, run_start, run_end - run_start);
            run_end = 0u;
        }
    }
    return 0;
}

static int64_t linux_mincore(uint64_t addr, uint64_t length, uint64_t vec_ptr)
{
    if ((addr & (PAGE_SIZE - 1u)) != 0u) {
        return LINUX_EINVAL;
    }
    if (length == 0u) {
        return 0;
    }
    if (addr + length < addr ||
        (addr >= USER_MMAP_BASE && !vma_covers(process_get_current_pid(), addr, length))) {
        return LINUX_ENOMEM;
    }
    const uint64_t space = process_get_current_cr3();
    uint64_t page_count = (length + PAGE_SIZE - 1u) / PAGE_SIZE;
    if (!process_user_buffer_is_valid((void *)(uintptr_t)vec_ptr, page_count)) {
        return LINUX_EFAULT;
    }
    uint8_t chunk[256];
    uint64_t written = 0;
    while (written < page_count) {
        uint64_t want = page_count - written;
        if (want > sizeof(chunk)) want = sizeof(chunk);
        for (uint64_t i = 0u; i < want; ++i) {
            chunk[i] = paging_page_is_held(space, addr + (written + i) * PAGE_SIZE) ? 1u : 0u;
        }
        if (copy_to_user_trusted((uint8_t *)(uintptr_t)vec_ptr + written,
                                 chunk, want) != 0u) {
            return LINUX_EFAULT;
        }
        written += want;
    }
    return 0;
}

static int64_t linux_load_position(uint64_t pointer, int32_t fd, int64_t *position)
{
    if (pointer == 0u) {
        *position = syscall_file_seek(fd, 0, 1);
        return *position < 0 ? *position : 0;
    }
    if (copy_from_user(position, (const void *)(uintptr_t)pointer, sizeof(*position)) != 0u) {
        return LINUX_EFAULT;
    }
    return *position < 0 ? LINUX_EINVAL : 0;
}

static int64_t linux_store_position(uint64_t pointer, int32_t fd, int64_t position)
{
    if (pointer == 0u) {
        const int64_t rc = syscall_file_seek(fd, position, 0);
        return rc < 0 ? rc : 0;
    }
    return copy_to_user((void *)(uintptr_t)pointer, &position, sizeof(position)) != 0u
               ? LINUX_EFAULT : 0;
}

static int64_t linux_write_kernel_bytes(int32_t fd, const uint8_t *data, uint64_t size)
{
    if (unix_socket_fd_in_range(fd)) {
        return unix_socket_send(fd, data, size);
    }
    if (syscall_socket_fd_in_range(fd)) {
        socket_message_t message;
        memset(&message, 0, sizeof(message));
        return syscall_socket_send_message(fd, data, (uint32_t)size, &message, 0u);
    }
    return syscall_file_write(fd, data, size);
}

#define LINUX_COPY_CHUNK 65536u

static bool linux_fd_is_plain_file(int32_t fd)
{
    vfs_file_t file;
    uint64_t number = 0u;
    const descriptor_kind_t kind = syscall_file_kind(fd, &number);
    return (kind == DESCRIPTOR_MEMORY || kind == DESCRIPTOR_OTHER) &&
           syscall_file_get_file_info(fd, &file, NULL) == 0 &&
           !syscall_file_named_pipe(fd, NULL);
}

static int64_t linux_sendfile(const linux_socket_wait_t *wait, uint64_t out_fd, uint64_t in_fd,
                              uint64_t offset_ptr, uint64_t count)
{
    const int32_t from = (int32_t)in_fd;
    const int32_t to = (int32_t)out_fd;
    int64_t position = 0;
    if (!linux_fd_is_plain_file(from)) {
        return LINUX_EINVAL;
    }
    int64_t result = linux_load_position(offset_ptr, from, &position);
    if (result < 0) {
        return result;
    }
    uint8_t *chunk = (uint8_t *)malloc(LINUX_COPY_CHUNK);
    if (chunk == NULL) {
        return LINUX_ENOMEM;
    }
    uint64_t total = 0u;
    while (total < count && total < LINUX_MAX_RW_COUNT) {
        const uint64_t want = count - total < LINUX_COPY_CHUNK ? count - total : LINUX_COPY_CHUNK;
        const int64_t got = syscall_file_pread(from, chunk, want, (uint64_t)position);
        if (got <= 0) {
            result = got;
            break;
        }
        result = linux_write_kernel_bytes(to, chunk, (uint64_t)got);
        if (result <= 0) {
            break;
        }
        total += (uint64_t)result;
        position += result;
        if (result < got) {
            break;
        }
    }
    free(chunk);
    if (total != 0u) {
        const int64_t stored = linux_store_position(offset_ptr, from, position);
        return stored < 0 ? stored : (int64_t)total;
    }
    if (result == LINUX_EAGAIN && syscall_socket_fd_in_range(to) &&
        !syscall_socket_is_nonblocking(to) && linux_socket_wait(wait, to, 1)) {
        return 0;
    }
    return linux_broken_pipe(result, 0u);
}

static bool linux_ranges_overlap(int64_t from, int64_t to, uint64_t count)
{
    const uint64_t distance = (uint64_t)(from < to ? to - from : from - to);
    return distance < count;
}

static int64_t linux_copy_file_range(uint64_t in_fd, uint64_t in_ptr, uint64_t out_fd,
                                     uint64_t out_ptr, uint64_t count, uint64_t flags)
{
    const int32_t from = (int32_t)in_fd;
    const int32_t to = (int32_t)out_fd;
    if (syscall_file_is_dir(from) > 0 || syscall_file_is_dir(to) > 0) {
        return LINUX_EISDIR;
    }
    if (flags != 0u || !linux_fd_is_plain_file(from) || !linux_fd_is_plain_file(to)) {
        return LINUX_EINVAL;
    }
    const int32_t from_flags = syscall_file_get_status_flags(from);
    const int32_t to_flags = syscall_file_get_status_flags(to);
    if (from_flags < 0 || to_flags < 0 || ((uint32_t)from_flags & 3u) == LINUX_O_WRONLY ||
        ((uint32_t)to_flags & 3u) == 0u || ((uint32_t)to_flags & LINUX_O_APPEND) != 0u) {
        return LINUX_EBADF;
    }
    int64_t read_at = 0;
    int64_t write_at = 0;
    int64_t result = linux_load_position(in_ptr, from, &read_at);
    if (result == 0) result = linux_load_position(out_ptr, to, &write_at);
    if (result < 0) {
        return result;
    }
    file_lock_target_t source;
    file_lock_target_t target;
    if (syscall_file_lock_target(from, &source) > 0 && syscall_file_lock_target(to, &target) > 0 &&
        source.mount == target.mount && source.id == target.id &&
        linux_ranges_overlap(read_at, write_at, count)) {
        return LINUX_EINVAL;
    }
    uint8_t *chunk = (uint8_t *)malloc(LINUX_COPY_CHUNK);
    if (chunk == NULL) {
        return LINUX_ENOMEM;
    }
    uint64_t total = 0u;
    while (total < count && total < LINUX_MAX_IO_BYTES) {
        const uint64_t want = count - total < LINUX_COPY_CHUNK ? count - total : LINUX_COPY_CHUNK;
        result = syscall_file_pread(from, chunk, want, (uint64_t)read_at);
        if (result <= 0) {
            break;
        }
        result = syscall_file_pwrite(to, chunk, (uint64_t)result, (uint64_t)write_at);
        if (result <= 0) {
            break;
        }
        total += (uint64_t)result;
        read_at += result;
        write_at += result;
    }
    free(chunk);
    if (total == 0u) {
        return result;
    }
    result = linux_store_position(in_ptr, from, read_at);
    if (result == 0) result = linux_store_position(out_ptr, to, write_at);
    return result < 0 ? result : (int64_t)total;
}

static int64_t linux_make_node(uint64_t dirfd, uint64_t path_ptr, uint32_t mode)
{
    char path[256];
    const uint32_t type = mode & VFS_TYPE_MASK;
    int64_t rc = linux_copy_cstring(path, sizeof(path), (const char *)(uintptr_t)path_ptr);
    if (rc >= 0) rc = linux_resolve_at(dirfd, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    if (type == LINUX_S_IFCHR || type == LINUX_S_IFBLK || type == LINUX_S_IFDIR) {
        return LINUX_EPERM;
    }
    if (type != 0u && type != LINUX_S_IFREG && type != VFS_TYPE_PIPE && type != VFS_TYPE_SOCKET) {
        return LINUX_EINVAL;
    }
    rc = linux_parent_error(path);
    if (rc != 0) {
        return rc;
    }
    if (type == 0u || type == LINUX_S_IFREG) {
        rc = syscall_file_creat_excl(path, LINUX_O_WRONLY);
        if (rc >= 0) rc = syscall_file_close((int32_t)rc);
        if (rc == 0) linux_apply_create_mode(path, mode);
        return rc;
    }
    const uint32_t umask = process_get_umask(process_get_current_pid());
    return syscall_file_make_special(path, type | (mode & 07777u & ~umask));
}

static int64_t linux_truncate(uint64_t path_ptr, int64_t length)
{
    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path), (const char *)(uintptr_t)path_ptr);
    if (rc >= 0) rc = linux_resolve_path(path, sizeof(path));
    if (rc >= 0) rc = linux_follow_to_node(path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    if (length < 0 || vfs_special_type(path, NULL) != 0u) {
        return LINUX_EINVAL;
    }
    const int32_t fd = syscall_file_open_quietly(path, LINUX_O_WRONLY);
    if (fd < 0) {
        return fd == (int32_t)LINUX_ENOENT && linux_path_exists(path) ? LINUX_EISDIR : fd;
    }
    rc = syscall_ftruncate(fd, length);
    (void)syscall_file_close(fd);
    if (rc == 0) {
        fsnotify_emit(path, FSNOTIFY_MODIFY, false);
        fsnotify_wake_readers();
    }
    return rc;
}

#define LINUX_CAP_SYS_TIME 25u
#define LINUX_EPOLL_CTL_ADD 1

static bool linux_policy_is_known(uint64_t policy)
{
    return policy <= 3u || (policy >= 5u && policy <= 7u);
}

#define LINUX_F_SETPIPE_SZ 1031u
#define LINUX_F_GETPIPE_SZ 1032u

#define LINUX_CAP_SYS_BOOT 22u
#define LINUX_REBOOT_MAGIC 0xFEE1DEADu
#define LINUX_REBOOT_RESTART 0x01234567u
#define LINUX_REBOOT_RESTART2 0xA1B2C3D4u
#define LINUX_REBOOT_HALT 0xCDEF0123u
#define LINUX_REBOOT_POWER_OFF 0x4321FEDCu
#define LINUX_REBOOT_KEYS_ON 0x89ABCDEFu
#define LINUX_REBOOT_KEYS_OFF 0u

static int64_t linux_reboot(uint32_t magic, uint32_t second, uint32_t command)
{
    static const uint32_t seconds[] = { 672274793u, 85072278u, 369367448u, 537993216u };
    if (!process_has_capability(LINUX_CAP_SYS_BOOT)) {
        return LINUX_EPERM;
    }
    bool known = false;
    for (uint32_t i = 0u; i < sizeof(seconds) / sizeof(seconds[0]); ++i) {
        known = known || second == seconds[i];
    }
    if (magic != LINUX_REBOOT_MAGIC || !known) {
        return LINUX_EINVAL;
    }
    switch (command) {
    case LINUX_REBOOT_KEYS_ON:
    case LINUX_REBOOT_KEYS_OFF:
        return 0;
    case LINUX_REBOOT_RESTART:
    case LINUX_REBOOT_RESTART2:
        power_leave(true, false);
        return 0;
    case LINUX_REBOOT_HALT:
    case LINUX_REBOOT_POWER_OFF:
        power_leave(false, false);
        return 0;
    default:
        return LINUX_EINVAL;
    }
}

static int64_t linux_set_time_of_day(uint64_t time_ptr)
{
    int64_t value[2];
    if (time_ptr == 0u) {
        return 0;
    }
    if (copy_from_user(value, (const void *)(uintptr_t)time_ptr, sizeof(value)) != 0u) {
        return LINUX_EFAULT;
    }
    if (value[0] < 0 || value[0] > INT64_MAX / 1000000000LL - 1 || value[1] < 0 ||
        value[1] >= 1000000LL) {
        return LINUX_EINVAL;
    }
    if (!process_has_capability(LINUX_CAP_SYS_TIME)) {
        return LINUX_EPERM;
    }
    clock_realtime_set_ns(value[0] * 1000000000LL + value[1] * 1000LL);
    return 0;
}

typedef struct {
    int64_t sec;
    int64_t usec;
} linux_timeval_t;

#define LINUX_EINTR (-4LL)


static int64_t linux_pread64(uint64_t fd, uint64_t buf, uint64_t count,
                             uint64_t offset)
{
    if ((int64_t)offset < 0) {
        return LINUX_EINVAL;
    }
    if (count == 0u) {
        return 0;
    }
    if (count > LINUX_MAX_RW_COUNT) {
        count = LINUX_MAX_RW_COUNT;
    }
    linux_make_room_for_read(buf, count);
    if (!process_user_buffer_is_valid((void *)(uintptr_t)buf, count)) {
        return LINUX_EFAULT;
    }

    uint8_t chunk[4096];
    uint64_t cap = sizeof(chunk);
    uint8_t *bounce = count > sizeof(chunk) ? syscall_io_bounce_get(&cap) : NULL;
    uint8_t *data = bounce != NULL ? bounce : chunk;
    uint64_t total = 0;
    int64_t error = 0;
    while (total < count) {
        const uint64_t want = count - total < cap ? count - total : cap;
        const int64_t rc = syscall_file_pread((int32_t)fd, data, want, offset + total);
        if (rc < 0) {
            error = rc == (int64_t)OS_STATUS_NOT_SUPPORTED ? LINUX_ESPIPE : rc;
            break;
        }
        if (copy_to_user_trusted((uint8_t *)(uintptr_t)buf + total, data,
                                 (uint64_t)rc) != 0u) {
            error = LINUX_EFAULT;
            break;
        }
        total += (uint64_t)rc;
        if ((uint64_t)rc < want) {
            break;
        }
    }
    syscall_io_bounce_put(bounce);
    return total != 0u ? (int64_t)total : error;
}

static int64_t linux_pwrite64(uint64_t fd, uint64_t buf, uint64_t count,
                              uint64_t offset)
{
    if ((int64_t)offset < 0) {
        return LINUX_EINVAL;
    }
    if (count == 0u) {
        return 0;
    }
    if (count > LINUX_MAX_RW_COUNT) {
        count = LINUX_MAX_RW_COUNT;
    }
    if (!process_user_buffer_is_valid((const void *)(uintptr_t)buf, count)) {
        return LINUX_EFAULT;
    }
    uint8_t chunk[4096];
    uint64_t cap = sizeof(chunk);
    uint8_t *bounce = count > sizeof(chunk) ? syscall_io_bounce_get(&cap) : NULL;
    uint8_t *data = chunk;
    if (bounce != NULL) {
        data = bounce;
    } else {
        cap = sizeof(chunk);
    }
    uint64_t total = 0;
    int64_t error = 0;
    while (total < count) {
        uint64_t want = count - total;
        if (want > cap) want = cap;
        if (copy_from_user_trusted(data,
                                   (const uint8_t *)(uintptr_t)buf + total,
                                   want) != 0u) {
            error = LINUX_EFAULT;
            break;
        }
        int64_t put = syscall_file_pwrite((int32_t)fd, data, want,
                                          offset + total);
        if (put < 0) {
            error = (put == (int64_t)OS_STATUS_NOT_SUPPORTED) ? LINUX_ESPIPE
                                                              : put;
            break;
        }
        total += (uint64_t)put;
        if ((uint64_t)put < want) break;
    }
    syscall_io_bounce_put(bounce);
    return total != 0u ? (int64_t)total : error;
}

static int64_t linux_pipe2(uint64_t fds_ptr, uint64_t flags)
{
    if (!process_user_buffer_is_valid((void *)(uintptr_t)fds_ptr,
                                      sizeof(int32_t) * 2u)) {
        return LINUX_EFAULT;
    }
    int32_t fds[2];
    int32_t rc = syscall_file_pipe(fds);
    if (rc < 0) {
        return rc;
    }
    if ((flags & LINUX_O_CLOEXEC) != 0u) {
        (void)syscall_file_set_descriptor_flags(fds[0], LINUX_FD_CLOEXEC);
        (void)syscall_file_set_descriptor_flags(fds[1], LINUX_FD_CLOEXEC);
    }
    if ((flags & LINUX_O_NONBLOCK) != 0u) {
        int32_t f0 = syscall_file_get_status_flags(fds[0]);
        int32_t f1 = syscall_file_get_status_flags(fds[1]);
        if (f0 >= 0) (void)syscall_file_set_status_flags(fds[0], (uint32_t)f0 | 0x0800u);
        if (f1 >= 0) (void)syscall_file_set_status_flags(fds[1], (uint32_t)f1 | 0x0800u);
    }
    if (copy_to_user_trusted((void *)(uintptr_t)fds_ptr, fds, sizeof(fds)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

static int64_t linux_dup3(uint64_t oldfd, uint64_t newfd, uint64_t flags)
{
    if (oldfd == newfd) {
        return LINUX_EINVAL;
    }
    int64_t rc = (int64_t)syscall_file_dup2((int32_t)oldfd, (int32_t)newfd);
    if (rc < 0) {
        return rc;
    }
    if ((flags & LINUX_O_CLOEXEC) != 0u) {
        (void)syscall_file_set_descriptor_flags((int32_t)newfd, LINUX_FD_CLOEXEC);
    }
    return rc;
}

static int64_t linux_faccessat(uint64_t dirfd, uint64_t path_ptr, uint64_t mode,
                               uint64_t flags)
{
    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path),
                                    (const char *)(uintptr_t)path_ptr);
    if (rc < 0) return rc;
    rc = linux_resolve_at(dirfd, path, sizeof(path));
    if (rc == 0 && (flags & LINUX_AT_SYMLINK_NOFOLLOW) == 0u) {
        rc = linux_follow_to_node(path, sizeof(path));
    }
    if (rc < 0) return rc;
    return syscall_access(path, (int32_t)mode);
}

static int64_t linux_getsockname_common(uint64_t fd, uint64_t addr_ptr,
                                        uint64_t addr_len_ptr, int want_peer)
{
    if (addr_ptr == 0u || addr_len_ptr == 0u) {
        return LINUX_EFAULT;
    }
    int32_t caller_len = 0;
    if (copy_from_user(&caller_len, (const void *)(uintptr_t)addr_len_ptr,
                       sizeof(caller_len)) != 0u) {
        return LINUX_EFAULT;
    }
    if (caller_len < 0) {
        return LINUX_EINVAL;
    }

    uint32_t nl_portid = 0, nl_groups = 0;
    if (unix_socket_netlink_get((int32_t)fd, &nl_portid, &nl_groups) == 0) {

        uint32_t nl[3] = { LINUX_AF_NETLINK, want_peer ? 0u : nl_portid,
                           want_peer ? 0u : nl_groups };
        int32_t out_len = (int32_t)sizeof(nl);
        uint32_t copy = (uint32_t)((caller_len < out_len) ? caller_len : out_len);
        if (copy != 0u &&
            copy_to_user((void *)(uintptr_t)addr_ptr, nl, copy) != 0u) {
            return LINUX_EFAULT;
        }
        return copy_to_user((void *)(uintptr_t)addr_len_ptr, &out_len,
                            sizeof(out_len)) == 0u ? 0 : LINUX_EFAULT;
    }

    if (unix_socket_fd_in_range((int32_t)fd)) {
        linux_sockaddr_un_t un;
        char name[UNIX_SOCK_PATH_MAX];
        unix_socket_state_t state;
        if (unix_socket_get_state((int32_t)fd, &state) != 0) {
            return LINUX_EBADF;
        }
        if (want_peer && !state.connected) {
            return LINUX_ENOTCONN;
        }
        if (!unix_socket_name((int32_t)fd, want_peer, name, sizeof(name))) {
            name[0] = '\0';
        }
        const int32_t out_len = (int32_t)linux_make_sockaddr_un(name, &un);
        uint32_t copy = (uint32_t)((caller_len < out_len) ? caller_len : out_len);
        if (copy != 0u &&
            copy_to_user((void *)(uintptr_t)addr_ptr, &un, copy) != 0u) {
            return LINUX_EFAULT;
        }
        if (copy_to_user((void *)(uintptr_t)addr_len_ptr, &out_len,
                         sizeof(out_len)) != 0u) {
            return LINUX_EFAULT;
        }
        return 0;
    }

    syscall_socket_info_t info;
    if (syscall_socket_get_info((int32_t)fd, &info) != 0) {
        return LINUX_EBADF;
    }
    if (linux_is_packet_socket(fd)) {
        linux_sockaddr_ll_t own;
        raw_link_t link = { .type = info.local_port, .interface = info.local_ip };
        (void)ethernet_get_mac(link.interface, link.address);
        const int32_t whole = (int32_t)linux_make_sockaddr_link(&link, &own);
        const uint32_t part = (uint32_t)(caller_len < whole ? caller_len : whole);
        if (want_peer) {
            return LINUX_ENOTSUP;
        }
        return copy_to_user((void *)(uintptr_t)addr_ptr, &own, part) == 0u &&
                       copy_to_user((void *)(uintptr_t)addr_len_ptr, &whole, sizeof(whole)) == 0u
                   ? 0 : LINUX_EFAULT;
    }
    const bool unreachable = syscall_socket_get_type((int32_t)fd) == (int32_t)LINUX_SOCK_STREAM &&
                             (info.state == TCP_STATE_CLOSED || info.state == TCP_STATE_SYN_SENT);
    if (want_peer && (info.remote_port == 0u || unreachable)) {
        return LINUX_ENOTCONN;
    }
    linux_sockaddr_inet_t addr;
    int32_t out_len = (int32_t)linux_make_sockaddr_inet(
        (int32_t)fd, want_peer ? info.remote_ip : info.local_ip,
        want_peer ? info.remote_port : info.local_port, &addr);
    uint32_t copy = (uint32_t)((caller_len < out_len) ? caller_len : out_len);
    if (copy != 0u &&
        copy_to_user((void *)(uintptr_t)addr_ptr, &addr, copy) != 0u) {
        return LINUX_EFAULT;
    }
    if (copy_to_user((void *)(uintptr_t)addr_len_ptr, &out_len,
                     sizeof(out_len)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

#define LINUX_COMPAT_SLEEP_SLICE_MS 50

static int64_t linux_clock_nanosleep(uint64_t clockid, uint64_t flags,
                                     uint64_t request_ptr, uint64_t remain_ptr,
                                     int *should_switch_out, int *restart_out)
{
    struct {
        int64_t sec;
        int64_t nsec;
    } req;
    if ((flags & ~1ull) != 0u || clockid > 11u || clockid == 3u) {
        return LINUX_EINVAL;
    }
    if (copy_from_user(&req, (const void *)(uintptr_t)request_ptr,
                       sizeof(req)) != 0u) {
        return LINUX_EFAULT;
    }
    if (req.sec < 0 || req.nsec < 0 || req.nsec >= 1000000000LL) {
        return LINUX_EINVAL;
    }
    if (req.sec > (int64_t)(UINT32_MAX)) {
        req.sec = (int64_t)(UINT32_MAX);
    }
    const uint64_t asked_ns = (uint64_t)req.sec * 1000000000ull + (uint64_t)req.nsec;
    const int absolute = (flags & 1u) != 0u;
    const uint64_t now = timer_monotonic_ns();
    uint64_t left_ns;
    if (absolute) {
        const int realtime = clockid == 0u || clockid == 8u || clockid == 11u;
        const uint64_t clock = realtime ? (uint64_t)clock_realtime_ns() : now;
        left_ns = asked_ns > clock ? asked_ns - clock : 0u;
    } else {
        const int64_t asked_ms = (int64_t)((asked_ns + 999999u) / 1000000u);
        left_ns = asked_ms == 0
            ? 0u
            : (uint64_t)lx_wait_remaining_ms(0x5133u, request_ptr, asked_ns, asked_ms) *
                  1000000ull;
        if (left_ns == 0u) {
            lx_wait_done();
        }
    }

    const int32_t tid = process_get_current_tid();
    const int tracked = tid >= 0 && tid < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT;
    if (tracked) {
        g_lx_sleep_until_ns[tid] = 0u;
        g_lx_sleep_remain_ptr[tid] = 0u;
    }
    if (left_ns == 0u) {
        return 0;
    }

    uint64_t sleep_ms = (left_ns + 999999u) / 1000000u;
    if (!absolute && remain_ptr != 0u) {
        if (PROCESS_ABI_IS_COMPAT32(process_get_current_abi_mode())) {
            const int64_t left[2] = { (int64_t)(left_ns / 1000000000ull),
                                      (int64_t)(left_ns % 1000000000ull) };
            (void)copy_to_user((void *)(uintptr_t)remain_ptr, left, sizeof(left));
            if (sleep_ms > LINUX_COMPAT_SLEEP_SLICE_MS) {
                sleep_ms = LINUX_COMPAT_SLEEP_SLICE_MS;
            }
        } else if (tracked) {
            g_lx_sleep_until_ns[tid] = now + left_ns;
            g_lx_sleep_remain_ptr[tid] = remain_ptr;
        }
    }
    if (process_sleep_current_ms(sleep_ms) == 0) {
        *should_switch_out = 1;
    }
    *restart_out = 1;
    return 0;
}

#define LINUX_SIGNAL_WAIT_MS 1000u

static int64_t linux_siginfo_to_user(uint64_t ptr, int32_t signum,
                                     const process_siginfo_t *info)
{
    uint8_t raw[128];
    memset(raw, 0, sizeof(raw));
    memcpy(raw, &signum, sizeof(signum));
    memcpy(raw + 8, &info->code, sizeof(info->code));
    memcpy(raw + 16, &info->pid, sizeof(info->pid));
    memcpy(raw + 20, &info->uid, sizeof(info->uid));
    memcpy(raw + 24, &info->value, sizeof(info->value));
    return copy_to_user((void *)(uintptr_t)ptr, raw, sizeof(raw)) != 0u
               ? LINUX_EFAULT : 0;
}

static int64_t linux_sigtimedwait(uint64_t generation, uint64_t set_ptr,
                                  uint64_t info_ptr, uint64_t timeout_ptr,
                                  uint64_t set_size, int *should_switch_out,
                                  int *restart_out)
{
    if (set_size != sizeof(uint64_t)) {
        return LINUX_EINVAL;
    }
    uint64_t set = 0u;
    int64_t timeout[2] = { 0, 0 };
    if (copy_from_user(&set, (const void *)(uintptr_t)set_ptr, sizeof(set)) != 0u ||
        (timeout_ptr != 0u &&
         copy_from_user(timeout, (const void *)(uintptr_t)timeout_ptr,
                        sizeof(timeout)) != 0u)) {
        return LINUX_EFAULT;
    }
    if (timeout[0] < 0 || timeout[1] < 0 || timeout[1] >= 1000000000LL) {
        return LINUX_EINVAL;
    }
    process_siginfo_t info;
    const int signum = process_signal_take(set, &info);
    if (signum != 0) {
        lx_wait_done();
        if (info_ptr != 0u && linux_siginfo_to_user(info_ptr, signum, &info) < 0) {
            return LINUX_EFAULT;
        }
        return signum;
    }
    uint32_t wait_ms = LINUX_SIGNAL_WAIT_MS;
    if (timeout_ptr != 0u) {
        const int64_t whole = timeout[0] > (int64_t)INT32_MAX ? (int64_t)INT32_MAX
                                                             : timeout[0];
        const int64_t asked = whole * 1000 + (timeout[1] + 999999) / 1000000;
        const int64_t left = asked == 0 ? 0
            : lx_wait_remaining_ms(0x5164u, set_ptr, (uint64_t)asked, asked);
        if (left == 0) {
            lx_wait_done();
            return LINUX_EAGAIN;
        }
        if (left < (int64_t)wait_ms) {
            wait_ms = (uint32_t)left;
        }
    }
    if (poll_wait_park(generation, wait_ms) != 0) {
        *should_switch_out = 1;
    }
    *restart_out = 1;
    return 0;
}

#define LINUX_WUNTRACED  0x00000002u
#define LINUX_WEXITED    0x00000004u
#define LINUX_WCONTINUED 0x00000008u
#define LINUX_WNOWAIT    0x01000000u
#define LINUX_W_CLONE_BITS 0xE0000000u

static int64_t linux_rusage_to_user(uint64_t ptr, uint64_t runtime_ns)
{
    if (ptr == 0u) {
        return 0;
    }
    int64_t usage[18];
    memset(usage, 0, sizeof(usage));
    usage[0] = (int64_t)(runtime_ns / 1000000000ull);
    usage[1] = (int64_t)((runtime_ns % 1000000000ull) / 1000ull);
    return copy_to_user((void *)(uintptr_t)ptr, usage, sizeof(usage)) != 0u
               ? LINUX_EFAULT : 0;
}

static void linux_wait_again(bool settling, uint64_t generation, int *should_switch_out,
                             int *restart_out)
{
    if (poll_wait_park(generation, settling ? 1u : LINUX_WAIT_POLL_SLICE_MS) != 0) {
        *should_switch_out = 1;
    }
    *restart_out = 1;
}

static int64_t linux_wait4(uint64_t pid_arg, uint64_t status_ptr,
                           uint64_t options, uint64_t rusage_ptr,
                           int *should_switch_out, int *restart_out)
{
    const uint32_t flags = (uint32_t)options & ~LINUX_W_CLONE_BITS;
    if ((flags & ~(LINUX_WNOHANG | LINUX_WUNTRACED | LINUX_WCONTINUED)) != 0u) {
        return LINUX_EINVAL;
    }
    if (status_ptr != 0u &&
        !process_user_buffer_is_valid((const void *)(uintptr_t)status_ptr,
                                      sizeof(int32_t))) {
        return LINUX_EFAULT;
    }
    const int32_t pid = (int32_t)pid_arg;
    int kind = PROCESS_WAIT_ANY;
    int32_t id = 0;
    if (pid > 0) {
        kind = PROCESS_WAIT_PID;
        id = pid;
    } else if (pid == 0) {
        kind = PROCESS_WAIT_GROUP;
        id = process_get_pgid(0);
    } else if (pid < -1) {
        kind = PROCESS_WAIT_GROUP;
        id = process_pid_from_current_view(-pid);
    }
    uint32_t what = PROCESS_WAIT_EXITED;
    if ((flags & LINUX_WUNTRACED) != 0u) what |= PROCESS_WAIT_STOPPED;
    if ((flags & LINUX_WCONTINUED) != 0u) what |= PROCESS_WAIT_CONTINUED;

    process_wait_result_t child;
    const uint64_t generation = poll_wait_generation();
    const int32_t found = process_wait_child(kind, id, what, &child);
    if (found < 0) {
        return LINUX_ECHILD;
    }
    if (found == 0) {
        if (child.settling || (flags & LINUX_WNOHANG) == 0u) {
            linux_wait_again(child.settling, generation, should_switch_out, restart_out);
        }
        return 0;
    }
    int32_t wstatus;
    switch (child.code) {
        case PROCESS_CLD_KILLED:    wstatus = child.status & 0x7F; break;
        case PROCESS_CLD_DUMPED:    wstatus = (child.status & 0x7F) | 0x80; break;
        case PROCESS_CLD_TRAPPED:   wstatus = (child.status << 8) | 0x7F; break;
        case PROCESS_CLD_STOPPED:   wstatus = ((child.status & 0xFF) << 8) | 0x7F; break;
        case PROCESS_CLD_CONTINUED: wstatus = 0xFFFF; break;
        default:                    wstatus = (child.status & 0xFF) << 8; break;
    }
    if (status_ptr != 0u &&
        copy_to_user((void *)(uintptr_t)status_ptr, &wstatus, sizeof(wstatus)) != 0u) {
        return LINUX_EFAULT;
    }
    if (linux_rusage_to_user(rusage_ptr, child.runtime_ns) < 0) {
        return LINUX_EFAULT;
    }
    return found;
}

static int64_t linux_waitid(uint64_t idtype, uint64_t id_arg, uint64_t infop_ptr,
                            uint64_t options, uint64_t rusage_ptr,
                            int *should_switch_out, int *restart_out)
{
    const uint32_t flags = (uint32_t)options & ~LINUX_W_CLONE_BITS;
    const uint32_t wanted = flags & (LINUX_WEXITED | LINUX_WUNTRACED | LINUX_WCONTINUED);
    if (wanted == 0u || (flags & ~(wanted | LINUX_WNOHANG | LINUX_WNOWAIT)) != 0u) {
        return LINUX_EINVAL;
    }
    int kind;
    bool never_waits = false;
    int32_t id = (int32_t)id_arg;
    switch (idtype) {
        case 0u:
            kind = PROCESS_WAIT_ANY;
            break;
        case 1u:
            kind = PROCESS_WAIT_PID;
            break;
        case 3u: {
            const int32_t handle = syscall_file_process_handle(id);
            if (handle == PROCESS_HANDLE_NONE) {
                return LINUX_EBADF;
            }
            kind = PROCESS_WAIT_PID;
            never_waits = ((uint32_t)syscall_file_get_status_flags(id) & LINUX_O_NONBLOCK) != 0u;
            id = process_handle_pid(handle);
            break;
        }
        case 2u:
            kind = PROCESS_WAIT_GROUP;
            id = id == 0 ? process_get_pgid(0) : process_pid_from_current_view(id);
            break;
        default:
            return LINUX_EINVAL;
    }
    uint32_t what = 0u;
    if ((wanted & LINUX_WEXITED) != 0u) what |= PROCESS_WAIT_EXITED;
    if ((wanted & LINUX_WUNTRACED) != 0u) what |= PROCESS_WAIT_STOPPED;
    if ((wanted & LINUX_WCONTINUED) != 0u) what |= PROCESS_WAIT_CONTINUED;
    if ((flags & LINUX_WNOWAIT) != 0u) what |= PROCESS_WAIT_KEEP;

    process_wait_result_t child;
    const uint64_t generation = poll_wait_generation();
    const int32_t found = process_wait_child(kind, id, what, &child);
    if (found < 0) {
        return LINUX_ECHILD;
    }
    if (found == 0) {
        if (child.settling || ((flags & LINUX_WNOHANG) == 0u && !never_waits)) {
            linux_wait_again(child.settling, generation, should_switch_out, restart_out);
            return 0;
        }
        if ((flags & LINUX_WNOHANG) == 0u) {
            return LINUX_EAGAIN;
        }
        const uint8_t none[128] = { 0 };
        return infop_ptr != 0u && copy_to_user((void *)(uintptr_t)infop_ptr, none,
                                               sizeof(none)) != 0u
                   ? LINUX_EFAULT : 0;
    }
    const process_siginfo_t info = {
        .code = child.code,
        .pid = process_pid_as_seen_by_current(child.pid),
        .uid = child.uid,
        .value = (uint64_t)(uint32_t)child.status,
    };
    if (infop_ptr != 0u && linux_siginfo_to_user(infop_ptr, 17, &info) < 0) {
        return LINUX_EFAULT;
    }
    return linux_rusage_to_user(rusage_ptr, child.runtime_ns);
}

#define LINUX_RUSAGE_SELF     0
#define LINUX_RUSAGE_CHILDREN (-1)
#define LINUX_RUSAGE_THREAD   1
#define LINUX_TICK_NS         10000000ull

static int64_t linux_getrusage(uint64_t who, uint64_t usage_ptr)
{
    uint64_t used_ns;
    switch ((int32_t)who) {
        case LINUX_RUSAGE_SELF:
            used_ns = process_group_cpu_ns(process_get_current_pid());
            break;
        case LINUX_RUSAGE_CHILDREN:
            used_ns = process_children_cpu_ns(process_get_current_pid());
            break;
        case LINUX_RUSAGE_THREAD:
            used_ns = process_thread_cpu_ns(process_get_current_tid());
            break;
        default:
            return LINUX_EINVAL;
    }
    return usage_ptr == 0u ? LINUX_EFAULT : linux_rusage_to_user(usage_ptr, used_ns);
}

static int64_t linux_times(uint64_t times_ptr)
{
    const int32_t pid = process_get_current_pid();
    const int64_t used[4] = {
        (int64_t)(process_group_cpu_ns(pid) / LINUX_TICK_NS), 0,
        (int64_t)(process_children_cpu_ns(pid) / LINUX_TICK_NS), 0,
    };
    if (times_ptr != 0u &&
        copy_to_user((void *)(uintptr_t)times_ptr, used, sizeof(used)) != 0u) {
        return LINUX_EFAULT;
    }
    return (int64_t)(timer_monotonic_ns() / LINUX_TICK_NS);
}

#define LINUX_MSGHDR_SIZE   56u
#define LINUX_MMSGHDR_SIZE  64u

static int64_t linux_unix_recvmsg(int32_t fd, uint64_t msg_ptr, uint64_t flags)
{
    char from[UNIX_SOCK_PATH_MAX];
    linux_msghdr_inet_t msg;
    const int64_t got = unix_socket_recvmsg(fd, msg_ptr, flags, from);
    if (got < 0 || unix_socket_is_netlink(fd)) {
        return got;
    }
    if (copy_from_user(&msg, (const void *)(uintptr_t)msg_ptr, sizeof(msg)) != 0u) {
        return LINUX_EFAULT;
    }
    linux_sockaddr_un_t un;
    const uint32_t whole = msg.msg_name != 0u && from[0] != '\0'
                               ? linux_make_sockaddr_un(from, &un) : 0u;
    const uint32_t part = whole < msg.msg_namelen ? whole : msg.msg_namelen;
    if (part != 0u && copy_to_user((void *)(uintptr_t)msg.msg_name, &un, part) != 0u) {
        return LINUX_EFAULT;
    }
    return copy_to_user((void *)(uintptr_t)(msg_ptr + offsetof(linux_msghdr_inet_t, msg_namelen)),
                        &whole, sizeof(whole)) == 0u ? got : LINUX_EFAULT;
}

static int64_t linux_sendmmsg(const linux_socket_wait_t *wait, uint64_t fd,
                              uint64_t msgvec, uint64_t vlen, uint64_t flags)
{
    const bool inet = syscall_socket_fd_in_range((int32_t)fd);
    if (vlen == 0u) {
        return 0;
    }
    if (vlen > 1024u) {
        vlen = 1024u;
    }
    if (!process_user_buffer_is_valid((void *)(uintptr_t)msgvec,
                                      vlen * LINUX_MMSGHDR_SIZE)) {
        return LINUX_EFAULT;
    }
    uint64_t sent = 0;
    for (uint64_t i = 0; i < vlen; ++i) {
        uint64_t hdr = msgvec + i * LINUX_MMSGHDR_SIZE;
        int64_t rc = inet ? linux_inet_sendmsg(sent == 0u ? wait : NULL, fd,
                                               hdr, flags)
                          : linux_unix_sendmsg(sent == 0u ? wait : NULL, (int32_t)fd, hdr, flags);
        if (*wait->restart != 0) {
            return 0;
        }
        if (rc < 0) {
            return sent != 0u ? (int64_t)sent : rc;
        }
        uint32_t msg_len = (uint32_t)rc;
        if (copy_to_user_trusted((void *)(uintptr_t)(hdr + LINUX_MSGHDR_SIZE),
                                 &msg_len, sizeof(msg_len)) != 0u) {
            return sent != 0u ? (int64_t)sent : LINUX_EFAULT;
        }
        ++sent;
    }
    return (int64_t)sent;
}

static int64_t linux_recvmmsg(const linux_socket_wait_t *wait, uint64_t fd,
                              uint64_t msgvec, uint64_t vlen, uint64_t flags)
{
    const bool inet = syscall_socket_fd_in_range((int32_t)fd);
    if (vlen == 0u) {
        return 0;
    }
    if (vlen > 1024u) {
        vlen = 1024u;
    }
    if (!process_user_buffer_is_valid((void *)(uintptr_t)msgvec,
                                      vlen * LINUX_MMSGHDR_SIZE)) {
        return LINUX_EFAULT;
    }
    uint64_t got = 0;
    for (uint64_t i = 0; i < vlen; ++i) {
        uint64_t hdr = msgvec + i * LINUX_MMSGHDR_SIZE;

        int64_t rc = !inet ? linux_unix_recvmsg((int32_t)fd, hdr, flags)
                   : linux_inet_recvmsg(got == 0u ? wait : NULL, fd, hdr, flags);
        if (*wait->restart != 0) {
            return 0;
        }
        if (rc < 0) {

            return got != 0u ? (int64_t)got : rc;
        }
        uint32_t msg_len = (uint32_t)rc;
        if (copy_to_user_trusted((void *)(uintptr_t)(hdr + LINUX_MSGHDR_SIZE),
                                 &msg_len, sizeof(msg_len)) != 0u) {
            return got != 0u ? (int64_t)got : LINUX_EFAULT;
        }
        ++got;
    }
    return (int64_t)got;
}

#define LINUX_IN_ONLYDIR     0x01000000u
#define LINUX_IN_DONT_FOLLOW 0x02000000u

static int64_t linux_inotify_init(uint64_t flags)
{
    if ((flags & ~(uint64_t)LINUX_O_NONBLOCK) != 0u) {
        return LINUX_EINVAL;
    }
    return (int64_t)syscall_file_create_inotify((uint32_t)flags);
}

static int64_t linux_inotify_add_watch(uint64_t fd, uint64_t path_ptr, uint64_t mask)
{
    const int32_t instance = syscall_file_inotify_instance((int32_t)fd);
    if (instance < 0) {
        return LINUX_EINVAL;
    }
    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path),
                                    (const char *)(uintptr_t)path_ptr);
    if (rc == 0) {
        rc = linux_resolve_path(path, sizeof(path));
    }
    if (rc == 0 && (mask & LINUX_IN_DONT_FOLLOW) == 0u) {
        rc = linux_follow_to_node(path, sizeof(path));
    }
    if (rc < 0) {
        return rc;
    }
    linux_stat64_t st;
    vfs_times_t times;
    rc = linux_fill_stat_for_path(path, &st, &times);
    if (rc != 0) {
        return rc;
    }
    if ((mask & LINUX_IN_ONLYDIR) != 0u && (st.st_mode & 0xF000u) != LINUX_S_IFDIR) {
        return LINUX_ENOTDIR;
    }
    return (int64_t)fsnotify_add_watch(instance, path, (uint32_t)mask);
}

static int64_t linux_inotify_rm_watch(uint64_t fd, uint64_t wd)
{
    const int32_t instance = syscall_file_inotify_instance((int32_t)fd);
    if (instance < 0) {
        return LINUX_EINVAL;
    }
    return (int64_t)fsnotify_remove_watch(instance, (int32_t)wd);
}

static int64_t linux_prctl_ext(uint64_t option, uint64_t arg2, uint64_t arg3,
                               uint64_t arg4, uint64_t arg5)
{
    int64_t result = 0;
    if (linux_capability_prctl(option, arg2, arg3, &result)) {
        return result;
    }
    switch (option) {
        case 21u:
            return linux_seccomp_mode();
        case 22u:
            return arg2 == 1u ? linux_seccomp(0u, 0u, 0u) :
                   arg2 == 2u ? linux_seccomp(1u, 0u, arg3) : LINUX_EINVAL;
        case 38u:
        case 39u:
            return linux_no_new_privs(option, arg2, arg3, arg4, arg5);
        case 1u:
            return process_set_pdeath_signal((int32_t)arg2) == 0 ? 0 : LINUX_EINVAL;
        case 2u: {
            int32_t sig = process_get_pdeath_signal();
            return copy_to_user((void *)(uintptr_t)arg2, &sig, sizeof(sig)) == 0u ?
                   0 : LINUX_EFAULT;
        }
        case 3u:
            return process_get_dumpable() ? 1 : 0;
        case 4u:
            if (arg2 > 1u) {
                return LINUX_EINVAL;
            }
            process_set_dumpable(arg2 != 0u);
            return 0;
        case 15u:
        case 35u:
        case 36u:
        case 41u:
        case 42u:
        case 45u:
        case 53u:

        case 0x59616D61u:

        case 0x53564D41u:
        case 59u:
        case 65u:
            return 0;
        default:
            return LINUX_ENOTSUP;
    }
}

#define LX_HEARTBEAT_MAX_PID     64u

static uint32_t g_lx_hb_last_num[LX_HEARTBEAT_MAX_PID];

uint32_t linux_heartbeat_last_num(int32_t pid);

static void linux_syscall_heartbeat(uint64_t num)
{

    int32_t pid = process_get_current_tid();
    if (pid >= 0 && (uint32_t)pid < LX_HEARTBEAT_MAX_PID) {
        g_lx_hb_last_num[pid] = (uint32_t)num;
    }
}

static void linux_unix_block_retry(uint64_t generation, int32_t fd,
                                   int64_t *result, int *should_switch,
                                   int *restart_out)
{
    if (*result != LINUX_EAGAIN) {
        return;
    }
    if (unix_socket_fd_in_range(fd)) {
        const linux_socket_wait_t wait = {
            .generation = generation, .should_switch = should_switch,
            .restart = restart_out,
        };
        if (!unix_socket_is_nonblock(fd) && linux_socket_wait(&wait, fd, 0)) {
            *result = 0;
        }
        return;
    } else if (syscall_eventfd_is_valid(fd)) {
        const int32_t flags = syscall_eventfd_get_status_flags(fd);
        if (flags < 0 || ((uint32_t)flags & LINUX_O_NONBLOCK) != 0u) {
            return;
        }
    } else if (syscall_file_is_event_source(fd)) {
        const int32_t flags = syscall_file_get_status_flags(fd);
        if (flags < 0 || ((uint32_t)flags & LINUX_O_NONBLOCK) != 0u) {
            return;
        }
    } else if (syscall_file_is_pipe(fd) || syscall_file_is_pty(fd)) {

        int32_t flags = syscall_file_get_status_flags(fd);
        if (flags < 0 || ((uint32_t)flags & LINUX_O_NONBLOCK) != 0u) {
            return;
        }

        if (should_switch != NULL) {
            *should_switch = 1;
        }
        if (restart_out != NULL) {
            *restart_out = 1;
            *result = 0;
        }
        return;
    } else {
        return;
    }

    if (poll_wait_park(generation, LINUX_WAIT_POLL_SLICE_MS) != 0 &&
        should_switch != NULL) {
        *should_switch = 1;
    }
    if (restart_out != NULL) {
        *restart_out = 1;
        *result = 0;
    }
}

static bool linux_is_blocking_pipe(int32_t fd)
{
    if (!syscall_file_is_pipe(fd)) {
        return false;
    }
    const int32_t flags = syscall_file_get_status_flags(fd);
    return flags >= 0 && ((uint32_t)flags & LINUX_O_NONBLOCK) == 0u;
}

static uint64_t linux_write_key(uint64_t num, int32_t fd, uint64_t a2, uint64_t a3)
{
    uint64_t k = num * 0x9E3779B97F4A7C15ull;
    k ^= (uint64_t)(uint32_t)fd * 0xC2B2AE3D27D4EB4Full;
    k ^= a2 * 0x165667B19E3779F9ull;
    k ^= a3 + 0x27D4EB2F165667C5ull;
    return k | 1u;
}

static int64_t linux_iov_total(uint64_t iov, int32_t iovcnt)
{
    if (iovcnt < 0 || iovcnt > 1024 || (iovcnt != 0 && iov == 0u)) {
        return LINUX_EINVAL;
    }
    uint64_t total = 0;
    for (int32_t i = 0; i < iovcnt; ++i) {
        linux_iovec_t v;
        if (copy_from_user(&v, (const linux_iovec_t *)(uintptr_t)iov + i,
                           sizeof(v)) != 0u) {
            return LINUX_EFAULT;
        }
        total += v.length;
    }
    return (int64_t)total;
}

static int64_t linux_pipe_write_all(uint64_t num, int32_t fd, uint64_t a2,
                                    uint64_t a3, uint64_t generation,
                                    int *should_switch, int *restart_out)
{
    const uint64_t key = linux_write_key(num, fd, a2, a3);
    uint64_t done = process_take_current_write_progress(key);
    uint64_t want;
    int64_t r = 0;
    if (num == LINUX_SYS_WRITE) {
        want = a3;
        if (done < want) {
            r = write(fd, (const uint8_t *)(uintptr_t)a2 + done, want - done);
        }
    } else {
        const int64_t len = linux_iov_total(a2, (int32_t)a3);
        if (len < 0) {
            return done != 0u ? (int64_t)done : len;
        }
        want = (uint64_t)len;
        if (done < want) {
            r = linux_writev_from(fd, a2, (int32_t)a3, done);
        }
    }
    if (r == LINUX_EAGAIN) {
        r = 0;
    } else if (r < 0) {

        return done != 0u ? (int64_t)done : r;
    }
    done += (uint64_t)r;
    if (done >= want) {
        return (int64_t)done;
    }
    process_set_current_write_progress(key, done);
    int64_t again = LINUX_EAGAIN;
    linux_unix_block_retry(generation, fd, &again, should_switch, restart_out);
    return again;
}

#define LINUX_SELECT_MAX_FDS 1024u

static int64_t linux_select_common(uint64_t nfds, uint64_t rd_ptr,
                                   uint64_t wr_ptr, uint64_t ex_ptr,
                                   int64_t timeout_ms, int *should_switch_out,
                                   int *restart_out)
{
    if ((int64_t)nfds < 0 || nfds > LINUX_SELECT_MAX_FDS) {
        return LINUX_EINVAL;
    }

    const int finite = timeout_ms > 0;
    if (finite) {
        timeout_ms = lx_wait_remaining_ms(0x5E1Eu, rd_ptr ^ (wr_ptr << 1) ^ (ex_ptr << 2),
                                          nfds ^ ((uint64_t)timeout_ms << 12), timeout_ms);
        if (timeout_ms == 0) {
            lx_wait_done();
        }
    }

    uint64_t generation = poll_wait_generation();
    uint64_t bytes = (nfds + 7u) / 8u;
    uint8_t rd[LINUX_SELECT_MAX_FDS / 8];
    uint8_t wr[LINUX_SELECT_MAX_FDS / 8];
    uint8_t ex[LINUX_SELECT_MAX_FDS / 8];
    memset(rd, 0, sizeof(rd));
    memset(wr, 0, sizeof(wr));
    memset(ex, 0, sizeof(ex));

    if (bytes != 0u) {
        if (rd_ptr != 0u &&
            copy_from_user(rd, (const void *)(uintptr_t)rd_ptr, bytes) != 0u) {
            return LINUX_EFAULT;
        }
        if (wr_ptr != 0u &&
            copy_from_user(wr, (const void *)(uintptr_t)wr_ptr, bytes) != 0u) {
            return LINUX_EFAULT;
        }
        if (ex_ptr != 0u &&
            copy_from_user(ex, (const void *)(uintptr_t)ex_ptr, bytes) != 0u) {
            return LINUX_EFAULT;
        }
    }

    uint8_t rd_out[LINUX_SELECT_MAX_FDS / 8];
    uint8_t wr_out[LINUX_SELECT_MAX_FDS / 8];
    memset(rd_out, 0, sizeof(rd_out));
    memset(wr_out, 0, sizeof(wr_out));

    int64_t ready = 0;
    uint64_t nearest_timerfd_ms = 0u;
    for (uint64_t fd = 0; fd < nfds; ++fd) {
        uint32_t bit = 1u << (fd & 7u);
        uint64_t idx = fd >> 3;
        int want_rd = (rd_ptr != 0u) && ((rd[idx] & bit) != 0u);
        int want_wr = (wr_ptr != 0u) && ((wr[idx] & bit) != 0u);
        if (!want_rd && !want_wr) {
            continue;
        }
        uint32_t want = 0u;
        if (want_rd) want |= 0x1u;
        if (want_wr) want |= 0x4u;
        int32_t global = lxfd_get((int32_t)fd);
        if (global < 0) {
            return LINUX_EBADF;
        }
        if (want_rd) {

            uint64_t deadline = 0u;
            if (syscall_timerfd_deadline_ms(global, &deadline) &&
                (nearest_timerfd_ms == 0u || deadline < nearest_timerfd_ms)) {
                nearest_timerfd_ms = deadline;
            }
        }
        uint32_t r = syscall_poll_one_fd(global, want);

        if (want_rd && (r & (0x1u | 0x8u | 0x10u | 0x20u)) != 0u) {
            rd_out[idx] |= (uint8_t)bit;
            ++ready;
        }
        if (want_wr && (r & (0x4u | 0x8u)) != 0u) {
            wr_out[idx] |= (uint8_t)bit;
            ++ready;
        }
    }

    if (ready > 0) {
        poll_wait_idle_reset();
        if (finite) {
            lx_wait_done();
        }
    }

    if (ready == 0 && timeout_ms != 0) {

        uint32_t slice_ms = poll_wait_idle_slice(LINUX_POLL_SLICE_MS,
                                                 LX_WAIT_SLICE_MAX_MS);
        if (timeout_ms > 0 && (uint64_t)timeout_ms < slice_ms) {
            slice_ms = (uint32_t)timeout_ms;
        }
        if (nearest_timerfd_ms != 0u) {
            uint64_t now_ms = timer_monotonic_ns() / 1000000ULL;
            uint64_t wait_ms = nearest_timerfd_ms > now_ms ?
                nearest_timerfd_ms - now_ms : 1u;
            if (wait_ms < (uint64_t)slice_ms) {
                slice_ms = (uint32_t)wait_ms;
            }
        }
        if (poll_wait_park(generation, slice_ms) != 0 &&
            should_switch_out != NULL) {
            *should_switch_out = 1;
        }

        if (restart_out != NULL) {
            *restart_out = 1;
        }
        return 0;
    }

    if (bytes != 0u) {
        if (rd_ptr != 0u &&
            copy_to_user((void *)(uintptr_t)rd_ptr, rd_out, bytes) != 0u) {
            return LINUX_EFAULT;
        }
        if (wr_ptr != 0u &&
            copy_to_user((void *)(uintptr_t)wr_ptr, wr_out, bytes) != 0u) {
            return LINUX_EFAULT;
        }
        if (ex_ptr != 0u) {
            memset(ex, 0, sizeof(ex));
            if (copy_to_user((void *)(uintptr_t)ex_ptr, ex, bytes) != 0u) {
                return LINUX_EFAULT;
            }
        }
    }
    return ready;
}

#define LX_CLOEXEC_FLAG 0x80000u
#define LINUX_FIONCLEX  0x5450u
#define LINUX_FIOCLEX   0x5451u

static int lx_is_console_global(int32_t g)
{
    return g >= 0 && g <= 2;
}

static int64_t linux_close_global(int32_t g)
{
    if (lx_is_console_global(g)) {
        return 0;
    }
    int32_t owner = process_memory_owner_pid_of(process_get_current_pid());
    syscall_epoll_forget_fd_for(g, owner);
    if (unix_socket_fd_in_range(g)) {
        return unix_socket_close(g);
    }
    if (syscall_eventfd_is_valid(g)) {
        return (int64_t)syscall_eventfd_close(g);
    }
    if (syscall_epoll_is_valid(g)) {
        return (int64_t)syscall_epoll_close(g);
    }
    if (syscall_socket_get_type(g) >= 0) {
        return (int64_t)syscall_socket_close(g);
    }
    const int64_t result = (int64_t)syscall_file_close(g);
    linux_uring_reap();
    return result;
}

static void linux_number_closed(int32_t g, int last)
{
    if (last) {
        (void)linux_close_global(g);
    } else {
        syscall_file_drop_record_locks(g);
    }
}

static void linux_close_global_void(int32_t g)
{
    (void)linux_close_global(g);
}

static void lx_fork_hook(int32_t parent, int32_t child)
{
    lxfd_fork(parent, child);
    for (int32_t u = lxfd_next_open(child, -1); u >= 0;
         u = lxfd_next_open(child, u)) {
        int32_t g = lxfd_get_for(child, u);
        int seen = 0;
        for (int32_t v = lxfd_next_open(child, -1); v >= 0 && v < u;
             v = lxfd_next_open(child, v)) {
            if (lxfd_get_for(child, v) == g) {
                seen = 1;
                break;
            }
        }
        if (seen) {
            continue;
        }
        if (syscall_eventfd_is_valid(g)) {
            syscall_eventfd_addref(g);
        } else if (syscall_epoll_is_valid(g)) {
            syscall_epoll_addref(g);
        }
    }
}

static void lx_exit_ref(int32_t g)
{
    if (syscall_eventfd_is_valid(g)) {
        (void)syscall_eventfd_close(g);
    } else if (syscall_epoll_is_valid(g)) {
        (void)syscall_epoll_close(g);
    }
}

static void lx_exit_hook(int32_t pid, int32_t unused)
{
    (void)unused;
    linux_uring_process_gone(pid);
    lxfd_release_process(pid, lx_exit_ref);
    linux_mount_collect();
}

static int lx_current_is_linux(void)
{
    return PROCESS_ABI_IS_LINUX(process_get_current_abi_mode());
}

static int linux_close_lingers(int32_t fd, uint64_t generation,
                               int *should_switch, int *restart)
{
    const int32_t g = lxfd_get(fd);
    uint32_t timeout_ms = 0u;
    if (g < 0 || !syscall_socket_fd_in_range(g) || lxfd_count(g) != 1 ||
        !syscall_socket_linger(g, &timeout_ms)) {
        return 0;
    }
    const int64_t left = lx_wait_remaining_ms(LX_WAIT_KEY_SOCKET, (uint64_t)g,
                                              LINUX_SYS_CLOSE,
                                              (int64_t)timeout_ms);
    if (left == 0) {
        return 0;
    }
    if (poll_wait_park(generation, left < (int64_t)LINUX_WAIT_POLL_SLICE_MS
                                       ? (uint32_t)left
                                       : LINUX_WAIT_POLL_SLICE_MS) != 0) {
        *should_switch = 1;
    }
    *restart = 1;
    return 1;
}

static int32_t lx_scm_resolve(int32_t u)
{
    return lx_current_is_linux() ? lxfd_get(u) : u;
}

static int32_t lx_scm_install(int32_t g, bool cloexec)
{
    if (!lx_current_is_linux()) {
        return g;
    }
    int32_t u = lxfd_install(g, cloexec ? 1 : 0, 0);
    if (u < 0) {

        if (!syscall_socket_fd_in_range(g) || lxfd_count(g) == 0) {
            (void)linux_close_global(g);
        }
        return u;
    }

    if (unix_socket_fd_in_range(g) && lxfd_count(g) > 1) {
        (void)unix_socket_close(g);
    }
    return u;
}

static int32_t lx_procfs_translate(int32_t pid, int32_t fd)
{
    if (lxfd_next_open(pid, -1) == -2) {
        return -2;
    }
    return lxfd_get_for(pid, fd);
}

static int32_t lx_procfs_next(int32_t pid, int32_t after)
{
    return lxfd_next_open(pid, after);
}

#define LINUX_CLOSE_RANGE_UNSHARE  (1u << 1)
#define LINUX_CLOSE_RANGE_CLOEXEC  (1u << 2)
#define LINUX_CLOSE_RANGE_KNOWN \
    (LINUX_CLOSE_RANGE_UNSHARE | LINUX_CLOSE_RANGE_CLOEXEC)

static int64_t lx_close_range(uint32_t first, uint32_t last, uint32_t flags)
{
    if ((flags & ~LINUX_CLOSE_RANGE_KNOWN) != 0u) {
        return LINUX_EINVAL;
    }
    if (first > last) {
        return 0;
    }

    int32_t after = (first == 0u) ? -1 : (int32_t)(first - 1u);
    for (;;) {
        int32_t u = lxfd_next_open(process_memory_owner_pid_of(
                                       process_get_current_pid()), after);
        if (u < 0 || (uint32_t)u > last) {
            break;
        }
        after = u;
        if ((flags & LINUX_CLOSE_RANGE_CLOEXEC) != 0u) {
            (void)lxfd_set_cloexec(u, 1);
            continue;
        }
        int32_t g = -1;
        int last_ref = lxfd_remove(u, &g);
        if (last_ref >= 0) {
            linux_number_closed(g, last_ref);
        }
    }
    return 0;
}

typedef struct {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
} linux_open_how_t;

#define RESOLVE_NO_XDEV       0x01u
#define RESOLVE_NO_MAGICLINKS 0x02u
#define RESOLVE_NO_SYMLINKS   0x04u
#define RESOLVE_BENEATH       0x08u
#define RESOLVE_IN_ROOT       0x10u
#define RESOLVE_CACHED        0x20u
#define RESOLVE_KNOWN         0x3Fu
#define RESOLVE_HOPS_MAX      40u
#define RESOLVE_REST_BYTES    512u
#define RESOLVE_EXDEV         (-18LL)
#define RESOLVE_EAGAIN        (-11LL)

typedef struct {
    char at[256];
    char rest[RESOLVE_REST_BYTES];
    size_t floor;
    uint32_t hops;
    uint64_t resolve;
} linux_walk_t;

static int64_t linux_walk_to_top(linux_walk_t *walk)
{
    if ((walk->resolve & RESOLVE_BENEATH) != 0u) {
        return RESOLVE_EXDEV;
    }
    walk->at[walk->floor] = '\0';
    return 0;
}

static int64_t linux_walk_up(linux_walk_t *walk)
{
    if (strlen(walk->at) <= walk->floor) {
        char over[sizeof(walk->at)];
        if ((walk->resolve & RESOLVE_BENEATH) != 0u) {
            return RESOLVE_EXDEV;
        }
        if (walk->floor != 0u && mount_find_over(walk->at, over, sizeof(over))) {
            memcpy(walk->at, over, sizeof(over));
            walk->floor = strlen(over);
        }
        return 0;
    }
    char *const last = strrchr(walk->at, '/');
    if (last != NULL) {
        *last = '\0';
    }
    return 0;
}

static int64_t linux_walk_link(linux_walk_t *walk, const char *after)
{
    char target[256];
    char rest[RESOLVE_REST_BYTES];
    const int32_t length = vfs_readlink(walk->at, target, (uint32_t)sizeof(target) - 1u);
    if (length <= 0) {
        memmove(walk->rest, after, strlen(after) + 1u);
        return 0;
    }
    target[length] = '\0';
    if ((walk->resolve & RESOLVE_NO_SYMLINKS) != 0u || ++walk->hops > RESOLVE_HOPS_MAX) {
        return LINUX_ELOOP_RC;
    }
    const int written = snprintf(rest, sizeof(rest), "%s%s", target, after);
    if (written < 0 || (size_t)written >= sizeof(rest)) {
        return LINUX_ENAMETOOLONG;
    }
    memcpy(walk->rest, rest, (size_t)written + 1u);
    return target[0] == '/' ? linux_walk_to_top(walk) : linux_walk_up(walk);
}

static int64_t linux_walk_step(linux_walk_t *walk, bool follow_last)
{
    const size_t skipped = strspn(walk->rest, "/");
    const char *const name = walk->rest + skipped;
    const size_t length = strcspn(name, "/");
    const char *const after = name + length;
    int64_t rc = 0;
    if (length == 0u || (length == 1u && name[0] == '.')) {
        memmove(walk->rest, after, strlen(after) + 1u);
        return 0;
    }
    if (length == 2u && name[0] == '.' && name[1] == '.') {
        rc = linux_walk_up(walk);
        memmove(walk->rest, after, strlen(after) + 1u);
        return rc;
    }
    const size_t base = strlen(walk->at);
    if (base + length + 2u > sizeof(walk->at)) {
        return LINUX_ENAMETOOLONG;
    }
    walk->at[base] = '/';
    memcpy(walk->at + base + 1u, name, length);
    walk->at[base + 1u + length] = '\0';
    bool read_only = false;
    if ((walk->resolve & RESOLVE_NO_XDEV) != 0u && mount_is_target(walk->at, &read_only)) {
        return RESOLVE_EXDEV;
    }
    if (*after == '\0' && !follow_last) {
        walk->rest[0] = '\0';
        return 0;
    }
    return linux_walk_link(walk, after);
}

static int64_t linux_resolve_scoped(uint64_t dirfd, char *path, uint64_t capacity,
                                    uint64_t resolve, bool follow_last)
{
    linux_walk_t walk = { .resolve = resolve };
    const bool scoped = (resolve & (RESOLVE_BENEATH | RESOLVE_IN_ROOT)) != 0u;
    char start[2] = ".";
    int64_t rc = 0;
    memcpy(walk.at, start, sizeof(start));
    rc = linux_resolve_at(dirfd, walk.at, sizeof(walk.at));
    if (rc < 0) {
        return rc;
    }
    if (strcmp(walk.at, "/") == 0) {
        walk.at[0] = '\0';
    }
    char root[256];
    const int root_length = process_get_current_root(root, sizeof(root));
    walk.floor = scoped ? strlen(walk.at)
                        : root_length > 0 && path_is_below(walk.at, root) ? (size_t)root_length : 0u;
    const size_t length = strlen(path);
    if (length >= sizeof(walk.rest)) {
        return LINUX_ENAMETOOLONG;
    }
    memcpy(walk.rest, path, length + 1u);
    if (path[0] == '/') {
        rc = linux_walk_to_top(&walk);
    }
    while (rc == 0 && walk.rest[0] != '\0') {
        rc = linux_walk_step(&walk, follow_last);
    }
    if (rc != 0) {
        return rc;
    }
    const size_t found = strlen(walk.at);
    if (found + 2u > capacity) {
        return LINUX_ENAMETOOLONG;
    }
    memcpy(path, found != 0u ? walk.at : "/", (found != 0u ? found : 1u) + 1u);
    const char *const last = strrchr(path, '/');
    const bool magic = linux_after_descriptor(path) != NULL ||
                       (path_is_below(path, "/proc") && strcmp(last, "/exe") == 0);
    return magic && follow_last ? LINUX_ELOOP_RC : 0;
}

static int64_t linux_openat2(uint64_t dirfd, uint64_t path_ptr,
                             uint64_t how_ptr, uint64_t size)
{
    if (how_ptr == 0u || size < sizeof(linux_open_how_t)) {
        return LINUX_EINVAL;
    }
    linux_open_how_t how;
    if (copy_from_user(&how, (const void *)(uintptr_t)how_ptr,
                       sizeof(how)) != 0u) {
        return LINUX_EFAULT;
    }
    if ((how.resolve & ~(uint64_t)RESOLVE_KNOWN) != 0u ||
        (how.resolve & (RESOLVE_BENEATH | RESOLVE_IN_ROOT)) ==
            (RESOLVE_BENEATH | RESOLVE_IN_ROOT)) {
        return LINUX_EINVAL;
    }
    if ((how.resolve & RESOLVE_CACHED) != 0u) {
        return RESOLVE_EAGAIN;
    }

    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path),
                                    (const char *)(uintptr_t)path_ptr);
    if (rc < 0) {
        return rc;
    }
    if (path[0] == '\0') {
        return LINUX_ENOENT;
    }
    const bool exclusive =
        (how.flags & (LINUX_O_CREAT | LINUX_O_EXCL)) == (LINUX_O_CREAT | LINUX_O_EXCL);
    rc = how.resolve != 0u
             ? linux_resolve_scoped(dirfd, path, sizeof(path), how.resolve,
                                    !exclusive && (how.flags & LINUX_O_NOFOLLOW) == 0u)
             : linux_resolve_at(dirfd, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    return linux_open_resolved(path, how.flags & ~(uint64_t)LX_CLOEXEC_FLAG,
                               how.mode);
}

static uint8_t g_lx_direct[OS_CONFIG_PROCESS_MAX_COUNT];

static int lx_direct(uint32_t how)
{
    const int32_t tid = process_get_current_tid();
    return tid >= 0 && (g_lx_direct[tid] & how) != 0u;
}

static int lx_xlate(uint64_t *arg)
{
    if (lx_direct(LINUX_DIRECT_FILES)) {
        return 0;
    }
    int32_t g = lxfd_get((int32_t)*arg);
    if (g < 0) {
        return -1;
    }
    *arg = (uint64_t)(uint32_t)g;
    return 0;
}


static int lx_xlate_dirfd(uint64_t *arg)
{
    if ((int32_t)*arg != LINUX_AT_FDCWD && lx_xlate(arg) < 0) {
        *arg = (uint64_t)(int64_t)LINUX_NO_DIRECTORY;
    }
    return 0;
}

static void lx_pid_in(uint64_t *arg)
{
    int32_t v = (int32_t)*arg;
    if (v > 0) {
        *arg = (uint64_t)(uint32_t)process_pid_from_current_view(v);
    }
}

static int lx_fd_pre(uint64_t num, uint64_t *a, int64_t *res, int32_t *cloexec)
{
    *cloexec = 0;
    switch (num) {

        case LINUX_SYS_CLOSE: {
            int32_t g = -1;
            int last = lxfd_remove((int32_t)a[0], &g);
            if (last < 0) {
                *res = LINUX_EBADF;
            } else {
                linux_number_closed(g, last);
                *res = 0;
            }
            return 1;
        }
        case LINUX_SYS_DUP: {
            int32_t g = lxfd_get((int32_t)a[0]);
            *res = (g < 0) ? LINUX_EBADF : (int64_t)lxfd_install(g, 0, 0);
            return 1;
        }
        case LINUX_SYS_DUP2:
        case LINUX_SYS_DUP3: {
            int32_t g = lxfd_get((int32_t)a[0]);
            int on = (num == LINUX_SYS_DUP3) && (a[2] & LX_CLOEXEC_FLAG) != 0u;
            if (g < 0) {
                *res = LINUX_EBADF;
                return 1;
            }
            if (a[0] == a[1]) {
                *res = (num == LINUX_SYS_DUP3) ? LINUX_EINVAL : (int64_t)a[1];
                return 1;
            }
            int32_t replaced = -1;
            int last = 0;
            int32_t rc = lxfd_set((int32_t)a[1], g, on, &replaced, &last);
            if (rc >= 0 && replaced >= 0) {
                linux_number_closed(replaced, last);
            }
            *res = rc;
            return 1;
        }
        case LINUX_SYS_FCNTL: {
            int32_t cmd = (int32_t)a[1];
            if (cmd == 0   || cmd == 1030  ) {
                int32_t g = lxfd_get((int32_t)a[0]);
                *res = (g < 0) ? LINUX_EBADF
                               : (int64_t)lxfd_install(g, cmd == 1030,
                                                       (int32_t)a[2]);
                return 1;
            }
            if (cmd == 1  ) {
                int rc = lxfd_get_cloexec((int32_t)a[0]);
                *res = (rc < 0) ? LINUX_EBADF : (rc ? 1 : 0);
                return 1;
            }
            if (cmd == 2  ) {
                int rc = lxfd_set_cloexec((int32_t)a[0], (a[2] & 1u) != 0u);
                *res = (rc < 0) ? LINUX_EBADF : 0;
                return 1;
            }
            if (lx_xlate(&a[0]) < 0) { *res = LINUX_EBADF; return 1; }
            return 0;
        }
        case LINUX_SYS_CLOSE_RANGE:
            *res = lx_close_range((uint32_t)a[0], (uint32_t)a[1],
                                  (uint32_t)a[2]);
            return 1;

        case LINUX_SYS_READ: case LINUX_SYS_WRITE: case LINUX_SYS_FSTAT:
        case LINUX_SYS_LSEEK: case LINUX_SYS_READV:
        case LINUX_SYS_WRITEV: case LINUX_SYS_FTRUNCATE:
        case LINUX_SYS_FALLOCATE: case LINUX_SYS_FSTATFS:
        case LINUX_SYS_FCHDIR:
        case LINUX_SYS_GETDENTS64: case LINUX_SYS_EPOLL_WAIT:
        case LINUX_SYS_EPOLL_PWAIT: case LINUX_SYS_EPOLL_PWAIT2:
        case LINUX_SYS_TIMERFD_SETTIME: case LINUX_SYS_TIMERFD_GETTIME:
        case LINUX_SYS_BIND: case LINUX_SYS_CONNECT: case LINUX_SYS_LISTEN:
        case LINUX_SYS_SENDTO: case LINUX_SYS_RECVFROM:
        case LINUX_SYS_SENDMSG: case LINUX_SYS_RECVMSG:
        case LINUX_SYS_SHUTDOWN: case LINUX_SYS_SETSOCKOPT:
        case LINUX_SYS_GETSOCKOPT: case LINUX_SYS_GETSOCKNAME:
        case LINUX_SYS_GETPEERNAME: case LINUX_SYS_PREAD64:
        case LINUX_SYS_PREADV: case LINUX_SYS_PWRITEV:
        case LINUX_SYS_PREADV2: case LINUX_SYS_PWRITEV2:
        case LINUX_SYS_PWRITE64: case LINUX_SYS_SENDMMSG:
        case LINUX_SYS_RECVMMSG: case LINUX_SYS_INOTIFY_ADD_WATCH:
        case LINUX_SYS_INOTIFY_RM_WATCH: case LINUX_SYS_FSYNC:
        case LINUX_SYS_FDATASYNC: case LINUX_SYS_SYNCFS: case LINUX_SYS_FLOCK:
        case LINUX_SYS_FADVISE64: case LINUX_SYS_FCHMOD:
        case LINUX_SYS_FCHOWN:
            if (lx_xlate(&a[0]) < 0) { *res = LINUX_EBADF; return 1; }
            return 0;

        case LINUX_SYS_ACCEPT:
            if (lx_xlate(&a[0]) < 0) { *res = LINUX_EBADF; return 1; }
            return 0;
        case 288u:
            *cloexec = (a[3] & LX_CLOEXEC_FLAG) != 0u;
            if (lx_xlate(&a[0]) < 0) { *res = LINUX_EBADF; return 1; }
            return 0;

        case LINUX_SYS_SENDFILE: case LINUX_SYS_COPY_FILE_RANGE:
            if (lx_xlate(&a[0]) < 0 ||
                lx_xlate(&a[num == LINUX_SYS_SENDFILE ? 1 : 2]) < 0) {
                *res = LINUX_EBADF;
                return 1;
            }
            return 0;

        case LINUX_SYS_EPOLL_CTL:
            a[4] = a[2];
            if (lx_xlate(&a[0]) < 0 || lx_xlate(&a[2]) < 0) {
                *res = LINUX_EBADF;
                return 1;
            }
            return 0;

        case LINUX_SYS_MMAP:
            if ((a[3] & LINUX_MAP_ANONYMOUS) == 0u && (int32_t)a[4] != -1 &&
                lx_xlate(&a[4]) < 0) {
                *res = LINUX_EBADF;
                return 1;
            }
            return 0;

        case LINUX_SYS_NEWFSTATAT: case LINUX_SYS_READLINKAT:
        case LINUX_SYS_FACCESSAT: case LINUX_SYS_FACCESSAT2:
        case LINUX_SYS_UTIMENSAT: case LINUX_SYS_FCHMODAT:
        case LINUX_SYS_FCHOWNAT: case LINUX_SYS_MKDIRAT: case LINUX_SYS_MKNODAT:
        case LINUX_SYS_UNLINKAT: case LINUX_SYS_STATX:
        case LINUX_SYS_NAME_TO_HANDLE_AT: case LINUX_SYS_EXECVEAT:
            if (lx_xlate_dirfd(&a[0]) < 0) { *res = LINUX_EBADF; return 1; }
            return 0;
        case LINUX_SYS_OPENAT:
            *cloexec = (a[2] & LX_CLOEXEC_FLAG) != 0u;
            a[2] &= ~(uint64_t)LX_CLOEXEC_FLAG;
            if (lx_xlate_dirfd(&a[0]) < 0) { *res = LINUX_EBADF; return 1; }
            return 0;
        case LINUX_SYS_OPENAT2: {
            linux_open_how_t how;
            if (a[2] == 0u || a[3] < sizeof(how)) {
                *res = LINUX_EINVAL;
                return 1;
            }
            if (copy_from_user(&how, (const void *)(uintptr_t)a[2],
                               sizeof(how)) != 0u) {
                *res = LINUX_EFAULT;
                return 1;
            }
            *cloexec = (how.flags & LX_CLOEXEC_FLAG) != 0u;
            if (lx_xlate_dirfd(&a[0]) < 0) { *res = LINUX_EBADF; return 1; }
            return 0;
        }
        case LINUX_SYS_RENAMEAT: case LINUX_SYS_RENAMEAT2:
        case LINUX_SYS_LINKAT:
            if (lx_xlate_dirfd(&a[0]) < 0 || lx_xlate_dirfd(&a[2]) < 0) {
                *res = LINUX_EBADF;
                return 1;
            }
            return 0;
        case LINUX_SYS_SYMLINKAT:
            if (lx_xlate_dirfd(&a[1]) < 0) { *res = LINUX_EBADF; return 1; }
            return 0;

        case LINUX_SYS_OPEN:
            *cloexec = (a[1] & LX_CLOEXEC_FLAG) != 0u;
            a[1] &= ~(uint64_t)LX_CLOEXEC_FLAG;
            return 0;
        case LINUX_SYS_PIPE2:
            *cloexec = (a[1] & LX_CLOEXEC_FLAG) != 0u;
            a[1] &= ~(uint64_t)LX_CLOEXEC_FLAG;
            return 0;
        case LINUX_SYS_MEMFD_CREATE:
            *cloexec = (a[1] & 0x1u) != 0u;
            a[1] &= ~(uint64_t)0x1u;
            return 0;
        case LINUX_SYS_SOCKET: case LINUX_SYS_SOCKETPAIR:
        case LINUX_SYS_EVENTFD2: case LINUX_SYS_TIMERFD_CREATE:
            *cloexec = (a[1] & LX_CLOEXEC_FLAG) != 0u;
            if (num == LINUX_SYS_TIMERFD_CREATE) {
                a[1] &= ~(uint64_t)LX_CLOEXEC_FLAG;
            }
            return 0;
        case LINUX_SYS_FANOTIFY_INIT:
            *cloexec = (a[0] & 1u) != 0u;
            return 0;
        case LINUX_SYS_FANOTIFY_MARK:
            if (lx_xlate(&a[0]) < 0) { *res = LINUX_EBADF; return 1; }
            if (lx_xlate_dirfd(&a[3]) < 0) {
                a[3] = UINT64_MAX;
            }
            return 0;
        case LINUX_SYS_IOCTL:
            if (((uint32_t)a[1] == LINUX_FIOCLEX || (uint32_t)a[1] == LINUX_FIONCLEX) &&
                !lx_direct(LINUX_DIRECT_FILES)) {
                *res = lxfd_set_cloexec((int32_t)a[0], (uint32_t)a[1] == LINUX_FIOCLEX) < 0
                           ? LINUX_EBADF : 0;
                return 1;
            }
            if (lx_xlate(&a[0]) < 0) { *res = LINUX_EBADF; return 1; }
            return 0;
        case LINUX_SYS_PIDFD_SEND_SIGNAL:
            if ((int32_t)a[0] != LINUX_PIDFD_SELF_THREAD &&
                (int32_t)a[0] != LINUX_PIDFD_SELF_PROCESS && lx_xlate(&a[0]) < 0) {
                *res = LINUX_EBADF;
                return 1;
            }
            return 0;
        case LINUX_SYS_PIDFD_GETFD:
            if (lx_xlate(&a[0]) < 0) { *res = LINUX_EBADF; return 1; }
            return 0;
        case LINUX_SYS_WAITID:
            if (a[0] == 3u && lx_xlate(&a[1]) < 0) { *res = LINUX_EBADF; return 1; }
            return 0;
        case LINUX_SYS_OPEN_BY_HANDLE_AT:
            *cloexec = (a[2] & LX_CLOEXEC_FLAG) != 0u;
            a[2] &= ~(uint64_t)LX_CLOEXEC_FLAG;
            if (lx_xlate_dirfd(&a[0]) < 0) { *res = LINUX_EBADF; return 1; }
            return 0;
        case LINUX_SYS_EPOLL_CREATE1: case LINUX_SYS_INOTIFY_INIT1:
            *cloexec = (a[0] & LX_CLOEXEC_FLAG) != 0u;
            a[0] &= ~(uint64_t)LX_CLOEXEC_FLAG;
            return 0;
        case LINUX_SYS_SIGNALFD4:
            *cloexec = (a[3] & LX_CLOEXEC_FLAG) != 0u;
            a[3] &= ~(uint64_t)LX_CLOEXEC_FLAG;
            if ((int32_t)a[0] != -1 && lx_xlate(&a[0]) < 0) {
                *res = LINUX_EBADF;
                return 1;
            }
            return 0;

        case LINUX_SYS_SETPGID:
            lx_pid_in(&a[0]);
            lx_pid_in(&a[1]);
            return 0;
        case LINUX_SYS_KILL: case LINUX_SYS_TKILL: case LINUX_SYS_WAIT4:
        case LINUX_SYS_GETPGID: case LINUX_SYS_GETSID:
        case LINUX_SYS_PRLIMIT64: case LINUX_SYS_SCHED_GETAFFINITY:
        case LINUX_SYS_SCHED_SETAFFINITY:
            lx_pid_in(&a[0]);
            return 0;
        case LINUX_SYS_RT_SIGQUEUEINFO:
        case LINUX_SYS_PROCESS_VM_READV: case LINUX_SYS_PROCESS_VM_WRITEV:
            lx_pid_in(&a[0]);
            return 0;
        case LINUX_SYS_PTRACE:
            lx_pid_in(&a[1]);
            return 0;
        case LINUX_SYS_TGKILL: case LINUX_SYS_RT_TGSIGQUEUEINFO:
            lx_pid_in(&a[0]);
            lx_pid_in(&a[1]);
            return 0;

        default:
            return 0;
    }
}

static int64_t lx_install_or_close(int64_t global, int32_t cloexec)
{
    if (global < 0 || lx_direct(LINUX_DIRECT_RESULT)) {
        return global;
    }
    int32_t u = lxfd_install((int32_t)global, cloexec, 0);
    if (u < 0) {
        (void)linux_close_global((int32_t)global);
        return u;
    }
    return u;
}

static int64_t lx_install_pair(uint64_t user_array, int32_t cloexec)
{
    int32_t pair[2];
    if (copy_from_user(pair, (const void *)(uintptr_t)user_array,
                       sizeof(pair)) != 0u) {
        return LINUX_EFAULT;
    }
    int32_t u0 = lxfd_install(pair[0], cloexec, 0);
    int32_t u1 = (u0 >= 0) ? lxfd_install(pair[1], cloexec, 0) : -24;
    if (u0 < 0 || u1 < 0) {
        if (u0 >= 0) {
            int32_t g;
            (void)lxfd_remove(u0, &g);
        }
        (void)linux_close_global(pair[0]);
        (void)linux_close_global(pair[1]);
        return -24;
    }
    int32_t out[2] = { u0, u1 };
    if (copy_to_user((void *)(uintptr_t)user_array, out, sizeof(out)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

static int64_t lx_fd_post(uint64_t num, const uint64_t *orig, int64_t result,
                          int32_t cloexec)
{
    switch (num) {
        case LINUX_SYS_OPEN: case LINUX_SYS_OPENAT: case LINUX_SYS_OPENAT2:
        case LINUX_SYS_CREAT:
        case LINUX_SYS_SOCKET: case LINUX_SYS_ACCEPT: case 288u:
        case LINUX_SYS_TIMERFD_CREATE: case LINUX_SYS_MEMFD_CREATE:
        case LINUX_SYS_EVENTFD: case LINUX_SYS_EVENTFD2:
        case LINUX_SYS_EPOLL_CREATE1: case LINUX_SYS_INOTIFY_INIT:
        case LINUX_SYS_INOTIFY_INIT1: case LINUX_SYS_FANOTIFY_INIT:
        case LINUX_SYS_OPEN_BY_HANDLE_AT:
            return lx_install_or_close(result, cloexec);
        case LINUX_SYS_SIGNALFD4:

            if ((int32_t)orig[0] != -1) {
                return result < 0 ? result : (int64_t)(int32_t)orig[0];
            }
            return lx_install_or_close(result, cloexec);
        case LINUX_SYS_PIPE: case LINUX_SYS_PIPE2:
            return result < 0 ? result : lx_install_pair(orig[0], cloexec);
        case LINUX_SYS_SOCKETPAIR:
            return result < 0 ? result : lx_install_pair(orig[3], cloexec);
        case LINUX_SYS_EXECVE: case LINUX_SYS_EXECVEAT:
            if (result >= 0) {
                linux_uring_process_gone(process_get_current_pid());
                lxfd_exec_close_cloexec(linux_close_global_void);
            }
            return result;

        case LINUX_SYS_GETPID: case LINUX_SYS_GETTID:
        case LINUX_SYS_SET_TID_ADDRESS: case LINUX_SYS_WAIT4:
        case LINUX_SYS_CLONE: case LINUX_SYS_FORK: case LINUX_SYS_VFORK:
        case LINUX_SYS_CLONE3: case LINUX_SYS_GETPGID: case LINUX_SYS_GETPGRP: case LINUX_SYS_GETSID:
        case LINUX_SYS_SETSID:
            return result > 0 ? (int64_t)process_pid_as_seen_by_current((int32_t)result)
                              : result;
        case LINUX_SYS_GETPPID:
            if (process_current_is_pidns_init()) {
                return 0;
            }
            return result > 0 ? (int64_t)process_pid_as_seen_by_current((int32_t)result)
                              : result;
        default:
            return result;
    }
}

static int32_t lx_drm_fd_install(int32_t g)
{
    if (!lx_current_is_linux()) {
        return g;
    }
    int32_t u = lxfd_install(g, 1, 0);
    if (u < 0) {
        (void)linux_close_global(g);
    }
    return u;
}

static void lx_fd_hooks_register(void)
{
    process_register_lifecycle_hooks(lx_fork_hook, lx_exit_hook);
    unix_socket_set_fd_hooks(lx_scm_resolve, lx_scm_install);
    unix_socket_set_process_hook(linux_pidfd_give);
    drm_set_fd_hooks(lx_scm_resolve, lx_drm_fd_install);
    procfs_set_fd_hooks(lx_procfs_translate, lx_procfs_next);
    procfs_set_nofile_hook(lxfd_get_nofile);
    procfs_set_net_hook(linux_netif_procfs);
    linux_netif_init();
}

static int lx_wait_uses_mask(uint64_t num)
{
    return num == LINUX_SYS_PPOLL || num == LINUX_SYS_PSELECT6 ||
           num == LINUX_SYS_EPOLL_PWAIT || num == LINUX_SYS_EPOLL_PWAIT2 ||
           num == LINUX_SYS_RT_SIGSUSPEND;
}

static int64_t lx_wait_mask_begin(int32_t tid, uint64_t num, uint64_t arg1,
                                  uint64_t arg2, uint64_t arg4, uint64_t arg5,
                                  uint64_t arg6)
{
    uint64_t mask_ptr = 0u;
    uint64_t mask_size = sizeof(uint64_t);
    switch (num) {
    case LINUX_SYS_RT_SIGSUSPEND:
        mask_ptr = arg1;
        mask_size = arg2;
        if (mask_ptr == 0u) {
            return LINUX_EFAULT;
        }
        break;
    case LINUX_SYS_PPOLL:
        mask_ptr = arg4;
        mask_size = arg5;
        break;
    case LINUX_SYS_PSELECT6:
        if (arg6 != 0u) {
            uint64_t pair[2];
            if (copy_from_user(pair, (const void *)(uintptr_t)arg6, sizeof(pair)) != 0u) {
                return LINUX_EFAULT;
            }
            mask_ptr = pair[0];
            mask_size = pair[1];
        }
        break;
    default:
        mask_ptr = arg5;
        mask_size = arg6;
        break;
    }
    if (mask_ptr == 0u) {
        return 0;
    }
    if (mask_size != sizeof(uint64_t)) {
        return LINUX_EINVAL;
    }
    uint64_t mask = 0u;
    if (copy_from_user(&mask, (const void *)(uintptr_t)mask_ptr, sizeof(mask)) != 0u) {
        return LINUX_EFAULT;
    }
    process_signal_mask_swap_begin(mask);
    if (tid >= 0 && tid < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        g_lx_mask_swapped[tid] = 1u;
    }
    return 0;
}

#define LINUX_CURRENT_POSITION (~0ull)
#define LINUX_RWF_KNOWN 0x7u

static int64_t linux_vector_at(uint64_t fd, uint64_t iov, uint64_t count, uint64_t position,
                               uint64_t flags, int writing)
{
    const int64_t whole = linux_iov_total(iov, (int32_t)count);
    if (whole < 0) {
        return whole;
    }
    if ((flags & ~(uint64_t)LINUX_RWF_KNOWN) != 0u) {
        return LINUX_ENOTSUP;
    }
    if ((int64_t)position < 0) {
        return LINUX_EINVAL;
    }
    int64_t done = 0;
    for (uint64_t i = 0; i < count; ++i) {
        linux_iovec_t part;
        if (copy_from_user(&part, (const linux_iovec_t *)(uintptr_t)iov + i, sizeof(part)) != 0u) {
            return done != 0 ? done : LINUX_EFAULT;
        }
        const uint64_t at = position + (uint64_t)done;
        const int64_t moved = writing ? linux_pwrite64(fd, part.base, part.length, at)
                                      : linux_pread64(fd, part.base, part.length, at);
        if (moved < 0) {
            return done != 0 ? done : moved;
        }
        done += moved;
        if ((uint64_t)moved < part.length) {
            break;
        }
    }
    return done;
}

int64_t linux_direct_call(uint32_t how, uint64_t num, const uint64_t args[6])
{
    const int32_t tid = process_get_current_tid();
    if (tid < 0) {
        return LINUX_EINVAL;
    }
    uint64_t frame[LINUX_SCRATCH_FRAME_QWORDS];
    memset(frame, 0, sizeof(frame));
    linux_call_t call = { .abi = process_get_current_abi_mode(), .orig_num = num };
    const uint8_t before = g_lx_direct[tid];
    const int waited = process_current_set_never_blocks(1);
    g_lx_direct[tid] = (uint8_t)how;
    const uint64_t parks = linux_syscall_core((uint64_t)(uintptr_t)frame, &call, num, args[0],
                                              args[1], args[2], args[3], args[4], args[5]);
    g_lx_direct[tid] = before;
    (void)process_current_set_never_blocks(waited);
    if (call.restarted != 0) {
        (void)process_wake_pid(tid);
    }
    if (parks != 0u) {
        (void)process_park_current();
    }
    return call.restarted != 0 ? LINUX_EAGAIN : call.result;
}

void linux_close_number(int32_t number)
{
    (void)linux_close_global(number);
}

void linux_exit_number(int32_t number)
{
    lx_exit_ref(number);
}

#define LINUX_VECTORS_MAX 1024u

static bool linux_first_vector(uint64_t vectors, uint64_t count, uint64_t *base, uint64_t *length)
{
    linux_iovec_t vector = { 0u, 0u };
    for (uint64_t i = 0; i < count && i < LINUX_VECTORS_MAX && vector.length == 0u; ++i) {
        if (copy_from_user(&vector, (const linux_iovec_t *)(uintptr_t)vectors + i,
                           sizeof(vector)) != 0u) {
            return false;
        }
    }
    *base = vector.base;
    *length = vector.length;
    return count <= LINUX_VECTORS_MAX;
}

uint64_t linux_syscall_core(uint64_t saved_rsp,
                            linux_call_t *call,
                            uint64_t num,
                            uint64_t arg1,
                            uint64_t arg2,
                            uint64_t arg3,
                            uint64_t arg4,
                            uint64_t arg5,
                            uint64_t arg6)
{
    int64_t result = LINUX_ENOSYS;
    int request_switch = 0;
    int request_restart = 0;

    flight_rec(FR_TAG_SYSCALL, num, (uint64_t)(uint32_t)process_get_current_pid());
    process_run_pending_teardowns();
    linux_syscall_heartbeat(num);

    const int32_t lx_tid = process_get_current_tid();
    if (lx_tid >= 0 && lx_tid < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        g_lx_wait_num[lx_tid] = 0u;
        g_lx_wait_rip[lx_tid] = 0u;
        if (!lx_wait_uses_mask(num)) {
            g_lx_mask_swapped[lx_tid] = 0u;
        }
    }
    if (num != LINUX_SYS_OPEN && num != LINUX_SYS_OPENAT && num != LINUX_SYS_OPENAT2 &&
        num != LINUX_SYS_CREAT) {
        syscall_file_abandon_opening();
    }

    uint64_t lx_gen = poll_wait_generation();

    if ((num == LINUX_SYS_PREADV2 || num == LINUX_SYS_PWRITEV2) &&
        arg4 == LINUX_CURRENT_POSITION && arg6 == 0u) {
        num = num == LINUX_SYS_PREADV2 ? LINUX_SYS_READV : LINUX_SYS_WRITEV;
    }
    if (num == LINUX_SYS_CLOSE && !process_current_never_blocks() &&
        linux_close_lingers((int32_t)arg1, lx_gen, &request_switch,
                            &request_restart)) {
        result = 0;
        goto lx_fd_finished;
    }

    const uint64_t lx_orig[6] = { arg1, arg2, arg3, arg4, arg5, arg6 };
    int32_t lx_cloexec = 0;
    int lx_done = 0;
    {
        uint64_t a[6] = { arg1, arg2, arg3, arg4, arg5, arg6 };
        int64_t early = 0;
        if (lx_fd_pre(num, a, &early, &lx_cloexec)) {
            result = early;
            lx_done = 1;
        }
        arg1 = a[0]; arg2 = a[1]; arg3 = a[2];
        arg4 = a[3]; arg5 = a[4]; arg6 = a[5];
    }
    if (lx_done) {
        goto lx_fd_finished;
    }
    if ((num == LINUX_SYS_READV || num == LINUX_SYS_WRITEV) &&
        syscall_eventfd_is_valid((int32_t)arg1) &&
        linux_first_vector(arg2, arg3, &arg2, &arg3)) {
        num = num == LINUX_SYS_READV ? LINUX_SYS_READ : LINUX_SYS_WRITE;
    }
    if (lx_wait_uses_mask(num)) {
        const int64_t rc = lx_wait_mask_begin(lx_tid, num, arg1, arg2, arg4, arg5, arg6);
        if (rc < 0) {
            result = rc;
            goto lx_fd_finished;
        }
    }

    int lx_switch = 0;
    const linux_socket_wait_t lx_wait = {
        .num = num, .key1 = arg2, .key2 = arg3, .generation = lx_gen,
        .should_switch = &lx_switch, .restart = &request_restart,
    };

    switch (num) {
        case LINUX_SYS_SENDTO: case LINUX_SYS_RECVFROM:
        case LINUX_SYS_SENDMSG: case LINUX_SYS_RECVMSG:
        case LINUX_SYS_SHUTDOWN: case LINUX_SYS_SETSOCKOPT:
        case LINUX_SYS_GETSOCKOPT: case LINUX_SYS_GETSOCKNAME:
        case LINUX_SYS_GETPEERNAME: case LINUX_SYS_SENDMMSG:
        case LINUX_SYS_RECVMMSG: case LINUX_SYS_ACCEPT: case 288u:
        case LINUX_SYS_LISTEN: case LINUX_SYS_BIND: case LINUX_SYS_CONNECT:
            if (!syscall_socket_fd_in_range((int32_t)arg1) &&
                !unix_socket_fd_in_range((int32_t)arg1)) {
                result = -88;
                goto lx_fd_finished;
            }
            break;
        default:
            break;
    }

    switch (num) {
        case LINUX_SYS_READ: {
            int should_switch = 0;
            if (syscall_socket_fd_in_range((int32_t)arg1) ||
                unix_socket_fd_in_range((int32_t)arg1)) {
                result = linux_socket_recvfrom(&lx_wait, arg1, arg2, arg3,
                                               0u, 0u, 0u);
                break;
            }
            result = linux_read(arg1, arg2, arg3);
            linux_unix_block_retry(lx_gen, (int32_t)arg1, &result, &should_switch,
                                   &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_WRITE: {
            int should_switch = 0;
            if (syscall_socket_fd_in_range((int32_t)arg1) ||
                unix_socket_fd_in_range((int32_t)arg1)) {
                result = linux_socket_sendto(&lx_wait, arg1, arg2, arg3,
                                             0u, 0u, 0u);
                break;
            }
            if (linux_is_blocking_pipe((int32_t)arg1)) {
                result = linux_pipe_write_all(num, (int32_t)arg1, arg2, arg3,
                                              lx_gen, &should_switch,
                                              &request_restart);
                if (should_switch) {
                    request_switch = 1;
                }
                break;
            }
            if (syscall_file_fanotify_instance((int32_t)arg1) >= 0) {
                result = linux_fanotify_write((int32_t)arg1, arg2, arg3);
                break;
            }
            if (arg3 == 0u && syscall_file_takes_messages((int32_t)arg1)) {
                static const uint8_t nothing[1];
                result = syscall_file_write((int32_t)arg1, nothing, 0u);
                break;
            }
            result = write((int32_t)arg1, (const void *)(uintptr_t)arg2,
                           arg3);

            linux_unix_block_retry(lx_gen, (int32_t)arg1, &result, &should_switch,
                                   &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_OPEN:
            result = linux_open_path(arg1, arg2, arg3);
            break;

        case LINUX_SYS_CLOSE:

            if (unix_socket_fd_in_range((int32_t)arg1)) {
                result = unix_socket_close((int32_t)arg1);
            } else if (syscall_eventfd_is_valid((int32_t)arg1)) {
                result = (int64_t)syscall_eventfd_close((int32_t)arg1);
            } else if (syscall_socket_get_type((int32_t)arg1) >= 0) {
                result = (int64_t)syscall_socket_close((int32_t)arg1);
            } else {
                result = (int64_t)syscall_file_close((int32_t)arg1);
            }
            break;

        case LINUX_SYS_STAT:
        case LINUX_SYS_LSTAT: {
            char path[256];
            int64_t rc = linux_copy_cstring(path, sizeof(path),
                                            (const char *)(uintptr_t)arg1);
            if (rc < 0) {
                result = rc;
                break;
            }
            rc = linux_resolve_path(path, sizeof(path));
            if (rc == 0 && num == LINUX_SYS_STAT) {
                rc = linux_follow_links(path, sizeof(path), 1);
            }
            if (rc < 0) {
                result = rc;
                break;
            }
            result = linux_stat_path(path, num == LINUX_SYS_STAT, arg2);
            break;
        }

        case LINUX_SYS_FSTAT:
            result = linux_stat_fd((int32_t)arg1, arg2);
            break;

        case LINUX_SYS_NEWFSTATAT: {

            char path[256];
            char first = '\0';
            if (arg2 != 0u) {
                (void)copy_from_user(&first, (const void *)(uintptr_t)arg2, 1u);
            }
            if ((arg4 & LINUX_AT_EMPTY_PATH) != 0u && first == '\0') {
                result = linux_stat_fd((int32_t)arg1, arg3);
                break;
            }
            int64_t rc = linux_copy_cstring(path, sizeof(path),
                                            (const char *)(uintptr_t)arg2);
            if (rc < 0) {
                result = rc;
                break;
            }
            rc = linux_resolve_at(arg1, path, sizeof(path));
            if (rc == 0 && (arg4 & LINUX_AT_SYMLINK_NOFOLLOW) == 0u) {
                rc = linux_follow_links(path, sizeof(path), 1);
            }
            if (rc < 0) {
                result = rc;
                break;
            }
            result = linux_stat_path(path, (arg4 & LINUX_AT_SYMLINK_NOFOLLOW) == 0u, arg3);
            break;
        }

        case LINUX_SYS_LSEEK:
            result = (int64_t)syscall_file_seek((int32_t)arg1,
                                                (int64_t)arg2,
                                                (int32_t)arg3);
            break;

        case LINUX_SYS_MMAP:
            result = linux_mmap(arg1, arg2, arg3, arg4, arg5, arg6);
            break;

        case LINUX_SYS_MPROTECT:
            result = syscall_vm_mprotect(arg1, arg2, arg3);
            if (result == 0 && (arg3 & VMA_EXEC) != 0u) {
                perf_events_mapped(process_get_current_tid(), arg1);
            }
            break;

        case LINUX_SYS_MUNMAP: {

            if (arg2 == 0u || (arg1 & (PAGE_SIZE - 1u)) != 0u) {
                result = LINUX_EINVAL;
                break;
            }
            int32_t self = process_get_current_pid();
            vma_clear(self, arg1, arg2);
            if (self >= 0 && arg2 != 0u) {

                linux_mshared_flush_range(self, arg1, arg1 + arg2, 1);

                filemap_unregister_range(self, arg1, arg2);
            }

            const int unmapped =
                shared_memory_unmap_range((void *)(uintptr_t)arg1, arg2);
            if (unmapped != 0) {
                shared_file_unmapped();
            }
            if ((unmapped & SHARED_MEMORY_UNMAPPED_OWN) != 0) {
                result = 0;
                break;
            }
            result = (int64_t)process_user_munmap((void *)(uintptr_t)arg1,
                                                  arg2);
            if (self >= 0) {
                process_user_arena_released(self, arg1,
                                            (arg1 + arg2 + PAGE_SIZE - 1u) & ~(PAGE_SIZE - 1u));
            }
            break;
        }

        case LINUX_SYS_SHMGET:
            result = linux_sysv_shmget(arg1, arg2, arg3);
            break;

        case LINUX_SYS_SHMAT:
            result = linux_sysv_shmat(arg1, arg2, arg3);
            break;

        case LINUX_SYS_SHMCTL:
            result = linux_sysv_shmctl(arg1, arg2, arg3);
            break;

        case LINUX_SYS_SHMDT:
            result = linux_sysv_shmdt(arg1);
            break;

        case 26u: {
            int32_t self = process_get_current_pid();
            if ((arg1 & (PAGE_SIZE - 1u)) != 0u) {
                result = LINUX_EINVAL;
            } else if (arg1 >= USER_MMAP_BASE && !vma_covers(self, arg1, arg2)) {
                result = LINUX_ENOMEM;
            } else if (self < 0 || arg2 == 0u) {
                result = 0;
            } else {

                linux_mshared_flush_range(self, arg1, arg1 + arg2, 0);
                shared_file_msync(arg1, arg2);
                result = 0;
            }
            break;
        }

        case LINUX_SYS_BRK:
            result = linux_brk(arg1);
            break;

        case LINUX_SYS_RT_SIGACTION:
            result = linux_rt_sigaction(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_RT_SIGPROCMASK:
            result = linux_rt_sigprocmask(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_RT_SIGRETURN:
            result = process_signal_rt_sigreturn(saved_rsp);
            break;

        case LINUX_SYS_IOCTL: {

            if (syscall_file_process_handle((int32_t)arg1) != PROCESS_HANDLE_NONE) {
                result = linux_pidfd_ioctl((int32_t)arg1, arg2, arg3);
                break;
            }
            uint64_t ioctl_wait_gen = poll_wait_generation();
            result = syscall_ioctl_ex((int32_t)arg1, arg2, arg3);
            if (result == DRM_WOULD_BLOCK) {

                if (poll_wait_park(ioctl_wait_gen, 2u)) {
                    request_switch = 1;
                }
                request_restart = 1;
                result = 0;
                break;
            }
            if (result == ALSA_WOULD_BLOCK) {

                int32_t fl = syscall_file_get_status_flags((int32_t)arg1);
                if (fl < 0 || ((uint32_t)fl & LINUX_O_NONBLOCK) != 0u) {
                    result = LINUX_EAGAIN;
                } else {
                    if (process_sleep_current_ms(4u) == 0) {
                        request_switch = 1;
                    }
                    request_restart = 1;
                    result = 0;
                }
            }
            break;
        }

        case LINUX_SYS_READV: {
            int should_switch = 0;
            if (syscall_socket_fd_in_range((int32_t)arg1)) {
                result = linux_inet_vector(&lx_wait, (int32_t)arg1, arg2,
                                           (int32_t)arg3, 0);
                break;
            }
            result = syscall_readv((int32_t)arg1, arg2, (int32_t)arg3);

            linux_unix_block_retry(lx_gen, (int32_t)arg1, &result, &should_switch,
                                   &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_WRITEV:
            if (linux_unix_stream_blocks(&lx_wait, (int32_t)arg1, 0u)) {
                linux_io_t io;
                result = linux_io_load(&io, arg2, (uint64_t)(uint32_t)arg3);
                if (result == 0) {
                    result = linux_unix_send_resumed(&lx_wait, (int32_t)arg1,
                                                     &io, 0u);
                }
                linux_io_free(&io);
                break;
            }
            if (syscall_socket_fd_in_range((int32_t)arg1)) {
                result = linux_inet_vector(&lx_wait, (int32_t)arg1, arg2,
                                           (int32_t)arg3, 1);
                break;
            }
            if (linux_is_blocking_pipe((int32_t)arg1)) {
                int should_switch = 0;
                result = linux_pipe_write_all(num, (int32_t)arg1, arg2, arg3,
                                              lx_gen, &should_switch,
                                              &request_restart);
                if (should_switch) {
                    request_switch = 1;
                }
                break;
            }
            {
                int should_switch = 0;
                result = syscall_writev((int32_t)arg1, arg2, (int32_t)arg3);

                linux_unix_block_retry(lx_gen, (int32_t)arg1, &result,
                                       &should_switch, &request_restart);
                if (should_switch) {
                    request_switch = 1;
                }
            }
            break;

        case LINUX_SYS_ACCESS: {
            char path[256];
            int64_t rc = linux_copy_cstring(path, sizeof(path),
                                            (const char *)(uintptr_t)arg1);
            if (rc < 0) {
                result = rc;
                break;
            }
            rc = linux_resolve_path(path, sizeof(path));
            if (rc == 0) {
                rc = linux_follow_to_node(path, sizeof(path));
            }
            if (rc < 0) {
                result = rc;
                break;
            }
            result = syscall_access(path, (int32_t)arg2);
            break;
        }

        case LINUX_SYS_PIPE: {
            if (!process_user_buffer_is_valid((const void *)(uintptr_t)arg1,
                                              sizeof(int32_t) * 2u)) {
                result = LINUX_EFAULT;
                break;
            }
            int32_t fds[2];
            int32_t rc = syscall_file_pipe(fds);
            if (rc >= 0 &&
                copy_to_user_trusted((void *)(uintptr_t)arg1, fds, sizeof(fds)) != 0u) {
                result = LINUX_EFAULT;
                break;
            }
            result = rc;
            break;
        }

        case LINUX_SYS_SCHED_YIELD:
            result = 0;
            request_switch = 1;
            break;

        case LINUX_SYS_MREMAP:

            if ((arg4 & 3u) == 1u   &&
                (arg1 & (PAGE_SIZE - 1u)) == 0u &&
                (arg2 + PAGE_SIZE - 1u) / PAGE_SIZE !=
                    (arg3 + PAGE_SIZE - 1u) / PAGE_SIZE) {
                void *moved = shared_file_mremap(arg1, arg2, arg3);
                if (moved != NULL) {
                    shared_file_unmapped();
                    result = (int64_t)(uintptr_t)moved;
                    break;
                }
                moved = arg3 > arg2 ? linux_move_shared_memory(arg1, arg2, arg3) : NULL;
                if (moved != NULL) {
                    result = (int64_t)(uintptr_t)moved;
                    break;
                }
            }
            result = syscall_vm_mremap5(arg1, arg2, arg3, arg4, arg5);
            break;

        case LINUX_SYS_MINCORE:
            result = linux_mincore(arg1, arg2, arg3);
            break;

        case LINUX_SYS_MADVISE:
            result = linux_madvise(arg1, arg2, arg3);
            break;

        case LINUX_SYS_DUP:
            result = (int64_t)syscall_file_dup((int32_t)arg1);
            break;

        case LINUX_SYS_DUP2:
            result = (int64_t)syscall_file_dup2((int32_t)arg1, (int32_t)arg2);
            break;

        case LINUX_SYS_NANOSLEEP: {
            int should_switch = 0;
            result = linux_clock_nanosleep(1u, 0u, arg1, arg2, &should_switch,
                                           &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_GETITIMER:
            result = linux_getitimer(arg1, arg2);
            break;

        case LINUX_SYS_SETITIMER:
            result = linux_setitimer(arg1, arg2, arg3);
            break;

        case LINUX_SYS_ALARM:
            result = linux_alarm(arg1);
            break;

        case LINUX_SYS_TIMER_CREATE:
            result = linux_timer_create(arg1, arg2, arg3);
            break;

        case LINUX_SYS_TIMER_SETTIME:
            result = linux_timer_settime(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_TIMER_GETTIME:
            result = linux_timer_gettime(arg1, arg2);
            break;

        case LINUX_SYS_TIMER_GETOVERRUN:
            result = process_timer_overrun((int32_t)arg1);
            break;

        case LINUX_SYS_TIMER_DELETE:
            result = process_timer_delete((int32_t)arg1);
            break;

        case LINUX_SYS_GETPID:
            result = (int64_t)process_get_current_pid();
            break;

        case LINUX_SYS_SENDFILE:
            result = linux_sendfile(&lx_wait, arg1, arg2, arg3, arg4);
            if (!syscall_socket_fd_in_range((int32_t)arg1)) {
                int should_switch = 0;
                linux_unix_block_retry(lx_gen, (int32_t)arg1, &result, &should_switch,
                                       &request_restart);
                if (should_switch) {
                    request_switch = 1;
                }
            }
            break;

        case LINUX_SYS_COPY_FILE_RANGE:
            result = linux_copy_file_range(arg1, arg2, arg3, arg4, arg5, arg6);
            break;

        case LINUX_SYS_TRUNCATE:
            result = linux_truncate(arg1, (int64_t)arg2);
            break;

        case LINUX_SYS_MKNOD:
        case LINUX_SYS_MKNODAT:
            result = num == LINUX_SYS_MKNOD
                         ? linux_make_node(LINUX_AT_FDCWD_U64, arg1, (uint32_t)arg2)
                         : linux_make_node(arg1, arg2, (uint32_t)arg3);
            break;

        case LINUX_SYS_CLOCK_SETTIME:
            result = (int32_t)arg1 != 0 ? LINUX_EINVAL
                     : process_has_capability(LINUX_CAP_SYS_TIME)
                         ? syscall_clock_settime((int32_t)arg1, arg2) : LINUX_EPERM;
            break;

        case LINUX_SYS_REBOOT:
            result = linux_reboot((uint32_t)arg1, (uint32_t)arg2, (uint32_t)arg3);
            break;

        case LINUX_SYS_SETTIMEOFDAY:
            result = linux_set_time_of_day(arg1);
            break;

        case LINUX_SYS_CLONE3: {
            uint64_t clone3_flags = 0u;
            if (arg1 == 0u || arg2 < 8u ||
                copy_from_user(&clone3_flags,
                               (const void *)(uintptr_t)arg1,
                               sizeof(clone3_flags)) != 0u) {
                result = LINUX_EFAULT;
                break;
            }
            int is_process = (clone3_flags & LINUX_CLONE_THREAD) == 0u;
            linux_trace_expect_child(clone3_flags);
            if (is_process && !process_fork_hold_acquire()) {
                if (process_sleep_current_ms(1) == 0) {
                    request_switch = 1;
                }
                request_restart = 1;
                result = 0;
                break;
            }
            int should_switch = 0;
            result = linux_clone3(saved_rsp, arg1, arg2, &should_switch);
            if (is_process) {
                process_fork_hold_release();
            }
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_CLONE:
        case LINUX_SYS_FORK:
        case LINUX_SYS_VFORK: {

            uint64_t cflags = (num == LINUX_SYS_CLONE) ? arg1 : 0x11u  ;
            int is_process = (cflags & LINUX_CLONE_THREAD) == 0u;
            linux_trace_expect_child(num == LINUX_SYS_VFORK ? cflags | LINUX_CLONE_VFORK : cflags);
            if (is_process && !process_fork_hold_acquire()) {
                if (process_sleep_current_ms(1) == 0) {
                    request_switch = 1;
                }
                request_restart = 1;
                result = 0;
                break;
            }
            int should_switch = 0;
            if (num == LINUX_SYS_CLONE) {
                result = linux_clone(saved_rsp, arg1, arg2, arg3, arg4, arg5, arg3,
                                     &should_switch);
            } else {
                result = linux_clone(saved_rsp, 0x11u, 0u, 0u, 0u, 0u, 0u,
                                     &should_switch);
            }
            if (is_process) {
                process_fork_hold_release();
            }
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_EXECVE: case LINUX_SYS_EXECVEAT:
            result = num == LINUX_SYS_EXECVE
                         ? linux_execve(arg1, arg2, arg3)
                         : linux_execveat(arg1, arg2, arg3, arg4, arg5);
            if (result == 0) {
                process_trace_exec_done();
            }
            request_switch = 1;
            break;

        case LINUX_SYS_EXIT:
            if (process_is_current_thread()) {
                process_thread_exit_current((int32_t)arg1 & 0xFF);
            } else {
                process_exit_current_with_status((int32_t)arg1 & 0xFF);
            }
            result = 0;
            request_switch = 1;
            break;

        case LINUX_SYS_EXIT_GROUP:
            process_exit_current_with_status((int32_t)arg1 & 0xFF);
            process_retire_current_thread();
            result = 0;
            request_switch = 1;
            break;

        case LINUX_SYS_WAIT4: {
            int should_switch = 0;
            result = linux_wait4(arg1, arg2, arg3, arg4, &should_switch,
                                 &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_KILL:

            if ((int32_t)arg1 <= 0) {
                int32_t target = (int32_t)arg1;
                if (target < -1) {
                    target = -process_pid_from_current_view(-target);
                }
                result = (int64_t)process_signal_deliver_pgrp(target,
                                                              (int32_t)arg2);
                if (result < 0) result = -3;
            } else if (!process_may_signal((int32_t)arg1)) {
                result = LINUX_EPERM;
            } else {
                result = (int64_t)process_signal_deliver_group((int32_t)arg1,
                                                               (int32_t)arg2);
            }
            if (result == 0 &&
                ((int32_t)arg1 == process_get_current_pid() ||
                 (int32_t)arg1 == 0 || (int32_t)arg1 == -1) &&
                process_signal_maybe_self_terminate((int32_t)arg2)) {
                request_switch = 1;
            }
            break;

        case LINUX_SYS_UNAME:
            result = linux_uname(arg1);
            break;

        case LINUX_SYS_FCNTL:
            if (arg2 == LINUX_F_SETPIPE_SZ || arg2 == LINUX_F_GETPIPE_SZ) {
                result = arg2 == LINUX_F_SETPIPE_SZ && arg3 > INT32_MAX
                             ? LINUX_EINVAL
                             : syscall_file_pipe_capacity(
                                   (int32_t)arg1, arg2 == LINUX_F_GETPIPE_SZ ? 0u
                                                  : arg3 == 0u ? 1u : arg3);
                if (result == LINUX_ENOENT) {
                    result = LINUX_EBADF;
                }
                break;
            }
            result = syscall_fcntl_ex((int32_t)arg1, (int32_t)arg2, arg3);
            if (result == FILE_LOCK_BUSY && (arg2 == LINUX_F_SETLKW ||
                                             arg2 == LINUX_F_OFD_SETLKW)) {

                if (process_sleep_current_ms(LINUX_WAIT_POLL_SLICE_MS) == 0) {
                    request_switch = 1;
                }
                request_restart = 1;
                result = 0;
            }
            break;

        case LINUX_SYS_FLOCK:
            result = linux_flock((int32_t)arg1, (uint32_t)arg2);
            if (result == FILE_LOCK_BUSY && (arg2 & LINUX_LOCK_NB) == 0u) {
                if (process_sleep_current_ms(LINUX_WAIT_POLL_SLICE_MS) == 0) {
                    request_switch = 1;
                }
                request_restart = 1;
                result = 0;
            }
            break;

        case LINUX_SYS_FTRUNCATE:
            result = syscall_ftruncate((int32_t)arg1, (int64_t)arg2);

            if (result == (int64_t)OS_STATUS_ACCESS_DENIED) {
                result = -1;
            }
            break;

        case LINUX_SYS_FALLOCATE:
            result = linux_fallocate((int32_t)arg1, (uint32_t)arg2,
                                     (int64_t)arg3, (int64_t)arg4);
            break;

        case LINUX_SYS_GETCWD:
            result = linux_getcwd(arg1, arg2);
            break;

        case LINUX_SYS_CHDIR:
            result = linux_chdir(arg1);
            break;

        case LINUX_SYS_FCHDIR: {
            char dir[256];
            int32_t fd = (int32_t)arg1;
            if (syscall_file_get_dir_path(fd, dir, sizeof(dir)) != 0) {
                result = LINUX_EBADF;
            } else {
                result = (int64_t)process_set_current_cwd(dir);
            }
            break;
        }

        case LINUX_SYS_RENAME: {
            char old_path[256];
            char new_path[256];
            int64_t rc = linux_copy_cstring(old_path, sizeof(old_path),
                                            (const char *)(uintptr_t)arg1);
            if (rc < 0) {
                result = rc;
                break;
            }
            rc = linux_copy_cstring(new_path, sizeof(new_path),
                                    (const char *)(uintptr_t)arg2);
            if (rc < 0) {
                result = rc;
                break;
            }
            rc = linux_resolve_path(old_path, sizeof(old_path));
            if (rc >= 0) {
                rc = linux_resolve_path(new_path, sizeof(new_path));
            }
            if (rc < 0) {
                result = rc;
                break;
            }
            result = linux_rename_node(old_path, new_path);
            break;
        }

        case LINUX_SYS_MKDIR: {
            char path[256];
            int64_t rc = linux_copy_cstring(path, sizeof(path),
                                            (const char *)(uintptr_t)arg1);
            if (rc < 0) {
                result = rc;
                break;
            }
            rc = linux_resolve_path(path, sizeof(path));
            if (rc < 0) {
                result = rc;
                break;
            }
            result = linux_make_directory(path, arg2);
            break;
        }

        case LINUX_SYS_LINK:
        case LINUX_SYS_LINKAT: {
            uint64_t old_ptr = (num == LINUX_SYS_LINK) ? arg1 : arg2;
            uint64_t new_ptr = (num == LINUX_SYS_LINK) ? arg2 : arg4;
            char old_path[256];
            char new_path[256];
            int64_t rc = linux_copy_cstring(old_path, sizeof(old_path),
                                            (const char *)(uintptr_t)old_ptr);
            if (rc < 0) { result = rc; break; }
            rc = linux_copy_cstring(new_path, sizeof(new_path),
                                    (const char *)(uintptr_t)new_ptr);
            if (rc < 0) { result = rc; break; }
            const uint64_t here = (uint64_t)(int64_t)LINUX_AT_FDCWD;
            const bool at = num == LINUX_SYS_LINKAT;
            if (at && (arg5 & ~(uint64_t)LINUX_AT_SYMLINK_FOLLOW) != 0u) {
                result = LINUX_EINVAL;
                break;
            }
            rc = linux_resolve_at(at ? arg1 : here, old_path, sizeof(old_path));
            if (rc >= 0) {
                rc = linux_resolve_at(at ? arg3 : here, new_path, sizeof(new_path));
            }
            if (rc >= 0 && at && (arg5 & LINUX_AT_SYMLINK_FOLLOW) != 0u) {
                rc = linux_follow_to_node(old_path, sizeof(old_path));
            }
            if (rc < 0) { result = rc; break; }
            result = linux_parent_error(new_path);
            if (result == 0) {
                result = (int64_t)syscall_file_link(old_path, new_path);
            }
            break;
        }

        case LINUX_SYS_RMDIR: {
            char path[256];
            int64_t rc = linux_copy_cstring(path, sizeof(path),
                                            (const char *)(uintptr_t)arg1);
            if (rc < 0) {
                result = rc;
                break;
            }
            rc = linux_resolve_path(path, sizeof(path));
            if (rc < 0) {
                result = rc;
                break;
            }
            result = linux_remove_resolved(path, true);
            break;
        }

        case LINUX_SYS_CREAT:
            result = linux_open_path(arg1, LINUX_O_CREAT | LINUX_O_TRUNC | LINUX_O_WRONLY, arg2);
            break;

        case LINUX_SYS_UNLINK: {
            char path[256];
            int64_t rc = linux_copy_cstring(path, sizeof(path),
                                            (const char *)(uintptr_t)arg1);
            if (rc < 0) {
                result = rc;
                break;
            }
            rc = linux_resolve_path(path, sizeof(path));
            if (rc < 0) {
                result = rc;
                break;
            }
            result = linux_remove_resolved(path, false);
            break;
        }

        case LINUX_SYS_READLINK:
            result = linux_readlink(arg1, arg2, arg3);
            break;

        case LINUX_SYS_SYMLINK:
            result = linux_symlink_at(arg1, (uint64_t)LINUX_AT_FDCWD, arg2);
            break;

        case LINUX_SYS_SYMLINKAT:

            result = linux_symlink_at(arg1, arg2, arg3);
            break;

        case LINUX_SYS_GETTIMEOFDAY:
            result = linux_gettimeofday(arg1);
            break;

        case LINUX_SYS_GETRLIMIT:
            result = syscall_prlimit64(0u, arg1, 0u, arg2);
            break;

        case LINUX_SYS_SYSINFO:
            result = linux_sysinfo(arg1);
            break;

        case LINUX_SYS_GETUID:
        case LINUX_SYS_GETGID:
        case LINUX_SYS_GETEUID:
        case LINUX_SYS_GETEGID: {
            process_ids_t ids = {0};
            (void)process_get_ids(process_get_current_pid(), &ids);
            const uint32_t *const group = num == LINUX_SYS_GETUID || num == LINUX_SYS_GETEUID
                                              ? ids.uid : ids.gid;
            result = (int64_t)group[num == LINUX_SYS_GETEUID || num == LINUX_SYS_GETEGID];
            break;
        }

        case LINUX_SYS_GETPPID:
            result = (int64_t)process_getppid();
            break;

        case LINUX_SYS_STATFS: {
            char path[256];
            int64_t rc = linux_copy_cstring(path, sizeof(path),
                                            (const char *)(uintptr_t)arg1);
            if (rc < 0) {
                result = rc;
                break;
            }
            result = linux_statfs(arg1, arg2);
            break;
        }

        case LINUX_SYS_SETXATTR ... LINUX_SYS_FREMOVEXATTR:
            result = linux_xattr((uint32_t)num, arg1);
            break;

        case LINUX_SYS_FSTATFS:
            result = linux_fstatfs(arg1, arg2);
            break;

        case LINUX_SYS_SIGALTSTACK:
            result = linux_sigaltstack(arg1, arg2);
            break;

        case LINUX_SYS_PRCTL:
            result = linux_prctl(arg1, arg2, arg3, arg4, arg5);
            break;

        case LINUX_SYS_ARCH_PRCTL:
            result = syscall_arch_prctl(arg1, arg2);
            break;

        case LINUX_SYS_SETRLIMIT:
            result = syscall_prlimit64(0u, arg1, arg2, 0u);
            break;

        case LINUX_SYS_GETTID:
            result = syscall_gettid();
            break;

        case LINUX_SYS_TKILL:
            if (!process_may_signal((int32_t)arg1)) {
                result = LINUX_EPERM;
                break;
            }
            result = (int64_t)process_signal_deliver((int32_t)arg1,
                                                     (int32_t)arg2);
            if (result == 0 && (int32_t)arg1 == process_get_current_pid() &&
                process_signal_maybe_self_terminate((int32_t)arg2)) {
                request_switch = 1;
            }
            break;

        case LINUX_SYS_TIME:
            result = linux_realtime_seconds();
            break;

        case LINUX_SYS_FUTEX: {

            uint64_t futex_cmd = arg2 & 0x7fULL;
            uint64_t futex_timeout = arg4;
            int futex_done = 0;
            int futex_restart = 0;

            if ((futex_cmd == 0u || futex_cmd == 9u) &&
                syscall_futex_linux_resume(arg1, &result, &futex_restart)) {
                futex_done = 1;
            }
            if (!futex_done && (futex_cmd == 0u || futex_cmd == 9u) && arg4 != 0u) {
                struct { int64_t tv_sec; int64_t tv_nsec; } ts;
                if (copy_from_user(&ts, (const void *)(uintptr_t)arg4, sizeof(ts)) != 0u) {
                    result = LINUX_EFAULT;
                    futex_done = 1;
                } else if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000LL) {
                    result = LINUX_EINVAL;
                    futex_done = 1;
                } else {
                    int64_t ns = ts.tv_sec * 1000000000LL + ts.tv_nsec;
                    if (futex_cmd == 9u) {
                        int64_t now = (arg2 & 0x100u) != 0u
                            ? clock_realtime_ns()
                            : (int64_t)timer_monotonic_ns();
                        ns -= now;
                    }
                    if (ns <= 0) {

                        int32_t cur = 0;
                        if (copy_from_user(&cur, (const void *)(uintptr_t)arg1, sizeof(cur)) != 0u) {
                            result = LINUX_EFAULT;
                        } else {
                            result = (cur != (int32_t)arg3) ? LINUX_EAGAIN : -110LL  ;
                        }
                        futex_done = 1;
                    } else {
                        futex_timeout = (uint64_t)ns;
                    }
                }
            }
            if (!futex_done && (futex_cmd == 0u || futex_cmd == 9u)) {
                result = syscall_futex_wait_linux(
                    arg1, (int32_t)arg3, futex_timeout,
                    futex_cmd == 9u ? (uint32_t)arg6 : 0xFFFFFFFFu,
                    &futex_restart, (arg2 & 0x80u) == 0u  );
            } else if (!futex_done &&
                       (futex_cmd == 6u || futex_cmd == 13u || futex_cmd == 8u)) {

                result = syscall_futex_lock_pi_linux(arg1, futex_cmd == 8u,
                                                     &futex_restart);
            } else if (!futex_done) {
                result = syscall_futex(arg1, arg2, arg3, futex_timeout, arg5, arg6);
            }
            if (futex_restart) {
                request_restart = 1;
                request_switch = 1;
                break;
            }
            uint64_t command = arg2 & 0x7fULL;

            if (result == 0 &&
                (command == 0u || command == 9u ||
                 command == 6u || command == 13u)) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_SCHED_SETAFFINITY:
            result = linux_sched_setaffinity(arg1, arg2, arg3);
            if (result == 0) {
                request_switch = 1;
            }
            break;

        case LINUX_SYS_SCHED_GETAFFINITY:
            result = linux_sched_getaffinity(arg1, arg2, arg3);
            break;

        case LINUX_SYS_GETDENTS64:
            result = linux_getdents64((int32_t)arg1, arg2, arg3);
            break;

        case LINUX_SYS_SET_TID_ADDRESS:
            result = syscall_set_tid_address(arg1);
            break;

        case LINUX_SYS_CLOCK_GETTIME:
            result = syscall_clock_gettime((int32_t)arg1, arg2);
            break;

        case LINUX_SYS_CLOCK_GETRES:
            result = syscall_clock_getres((int32_t)arg1, arg2);
            break;

        case LINUX_SYS_EPOLL_WAIT: {
            int should_switch = 0;
            result = linux_epoll_wait(arg1, arg2, arg3, arg4, &should_switch,
                                      &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_EPOLL_CTL:
            result = (int32_t)arg2 == LINUX_EPOLL_CTL_ADD &&
                             syscall_file_never_changes_readiness((int32_t)arg3)
                         ? LINUX_EPERM
                         : linux_epoll_ctl(arg1, arg2, arg3, arg5, arg4);
            break;

        case LINUX_SYS_RT_SIGQUEUEINFO:
        case LINUX_SYS_RT_TGSIGQUEUEINFO: {
            const bool tg = num == LINUX_SYS_RT_TGSIGQUEUEINFO;
            uint8_t raw[32];
            if (copy_from_user(raw, (const void *)(uintptr_t)(tg ? arg4 : arg3),
                               sizeof(raw)) != 0u) {
                result = LINUX_EFAULT;
                break;
            }
            process_siginfo_t sent;
            memcpy(&sent.code, raw + 8, sizeof(sent.code));
            memcpy(&sent.pid, raw + 16, sizeof(sent.pid));
            memcpy(&sent.uid, raw + 20, sizeof(sent.uid));
            memcpy(&sent.value, raw + 24, sizeof(sent.value));
            if ((sent.code >= 0 || sent.code == PROCESS_SI_TKILL) &&
                (int32_t)arg1 != process_get_current_pid()) {
                result = LINUX_EPERM;
                break;
            }
            int32_t signum = (int32_t)(tg ? arg3 : arg2);
            if (signum < 0 || signum >= (int32_t)PROCESS_SIGNAL_MAX) {
                result = LINUX_EINVAL;
                break;
            }
            int32_t target = (int32_t)arg1;
            if (tg) {
                if (!process_signal_validate_group(target, (int32_t)arg2)) {
                    result = LINUX_ESRCH;
                    break;
                }
                target = (int32_t)arg2;
            } else if (target <= 0) {
                result = LINUX_ESRCH;
                break;
            }
            if (!process_may_signal(target)) {
                result = LINUX_EPERM;
                break;
            }
            if (signum == 0) {
                result = 0;
                break;
            }
            result = (int64_t)process_signal_send(target, signum, &sent, tg ? 0 : 1);
            if (result == 0 && target == process_get_current_pid() &&
                process_signal_maybe_self_terminate(signum)) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_TGKILL: {
            int32_t tgid = (int32_t)arg1;
            int32_t tid = (int32_t)arg2;
            int32_t signum = (int32_t)arg3;
            if (!process_signal_validate_group(tgid, tid)) {
                result = LINUX_ESRCH;
                break;
            }
            if (!process_may_signal(tid)) {
                result = LINUX_EPERM;
                break;
            }
            if (signum == 0) {
                result = 0;
                break;
            }
            if (signum < 0 || signum >= (int32_t)PROCESS_SIGNAL_MAX) {
                result = LINUX_EINVAL;
                break;
            }
            result = (int64_t)process_signal_deliver(tid, signum);
            if (result == 0 && tid == process_get_current_pid() &&
                process_signal_maybe_self_terminate(signum)) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_OPENAT: {

            char oa_path[256];
            int64_t rc = linux_copy_cstring(oa_path, sizeof(oa_path),
                                            (const char *)(uintptr_t)arg2);
            if (rc < 0) { result = rc; break; }
            const bool folder = linux_names_folder(oa_path);
            rc = linux_resolve_at(arg1, oa_path, sizeof(oa_path));
            if (rc < 0) { result = rc; break; }
            result = folder && (arg3 & LINUX_O_CREAT) != 0u
                         ? LINUX_EISDIR
                         : linux_open_resolved(oa_path, folder ? arg3 | LINUX_O_DIRECTORY : arg3,
                                               arg4);
            break;
        }

        case LINUX_SYS_OPENAT2:
            result = linux_openat2(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_SET_ROBUST_LIST:
            result = (int64_t)process_set_robust_list(arg1, arg2);
            break;

        case LINUX_SYS_READLINKAT:
            result = linux_readlinkat(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_TIMERFD_CREATE: {

            int32_t clockid = (int32_t)arg1;
            if (clockid != 0 && clockid != 1 && clockid != 7 &&
                clockid != 8 && clockid != 9) {
                result = LINUX_EINVAL;
                break;
            }
            if ((arg2 & ~(uint64_t)LINUX_O_NONBLOCK) != 0u) {
                result = LINUX_EINVAL;
                break;
            }
            result = (int64_t)syscall_file_create_timerfd(clockid == 0 ||
                                                          clockid == 8);
            if (result >= 0) {
                (void)syscall_file_set_status_flags((int32_t)result, (uint32_t)arg2);
            }
            break;
        }

        case LINUX_SYS_TIMERFD_SETTIME: {
            typedef struct { int64_t sec; int64_t nsec; } lx_timespec_t;
            struct { lx_timespec_t interval; lx_timespec_t value; } spec, old;
            if ((arg2 & ~(uint64_t)3u) != 0u) {
                result = LINUX_EINVAL;
                break;
            }
            if (copy_from_user(&spec, (const void *)(uintptr_t)arg3,
                               sizeof(spec)) != 0u) {
                result = LINUX_EFAULT;
                break;
            }
            if (spec.value.sec < 0 || spec.interval.sec < 0 ||
                spec.value.nsec < 0 || spec.value.nsec >= 1000000000LL ||
                spec.interval.nsec < 0 || spec.interval.nsec >= 1000000000LL) {
                result = LINUX_EINVAL;
                break;
            }
            if (arg4 != 0u) {
                uint64_t vs = 0, vn = 0, is = 0, in = 0;
                result = (int64_t)syscall_file_timerfd_gettime(
                    (int32_t)arg1, &vs, &vn, &is, &in);
                if (result != 0) break;
                old.interval.sec = (int64_t)is;
                old.interval.nsec = (int64_t)in;
                old.value.sec = (int64_t)vs;
                old.value.nsec = (int64_t)vn;
                if (copy_to_user((void *)(uintptr_t)arg4, &old,
                                 sizeof(old)) != 0u) {
                    result = LINUX_EFAULT;
                    break;
                }
            }
            result = (int64_t)syscall_file_timerfd_settime(
                (int32_t)arg1,
                (arg2 & 1u) != 0u ? SYSCALL_FILE_TIMERFD_ABSTIME : 0u,
                (uint64_t)spec.value.sec, (uint64_t)spec.value.nsec,
                (uint64_t)spec.interval.sec, (uint64_t)spec.interval.nsec);
            break;
        }

        case LINUX_SYS_TIMERFD_GETTIME: {
            uint64_t value_sec = 0;
            uint64_t value_nsec = 0;
            uint64_t interval_sec = 0;
            uint64_t interval_nsec = 0;
            result = (int64_t)syscall_file_timerfd_gettime(
                (int32_t)arg1, &value_sec, &value_nsec,
                &interval_sec, &interval_nsec);
            if (result == 0) {
                struct {
                    int64_t interval_sec;
                    int64_t interval_nsec;
                    int64_t value_sec;
                    int64_t value_nsec;
                } cur = {
                    (int64_t)interval_sec, (int64_t)interval_nsec,
                    (int64_t)value_sec, (int64_t)value_nsec,
                };
                if (copy_to_user((void *)(uintptr_t)arg2, &cur,
                                 sizeof(cur)) != 0u) {
                    result = LINUX_EFAULT;
                }
            }
            break;
        }

        case LINUX_SYS_SIGNALFD4: {
            if (arg3 != sizeof(uint64_t)) {
                result = LINUX_EINVAL;
                break;
            }
            uint64_t mask = 0;
            if (copy_from_user(&mask, (const void *)(uintptr_t)arg2,
                               sizeof(mask)) != 0u) {
                result = LINUX_EFAULT;
                break;
            }
            if ((arg4 & ~(uint64_t)LINUX_O_NONBLOCK) != 0u) {
                result = LINUX_EINVAL;
                break;
            }
            if ((int32_t)arg1 != -1) {
                result = (int64_t)syscall_file_signalfd_set_mask((int32_t)arg1, mask);
                break;
            }
            result = (int64_t)syscall_file_create_signalfd(mask);
            if (result >= 0) {
                (void)syscall_file_set_status_flags((int32_t)result, (uint32_t)arg4);
            }
            break;
        }

        case LINUX_SYS_MEMFD_CREATE: {

            const uint64_t mfd_known = 0x1u | 0x2u | 0x4u | 0x8u | 0x10u;
            if ((arg2 & ~mfd_known) != 0u) {
                result = LINUX_EINVAL;
                break;
            }
            result = (int64_t)syscall_file_create_memfd(
                (const char *)(uintptr_t)arg1);
            if (result >= 0 && (arg2 & 0x1u) != 0u) {
                (void)syscall_file_set_descriptor_flags((int32_t)result,
                                                        LINUX_FD_CLOEXEC);
            }
        }
            break;

        case LINUX_SYS_STATX:
            result = linux_statx(arg1, arg2, arg3, arg4, arg5);
            break;

        case LINUX_SYS_UTIMENSAT:
            result = linux_utimensat(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_RSEQ:
            result = linux_rseq(arg1, arg2, arg3, (uint32_t)arg4);
            break;

        case LINUX_SYS_EVENTFD:
            result = (int64_t)syscall_eventfd(arg1, 0u);
            break;

        case LINUX_SYS_EVENTFD2: {

            const uint64_t efd_known = 0x1u | 0x800u | 0x80000u;
            if ((arg2 & ~efd_known) != 0u) {
                result = LINUX_EINVAL;
                break;
            }
            result = (int64_t)syscall_eventfd(arg1, arg2);
            break;
        }

        case LINUX_SYS_EPOLL_CREATE1:
            result = (int64_t)syscall_epoll_create(arg1);
            break;

        case LINUX_SYS_PRLIMIT64:
            result = syscall_prlimit64(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_GETCPU:
            result = linux_getcpu(arg1, arg2);
            break;

        case LINUX_SYS_GETRANDOM:
            result = syscall_getrandom(arg1, arg2, arg3);
            break;

        case LINUX_SYS_SOCKET:
            result = linux_socket_create(arg1, arg2, arg3);
            break;

        case LINUX_SYS_SOCKETPAIR:
            result = linux_socketpair(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_BIND:
            result = linux_socket_bind(arg1, arg2, arg3);
            break;

        case LINUX_SYS_CONNECT:
            result = linux_socket_connect(arg1, arg2, arg3);
            if ((result == LINUX_EINPROGRESS || result == LINUX_EALREADY) &&
                syscall_socket_fd_in_range((int32_t)arg1) &&
                !syscall_socket_is_nonblocking((int32_t)arg1)) {
                result = linux_socket_wait(&lx_wait, (int32_t)arg1, 1)
                             ? 0 : LINUX_EINPROGRESS;
            }
            break;

        case LINUX_SYS_LISTEN:
            if (unix_socket_fd_in_range((int32_t)arg1)) {
                result = unix_socket_listen((int32_t)arg1, (int32_t)arg2);
            } else {
                result = (int64_t)syscall_socket_listen_with_backlog(
                    (int32_t)arg1, (int32_t)arg2);
            }
            break;

        case LINUX_SYS_ACCEPT:
        case 288u:
            if (num == LINUX_SYS_ACCEPT) {
                result = linux_socket_accept(arg1, arg2, arg3);
            } else if ((arg4 & ~(uint64_t)LINUX_ACCEPT4_FLAGS) != 0u) {
                result = LINUX_EINVAL;
            } else {
                result = linux_socket_accept4(arg1, arg2, arg3, arg4);
            }
            if (result == LINUX_EAGAIN &&
                !(unix_socket_fd_in_range((int32_t)arg1)
                      ? unix_socket_is_nonblock((int32_t)arg1)
                      : syscall_socket_is_nonblocking((int32_t)arg1)) &&
                linux_socket_wait(&lx_wait, (int32_t)arg1, 0)) {
                result = 0;
            }
            break;

        case LINUX_SYS_SENDTO:
            result = linux_socket_sendto(&lx_wait, arg1, arg2, arg3, arg4,
                                         arg5, arg6);
            break;

        case LINUX_SYS_RECVFROM:
            result = linux_socket_recvfrom(&lx_wait, arg1, arg2, arg3, arg4,
                                           arg5, arg6);
            break;

        case LINUX_SYS_SENDMSG:
        case LINUX_SYS_RECVMSG: {
            const int32_t sock = (int32_t)arg1;
            const int sending = num == LINUX_SYS_SENDMSG;
            if (syscall_socket_fd_in_range(sock)) {
                result = sending ? linux_inet_sendmsg(&lx_wait, arg1, arg2, arg3)
                                 : linux_inet_recvmsg(&lx_wait, arg1, arg2, arg3);
                break;
            }
            if (!process_user_buffer_is_valid((const void *)(uintptr_t)arg2,
                                              56u)) {
                result = LINUX_EFAULT;
                break;
            }
            if (sending) {
                result = linux_unix_sendmsg(&lx_wait, sock, arg2, arg3);
                break;
            }
            result = linux_unix_recvmsg(sock, arg2, arg3);
            if (result == LINUX_EAGAIN && (arg3 & LINUX_MSG_DONTWAIT) == 0u &&
                !unix_socket_is_nonblock(sock) &&
                linux_socket_wait(&lx_wait, sock, 0)) {
                result = 0;
            }
            break;
        }

        case LINUX_SYS_SHUTDOWN:
            if (unix_socket_fd_in_range((int32_t)arg1)) {
                result = unix_socket_shutdown((int32_t)arg1, (int32_t)arg2);
            } else {
                result = (int64_t)syscall_socket_shutdown((int32_t)arg1,
                                                          (int32_t)arg2);
            }
            break;

        case LINUX_SYS_SETSOCKOPT:
            result = linux_socket_setsockopt(arg1, arg2, arg3, arg4, arg5);
            break;

        case LINUX_SYS_GETSOCKOPT:
            result = linux_socket_getsockopt(arg1, arg2, arg3, arg4, arg5);
            break;

        case LINUX_SYS_GETSOCKNAME:
            result = linux_getsockname_common(arg1, arg2, arg3, 0);
            break;

        case LINUX_SYS_GETPEERNAME:
            result = linux_getsockname_common(arg1, arg2, arg3, 1);
            break;

        case LINUX_SYS_PREAD64:
            result = linux_pread64(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_PWRITE64:
            result = linux_pwrite64(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_PREADV:
        case LINUX_SYS_PWRITEV:
            result = linux_vector_at(arg1, arg2, arg3, arg4, 0u, num == LINUX_SYS_PWRITEV);
            break;

        case LINUX_SYS_PREADV2:
        case LINUX_SYS_PWRITEV2:
            result = linux_vector_at(arg1, arg2, arg3, arg4, arg6, num == LINUX_SYS_PWRITEV2);
            break;

        case LINUX_SYS_BPF:
            result = linux_bpf(arg1, arg2, arg3);
            break;
        case LINUX_SYS_MBIND:
            result = linux_mbind(arg1, arg2, arg3, arg4, arg5, arg6);
            break;
        case LINUX_SYS_SET_MEMPOLICY:
            result = linux_set_mempolicy(arg1, arg2, arg3);
            break;
        case LINUX_SYS_GET_MEMPOLICY:
            result = linux_get_mempolicy(arg1, arg2, arg3, arg4, arg5);
            break;
        case LINUX_SYS_MIGRATE_PAGES:
            result = linux_migrate_pages(arg1, arg2, arg3, arg4);
            break;
        case LINUX_SYS_MOVE_PAGES:
            result = linux_move_pages(arg1, arg2, arg3, arg4, arg5, arg6);
            break;
        case LINUX_SYS_SET_HOME_NODE:
            result = linux_set_home_node(arg1, arg2, arg3, arg4);
            break;
        case LINUX_SYS_PERF_EVENT_OPEN:
            result = linux_perf_event_open(arg1, arg2, arg3, arg4, arg5);
            break;

        case LINUX_SYS_IO_URING_SETUP:
            result = linux_uring_setup(arg1, arg2);
            break;

        case LINUX_SYS_IO_URING_ENTER:
            result = linux_uring_enter(arg1, arg2, arg3, arg4, arg5, arg6);
            break;

        case LINUX_SYS_IO_URING_REGISTER:
            result = linux_uring_register(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_PIPE2:
            result = linux_pipe2(arg1, arg2);
            break;

        case LINUX_SYS_DUP3:
            result = linux_dup3(arg1, arg2, arg3);
            break;

        case LINUX_SYS_FACCESSAT:
        case LINUX_SYS_FACCESSAT2:
            result = linux_faccessat(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_CLOCK_NANOSLEEP: {
            int should_switch = 0;
            result = linux_clock_nanosleep(arg1, arg2, arg3, arg4, &should_switch,
                                           &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_EPOLL_PWAIT: {

            int should_switch = 0;
            result = linux_epoll_wait(arg1, arg2, arg3, arg4, &should_switch,
                                      &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_EPOLL_PWAIT2: {

            int should_switch = 0;
            uint64_t timeout_ms = 0;
            if (arg4 != 0u) {
                struct { int64_t sec; int64_t nsec; } ts;
                if (copy_from_user(&ts, (const void *)(uintptr_t)arg4,
                                   sizeof(ts)) == 0u && ts.sec >= 0 &&
                    ts.nsec >= 0) {
                    timeout_ms = (uint64_t)ts.sec * 1000u +
                                 ((uint64_t)ts.nsec + 999999u) / 1000000u;
                }
            }
            result = linux_epoll_wait(arg1, arg2, arg3, timeout_ms,
                                      &should_switch, &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_SELECT: {

            int should_switch = 0;
            int64_t timeout_ms = -1;
            if (arg5 != 0u) {
                struct { int64_t sec; int64_t usec; } tv;
                if (copy_from_user(&tv, (const void *)(uintptr_t)arg5,
                                   sizeof(tv)) != 0u) {
                    result = LINUX_EFAULT;
                    break;
                }
                timeout_ms = (tv.sec >= 0 && tv.usec >= 0)
                                 ? (tv.sec * 1000 + (tv.usec + 999) / 1000)
                                 : 0;
            }
            result = linux_select_common(arg1, arg2, arg3, arg4, timeout_ms,
                                         &should_switch, &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_PSELECT6: {

            int should_switch = 0;
            int64_t timeout_ms = -1;
            if (arg5 != 0u) {
                struct { int64_t sec; int64_t nsec; } ts;
                if (copy_from_user(&ts, (const void *)(uintptr_t)arg5,
                                   sizeof(ts)) != 0u) {
                    result = LINUX_EFAULT;
                    break;
                }
                timeout_ms = (ts.sec >= 0 && ts.nsec >= 0)
                                 ? (ts.sec * 1000 + (ts.nsec + 999999) / 1000000)
                                 : 0;
            }
            result = linux_select_common(arg1, arg2, arg3, arg4, timeout_ms,
                                         &should_switch, &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_POLL: {
            int should_switch = 0;
            result = linux_poll_common(arg1, arg2, (int64_t)(int32_t)arg3,
                                       &should_switch, &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_PPOLL: {
            int should_switch = 0;
            result = linux_ppoll(arg1, arg2, arg3, &should_switch,
                                 &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_WAITID: {
            int should_switch = 0;
            result = linux_waitid(arg1, arg2, arg3, arg4, arg5, &should_switch,
                                  &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_GETRUSAGE:
            result = linux_getrusage(arg1, arg2);
            break;

        case LINUX_SYS_TIMES:
            result = linux_times(arg1);
            break;

        case LINUX_SYS_SENDMMSG:
            result = linux_sendmmsg(&lx_wait, arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_RECVMMSG:
            result = linux_recvmmsg(&lx_wait, arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_INOTIFY_INIT:
        case LINUX_SYS_INOTIFY_INIT1:
            result = linux_inotify_init(num == LINUX_SYS_INOTIFY_INIT1 ? arg1 : 0u);
            break;

        case LINUX_SYS_INOTIFY_ADD_WATCH:
            result = linux_inotify_add_watch(arg1, arg2, arg3);
            break;

        case LINUX_SYS_INOTIFY_RM_WATCH:
            result = linux_inotify_rm_watch(arg1, arg2);
            break;

        case LINUX_SYS_PERSONALITY:
            result = (int64_t)process_get_personality();
            if ((uint32_t)arg1 != LINUX_PERSONALITY_QUERY) {
                process_set_personality((uint32_t)arg1);
            }
            break;

        case LINUX_SYS_GETPGID:
            result = (int64_t)process_get_pgid((int32_t)arg1);
            if (result < 0) result = -3;
            break;
        case LINUX_SYS_GETPGRP:
            result = (int64_t)process_get_pgid(0);
            break;
        case LINUX_SYS_GETSID:
            result = (int64_t)process_get_sid((int32_t)arg1);
            if (result < 0) result = -3;
            break;

        case LINUX_SYS_SETPGID:
            result = (int64_t)process_set_pgid((int32_t)arg1, (int32_t)arg2);
            break;

        case LINUX_SYS_SETSID:
            result = (int64_t)process_setsid();
            break;

        case LINUX_SYS_UMASK:
            result = (int64_t)process_set_umask((uint32_t)arg1);
            break;

        case LINUX_SYS_FSYNC:
        case LINUX_SYS_FDATASYNC:
        case LINUX_SYS_FADVISE64:
        case LINUX_SYS_MUNLOCKALL:
            result = 0;
            break;

        case LINUX_SYS_MLOCK:
        case LINUX_SYS_MLOCK2:
            result = num == LINUX_SYS_MLOCK2 && (arg3 & ~1ull) != 0u
                         ? LINUX_EINVAL
                         : linux_mlock(arg1, arg2, true,
                                       num == LINUX_SYS_MLOCK || arg3 == 0u);
            break;

        case LINUX_SYS_MUNLOCK:
            result = linux_mlock(arg1, arg2, false, false);
            break;

        case LINUX_SYS_MLOCKALL:
            result = arg1 == 0u || (arg1 & ~7ull) != 0u || arg1 == 4u
                         ? LINUX_EINVAL : 0;
            break;

        case LINUX_SYS_CHMOD:
        case LINUX_SYS_FCHMODAT:
            result = linux_chmod_at(num == LINUX_SYS_CHMOD ? LINUX_AT_FDCWD_U64 : arg1,
                                    num == LINUX_SYS_CHMOD ? arg1 : arg2,
                                    num == LINUX_SYS_CHMOD ? arg2 : arg3);
            break;

        case LINUX_SYS_FCHMOD:
            result = linux_fchmod((int32_t)arg1, arg2);
            break;

        case LINUX_SYS_FCHOWN:
            result = linux_fchown((int32_t)arg1, (uint32_t)arg2, (uint32_t)arg3);
            break;

        case LINUX_SYS_CHOWN:
        case LINUX_SYS_LCHOWN:
            result = linux_chown_at(LINUX_AT_FDCWD_U64, arg1, (uint32_t)arg2,
                                    (uint32_t)arg3,
                                    num == LINUX_SYS_LCHOWN ? LINUX_AT_SYMLINK_NOFOLLOW
                                                            : 0u);
            break;

        case LINUX_SYS_FCHOWNAT:
            result = linux_chown_at(arg1, arg2, (uint32_t)arg3, (uint32_t)arg4, arg5);
            break;

        case LINUX_SYS_SETGROUPS:
            result = linux_setgroups(arg1, arg2);
            break;

        case LINUX_SYS_SYSLOG:
            result = 0;
            break;

        case LINUX_SYS_SYNC:
        case LINUX_SYS_SYNCFS:
            vfs_sync();
            result = 0;
            break;

        case LINUX_SYS_MEMBARRIER:

            result = (arg1 == 0u) ? (int64_t)((1 << 1) | (1 << 3)) : 0;
            break;

        case LINUX_SYS_SETUID:
        case LINUX_SYS_SETGID:
        case LINUX_SYS_SETREUID:
        case LINUX_SYS_SETREGID:
        case LINUX_SYS_SETRESUID:
        case LINUX_SYS_SETRESGID: {

            bool is_uid = num == LINUX_SYS_SETUID || num == LINUX_SYS_SETREUID ||
                          num == LINUX_SYS_SETRESUID;
            const bool is_one = num == LINUX_SYS_SETUID || num == LINUX_SYS_SETGID;
            const bool is_three = num == LINUX_SYS_SETRESUID || num == LINUX_SYS_SETRESGID;
            const process_id_call_t kind = is_one ? PROCESS_IDS_ONE
                                                  : is_three ? PROCESS_IDS_THREE : PROCESS_IDS_TWO;
            result = is_one && (uint32_t)arg1 == LINUX_ID_KEEP
                ? LINUX_EINVAL
                : process_linux_set_ids(kind, is_uid, (uint32_t)arg1,
                                        (uint32_t)(is_one ? arg1 : arg2),
                                        is_three ? (uint32_t)arg3 : LINUX_ID_KEEP) == 0
                    ? 0 : LINUX_EPERM;
            break;
        }

        case LINUX_SYS_SETFSUID:
        case LINUX_SYS_SETFSGID:
            result = (int64_t)process_set_file_id(num == LINUX_SYS_SETFSUID, (uint32_t)arg1);
            break;

        case LINUX_SYS_GETRESUID:
        case LINUX_SYS_GETRESGID: {
            process_ids_t held = {0};
            (void)process_get_ids(process_get_current_pid(), &held);
            const uint32_t *const ids = num == LINUX_SYS_GETRESUID ? held.uid : held.gid;
            if ((arg1 != 0u &&
                 copy_to_user((void *)(uintptr_t)arg1, &ids[0], 4u) != 0u) ||
                (arg2 != 0u &&
                 copy_to_user((void *)(uintptr_t)arg2, &ids[1], 4u) != 0u) ||
                (arg3 != 0u &&
                 copy_to_user((void *)(uintptr_t)arg3, &ids[2], 4u) != 0u)) {
                result = LINUX_EFAULT;
            } else {
                result = 0;
            }
            break;
        }

        case LINUX_SYS_GETGROUPS:
            result = linux_getgroups(arg1, arg2);
            break;

        case LINUX_SYS_GETPRIORITY: {
            int nice = 0;
            result = linux_priority_target(arg1, &arg2);
            if (result == 0) {
                result = process_get_nice((int)arg1, (uint32_t)arg2, &nice);
            }
            if (result == 0) {
                result = 20 - nice;
            }
            break;
        }

        case LINUX_SYS_SETPRIORITY:
            result = linux_priority_target(arg1, &arg2);
            if (result == 0) {
                const int64_t asked = (int64_t)(int32_t)arg3;
                const int nice = asked < -20 ? -20 : (asked > 19 ? 19 : (int)asked);
                result = process_set_nice((int)arg1, (uint32_t)arg2, nice);
            }
            break;

        case LINUX_SYS_SCHED_GETSCHEDULER: {
            int32_t tid = (int32_t)arg1 == 0 ? process_get_current_tid()
                                             : process_pid_from_current_view((int32_t)arg1);
            uint8_t pol = 0;
            result = process_get_rt_policy(tid, &pol, NULL) < 0 ? -3
                                                               : (int64_t)pol;
            break;
        }

        case LINUX_SYS_SCHED_SETSCHEDULER:
        case LINUX_SYS_SCHED_SETPARAM: {
            int32_t tid = (int32_t)arg1 == 0 ? process_get_current_tid()
                                             : process_pid_from_current_view((int32_t)arg1);
            uint64_t param_ptr = num == LINUX_SYS_SCHED_SETPARAM ? arg2 : arg3;
            int32_t prio = 0;
            if (param_ptr != 0u &&
                copy_from_user(&prio, (const void *)(uintptr_t)param_ptr,
                               sizeof(prio)) != 0u) {
                result = LINUX_EFAULT;
                break;
            }
            uint8_t pol;
            if (num == LINUX_SYS_SCHED_SETPARAM) {
                uint8_t cur = 0;
                if (process_get_rt_policy(tid, &cur, NULL) < 0) {
                    result = -3;
                    break;
                }
                pol = cur;
            } else {
                uint32_t want = (uint32_t)arg2 & ~0x40000000u;
                if (want > 6u || want == 4u) {
                    result = LINUX_EINVAL;
                    break;
                }
                pol = (want == 1u || want == 2u) ? (uint8_t)want : 0u;
            }
            if (pol != 0u && (prio < 1 || prio > 99)) {
                result = LINUX_EINVAL;
                break;
            }
            result = process_set_rt_policy(tid, pol,
                                           pol != 0u ? (uint8_t)prio : 0u) < 0
                         ? -3 : 0;
            break;
        }

        case LINUX_SYS_SCHED_GETPARAM:
            if (arg2 != 0u) {
                int32_t tid = (int32_t)arg1 == 0 ? process_get_current_tid()
                                                 : process_pid_from_current_view((int32_t)arg1);
                uint8_t rp = 0;
                (void)process_get_rt_policy(tid, NULL, &rp);
                int32_t prio = rp;
                result = copy_to_user((void *)(uintptr_t)arg2, &prio,
                                      sizeof(prio)) != 0u ? LINUX_EFAULT : 0;
            } else {
                result = LINUX_EINVAL;
            }
            break;

        case LINUX_SYS_SCHED_GET_PRIORITY_MAX:

            result = !linux_policy_is_known(arg1) ? LINUX_EINVAL
                     : arg1 == 1u || arg1 == 2u   ? 99 : 0;
            break;

        case LINUX_SYS_SCHED_GET_PRIORITY_MIN:
            result = !linux_policy_is_known(arg1) ? LINUX_EINVAL
                     : arg1 == 1u || arg1 == 2u   ? 1 : 0;
            break;

        case LINUX_SYS_SCHED_SETATTR: {

            struct linux_sched_attr {
                uint32_t size;
                uint32_t policy;
                uint64_t flags;
                int32_t nice;
                uint32_t priority;
                uint64_t runtime;
                uint64_t deadline;
                uint64_t period;
            } attr;
            if (arg2 == 0u || arg3 != 0u ||
                copy_from_user(&attr, (const void *)(uintptr_t)arg2,
                               sizeof(attr)) != 0u ||
                attr.size < sizeof(attr)) {
                result = LINUX_EINVAL;
                break;
            }
            int32_t tid = (int32_t)arg1 == 0 ? process_get_current_tid()
                                             : process_pid_from_current_view((int32_t)arg1);
            uint32_t policy = attr.policy & ~0x40000000u;
            if (policy > 6u || policy == 4u ||
                ((policy == 1u || policy == 2u) &&
                 (attr.priority < 1u || attr.priority > 99u))) {
                result = LINUX_EINVAL;
                break;
            }
            uint8_t mapped = (policy == 1u || policy == 2u)
                                 ? (uint8_t)policy : 0u;
            result = process_set_rt_policy(tid, mapped,
                                           mapped != 0u
                                               ? (uint8_t)attr.priority : 0u) < 0
                         ? LINUX_ESRCH : 0;
            break;
        }

        case LINUX_SYS_SCHED_GETATTR: {
            struct linux_sched_attr {
                uint32_t size;
                uint32_t policy;
                uint64_t flags;
                int32_t nice;
                uint32_t priority;
                uint64_t runtime;
                uint64_t deadline;
                uint64_t period;
            } attr;
            if (arg2 == 0u || arg3 != 0u ||
                copy_from_user(&attr, (const void *)(uintptr_t)arg2,
                               sizeof(uint32_t)) != 0u ||
                attr.size < sizeof(uint32_t)) {
                result = LINUX_EINVAL;
                break;
            }
            uint32_t user_size = attr.size;
            memset(&attr, 0, sizeof(attr));
            attr.size = sizeof(attr);
            int32_t tid = (int32_t)arg1 == 0 ? process_get_current_tid()
                                             : process_pid_from_current_view((int32_t)arg1);
            uint8_t policy = 0u;
            uint8_t priority = 0u;
            if (process_get_rt_policy(tid, &policy, &priority) < 0) {
                result = LINUX_ESRCH;
                break;
            }
            attr.policy = policy;
            attr.priority = priority;
            uint32_t copy_size = user_size < (uint32_t)sizeof(attr)
                                     ? user_size : (uint32_t)sizeof(attr);
            result = copy_to_user((void *)(uintptr_t)arg2, &attr, copy_size) != 0u
                         ? LINUX_EFAULT : 0;
            break;
        }

        case LINUX_SYS_CAPGET:
            result = linux_capget(arg1, arg2);
            break;

        case LINUX_SYS_CAPSET:
            result = linux_capset(arg1, arg2);
            break;

        case LINUX_SYS_UNSHARE:
            result = linux_unshare(arg1);
            break;

        case LINUX_SYS_CHROOT:
            result = linux_chroot(arg1);
            break;

        case LINUX_SYS_SECCOMP:
            result = linux_seccomp((uint32_t)arg1, arg2, arg3);
            break;

        case LINUX_SYS_PIDFD_OPEN:
            result = linux_pidfd_open(arg1, arg2);
            break;
        case LINUX_SYS_PIDFD_GETFD:
            result = linux_pidfd_getfd(arg1, arg2, arg3);
            break;
        case LINUX_SYS_PIDFD_SEND_SIGNAL: {
            int32_t target = -1;
            result = linux_pidfd_send_signal(arg1, arg2, arg3, arg4, &target);
            if (result == 0 && target >= 0 &&
                (target == process_get_current_pid() || target == process_get_current_tid()) &&
                process_signal_maybe_self_terminate((int32_t)arg2)) {
                request_switch = 1;
            }
            break;
        }
        case LINUX_SYS_SETNS:
            result = linux_setns(arg1, arg2);
            break;

        case LINUX_SYS_SETHOSTNAME:
            result = linux_set_host_name(UTS_HOST_NAME, arg1, arg2);
            break;

        case LINUX_SYS_SETDOMAINNAME:
            result = linux_set_host_name(UTS_DOMAIN_NAME, arg1, arg2);
            break;

        case LINUX_SYS_PIVOT_ROOT:
            result = linux_pivot_root_user(arg1, arg2);
            break;

        case LINUX_SYS_MOUNT:
            result = linux_mount_user(arg1, arg2, arg3, arg4, arg5);
            break;

        case LINUX_SYS_UMOUNT2:
            result = linux_umount_user(arg1, arg2);
            break;

        case LINUX_SYS_PTRACE:
            result = linux_ptrace(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_PROCESS_VM_READV:
        case LINUX_SYS_PROCESS_VM_WRITEV:
            result = linux_process_vm(num == LINUX_SYS_PROCESS_VM_WRITEV, arg1, arg2, arg3,
                                      arg4, arg5, arg6);
            break;

        case LINUX_SYS_NAME_TO_HANDLE_AT:
            result = linux_name_to_handle(arg1, arg2, arg3, arg4, arg5);
            break;

        case LINUX_SYS_OPEN_BY_HANDLE_AT:
            result = linux_open_by_handle(arg1, arg2, arg3);
            break;

        case LINUX_SYS_FANOTIFY_INIT:
            result = linux_fanotify_init(arg1, arg2);
            break;

        case LINUX_SYS_FANOTIFY_MARK:
            result = linux_fanotify_mark((int32_t)arg1, arg2, arg3, arg4, arg5);
            break;

        case LINUX_SYS_PAUSE:
        case LINUX_SYS_RT_SIGSUSPEND:
            if (poll_wait_park(lx_gen, LINUX_SIGNAL_WAIT_MS) != 0) {
                request_switch = 1;
            }
            request_restart = 1;
            result = 0;
            break;

        case LINUX_SYS_RT_SIGTIMEDWAIT: {
            int should_switch = 0;
            result = linux_sigtimedwait(lx_gen, arg1, arg2, arg3, arg4,
                                        &should_switch, &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_RT_SIGPENDING:
            if (arg1 != 0u && arg2 == sizeof(uint64_t)) {
                const uint64_t held = process_get_current_pending_signals() &
                                      process_signal_get_mask();
                result = copy_to_user((void *)(uintptr_t)arg1, &held,
                                      sizeof(held)) != 0u ? LINUX_EFAULT : 0;
            } else {
                result = LINUX_EINVAL;
            }
            break;

        case LINUX_SYS_MKDIRAT: {
            char path[256];
            int64_t rc = linux_copy_cstring(path, sizeof(path),
                                            (const char *)(uintptr_t)arg2);
            if (rc < 0) { result = rc; break; }
            rc = linux_resolve_at(arg1, path, sizeof(path));
            if (rc < 0) { result = rc; break; }
            result = linux_make_directory(path, arg3);
            break;
        }

        case LINUX_SYS_UNLINKAT: {
            char path[256];
            if ((arg3 & ~(uint64_t)LINUX_AT_REMOVEDIR) != 0u) {
                result = LINUX_EINVAL;
                break;
            }
            int64_t rc = linux_copy_cstring(path, sizeof(path),
                                            (const char *)(uintptr_t)arg2);
            if (rc < 0) { result = rc; break; }
            rc = linux_resolve_at(arg1, path, sizeof(path));
            if (rc < 0) { result = rc; break; }
            result = linux_remove_resolved(path, (arg3 & LINUX_AT_REMOVEDIR) != 0u);
            break;
        }

        case LINUX_SYS_RENAMEAT:
        case LINUX_SYS_RENAMEAT2: {
            char old_path[256];
            char new_path[256];
            int64_t rc = linux_copy_cstring(old_path, sizeof(old_path),
                                            (const char *)(uintptr_t)arg2);
            if (rc < 0) { result = rc; break; }
            rc = linux_copy_cstring(new_path, sizeof(new_path),
                                    (const char *)(uintptr_t)arg4);
            if (rc < 0) { result = rc; break; }
            rc = linux_resolve_at(arg1, old_path, sizeof(old_path));
            if (rc >= 0) rc = linux_resolve_at(arg3, new_path, sizeof(new_path));
            if (rc < 0) { result = rc; break; }
            if (num == LINUX_SYS_RENAMEAT2 && arg5 != 0u) {

                if (arg5 != 1u) { result = LINUX_EINVAL; break; }
                if (vfs_get_mode(new_path) >= 0) { result = -17; break; }
            }
            result = linux_parent_error(new_path);
            if (result == 0) {
                result = linux_rename_node(old_path, new_path);
            }
            break;
        }

        default:
            result = LINUX_ENOSYS;
            break;
    }

    if (lx_switch) {
        request_switch = 1;
    }
    if (result == LINUX_EAGAIN && syscall_file_is_opening()) {
        (void)poll_wait_park(lx_gen, LINUX_WAIT_POLL_SLICE_MS);
        request_switch = 1;
        request_restart = 1;
        result = 0;
    }
    if (!request_restart) {
        result = lx_fd_post(num, lx_orig, result, lx_cloexec);
    }
lx_fd_finished:
    if (request_restart) {
        linux_frame_restart(saved_rsp, call->orig_num);
        const int interruption = lx_wait_interruption(num);
        if (interruption != LX_WAIT_NOT_INTERRUPTIBLE && lx_tid >= 0 &&
            lx_tid < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
            uint64_t frame_num = 0, frame_pc = 0;
            linux_frame_wait_key(saved_rsp, &frame_num, &frame_pc);
            g_lx_wait_num[lx_tid] = (uint16_t)frame_num;
            g_lx_wait_rip[lx_tid] = frame_pc;
            const int timed_socket = g_lxw_deadline_ns[lx_tid] != 0u &&
                                     g_lxw_key[lx_tid][0] == LX_WAIT_KEY_SOCKET;
            g_lx_wait_restarts[lx_tid] =
                interruption == LX_WAIT_RESTARTABLE && !timed_socket ? 1u : 0u;
        }
    } else if (lx_tid >= 0 && lx_tid < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT &&
               g_lx_mask_swapped[lx_tid] != 0u) {
        g_lx_mask_swapped[lx_tid] = 0u;
        process_signal_mask_swap_end();
    }
    if (!request_restart) {
        lx_wait_done();
    }
    call->restarted = request_restart;
    call->result = result;
    return (uint64_t)(uint32_t)request_switch;
}

void linux_compat_layer_register(void)
{
    lx_fd_hooks_register();
    linux_x64_compat_layer_register();
    linux_i386_compat_layer_register();
    linux_arm64_compat_layer_register();
}

uint32_t linux_heartbeat_last_num(int32_t pid)
{
    if (pid < 0 || (uint32_t)pid >= LX_HEARTBEAT_MAX_PID) return 0xFFFFFFFFu;
    return g_lx_hb_last_num[pid];
}
