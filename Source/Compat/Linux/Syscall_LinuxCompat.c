#include "Core/sound/ALSA.h"
#include "Core/drm/DRM_Kms.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#include "Compat/Linux/Syscall_LinuxCompat.h"
#include "Compat/Linux/Linux_CompatCore.h"
#include "Compat/Linux/SysvShm.h"
#include "Compat/Linux/Linux_NetIf.h"
#include "Compat/compat_registry.h"
#include "Core/process/ProcessManager.h"
#include "Core/process/ProcessScheduler.h"
#include "Core/syscall/Syscall_File.h"
#include "Core/syscall/FileLock.h"
#include "Core/syscall/Syscall_Socket.h"
#include "Core/syscall/Syscall_Epoll.h"
#include "Core/syscall/Syscall_Clock.h"
#include "Core/syscall/Syscall_Futex.h"
#include "Core/syscall/Poll_Wait.h"
#include "Core/syscall/Syscall_VM.h"
#include "Core/syscall/Syscall_Main.h"
#include "Core/memory/SharedFile.h"
#include "Core/memory/SharedMemory.h"
#include "Core/debug/FlightRec.h"
#include "Core/memory/FileMap.h"
#include "Core/timer/Timer.h"
#include "Core/usercopy/Usercopy.h"
#include "Core/vfs/VFS.h"
#include "Core/vfs/DevFS.h"
#include "Core/vfs/ProcFS.h"
#include "IPC/UnixSocket.h"
#include "Compat/Linux/Linux_FdTable.h"
#include "Crypto/Crypto.h"
#include "Core/random/Random.h"
#include "Debug/serial/Serial.h"
#include "kernel/config.h"

int64_t write(int fd, const void *buf, uint64_t count);
#include "kernel/status.h"
#include "mmu/Paging_Main.h"
#include "MemoryManagement/Memory_Main.h"
#include "smp/SMP_Main.h"
#include "Core/sync/Spinlock.h"
#if defined(__aarch64__)
#include "cpu/Exception.h"
#endif

#define LINUX_EBADF  (-9LL)
#define LINUX_EFAULT (-14LL)
#define LINUX_EBUSY  (-16LL)
#define LINUX_ENODEV (-19LL)
#define LINUX_EINVAL (-22LL)
#define LINUX_ESPIPE (-29LL)
#define LINUX_EROFS  (-30LL)
#define LINUX_ESRCH  (-3LL)
#define LINUX_ENOTSUP (-95LL)
#define LINUX_ENOTTY (-25LL)
#define LINUX_EINPROGRESS (-115LL)

#define LINUX_RSEQ_FLAG_UNREGISTER 1u

#define LINUX_ARCH_SET_GS 0x1001u
#define LINUX_ARCH_SET_FS 0x1002u
#define LINUX_ARCH_GET_FS 0x1003u
#define LINUX_ARCH_GET_GS 0x1004u

#define LINUX_RLIMIT_CPU     0u
#define LINUX_RLIMIT_FSIZE   1u
#define LINUX_RLIMIT_DATA    2u
#define LINUX_RLIMIT_STACK   3u
#define LINUX_RLIMIT_CORE    4u
#define LINUX_RLIMIT_RSS     5u
#define LINUX_RLIMIT_NPROC   6u
#define LINUX_RLIMIT_NOFILE  7u
#define LINUX_RLIMIT_MEMLOCK 8u
#define LINUX_RLIMIT_AS      9u
#define LINUX_RLIM_INFINITY  (~0ULL)

#define LINUX_F_DUPFD  0
#define LINUX_F_GETFD  1
#define LINUX_F_SETFD  2
#define LINUX_F_GETFL  3
#define LINUX_F_ADD_SEALS 1033
#define LINUX_F_GET_SEALS 1034
#define LINUX_F_SETFL  4
#define LINUX_F_DUPFD_CLOEXEC 1030
/* POSIX advisory record locks, and the open-file-description variants glibc
 * and LevelDB reach for. */
#define LINUX_F_GETLK      5
#define LINUX_F_SETLK      6
#define LINUX_F_SETLKW     7
#define LINUX_F_OFD_GETLK  36
#define LINUX_F_OFD_SETLK  37
#define LINUX_F_OFD_SETLKW 38
#define LINUX_F_RDLCK      0
#define LINUX_F_WRLCK      1
#define LINUX_F_UNLCK      2

/* struct flock as the x86_64 kernel ABI lays it out. */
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
#define LINUX_FIONBIO  0x5421u

typedef struct {
    uint64_t base;
    uint64_t length;
} linux_iovec_t;

/* readv(2)/writev(2) on an AF_INET socket (defined with sendmsg/recvmsg). */
static int64_t linux_inet_readv(int32_t fd, uint64_t iov, int32_t iovcnt);
static int64_t linux_inet_writev(int32_t fd, uint64_t iov, int32_t iovcnt);

typedef struct {
    uint64_t current;
    uint64_t maximum;
} linux_rlimit64_t;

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

int64_t syscall_arch_prctl(uint64_t code, uint64_t addr)
{
#if defined(__x86_64__)
    if (code == LINUX_ARCH_SET_FS) {
        process_set_current_fs_base(addr);
        return 0;
    }
    if (code == LINUX_ARCH_GET_FS) {
        uint64_t value = process_get_current_fs_base();
        return copy_to_user((void *)(uintptr_t)addr, &value, sizeof(value)) == 0u ?
            0 : LINUX_EFAULT;
    }
    /* Firefox's wasm engine sets a "segue" base in GS and aborts the whole
     * process if arch_prctl rejects it, so GS needs the same SET/GET pair FS
     * already has. GS is parked in IA32_KERNEL_GS_BASE while in kernel mode;
     * process_set_current_gs_base handles that. */
    if (code == LINUX_ARCH_SET_GS) {
        process_set_current_gs_base(addr);
        return 0;
    }
    if (code == LINUX_ARCH_GET_GS) {
        uint64_t value = process_get_current_gs_base();
        return copy_to_user((void *)(uintptr_t)addr, &value, sizeof(value)) == 0u ?
            0 : LINUX_EFAULT;
    }
#else
    (void)addr;
#endif
    return LINUX_EINVAL;
}

/* Defined with the sched_*affinity calls that first needed it; the rule is the
 * same here, because a Linux "pid" in these interfaces is a thread id. */
static int linux_sched_pid_is_self(uint64_t pid);

int64_t syscall_prlimit64(uint64_t pid, uint64_t resource, uint64_t new_limit, uint64_t old_limit)
{
    if (!linux_sched_pid_is_self(pid)) return LINUX_ESRCH;

    linux_rlimit64_t limit;
    switch (resource) {
        case LINUX_RLIMIT_STACK:
            /* Matches PROCESS_THREAD_STACK_SIZE (ProcessManager_Create.c). */
            limit.current = 8ULL * 1024ULL * 1024ULL;
            limit.maximum = LINUX_RLIM_INFINITY;
            break;
        case LINUX_RLIMIT_NOFILE: {
            /* Enforced: user fds are numbered per process below the soft
             * limit (Linux_FdTable.c), so sysconf(_SC_OPEN_MAX) is always an
             * upper bound -- Xtrans rejects a socket at or past it. Starts
             * at 1024 like Linux (select()-safe) with a hard limit of
             * LXFD_MAX that a program may raise the soft limit to. */
            uint32_t cur = 0u, max = 0u;
            (void)lxfd_get_nofile(process_get_current_pid(), &cur, &max);
            limit.current = cur;
            limit.maximum = max;
            break;
        }
        case LINUX_RLIMIT_AS:
            /* No hard cap is enforced on the user address space today
             * (mmap/brk are only bounded by the fixed user VA layout),
             * so report unlimited rather than an artificially small
             * value that would make glibc's malloc/mmap arena sizing
             * misbehave. */
            limit.current = LINUX_RLIM_INFINITY;
            limit.maximum = LINUX_RLIM_INFINITY;
            break;
        case LINUX_RLIMIT_DATA:
        case LINUX_RLIMIT_RSS:
        case LINUX_RLIMIT_MEMLOCK:
            limit.current = LINUX_RLIM_INFINITY;
            limit.maximum = LINUX_RLIM_INFINITY;
            break;
        case LINUX_RLIMIT_NPROC:
            limit.current = (uint64_t)OS_CONFIG_PROCESS_MAX_COUNT;
            limit.maximum = (uint64_t)OS_CONFIG_PROCESS_MAX_COUNT;
            break;
        case LINUX_RLIMIT_CORE:
            limit.current = 0;
            limit.maximum = 0;
            break;
        default:
            if (new_limit != 0u && old_limit == 0u) {
                return 0;   /* not enforced; accepted, see below */
            }
            return LINUX_ENOTSUP;
    }
    if (new_limit != 0u) {
        linux_rlimit64_t want;
        if (copy_from_user(&want, (const void *)(uintptr_t)new_limit,
                           sizeof(want)) != 0u) {
            return LINUX_EFAULT;
        }
        if (want.current > want.maximum) {
            return LINUX_EINVAL;
        }
        if (resource == LINUX_RLIMIT_NOFILE) {
            int rc = lxfd_set_nofile(want.current > LXFD_MAX ? LXFD_MAX + 1u : (uint32_t)want.current,
                                     want.maximum > LXFD_MAX ? LXFD_MAX + 1u : (uint32_t)want.maximum);
            if (rc != 0) {
                return rc;  /* -1 EPERM (past fs.nr_open), -22 EINVAL */
            }
        }
        /* The other limits are not enforced; accept the request (matching
         * what setrlimit() with sufficient privilege does on Linux) instead
         * of failing glibc/Chromium startup paths that lower RLIMIT_CORE
         * and the like. */
        if (old_limit == 0u) {
            return 0;
        }
    }
    if (old_limit != 0u &&
        (!process_user_buffer_is_writable((void *)(uintptr_t)old_limit,
                                          sizeof(limit)) ||
         copy_to_user((void *)(uintptr_t)old_limit, &limit, sizeof(limit)) != 0u)) {
        /* The writability test is not redundant: the kernel can write through
         * a read-only user mapping, and Chromium uses exactly this call to
         * prove that it cannot. base::internal::CheckMemoryReadOnly() passes a
         * page it has just mprotect()ed PROT_READ as the output buffer and
         * CHECK-fails the process unless getrlimit() returns EFAULT. */
        return LINUX_EFAULT;
    }
    return 0;
}

int64_t syscall_getrandom(uint64_t buffer, uint64_t length, uint64_t flags)
{
    if ((flags & ~3u) != 0u) return LINUX_EINVAL;
    if (length == 0u) return 0;
    if (buffer == 0u ||
        !process_user_buffer_is_valid((void *)(uintptr_t)buffer, length)) {
        return LINUX_EFAULT;
    }

    /* Do not fill user memory while holding the CSPRNG lock.  The temporary
     * buffer also keeps a fault from leaking partially generated state. */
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
        for (int32_t index = 0; index < iovcnt; ++index) {
            linux_iovec_t v;
            if (copy_from_user(&v, (const linux_iovec_t *)(uintptr_t)iov + index,
                               sizeof(v)) != 0u) {
                return total ? (int64_t)total : LINUX_EFAULT;
            }
            uint64_t off = 0;
            while (off < v.length) {
                uint64_t want = v.length - off;
                if (want > sizeof(chunk)) want = sizeof(chunk);
                int64_t n = unix_socket_recv(fd, chunk, want);
                if (n < 0) return total ? (int64_t)total : n;
                if (n == 0) return (int64_t)total;
                if (copy_to_user_trusted((uint8_t *)(uintptr_t)v.base + off,
                                         chunk, (uint64_t)n) != 0u) {
                    return total ? (int64_t)total : LINUX_EFAULT;
                }
                off += (uint64_t)n; total += (uint64_t)n;
                if ((uint64_t)n < want) return (int64_t)total;
            }
        }
        return (int64_t)total;
    }
    /* AF_INET: socket fds are outside the file table, so this used to fall
     * through to syscall_file_read() and fail with EINVAL (read() had the
     * same gap once; see linux_read()). */
    if (syscall_socket_fd_in_range(fd)) {
        return linux_inet_readv(fd, iov, iovcnt);
    }
    /* Same rule write() uses: a standard descriptor is the console only while
     * nothing is bound to it. Treating every fd <= 2 as the console is wrong
     * the moment a process puts a real file there, which is exactly what a
     * terminal's child does with its pty -- readv() on such a stdin has to
     * read the terminal, not report end-of-file. */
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
                return (int64_t)total; /* console input is not readable here */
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

/* writev(2), leaving out the first `skip` bytes of the vectors (a restarted
 * pipe write that has written them already -- linux_pipe_write_all()). */
static int64_t linux_writev_from(int32_t fd, uint64_t iov, int32_t iovcnt,
                                 uint64_t skip);

int64_t syscall_writev(int32_t fd, uint64_t iov, int32_t iovcnt)
{
    return linux_writev_from(fd, iov, iovcnt, 0u);
}

static int64_t linux_writev_from(int32_t fd, uint64_t iov, int32_t iovcnt,
                                 uint64_t skip)
{
    /* See the same test in syscall_readv(): a standard descriptor is only the
     * console while nothing is bound to it. Sending every fd <= 2 to the
     * serial port regardless is why the shell xterm started printed its prompt
     * onto COM1 instead of into the window -- busybox's line editor writes
     * through writev, so write()'s equivalent check never saw it. */
    int stdio_is_console = (fd <= 2) &&
                           (syscall_file_get_file_info(fd, NULL, NULL) != 0);

    if (iovcnt < 0 || iovcnt > 1024 || (iovcnt != 0 && iov == 0u)) {
        return LINUX_EINVAL;
    }
    uint8_t chunk[4096];
    uint64_t total = 0;

    /* AF_UNIX stream writev() -- X's _XSERVTransWritev batches replies here. */
    if (unix_socket_fd_in_range(fd)) {
        for (int32_t index = 0; index < iovcnt; ++index) {
            linux_iovec_t v;
            if (copy_from_user(&v, (const linux_iovec_t *)(uintptr_t)iov + index,
                               sizeof(v)) != 0u) {
                return total ? (int64_t)total : LINUX_EFAULT;
            }
            uint64_t off = 0;
            while (off < v.length) {
                uint64_t want = v.length - off;
                if (want > sizeof(chunk)) want = sizeof(chunk);
                if (copy_from_user_trusted(chunk,
                        (const uint8_t *)(uintptr_t)v.base + off, want) != 0u) {
                    return total ? (int64_t)total : LINUX_EFAULT;
                }
                int64_t w = unix_socket_send(fd, chunk, want);
                if (w < 0) return total ? (int64_t)total : w;
                off += (uint64_t)w; total += (uint64_t)w;
                if ((uint64_t)w < want) return (int64_t)total;
            }
        }
        return (int64_t)total;
    }

    /* AF_INET writev(): fell through to syscall_file_write() and failed with
     * EINVAL. Rust's tokio/hyper/rustls stack sends every TLS record this way
     * (poll_write_vectored), so no HTTPS request from such a program -- the
     * Discord installer's, for one -- ever left the machine: "Connect,
     * Os { code: 22, kind: InvalidInput }". `skip` only ever comes from a
     * restarted pipe write. */
    if (syscall_socket_fd_in_range(fd)) {
        return linux_inet_writev(fd, iov, iovcnt);
    }

    /* File writes go down in bounce-buffer-sized pieces (see write()). */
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

/* fallocate(2), enough of it for posix_fallocate(3).
 *
 * libwayland's os_create_anonymous_file() sizes every wl_shm pool this way:
 * memfd_create() gives a zero-length object and posix_fallocate() is what
 * makes it `size` bytes. glibc's userspace fallback for a missing fallocate
 * writes the file out by hand, which a zero-length memfd will not accept, so
 * an ENOSYS here failed every buffer allocation -- and a Wayland client with
 * no buffers draws nothing. GDK hit it first on the cursor theme
 * (wl_cursor_theme_load() returns NULL when it cannot allocate a single
 * cursor) and then aborted on the NULL theme name.
 *
 * Only the default mode is meaningful for the objects that reach us: they
 * have no holes to punch and no way to be sparse, so "make sure the file is
 * at least offset+len long" is the whole of it. */
#define LINUX_FALLOC_FL_KEEP_SIZE 0x01u

static int64_t linux_fallocate(int32_t fd, uint32_t mode, int64_t offset,
                               int64_t len)
{
    if (offset < 0 || len <= 0) return LINUX_EINVAL;
    if ((mode & ~LINUX_FALLOC_FL_KEEP_SIZE) != 0u) return LINUX_ENOTSUP;

    uint64_t need = (uint64_t)offset + (uint64_t)len;

    /* Growing is the only thing to do, so never shrink: find the current end
     * with lseek() and leave the file alone when it is already big enough. */
    int64_t saved = syscall_file_seek(fd, 0, 1 /* SEEK_CUR */);
    if (saved < 0) return saved;
    int64_t end = syscall_file_seek(fd, 0, 2 /* SEEK_END */);
    (void)syscall_file_seek(fd, saved, 0 /* SEEK_SET */);
    if (end < 0) return end;
    if ((uint64_t)end >= need) return 0;

    int32_t rc = syscall_file_truncate(fd, need);
    return (rc < 0) ? (int64_t)rc : 0;
}

/* Terminal ioctls (TODO_Chromium_LinuxABI.md section 4) for everything that is
 * NOT a pseudo-terminal -- syscall_ioctl_ex() peels those off first. None of
 * the fds that reach here are real ttys, so TCGETS/TCSETS* must report ENOTTY
 * - that is exactly the signal isatty()/Chromium's base::IsTerminal() look for.
 * TIOCGWINSZ still hands back a plausible 80x24 for the std fds so code
 * that wants a size (progress bars, `--columns` autodetect) gets one. */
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
            /* None of these fds are controlling terminals. */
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

/* ---- DRM PRIME descriptors ----------------------------------------------
 *
 * A Linux process names descriptors by the private numbers in its lxfd table,
 * and lx_fd_pre() rewrites them to the kernel's global numbers on the way in.
 * DRM's PRIME ioctls hide a descriptor *inside their argument* instead of
 * returning it as the call's result, so that rewrite never reaches one:
 *
 *   PRIME_HANDLE_TO_FD  mints a global fd and writes it back -> it has to be
 *                       published into this process's table, and the caller
 *                       given that number.
 *   PRIME_FD_TO_HANDLE  is handed one -> it has to be rewritten as the global
 *                       number the file layer underneath works in, and the
 *                       caller's own number put back afterwards.
 *
 * The first direction is not a nicety. Skip it and close() looks the number up
 * in the private table, finds nothing and answers EBADF -- which Chromium's
 * base::ScopedFD turns into "Check failed: 0 == ret" and takes the whole GPU
 * process down on the spot. */
#define LX_DRM_IOCTL_BASE  0x64u  /* DRM_IOCTL_BASE, 'd' */
#define LX_DRM_PRIME_H2F   0x2Du  /* DRM_IOCTL_PRIME_HANDLE_TO_FD */
#define LX_DRM_PRIME_F2H   0x2Eu  /* DRM_IOCTL_PRIME_FD_TO_HANDLE */
#define LX_PRIME_FD_OFF    8u     /* offsetof(struct drm_prime_handle, fd)   */
#define LX_PRIME_FLAGS_OFF 4u     /* offsetof(struct drm_prime_handle, flags) */
#define LX_PRIME_CLOEXEC   0x80000u  /* Linux O_CLOEXEC */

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

/* Publish a just-created global descriptor into the calling process's private
 * table and write its number back. Rolls both halves back if either fails. */
static int64_t lx_prime_publish(uint64_t arg)
{
    uint32_t gfd;
    if (lx_prime_get(arg, LX_PRIME_FD_OFF, &gfd) < 0) return LINUX_EFAULT;
    if ((int32_t)gfd < 0) return 0; /* the ioctl itself failed */

    /* Honour O_CLOEXEC the way pipe()/accept()/SCM_RIGHTS do, so a descriptor
     * that outlives an exec() does not quietly leak into the new image. */
    uint32_t flags = 0u;
    (void)lx_prime_get(arg, LX_PRIME_FLAGS_OFF, &flags);

    int32_t u = lxfd_install((int32_t)gfd, (flags & LX_PRIME_CLOEXEC) != 0u, 0);
    if (u < 0) {
        (void)linux_close_global((int32_t)gfd);
        return (u == -24) ? (-24LL) : LINUX_EBADF; /* -24 is EMFILE */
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

/* ---- fence descriptors carried inside ioctl arguments --------------------
 *
 * The same gap as PRIME, for sync_files (GPU fence fds) in the generic UAPI:
 *   SYNC_IOC_MERGE                fd2 in (offset 32), fence out (offset 36)
 *   DMA_BUF_IOCTL_EXPORT_SYNC_FILE fd out (offset 4)
 *   DMA_BUF_IOCTL_IMPORT_SYNC_FILE fd in (offset 4)
 * Inputs are rewritten to global numbers for the call and restored after;
 * outputs are published into the caller's table like PRIME exports. Every
 * one is created O_CLOEXEC, as Linux's are. Fence fds inside a GPU driver's
 * own commands (virtio_gpu EXECBUFFER) are the driver's layout, so they are
 * mapped where the driver asks for them instead (drm_set_fd_hooks, below). */
#define LX_SYNC_IOC_TYPE         0x3Eu /* '>' */
#define LX_SYNC_MERGE_NR         3u
#define LX_SYNC_MERGE_FD2_OFF    32u
#define LX_SYNC_MERGE_FENCE_OFF  36u
#define LX_DMABUF_TYPE           0x62u /* 'b' */
#define LX_DMABUF_EXPORT_SYNC_NR 2u
#define LX_DMABUF_IMPORT_SYNC_NR 3u
#define LX_DMABUF_SYNC_FD_OFF    4u

static int lx_ioctl_is(uint64_t request, uint32_t type, uint32_t nr)
{
    return (uint32_t)(request & 0xffu) == nr &&
           (uint32_t)((request >> 8) & 0xffu) == type;
}

/* Rewrite the caller's fd at `off` to its global number. */
static int64_t lx_ioctl_fd_in(uint64_t arg, uint32_t off, uint32_t *saved)
{
    uint32_t given;
    if (lx_prime_get(arg, off, &given) < 0) return LINUX_EFAULT;
    int32_t g = lxfd_get((int32_t)given);
    if (g < 0) return LINUX_EBADF;
    *saved = given;
    return lx_prime_set(arg, off, (uint32_t)g) < 0 ? LINUX_EFAULT : 0;
}

/* Publish the global fd the call wrote at `off` into the caller's table. */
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

/* The fence-fd ioctls above, around the actual call. */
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

int64_t syscall_ioctl_ex(int32_t fd, uint64_t request, uint64_t arg)
{
    /* A pseudo-terminal answers the terminal ioctls for real -- termios, the
     * window size, the foreground process group, TIOCGPTN/TIOCSPTLCK. It has
     * to be tested before linux_ioctl_tty() below, whose blanket ENOTTY is
     * only correct for the fds that are not terminals. */
    if (syscall_file_is_pty(fd)) {
        return syscall_file_ioctl(fd, request, arg);
    }
    int64_t tty_rc = linux_ioctl_tty(fd, request, arg);
    if (tty_rc != LINUX_ENOTSUP) {
        return tty_rc;
    }
    /* Character devices (DRM/KMS, evdev) handle their own arg validation and
     * some requests legitimately pass arg == 0 (DRM_IOCTL_SET_MASTER etc.). */
    if (syscall_file_is_chardev(fd)) {
        int fence_handled = 0;
        int64_t fence_rc = lx_ioctl_fence_fds(fd, request, arg, &fence_handled);
        if (fence_handled) return fence_rc;
        /* PRIME's descriptor travels inside `arg`; bridge it across the
         * private/global numbering gap both ways. See lx_prime_publish(). */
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
            /* Put the caller's own number back -- libdrm reads only `handle`
             * out of the struct, but leaving a kernel-global descriptor in it
             * would hand the caller a number that means nothing to it. */
            (void)lx_prime_set(arg, LX_PRIME_FD_OFF, prime_ufd);
            return rc;
        }
        if (rc == 0 && lx_prime_is(request, LX_DRM_PRIME_H2F)) {
            return lx_prime_publish(arg);
        }
        return rc;
    }
    if (arg == 0u) return LINUX_EFAULT;
    /* The interface queries (SIOCGIFFLAGS, SIOCGIFHWADDR, ...): any socket
     * will do, as on Linux. Wine's nsiproxy.sys asks them of a UDP socket
     * for every interface if_nameindex() lists. */
    if (syscall_socket_fd_in_range(fd) || unix_socket_fd_in_range(fd)) {
        int64_t netif_rc = 0;
        if (linux_netif_ioctl(request, arg, &netif_rc)) {
            return netif_rc;
        }
    }
    /* AF_UNIX sockets live outside both the file table and the inet socket
     * table, so neither branch below knew them: FIONREAD failed, and
     * Chromium's SyncSocket::Peek() -- which it calls between poll() and
     * read() -- took the failure for "nothing to read". The audio service
     * then never collected the renderer's "buffer ready" reply and played
     * silence for every buffer. */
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
    if (request == LINUX_FIONBIO) {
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

/* fcntl(F_SETLK, F_SETLKW, F_GETLK) and their F_OFD_ twins. */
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
            /* The bytes before l_start. */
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
        /* All that changes when the range is free. */
        lk.l_type = LINUX_F_UNLCK;
    }
    return copy_to_user_trusted((void *)(uintptr_t)arg, &lk, sizeof(lk)) != 0u
               ? LINUX_EFAULT : 0;
}

#define LINUX_LOCK_SH 1u
#define LINUX_LOCK_EX 2u
#define LINUX_LOCK_NB 4u
#define LINUX_LOCK_UN 8u

/* flock(2). EAGAIN means somebody else has it, also without LOCK_NB. */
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
    /* A conversion lets go of the old lock before it waits for the new one:
     * two holders of a shared lock that both want it alone would otherwise
     * wait for each other. */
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
            /* Socket fds live outside the generic file table. libpulse's
             * pa_make_fd_cloexec() asserts F_GETFD >= 0 on its connection
             * socket and aborts otherwise, so never return an error here. */
            if (syscall_socket_fd_in_range(fd)) {
                return 0;
            }
            {
                int32_t r = syscall_file_get_descriptor_flags(fd);
                return r < 0 ? 0 : r;
            }
        case LINUX_F_SETFD:
            if (syscall_socket_fd_in_range(fd)) {
                return 0; /* accept; CLOEXEC on sockets is a no-op here */
            }
            {
                int32_t r = syscall_file_set_descriptor_flags(fd, (uint32_t)arg);
                return r < 0 ? 0 : r;
            }
        case LINUX_F_GETFL:
            /* Socket fds are outside the generic file table; O_NONBLOCK for
             * them is tracked in the socket layer. Report O_RDWR|<nonblock>. */
            if (syscall_socket_fd_in_range(fd)) {
                int32_t sflags = syscall_socket_get_status_flags(fd);
                if (sflags < 0) return sflags;
                return 0x0002 | sflags; /* O_RDWR | (O_NONBLOCK?) */
            }
            if (unix_socket_fd_in_range(fd)) {
                return 0x0002 | (unix_socket_is_nonblock(fd) ? 0x0800 : 0);
            }
            {
                int32_t fl = syscall_file_get_status_flags(fd);
                if (fl >= 0) return fl;
                /* An untouched 0/1/2 is the console (read and written
                 * through the serial port), which a tty open would give
                 * O_RDWR. It has no table entry, so the lookup above failed
                 * -- with EFAULT, which GLib reported as "Error while getting
                 * flags for FD: Bad address" for every GIOChannel on stdin.
                 * Any other miss is a descriptor that is not open: EBADF. */
                if (syscall_file_std_is_console(fd)) return 0x0002;
                return LINUX_EBADF;
            }
        case LINUX_F_ADD_SEALS: {
            /* memfd sealing. Chromium seals every shared-memory region right
             * after ftruncate() and, if the call fails, gives up on memfd and
             * falls back to a temp file -- a path that then trips its own
             * fcntl(F_GETFL) access-mode CHECK. So this has to work. */
            int32_t rc = syscall_memfd_add_seals(fd, (uint32_t)arg);
            if (rc == (int32_t)OS_STATUS_ACCESS_DENIED) return -1LL; /* EPERM */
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
            return syscall_file_set_status_flags(fd, (uint32_t)arg);

        /* Advisory record locks (FileLock.h). F_SETLKW answers EAGAIN here
         * as well; the dispatcher has the call made again after a while. */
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
    if (signum == 0u || signum >= 32u || signum == 9u || signum == 19u ||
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
    } else {
        old_handler = process_signal_get_handler((int32_t)signum);
        if (old_handler == (uint64_t)-1) return LINUX_EINVAL;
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
    vfs_file_t file;
    if (vfs_find_file(path, &file)) {
        /* Existing regular file. There is no execute-permission model here,
         * so X_OK on anything that exists succeeds (xkbcommon / ld.so probe
         * their data directories with access(dir, R_OK|X_OK) and treat
         * EACCES as "missing", which previously crashed libxkbcommon). */
        bool read_only = file.fs_driver == NULL || file.fs_driver->write_at == NULL;
        vfs_release_lookup(&file);
        if ((mode & 2) != 0 && read_only) {
            return -13; /* W_OK on a read-only filesystem */
        }
        return 0;
    }
    int32_t dir_handle = vfs_opendir(path);
    if (dir_handle >= 0) {
        (void)vfs_closedir(dir_handle);
        /* W_OK on a directory asks "can I create files here?", so answer from
         * the backing filesystem rather than refusing outright: a blanket
         * EACCES made every writable mount (tmpfs on /tmp, /run, /var) look
         * read-only. Xorg picks its compiled-keymap output directory with
         * exactly this probe and cannot run xkbcomp without one, which is a
         * fatal "Failed to activate virtual core keyboard". */
        if ((mode & 2) != 0 && !vfs_dir_is_writable(path)) {
            return -13; /* EACCES: directory on a read-only filesystem */
        }
        return 0; /* F_OK / R_OK / X_OK on a dir */
    }
    return -2; /* ENOENT */
}

static int64_t linux_socket_sendto(uint64_t fd, uint64_t buf, uint64_t len,
                                   uint64_t flags, uint64_t addr_ptr,
                                   uint64_t addr_len);

int64_t write(int fd, const void *buf, uint64_t count)
{
    if (buf == NULL) {
        return -1;
    }

    if (count != 0u && !process_user_buffer_is_valid(buf, count)) {
        return -1;
    }

    if (syscall_eventfd_is_valid(fd)) {
        uint8_t staged[8];
        if (count < sizeof(staged)) {
            return -1; /* Real Linux: EINVAL for a write() under 8 bytes. */
        }
        if (copy_from_user_trusted(staged, buf, sizeof(staged)) != 0u) {
            return -1;
        }
        return syscall_eventfd_write(fd, staged, sizeof(staged));
    }

    uint8_t chunk[512];
    uint64_t total = 0;

    /* AF_UNIX stream write() (X's _XSERVTransWrite). sendmsg is routed
     * elsewhere; plain write() previously fell through to the file table. */
    if (unix_socket_fd_in_range(fd)) {
        while (total < count) {
            uint64_t n = count - total;
            if (n > sizeof(chunk)) n = sizeof(chunk);
            if (copy_from_user_trusted(chunk, (const uint8_t *)buf + total, n) != 0u) {
                return total != 0u ? (int64_t)total : -1;
            }
            int64_t w = unix_socket_send(fd, chunk, n);
            if (w < 0) return total != 0u ? (int64_t)total : w;
            total += (uint64_t)w;
            if ((uint64_t)w < n) break;
        }
        return (int64_t)total;
    }

    /* AF_INET write(): the same gap read() had -- socket fds are outside the
     * file table, so this failed instead of sending. */
    if (syscall_socket_fd_in_range(fd)) {
        return linux_socket_sendto((uint64_t)fd, (uint64_t)(uintptr_t)buf,
                                   count, 0u, 0u, 0u);
    }

    if ((fd == 1 || fd == 2) &&
        syscall_file_get_file_info(fd, NULL, NULL) != 0) {
        /* fd 1/2 not allocated to this process: treat as console. */
        while (total < count) {
            uint64_t n = count - total;
            if (n > sizeof(chunk)) {
                n = sizeof(chunk);
            }
            if (copy_from_user_trusted(chunk, (const uint8_t *)buf + total, n) != 0u) {
                return total != 0u ? (int64_t)total : -1;
            }
            serial_write_buffer((const char *)chunk, (uint32_t)n);
            total += n;
        }
        return (int64_t)count;
    }

    /* The file table: in pieces as large as a bounce buffer, not `chunk`.
     * 512-byte writes reached FAT32 as a read-modify-write of a 4 KiB
     * cluster each (see syscall_io_bounce_get()). */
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

/* ------------------------------------------------------------------ */
/* Linux x86_64 syscall number table (phase 2: compatibility layer)   */
/* ------------------------------------------------------------------ */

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
#define LINUX_SYS_STATX        332u
/* Namespaces, chroot and seccomp -- the calls Chromium's sandbox makes.
 * See linux_unshare()/linux_chroot()/linux_seccomp() for what each one
 * actually does here. */
#define LINUX_SYS_PTRACE       101u
#define LINUX_SYS_PIVOT_ROOT   155u
#define LINUX_SYS_CHROOT       161u
#define LINUX_SYS_MOUNT        165u
#define LINUX_SYS_UMOUNT2      166u
#define LINUX_SYS_UNSHARE      272u
#define LINUX_SYS_SETNS        308u
#define LINUX_SYS_SECCOMP      317u
#define LINUX_SYS_NAME_TO_HANDLE_AT 303u
#define LINUX_SYS_RSEQ         334u

/* Additional Linux x86_64 syscall numbers - self-contained glibc/Chromium
 * support (TODO_Chromium_LinuxABI.md section 3.8 / section 4). */
#define LINUX_SYS_PREAD64       17u
#define LINUX_SYS_PWRITE64      18u
#define LINUX_SYS_SYNC          162u
#define LINUX_SYS_FSYNC         74u
#define LINUX_SYS_FDATASYNC     75u
#define LINUX_SYS_SYNCFS        306u
#define LINUX_SYS_FLOCK         73u
#define LINUX_SYS_FADVISE64     221u
#define LINUX_SYS_GETRUSAGE     98u
#define LINUX_SYS_UMASK         95u
#define LINUX_SYS_GETPGID       121u
#define LINUX_SYS_SETPGID       109u
#define LINUX_SYS_GETPGRP       111u
#define LINUX_SYS_SETSID        112u
#define LINUX_SYS_GETSID        124u
#define LINUX_SYS_PERSONALITY   135u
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
/* Keep all file mappings eager while isolating Wine's low-address MAP_FIXED
 * behavior from the separate demand-paging path. */
#define LINUX_MMAP_LAZY_MIN_BYTES (1024u * 1024u)

/* Lazy-sized file mappings that were read in eagerly after all (FileMap
 * table full); see linux_mmap_debug_eager_stats(). */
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
#define LINUX_AT_SYMLINK_NOFOLLOW 0x100u

#define LINUX_WNOHANG          1u

/* Bounded slice a blocking wait4()/waitid() parks the calling thread for when
 * a child exists but has not exited yet. This kernel has no "wake the parent
 * on child exit" primitive, so - exactly like syscall_epoll_wait_ex() - the
 * blocking wait degrades to a slow timed poll instead of returning 0
 * immediately (which made glibc's wait loop spin at 100% CPU until the child
 * died). WNOHANG callers never reach this path. */
#define LINUX_WAIT_POLL_SLICE_MS 10u

#define LINUX_PR_SET_NAME      15u
#define LINUX_PR_GET_NAME      16u

#define LINUX_CLONE_VM              0x00000100u
#define LINUX_CLONE_FS              0x00000200u
/* 0x00008000 is CLONE_PARENT ("share my parent"), not CLONE_PARENT_SETTID.
 * With the wrong value every pthread_create() looked like it had not asked
 * for the child's TID to be stored, so glibc's `pd->tid` stayed 0 in every
 * thread but the first. glibc's rwlocks compare that field against the
 * lock's __cur_writer to detect self-deadlock, and a zeroed tid matches the
 * zero of an unheld lock, so g_rw_lock_reader_lock() failed with EDEADLK on
 * every GObject type lookup made off the main thread. */
#define LINUX_CLONE_PARENT_SETTID   0x00100000u
#define LINUX_CLONE_CHILD_CLEARTID  0x00200000u
#define LINUX_CLONE_THREAD          0x00010000u
#define LINUX_CLONE_CHILD_SETTID    0x01000000u
#define LINUX_CLONE_SETTLS          0x00080000u

#define LINUX_S_IFMT   0xF000u
#define LINUX_S_IFDIR  0x4000u
#define LINUX_S_IFCHR  0x2000u
#define LINUX_S_IFREG  0x8000u
#define LINUX_S_IFIFO  0x1000u
#define LINUX_S_IFSOCK 0xC000u

#define LINUX_AF_UNIX       1u
#define LINUX_AF_NETLINK    16u
#define LINUX_AF_INET       2u
#define LINUX_SOCK_STREAM   1u
#define LINUX_SOCK_DGRAM    2u
#define LINUX_SOL_SOCKET    1u
#define LINUX_SO_REUSEADDR  2u
#define LINUX_SO_TYPE       3u
#define LINUX_SO_ERROR      4u
#define LINUX_SO_BROADCAST  6u
#define LINUX_SO_SNDBUF     7u
#define LINUX_SO_RCVBUF     8u
#define LINUX_SO_KEEPALIVE  9u
#define LINUX_SO_LINGER     13u
#define LINUX_SO_REUSEPORT  15u
#define LINUX_SO_PASSCRED   16u
#define LINUX_SO_PEERCRED   17u
#define LINUX_SO_RCVTIMEO   20u
#define LINUX_SO_SNDTIMEO   21u
#define LINUX_SO_PROTOCOL   38u
#define LINUX_SO_PASSSEC    34u
#define LINUX_SHUT_RD       0
#define LINUX_SHUT_WR       1
#define LINUX_SHUT_RDWR     2
#define LINUX_EAFNOSUPPORT  (-97LL)
#define LINUX_EPROTONOSUPPORT (-93LL)
#define LINUX_ENOPROTOOPT   (-92LL)

#define LINUX_ENOSYS (-38LL)
#define LINUX_ENOMEM (-12LL)
#define LINUX_ENOENT (-2LL)
#define LINUX_EACCES (-13LL)
#define LINUX_EAGAIN (-11LL)
#define LINUX_EBUSY  (-16LL)
#define LINUX_ENOTDIR (-20LL)
#define LINUX_EISDIR (-21LL)
#define LINUX_ENOTEMPTY (-39LL)
#define LINUX_ENAMETOOLONG (-36LL)

#define LINUX_UTSNAME_LEN 65u

/* One call into the file layer, which holds the open file's io_lock for
 * the whole of it. Not a limit on the Linux call: see LINUX_MAX_RW_COUNT. */
#define LINUX_MAX_IO_BYTES (4ULL * 1024ULL * 1024ULL)
/* Linux's MAX_RW_COUNT: the most one read/write moves. A regular file gives
 * all it is asked for below that (to end of file), and programs rely on it:
 * Wine maps a PE section whose file offset is not page-aligned with one
 * pread() into anonymous memory and never looks at the result. With reads
 * cut at 4 MiB, everything past 4 MiB of steamui.dll's 12 MiB .text and
 * 4.6 MiB .rdata stayed zero; its TLS callback decoded as add %al,(%rax),
 * a write to its own read-only callback array, and the Steam client died
 * (before that, a fault livelock on the page held Wine's loader lock). */
#define LINUX_MAX_RW_COUNT (0x7FFFF000ULL)

void linux_frame_set_result(uint64_t saved_rsp, uint8_t abi, int64_t value)
{
#if defined(__x86_64__)
    uint64_t *frame = (uint64_t *)(uintptr_t)saved_rsp;
    /* EAX is all an i386 program sees; keep the upper half clean. */
    frame[SYSCALL_FRAME_RAX] = abi == PROCESS_ABI_LINUX_I386 ?
        (uint64_t)(uint32_t)value : (uint64_t)value;
#elif defined(__aarch64__)
    (void)abi;
    ((arm64_exception_frame_t *)(uintptr_t)saved_rsp)->x[0] = (uint64_t)value;
#else
    (void)saved_rsp;
    (void)abi;
    (void)value;
#endif
}

static void linux_syscall_result(uint64_t saved_rsp, int64_t value)
{
    linux_frame_set_result(saved_rsp, PROCESS_ABI_LINUX, value);
}

/* Re-arm the trap so the caller executes the very same syscall again the next
 * time it is scheduled, instead of returning a value to userspace. This is how
 * Linux restarts an interrupted blocking call (ERESTARTSYS): put the syscall
 * number back in rax and step rip back over the two-byte `syscall` (0f 05).
 * Every argument register is restored from this frame on the way out, so the
 * re-executed call sees exactly the arguments it was given. */
static void linux_syscall_restart(uint64_t saved_rsp, uint64_t num)
{
#if defined(__x86_64__)
    /* `int $0x80` (cd 80) is two bytes as well. */
    uint64_t *frame = (uint64_t *)(uintptr_t)saved_rsp;
    frame[SYSCALL_FRAME_RAX] = num;
    frame[SYSCALL_FRAME_RCX] -= 2u;
#elif defined(__aarch64__)
    /* AArch64: the number goes back in x8 and the PC over the 4-byte svc;
     * x0, argument and result register at once, was never overwritten. */
    arm64_exception_frame_t *frame = (arm64_exception_frame_t *)(uintptr_t)saved_rsp;
    frame->x[8] = num;
    frame->elr_el1 -= 4u;
#else
    (void)saved_rsp;
    (void)num;
#endif
}

/* The (number, PC) pair a re-armed frame now holds: what
 * linux_signal_interrupts_wait() compares against. */
static void linux_frame_wait_key(uint64_t saved_rsp, uint64_t *num, uint64_t *pc)
{
#if defined(__x86_64__)
    const uint64_t *frame = (const uint64_t *)(uintptr_t)saved_rsp;
    *num = frame[SYSCALL_FRAME_RAX];
    *pc = frame[SYSCALL_FRAME_RCX];
#elif defined(__aarch64__)
    const arm64_exception_frame_t *frame =
        (const arm64_exception_frame_t *)(uintptr_t)saved_rsp;
    *num = frame->x[8];
    *pc = frame->elr_el1;
#else
    (void)saved_rsp;
    *num = 0;
    *pc = 0;
#endif
}

/* poll(2)/select(2)/epoll_wait(2) and their p- variants never resume after
 * a signal handler on Linux -- with or without SA_RESTART they return EINTR,
 * and event loops depend on it: the X server's SIGTERM handler only sets a
 * flag, and the server looks at it when epoll_wait() comes back. Here a wait
 * with nothing ready is not a sleep inside the syscall but a park and a
 * re-execution (linux_syscall_restart()), so a handler that ran while the
 * task was parked returned straight into the same wait, and Xorg sat on a
 * SIGTERM until the next client happened to connect.
 *
 * So remember, per task, that its frame is rewound for such a wait; if a
 * handler is pushed onto that frame before the task runs again,
 * process_push_signal_frame_locked() asks linux_signal_interrupts_wait() and
 * turns the pending re-execution into an EINTR return instead. */
/* The rewound wait, per task: its syscall number and the user RIP the frame
 * was rewound to. Both must still match the frame a handler is pushed onto
 * -- a bare per-slot flag outlived the task that set it (a killed task's
 * slot is reused by the next process), and rewrote the registers of an
 * unrelated program that merely took a signal. */
static uint16_t g_lx_wait_num[OS_CONFIG_PROCESS_MAX_COUNT];
static uint64_t g_lx_wait_rip[OS_CONFIG_PROCESS_MAX_COUNT];

static int lx_is_signal_interruptible_wait(uint64_t num)
{
    switch (num) {
    case LINUX_SYS_POLL: case LINUX_SYS_PPOLL:
    case LINUX_SYS_SELECT: case LINUX_SYS_PSELECT6:
    case LINUX_SYS_EPOLL_WAIT: case LINUX_SYS_EPOLL_PWAIT:
    case LINUX_SYS_EPOLL_PWAIT2:
        return 1;
    default:
        return 0;
    }
}

int linux_signal_interrupts_wait(int32_t tid, uint64_t frame_num,
                                 uint64_t frame_rip);
int linux_signal_interrupts_wait(int32_t tid, uint64_t frame_num,
                                 uint64_t frame_rip)
{
    if (tid < 0 || tid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT ||
        g_lx_wait_num[tid] == 0u) {
        return 0;
    }
    int match = frame_num == (uint64_t)g_lx_wait_num[tid] &&
                frame_rip == g_lx_wait_rip[tid];
    g_lx_wait_num[tid] = 0u;
    g_lx_wait_rip[tid] = 0u;
    return match;
}

static int64_t linux_copy_cstring(char *out, uint64_t capacity,
                                  const char *user_ptr)
{
    if (user_ptr == NULL) {
        return LINUX_EFAULT;
    }
    uint64_t len = 0;
    if (process_user_cstring_length(user_ptr, capacity - 1u, &len) < 0) {
        return LINUX_EFAULT;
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
    /* The break has its own window now (process_set_brk). It used to run
     * through process_set_heap_cursor() -> process_user_alloc(), i.e. the same
     * bump/free-list allocator that hands out addresses for mmap()ed shared
     * objects -- so a break could be "granted" at an address the kernel had
     * mapped somewhere else entirely, and a later dlopen() could be placed on
     * top of glibc's malloc arena. See TODO_Doom_Xorg_MethodA.md M20.
     *
     * brk(2) reports the resulting break either way: on failure the caller
     * sees the break unchanged and falls back to mmap(). */
    uint64_t cursor = process_get_brk();
    if (addr == 0u) {
        return (int64_t)cursor;
    }
    if (process_set_brk(addr) < 0) {
        return (int64_t)cursor;
    }
    return (int64_t)addr;
}

/* ---- file-backed MAP_SHARED copies (TODO_Chromium_LinuxABI.md bucket B) ----
 *
 * A writable MAP_SHARED mapping of a disk file has real shared pages
 * (Core/memory/SharedFile.c), as memfds and tmpfs files have theirs. This is
 * for what is left: read-only shared mappings too small for FileMap, and
 * writable ones SharedFile could not take (its table full, no memory). Those
 * are a copy made at mmap() time. A single writer's changes are flushed back
 * to the file on msync(2), munmap(2) and when a MAP_FIXED mapping replaces
 * it -- not on exit. A dup of the fd is held so the mapping outlives a user
 * close().
 *
 * The other direction matters just as much: a file written with write() or
 * pwrite() while it is mapped. The mapping is a copy taken at mmap() time, so
 * without help it keeps showing the old bytes. SQLite does exactly this -- it
 * writes pages with pwrite() and reads them back through a read-only
 * MAP_SHARED mapping -- and every database Chromium created read back a
 * schema from before its own tables existed, failed with "invalid SQL
 * statement", and was razed ("Something went wrong when opening your
 * profile"). linux_mshared_note_write() copies each write into the mappings
 * of that file in the writer's address space. And only writable mappings are
 * written back: flushing a read-only snapshot on munmap() put stale pages
 * back over the file every time SQLite remapped a growing database. */
#define LINUX_MSHARED_MAX 96
typedef struct {
    int32_t  in_use;
    int32_t  owner_pid;
    int32_t  fd;          /* our dup'd copy */
    uint64_t uaddr;
    uint64_t length;
    uint64_t file_offset;
    uint64_t writeback_len; /* min(length, file bytes from offset at map time) */
    uint64_t file_key;      /* syscall_file_identity() of the mapped file */
    uint64_t cr3;           /* address space the mapping lives in */
    int32_t  writable;      /* PROT_WRITE: flush back to the file */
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

/* A regular file was written: bring every MAP_SHARED copy of that range in
 * the writer's address space up to date. */
static void linux_mshared_note_write(int32_t fd, uint32_t offset,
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
    uint64_t w_lo = (uint64_t)offset;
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
        return; /* best effort: fall back to private-copy semantics */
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

/* Flush (and optionally unregister) every registered MAP_SHARED file mapping
 * owned by owner_pid that overlaps [lo,hi). Runs in the owner's context, so
 * the mapped user pages are directly readable. */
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

/* Called from the exit path (declared in the header) to drop this process's
 * MAP_SHARED file mappings - flush is skipped here because the address space
 * is already being torn down; munmap/msync already flushed the live ones. */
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

/* Every page of [addr, addr + length) in a shadow window of the low
 * identity map (paging_is_user_shadow_window). */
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

/* [addr, addr + length) is about to be mapped over (MAP_FIXED): let go of
 * the shared mappings there, with their changes written back. Wine drops a
 * view of a section inside its reserved address space this way, so for a
 * Windows program it is the usual munmap(). */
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

static int64_t linux_mmap(uint64_t addr, uint64_t length, uint64_t prot,
                          uint64_t flags, uint64_t fd, uint64_t offset)
{
    if (length == 0u) {
        return LINUX_EINVAL;
    }
    /* A fixed address the architecture keeps for the kernel (arm64: the
     * identity map below the user windows): taken, as far as the program is
     * concerned. Wine probes the low 1.7 GiB this way and keeps its memory
     * elsewhere on EEXIST; a fixed-address executable gets ENOMEM.
     *
     * EEXIST makes Wine's search for free space (try_map_free_area()) try
     * the next 64 KiB; any other errno makes it abandon the gap and go on
     * after its next view. A native 64-bit image whose preferred base
     * (0x180000000) is taken is searched for from 4 GiB up, and with EEXIST
     * all the way to the user windows at 256 GiB: four million refused
     * calls, seconds at the start of every 64-bit Wine process. So above
     * 4 GiB the answer is ENOMEM. The next view is then usually in the mmap
     * arena (1 TiB up), where a fixed mapping used to be accepted lazily and
     * recorded nowhere: a later mmap(NULL) could be handed the same range,
     * Wine found two views overlapping (create_view: "Assertion
     * `view->protect & VPROT_SYSTEM' failed") and services.exe died. The
     * arena now refuses NOREPLACE below its cursor and moves the cursor past
     * fixed mappings above it (process_user_arena_fixed()). */
    if ((flags & (LINUX_MAP_FIXED | LINUX_MAP_FIXED_NOREPLACE)) != 0u &&
        !paging_user_fixed_range_allowed(addr, length)) {
        /* Below 4 GiB the identity map and the shadow windows interleave:
         * EEXIST, so Wine steps on to the next 64 KiB and reaches the next
         * window. Above it there is no window before the user windows, and
         * ENOMEM makes Wine give the whole gap up at once instead of four
         * million refused calls (see the comment above). That is safe now
         * that a fixed mapping cannot land on space the arena has handed out
         * (process_user_arena_fixed below). */
        if ((flags & LINUX_MAP_FIXED_NOREPLACE) != 0u && addr < 0x100000000ULL) {
            return LINUX_EEXIST;
        }
        return LINUX_ENOMEM;
    }
    /* The mmap arena: NOREPLACE below its cursor is refused (the range may
     * be someone's untouched reservation), and so is one far above it (a
     * random hint would take the cursor up with it); any fixed mapping
     * above it moves the cursor past itself. */
    if ((flags & (LINUX_MAP_FIXED | LINUX_MAP_FIXED_NOREPLACE)) != 0u &&
        process_user_arena_fixed(addr, length,
                                 (flags & LINUX_MAP_FIXED_NOREPLACE) != 0u) < 0) {
        return LINUX_ENOMEM;
    }
    /* Honour MAP_FIXED_NOREPLACE without replacing an existing page-table
     * entry. The address-space implementation has no VMA tree, so page tables
     * are the source of truth for resident and inherited identity mappings. */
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
        for (uint64_t page = addr; page < aligned_end;
             page += PAGE_SIZE) {
            uint64_t pte = paging_debug_leaf_pte(cr3, page);
            if (pte == 0u) {
                /* An untouched page of an earlier lazy reservation is taken
                 * all the same (paging_reserve_shadow_range). */
                if (paging_shadow_page_reserved(cr3, page)) {
                    return LINUX_EEXIST;
                }
                continue;
            }
            uint64_t mapped_phys = pte & PAGE_FRAME_MASK;
            if ((pte & PAGE_PS) != 0u) {
                mapped_phys =
                    (mapped_phys & ~(0x200000ULL - 1u)) |
                    (page & (0x200000ULL - 1u));
            }
            /* Under the low identity map only the reserved shadow windows
             * are on offer. Claiming any free identity frame used to be
             * allowed too, and Wine walks 0x10000..0x68000000 reserving
             * everything it can as PROT_NONE: each "reservation" was
             * committed eagerly, one free low frame at a time, until the
             * machine had ~26 MB left and the fork for wineserver failed.
             * Answering EEXIST is what Wine expects for an occupied range;
             * it then keeps its memory in the ordinary mmap arena. */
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
            /* MAP_FIXED into the lazily-committed mmap arena (typically a
             * PartitionAlloc pool sub-range): accept the address, commit
             * nothing -- demand-zero on first touch. Elsewhere (glibc placing
             * something into the heap) keep the eager mapping. */
            if (process_user_addr_in_mmap_arena(addr, length)) {
                /* MAP_FIXED replaces whatever is mapped there with fresh zero
                 * pages. Committing nothing is only half of that: pages
                 * already present kept their old contents, and PartitionAlloc
                 * decommits-and-zeroes a span exactly this way
                 * (mmap(MAP_FIXED, PROT_NONE)) and then builds allocator
                 * metadata on it believing it is zero -- which is how
                 * Chromium's heap came back full of its own pixels and CSS
                 * text. Drop them, so the next touch demand-zeroes. */
                uint64_t cr3 = process_get_current_cr3();
                if (cr3 != 0u) {
                    (void)paging_unmap_range(cr3, addr, length);
                }
                /* Anonymous pages must read as zero even where they land on
                 * top of a demand-paged file mapping -- this is precisely how
                 * a shared object's .bss is placed over the mapping of its own
                 * image. Shadow the range so its faults go to demand-zero
                 * instead of being filled from the file. */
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
            /* In a shadow window (Wine's low memory on arm64): reserved, and
             * committed page by page as it is touched, like the arena. Wine
             * reserves all of each window PROT_NONE when it starts, and
             * committing that eagerly cost every 64-bit Wine process the
             * windows' size in RAM. Old pages there are dropped; a file
             * mapping underneath is shadowed so its pages fault in as zero. */
            if (cr3 != 0u && linux_range_in_shadow_window(addr, length) &&
                paging_reserve_shadow_range(cr3, addr, length, (prot & 7u) != 0u) == 0) {
                int32_t self = process_get_current_pid();
                if (self >= 0) {
                    (void)filemap_register_zero(self, addr, length);
                }
                return (int64_t)addr;
            }
            int map_result = (cr3 == 0u) ? -1 :
                paging_map_user_range_alloc(cr3, addr, length,
                                            PAGE_RW | PAGE_USER);
            if (map_result < 0) {
                return LINUX_ENOMEM;
            }
            return (int64_t)addr;
        }
        /* Anonymous, kernel picks the address: hand out a lazily-committed
         * reservation from the mmap arena (no 4 GiB cap, no physical backing
         * until touched). */
        void *mapped = process_user_reserve(length);
        if (mapped == NULL) {
            return LINUX_ENOMEM;
        }
        return (int64_t)(uintptr_t)mapped;
    }

    /* memfd promoted to a shared-memory backing (Wayland wl_shm pool): map the
     * real shared pages so the client's drawing is visible to whoever else
     * maps the same object (the compositor, after SCM_RIGHTS). The generic
     * file path below only makes a one-time snapshot copy, which is useless
     * for shared memory. offset is expected to be 0 for a pool mmap. */
    /* MAP_SHARED | MAP_FIXED of a memfd or a shareable tmpfs file: the
     * shared pages themselves, at the caller's address. Both paths below
     * pick their own address, so a fixed request used to fall through to
     * the private-snapshot copy. wineserver publishes its session state
     * (desktop, thread input, window positions) in such a file and every
     * Wine client maps it MAP_FIXED into a reserved view; with a private
     * copy the client never saw an update, re-requested the object from the
     * server in a loop, and explorer's desktop thread spun there forever
     * instead of answering messages. */
    if ((flags & LINUX_MAP_SHARED) != 0u && (flags & LINUX_MAP_FIXED) != 0u &&
        (offset & (PAGE_SIZE - 1u)) == 0u && (addr & (PAGE_SIZE - 1u)) == 0u &&
        addr != 0u) {
        int32_t fixed_handle = syscall_memfd_shm_handle((int32_t)fd);
        if (fixed_handle < 0 &&
            syscall_file_is_shareable((int32_t)fd)) {
            fixed_handle = syscall_file_share_pages((int32_t)fd, offset + length);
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

    {
        int32_t shm_handle = syscall_memfd_shm_handle((int32_t)fd);
        if (shm_handle >= 0) {
            if (offset != 0u) {
                return LINUX_EINVAL;
            }            /* Whoever holds a descriptor for a memfd may map it -- that is
             * the whole access model on Linux, and the descriptor layer has
             * already checked this caller holds one. The per-object grant
             * (one pid) cannot describe a region handed through the zygote
             * to a child it then forked: the child's mmap failed with ENOMEM
             * and Chromium died on "Pseudonymization salt must be
             * initialized in child processes". */
            (void)shared_memory_set_public(shm_handle);
            /* A fresh mapping per mmap(): Chromium keys its shared-memory
             * bookkeeping on the returned address. */
            void *p = shared_memory_map_new(shm_handle);
            if (p == NULL) {
                return LINUX_ENOMEM;
            }
            return (int64_t)(uintptr_t)p;
        }
        /* Not promoted yet: ftruncate/posix_fallocate never ran (or failed)
         * on this memfd, so a map would fall through to the private snapshot
         * path below and silently diverge from the fd. */
    }

    /* MAP_SHARED of a file whose filesystem publishes shared pages (Chromium's
     * shared memory lives in /dev/shm files, on tmpfs): map the file's shared
     * pages, so every mapping -- in this process or another -- sees the same
     * bytes. The snapshot copy below made each mapping private, so a buffer one
     * side wrote was never seen by the other (the GPU thread crashed on its
     * first new frame after a click, and pages could stay blank for good). */
#ifndef LINUX_TMPFS_SHARED_MMAP
/* On. It was off because it "deadlocked Chromium at startup (every thread
 * parked in futex before the profile loaded)": futexes were matched on
 * (process, virtual address) only, so once a futex word really was shared
 * between processes -- each mapping it at its own address -- a FUTEX_WAKE
 * from one side could never find the waiter on the other. Shared futexes
 * are now keyed on the shared object (Syscall_Futex.c futex_key_for()).
 * With it off, every /dev/shm mapping was a private snapshot: the renderer
 * wrote its audio into its own copy and the audio service played the
 * zeros in its copy -- Chromium was silent. */
#define LINUX_TMPFS_SHARED_MMAP 1
#endif
    if (LINUX_TMPFS_SHARED_MMAP &&
        (flags & LINUX_MAP_SHARED) != 0u && offset == 0u &&
        (flags & LINUX_MAP_FIXED) == 0u) {
        int32_t share_handle = syscall_file_share_pages((int32_t)fd, length);
        if (share_handle > 0) {
            void *p = shared_memory_map_new(share_handle);
            if (p != NULL) {
                return (int64_t)(uintptr_t)p;
            }
        }
    }

    /* MAP_SHARED of a file on a disk: its shared pages too (SharedFile.h).
     * A read-only mapping uses them if a writable one made them already; on
     * its own it is served below. */
    if ((flags & LINUX_MAP_SHARED) != 0u && (flags & LINUX_MAP_32BIT) == 0u) {
        const int fixed = (flags & LINUX_MAP_FIXED) != 0u;
        if (!fixed || (addr != 0u && addr < LINUX_USER_MAP_LIMIT &&
                       length <= LINUX_USER_MAP_LIMIT - addr)) {
            int32_t self = process_get_current_pid();
            void *p = shared_file_mmap((int32_t)fd, fixed ? addr : 0u, offset,
                                       length, (prot & LINUX_PROT_WRITE) != 0u);
            if (p != NULL) {
                /* What a fixed one covers no longer faults in from a file. */
                if (fixed && self >= 0) {
                    filemap_unregister_range(self, addr, length);
                }
                return (int64_t)(uintptr_t)p;
            }
        }
    }

    /* Character device (DRM/KMS): map the dumb buffer whose fake mmap offset
     * a prior DRM_IOCTL_MODE_MAP_DUMB handed back. See TODO_Doom_Xorg_MethodA.md
     * M2/M4. */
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
    /* The contents are read with positional reads (syscall_file_pread):
     * seeking the shared descriptor there and back raced with any other
     * thread using it. The seek here only asks whether it is seekable. */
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

    /* Large file mappings are demand-paged rather than read in up front.
     * glibc's loader maps every shared object twice over (a mapping spanning
     * the whole image, then MAP_FIXED segment mappings on top of it), so
     * eagerly backing each one made Xorg's resident set multi-gigabyte and
     * fork() unusable -- see Core/memory/FileMap.c. Below the threshold the
     * proven eager path is kept: small mappings are cheap, and it bounds how
     * many records the (shared) filemap table has to hold. */
    /* A read-only MAP_SHARED mapping of a file on the boot disk (or any
     * block-device filesystem, syscall_file_mmap_identity()) takes the same
     * path: it cannot write the file, so it reads like a private mapping,
     * and FileMap can then share its pages between processes. Chromium maps
     * resources.pak and icudtl.dat (33 MB) that way in every one of its
     * processes; the eager path below copied all of it into each. Pages
     * already mapped keep the bytes they were read with if another program
     * rewrites the file -- the eager path's copy at mmap() time did no
     * better. A writable shared mapping keeps the eager path, which flushes
     * writes back, and so does a shared mapping of a tmpfs file. */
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
                /* As for anonymous MAP_FIXED: pages already present would
                 * hide the file's contents. Drop them so this range faults in
                 * from the file -- in the mmap arena, and in the shadow
                 * windows of the low identity map too, where Wine reserves
                 * its 32-bit address space with anonymous memory and then
                 * maps sections (NLS tables, images) over it: those used to
                 * keep the reservation's zero pages. */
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
            /* Table full or no address space: fall through to the eager path
             * rather than failing the mmap outright. */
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
        if (cr3 == 0u ||
            paging_map_user_range_alloc(cr3, addr, length,
                                        PAGE_RW | PAGE_USER) < 0) {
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

    /* A writable MAP_SHARED file mapping: remember it so its contents are
     * flushed back to the file on msync()/munmap()/exit. */
    if ((flags & LINUX_MAP_SHARED) != 0u) {
        int32_t self = process_get_current_pid();
        if (self >= 0) {
            linux_mshared_register(self, (int32_t)fd,
                                   (uint64_t)(uintptr_t)mapped, length,
                                   offset, read_len,
                                   (prot & 0x2u /* PROT_WRITE */) != 0u);
        }
    }
    return (int64_t)(uintptr_t)mapped;
}

static int64_t linux_epoll_ctl(uint64_t epfd, uint64_t op, uint64_t fd,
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
                                      (int32_t)fd,
                                      (const epoll_event_t *)(uintptr_t)event_ptr);
}

/* Finite-timeout waits (poll/ppoll/epoll_wait) that span syscall restarts.
 *
 * These calls cannot sleep in the middle of the kernel and resume, so a wait
 * is "park for a slice, then run the syscall again". A wait with no deadline
 * always did that; one with a deadline used to return 0 after the first
 * slice instead -- a timeout, as far as the caller can tell, long before the
 * timeout it asked for. Most callers shrug that off as a spurious wakeup,
 * but not all: Chromium's audio service waits for the renderer with
 * poll(fd, timeout) on a sync socket and takes 0 to mean "the renderer
 * missed its deadline", playing silence in its place -- every time.
 *
 * So the deadline of the wait in progress is kept per thread, keyed on the
 * call's arguments, and the call is re-run until it is due. A different call
 * from the same thread (a signal handler's own wait) starts afresh. */
#define LX_WAIT_SLOTS OS_CONFIG_PROCESS_MAX_COUNT
static uint64_t g_lxw_deadline_ns[LX_WAIT_SLOTS];
static uint64_t g_lxw_key[LX_WAIT_SLOTS][3];

/* Remaining milliseconds of the caller's finite wait (establishing its
 * deadline on the first pass); 0 once it is due. */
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

/* Longest single park of a restarted wait before it rescans.
 *
 * A ceiling on an idle wait, not a latency floor: a ready fd ends the park
 * through poll_wait_notify(), and a *finite* timeout is never overshot
 * because every caller takes slice_ms = min(remaining, this). So raising it
 * costs nothing in a busy system and divides the rescan rate of an idle one
 * -- an idle Chromium spent 95% of its syscalls in wait calls, and they were
 * waking ten thousand times a second to discover nothing had happened.
 * See Syscall_Epoll.c's EPOLL_POLL_SLICE_MS for the same reasoning.
 *
 * The base is still 4 ms (it is what a genuinely un-notified source waits
 * for the first time), but a thread that keeps coming back with nothing
 * ready backs off to LX_WAIT_SLICE_MAX_MS; the wait paths cap that at the
 * nearest armed timerfd deadline, so no timer can be delayed by it. */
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
            /* Not due yet: go round again (see lx_wait_remaining_ms()). */
            *restart_out = 1;
            return 0;
        }
        lx_wait_done();
    }
    /* A wait with no deadline may not report a timeout. syscall_epoll_wait_ex()
     * degrades "block" to "sleep a slice and report nothing ready", which is a
     * legal spurious wakeup for a finite timeout but a lie for timeout < 0 --
     * and the X server's WaitForSomething() passes -1 whenever no timer is
     * pending, so it spun a whole CPU re-entering epoll_wait forever. Run the
     * call again instead (same mechanism as linux_wait4). */
    if (rc == 0 && (int32_t)timeout_ms < 0 && restart_out != NULL) {
        *restart_out = 1;
    }
    return rc;
}

/* poll(2) / ppoll(2).
 *
 * glibc's GMainContext (and much other Linux code) drives its event loop
 * with ppoll(); returning -ENOSYS made GLib fall back to a busy loop that
 * printed "poll(2) failed: Function not implemented" on every iteration and
 * pinned the CPU. This does one non-blocking readiness pass over the pollfd
 * set (reusing the same per-fd probe epoll uses). If nothing is ready and a
 * non-zero timeout was requested it parks the caller for a short slice and
 * returns 0 - the same "blocking degrades to a timed poll" compromise
 * syscall_epoll_wait_ex() uses, since this path cannot block internally: see
 * the long comment at the top of Syscall_Epoll.c for why a park-and-rescan
 * loop in here spins instead of sleeping. */
#define LINUX_POLLIN   0x0001
#define LINUX_POLLPRI  0x0002
#define LINUX_POLLOUT  0x0004
#define LINUX_POLLERR  0x0008
#define LINUX_POLLHUP  0x0010
#define LINUX_POLLNVAL 0x0020
/* The set is worked through LINUX_POLL_BATCH at a time, so its size is bounded
 * only by what Linux bounds it with, the descriptors a process may have. It
 * was 256, with EINVAL beyond: wineserver with Steam running polls over 900,
 * does not expect poll() to fail, and called it 5 million times a second
 * while every Windows program waited for an answer from it. */
#define LINUX_POLL_MAX_FDS  ((uint64_t)LXFD_MAX)
#define LINUX_POLL_BATCH    64u
/* Park ceiling for poll/ppoll/select when there is no deadline to honour
 * (timeout < 0): the wait is cut short by poll_wait_notify() the instant any
 * fd becomes ready, so this only bounds how often an *idle* waiter rescans.
 * At 4 ms it bounds the rescan rate (250/s) while keeping un-notified source
 * latency within a single frame. See EPOLL_POLL_SLICE_MS. */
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
    /* Same rule as linux_epoll_wait(): a negative timeout means "no deadline",
     * so reporting a timeout is not an option. Set at the points below that
     * would otherwise return 0. */
    if (nfds > LINUX_POLL_MAX_FDS) {
        return LINUX_EINVAL;
    }

    uint32_t slice_ms = LINUX_POLL_SLICE_MS;
    int finite = timeout_ms > 0;
    if (finite) {
        timeout_ms = lx_wait_remaining_ms(0x507Eu, fds_ptr, nfds, timeout_ms);
        if (timeout_ms == 0) {
            lx_wait_done(); /* due: one last scan, then report the timeout */
        }
    }

    /* Taken before the readiness scan below so an event that lands during the
     * scan cancels the sleep instead of being missed -- see Poll_Wait.h. */
    uint64_t generation = poll_wait_generation();

    if (nfds == 0u) {
        /* Pure sleep. Back off like any other idle wait, but never past the
         * caller's own deadline. */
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
    uint64_t nearest_timerfd = 0u;      /* deadline, 0: no armed timerfd */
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
            if ((pfds[i].events & LINUX_POLLIN) != 0)  want |= 0x1u;
            if ((pfds[i].events & LINUX_POLLOUT) != 0) want |= 0x4u;
            /* The caller's own descriptor numbers (Linux_FdTable.c). */
            int32_t global = lxfd_get(pfds[i].fd);
            uint32_t r = (global < 0) ? 0x20u /* POLLNVAL */
                                      : syscall_poll_one_fd(global,
                                            want != 0u ? want : (0x1u | 0x4u));
            uint16_t rev = 0;
            if ((r & 0x1u) != 0u)  rev |= LINUX_POLLIN;
            if ((r & 0x4u) != 0u)  rev |= LINUX_POLLOUT;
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
        /* Write revents back regardless (Linux updates the array on timeout
         * too). */
        if (copy_to_user((void *)(uintptr_t)at, pfds,
                         count * sizeof(linux_pollfd_t)) != 0u) {
            return LINUX_EFAULT;
        }
        base += count;
    }
    if (ready_count > 0 || timeout_ms == 0) {
        if (ready_count > 0) {
            poll_wait_idle_reset(); /* work to do: back to the base slice */
        }
        if (finite) {
            lx_wait_done();
        }
        return ready_count;
    }
    /* Nothing ready. Back the sleep off (4 -> 32 ms) and cap it at both the
     * caller's deadline and the nearest armed timerfd in the set: a timerfd
     * fires on the clock alone, without a poll_wait_notify(), so it is the
     * one thing a stretched sleep must not overshoot. */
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
    int64_t timeout_ms = -1; /* NULL timespec -> block (degrades to a slice) */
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

static int64_t linux_wait4(uint64_t pid, uint64_t status_ptr,
                           uint64_t options, uint64_t rusage,
                           int *should_switch_out, int *restart_out)
{
    (void)rusage;
    /* __WNOTHREAD (0x20000000), __WALL (0x40000000), __WCLONE (0x80000000)
     * select which children are eligible; every child here is an ordinary
     * one, so they change nothing. Chromium waits for its clone() helpers
     * with __WALL. */
    options &= ~(uint64_t)0xE0000000u;
    if ((options & ~(LINUX_WNOHANG | 2u)) != 0u) {
        return LINUX_EINVAL;
    }
    if (status_ptr != 0u &&
        !process_user_buffer_is_valid((const void *)(uintptr_t)status_ptr,
                                      sizeof(int32_t))) {
        return LINUX_EFAULT;
    }
    int32_t child_code = 0;
    int32_t term_signal = 0;
    int32_t result = process_waitpid_ex((int32_t)pid, &child_code,
                                        (int32_t)options, &term_signal);
    if (result == 0 && (options & LINUX_WNOHANG) == 0u) {
        /* A child exists but has not exited. Park the caller for a slice, then
         * run the wait again from the top when it is next scheduled.
         *
         * Returning 0 here (what this used to do) is not a thing a blocking
         * wait4() may do -- on Linux 0 means "WNOHANG and nothing to report",
         * so callers read it as "the child is still running" and stop waiting.
         * The X server's Popen()/Pclose() is exactly that shape:
         *     do { pid = waitpid(cur->pid, &pstat, 0); }
         *     while (pid == -1 && errno == EINTR);
         *     return pid == -1 ? -1 : pstat;
         * With 0 the loop falls straight through and returns an UNINITIALISED
         * pstat, so xkbcomp was reported as having succeeded while it was in
         * fact still running -- and the keymap it had not written yet came
         * back as "Couldn't open compiled keymap file", which is fatal. */
        if (process_sleep_current_ms(LINUX_WAIT_POLL_SLICE_MS) == 0 &&
            should_switch_out != NULL) {
            *should_switch_out = 1;
        }
        if (restart_out != NULL) {
            *restart_out = 1;
        }
        return 0;
    }
    if (result < 0) {
        /* No such child. -1 would surface as EPERM. */
        return LINUX_ECHILD;
    }
    if (result > 0 && status_ptr != 0u) {
        /* Encode a POSIX wait status: killed-by-signal -> low 7 bits carry the
         * signal number (WIFSIGNALED/WTERMSIG); normal exit -> exit code in
         * bits 8..15 with the low byte zero (WIFEXITED/WEXITSTATUS). */
        int32_t wstatus = (term_signal != 0)
                              ? (term_signal & 0x7f)
                              : ((child_code & 0xff) << 8);
        if (copy_to_user_trusted((void *)(uintptr_t)status_ptr,
                                 &wstatus, sizeof(wstatus)) != 0u) {
            return LINUX_EFAULT;
        }
    }
    return (int64_t)result;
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
    memcpy(uts + 1u * LINUX_UTSNAME_LEN, "implus", 6u);
    memcpy(uts + 2u * LINUX_UTSNAME_LEN, "6.1.0-implus", 12u);
    memcpy(uts + 3u * LINUX_UTSNAME_LEN, "#1 SMP ImplusOS", 15u);
    /* The machine the *program* runs as: uname -m, and what libraries and
     * build systems key their choices on. */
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

static int64_t linux_getcpu(uint64_t cpu_ptr, uint64_t node_ptr,
                            uint64_t tcache_ptr)
{
    (void)tcache_ptr;
    uint32_t zero = 0;
    if (cpu_ptr != 0u &&
        copy_to_user_trusted((void *)(uintptr_t)cpu_ptr, &zero, sizeof(zero)) != 0u) {
        return LINUX_EFAULT;
    }
    if (node_ptr != 0u &&
        copy_to_user_trusted((void *)(uintptr_t)node_ptr, &zero, sizeof(zero)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

static int64_t linux_clone(uint64_t saved_rsp, uint64_t flags, uint64_t stack,
                           uint64_t parent_tid, uint64_t child_tid,
                           uint64_t tls, uint64_t child_arg3,
                           uint64_t child_arg4, int *should_switch)
{
    /* fork()/vfork() reach the kernel as clone(), not as SYS_fork: glibc's
     * arch_fork() issues
     *   clone(CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID|SIGCHLD, 0, NULL, ctid, 0)
     * -- no CLONE_VM, and a NULL stack because the child keeps the parent's.
     * Rejecting stack==0 outright therefore failed *every* fork() from a
     * Linux binary with EINVAL. That is what stopped Xorg from compiling a
     * keymap: its only route to xkbcomp is Popen(), i.e. fork() +
     * execl("/bin/sh", ...), and the failure surfaced only as the opaque
     * "XKB: Could not invoke xkbcomp" before being fatal. */
    /*
     * Anything without CLONE_THREAD is a new *process*, however much of the
     * caller it is asked to share.
     *
     * CLONE_VM used to be routed to the thread path, and that is wrong for
     * the one caller that matters: vfork(2) and glibc's posix_spawn() issue
     * clone(CLONE_VM|CLONE_VFORK|SIGCHLD, <stack>), and Crashpad's
     * SpawnSubprocess() reaches exec through exactly that. Treating it as a
     * thread ran the child branch -- close the descriptors, execve the
     * handler -- inside the *caller's* process, so the caller's following
     * _exit(EXIT_SUCCESS) tore down the thread that was about to exec, and
     * Chromium reported "Check failed: client.StartHandler(...)".
     *
     * The address space is copied rather than shared. Real CLONE_VM would
     * have the child write into the parent's memory, which is how
     * posix_spawn() reports an exec failure back through its shared
     * `args.err`; with a copy the parent reads the initial 0 and reports
     * success, and the failure surfaces one step later as the child exiting
     * 127. Everything else these callers do between clone and execve touches
     * only their own stack.
     */
    if ((flags & LINUX_CLONE_THREAD) == 0u) {
        uint32_t fork_opts = 0u;
        if ((flags & 0x20000000u) != 0u) fork_opts |= PROCESS_FORK_NEWPID;
        if ((flags & LINUX_CLONE_FS) != 0u) fork_opts |= PROCESS_FORK_SHARE_FS;
        if ((flags & 0x10000000u /* CLONE_NEWUSER */) != 0u) fork_opts |= PROCESS_FORK_NEWUSER;
        int32_t child_pid = process_fork_ex_tid(
            stack, fork_opts,
            (flags & LINUX_CLONE_CHILD_SETTID) != 0u ? child_tid : 0u,
            (flags & LINUX_CLONE_CHILD_CLEARTID) != 0u ? child_tid : 0u);
        if (child_pid < 0) {
            return LINUX_EAGAIN;
        }
        /* clone() with an explicit stack: the child resumed at the same
         * instruction as the parent but on the stack the caller prepared,
         * where glibc's wrapper has already pushed fn and arg -- installed
         * by process_fork_with_stack() before the child could run. */
        /* CLONE_FS (one filesystem root between the two -- Chromium's
         * sandbox chroots from a CLONE_FS helper) and CLONE_NEWPID (the
         * child is a namespace init and sees itself as pid 1) were applied
         * inside process_fork_ex(), before the child could run. */
        if ((flags & LINUX_CLONE_PARENT_SETTID) != 0u && parent_tid != 0u) {
            int32_t pid32 = child_pid;
            (void)copy_to_user_trusted((void *)(uintptr_t)parent_tid,
                                       &pid32, sizeof(pid32));
        }
        /* CLONE_CHILD_SETTID / CLONE_CHILD_CLEARTID were applied to the
         * child's own address space inside process_fork_ex_tid(), before it
         * could run (see the comment there for why they matter). */
        if (should_switch != NULL) {
            *should_switch = 1;
        }
        return (int64_t)child_pid;
    }

    /* CLONE_THREAD: a real thread in the caller's address space. glibc always
     * allocates the new thread's stack itself, so a NULL one is a malformed
     * request rather than "share mine". */
    if (stack == 0u) {
        return LINUX_EINVAL;
    }
    uint64_t *frame = (uint64_t *)(uintptr_t)saved_rsp;
    uint64_t return_rip = frame[SYSCALL_FRAME_RCX];
    if (return_rip < 0x1000u) {
        return LINUX_EFAULT;
    }
    int has_tls = (flags & LINUX_CLONE_SETTLS) != 0u;
    /* Pass `stack` as the child's user RSP through the create call so it is
     * installed before the thread is schedulable. Setting it afterwards
     * (process_set_thread_user_rsp) raced the SMP scheduler: the child could
     * start on the raw kernel-picked stack, read a 0 fn pointer and #PF at
     * RIP=0. glibc's __clone already prepared this stack. */
    int32_t tid = process_create_thread_ex(return_rip, flags, stack,
                                           child_arg3, child_arg4,
                                           has_tls, tls, stack);
    if (tid < 0) {
        /* EAGAIN is the errno glibc/Chromium expect for "couldn't spawn a
         * thread" (resource exhaustion); -1/EPERM sent them down a fatal
         * path. */
        return LINUX_EAGAIN;
    }
    if ((flags & LINUX_CLONE_PARENT_SETTID) != 0u && parent_tid != 0u) {
        int32_t tid32 = tid;
        if (copy_to_user_trusted((void *)(uintptr_t)parent_tid,
                                 &tid32, sizeof(tid32)) != 0u) {
            (void)process_terminate(tid);
            return LINUX_EFAULT;
        }
    }
    if ((flags & LINUX_CLONE_CHILD_SETTID) != 0u && child_tid != 0u) {
        int32_t tid32 = tid;
        if (copy_to_user_trusted((void *)(uintptr_t)child_tid,
                                 &tid32, sizeof(tid32)) != 0u) {
            (void)process_terminate(tid);
            return LINUX_EFAULT;
        }
    }
    if ((flags & LINUX_CLONE_CHILD_CLEARTID) != 0u && child_tid != 0u) {
        /* On the new thread, not on us: see process_set_clear_child_tid_for(). */
        (void)process_set_clear_child_tid_for(tid, child_tid);
    }
    return (int64_t)tid;
}

/* x86-64 clone3(2) is the struct-based form of clone(2). Chromium uses it
 * for thread and helper creation.  Returning ENOSYS is not harmless here:
 * newer glibc/libc implementations only fall back to clone for a subset of
 * callers, while Chromium's process launcher treats the failure as a startup
 * stall.  Translate the fields supported by our existing clone path and
 * reject only options that cannot be represented safely. */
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
    /* pidfd, set_tid and cgroup are optional clone3 extensions.  The
     * existing process/thread implementation has no equivalent objects, but
     * rejecting them breaks ordinary pthread_create(): glibc/Chromium may
     * provide these fields even when it only needs a thread.  Ignore the
     * optional outputs/namespace hints and preserve the core clone flags. */

    uint64_t flags = args.flags | (args.exit_signal & 0x7fu);
    uint64_t child_stack = args.stack;
    if (child_stack != 0u) {
        /* Some libc clone3 wrappers leave stack_size zero and already pass
         * the conventional top-of-stack value.  clone(2) has no size field,
         * so preserve that form instead of turning a valid pthread request
         * into EINVAL. */
        if (args.stack_size == 0u) {
            child_stack = args.stack;
        } else if (child_stack > UINT64_MAX - args.stack_size) {
            return LINUX_EINVAL;
        } else {
            /* clone3.stack is the low address; clone's child_stack is the
             * top of the stack block. */
            child_stack += args.stack_size;
        }
    }
    /* glibc's internal clone3 wrapper keeps its child function in the
     * syscall's RDX register and its argument in R8.  Those registers are
     * not part of struct clone_args; parent_tid/child_tid are output
     * addresses only.  The thread path must restore RDX/R8 from the saved
     * syscall frame, otherwise it calls parent_tid as a function (the exact
     * TLS+0x2d0 NULL-write seen in Chromium, Xorg and GTK). */
#if defined(__x86_64__)
    const uint64_t *frame = (const uint64_t *)(uintptr_t)saved_rsp;
    uint64_t child_arg3 = frame[SYSCALL_FRAME_RDX];
    uint64_t child_arg4 = frame[SYSCALL_FRAME_R8];
#else
    uint64_t child_arg3 = 0u;
    uint64_t child_arg4 = 0u;
#endif
    return linux_clone(saved_rsp, flags, child_stack, args.parent_tid,
                       args.child_tid, args.tls, child_arg3, child_arg4,
                       should_switch);
}

static int64_t linux_socket_recvfrom(uint64_t fd, uint64_t buf, uint64_t len,
                                     uint64_t flags, uint64_t addr_ptr,
                                     uint64_t addr_len_ptr);

static int64_t linux_read(uint64_t fd, uint64_t buf, uint64_t count)
{
    if (count == 0u) {
        return 0;
    }
    if (count > LINUX_MAX_RW_COUNT) {
        count = LINUX_MAX_RW_COUNT;
    }
    /* read(2) writes into `buf`: a read-only destination is EFAULT, and
     * Chromium's protected-memory self-check depends on it being so. */
    if (!process_user_buffer_is_writable((const void *)(uintptr_t)buf, count)) {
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
    /* AF_UNIX stream read() (X's _XSERVTransRead). recvmsg is routed
     * elsewhere; plain read() previously fell through to the file table and
     * failed. */
    const uint64_t piece = count < LINUX_MAX_IO_BYTES ? count : LINUX_MAX_IO_BYTES;
    if (unix_socket_fd_in_range((int32_t)fd)) {
        return unix_socket_recv((int32_t)fd, (void *)(uintptr_t)buf, piece);
    }
    /* AF_INET read(): socket fds live outside the file table, so this used to
     * fail with EINVAL. Chromium reads DNS replies from connected UDP sockets
     * and HTTP responses from TCP sockets with plain read(), so every reply
     * that arrived was dropped and the page failed with
     * DNS_PROBE_FINISHED_NO_INTERNET while the answers sat in the queue. */
    if (syscall_socket_fd_in_range((int32_t)fd)) {
        return linux_socket_recvfrom(fd, buf, piece, 0u, 0u, 0u);
    }
    /* In pieces of LINUX_MAX_IO_BYTES. Only a file (or memfd) fills a whole
     * piece; a pipe, terminal or device stops at what it had, as on Linux. */
    const int32_t kfd = (int32_t)fd;
    const int whole = !syscall_file_is_pipe(kfd) && !syscall_file_is_pty(kfd) &&
                      !syscall_file_is_chardev(kfd);
    uint64_t total = 0;
    while (total < count) {
        uint64_t want = count - total;
        if (want > LINUX_MAX_IO_BYTES) {
            want = LINUX_MAX_IO_BYTES;
        }
        const int64_t rc = syscall_file_read(kfd, (uint8_t *)(uintptr_t)(buf + total),
                                             want);
        if (rc < 0) {
            return total != 0u ? (int64_t)total : rc;
        }
        total += (uint64_t)rc;
        if ((uint64_t)rc < want || !whole) {
            break;
        }
    }
    return (int64_t)total;
}

/* Resolve `path` the way the *at() syscalls do: absolute paths are taken as
 * they are, AT_FDCWD resolves against the process cwd, and anything else
 * resolves against the directory `dirfd` was opened on. Every *at() call used
 * to answer ENOTSUP for a real dirfd, which is a gap ordinary Linux code walks
 * into constantly -- base::DeleteFile() in Chromium opens a directory and then
 * unlinkat()s its entries, and openat(dirfd, name) is how glibc's ftw/nftw and
 * fts walk a tree. Declared before linux_resolve_path() defines it. */
static int64_t linux_resolve_path(char *path, uint64_t capacity);

/*
 * Rewrite a user-supplied absolute path to sit under the process's chroot.
 *
 * Paths that come from the cwd or from a directory descriptor are already
 * real kernel paths (both are stored as resolved), so only a path the caller
 * wrote as absolute needs this. Chromium's namespace sandbox chroots to an
 * empty directory and then proves it worked by checking that /proc is gone,
 * so a chroot that does not actually redirect lookups is worse than none:
 * the check passes, the sandbox believes it is confined, and it is not.
 */
static int64_t linux_apply_root(char *path, uint64_t capacity)
{
    char root[256];
    int root_len = process_get_current_root(root, sizeof(root));
    if (root_len <= 0 || root[0] == '\0') {
        return 0; /* the ordinary case: no chroot in force */
    }
    uint64_t path_len = strlen(path);
    /* "/" alone becomes the root itself, with no trailing slash. */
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

/* Symbolic links. Only the writable tmpfs trees (/tmp, /run, /var,
 * /dev/shm), the ext volumes under /mnt and the users' folders under /home
 * hold them, and tmpfs keys its nodes by full path, so a path
 * that runs *through* a link names nothing there. Wine builds its drive
 * letters out of links -- $WINEPREFIX/dosdevices/c: -> ../drive_c and
 * z: -> / -- and reaches every file of the prefix through them
 * ("Cannot set the dir to C:\windows", "could not load kernel32.dll").
 * Rewrite such a path to the link's target: every intermediate component
 * always, the last one when the call follows links (open without
 * O_NOFOLLOW, stat, chdir, access). Paths outside those trees are left
 * alone, so nothing else pays for the lookups. */
#define LINUX_ELOOP_RC (-40LL)
#define LINUX_O_NOFOLLOW 0x20000u
#define LINUX_O_EXCL     0x80u

static int linux_path_may_hold_links(const char *p)
{
    /* /mnt: the ext2/3/4 volumes (Drivers/FileSystem/ExtFS), which carry
     * real symbolic links -- a Linux root filesystem is full of them.
     * /home: the users' folders on the boot disk, whose FAT32 driver keeps
     * links as "XSym" files (Drivers/FileSystem/FAT32) -- the browser
     * profiles and the Wine prefix there are made of them. */
    static const char *const roots[] = { "/tmp", "/run", "/var", "/dev/shm", "/mnt", "/home" };
    for (uint32_t i = 0u; i < sizeof(roots) / sizeof(roots[0]); ++i) {
        uint64_t n = strlen(roots[i]);
        if (strncmp(p, roots[i], n) == 0 && (p[n] == '/' || p[n] == '\0')) {
            return 1;
        }
    }
    return 0;
}

static int64_t linux_follow_links(char *path, uint64_t cap, int follow_last)
{
    if (path[0] != '/') {
        return 0;
    }
    for (uint32_t hops = 0u; hops < 40u; ++hops) {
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
                    /* Relative: against the directory holding the link. */
                    uint64_t parent = i - 1u; /* the '/' before the link */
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

/* After a relative path was joined onto the cwd or a dirfd (both real kernel
 * paths, already under any chroot), fold it and keep ".." from climbing out
 * of the chroot: a result outside the root is clamped to the root. */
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

/* Whether `dir` (a real kernel path) is at or below the caller's chroot.
 * True when no chroot is in force. */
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

static int64_t linux_resolve_at_raw(uint64_t dirfd, char *path,
                                    uint64_t capacity);

static int64_t linux_resolve_at(uint64_t dirfd, char *path, uint64_t capacity)
{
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
        vfs_canonicalize_path(path);
        return linux_apply_root(path, capacity);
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
    /* "." means the directory itself. */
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
    /* A directory opened before a chroot keeps naming the place it was
     * opened on: Linux applies the root only to absolute lookups and to
     * ".." walking up out of it, never to a walk that starts outside it.
     * Chromium depends on exactly that. Its zygote opens /proc, has a
     * CLONE_FS helper chroot it into the (empty) /proc/<helper>/fdinfo, and
     * then reads openat(proc_fd, "self/fd/") -- which the clamp below
     * turned into the helper's fdinfo directory, gone with the helper:
     * "proc_util.cc:80 Check failed: 0 <= proc_self_fd", and no browser. */
    if (!linux_path_under_root(dir)) {
        vfs_canonicalize_path(path);
        return 0;
    }
    return linux_finish_joined_path(path, capacity);
}

static int64_t linux_resolve_path_raw(char *path, uint64_t capacity);

static int64_t linux_resolve_path(char *path, uint64_t capacity)
{
    int64_t rc = linux_resolve_path_raw(path, capacity);
    if (rc < 0) {
        return rc;
    }
    return linux_follow_links(path, capacity, 0);
}

static int64_t linux_resolve_path_raw(char *path, uint64_t capacity)
{
    if (path[0] == '/') {
        vfs_canonicalize_path(path);
        return linux_apply_root(path, capacity);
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
        return linux_finish_joined_path(path, capacity);
    }
    if (cwd_len + path_len + 2u > capacity) {
        return LINUX_ENAMETOOLONG;
    }
    memmove(path + cwd_len + 1u, path, path_len + 1u);
    memcpy(path, cwd, cwd_len);
    path[cwd_len] = '/';
    return linux_finish_joined_path(path, capacity);
}

static int64_t linux_open_resolved(char *path, uint64_t flags, uint64_t mode);
static void linux_apply_create_mode(const char *path, uint64_t mode);

static int64_t linux_open_path(uint64_t path_ptr, uint64_t flags,
                               uint64_t mode)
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
    return linux_open_resolved(path, flags, mode);
}

/* open(2)/openat(2) on a path the caller has already made absolute. Split out
 * so openat() can resolve against a real dirfd first. */
static int64_t linux_open_resolved(char *path, uint64_t flags, uint64_t mode)
{
    int64_t result;
    const bool exclusive =
        (flags & (LINUX_O_CREAT | LINUX_O_EXCL)) == (LINUX_O_CREAT | LINUX_O_EXCL);
    if ((flags & LINUX_O_NOFOLLOW) == 0u) {
        /* Callers hand in 256-byte buffers. O_CREAT|O_EXCL never follows the
         * last component: a symlink there is a name that exists (EEXIST). */
        int64_t frc = linux_follow_links(path, 256u, exclusive ? 0 : 1);
        if (frc < 0) {
            return frc;
        }
    }
    if ((flags & LINUX_O_DIRECTORY) != 0u) {
        result = (int64_t)syscall_file_register_dir(path);
    } else if (exclusive) {
        /* O_EXCL used to be ignored: an existing file was simply opened, and
         * a missing one was created after a separate lookup -- so any number
         * of processes could each "create" the same file exclusively. Xorg's
         * lock protocol rests on this (TODO_Firefox_LinuxABI.md). */
        result = (int64_t)syscall_file_creat_excl(path, flags);
        if (result >= 0) {
            linux_apply_create_mode(path, mode & ~(uint64_t)022u);
        }
    } else {
        result = (int64_t)syscall_file_open(path, flags);
        if (result == LINUX_ENOENT && (flags & LINUX_O_CREAT) != 0u) {
            /* Create it, then open it with the caller's flags: the access mode
             * open() reports back has to be the one that was asked for. */
            result = (int64_t)syscall_file_creat_ex(path, flags);
            if (result >= 0) {
                /* The mode open(O_CREAT) was given, applied to the new node
                 * like mkdir() does. Wine's Debian build keeps the name of
                 * its server directory in $WINEPREFIX/wineserver, created
                 * 0400, and wineserver deletes and recreates that file when
                 * stat() reports any other mode -- the client and the server
                 * then each picked their own directory and never met. */
                /* umask(2) reports the conventional 022 (no per-process
                 * mask is stored), so apply it here as Linux would. */
                linux_apply_create_mode(path, mode & ~(uint64_t)022u);
            }
        } else if (result == LINUX_ENOENT && (flags & 3u) == 0u) {
            /* open(dir, O_RDONLY) without O_DIRECTORY is valid on Linux, and
             * the file table has no entry for a directory, so it came back
             * ENOENT. LevelDB's SyncParent does exactly this before fsync()ing
             * the directory of every database it creates; the failure made
             * Chromium report "Unable to open directory (... SyncParent::4)"
             * for GCM Store and put up the "Something went wrong when opening
             * your profile" dialog. Only read-only opens qualify: opening a
             * directory for writing is EISDIR on Linux too. */
            int32_t dir_fd = syscall_file_register_dir(path);
            if (dir_fd >= 0) {
                result = (int64_t)dir_fd;
            }
        }
    }
    return result;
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

/* Distinct per-file st_ino: glibc's ld.so dedups already-loaded shared objects
 * by (st_dev, st_ino), so a constant inode makes every .so alias the first one
 * loaded. Callers pass a stable file identity (vfs_file_t.internal_id -- the
 * ISO9660 extent LBA etc.); 0 means "unknown", keep the legacy 1. The
 * timestamps are not set here: linux_fill_stat_for_path/_fd() ask the
 * filesystem for them (vfs_get_times()). */
static void linux_stat_fill_common_ino(linux_stat64_t *st, uint64_t size,
                                       uint64_t ino)
{
    st->st_dev = 0x8200u;
    st->st_ino = ino != 0u ? ino : 1u;
    st->st_nlink = 1;
    /* Single-user system: every file belongs to whoever is asking. Chromium
     * checks that its profile and socket directories are owned by the
     * current user before it uses them. */
    {
        uint32_t cu = 0, cg = 0;
        (void)process_get_credentials(process_get_current_pid(), &cu, &cg);
        st->st_uid = cu;
        st->st_gid = cg;
    }
    st->st_size = (int64_t)size;
    st->st_blksize = 512;
    st->st_blocks = (size + 511u) / 512u;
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

static void linux_stat_fill_common(linux_stat64_t *st, uint64_t size)
{
    linux_stat_fill_common_ino(st, size, 0u);
}

/* Directories have no filesystem-provided identity here, and they all used
 * to report st_ino 1 -- the same (st_dev, st_ino) for every directory.
 * Programs compare that pair to decide whether two paths are the same
 * directory: Wine maps a Unix path to a drive letter by finding the
 * dosdevices link whose target has the path's identity, so with every
 * directory equal, its own module directory /usr/lib/x86_64-linux-gnu/wine
 * became "C:\" and no builtin DLL (kernel32.dll first) could be found.
 * Derive a stable number from the resolved path instead (FNV-1a), kept out
 * of the range file identities use. */
static uint64_t linux_dir_ino(const char *path)
{
    uint64_t h = 0xcbf29ce484222325ULL;
    for (const char *p = path; *p != '\0'; ++p) {
        h ^= (uint8_t)*p;
        h *= 0x100000001b3ULL;
    }
    return (h | (1ULL << 62)) & ~(1ULL << 63);
}

/* Fill *st for a path. Returns 0 or a negative LINUX_E* code. Shared by
 * stat/lstat/newfstatat and statx, which used to carry two copies that had
 * drifted apart -- statx reported a fixed 0755 for every directory and never
 * asked vfs_get_mode(), so whichever of the two a program happened to use
 * decided whether it saw the real mode. */
static int64_t linux_fill_stat_for_fd(int32_t fd, linux_stat64_t *st,
                                      vfs_times_t *times);

/* If `path` is "/proc/<pid>/task" (or ".../task/"), the pid it names;
 * otherwise -1. */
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

/* The mode of a file whose filesystem keeps none: what Linux gives one on
 * vfat and iso9660, where everything is executable. The users' folders are
 * on FAT32, and Discord's launcher would not start the program it had just
 * installed there ("Bootstrap installed no usable host") for want of an x
 * bit; a chmod() cannot give it one. */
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

/* Everything but the timestamps, which it leaves in *times (pre-filled with
 * the boot time by linux_fill_stat_for_path()). */
static int64_t linux_fill_stat_for_path_node(const char *path, linux_stat64_t *st,
                                             vfs_times_t *times)
{
    memset(st, 0, sizeof(*st));

    /* Reached with the link itself only from lstat()/AT_SYMLINK_NOFOLLOW:
     * every following caller has already replaced it by its target. */
    if (linux_path_may_hold_links(path)) {
        char target[256];
        int32_t n = vfs_readlink(path, target, (uint32_t)sizeof(target));
        if (n > 0) {
            linux_stat_fill_common(st, (uint64_t)n);
            st->st_mode = 0xA000u | 0x1FFu; /* S_IFLNK | 0777 */
            (void)vfs_get_times(path, NULL, times); /* the link's own */
            return 0;
        }
    }

    vfs_file_t vf;
    if (vfs_find_file(path, &vf)) {
        linux_stat_fill_common_ino(st, vf.size, vf.internal_id);
        (void)vfs_get_times(path, &vf, times);
        if (devfs_path_is_device(path)) {
            st->st_mode = LINUX_S_IFCHR | 0x1B6u; /* crw-rw-rw- */
            st->st_size = 0;
            st->st_rdev = devfs_path_rdev(path);
        } else {
            int32_t stored = vfs_get_mode(path);
            st->st_mode = LINUX_S_IFREG |
                          (stored >= 0 ? (uint32_t)stored
                                       : linux_unstored_file_mode(&vf, true));
        }
        vfs_release_lookup(&vf);
        return 0;
    }

    /* /proc/self/fd/<n> is a symlink to whatever <n> is open on, and stat()
     * follows it. Chromium's sandbox walks that directory and fstatat()s
     * every entry to prove no directory descriptor is still open before it
     * locks itself down, so the answer has to be the descriptor's own type
     * rather than ENOENT. */
    {
        int32_t proc_fd = procfs_parse_fd_path(path);
        if (proc_fd >= 0) {
            return linux_fill_stat_for_fd(proc_fd, st, times);
        }
    }

    /* Not a file, so: is it a directory? Asking costs a directory handle,
     * because no filesystem here exposes a cheaper "is this a directory"
     * query -- which also means a filesystem that has run out of handles
     * answers this with "no such path". See TMPFS_DIR_HANDLE_MAX. */
    int32_t dir_handle = vfs_opendir(path);
    if (dir_handle < 0) {
        /* A bound AF_UNIX socket is a filesystem node on Linux (S_IFSOCK).
         * wineserver's clients lstat() it before connecting and give up on
         * ENOENT ("the wine server failed to run"). */
        if (unix_socket_path_bound(path)) {
            linux_stat_fill_common(st, 0);
            st->st_mode = LINUX_S_IFSOCK | 0x1EDu; /* srwxr-xr-x */
            return 0;
        }
        return LINUX_ENOENT;
    }
    (void)vfs_closedir(dir_handle);
    linux_stat_fill_common_ino(st, 0, linux_dir_ino(path));
    (void)vfs_get_times(path, NULL, times);
    /* The stored mode matters: mkdtemp() makes its directory 0700 and
       Chromium's ProcessSingleton CHECK()s that stat() says 0700 --
       reporting a fixed 0755 aborted the browser. */
    int32_t stored = vfs_get_mode(path);
    st->st_mode = LINUX_S_IFDIR | (uint32_t)(stored >= 0 ? stored : 0x1ED);
    /* /proc/<pid>/task counts threads through its link count, and that is how
     * Chromium's sandbox decides whether it is safe to lock itself down:
     *   fstatat(proc_fd, "self/task/", &st, 0);
     *   CHECK_LE(3UL, st.st_nlink);        // ".", "..", one thread
     *   return st.st_nlink == 3;           // single-threaded
     * With the default nlink of 1 the zygote died on that CHECK the moment it
     * started. Report ".", ".." plus one entry per thread. */
    {
        int32_t task_pid = linux_proc_task_dir_pid(path);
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

/* Times come from the filesystem when it records them (tmpfs, UDF, ISO9660,
 * FAT32, resolv.conf) and are the boot time otherwise -- stable either way.
 * They used to be the current time for every node, so everything looked
 * modified at every look: Wine compares wine.inf's mtime with the one it
 * stored in its prefix and rebuilt the whole prefix on each start. */
static int64_t linux_fill_stat_for_path(const char *path, linux_stat64_t *st,
                                        vfs_times_t *times)
{
    vfs_boot_times(times);
    int64_t rc = linux_fill_stat_for_path_node(path, st, times);
    if (rc == 0) {
        linux_stat_set_times(st, times);
    }
    return rc;
}

static int64_t linux_stat_path(const char *path, uint64_t statbuf_ptr)
{
    if (statbuf_ptr == 0u ||
        !process_user_buffer_is_valid((const void *)(uintptr_t)statbuf_ptr,
                                      sizeof(linux_stat64_t))) {
        return LINUX_EFAULT;
    }
    linux_stat64_t st;
    vfs_times_t times;
    int64_t rc = linux_fill_stat_for_path(path, &st, &times);
    if (rc != 0) {
        return rc;
    }
    if (copy_to_user_trusted((void *)(uintptr_t)statbuf_ptr, &st, sizeof(st)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

/* Fill *st for an already-open fd (fstat / statx+AT_EMPTY_PATH). Returns 0 or a
 * negative LINUX_E* code. Directory fds must report S_ISDIR: glibc's opendir()
 * fstat()s the fd it just opened and returns NULL for anything that is not a
 * directory, so without this every opendir() from a foreign binary failed --
 * which is why Xorg found no loadable modules ("No drivers available" ->
 * "no screens found") even though modules/{drivers,extensions,input} were on
 * the medium. */
static int64_t linux_fill_stat_for_fd_node(int32_t fd, linux_stat64_t *st,
                                           vfs_times_t *times)
{
    memset(st, 0, sizeof(*st));

    /* An AF_UNIX endpoint is S_IFSOCK. fstat() of one used to be EBADF, and
     * wineserver fstat()s every descriptor a client hands it: winex11 passes
     * its X connection that way, and with the EBADF Wine had no display
     * ("x11drv: Can't allocate handle for display fd"). Each endpoint gets
     * its own inode -- wineserver caches fd objects by (st_dev, st_ino). */
    if (unix_socket_exists(fd)) {
        linux_stat_fill_common_ino(st, 0, 0x534F434B00000000ULL + (uint64_t)(uint32_t)fd);
        st->st_mode = LINUX_S_IFSOCK | 0x1FFu;
        return 0;
    }

    vfs_file_t vf;
    uint32_t writable = 0;
    if (syscall_file_get_file_info(fd, &vf, &writable) == 0) {
        linux_stat_fill_common_ino(st, vf.size, vf.internal_id);
        (void)vfs_get_times(NULL, &vf, times);
        /* Character devices (e.g. /dev/dri/card0) must report S_IFCHR, not
         * S_IFREG: Mesa's gbm_create_device() checks S_ISCHR() on the fd and
         * silently returns NULL for regular files, which is why glamor
         * reported "couldn't get display device". */
        if (syscall_file_is_chardev(fd)) {
            st->st_mode = LINUX_S_IFCHR | 0x1B6u; /* crw-rw-rw- */
            /* Must agree with what stat() answers for the same node's path:
             * drm_device_has_rdev() stats /dev/dri/card0 and compares the
             * result against the fstat() of the fd it was handed. */
            st->st_rdev = devfs_file_rdev(&vf);
        } else {
            /* The file's own bits, as stat() of its path reports them. How
             * this descriptor was opened says nothing about the file:
             * wineserver opens a file read-only to delete it
             * (FILE_DELETE_ON_CLOSE), fstat()s it, and refuses with
             * STATUS_CANNOT_DELETE when no write bit is set -- which is how
             * every DeleteFile() under Wine failed while fstat() answered
             * 0444 for a read-only descriptor. Only a filesystem that keeps
             * no modes falls back to its writability. */
            int32_t stored = vfs_get_file_mode(&vf);
            uint32_t perm;
            if (stored >= 0) {
                perm = (uint32_t)stored;
            } else {
                perm = linux_unstored_file_mode(
                    &vf, writable != 0u || (vf.fs_driver != NULL &&
                                            vf.fs_driver->write_at != NULL));
            }
            st->st_mode = LINUX_S_IFREG | perm;
        }
        return 0;
    }
    if (syscall_file_is_dir(fd)) {
        char dpath[256];
        uint64_t dino = 0u;
        int32_t stored = -1;
        if (syscall_file_get_dir_path(fd, dpath, sizeof(dpath)) == 0) {
            dino = linux_dir_ino(dpath);
            (void)vfs_get_times(dpath, NULL, times);
            stored = vfs_get_mode(dpath);
        }
        linux_stat_fill_common_ino(st, 0, dino);
        /* What stat() of the path says (mkdtemp()'s 0700, for one). */
        st->st_mode = LINUX_S_IFDIR | (uint32_t)(stored >= 0 ? stored : 0x1ED);
        st->st_blksize = 4096;
        return 0;
    }
    syscall_socket_info_t info;
    if (syscall_socket_get_info(fd, &info) == 0) {
        linux_stat_fill_common(st, 0);
        st->st_mode = LINUX_S_IFREG | 0x1A4u;
        return 0;
    }
    /* An untouched 0/1/2 is the console (written to the serial port). It has
     * no table entry, so it used to be EBADF here -- which Electron reads as
     * "stdio is closed" and answers by freopen()ing all three onto /dev/null
     * (FixStdioStreams), so nothing an Electron program such as Discord
     * logs, nor the translator's strace, reached the serial log. Report it
     * as /dev/console (5:1): a character device that is not a tty (TCGETS on
     * it is ENOTTY, linux_ioctl_tty()), like /dev/null. Node.js then writes
     * console.log() to it with plain write()s. */
    if (syscall_file_std_is_console(fd)) {
        linux_stat_fill_common_ino(st, 0, 0x434F4E534F4C4500ULL + (uint64_t)(uint32_t)fd);
        st->st_mode = LINUX_S_IFCHR | 0x190u; /* crw--w---- */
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

static int64_t linux_getdents64(int32_t fd, uint64_t buf_ptr, uint64_t count)
{
    if (buf_ptr == 0u || count == 0u ||
        !process_user_buffer_is_valid((const void *)(uintptr_t)buf_ptr,
                                      count)) {
        return LINUX_EFAULT;
    }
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
            /* Already read from the directory: put it back for the next
             * call (it used to be dropped -- one name lost per buffer a
             * listing filled). Not even one entry fits: EINVAL, as Linux. */
            (void)syscall_file_unget_dir_dirent(fd, &entry);
            if (written == 0u) {
                return LINUX_EINVAL;
            }
            break;
        }
        linux_dirent64_t d;
        memset(&d, 0, sizeof(d));
        d.d_ino = 1;
        d.d_reclen = reclen;
        d.d_type = entry.is_directory ? 4u : 8u;
        memcpy(d.d_name, entry.name, name_len);
        d.d_name[name_len] = '\0';
        d.d_off = (int64_t)written + reclen;
        if (copy_to_user_trusted((uint8_t *)(uintptr_t)buf_ptr + written,
                                 &d, reclen) != 0u) {
            return LINUX_EFAULT;
        }
        written += reclen;
    }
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

/*
 * Namespaces, chroot and seccomp.
 *
 * Chromium refuses to start without --no-sandbox unless it can build a
 * "layer one" sandbox, and on Linux that means unprivileged user namespaces:
 * it probes /proc/self/ns/user, forks with CLONE_NEWUSER, writes the id maps,
 * chroots to an empty directory and drops its capabilities. Every one of
 * those steps has to succeed for the browser to get past
 * ZygoteHostImpl::Init.
 *
 * What is real here and what is not:
 *   - chroot(2) is real. It redirects every absolute path the process
 *     resolves (linux_apply_root), which is what actually removes the
 *     filesystem from a sandboxed renderer's reach, and it is what Chromium
 *     verifies by checking /proc has gone.
 *   - capabilities are real state: capset() records the set and capget()
 *     reports it back, so DropAllCapabilities() followed by HasAnyCapability()
 *     answers correctly.
 *   - the namespaces themselves are NOT isolation. This kernel has one pid
 *     space, one network stack and one mount table, and CLONE_NEWPID /
 *     CLONE_NEWNET / CLONE_NEWNS are accepted and ignored. A renderer is
 *     confined to the extent that it has no filesystem, no capabilities and
 *     no descriptors it was not given -- it is not confined from the other
 *     processes on the system.
 *   - seccomp-bpf ("layer two") is deliberately reported as unsupported
 *     rather than faked. A filter that is accepted and not enforced would
 *     make about:sandbox claim a syscall firewall that does not exist;
 *     Chromium handles an absent one by running without it and saying so.
 */
#define LINUX_CLONE_NEWNS     0x00020000u
#define LINUX_CLONE_NEWCGROUP 0x02000000u
#define LINUX_CLONE_NEWUTS    0x04000000u
#define LINUX_CLONE_NEWIPC    0x08000000u
#define LINUX_CLONE_NEWUSER   0x10000000u
#define LINUX_CLONE_NEWPID    0x20000000u
#define LINUX_CLONE_NEWNET    0x40000000u
#define LINUX_CLONE_NEW_ANY   (LINUX_CLONE_NEWNS | LINUX_CLONE_NEWCGROUP | \
                               LINUX_CLONE_NEWUTS | LINUX_CLONE_NEWIPC | \
                               LINUX_CLONE_NEWUSER | LINUX_CLONE_NEWPID | \
                               LINUX_CLONE_NEWNET)

/* Linux capability sets, per process.
 *
 * capget() used to answer "all bits set" unconditionally, which made
 * Credentials::DropAllCapabilities() followed by HasAnyCapability() report
 * that the drop had not worked. The three sets are stored as the 64-bit
 * values a v3 capget/capset exchanges; everything starts fully privileged
 * because this is a uid-0 system. */
typedef struct {
    uint64_t effective;
    uint64_t permitted;
    uint64_t inheritable;
    uint8_t  valid;
} linux_caps_t;

static linux_caps_t g_linux_caps[OS_CONFIG_PROCESS_MAX_COUNT];

static linux_caps_t *linux_caps_for_current(void)
{
    int32_t pid = process_memory_owner_pid_of(process_get_current_pid());
    if (pid < 0 || pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        return NULL;
    }
    linux_caps_t *caps = &g_linux_caps[pid];
    if (!caps->valid) {
        caps->effective = ~0ULL;
        caps->permitted = ~0ULL;
        caps->inheritable = 0ULL;
        caps->valid = 1u;
    }
    return caps;
}

/* A capget/capset data block is two {effective, permitted, inheritable}
 * 32-bit triples for the v3 layout: index 0 carries bits 0..31, index 1 bits
 * 32..63, and the fields are interleaved per index. */
typedef struct {
    uint32_t effective;
    uint32_t permitted;
    uint32_t inheritable;
} linux_cap_data_t;

static int64_t linux_capget(uint64_t header_ptr, uint64_t data_ptr)
{
    (void)header_ptr;
    linux_caps_t *caps = linux_caps_for_current();
    if (caps == NULL) {
        return LINUX_EINVAL;
    }
    if (data_ptr == 0u) {
        return 0; /* header-only probe: "the version is fine" */
    }
    linux_cap_data_t data[2];
    data[0].effective   = (uint32_t)(caps->effective & 0xFFFFFFFFu);
    data[0].permitted   = (uint32_t)(caps->permitted & 0xFFFFFFFFu);
    data[0].inheritable = (uint32_t)(caps->inheritable & 0xFFFFFFFFu);
    data[1].effective   = (uint32_t)(caps->effective >> 32);
    data[1].permitted   = (uint32_t)(caps->permitted >> 32);
    data[1].inheritable = (uint32_t)(caps->inheritable >> 32);
    if (copy_to_user((void *)(uintptr_t)data_ptr, data, sizeof(data)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

static int64_t linux_capset(uint64_t header_ptr, uint64_t data_ptr)
{
    (void)header_ptr;
    linux_caps_t *caps = linux_caps_for_current();
    if (caps == NULL) {
        return LINUX_EINVAL;
    }
    if (data_ptr == 0u) {
        return LINUX_EFAULT;
    }
    linux_cap_data_t data[2];
    if (copy_from_user(data, (const void *)(uintptr_t)data_ptr,
                       sizeof(data)) != 0u) {
        return LINUX_EFAULT;
    }
    caps->effective = (uint64_t)data[0].effective |
                      ((uint64_t)data[1].effective << 32);
    caps->permitted = (uint64_t)data[0].permitted |
                      ((uint64_t)data[1].permitted << 32);
    caps->inheritable = (uint64_t)data[0].inheritable |
                        ((uint64_t)data[1].inheritable << 32);
    return 0;
}

static int64_t linux_unshare(uint64_t flags)
{
    /* CLONE_FS/CLONE_FILES/CLONE_SYSVSEM detach shared state a thread was
     * created with; nothing here shares those per-thread to begin with. The
     * namespace bits are accepted as described above. */
    const uint64_t known = LINUX_CLONE_NEW_ANY | LINUX_CLONE_FS |
                           0x00000400u /* CLONE_FILES */ |
                           0x00040000u /* CLONE_SYSVSEM */;
    if ((flags & ~known) != 0u) {
        return LINUX_EINVAL;
    }
    if ((flags & LINUX_CLONE_NEWUSER) != 0u) process_enter_userns();
    return 0;
}

static int64_t linux_chroot(uint64_t path_ptr)
{
    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path),
                                    (const char *)(uintptr_t)path_ptr);
    if (rc < 0) {
        return rc;
    }
    /* Resolve against the root already in force, so a second chroot nests
     * the way Linux's does. */
    rc = linux_resolve_path(path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    /* "/proc/self/..." names the *caller*. Chromium chroots a short-lived
     * helper (clone(CLONE_FS)) to /proc/self/fdinfo/ precisely so that the
     * directory disappears when the helper exits, leaving the sandboxed
     * process rooted in nothing. Keeping the literal "self" would re-resolve
     * to whichever process looks later -- a live directory. Pin the pid. */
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
    /* It has to be a directory that exists: Chromium chroots to
     * /proc/self/fdinfo and would otherwise be confined to nothing at all. */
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

static int64_t linux_seccomp(uint64_t operation)
{
    /* SECCOMP_GET_ACTION_AVAIL(2) / SECCOMP_GET_NOTIF_SIZES(3) are probes;
     * SET_MODE_STRICT(0) and SET_MODE_FILTER(1) would install a filter this
     * kernel cannot enforce. Report the feature as absent. Chromium's
     * KernelSupportsSeccompBPF() reads that and runs with layer one only. */
    (void)operation;
    return LINUX_ENOSYS;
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
        case LINUX_PR_SET_NAME: {
            /* Linux truncates at 16 bytes (15 + NUL) and never fails on a
             * long name. linux_copy_cstring() reports "no NUL within the
             * buffer" as EFAULT, which turned every Chromium thread name
             * longer than 15 characters ("ThreadPoolForegroundWorker", ...)
             * into a failed prctl. Copy byte by byte and stop at the cap. */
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
    uint64_t len = strlen(cwd) + 1u;
    if (len > size) {
        return LINUX_ENAMETOOLONG;
    }
    return copy_to_user_trusted((void *)(uintptr_t)buf, cwd, len) != 0u ?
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

static inline uint16_t linux_be16_to_host(uint16_t value)
{
    return (uint16_t)((value >> 8) | (uint16_t)(value << 8));
}

static inline uint32_t linux_be32_to_host(uint32_t value)
{
    return ((value & 0xFFu) << 24) | ((value & 0xFF00u) << 8) |
           ((value >> 8) & 0xFF00u) | ((value >> 24) & 0xFFu);
}

/* The kernel network stack keeps IPv4 addresses as host-order uint32_t
 * values.  sockaddr_in, on the other hand, is a byte-level Linux ABI and
 * always carries s_addr in network byte order.  Conversion happens in both
 * directions even though the two operations have the same bit shuffle on
 * the little-endian targets we currently support; naming the outbound case
 * makes it much harder to accidentally expose the internal representation. */
static inline uint32_t linux_host_to_be32(uint32_t value)
{
    return ((value & 0xFFu) << 24) | ((value & 0xFF00u) << 8) |
           ((value >> 8) & 0xFF00u) | ((value >> 24) & 0xFFu);
}

typedef struct {
    uint16_t sun_family;
    char sun_path[108];
} linux_sockaddr_un_t;

/* Peeks sa_family (identical offset/width in every Linux sockaddr_*
 * variant) without committing to a full sockaddr_in vs sockaddr_un copy. */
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

/* Render a sockaddr_un as the flat string the AF_UNIX table keys on.
 *
 * Abstract addresses (sun_path[0] == '\0', the name running to addr_len) must
 * NOT be flattened with strlen(): that yields "" for every one of them, so
 * they all alias each other and any connect() matches whichever unrelated
 * socket happens to be bound to "". That is exactly what broke X clients here
 * -- libxcb tries the abstract socket first, so Doom's connect() "succeeded"
 * against the wrong endpoint and then hung on a handshake nobody would answer.
 * Encode them the way Linux itself displays them (ss, /proc/net/unix): a
 * leading '@' followed by the name. Names containing embedded NULs are
 * truncated at the first one; nothing in tree uses those. */
static int64_t linux_copy_sockaddr_un(uint64_t addr_ptr, uint64_t addr_len,
                                      char *path_out, uint64_t path_cap)
{
    if (addr_ptr == 0u) {
        return LINUX_EFAULT;
    }
    linux_sockaddr_un_t addr;
    memset(&addr, 0, sizeof(addr));
    if (copy_from_user(&addr, (const void *)(uintptr_t)addr_ptr,
                       sizeof(addr)) != 0u) {
        return LINUX_EFAULT;
    }
    if (addr.sun_family != LINUX_AF_UNIX) {
        return LINUX_EAFNOSUPPORT;
    }
    addr.sun_path[sizeof(addr.sun_path) - 1] = '\0';

    const uint64_t path_off = offsetof(linux_sockaddr_un_t, sun_path);

    if (addr.sun_path[0] == '\0') {
        /* Unnamed (addr_len covers only sun_family): autobind, unsupported. */
        if (addr_len <= path_off) {
            return LINUX_EINVAL;
        }
        uint64_t avail = addr_len - path_off;
        if (avail > sizeof(addr.sun_path) - 1u) {
            avail = sizeof(addr.sun_path) - 1u;
        }
        uint64_t len = strlen(addr.sun_path + 1); /* stops at an embedded NUL */
        if (len > avail - 1u) {
            len = avail - 1u;
        }
        if (len == 0u) {
            return LINUX_EINVAL;
        }
        if (len + 2u > path_cap) {
            return LINUX_ENAMETOOLONG;
        }
        path_out[0] = '@';
        memcpy(path_out + 1, addr.sun_path + 1, len);
        path_out[len + 1u] = '\0';
        return 0;
    }

    uint64_t len = strlen(addr.sun_path);
    if (len + 1u > path_cap) {
        return LINUX_ENAMETOOLONG;
    }
    memcpy(path_out, addr.sun_path, len + 1u);
    return 0;
}

static int64_t linux_copy_sockaddr_in(uint64_t addr_ptr, uint32_t *ip_out,
                                      uint16_t *port_out)
{
    if (addr_ptr == 0u) {
        return LINUX_EFAULT;
    }
    linux_sockaddr_in_t addr;
    if (copy_from_user(&addr, (const void *)(uintptr_t)addr_ptr,
                       sizeof(addr)) != 0u) {
        return LINUX_EFAULT;
    }
    if (addr.sin_family != LINUX_AF_INET) {
        return LINUX_EAFNOSUPPORT;
    }
    if (ip_out != NULL) *ip_out = linux_be32_to_host(addr.sin_addr);
    if (port_out != NULL) *port_out = linux_be16_to_host(addr.sin_port);
    return 0;
}

/* socketpair(2) - only AF_UNIX is meaningful here (Mojo IPC's primary
 * transport - TODO_Chromium_LinuxABI.md 3.7). */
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
    /* The type matters: SOCK_SEQPACKET keeps message boundaries, and
     * Chromium's zygote protocol depends on reading one request per call. */
    int64_t rc = unix_socket_pair_typed((int32_t)base_type, fds);
    if (rc < 0) {
        /* ENFILE (endpoint table full) is reported as itself, so a failure
         * says which limit was hit; anything else is an allocation failure. */
        return rc == -23 ? rc : LINUX_ENOMEM;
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
        /* SOCK_STREAM(1), or SOCK_SEQPACKET(5)/SOCK_DGRAM(2), which keep
         * message boundaries (UnixSocket.c, `seqpacket`). */
        if (base_type != LINUX_SOCK_STREAM && base_type != 5u && base_type != 2u) {
            return LINUX_EPROTONOSUPPORT;
        }
        int64_t fd = unix_socket_create((int32_t)base_type);
        if (fd < 0) return fd == -23 ? fd : LINUX_ENOMEM;
        return fd;
    }
    if (domain != LINUX_AF_INET) {
        return LINUX_EAFNOSUPPORT;
    }
    if (base_type != LINUX_SOCK_STREAM && base_type != LINUX_SOCK_DGRAM) {
        return LINUX_EPROTONOSUPPORT;
    }
    int32_t fd = syscall_socket_create((int32_t)base_type);
    if (fd < 0) {
        /* The system-wide socket table is full: ENFILE, as on Linux. */
        return -23;
    }
    /* SOCK_NONBLOCK (0x800) is honored up front; SOCK_CLOEXEC (0x80000) is
     * accepted but sockets have no per-fd close-on-exec bit yet (they always
     * inherit across execve, the POSIX default). */
    if ((type & 0x800u) != 0u) {
        (void)syscall_socket_set_nonblocking(fd, 1);
    }
    return (int64_t)fd;
}

/* A pathname AF_UNIX address names a file relative to the cwd, exactly like
 * open() does. The socket table matches names as strings, so a relative name
 * has to be made absolute first or bind("socket") and connect("socket") only
 * meet when both sides happen to use the same spelling -- and stat() cannot
 * find the node. wineserver binds "socket" inside its server directory and
 * the client lstat()s and connects to it from there. Abstract names ('@...')
 * and names that would no longer fit are left as they are. */
static void linux_absolutize_unix_path(char *path, uint64_t cap)
{
    if (path[0] == '/' || path[0] == '@' || path[0] == '\0') {
        return;
    }
    char full[256];
    uint64_t len = strlen(path);
    if (len + 1u > sizeof(full)) {
        return;
    }
    memcpy(full, path, len + 1u);
    if (linux_resolve_path(full, sizeof(full)) < 0) {
        return;
    }
    uint64_t flen = strlen(full);
    if (flen + 1u > cap) {
        return;
    }
    memcpy(path, full, flen + 1u);
}

/* sockaddr_nl { u16 nl_family; u16 pad; u32 nl_pid; u32 nl_groups; } */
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
        char path[110];
        rc = linux_copy_sockaddr_un(addr_ptr, addr_len, path, sizeof(path));
        if (rc < 0) return rc;
        linux_absolutize_unix_path(path, sizeof(path));
        rc = unix_socket_bind((int32_t)fd, path);
        return rc < 0 ? LINUX_EINVAL : rc;
    }
    uint32_t ip;
    uint16_t port;
    rc = linux_copy_sockaddr_in(addr_ptr, &ip, &port);
    if (rc < 0) {
        return rc;
    }
    return (int64_t)syscall_socket_bind_addr((int32_t)fd, ip, port);
}

static int64_t linux_socket_connect(uint64_t fd, uint64_t addr_ptr,
                                    uint64_t addr_len)
{
    if (unix_socket_is_netlink((int32_t)fd)) {
        return 0; /* the only peer a NETLINK_ROUTE socket has is the kernel */
    }
    uint16_t family = 0;
    int64_t rc = linux_sockaddr_family(addr_ptr, &family);
    if (rc < 0) {
        return rc;
    }
    if (family == LINUX_AF_UNIX) {
        char path[110];
        rc = linux_copy_sockaddr_un(addr_ptr, addr_len, path, sizeof(path));
        if (rc < 0) return rc;
        linux_absolutize_unix_path(path, sizeof(path));
        rc = unix_socket_connect((int32_t)fd, path);
        if (rc == -111) return LINUX_ENOENT; /* nobody listens there */
        if (rc == -14) return LINUX_EINVAL;  /* not an AF_UNIX socket */
        return rc;
    }
    if (family == 0u /* AF_UNSPEC */ &&
        syscall_socket_get_type((int32_t)fd) == (int32_t)LINUX_SOCK_DGRAM) {
        /* Dissolve the association. glibc's getaddrinfo() does this between
         * the addresses it probes for their source address. */
        return syscall_socket_disconnect((int32_t)fd) == 0 ? 0 : LINUX_EINVAL;
    }
    uint32_t ip;
    uint16_t port;
    rc = linux_copy_sockaddr_in(addr_ptr, &ip, &port);
    if (rc < 0) {
        return rc;
    }
    rc = (int64_t)syscall_socket_connect((int32_t)fd, ip, port);
    if (rc == 0 &&
        syscall_socket_get_type((int32_t)fd) == (int32_t)LINUX_SOCK_STREAM &&
        syscall_socket_is_nonblocking((int32_t)fd)) {
        /* The TCP stack only fires the SYN here; the 3-way handshake finishes
         * asynchronously. Non-blocking connect(2) must report EINPROGRESS so
         * the caller waits for POLLOUT and then reads SO_ERROR (which already
         * synthesises ECONNREFUSED/ETIMEDOUT once the connection dies). */
        return LINUX_EINPROGRESS;
    }
    return rc;
}

static int64_t linux_socket_accept(uint64_t fd, uint64_t addr_ptr,
                                   uint64_t addr_len_ptr)
{
    if (unix_socket_fd_in_range((int32_t)fd)) {
        int64_t accepted = unix_socket_accept((int32_t)fd);
        if (accepted < 0) return accepted;
        if (addr_len_ptr != 0u) {
            int32_t addr_len = 0;
            (void)copy_to_user((void *)(uintptr_t)addr_len_ptr, &addr_len,
                               sizeof(addr_len));
        }
        return accepted;
    }
    if (addr_ptr != 0u && addr_len_ptr != 0u) {
        int32_t addr_len = 0;
        if (copy_from_user(&addr_len, (const void *)(uintptr_t)addr_len_ptr,
                           sizeof(addr_len)) != 0u) {
            return LINUX_EFAULT;
        }
        if (addr_len < (int32_t)sizeof(linux_sockaddr_in_t)) {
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
        linux_sockaddr_in_t addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = LINUX_AF_INET;
        addr.sin_port = linux_be16_to_host(info.remote_port);
        addr.sin_addr = linux_host_to_be32(info.remote_ip);
        if (copy_to_user((void *)(uintptr_t)addr_ptr, &addr,
                         sizeof(addr)) != 0u) {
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

/* accept4(2) (syscall 288): accept() plus SOCK_NONBLOCK/SOCK_CLOEXEC applied to
 * the new fd. glibc's accept() is a thin wrapper over this. */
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

/* If a stream send failed because the peer is gone (EPIPE), apply POSIX
 * SIGPIPE semantics unless the caller passed MSG_NOSIGNAL. Returns the value
 * the syscall should yield. */
static int64_t linux_send_result_sigpipe(int64_t result, uint64_t flags)
{
    if (result == 0) {
        /* The connection's send buffer is full (or the segment could not go
         * out). send() never returns 0 for a non-empty buffer on Linux; a
         * caller loops on it as "0 bytes written, try again" -- Chromium's
         * SocketBIOAdapter did, burning the network thread instead of
         * waiting for EPOLLOUT. EAGAIN is the real answer; for a blocking
         * socket the dispatcher parks and restarts the call. Callers pass
         * only non-empty writes here. */
        return LINUX_EAGAIN;
    }
    if (result == (int64_t)OS_STATUS_BROKEN_PIPE) {
        if ((flags & 0x4000u) == 0u) { /* MSG_NOSIGNAL */
            int32_t self = process_get_current_pid();
            if (self >= 0) {
                (void)process_signal_deliver(self, 13 /* SIGPIPE */);
            }
        }
        return -32; /* EPIPE */
    }
    return result;
}

static int64_t linux_socket_sendto(uint64_t fd, uint64_t buf, uint64_t len,
                                   uint64_t flags, uint64_t addr_ptr,
                                   uint64_t addr_len)
{
    (void)addr_len;
    if (len > 65535u) {
        len = 65535u;
    }
    if (len != 0u &&
        !process_user_buffer_is_valid((const void *)(uintptr_t)buf, len)) {
        return LINUX_EFAULT;
    }
    if (unix_socket_fd_in_range((int32_t)fd)) {
        /* AF_UNIX has no notion of a per-call destination address (Mojo
         * IPC always uses plain send()/recv() on an already-connected or
         * socketpair()-created endpoint), so addr_ptr is ignored here
         * exactly like Linux does for a connected/pair-created socket. */
        int64_t sent = unix_socket_send((int32_t)fd,
                                        (const void *)(uintptr_t)buf, len);
        /* As in recvfrom above: EAGAIN (ring full) has to stay EAGAIN so the
         * caller retries instead of treating the write as fatal. */
        return sent;
    }

    uint32_t dst_ip = 0;
    uint16_t dst_port = 0;
    if (addr_ptr != 0u) {
        int64_t rc = linux_copy_sockaddr_in(addr_ptr, &dst_ip, &dst_port);
        if (rc < 0) {
            return rc;
        }
    }

    if (syscall_socket_get_type((int32_t)fd) == (int32_t)LINUX_SOCK_STREAM) {
        /* TCP: an address argument only makes sense as an implicit
         * connect() on a not-yet-connected socket (matches historical
         * behavior here); once connected, sendto()'s address is ignored
         * like Linux does for connection-oriented sockets. */
        if (addr_ptr != 0u && dst_port != 0u && dst_ip != 0u) {
            int64_t rc2 = linux_socket_connect(fd, addr_ptr, addr_len);
            if (rc2 < 0 && rc2 != LINUX_EINVAL) {
                /* EINVAL here most likely means "already connected",
                 * which is fine for a subsequent sendto(). */
                return rc2;
            }
        }
        if (len == 0u) {
            return 0;
        }
        int64_t sent = (int64_t)syscall_socket_send(
            (int32_t)fd, (const void *)(uintptr_t)buf, (uint16_t)len);
        return linux_send_result_sigpipe(sent, flags);
    }

    /* UDP: each sendto() targets its own address independently (no
     * implicit connect()); dst_ip/dst_port are 0 when addr_ptr was NULL,
     * in which case syscall_socket_sendto() falls back to the
     * connect(2)-recorded default peer, if any. */
    return (int64_t)syscall_socket_sendto((int32_t)fd,
                                          (const void *)(uintptr_t)buf,
                                          (uint16_t)len, dst_ip, dst_port);
}

/* recv(2) flags the inet path acts on. MSG_PEEK matters for correctness:
 * Chromium probes connections with recv(fd, &c, 1, MSG_PEEK) -- before
 * reusing a pooled one and before opening each new HTTP/2 stream -- and
 * while the flag was ignored each probe ate a byte of the TLS stream
 * (ERR_SSL_PROTOCOL_ERROR on everything that connection carried afterwards;
 * see tcp_peek()). */
#define LINUX_MSG_PEEK 0x2u

static int64_t linux_socket_recvfrom(uint64_t fd, uint64_t buf, uint64_t len,
                                     uint64_t flags, uint64_t addr_ptr,
                                     uint64_t addr_len_ptr)
{
    if (len > 65535u) {
        len = 65535u;
    }
    if (len != 0u &&
        !process_user_buffer_is_valid((const void *)(uintptr_t)buf, len)) {
        return LINUX_EFAULT;
    }
    if (unix_socket_fd_in_range((int32_t)fd)) {
        int64_t got = unix_socket_recv((int32_t)fd, (void *)(uintptr_t)buf, len);
        /* Report what actually happened. Collapsing every error to EBUSY threw
         * away the one distinction the caller cares about: EAGAIN means "not
         * yet, wait" and anything else means "give up". libxcb's read_block()
         * retries on EAGAIN and aborts the connection on anything else, so an
         * EBUSY here ended the X11 handshake after a single recv() -- the X
         * server had accepted the client and was still composing its reply.
         * See TODO_Doom_Xorg_MethodA.md M23. */
        if (got < 0) return got;
        if (addr_len_ptr != 0u) {
            int32_t addr_len = 0;
            if (addr_ptr != 0u && unix_socket_is_netlink((int32_t)fd)) {
                /* From the kernel: sockaddr_nl, pid 0. */
                const uint32_t nl[3] = { LINUX_AF_NETLINK, 0u, 0u };
                int32_t room = 0;
                if (copy_from_user(&room, (const void *)(uintptr_t)addr_len_ptr,
                                   sizeof(room)) == 0u &&
                    room >= (int32_t)sizeof(nl) &&
                    copy_to_user((void *)(uintptr_t)addr_ptr, nl, sizeof(nl)) == 0u) {
                    addr_len = (int32_t)sizeof(nl);
                }
            }
            (void)copy_to_user((void *)(uintptr_t)addr_len_ptr, &addr_len,
                               sizeof(addr_len));
        }
        return got;
    }

    uint32_t src_ip = 0;
    uint16_t src_port = 0;
    int need_addr = (addr_ptr != 0u);
    int64_t result = (int64_t)syscall_socket_recvfrom_flags(
        (int32_t)fd, (void *)(uintptr_t)buf, (uint16_t)len,
        need_addr ? &src_ip : NULL, need_addr ? &src_port : NULL,
        (flags & LINUX_MSG_PEEK) != 0u ? SYSCALL_SOCKET_RECV_PEEK : 0u);

    if (result >= 0 && need_addr) {
        linux_sockaddr_in_t addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = LINUX_AF_INET;
        addr.sin_port = linux_be16_to_host(src_port);
        addr.sin_addr = linux_host_to_be32(src_ip);
        if (copy_to_user((void *)(uintptr_t)addr_ptr, &addr, sizeof(addr)) != 0u) {
            return LINUX_EFAULT;
        }
        if (addr_len_ptr != 0u) {
            int32_t addr_len = (int32_t)sizeof(addr);
            if (copy_to_user((void *)(uintptr_t)addr_len_ptr, &addr_len,
                             sizeof(addr_len)) != 0u) {
                return LINUX_EFAULT;
            }
        }
    }
    return result;
}

/* recvmsg(2)/sendmsg(2) on AF_INET sockets.
 *
 * Only AF_UNIX used to be routed here; an AF_INET socket got EOPNOTSUPP.
 * Chromium's DNS client sends its queries with sendto() but reads every reply
 * with recvmsg(), so each answer that arrived was left in the queue, the query
 * timed out and was re-sent, and pages failed with
 * DNS_PROBE_FINISHED_NO_INTERNET.
 *
 * The data goes through a staging buffer the size of one datagram: a UDP
 * payload always fits, and a stream socket is allowed to return (or accept)
 * less than was asked for. msg_control is not modelled -- no ancillary data
 * is ever delivered, so msg_controllen comes back 0. */
#define LINUX_INET_MSG_STAGING 1536u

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
    uint64_t iov_base;
    uint64_t iov_len;
} linux_iovec_inet_t;

/* One receive into the vectors at `iov_ptr`: a whole datagram for UDP, up
 * to one staging buffer of the stream for TCP. *src_ip / *src_port get the
 * sender. */
static int64_t linux_inet_recv_iov(uint64_t fd, uint64_t iov_ptr,
                                   uint64_t iovlen, uint64_t flags,
                                   uint32_t *src_ip, uint16_t *src_port)
{
    if (iovlen > 1024u) {
        return LINUX_EINVAL;
    }
    uint64_t want = 0u;
    for (uint64_t i = 0; i < iovlen && want < LINUX_INET_MSG_STAGING; ++i) {
        linux_iovec_inet_t iov;
        if (copy_from_user(&iov, (const void *)(uintptr_t)(iov_ptr + i * sizeof(iov)),
                           sizeof(iov)) != 0u) {
            return LINUX_EFAULT;
        }
        want += iov.iov_len;
    }
    if (want > LINUX_INET_MSG_STAGING) {
        want = LINUX_INET_MSG_STAGING;
    }

    uint8_t staging[LINUX_INET_MSG_STAGING];
    int64_t got = (int64_t)syscall_socket_recvfrom_flags(
        (int32_t)fd, staging, (uint16_t)want, src_ip, src_port,
        (flags & LINUX_MSG_PEEK) != 0u ? SYSCALL_SOCKET_RECV_PEEK : 0u);
    if (got == 0 && want != 0u && (flags & 0x40u /* MSG_DONTWAIT */) != 0u &&
        syscall_socket_get_type((int32_t)fd) == (int32_t)LINUX_SOCK_DGRAM) {
        return LINUX_EAGAIN;
    }
    if (got < 0) {
        return got;
    }

    uint64_t done = 0u;
    for (uint64_t i = 0; i < iovlen && done < (uint64_t)got; ++i) {
        linux_iovec_inet_t iov;
        if (copy_from_user(&iov, (const void *)(uintptr_t)(iov_ptr + i * sizeof(iov)),
                           sizeof(iov)) != 0u) {
            return LINUX_EFAULT;
        }
        uint64_t n = (uint64_t)got - done;
        if (n > iov.iov_len) n = iov.iov_len;
        if (n != 0u && copy_to_user((void *)(uintptr_t)iov.iov_base, staging + done, n) != 0u) {
            return LINUX_EFAULT;
        }
        done += n;
    }
    return (int64_t)done;
}

static int64_t linux_inet_recvmsg(uint64_t fd, uint64_t msg_ptr, uint64_t flags)
{
    linux_msghdr_inet_t msg;
    if (copy_from_user(&msg, (const void *)(uintptr_t)msg_ptr, sizeof(msg)) != 0u) {
        return LINUX_EFAULT;
    }
    uint32_t src_ip = 0u;
    uint16_t src_port = 0u;
    int64_t got = linux_inet_recv_iov(fd, msg.msg_iov, msg.msg_iovlen, flags,
                                      &src_ip, &src_port);
    if (got < 0) {
        return got;
    }
    const uint64_t done = (uint64_t)got;

    uint32_t namelen = 0u;
    if (msg.msg_name != 0u && msg.msg_namelen >= sizeof(linux_sockaddr_in_t)) {
        linux_sockaddr_in_t addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = LINUX_AF_INET;
        addr.sin_port = linux_be16_to_host(src_port);
        addr.sin_addr = linux_host_to_be32(src_ip);
        if (copy_to_user((void *)(uintptr_t)msg.msg_name, &addr, sizeof(addr)) != 0u) {
            return LINUX_EFAULT;
        }
        namelen = (uint32_t)sizeof(addr);
    }
    msg.msg_namelen = namelen;
    msg.msg_controllen = 0u;
    msg.msg_flags = 0;
    if (copy_to_user((void *)(uintptr_t)msg_ptr, &msg, sizeof(msg)) != 0u) {
        return LINUX_EFAULT;
    }
    return (int64_t)done;
}

/* One send gathered from the vectors at `iov_ptr`: a whole datagram for UDP
 * (to dst_ip:dst_port, or the connected peer when both are 0), up to one
 * staging buffer of the stream for TCP. */
static int64_t linux_inet_send_iov(uint64_t fd, uint64_t iov_ptr,
                                   uint64_t iovlen, uint64_t flags,
                                   uint32_t dst_ip, uint16_t dst_port)
{
    if (iovlen > 1024u) {
        return LINUX_EINVAL;
    }
    uint8_t staging[LINUX_INET_MSG_STAGING];
    uint64_t len = 0u;
    for (uint64_t i = 0; i < iovlen && len < LINUX_INET_MSG_STAGING; ++i) {
        linux_iovec_inet_t iov;
        if (copy_from_user(&iov, (const void *)(uintptr_t)(iov_ptr + i * sizeof(iov)),
                           sizeof(iov)) != 0u) {
            return LINUX_EFAULT;
        }
        uint64_t n = iov.iov_len;
        if (n > LINUX_INET_MSG_STAGING - len) n = LINUX_INET_MSG_STAGING - len;
        if (n != 0u && copy_from_user(staging + len, (const void *)(uintptr_t)iov.iov_base, n) != 0u) {
            return LINUX_EFAULT;
        }
        len += n;
    }
    if (syscall_socket_get_type((int32_t)fd) == (int32_t)LINUX_SOCK_STREAM) {
        if (len == 0u) {
            return 0;
        }
        int64_t sent = (int64_t)syscall_socket_send((int32_t)fd, staging, (uint16_t)len);
        return linux_send_result_sigpipe(sent, flags);
    }
    /* `staging` is kernel memory: the plain syscall_socket_sendto() refuses
     * it for UDP, and every UDP sendmsg()/sendmmsg() used to fail with EIO. */
    return (int64_t)syscall_socket_sendto_kernel((int32_t)fd, staging,
                                                 (uint16_t)len, dst_ip, dst_port);
}

static int64_t linux_inet_sendmsg(uint64_t fd, uint64_t msg_ptr, uint64_t flags)
{
    linux_msghdr_inet_t msg;
    if (copy_from_user(&msg, (const void *)(uintptr_t)msg_ptr, sizeof(msg)) != 0u) {
        return LINUX_EFAULT;
    }
    uint32_t dst_ip = 0u;
    uint16_t dst_port = 0u;
    if (msg.msg_name != 0u && msg.msg_namelen != 0u) {
        int64_t rc = linux_copy_sockaddr_in(msg.msg_name, &dst_ip, &dst_port);
        if (rc < 0) {
            return rc;
        }
    }
    return linux_inet_send_iov(fd, msg.msg_iov, msg.msg_iovlen, flags,
                               dst_ip, dst_port);
}

/* readv(2)/writev(2) on an AF_INET socket are recv()/send() into and out of
 * the vectors. On a stream each vector goes straight to the socket in turn
 * (no staging copy: TLS records are larger than one), stopping at the first
 * short transfer the way read()/write() report one; a datagram is a single
 * recvmsg()/sendmsg() over all of them. The dispatcher turns EAGAIN on a
 * blocking socket into a wait, as for read()/write(). */
static int64_t linux_inet_readv(int32_t fd, uint64_t iov, int32_t iovcnt)
{
    if (syscall_socket_get_type(fd) != (int32_t)LINUX_SOCK_STREAM) {
        return linux_inet_recv_iov((uint64_t)fd, iov, (uint64_t)iovcnt, 0u,
                                   NULL, NULL);
    }
    uint64_t total = 0u;
    for (int32_t index = 0; index < iovcnt; ++index) {
        linux_iovec_t vector;
        if (copy_from_user(&vector, (const linux_iovec_t *)(uintptr_t)iov + index,
                           sizeof(vector)) != 0u) {
            return total != 0u ? (int64_t)total : LINUX_EFAULT;
        }
        uint64_t offset = 0u;
        while (offset < vector.length) {
            uint64_t want = vector.length - offset;
            if (want > 65535u) want = 65535u; /* linux_socket_recvfrom()'s cap */
            int64_t got = linux_socket_recvfrom((uint64_t)fd, vector.base + offset,
                                                want, 0u, 0u, 0u);
            if (got < 0) return total != 0u ? (int64_t)total : got;
            if (got == 0) return (int64_t)total;
            offset += (uint64_t)got;
            total += (uint64_t)got;
            if ((uint64_t)got < want) return (int64_t)total;
        }
    }
    return (int64_t)total;
}

static int64_t linux_inet_writev(int32_t fd, uint64_t iov, int32_t iovcnt)
{
    if (syscall_socket_get_type(fd) != (int32_t)LINUX_SOCK_STREAM) {
        return linux_inet_send_iov((uint64_t)fd, iov, (uint64_t)iovcnt, 0u,
                                   0u, 0u);
    }
    uint64_t total = 0u;
    for (int32_t index = 0; index < iovcnt; ++index) {
        linux_iovec_t vector;
        if (copy_from_user(&vector, (const linux_iovec_t *)(uintptr_t)iov + index,
                           sizeof(vector)) != 0u) {
            return total != 0u ? (int64_t)total : LINUX_EFAULT;
        }
        uint64_t offset = 0u;
        while (offset < vector.length) {
            uint64_t want = vector.length - offset;
            if (want > 65535u) want = 65535u; /* linux_socket_sendto()'s cap */
            /* Once something has gone out, a broken pipe is reported as the
             * short count, without SIGPIPE (MSG_NOSIGNAL), as Linux does. */
            int64_t sent = linux_socket_sendto((uint64_t)fd, vector.base + offset,
                                               want,
                                               total != 0u ? 0x4000u : 0u,
                                               0u, 0u);
            if (sent < 0) return total != 0u ? (int64_t)total : sent;
            offset += (uint64_t)sent;
            total += (uint64_t)sent;
            if ((uint64_t)sent < want) return (int64_t)total;
        }
    }
    return (int64_t)total;
}

static int64_t linux_socket_setsockopt(uint64_t fd, uint64_t level,
                                       uint64_t option, uint64_t value_ptr,
                                       uint64_t value_len)
{
    if (value_ptr == 0u || value_len == 0u) {
        return LINUX_EINVAL;
    }
    /* UDP segmentation offload (UDP_SEGMENT, 103) and receive coalescing
     * (UDP_GRO, 104) are not implemented -- sendmsg() ignores control
     * messages and sends at most one datagram -- so they must not look
     * supported. QUIC stacks probe UDP_SEGMENT once and, when it succeeds,
     * pass several packets to one sendmsg() with a segment size; here they
     * left as a single truncated datagram. ENOPROTOOPT is what a kernel
     * without the feature answers, and the probe expects it. */
    if (level == 17u /* IPPROTO_UDP */ && (option == 103u || option == 104u)) {
        return LINUX_ENOPROTOOPT;
    }
    /* SOL_NETLINK: group membership, extended acks, strict checking. There
     * are no notifications to subscribe to, and replies have no extensions
     * to turn on or off. */
    if (level == 270u && unix_socket_is_netlink((int32_t)fd)) {
        return 0;
    }
    /* Options we do not model but that real Linux programs set and treat a
     * failure as fatal (crashpad wants SO_PASSCRED; libc / curl / node set
     * SO_SNDBUF/SO_RCVBUF/SO_REUSEPORT/timeouts). Accept as a no-op -- Linux
     * itself silently clamps most of these anyway. */
    if (level != LINUX_SOL_SOCKET) {
        return 0;
    }
    /* SO_PASSCRED on an AF_UNIX endpoint is real state, not a no-op: it is
     * what makes recvmsg() attach the SCM_CREDENTIALS control message that
     * Crashpad's socket protocol requires. */
    if (option == LINUX_SO_PASSCRED && unix_socket_fd_in_range((int32_t)fd)) {
        int32_t on = 0;
        if (value_len >= sizeof(int32_t) &&
            copy_from_user(&on, (const void *)(uintptr_t)value_ptr,
                           sizeof(on)) != 0u) {
            return LINUX_EFAULT;
        }
        (void)unix_socket_set_passcred((int32_t)fd, on != 0);
        return 0;
    }
    switch (option) {
        case LINUX_SO_PASSCRED:
        case LINUX_SO_PASSSEC:
        case LINUX_SO_SNDBUF:
        case LINUX_SO_RCVBUF:
        case LINUX_SO_BROADCAST:
        case LINUX_SO_REUSEPORT:
        case LINUX_SO_LINGER:
        case LINUX_SO_SNDTIMEO:
        case LINUX_SO_RCVTIMEO:
            return 0;
        default:
            break;
    }
    if (value_len < sizeof(int32_t)) {
        return LINUX_EINVAL;
    }
    int32_t value = 0;
    if (copy_from_user(&value, (const void *)(uintptr_t)value_ptr,
                       sizeof(value)) != 0u) {
        return LINUX_EFAULT;
    }
    /* Only SO_REUSEADDR is modelled by the socket layer, as its own option
     * number 2 (Syscall_Socket.c SOCKET_SO_REUSEADDR). This used to pass 1,
     * which the socket layer rejects as unsupported, so every
     * setsockopt(SO_REUSEADDR) failed with ENOTSUP -- and a TCP server that
     * sets it before bind() (Chromium's DevTools HTTP server, any
     * net::TCPServerSocket) could never start. AF_UNIX sockets have no such
     * state. */
    if (option != LINUX_SO_REUSEADDR || !syscall_socket_fd_in_range((int32_t)fd)) {
        return 0; /* accept-and-ignore rather than ENOPROTOOPT */
    }
    int64_t rc = (int64_t)syscall_socket_set_option((int32_t)fd, 1 /* SOL_SOCKET */,
                                                    2 /* SO_REUSEADDR */, value);
    /* Setting it after bind()/connect() is legal on Linux (it just has no
     * effect any more); the socket layer only records it before. */
    return rc < 0 ? 0 : rc;
}

static int64_t linux_socket_getsockopt(uint64_t fd, uint64_t level,
                                       uint64_t option, uint64_t value_ptr,
                                       uint64_t value_len_ptr)
{
    if (value_ptr == 0u || value_len_ptr == 0u) {
        return LINUX_EFAULT;
    }
    int32_t value_len = 0;
    if (copy_from_user(&value_len, (const void *)(uintptr_t)value_len_ptr,
                       sizeof(value_len)) != 0u) {
        return LINUX_EFAULT;
    }
    if (value_len < (int32_t)sizeof(int32_t)) {
        return LINUX_EINVAL;
    }
    if (level != LINUX_SOL_SOCKET) {
        return LINUX_ENOPROTOOPT;
    }

    /* SO_PEERCRED: struct ucred { int32 pid; uint32 uid; uint32 gid; }. We do
     * not track the peer, so report "pid 0, root:root" -- enough for callers
     * (crashpad, D-Bus-style libs) that only check the call succeeds. */
    if (option == LINUX_SO_PEERCRED) {
        int32_t ucred[3] = { 0, 0, 0 };
        /* Report the real pid on the other end when there is one: crashpad
         * learns the handler process it just spawned this way. uid/gid stay 0
         * -- this is a single-user system. */
        if (unix_socket_fd_in_range((int32_t)fd)) {
            (void)unix_socket_peer_pid((int32_t)fd, &ucred[0]);
            ucred[0] = process_pid_as_seen_by_current(ucred[0]);
        }
        int32_t want = value_len < (int32_t)sizeof(ucred) ? value_len
                                                          : (int32_t)sizeof(ucred);
        if (copy_to_user((void *)(uintptr_t)value_ptr, ucred, (uint64_t)want) != 0u) {
            return LINUX_EFAULT;
        }
        if (copy_to_user((void *)(uintptr_t)value_len_ptr, &want, sizeof(want)) != 0u) {
            return LINUX_EFAULT;
        }
        return 0;
    }

    /* Scalar options we synthesise a plausible answer for rather than failing. */
    {
        int32_t synth = 0;
        int have_synth = 1;
        switch (option) {
            case LINUX_SO_TYPE:     synth = 1;      break; /* SOCK_STREAM */
            case LINUX_SO_PROTOCOL: synth = 0;      break;
            case LINUX_SO_ERROR:
                /* An inet socket reports why its connection failed
                 * (ECONNREFUSED/ECONNRESET/ETIMEDOUT). Answering 0 made a
                 * non-blocking connect that never completed look
                 * successful: the caller then wrote to a dead socket. */
                synth = 0;
                if (!unix_socket_fd_in_range((int32_t)fd) &&
                    syscall_socket_get_type((int32_t)fd) >= 0) {
                    int32_t so_error = 0;
                    if (syscall_socket_get_option((int32_t)fd, 1, 4,
                                                  &so_error) >= 0) {
                        synth = so_error;
                    }
                }
                break;
            case LINUX_SO_SNDBUF:   synth = 212992; break;
            case LINUX_SO_RCVBUF:   synth = 212992; break;
            case LINUX_SO_PASSCRED: synth = 0;      break;
            default:                have_synth = 0; break;
        }
        if (have_synth) {
            int32_t len = (int32_t)sizeof(synth);
            if (copy_to_user((void *)(uintptr_t)value_ptr, &synth, sizeof(synth)) != 0u ||
                copy_to_user((void *)(uintptr_t)value_len_ptr, &len, sizeof(len)) != 0u) {
                return LINUX_EFAULT;
            }
            return 0;
        }
    }

    int32_t mapped_option = 0;
    switch (option) {
        case LINUX_SO_REUSEADDR: mapped_option = 1; break;
        case LINUX_SO_KEEPALIVE: mapped_option = 2; break;
        default: return LINUX_ENOPROTOOPT;
    }
    int32_t value = 0;
    int32_t rc = syscall_socket_get_option((int32_t)fd, (int32_t)level,
                                           mapped_option, &value);
    if (rc < 0) {
        return (int64_t)rc;
    }
    if (copy_to_user((void *)(uintptr_t)value_ptr, &value,
                     sizeof(value)) != 0u) {
        return LINUX_EFAULT;
    }
    value_len = (int32_t)sizeof(value);
    if (copy_to_user((void *)(uintptr_t)value_len_ptr, &value_len,
                     sizeof(value_len)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Step 1 additions: resource introspection, procfs symlinks, affinity */
/* (TODO_Chromium_LinuxABI.md section 3.9)                            */
/* ------------------------------------------------------------------ */

/* Does `path` name anything at all -- file, device or directory? stat() has
 * always answered this by falling back to opendir(), because the pseudo
 * filesystems have no lookup that spans both. */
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
        /* Not a procfs link: ask the filesystems. Distinguishing the two
         * failure modes matters -- Chromium's ProcessSingleton reads
         * <user-data-dir>/SingletonLock and treats ENOENT as "no other
         * instance" (the normal first-run path) but any other errno as a
         * hard failure. */
        int32_t rc = vfs_readlink(path, target, (uint32_t)sizeof(target));
        if (rc < 0) {
            /* EINVAL ("exists, but is not a symlink") vs ENOENT is not a
             * detail: glibc's realpath() readlink()s every component of a
             * path and only tolerates EINVAL. Answering ENOENT for the
             * directory /tmp made realpath("/tmp/chromium") fail outright,
             * so Chromium decided --user-data-dir was unusable and fell back
             * to the default profile ("Failed To Create Data Directory"). */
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
    return (int64_t)len; /* readlink() does NOT NUL-terminate the buffer. */
}

/* Does directory `path` hold anything besides "." and ".."? */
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

/* unlink/rmdir through the VFS, whose remove hook only says yes or no:
 * a directory that is still populated is ENOTEMPTY, not EIO (rm -r, rmdir
 * and "rmdir --ignore-fail-on-non-empty" tell those apart). */
static int64_t linux_remove_path(const char *path)
{
    int64_t rc = (int64_t)syscall_file_unlink(path);
    if (rc < 0 && linux_dir_has_entries(path)) {
        return LINUX_ENOTEMPTY;
    }
    return rc;
}

/* unlink(2)/unlinkat(2) on an absolute path. syscall_file_unlink() reports
 * every failure as EIO, including "there was nothing there" -- and callers do
 * read the errno: Chromium's ProcessSingleton removes stale lock files before
 * creating its own and logs anything but ENOENT as an error. */
static int64_t linux_unlink_resolved(const char *path)
{
    if (!linux_path_exists(path)) {
        return LINUX_ENOENT;
    }
    return linux_remove_path(path);
}

/* mkdir(2)/open(O_CREAT) carry a mode the VFS create hooks cannot take, so it
 * is applied to the finished node here. Filesystems without per-node modes
 * just report false and keep their fixed defaults. */
static void linux_apply_create_mode(const char *path, uint64_t mode)
{
    (void)vfs_set_mode(path, (uint32_t)(mode & 07777u));
}

/* symlink(2) / symlinkat(2). Only filesystems with a symlink hook can hold
 * links -- the writable tmpfs trees, ext2/3/4 volumes under /mnt and the
 * FAT32 boot disk (links followed under /home only);
 * everywhere else this reports EPERM, which is what Linux returns for a
 * filesystem that does not support them. */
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
    if (!vfs_symlink(target, linkpath)) {
        return LINUX_EPERM;
    }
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

/* chmod(2) / fchmodat(2). Both follow a symlink in the last component (the
 * link itself has no mode of its own on Linux). */
#define LINUX_AT_FDCWD_U64 ((uint64_t)(int64_t)LINUX_AT_FDCWD)

static int64_t linux_chmod_at(uint64_t dirfd, uint64_t path_ptr, uint64_t mode)
{
    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path),
                                    (const char *)(uintptr_t)path_ptr);
    if (rc < 0) return rc;
    rc = linux_resolve_at(dirfd, path, sizeof(path));
    if (rc == 0) {
        rc = linux_follow_links(path, sizeof(path), 1);
    }
    if (rc < 0) return rc;
    if (vfs_set_mode(path, (uint32_t)(mode & 07777u))) {
        return 0;
    }
    return linux_path_exists(path) ? 0 : LINUX_ENOENT;
}

/* fchmod(2). It used to succeed without doing anything, as nothing tied a
 * descriptor to its node's mode. Archive extractors depend on it: Rust's
 * tar crate creates each file 0644 and fchmod()s it to the archived mode
 * afterwards, so Discord's updater unpacked its Electron host without the
 * execute bit and the launcher then rejected the install ("Bootstrap
 * installed no usable host"). */
static int64_t linux_fchmod(int32_t fd, uint64_t mode)
{
    vfs_file_t vf;
    if (syscall_file_get_file_info(fd, &vf, NULL) == 0) {
        (void)vfs_set_file_mode(&vf, (uint32_t)(mode & 07777u));
        return 0;
    }
    char path[256];
    if (syscall_file_is_dir(fd) &&
        syscall_file_get_dir_path(fd, path, sizeof(path)) == 0) {
        (void)vfs_set_mode(path, (uint32_t)(mode & 07777u));
        return 0;
    }
    /* Sockets, pipes, eventfds...: Linux changes the anonymous inode's mode,
     * which nothing here keeps. Anything else is not a descriptor. */
    linux_stat64_t st;
    vfs_times_t times;
    return linux_fill_stat_for_fd(fd, &st, &times);
}

/* struct statx / struct statx_timestamp, matching the Linux uapi layout
 * (256 bytes total on x86_64). */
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
#define LINUX_AT_EMPTY_PATH      0x1000u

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
    memset(&st, 0, sizeof(st));

    if ((flags & LINUX_AT_EMPTY_PATH) != 0u) {
        char empty[1];
        if (copy_from_user(empty, (const void *)(uintptr_t)path_ptr, 1u) == 0u &&
            empty[0] == '\0') {
            int64_t rc = linux_fill_stat_for_fd((int32_t)dirfd, &st, &times);
            if (rc != 0) {
                return rc;
            }
        } else {
            return LINUX_ENOTSUP;
        }
    } else {
        char path[256];
        int64_t rc = linux_copy_cstring(path, sizeof(path),
                                        (const char *)(uintptr_t)path_ptr);
        if (rc < 0) return rc;
        /* Like newfstatat(): the last component is followed unless the
         * caller asked for the link itself. statx() used to return the link
         * for every call, so Rust's fs::metadata() -- which is statx() --
         * reported a symlink to a file as neither a file nor a directory. */
        rc = linux_resolve_at(dirfd, path, sizeof(path));
        if (rc == 0 && (flags & LINUX_AT_SYMLINK_NOFOLLOW) == 0u) {
            rc = linux_follow_links(path, sizeof(path), 1);
        }
        if (rc < 0) return rc;

        rc = linux_fill_stat_for_path(path, &st, &times);
        if (rc != 0) {
            return rc;
        }
    }

    linux_statx_t sx;
    memset(&sx, 0, sizeof(sx));
    sx.stx_mask = LINUX_STATX_BASIC_STATS;
    sx.stx_blksize = (uint32_t)st.st_blksize;
    sx.stx_nlink = (uint32_t)st.st_nlink;
    sx.stx_uid = st.st_uid;
    sx.stx_gid = st.st_gid;
    sx.stx_mode = (uint16_t)st.st_mode;
    sx.stx_ino = st.st_ino;
    sx.stx_size = (uint64_t)st.st_size;
    sx.stx_blocks = (uint64_t)st.st_blocks;
    sx.stx_atime.tv_sec = times.atime.sec;
    sx.stx_atime.tv_nsec = times.atime.nsec;
    sx.stx_ctime.tv_sec = times.ctime.sec;
    sx.stx_ctime.tv_nsec = times.ctime.nsec;
    sx.stx_mtime.tv_sec = times.mtime.sec;
    sx.stx_mtime.tv_nsec = times.mtime.nsec;
    /* Only a filesystem that recorded a creation time reports one; statx(2)
     * says so through the mask rather than with a made-up value. */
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

/* utimensat(2) (and futimens(3), its pathname == NULL form). The i386 front
 * end hands utime(), utimes() and futimesat() over in this shape too. It
 * used to share chmod's case and set the file's MODE from the low bits of
 * the times pointer -- with times == NULL, which is how `touch` asks for
 * "now", a tmpfs file became mode 0000. */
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
            }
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

    if (by_fd) {
        int32_t fd = (int32_t)dirfd;
        vfs_file_t vf;
        if (syscall_file_get_file_info(fd, &vf, NULL) == 0) {
            if ((atime == NULL && mtime == NULL) || vf.fs_driver == NULL) {
                return 0; /* nothing to change, or a memfd: nothing keeps them */
            }
            return vfs_set_times(NULL, &vf, atime, mtime) ? 0 : LINUX_EROFS;
        }
        if (!syscall_file_is_dir(fd) ||
            syscall_file_get_dir_path(fd, path, sizeof(path)) != 0) {
            /* Sockets and pipes have no times to keep; anything else is not
             * a descriptor at all. */
            linux_stat64_t st;
            vfs_times_t t;
            return linux_fill_stat_for_fd(fd, &st, &t);
        }
    } else {
        int64_t rc = linux_resolve_at(dirfd, path, sizeof(path));
        if (rc == 0 && (flags & LINUX_AT_SYMLINK_NOFOLLOW) == 0u) {
            rc = linux_follow_links(path, sizeof(path), 1);
        }
        if (rc < 0) {
            return rc;
        }
    }

    if ((atime != NULL || mtime != NULL) &&
        vfs_set_times(path, NULL, atime, mtime)) {
        return 0;
    }
    linux_stat64_t st;
    vfs_times_t t;
    int64_t rc = linux_fill_stat_for_path(path, &st, &t);
    if (rc != 0 || (atime == NULL && mtime == NULL)) {
        return rc;
    }
    /* It exists on a filesystem that keeps no times: a bound socket has none
     * to set; read-only media and generated files refuse, as a read-only
     * mount does on Linux. */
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
    uint8_t _f[8];
} linux_sysinfo_t;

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

/* Sizes are the volume's. The type stays tmpfs's for every filesystem:
 * programs treat FAT specially (Wine tells Windows programs the name, and
 * some refuse to install on it), while ours has the links, the long names
 * and the renames they would miss. Without a volume (an fd that is no file,
 * a filesystem that does not say) it is memory, as it is for tmpfs. */
static void linux_statfs_fill(linux_statfs64_t *out, int have_space,
                              uint64_t total_bytes, uint64_t free_bytes)
{
    memset(out, 0, sizeof(*out));
    out->f_type = LINUX_TMPFS_MAGIC;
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
}

static int64_t linux_statfs_put(uint64_t buf_ptr, int have_space,
                                uint64_t total_bytes, uint64_t free_bytes)
{
    if (buf_ptr == 0u ||
        !process_user_buffer_is_valid((void *)(uintptr_t)buf_ptr,
                                      sizeof(linux_statfs64_t))) {
        return LINUX_EFAULT;
    }
    linux_statfs64_t out;
    linux_statfs_fill(&out, have_space, total_bytes, free_bytes);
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
    if (rc >= 0) rc = linux_follow_links(path, sizeof(path), 1);
    if (rc < 0) return rc;
    uint64_t total = 0, available = 0;
    int have = vfs_get_space(path, &total, &available);
    if (!have && !linux_path_exists(path)) return LINUX_ENOENT;
    return linux_statfs_put(buf_ptr, have, total, available);
}

static int64_t linux_fstatfs(uint64_t fd, uint64_t buf_ptr)
{
    uint64_t total = 0, available = 0;
    int have = 0;
    char path[256];
    vfs_file_t file;
    if (syscall_file_get_dir_path((int32_t)fd, path, sizeof(path)) == 0) {
        have = vfs_get_space(path, &total, &available);
    } else if (syscall_file_get_file_info((int32_t)fd, &file, NULL) >= 0) {
        have = vfs_file_get_space(&file, &total, &available);
    }
    return linux_statfs_put(buf_ptr, have, total, available);
}

/* Does `pid`, as the sched_*affinity and sched_getparam family use it, name a
 * task the caller may ask about?
 *
 * 0 means "me". Anything else is a *thread* id in Linux terms, and glibc leans
 * on that: pthread_getattr_np() calls __pthread_getaffinity_np(), which issues
 * sched_getaffinity(pd->tid, ...) for the thread being asked about -- never the
 * thread-group id. Comparing the argument against process_get_current_pid(),
 * which answers with the address-space owner, therefore rejected every call
 * made on a non-main thread with ESRCH.
 *
 * That one errno was enough to stop Chromium rendering a page. glibc's
 * pthread_getattr_np() returns the affinity error to its caller, V8's
 * base::Stack::GetStackStart() cannot then learn the thread's stack bounds,
 * and Heap::CollectGarbage() opens with
 * CHECK(isolate_->IsOnCentralStack()) -- so the first garbage collection on
 * any renderer thread aborted the browser:
 *
 *   Check failed: isolate_->IsOnCentralStack().
 *   #4 v8::internal::Heap::CollectGarbage(...)
 *   #9 v8::internal::Runtime_AllocateInYoungGeneration(...)
 *
 * See Docs/Others/TODO_Chromium_LinuxABI.md section 10.-5. */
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
    /* A sibling thread: same address-space owner. */
    int32_t owner = process_memory_owner_pid_of(target);
    return (owner >= 0 && owner == process_get_current_pid());
}

static int64_t linux_sched_getaffinity(uint64_t pid, uint64_t cpusetsize,
                                       uint64_t mask_ptr)
{
    if (!linux_sched_pid_is_self(pid)) {
        return LINUX_ESRCH;
    }
    if (cpusetsize == 0u || mask_ptr == 0u) {
        return LINUX_EINVAL;
    }
    if (!process_user_buffer_is_valid((void *)(uintptr_t)mask_ptr, cpusetsize)) {
        return LINUX_EFAULT;
    }
    uint32_t cpu_count = smp_get_cpu_count();
    if (cpu_count == 0u) {
        cpu_count = 1u;
    }
    uint8_t mask[128];
    uint64_t to_write = cpusetsize < sizeof(mask) ? cpusetsize : sizeof(mask);
    memset(mask, 0, to_write);
    for (uint32_t cpu = 0; cpu < cpu_count && (cpu / 8u) < to_write; ++cpu) {
        mask[cpu / 8u] |= (uint8_t)(1u << (cpu % 8u));
    }
    if (copy_to_user_trusted((void *)(uintptr_t)mask_ptr, mask, to_write) != 0u) {
        return LINUX_EFAULT;
    }
    return (int64_t)to_write;
}

static int64_t linux_sched_setaffinity(uint64_t pid, uint64_t cpusetsize,
                                       uint64_t mask_ptr)
{
    if (!linux_sched_pid_is_self(pid)) {
        return LINUX_ESRCH;
    }
    (void)cpusetsize;
    (void)mask_ptr;
    /* Scheduler does not support per-thread CPU pinning yet; accept the
     * request (this process still runs on whichever CPU the scheduler
     * picks) rather than failing callers that only want to *reduce* their
     * affinity mask. */
    return 0;
}

#define LINUX_MADV_DONTNEED 4u
#define LINUX_MADV_REMOVE    9u
#define LINUX_MADV_FREE      8u

/* A page of zeroes to copy out of. Static rather than a stack buffer: it is
 * read-only, so it is safe to share across CPUs, and 4 KiB is far too much
 * kernel stack. */

static int64_t linux_madvise(uint64_t addr, uint64_t length, uint64_t advice)
{
    /* MADV_NORMAL/WILLNEED/RANDOM/... really are hints: nothing to do.
     *
     * MADV_DONTNEED / MADV_FREE / MADV_REMOVE are not. On Linux the range
     * reads back as zeroes afterwards, and callers rely on that rather than
     * zeroing it themselves: PartitionAlloc decommits a span with madvise and
     * then treats the memory as already-zeroed on recommit
     * (DecommittedMemoryIsAlwaysZeroed() is true on Linux), so calloc() hands
     * out whatever was left behind. That is how a no-op madvise turned into
     * libxcb receiving a xcb_connection_t with a garbage ->setup pointer and
     * free()ing it.
     *
     * The pages are discarded rather than zeroed in place, which is both what
     * Linux does and the only safe thing to do: PartitionAlloc decommits a
     * span by mprotect(PROT_NONE) *and then* madvise(MADV_DONTNEED), so by the
     * time this runs the pages are frequently not writable, and zeroing them
     * through the user mapping faulted in kernel mode on a present read-only
     * page -- which used to panic the machine in the middle of Chromium's
     * startup. Dropping the mapping instead hands the frames back to the
     * allocator and lets the next access demand-zero, so the caller still
     * reads what Linux would have given it. Pages not currently present are
     * left alone; they already fault in as zero.
     *
     * One consequence worth naming: a discarded page is absent, and the
     * demand-zero path maps an absent user page writable without consulting
     * the protection the program last asked for. A span that PartitionAlloc
     * decommitted with mprotect(PROT_NONE) + madvise() therefore reads back as
     * accessible zeroes rather than faulting, so a use-after-free that
     * PROT_NONE would have caught goes unnoticed. That is already true of
     * every never-touched page in a PROT_NONE reservation here (see the
     * demand-paging comment in Arch/x86_64/cpu/IDT_Main.c); tracking
     * per-region protection is what would fix both at once.
     * See Docs/Others/TODO_Chromium_LinuxABI.md section 10.-6. */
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
    /* Only the mmap arena. That is where the mappings whose zeroing actually
     * matters live -- PartitionAlloc's pools and glibc's thread stacks both
     * come from mmap() -- and staying out of the code/heap/stack windows keeps
     * this away from eagerly-mapped library images, which carry no filemap
     * record to recognise them by and must not be blanked. Outside the arena
     * the call stays the hint it always was. */
    if (addr < USER_MMAP_BASE || end > USER_MMAP_FIXED_LIMIT) {
        return 0;
    }
    /* Unmapped in runs, not page by page: paging_unmap_range() ends with a
     * TLB shootdown across every CPU on this address space, and a decommitted
     * PartitionAlloc span is hundreds of contiguous pages. One shootdown per
     * run instead of per page is the difference between a hint and a stall. */
    uint64_t run_start = 0u;
    uint64_t run_end = 0u;
    for (uint64_t page = addr; page <= end; page += PAGE_SIZE) {
        int eligible = 0;
        if (page < end && paging_virt_to_phys(cr3, page) != 0u) {
            /* Private anonymous pages only. A file-backed or shared page keeps
             * its contents on Linux -- MADV_DONTNEED just drops the cached
             * copy and the next access reads the file (or the shared object)
             * again. Discarding one of those would lose Chromium's mapped
             * .pak/ICU data and its shared-memory regions for good. */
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
    if (length == 0u) {
        return 0;
    }
    uint64_t page_count = (length + PAGE_SIZE - 1u) / PAGE_SIZE;
    if (!process_user_buffer_is_valid((void *)(uintptr_t)vec_ptr, page_count)) {
        return LINUX_EFAULT;
    }
    uint8_t chunk[256];
    memset(chunk, 1, sizeof(chunk)); /* Report everything resident. */
    uint64_t written = 0;
    while (written < page_count) {
        uint64_t want = page_count - written;
        if (want > sizeof(chunk)) want = sizeof(chunk);
        if (copy_to_user_trusted((uint8_t *)(uintptr_t)vec_ptr + written,
                                 chunk, want) != 0u) {
            return LINUX_EFAULT;
        }
        written += want;
    }
    (void)addr;
    return 0;
}

static int64_t linux_sendfile(uint64_t out_fd, uint64_t in_fd, uint64_t offset_ptr,
                              uint64_t count)
{
    /* With an offset pointer the input is read at that position and its file
     * offset is left alone -- positional reads, not a seek there and back,
     * which raced with other threads sharing the descriptor. */
    int64_t pos = -1;
    if (offset_ptr != 0u) {
        if (copy_from_user(&pos, (const void *)(uintptr_t)offset_ptr,
                           sizeof(pos)) != 0u) {
            return LINUX_EFAULT;
        }
        if (pos < 0) {
            return LINUX_EINVAL;
        }
    }
    uint8_t chunk[4096];
    uint64_t total = 0;
    while (total < count) {
        uint64_t want = count - total;
        if (want > sizeof(chunk)) want = sizeof(chunk);
        int64_t got = pos >= 0
            ? syscall_file_pread((int32_t)in_fd, chunk, want, (uint64_t)pos)
            : syscall_file_read((int32_t)in_fd, chunk, want);
        if (got <= 0) break;
        /* out_fd is a kernel fd, not a userspace fd; use the fd-table
         * writer directly rather than the syscall_write() wrapper (which
         * validates `buf` as a *userspace* pointer and would reject this
         * kernel-side staging buffer). */
        int64_t put = syscall_file_write((int32_t)out_fd, chunk, (uint64_t)got);
        if (put < 0) {
            total = total != 0u ? total : (uint64_t)put;
            break;
        }
        total += (uint64_t)put;
        if (pos >= 0) pos += put;
        if (put < got) break;
    }
    if (offset_ptr != 0u) {
        (void)copy_to_user_trusted((void *)(uintptr_t)offset_ptr, &pos,
                                   sizeof(pos));
    }
    return (int64_t)total;
}

typedef struct {
    int64_t sec;
    int64_t usec;
} linux_timeval_t;

typedef struct {
    linux_timeval_t it_interval;
    linux_timeval_t it_value;
} linux_itimerval_t;

static int64_t linux_getitimer(uint64_t which, uint64_t curr_value_ptr)
{
    (void)which;
    /* No per-process interval-timer/SIGALRM delivery yet; report
     * "disarmed" rather than failing outright. */
    linux_itimerval_t value;
    memset(&value, 0, sizeof(value));
    if (curr_value_ptr != 0u &&
        copy_to_user_trusted((void *)(uintptr_t)curr_value_ptr, &value,
                             sizeof(value)) != 0u) {
        return LINUX_EFAULT;
    }
    return 0;
}

static int64_t linux_setitimer(uint64_t which, uint64_t new_value_ptr,
                               uint64_t old_value_ptr)
{
    (void)which;
    (void)new_value_ptr;
    if (old_value_ptr != 0u) {
        linux_itimerval_t value;
        memset(&value, 0, sizeof(value));
        if (copy_to_user_trusted((void *)(uintptr_t)old_value_ptr, &value,
                                 sizeof(value)) != 0u) {
            return LINUX_EFAULT;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Section 3.8 / section 4 additions: self-contained syscalls that a    */
/* real glibc-linked binary (and Chromium) exercise at startup. None    */
/* of these touch the scheduler/paging fast paths - they are wrappers   */
/* over primitives that already exist, or well-defined no-ops.          */
/* ------------------------------------------------------------------ */

#define LINUX_EINTR (-4LL)

#define LINUX_O_CLOEXEC   0x80000u
#define LINUX_O_NONBLOCK  0x800u

/* pread64/pwrite64: like read/write but at an explicit offset and,
 * critically, WITHOUT disturbing the fd's current file position. glibc's
 * stdio, dynamic loader and Chromium's file layer all use these heavily. */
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
    if (!process_user_buffer_is_valid((void *)(uintptr_t)buf, count)) {
        return LINUX_EFAULT;
    }
    /* A true positional read: emulating it as seek+read+seek let two threads
     * sharing the descriptor move each other's offset between the calls, and
     * Chromium's parkable-image store then read back another image's bytes.
     * Only files and memfds get here: a short piece is the end of the file. */
    uint64_t total = 0;
    while (total < count) {
        uint64_t want = count - total;
        if (want > LINUX_MAX_IO_BYTES) {
            want = LINUX_MAX_IO_BYTES;
        }
        const int64_t rc = syscall_file_pread((int32_t)fd,
                                              (uint8_t *)(uintptr_t)(buf + total),
                                              want, offset + total);
        if (rc < 0) {
            if (total != 0u) {
                break;
            }
            return rc == (int64_t)OS_STATUS_NOT_SUPPORTED ? LINUX_ESPIPE : rc;
        }
        total += (uint64_t)rc;
        if ((uint64_t)rc < want) {
            break;
        }
    }
    return (int64_t)total;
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
        rc = linux_follow_links(path, sizeof(path), 1);
    }
    if (rc < 0) return rc;
    return syscall_access(path, (int32_t)mode);
}

/* getsockname/getpeername - fills a sockaddr_in from the socket table
 * (TODO_Chromium_LinuxABI.md section 4). AF_UNIX endpoints report an
 * unnamed address (family + zero-length path), matching Linux for
 * socketpair()/unbound Unix sockets. */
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
        /* glibc's netlink code takes its port id from here and matches every
         * reply's nlmsg_pid against it. The peer is the kernel: pid 0. */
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
        memset(&un, 0, sizeof(un));
        un.sun_family = LINUX_AF_UNIX;
        int32_t out_len = (int32_t)offsetof(linux_sockaddr_un_t, sun_path);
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
    linux_sockaddr_in_t addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = LINUX_AF_INET;
    if (want_peer) {
        addr.sin_port = linux_be16_to_host(info.remote_port);
        addr.sin_addr = linux_host_to_be32(info.remote_ip);
    } else {
        addr.sin_port = linux_be16_to_host(info.local_port);
        addr.sin_addr = linux_host_to_be32(info.local_ip);
    }
    int32_t out_len = (int32_t)sizeof(addr);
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

static int64_t linux_clock_nanosleep(uint64_t clockid, uint64_t flags,
                                     uint64_t request_ptr, uint64_t remain_ptr,
                                     int *should_switch_out)
{
    (void)clockid;
    struct {
        int64_t sec;
        int64_t nsec;
    } req;
    if (copy_from_user(&req, (const void *)(uintptr_t)request_ptr,
                       sizeof(req)) != 0u) {
        return LINUX_EFAULT;
    }
    if (req.sec < 0 || req.nsec < 0 || req.nsec >= 1000000000LL) {
        return LINUX_EINVAL;
    }
    uint64_t target_ms = (uint64_t)req.sec * 1000u +
                         ((uint64_t)req.nsec + 999999u) / 1000000u;

    /* TIMER_ABSTIME (bit 0): `request` is an absolute time on `clockid`.
     * Convert to a relative delay using the same monotonic base the rest
     * of the compat layer uses. */
    if ((flags & 1u) != 0u) {
        uint32_t hz = timer_hz();
        if (hz == 0u) hz = 60u;
        uint64_t now_ms = (timer_ticks() * 1000ULL) / hz;
        target_ms = (target_ms > now_ms) ? (target_ms - now_ms) : 0u;
    }

    if (target_ms > 0u && process_sleep_current_ms(target_ms) == 0) {
        if (should_switch_out != NULL) {
            *should_switch_out = 1;
        }
    }
    /* We always sleep the whole interval (no early wakeup), so the
     * remaining-time output is zero when provided. */
    if (remain_ptr != 0u) {
        struct { int64_t sec; int64_t nsec; } zero = {0, 0};
        (void)copy_to_user_trusted((void *)(uintptr_t)remain_ptr, &zero,
                                   sizeof(zero));
    }
    return 0;
}

/* waitid(2) - Chromium's base::Process and glibc's posix_spawn helpers use
 * it in preference to wait4() (TODO_Chromium_LinuxABI.md section 4). */
static int64_t linux_waitid(uint64_t idtype, uint64_t id, uint64_t infop_ptr,
                            uint64_t options, uint64_t rusage_ptr,
                            int *should_switch_out, int *restart_out)
{
    if (rusage_ptr != 0u &&
        process_user_buffer_is_valid((void *)(uintptr_t)rusage_ptr, 144u)) {
        uint8_t zero[144];
        memset(zero, 0, sizeof(zero));
        (void)copy_to_user_trusted((void *)(uintptr_t)rusage_ptr, zero,
                                   sizeof(zero));
    }
    if (infop_ptr != 0u &&
        !process_user_buffer_is_valid((void *)(uintptr_t)infop_ptr, 128u)) {
        return LINUX_EFAULT;
    }

    int32_t wait_pid;
    switch (idtype) {
        case 0u: wait_pid = -1; break;             /* P_ALL  */
        case 1u: wait_pid = (int32_t)id; break;    /* P_PID  */
        case 2u: wait_pid = -1; break;             /* P_PGID - best effort */
        default: return LINUX_EINVAL;
    }

    int32_t exit_code = 0;
    int32_t term_signal = 0;
    int32_t nohang = (options & LINUX_WNOHANG) != 0u ? (int32_t)LINUX_WNOHANG : 0;
    int32_t child = process_waitpid_ex(wait_pid, &exit_code, nohang,
                                       &term_signal);
    if (child < 0) {
        return LINUX_ECHILD;
    }
    if (child == 0) {
        if ((options & LINUX_WNOHANG) == 0u) {
            /* Blocking waitid(): a child exists but has not exited. Park the
             * caller for a slice, then run the call again when it is next
             * scheduled. Returning 0 would report success with an untouched
             * siginfo_t, i.e. a child that has not exited read as one that
             * has -- the same defect fixed in linux_wait4(). */
            if (process_sleep_current_ms(LINUX_WAIT_POLL_SLICE_MS) == 0 &&
                should_switch_out != NULL) {
                *should_switch_out = 1;
            }
            if (restart_out != NULL) {
                *restart_out = 1;
            }
            return 0;
        }
        /* WNOHANG with no ready child: POSIX says zero-fill si_pid and
         * return success. */
        if (infop_ptr != 0u) {
            uint8_t zero[128];
            memset(zero, 0, sizeof(zero));
            if (copy_to_user_trusted((void *)(uintptr_t)infop_ptr, zero,
                                     sizeof(zero)) != 0u) {
                return LINUX_EFAULT;
            }
        }
        return 0;
    }

    if (infop_ptr != 0u) {
        uint8_t info[128];
        memset(info, 0, sizeof(info));
        int32_t si_signo = 17; /* SIGCHLD */
        int32_t si_code;
        int32_t si_status;
        if (term_signal != 0) {
            si_code = 2;                         /* CLD_KILLED */
            si_status = term_signal & 0x7f;
        } else {
            si_code = 1;                         /* CLD_EXITED */
            si_status = exit_code & 0xff;
        }
        memcpy(info + 0, &si_signo, sizeof(si_signo));
        memcpy(info + 8, &si_code, sizeof(si_code));
        memcpy(info + 16, &child, sizeof(child));   /* si_pid */
        /* si_uid at +20 stays 0 */
        memcpy(info + 24, &si_status, sizeof(si_status));
        if (copy_to_user_trusted((void *)(uintptr_t)infop_ptr, info,
                                 sizeof(info)) != 0u) {
            return LINUX_EFAULT;
        }
    }
    return 0;
}

static int64_t linux_getrusage(uint64_t who, uint64_t usage_ptr)
{
    (void)who;
    if (usage_ptr == 0u ||
        !process_user_buffer_is_valid((void *)(uintptr_t)usage_ptr, 144u)) {
        return LINUX_EFAULT;
    }
    uint8_t zero[144];
    memset(zero, 0, sizeof(zero));
    return copy_to_user_trusted((void *)(uintptr_t)usage_ptr, zero,
                                sizeof(zero)) != 0u ? LINUX_EFAULT : 0;
}

/* sendmmsg/recvmmsg - iterate the mmsghdr[] array through the same per-
 * message path plain sendmsg/recvmsg take (AF_UNIX for Mojo IPC, AF_INET
 * through linux_inet_sendmsg/recvmsg) and fill msg_len. struct mmsghdr =
 * 56-byte struct msghdr + uint msg_len, padded to 64 bytes on x86_64.
 *
 * AF_INET used to get EOPNOTSUPP here. glibc's stub resolver sends the A and
 * AAAA queries of every AF_UNSPEC getaddrinfo() with one sendmmsg(), treats
 * any failure but EINTR/EAGAIN as a dead server, and the lookup ends in
 * EAI_AGAIN -- so every getaddrinfo() without AI_ADDRCONFIG failed (Wine's
 * ws2_32: PuTTY's "Host not found"), while gethostbyname() and AF_INET
 * lookups, which send one query with send(), worked. */
#define LINUX_MSGHDR_SIZE   56u
#define LINUX_MMSGHDR_SIZE  64u

static int64_t linux_sendmmsg(uint64_t fd, uint64_t msgvec, uint64_t vlen,
                              uint64_t flags)
{
    const bool inet = syscall_socket_fd_in_range((int32_t)fd);
    if (!inet && !unix_socket_fd_in_range((int32_t)fd)) {
        return LINUX_ENOTSUP;
    }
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
        int64_t rc = inet ? linux_inet_sendmsg(fd, hdr, flags)
                          : unix_socket_sendmsg((int32_t)fd, hdr);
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

static int64_t linux_recvmmsg(uint64_t fd, uint64_t msgvec, uint64_t vlen,
                              uint64_t flags)
{
    const bool inet = syscall_socket_fd_in_range((int32_t)fd);
    if (!inet && !unix_socket_fd_in_range((int32_t)fd)) {
        return LINUX_ENOTSUP;
    }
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
        /* AF_INET: the first datagram is received as recvmsg() would; the
         * rest only if already queued (MSG_WAITFORONE behaviour -- waiting
         * for all vlen is not modelled, nor is the timeout argument). */
        int64_t rc = !inet ? unix_socket_recvmsg((int32_t)fd, hdr)
                   : linux_inet_recvmsg(fd, hdr,
                                        i == 0u ? flags
                                                : (flags | 0x40u /* MSG_DONTWAIT */));
        if (rc < 0) {
            /* Return what we already have; a bare error only if nothing. */
            return got != 0u ? (int64_t)got : rc;
        }
        uint32_t msg_len = (uint32_t)rc;
        if (copy_to_user_trusted((void *)(uintptr_t)(hdr + LINUX_MSGHDR_SIZE),
                                 &msg_len, sizeof(msg_len)) != 0u) {
            return got != 0u ? (int64_t)got : LINUX_EFAULT;
        }
        ++got;
        if (rc == 0) {
            break;
        }
    }
    return (int64_t)got;
}

/* inotify: no real filesystem-change notification, but returning a valid
 * (never-ready) fd plus monotonically increasing watch descriptors keeps
 * Chromium's FilePathWatcher from treating the feature as fatally broken -
 * it simply never sees events and callers that need liveness fall back to
 * manual polling (TODO_Chromium_LinuxABI.md section 4). */
static int64_t linux_inotify_init(void)
{
    /* An empty-mask signalfd is a descriptor that is always readable=false
     * and integrates with the existing poll()/epoll() readiness plumbing. */
    return (int64_t)syscall_file_create_signalfd(0u);
}

static int64_t linux_inotify_add_watch(void)
{
    static volatile int32_t next_wd;
    return (int64_t)__sync_add_and_fetch(&next_wd, 1);
}

static int64_t linux_prctl_ext(uint64_t option, uint64_t arg2, uint64_t arg3,
                               uint64_t arg4, uint64_t arg5)
{
    (void)arg3;
    (void)arg4;
    (void)arg5;
    switch (option) {
        case 1u:   /* PR_SET_PDEATHSIG */
            return process_set_pdeath_signal((int32_t)arg2) == 0 ? 0 : LINUX_EINVAL;
        case 2u: { /* PR_GET_PDEATHSIG */
            int32_t sig = process_get_pdeath_signal();
            return copy_to_user((void *)(uintptr_t)arg2, &sig, sizeof(sig)) == 0u ?
                   0 : LINUX_EFAULT;
        }
        case 3u:   /* PR_GET_DUMPABLE    */
        case 4u:   /* PR_SET_DUMPABLE    */
        case 7u:   /* PR_SET_KEEPCAPS    */
        case 8u:   /* PR_GET_KEEPCAPS    */
        case 15u:  /* PR_SET_NAME (handled by linux_prctl, here for safety) */
        case 22u:  /* PR_SET_SECCOMP - sandbox is out of scope; pretend OK  */
        case 23u:  /* PR_CAPBSET_READ   */
        case 35u:  /* PR_SET_TIMERSLACK */
        case 36u:  /* PR_GET_TIMERSLACK */
        case 38u:  /* PR_SET_NO_NEW_PRIVS */
        case 39u:  /* PR_GET_NO_NEW_PRIVS */
        case 41u:  /* PR_SET_THP_DISABLE  */
        case 42u:  /* PR_GET_THP_DISABLE  */
        case 24u:  /* PR_CAPBSET_DROP     */
        case 47u:  /* PR_CAP_AMBIENT      */
        case 45u:  /* PR_SET_FP_MODE      */
        case 53u:  /* PR_SET_SPECULATION_CTRL */
        /* PR_SET_PTRACER ('Yama'): there is no ptrace scope to widen. It was
         * ENOTSUP, which crashpad logs from every Electron/Chromium process
         * ("crashpad_client_linux.cc: prctl: Operation not supported"). */
        case 0x59616D61u:
        /* PR_SET_VMA ('SVMA', naming anonymous mappings), which V8 and
         * PartitionAlloc call for every region they reserve. */
        case 0x53564D41u:
        case 59u:  /* PR_SET_SYSCALL_USER_DISPATCH */
        case 65u:  /* PR_GET_AUXV via prctl on newer kernels (accept, no-op) */
            return 0;
        case 21u:  /* PR_GET_SECCOMP - 0 == "not in seccomp mode" */
            return 0;
        default:
            return LINUX_ENOTSUP;
    }
}

/* The last syscall each thread entered, for the fault dump in IDT_Main.c:
 * it is the only handle the kernel has on what a crashed foreign thread was
 * doing just before. */
#define LX_HEARTBEAT_MAX_PID     64u

static uint32_t g_lx_hb_last_num[LX_HEARTBEAT_MAX_PID];

uint32_t linux_heartbeat_last_num(int32_t pid);

static void linux_syscall_heartbeat(uint64_t num)
{
    /* Indexed by thread, not by memory owner: a stalled multithreaded process
     * is only diagnosable if each thread's last syscall is visible separately.
     * Keyed on the owner, every thread of Chromium wrote into one slot and the
     * dump said nothing more than "chrome is alive". */
    int32_t pid = process_get_current_tid();
    if (pid >= 0 && (uint32_t)pid < LX_HEARTBEAT_MAX_PID) {
        g_lx_hb_last_num[pid] = (uint32_t)num;
    }
}

/* A blocking AF_UNIX read that found the ring empty. EAGAIN is not a value a
 * blocking recv() may return, and a client that gets one where it expected to
 * wait simply gives up: the X11 handshake died right here, with libxcb's first
 * read of the server's setup reply. Park the caller for a slice and run the
 * syscall again (same mechanism as linux_wait4/linux_epoll_wait). */
/* recv/send flags. Only MSG_DONTWAIT changes what the kernel must do here:
 * it makes a single call non-blocking regardless of the fd's O_NONBLOCK, so
 * EAGAIN is the answer the caller asked for and must not be turned into a
 * wait. libwayland reads the display socket with
 * MSG_DONTWAIT | MSG_CMSG_CLOEXEC on a *blocking* fd and relies on exactly
 * that: blocking there instead wedges the client the moment its event queue
 * runs dry -- which is one dispatch after the registry, so a GTK3 client
 * connected, received every global, and then never spoke again. */
#define LINUX_MSG_DONTWAIT 0x40u

static void linux_unix_block_retry(uint64_t generation, int32_t fd,
                                   int64_t *result, int *should_switch,
                                   int *restart_out)
{
    if (*result != LINUX_EAGAIN) {
        return;
    }
    if (unix_socket_fd_in_range(fd)) {
        if (unix_socket_is_nonblock(fd)) {
            return;
        }
    } else if (syscall_socket_fd_in_range(fd)) {
        /* AF_INET: EAGAIN reaches here for a full send buffer, or a recv on
         * a connection still in its handshake. On a blocking socket that
         * means "wait", like the AF_UNIX case; tcp_on_ipv4() notifies
         * pollers on every segment, which ends the park. */
        if (syscall_socket_is_nonblocking(fd)) {
            return;
        }
    } else if (syscall_file_is_pipe(fd) || syscall_file_is_pty(fd)) {
        /* (A pty read parks and reports EAGAIN the same way; see
         * pty_read().)
         *
         * A blocking read()/write() on a pipe must never come back EAGAIN:
         * syscall_pipe_read() waits inside the kernel but gives up after
         * PIPE_READ_WAIT_MAX_MS and reports EAGAIN even for a blocking fd,
         * and a reader that legitimately waits forever then sees an error
         * that cannot happen on Linux. Chromium's CrShutdownDetector thread
         * blocks on exactly such a pipe for the life of the browser and
         * turned the EAGAIN into "NOTREACHED hit. Unexpected error: Resource
         * temporarily unavailable" (shutdown_signal_handlers_posix.cc:137),
         * killing the process. Restart the syscall instead -- the same way
         * poll/epoll_wait/wait4 turn "no deadline" into a re-entry. */
        int32_t flags = syscall_file_get_status_flags(fd);
        if (flags < 0 || ((uint32_t)flags & LINUX_O_NONBLOCK) != 0u) {
            return;
        }
        /* syscall_pipe_read()/write() have already parked this task, with a
         * generation taken under the pipe lock. Parking a second time here
         * first dropped that registration, and when any notify anywhere had
         * bumped the global generation since syscall entry (Xorg and timers
         * do so constantly) the second park declined -- leaving the task
         * asleep on the first park's 20 ms deadline with no registration
         * for the writer to wake. Every wineserver round trip (a request
         * written to one pipe, the reply read from another) cost up to
         * 20 ms that way, and building a Wine prefix took over 20 minutes.
         * Just restart; the existing park stands. */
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
    /* Parked, not just asleep: the writer's poll_wait_notify() ends the
     * wait the moment data (or room) arrives. A plain timed sleep here made
     * every blocking read of a socket or pipe take a whole slice to notice
     * its data -- and Chromium's audio renderer thread, which blocks in
     * recv() on the sync socket for each "render the next buffer" request,
     * answered every one too late: the audio service, which waits for the
     * reply only a few milliseconds, played silence in its place. The
     * generation was taken before the read was attempted (at syscall entry),
     * so a write that landed in between cancels the park. */
    if (poll_wait_park(generation, LINUX_WAIT_POLL_SLICE_MS) != 0 &&
        should_switch != NULL) {
        *should_switch = 1;
    }
    if (restart_out != NULL) {
        *restart_out = 1;
        *result = 0;
    }
}

/* A blocking write(2)/writev(2) to a pipe moves every byte before it
 * returns: POSIX allows a short count only for a non-blocking descriptor or
 * an interrupting signal. A pipe holds 64 KiB, and the kernel cannot sleep
 * in the middle of a syscall, so a write that fills it is restarted to wait
 * for room, carrying what it has written in the thread's record
 * (process_*_current_write_progress). The restarted call is recognised by its
 * arguments, carries on from there, and returns the whole count at the end.
 * Returning the short count broke Wine, whose server requests are a single
 * writev() on a pipe. A 120 KB request (nsiproxy's answer to an interface
 * query) came back short ("wine client error: partial write 86080"); ntdll
 * treats that as a protocol error, so it killed the thread and the request
 * was never completed. */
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
    return k | 1u; /* never 0, which is "no call" */
}

/* Total length of an iovec array, or a negative errno. */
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
        r = 0; /* still full: nothing this time */
    } else if (r < 0) {
        /* EPIPE and the like after a partial write: report what went. */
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

/* select(2) / pselect6(2).
 *
 * Neither was implemented, so both returned ENOSYS -- and Xlib/libxcb wait for
 * the server's reply with exactly this call. An X client therefore issued one
 * recv(), got EAGAIN, tried to wait, was told the wait does not exist, and
 * reported "Couldn't connect to display!" without ever retrying. Built on the
 * same per-fd readiness probe poll(2) uses; a NULL timeout means "no
 * deadline", so it re-runs the syscall rather than reporting a timeout. */
#define LINUX_SELECT_MAX_FDS 1024u

static int64_t linux_select_common(uint64_t nfds, uint64_t rd_ptr,
                                   uint64_t wr_ptr, uint64_t ex_ptr,
                                   int64_t timeout_ms, int *should_switch_out,
                                   int *restart_out)
{
    if ((int64_t)nfds < 0 || nfds > LINUX_SELECT_MAX_FDS) {
        return LINUX_EINVAL;
    }
    /* A finite timeout is a deadline, kept across restarts the way poll(2)
     * keeps it (lx_wait_remaining_ms): returning 0 says the time is up, so
     * it must not come back after one park slice. select() with no
     * descriptors is how Wine sleeps -- NtDelayExecution() calls
     * select(0, NULL, NULL, NULL, &tv) and takes a 0 for "slept" -- and
     * every Sleep(n) of a Windows program ended after 4-32 ms. Steam's
     * bootstrapper paces its download thread with Sleep(250) and posts the
     * UI thread a message each time round; the UI thread fell behind
     * that flood, never got back to its network loop, and the update
     * stalled under a window that was never repainted. The key includes
     * the timeout so that a fresh call (Wine's retry after EINTR passes
     * what is left) starts a fresh deadline. */
    const int finite = timeout_ms > 0;
    if (finite) {
        timeout_ms = lx_wait_remaining_ms(0x5E1Eu, rd_ptr ^ (wr_ptr << 1) ^ (ex_ptr << 2),
                                          nfds ^ ((uint64_t)timeout_ms << 12), timeout_ms);
        if (timeout_ms == 0) {
            lx_wait_done(); /* due: one last scan, then report the timeout */
        }
    }
    /* Before the readiness scan, so a wakeup during it is not lost. */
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
            return LINUX_EBADF; /* select() reports a bad descriptor */
        }
        if (want_rd) {
            /* A timerfd goes ready on the clock, with no
             * poll_wait_notify() to announce it; remember the earliest
             * armed deadline so the park below cannot run past it. */
            uint64_t deadline = 0u;
            if (syscall_timerfd_deadline_ms(global, &deadline) &&
                (nearest_timerfd_ms == 0u || deadline < nearest_timerfd_ms)) {
                nearest_timerfd_ms = deadline;
            }
        }
        uint32_t r = syscall_poll_one_fd(global, want);
        /* An error or hangup makes the fd readable as far as select() is
         * concerned - that is how a caller learns to go and collect it. */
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
        poll_wait_idle_reset(); /* work to do: back to the base slice */
        if (finite) {
            lx_wait_done();
        }
    }

    if (ready == 0 && timeout_ms != 0) {
        /* Stretch an idle sleep (4 -> 32 ms), never past the caller's own
         * deadline nor the nearest armed timerfd in the set. */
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
        /* A finite timeout that is not due yet goes round again (signals
         * still end it: select is in lx_is_signal_interruptible_wait()).
         *
         * A NULL timeout is deliberately NOT restarted in-kernel the way
         * epoll_wait() is: measured, that hangs the X server somewhere in
         * its input-device init (it stopped after adding kbd0 and never
         * reached Dispatch(), so no client was ever accepted). A spurious
         * zero return is a wakeup such a caller retries; an in-kernel wait
         * that never yields is a deadlock. See TODO_Doom_Xorg_MethodA.md
         * M23.
         *
         * The caller may not observe a partially-updated set on timeout. */
        if (finite && restart_out != NULL) {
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
            memset(ex, 0, sizeof(ex)); /* no exceptional conditions modelled */
            if (copy_to_user((void *)(uintptr_t)ex_ptr, ex, bytes) != 0u) {
                return LINUX_EFAULT;
            }
        }
    }
    return ready;
}

/* ===================================================================== */
/* Per-process descriptor numbering (Compat/Linux/Linux_FdTable.c)        */
/* ===================================================================== */

/*
 * Every Linux-ABI process names objects by numbers from its own table. The
 * handlers below this point keep working in the kernel's global numbers:
 * lx_fd_pre() rewrites descriptor arguments on the way in (and handles the
 * calls that are purely about numbering -- close, dup*, F_DUPFD, F_[GS]ETFD
 * -- itself), lx_fd_post() gives every descriptor a call created a number in
 * the caller's table on the way out.
 *
 * Close-on-exec lives in the per-process table only. The O_CLOEXEC-style
 * bits are recorded here and stripped before the handlers see them, so no
 * backend ever closes a global object behind the table's back at execve().
 */

#define LX_CLOEXEC_FLAG 0x80000u /* O_/SOCK_/EFD_/TFD_/SFD_/IN_/EPOLL_CLOEXEC */

/* The console is global 0/1/2 in every table and is never closed. */
static int lx_is_console_global(int32_t g)
{
    return g >= 0 && g <= 2;
}

/* close(2) of a kernel-global descriptor, in whichever backend owns it. */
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
    return (int64_t)syscall_file_close(g);
}

/* A number the caller had for `g` is gone; `last` when it was the only one. */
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

/* fork(): the child gets a copy of the table. epoll and eventfd objects are
 * refcounted per holding process rather than per pid, so the child's copy is
 * one more reference to each distinct one. */
static void lx_fork_hook(int32_t parent, int32_t child)
{
    lxfd_fork(parent, child);
    /* Capability sets are inherited across fork. */
    if (parent >= 0 && parent < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT &&
        child >= 0 && child < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        g_linux_caps[child] = g_linux_caps[parent];
    }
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

/* Exit: files, pipes and sockets are released per pid by the exit path
 * itself; epoll and eventfd hold one reference per process. */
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
    if (pid >= 0 && pid < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        g_linux_caps[pid].valid = 0u; /* the next process in this slot starts fresh */
    }
    lxfd_release_process(pid, lx_exit_ref);
}

static int lx_current_is_linux(void)
{
    return PROCESS_ABI_IS_LINUX(process_get_current_abi_mode());
}

/* SCM_RIGHTS: user number -> global on send, global -> user number on
 * receive. */
static int32_t lx_scm_resolve(int32_t u)
{
    return lx_current_is_linux() ? lxfd_get(u) : u;
}

static int32_t lx_scm_install(int32_t g)
{
    if (!lx_current_is_linux()) {
        return g;
    }
    int32_t u = lxfd_install(g, 0, 0);
    if (u < 0) {
        /* An AF_INET socket is held once per process however many fds name
         * it: if another fd already does, the hold is that fd's. */
        if (!syscall_socket_fd_in_range(g) || lxfd_count(g) == 0) {
            (void)linux_close_global(g);
        }
        return u;
    }
    /* An AF_UNIX endpoint the process already held arrives as a second user
     * fd of the same global, but the table hands the backend one reference
     * per distinct global -- closing both fds closes it once. Receiving took
     * a reference of its own, so give that one back, or the endpoint stays
     * held by this process until it exits. */
    if (unix_socket_fd_in_range(g) && lxfd_count(g) > 1) {
        (void)unix_socket_close(g);
    }
    return u;
}

/* /proc/<pid>/fd for a process with a table of its own. */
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
    (void)how.mode;
    (void)how.resolve; /* openat2 resolve flags are advisory in this VFS. */

    char path[256];
    int64_t rc = linux_copy_cstring(path, sizeof(path),
                                    (const char *)(uintptr_t)path_ptr);
    if (rc < 0) {
        return rc;
    }
    rc = linux_resolve_at(dirfd, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    return linux_open_resolved(path, how.flags & ~(uint64_t)LX_CLOEXEC_FLAG,
                               how.mode);
}

/* Rewrite one descriptor argument; EBADF if it names nothing. */
static int lx_xlate(uint64_t *arg)
{
    int32_t g = lxfd_get((int32_t)*arg);
    if (g < 0) {
        return -1;
    }
    *arg = (uint64_t)(uint32_t)g;
    return 0;
}

/* A directory descriptor argument: AT_FDCWD passes through untouched. */
static int lx_xlate_dirfd(uint64_t *arg)
{
    if ((int32_t)*arg == LINUX_AT_FDCWD) {
        return 0;
    }
    return lx_xlate(arg);
}

/* A pid argument the caller wrote in its own namespace's terms. */
static void lx_pid_in(uint64_t *arg)
{
    int32_t v = (int32_t)*arg;
    if (v > 0) {
        *arg = (uint64_t)(uint32_t)process_pid_from_current_view(v);
    }
}

/* Returns 1 when the call is finished (result in *res). */
static int lx_fd_pre(uint64_t num, uint64_t *a, int64_t *res, int32_t *cloexec)
{
    *cloexec = 0;
    switch (num) {
        /* ---- calls that are only about numbering ---- */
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
            if (cmd == 0 /* F_DUPFD */ || cmd == 1030 /* F_DUPFD_CLOEXEC */) {
                int32_t g = lxfd_get((int32_t)a[0]);
                *res = (g < 0) ? LINUX_EBADF
                               : (int64_t)lxfd_install(g, cmd == 1030,
                                                       (int32_t)a[2]);
                return 1;
            }
            if (cmd == 1 /* F_GETFD */) {
                int rc = lxfd_get_cloexec((int32_t)a[0]);
                *res = (rc < 0) ? LINUX_EBADF : (rc ? 1 : 0);
                return 1;
            }
            if (cmd == 2 /* F_SETFD */) {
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

        /* ---- one plain descriptor in arg1 ---- */
        case LINUX_SYS_READ: case LINUX_SYS_WRITE: case LINUX_SYS_FSTAT:
        case LINUX_SYS_LSEEK: case LINUX_SYS_IOCTL: case LINUX_SYS_READV:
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
        case 288u: /* accept4 */
            *cloexec = (a[3] & LX_CLOEXEC_FLAG) != 0u;
            if (lx_xlate(&a[0]) < 0) { *res = LINUX_EBADF; return 1; }
            return 0;

        case LINUX_SYS_SENDFILE:
            if (lx_xlate(&a[0]) < 0 || lx_xlate(&a[1]) < 0) {
                *res = LINUX_EBADF;
                return 1;
            }
            return 0;

        case LINUX_SYS_EPOLL_CTL:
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

        /* ---- a directory descriptor ---- */
        case LINUX_SYS_NEWFSTATAT: case LINUX_SYS_READLINKAT:
        case LINUX_SYS_FACCESSAT: case LINUX_SYS_FACCESSAT2:
        case LINUX_SYS_UTIMENSAT: case LINUX_SYS_FCHMODAT:
        case LINUX_SYS_FCHOWNAT: case LINUX_SYS_MKDIRAT:
        case LINUX_SYS_UNLINKAT: case LINUX_SYS_STATX:
        case LINUX_SYS_NAME_TO_HANDLE_AT:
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

        /* ---- calls that create descriptors: note close-on-exec ---- */
        case LINUX_SYS_OPEN:
            *cloexec = (a[1] & LX_CLOEXEC_FLAG) != 0u;
            a[1] &= ~(uint64_t)LX_CLOEXEC_FLAG;
            return 0;
        case LINUX_SYS_PIPE2:
            *cloexec = (a[1] & LX_CLOEXEC_FLAG) != 0u;
            a[1] &= ~(uint64_t)LX_CLOEXEC_FLAG;
            return 0;
        case LINUX_SYS_MEMFD_CREATE:
            *cloexec = (a[1] & 0x1u) != 0u; /* MFD_CLOEXEC */
            a[1] &= ~(uint64_t)0x1u;
            return 0;
        case LINUX_SYS_SOCKET: case LINUX_SYS_SOCKETPAIR:
        case LINUX_SYS_EVENTFD2: case LINUX_SYS_TIMERFD_CREATE:
            *cloexec = (a[1] & LX_CLOEXEC_FLAG) != 0u;
            if (num == LINUX_SYS_TIMERFD_CREATE) {
                a[1] &= ~(uint64_t)LX_CLOEXEC_FLAG;
            }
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

        /* ---- pids, in the caller's namespace ---- */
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
            lx_pid_in(&a[0]);
            return 0;
        case LINUX_SYS_TGKILL: case LINUX_SYS_RT_TGSIGQUEUEINFO:
            lx_pid_in(&a[0]);
            lx_pid_in(&a[1]);
            return 0;

        default:
            return 0;
    }
}

/* Give each global descriptor a call produced a number of its own. */
static int64_t lx_install_or_close(int64_t global, int32_t cloexec)
{
    if (global < 0) {
        return global;
    }
    int32_t u = lxfd_install((int32_t)global, cloexec, 0);
    if (u < 0) {
        (void)linux_close_global((int32_t)global);
        return u;
    }
    return u;
}

/* pipe()/pipe2()/socketpair(): the handler wrote two globals into the
 * caller's array; replace them with the caller's own numbers. */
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
        case LINUX_SYS_INOTIFY_INIT1:
            return lx_install_or_close(result, cloexec);
        case LINUX_SYS_SIGNALFD4:
            /* Updating an existing signalfd returns the same descriptor. */
            if ((int32_t)orig[0] != -1) {
                return result < 0 ? result : (int64_t)(int32_t)orig[0];
            }
            return lx_install_or_close(result, cloexec);
        case LINUX_SYS_PIPE: case LINUX_SYS_PIPE2:
            return result < 0 ? result : lx_install_pair(orig[0], cloexec);
        case LINUX_SYS_SOCKETPAIR:
            return result < 0 ? result : lx_install_pair(orig[3], cloexec);
        case LINUX_SYS_EXECVE:
            if (result >= 0) {
                lxfd_exec_close_cloexec(linux_close_global_void);
            }
            return result;

        /* pids out, in the caller's namespace */
        case LINUX_SYS_GETPID: case LINUX_SYS_GETTID:
        case LINUX_SYS_SET_TID_ADDRESS: case LINUX_SYS_WAIT4:
        case LINUX_SYS_CLONE: case LINUX_SYS_FORK: case LINUX_SYS_VFORK:
        case LINUX_SYS_GETPGID: case LINUX_SYS_GETPGRP: case LINUX_SYS_GETSID:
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

/* Registered once, with the compat layer: the fd table has to follow
 * processes through fork/exit and be consulted by SCM_RIGHTS and /proc. */
/* A GPU driver's fence fd (driver_drm_services_t.sync_file_*): the caller's
 * number in, a close-on-exec number of its own out. */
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
    drm_set_fd_hooks(lx_scm_resolve, lx_drm_fd_install);
    procfs_set_fd_hooks(lx_procfs_translate, lx_procfs_next);
    procfs_set_nofile_hook(lxfd_get_nofile);
    procfs_set_net_hook(linux_netif_procfs);
}

uint64_t linux_syscall_dispatch(uint64_t saved_rsp,
                                uint64_t num,
                                uint64_t arg1,
                                uint64_t arg2,
                                uint64_t arg3,
                                uint64_t arg4,
                                uint64_t arg5,
                                uint64_t arg6)
{
    return linux_syscall_core(saved_rsp, NULL, num, arg1, arg2, arg3, arg4,
                              arg5, arg6);
}

/* `call` NULL: a Linux x86_64 program's own syscall -- the result goes
 * straight into its RAX. Otherwise see Linux_CompatCore.h. */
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
    /* Back in a syscall: whatever rewound frame there was has been run. */
    const int32_t lx_tid = process_get_current_tid();
    if (lx_tid >= 0 && lx_tid < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        g_lx_wait_num[lx_tid] = 0u;
        g_lx_wait_rip[lx_tid] = 0u;
    }

    /* Before anything is checked for readiness: a blocking read that finds
     * nothing parks against this, so a wakeup between the check and the
     * park is not lost (linux_unix_block_retry()). */
    uint64_t lx_gen = poll_wait_generation();

    /* Descriptor and pid numbers arrive in the caller's terms; see
     * lx_fd_pre(). The originals are kept for lx_fd_post(). */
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

    /* Socket calls on a descriptor that is not a socket fail with ENOTSOCK
     * on Linux, and callers probe with exactly that: libpulse's pa_write()
     * tries send() first and falls back to write() only on ENOTSOCK. Any
     * other error there (this used to be EINVAL/ENOTSUP) makes it give up --
     * "pa_write() failed while trying to wake up the mainloop". */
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
                result = -88; /* ENOTSOCK */
                goto lx_fd_finished;
            }
            break;
        default:
            break;
    }

    switch (num) {
        case LINUX_SYS_READ: {
            int should_switch = 0;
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
            if (linux_is_blocking_pipe((int32_t)arg1)) {
                result = linux_pipe_write_all(num, (int32_t)arg1, arg2, arg3,
                                              lx_gen, &should_switch,
                                              &request_restart);
                if (should_switch) {
                    request_switch = 1;
                }
                break;
            }
            result = write((int32_t)arg1, (const void *)(uintptr_t)arg2,
                           arg3);
            /* Same rule as read(): a blocking write to a full pipe waits, it
             * does not report EAGAIN. */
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
            /* fd ranges are disjoint (file table / sockets / epoll fds /
             * eventfd / AF_UNIX - see the range comments on each), so
             * exactly one of these actually owns any given fd. Sockets
             * were previously never routed to syscall_socket_close() at
             * all here, leaking the socket table slot and leaving the
             * underlying TCP connection open until process exit. */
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
            result = linux_stat_path(path, arg2);
            break;
        }

        case LINUX_SYS_FSTAT:
            result = linux_stat_fd((int32_t)arg1, arg2);
            break;

        case LINUX_SYS_NEWFSTATAT: {
            /* fstatat(dirfd, pathname, statbuf, flags).
             *
             * glibc's dynamic linker fstat()s every shared object it opens as
             * fstatat(fd, "", statbuf, AT_EMPTY_PATH) -- rejecting that with
             * ENOTSUP breaks loading ANY .so (Chromium: "cannot open shared
             * object file: libdl.so.2: Error 95"). Also: a real openat/at
             * pathname that is absolute must be resolved regardless of dirfd. */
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
            result = linux_stat_path(path, arg3);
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
            break;

        case LINUX_SYS_MUNMAP: {
            /* Linux: EINVAL, and nothing unmapped, for a zero length or an
             * unaligned address. A zero length reached the shared-memory
             * layer below as its "exactly the mapping at this address"
             * (shmdt) request, and Wine's munmap(USER_SHARED_DATA, 0) took
             * the shared user data page away from wineboot, which then
             * faulted on it forever. */
            if (arg2 == 0u || (arg1 & (PAGE_SIZE - 1u)) != 0u) {
                result = LINUX_EINVAL;
                break;
            }
            int32_t self = process_get_current_pid();
            if (self >= 0 && arg2 != 0u) {
                /* Flush + drop any MAP_SHARED file mapping in this range. */
                linux_mshared_flush_range(self, arg1, arg1 + arg2, 1);
                /* ...and release any demand-paged file mapping it covers, so
                 * the reference on the open file description goes away. */
                filemap_unregister_range(self, arg1, arg2);
            }
            /* A mapping of a shared-memory object (mmap of a memfd) is owned
             * by the shared-memory layer, which has to release it itself: the
             * pages are shared and the range has to leave the object's
             * mapping table, or a later map of the same object returns this
             * address after the allocator has reused it. munmap names a
             * range: release every mapping the range intersects, since
             * allocators coalesce neighbouring regions before unmapping. */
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

        case 26u: { /* msync */
            int32_t self = process_get_current_pid();
            if (self < 0 || arg2 == 0u) {
                result = 0;
            } else {
                /* MS_INVALIDATE is a no-op here (no shared cache to drop);
                 * MS_SYNC/MS_ASYNC both just write the region back now. */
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
            /* Read before the ioctl checks its condition, so an event that
             * lands in between stops the park below (poll_wait_park). */
            uint64_t ioctl_wait_gen = poll_wait_generation();
            result = syscall_ioctl_ex((int32_t)arg1, arg2, arg3);
            if (result == DRM_WOULD_BLOCK) {
                /* A GPU fence or a vblank that has not happened yet: park
                 * until drm_timer_tick() notifies (or 2 ms pass), then run
                 * the ioctl again. Both waits re-derive their target from
                 * the (already rewritten) arguments, so a restart is exact. */
                if (poll_wait_park(ioctl_wait_gen, 2u)) {
                    request_switch = 1;
                }
                request_restart = 1;
                result = 0;
                break;
            }
            if (result == ALSA_WOULD_BLOCK) {
                /* A sound device with no room (WRITEI) or still draining:
                 * EAGAIN for a non-blocking descriptor, otherwise wait a
                 * little and run the ioctl again -- the kernel cannot sleep
                 * in the middle of a syscall and resume it. */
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
            result = syscall_readv((int32_t)arg1, arg2, (int32_t)arg3);
            /* As read(): a blocking socket or pipe waits, it does not report
             * EAGAIN. */
            linux_unix_block_retry(lx_gen, (int32_t)arg1, &result, &should_switch,
                                   &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_WRITEV:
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
                /* As write(): a full send buffer on a blocking socket waits. */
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
                rc = linux_follow_links(path, sizeof(path), 1);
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
            /* A shared file mapping moves with its pages; a copy of them
             * would be nobody's file. */
            if ((arg4 & 3u) == 1u /* MAYMOVE, not FIXED */ &&
                (arg1 & (PAGE_SIZE - 1u)) == 0u &&
                (arg2 + PAGE_SIZE - 1u) / PAGE_SIZE !=
                    (arg3 + PAGE_SIZE - 1u) / PAGE_SIZE) {
                void *moved = shared_file_mremap(arg1, arg2, arg3);
                if (moved != NULL) {
                    shared_file_unmapped();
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
            struct {
                int64_t sec;
                int64_t nsec;
            } req;
            if (copy_from_user(&req, (const void *)(uintptr_t)arg1,
                               sizeof(req)) != 0u) {
                result = LINUX_EFAULT;
                break;
            }
            if (req.sec < 0 || req.nsec < 0 || req.nsec >= 1000000000LL) {
                result = LINUX_EINVAL;
                break;
            }
            uint64_t ms = (uint64_t)req.sec * 1000u +
                          ((uint64_t)req.nsec + 999999u) / 1000000u;
            if (ms > 0u && process_sleep_current_ms(ms) == 0) {
                request_switch = 1;
            }
            result = 0;
            break;
        }

        case LINUX_SYS_GETITIMER:
            result = linux_getitimer(arg1, arg2);
            break;

        case LINUX_SYS_SETITIMER:
            result = linux_setitimer(arg1, arg2, arg3);
            break;

        case LINUX_SYS_GETPID:
            result = (int64_t)process_get_current_pid();
            break;

        case LINUX_SYS_SENDFILE:
            result = linux_sendfile(arg1, arg2, arg3, arg4);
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
            /* A new process: stop our other threads first (see
             * process_fork_hold_acquire()). Until they are all off-CPU, park
             * briefly and re-enter; the hold keeps them from being scheduled
             * again in the meantime. Threads (CLONE_THREAD) need none of it. */
            uint64_t cflags = (num == LINUX_SYS_CLONE) ? arg1 : 0x11u /* SIGCHLD */;
            int is_process = (cflags & LINUX_CLONE_THREAD) == 0u;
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
                result = linux_clone(saved_rsp, arg1, arg2, arg3, arg4, arg5,
                                     arg3, arg4, &should_switch);
            } else {
                result = linux_clone(saved_rsp, 0x11u, 0u, 0u, 0u, 0u,
                                     0u, 0u, &should_switch);
            }
            if (is_process) {
                process_fork_hold_release();
            }
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_EXECVE:
            result = linux_execve(arg1, arg2, arg3);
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
            /* pid <= 0 names a process group (0: the caller's) or, for -1,
             * the caller's session. xterm hangs up its shell with
             * kill(-pgid, SIGHUP) when its window is closed. */
            if ((int32_t)arg1 <= 0) {
                int32_t target = (int32_t)arg1;
                if (target < -1) {
                    target = -process_pid_from_current_view(-target);
                }
                result = (int64_t)process_signal_deliver_pgrp(target,
                                                              (int32_t)arg2);
                if (result < 0) result = -3; /* ESRCH */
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
            result = syscall_fcntl_ex((int32_t)arg1, (int32_t)arg2, arg3);
            if (result == FILE_LOCK_BUSY && (arg2 == LINUX_F_SETLKW ||
                                             arg2 == LINUX_F_OFD_SETLKW)) {
                /* Held by another: look again in a while, as wait4() does. */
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
            /* A memfd seal refuses the resize with EPERM on Linux, not EACCES,
             * and Mojo's seal self-check only accepts EINVAL/ENOSYS/EPERM. */
            if (result == (int64_t)OS_STATUS_ACCESS_DENIED) {
                result = -1; /* EPERM */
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
            result = (int64_t)syscall_file_rename(old_path, new_path);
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
            result = (int64_t)syscall_file_mkdir(path);
            if (result == 0) {
                linux_apply_create_mode(path, arg2);
            }
            break;
        }

        /* link(2) / linkat(2): emulated as a content copy in the pseudo
         * filesystems (no real hard links). linkat's dir fds are treated as
         * AT_FDCWD and flags ignored. The X server's LockServer() needs this
         * to place /tmp/.Xn-lock. See syscall_file_link(). */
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
            rc = linux_resolve_path(old_path, sizeof(old_path));
            if (rc >= 0) rc = linux_resolve_path(new_path, sizeof(new_path));
            if (rc < 0) { result = rc; break; }
            result = (int64_t)syscall_file_link(old_path, new_path);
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
            vfs_file_t vf;
            if (vfs_find_file(path, &vf)) {
                vfs_release_lookup(&vf);
                result = LINUX_ENOTDIR;
                break;
            }
            result = linux_remove_path(path);
            break;
        }

        case LINUX_SYS_CREAT: {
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
            result = (int64_t)syscall_file_creat(path);
            if (result >= 0) {
                linux_apply_create_mode(path, arg2 & ~(uint64_t)022u);
            }
            break;
        }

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
            result = linux_unlink_resolved(path);
            break;
        }

        case LINUX_SYS_READLINK:
            result = linux_readlink(arg1, arg2, arg3);
            break;

        case LINUX_SYS_SYMLINK:
            result = linux_symlink_at(arg1, (uint64_t)LINUX_AT_FDCWD, arg2);
            break;

        case LINUX_SYS_SYMLINKAT:
            /* symlinkat(target, newdirfd, linkpath) */
            result = linux_symlink_at(arg1, arg2, arg3);
            break;

        case LINUX_SYS_GETTIMEOFDAY:
            result = linux_gettimeofday(arg1);
            break;

        case LINUX_SYS_GETRLIMIT:
            result = syscall_prlimit64(0u, arg2, 0u, arg1);
            break;

        case LINUX_SYS_SYSINFO:
            result = linux_sysinfo(arg1);
            break;

        case LINUX_SYS_GETUID:
        case LINUX_SYS_GETGID:
        case LINUX_SYS_GETEUID:
        case LINUX_SYS_GETEGID: {
            uint32_t uid = 0, gid = 0;
            (void)process_get_credentials(process_get_current_pid(), &uid, &gid);
            result = (num == LINUX_SYS_GETUID || num == LINUX_SYS_GETEUID)
                         ? (int64_t)uid : (int64_t)gid;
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
            /* For FUTEX_WAIT and FUTEX_WAIT_BITSET the fourth argument is a
             * pointer to a struct timespec -- relative for WAIT, an absolute
             * deadline on CLOCK_MONOTONIC (CLOCK_REALTIME with
             * FUTEX_CLOCK_REALTIME) for WAIT_BITSET. It used to reach
             * syscall_futex_wait() as the pointer value itself, read as
             * nanoseconds: every timed wait lasted ~20 minutes whatever it
             * asked for. Chromium's threads that recover from a missed signal
             * by timing out never did, and the browser sat on a blank page. */
            uint64_t futex_cmd = arg2 & 0x7fULL;
            uint64_t futex_timeout = arg4;
            int futex_done = 0;
            int futex_restart = 0;
            /* A wait already queued by an earlier pass of this syscall is
             * finished (or resumed) before anything else looks at the
             * arguments -- in particular before the timeout below would be
             * re-derived from them. See syscall_futex_linux_resume(). */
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
                        int64_t now = (arg2 & 0x100u) != 0u /* FUTEX_CLOCK_REALTIME */
                            ? clock_realtime_ns()
                            : (int64_t)timer_monotonic_ns();
                        ns -= now;
                    }
                    if (ns <= 0) {
                        /* Already due: Linux still checks the value first. */
                        int32_t cur = 0;
                        if (copy_from_user(&cur, (const void *)(uintptr_t)arg1, sizeof(cur)) != 0u) {
                            result = LINUX_EFAULT;
                        } else {
                            result = (cur != (int32_t)arg3) ? LINUX_EAGAIN : -110LL /* ETIMEDOUT */;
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
                    &futex_restart, (arg2 & 0x80u) == 0u /* !PRIVATE */);
            } else if (!futex_done &&
                       (futex_cmd == 6u || futex_cmd == 13u || futex_cmd == 8u)) {
                /* LOCK_PI / LOCK_PI2 / TRYLOCK_PI */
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
            /* 0=WAIT, 9=WAIT_BITSET, 6/13=LOCK_PI[2]: these can park the
             * calling thread, so yield the CPU on the way out. */
            if (result == 0 &&
                (command == 0u || command == 9u ||
                 command == 6u || command == 13u)) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_SCHED_SETAFFINITY:
            result = linux_sched_setaffinity(arg1, arg2, arg3);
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
            result = linux_epoll_ctl(arg1, arg2, arg3, arg4);
            break;

        /* rt_tgsigqueueinfo(2) is tgkill(2) with a caller-built siginfo,
         * rt_sigqueueinfo(2) kill(2) with one. Only the signal is delivered
         * (no siginfo is queued with a signal here). They were ENOSYS, and
         * crashpad re-raises every crash signal with rt_tgsigqueueinfo()
         * once it has taken its dump -- and _exit(191)s when that fails, so
         * each crashed Electron/Chromium child was reported as "exit code
         * 191" instead of by the signal that killed it. */
        case LINUX_SYS_RT_SIGQUEUEINFO:
        case LINUX_SYS_RT_TGSIGQUEUEINFO: {
            const bool tg = num == LINUX_SYS_RT_TGSIGQUEUEINFO;
            int32_t si_head[3]; /* si_signo, si_errno, si_code */
            if (copy_from_user(si_head, (const void *)(uintptr_t)(tg ? arg4 : arg3),
                               sizeof(si_head)) != 0u) {
                result = LINUX_EFAULT;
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
            if (signum == 0) {
                result = 0;
                break;
            }
            result = tg ? (int64_t)process_signal_deliver(target, signum)
                        : (int64_t)process_signal_deliver_group(target, signum);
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
            /* dirfd is ignored for an absolute pathname (POSIX); a relative
             * one resolves against the cwd (AT_FDCWD) or the directory the
             * dirfd was opened on. */
            char oa_path[256];
            int64_t rc = linux_copy_cstring(oa_path, sizeof(oa_path),
                                            (const char *)(uintptr_t)arg2);
            if (rc < 0) { result = rc; break; }
            rc = linux_resolve_at(arg1, oa_path, sizeof(oa_path));
            if (rc < 0) { result = rc; break; }
            result = linux_open_resolved(oa_path, arg3, arg4);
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
            /* CLOCK_REALTIME 0, MONOTONIC 1, BOOTTIME 7, REALTIME_ALARM 8,
             * BOOTTIME_ALARM 9. The clock only matters for an absolute
             * deadline; BOOTTIME is MONOTONIC here (no suspend). */
            int32_t clockid = (int32_t)arg1;
            if (clockid != 0 && clockid != 1 && clockid != 7 &&
                clockid != 8 && clockid != 9) {
                result = LINUX_EINVAL;
                break;
            }
            (void)arg2;
            result = (int64_t)syscall_file_create_timerfd(clockid == 0 ||
                                                          clockid == 8);
            break;
        }

        /* struct itimerspec is { it_interval; it_value; } -- the interval
         * first -- and timerfd_settime(fd, flags, new, old) / timerfd_gettime
         * (fd, cur) each take one. These used to read it_value from the
         * first half of `new` (the interval: zero for a one-shot timer, so
         * the timer was disarmed instead of armed) and it_interval from the
         * `old` output buffer, ignore TFD_TIMER_ABSTIME and fail a NULL
         * `old` with EFAULT. Rust's `polling` crate (calloop, winit's X11
         * loop) arms a one-shot timerfd for every finite wait and then calls
         * epoll_wait(-1): Discord's installer window waited for ever on
         * "Checking for updates..." and "Starting...", its spinner frozen. */
        case LINUX_SYS_TIMERFD_SETTIME: {
            typedef struct { int64_t sec; int64_t nsec; } lx_timespec_t;
            struct { lx_timespec_t interval; lx_timespec_t value; } spec, old;
            if ((arg2 & ~(uint64_t)3u) != 0u) { /* ABSTIME 1, CANCEL_ON_SET 2 */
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
            result = (int64_t)syscall_file_create_signalfd(mask);
            break;
        }

        case LINUX_SYS_MEMFD_CREATE: {
            /* MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_HUGETLB | MFD_NOEXEC_SEAL
             * | MFD_EXEC. Unknown bits are EINVAL, and that has to be real:
             * Mojo probes the kernel by calling memfd_create() with every flag
             * bit set and CHECK-fails the process if it succeeds
             * (ChannelLinux::KernelSupportsUpgradeRequirements(),
             * channel_linux.cc:947). */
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
            /* EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC. As with
             * memfd_create() above, Mojo calls this with every bit set and
             * requires it to fail. */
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
            result = linux_getcpu(arg1, arg2, arg3);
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
            break;

        case LINUX_SYS_LISTEN:
            if (unix_socket_fd_in_range((int32_t)arg1)) {
                result = unix_socket_listen((int32_t)arg1, (int32_t)arg2);
            } else {
                result = (int64_t)syscall_socket_listen((int32_t)arg1);
            }
            break;

        case LINUX_SYS_ACCEPT:
            result = linux_socket_accept(arg1, arg2, arg3);
            break;

        case 288u: /* accept4 */
            result = linux_socket_accept4(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_SENDTO: {
            int should_switch = 0;
            result = linux_socket_sendto(arg1, arg2, arg3, arg4, arg5, arg6);
            /* A blocking TCP socket with a full send buffer waits for room
             * instead of seeing EAGAIN. */
            if ((arg4 & LINUX_MSG_DONTWAIT) == 0u &&
                syscall_socket_fd_in_range((int32_t)arg1)) {
                linux_unix_block_retry(lx_gen, (int32_t)arg1, &result,
                                       &should_switch, &request_restart);
            }
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_RECVFROM: {
            int should_switch = 0;
            result = linux_socket_recvfrom(arg1, arg2, arg3, arg4, arg5, arg6);
            if ((arg4 & LINUX_MSG_DONTWAIT) == 0u) {
                linux_unix_block_retry(lx_gen, (int32_t)arg1, &result, &should_switch,
                                       &request_restart);
            }
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_SENDMSG:
            /* Only AF_UNIX (Mojo IPC's SCM_RIGHTS fd-passing transport)
             * is supported; sendmsg() on TCP/UDP sockets is not. The
             * 56-byte size matches glibc's struct msghdr (see the layout
             * comment in UnixSocket.c) - only the top-level struct is
             * validated here, not the msg_iov/msg_control buffers it
             * points to (a pre-existing gap in unix_socket_sendmsg()). */
            if (syscall_socket_fd_in_range((int32_t)arg1)) {
                int should_switch = 0;
                result = linux_inet_sendmsg(arg1, arg2, arg3);
                if ((arg3 & LINUX_MSG_DONTWAIT) == 0u) {
                    linux_unix_block_retry(lx_gen, (int32_t)arg1, &result,
                                           &should_switch, &request_restart);
                }
                if (should_switch) {
                    request_switch = 1;
                }
            } else if (!unix_socket_fd_in_range((int32_t)arg1)) {
                result = LINUX_ENOTSUP;
            } else if (!process_user_buffer_is_valid(
                           (const void *)(uintptr_t)arg2, 56u)) {
                result = LINUX_EFAULT;
            } else {
                result = unix_socket_sendmsg((int32_t)arg1, arg2);
            }
            break;

        case LINUX_SYS_RECVMSG: {
            int should_switch = 0;
            if (syscall_socket_fd_in_range((int32_t)arg1)) {
                result = linux_inet_recvmsg(arg1, arg2, arg3);
            } else if (!unix_socket_fd_in_range((int32_t)arg1)) {
                result = LINUX_ENOTSUP;
            } else if (!process_user_buffer_is_valid(
                           (const void *)(uintptr_t)arg2, 56u)) {
                result = LINUX_EFAULT;
            } else {
                result = unix_socket_recvmsg((int32_t)arg1, arg2);
                if ((arg3 & LINUX_MSG_DONTWAIT) == 0u) {
                    linux_unix_block_retry(lx_gen, (int32_t)arg1, &result,
                                           &should_switch, &request_restart);
                }
            }
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_SHUTDOWN:
            if (unix_socket_fd_in_range((int32_t)arg1)) {
                /* AF_UNIX socketpair half-close. We don't model half-open
                 * AF_UNIX channels, but Chromium's sandbox host CHECKs that
                 * shutdown(SHUT_RD) on its broker socket returns 0
                 * (sandbox_host_linux.cc:41). Accept any valid `how`. */
                result = ((int32_t)arg2 >= LINUX_SHUT_RD &&
                          (int32_t)arg2 <= LINUX_SHUT_RDWR)
                             ? 0
                             : LINUX_EINVAL;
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
            result = linux_clock_nanosleep(arg1, arg2, arg3, arg4, &should_switch);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_EPOLL_PWAIT: {
            /* Identical to epoll_wait; the signal mask (arg5/arg6) is
             * ignored because signals are delivered synchronously here. */
            int should_switch = 0;
            result = linux_epoll_wait(arg1, arg2, arg3, arg4, &should_switch,
                                      &request_restart);
            if (should_switch) {
                request_switch = 1;
            }
            break;
        }

        case LINUX_SYS_EPOLL_PWAIT2: {
            /* arg4 is a `const struct timespec *` here instead of a ms
             * count. Translate to milliseconds (NULL == block -> we treat
             * as 0, matching the non-blocking spirit of epoll here). */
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
            /* arg5 is `struct timeval *`; NULL means block. */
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
            /* arg5 is `struct timespec *`; the arg6 sigmask is ignored, as it
             * is for ppoll/epoll_pwait (signals are delivered synchronously). */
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

        case LINUX_SYS_SENDMMSG:
            result = linux_sendmmsg(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_RECVMMSG:
            result = linux_recvmmsg(arg1, arg2, arg3, arg4);
            break;

        case LINUX_SYS_INOTIFY_INIT:
        case LINUX_SYS_INOTIFY_INIT1:
            result = linux_inotify_init();
            break;

        case LINUX_SYS_INOTIFY_ADD_WATCH:
            result = linux_inotify_add_watch();
            break;

        case LINUX_SYS_INOTIFY_RM_WATCH:
            result = 0;
            break;

        case LINUX_SYS_PERSONALITY:
            /* Report/keep PER_LINUX (0). ADDR_NO_RANDOMIZE and friends are
             * accepted silently - there is no ASLR to toggle. */
            result = 0;
            break;

        case LINUX_SYS_GETPGID:
            result = (int64_t)process_get_pgid((int32_t)arg1);
            if (result < 0) result = -3; /* ESRCH */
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
            /* No per-process umask is stored; report the conventional 022
             * and accept (ignore) the new value. */
            result = 0x12;
            break;

        case LINUX_SYS_FSYNC:
        case LINUX_SYS_FDATASYNC:
        case LINUX_SYS_FADVISE64:
        case LINUX_SYS_MLOCK:
        case LINUX_SYS_MUNLOCK:
        case LINUX_SYS_MLOCKALL:
        case LINUX_SYS_MUNLOCKALL:
        case LINUX_SYS_MLOCK2:
            result = 0;
            break;

        /* chmod(2)/fchmodat(2)/fchmod(2): store the bits on a filesystem
           that keeps them (tmpfs, ext2/3/4) and accept-and-ignore them on
           one that does not (FAT32, read-only media). */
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
        case LINUX_SYS_CHOWN:
        case LINUX_SYS_LCHOWN:
        case LINUX_SYS_FCHOWNAT:
        case LINUX_SYS_SETGROUPS:
        case LINUX_SYS_SYSLOG:
            result = 0;
            break;

        /* Writes reach the disk as they are made; what is left for sync is
         * marking the volumes that keep a clean/dirty state (ext2/3/4)
         * clean. fsync(2) does not: it would rewrite a superblock on every
         * call SQLite and friends make. */
        case LINUX_SYS_SYNC:
        case LINUX_SYS_SYNCFS:
            vfs_sync();
            result = 0;
            break;

        case LINUX_SYS_MEMBARRIER:
            /* cmd 0 == MEMBARRIER_CMD_QUERY: advertise the two portable
             * commands. Any actual barrier is a no-op on the single shared
             * address space model used here. */
            result = (arg1 == 0u) ? (int64_t)((1 << 1) | (1 << 3)) : 0;
            break;

        case LINUX_SYS_SETUID:
        case LINUX_SYS_SETGID:
        case LINUX_SYS_SETREUID:
        case LINUX_SYS_SETREGID:
        case LINUX_SYS_SETRESUID:
        case LINUX_SYS_SETRESGID: {
            /* Real and effective ids are one value here, beside a saved id;
             * only root may take an id it does not hold
             * (process_linux_set_ids()). */
            bool is_uid = num == LINUX_SYS_SETUID || num == LINUX_SYS_SETREUID ||
                          num == LINUX_SYS_SETRESUID;
            uint32_t r = (uint32_t)arg1, e = 0xFFFFFFFFu, sv = 0xFFFFFFFFu;
            bool is_set = num == LINUX_SYS_SETUID || num == LINUX_SYS_SETGID;
            if (is_set) e = r;
            else e = (uint32_t)arg2;
            if (num == LINUX_SYS_SETRESUID || num == LINUX_SYS_SETRESGID) sv = (uint32_t)arg3;
            result = process_linux_set_ids(is_uid, r, e, sv, is_set) == 0 ? 0 : LINUX_EPERM;
            break;
        }

        case LINUX_SYS_GETRESUID:
        case LINUX_SYS_GETRESGID: {
            uint32_t cu = 0, cg = 0, su = 0, sg = 0;
            int32_t self = process_get_current_pid();
            (void)process_get_credentials(self, &cu, &cg);
            (void)process_get_saved_credentials(self, &su, &sg);
            bool is_uid = num == LINUX_SYS_GETRESUID;
            uint32_t ids[3] = { is_uid ? cu : cg, is_uid ? cu : cg, is_uid ? su : sg };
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
            result = 0; /* No supplementary groups. */
            break;

        case LINUX_SYS_GETPRIORITY:
            result = 20; /* getpriority returns 20-nice; nice == 0. */
            break;

        case LINUX_SYS_SETPRIORITY:
            result = 0;
            break;

        /* Scheduling policy. SCHED_FIFO/SCHED_RR are real state now: the
         * scheduler runs such threads ahead of everything else and preempts
         * for them on wakeup (Core/process/ProcessScheduler.c). Chromium puts
         * its audio threads there, and they have a few milliseconds to answer
         * the audio service each time. Other policies are SCHED_OTHER. */
        case LINUX_SYS_SCHED_GETSCHEDULER: {
            int32_t tid = (int32_t)arg1 == 0 ? process_get_current_tid()
                                             : process_pid_from_current_view((int32_t)arg1);
            uint8_t pol = 0;
            result = process_get_rt_policy(tid, &pol, NULL) < 0 ? -3 /* ESRCH */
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
                uint32_t want = (uint32_t)arg2 & ~0x40000000u; /* RESET_ON_FORK */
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
            /* SCHED_FIFO(1)/SCHED_RR(2) -> 99, everything else -> 0. */
            result = (arg1 == 1u || arg1 == 2u) ? 99 : 0;
            break;

        case LINUX_SYS_SCHED_GET_PRIORITY_MIN:
            result = (arg1 == 1u || arg1 == 2u) ? 1 : 0;
            break;

        case LINUX_SYS_SCHED_SETATTR: {
            /* sched_attr is intentionally handled as a small compatibility
             * surface. Wine uses this probe to select a normal or realtime
             * worker policy; the rest of the Linux fields have no meaning in
             * ImplusOS's round-robin scheduler. */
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
            result = linux_seccomp(arg1);
            break;

        case LINUX_SYS_SETNS:
            /* There is nothing to join: namespaces are not modelled. */
            result = LINUX_EINVAL;
            break;

        case LINUX_SYS_PIVOT_ROOT:
            /* chroot(2) is the path Chromium actually takes; pivot_root
             * needs a real mount tree, which this kernel does not have. */
            result = LINUX_EPERM;
            break;

        case LINUX_SYS_MOUNT:
        case LINUX_SYS_UMOUNT2:
            /* The mount table is fixed at boot (VFS_Pseudo.c). Accepting a
             * mount silently would be a lie; refuse the way a container
             * without CAP_SYS_ADMIN does, which callers expect. */
            result = LINUX_EPERM;
            break;

        case LINUX_SYS_PTRACE:
            /* No debugger interface. Crashpad only needs this on the path it
             * takes *after* a crash, and reports the failure rather than
             * dying of it. */
            result = LINUX_EPERM;
            break;

        case LINUX_SYS_NAME_TO_HANDLE_AT:
            /* "This filesystem does not support file handles" is a normal
             * answer on Linux and the one callers have a fallback for. */
            result = LINUX_ENOTSUP;
            break;

        case LINUX_SYS_RT_SIGPENDING:
            if (arg1 != 0u && arg2 == sizeof(uint64_t)) {
                uint64_t none = 0;
                result = copy_to_user((void *)(uintptr_t)arg1, &none,
                                      sizeof(none)) != 0u ? LINUX_EFAULT : 0;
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
            result = (int64_t)syscall_file_mkdir(path);
            if (result == 0) {
                linux_apply_create_mode(path, arg3);
            }
            break;
        }

        case LINUX_SYS_UNLINKAT: {
            char path[256];
            int64_t rc = linux_copy_cstring(path, sizeof(path),
                                            (const char *)(uintptr_t)arg2);
            if (rc < 0) { result = rc; break; }
            rc = linux_resolve_at(arg1, path, sizeof(path));
            if (rc < 0) { result = rc; break; }
            result = linux_unlink_resolved(path);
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
                /* RENAME_NOREPLACE (1) is the one flag this can honour: an
                 * existing target fails with EEXIST instead of being
                 * replaced. RENAME_EXCHANGE and RENAME_WHITEOUT are
                 * EINVAL, as on a Linux filesystem without them. */
                if (arg5 != 1u) { result = LINUX_EINVAL; break; }
                if (vfs_get_mode(new_path) >= 0) { result = -17; break; }
            }
            result = (int64_t)syscall_file_rename(old_path, new_path);
            break;
        }

        default:
            result = LINUX_ENOSYS;
            break;
    }

    if (!request_restart) {
        result = lx_fd_post(num, lx_orig, result, lx_cloexec);
    }
lx_fd_finished:
    if (request_restart) {
        linux_syscall_restart(saved_rsp, call != NULL ? call->orig_num : num);
        if (lx_is_signal_interruptible_wait(num) && lx_tid >= 0 &&
            lx_tid < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
            uint64_t frame_num = 0, frame_pc = 0;
            linux_frame_wait_key(saved_rsp, &frame_num, &frame_pc);
            g_lx_wait_num[lx_tid] = (uint16_t)frame_num;
            g_lx_wait_rip[lx_tid] = frame_pc;
        }
    } else if (call == NULL) {
        linux_syscall_result(saved_rsp, result);
    }
    if (call != NULL) {
        call->restarted = request_restart;
        call->result = result;
    }
    return (uint64_t)(uint32_t)request_switch;
}

#if defined(__x86_64__)
static const compat_layer_t g_linux_compat_layer = {
    .abi = PROCESS_ABI_LINUX,
    .name = "Linux x86_64",
    .dispatch = linux_syscall_dispatch,
};
#endif

/* One registration for the Linux family: the fd-table/SCM/procfs hooks every
 * Linux ABI shares, then whichever ABI front ends this kernel can run --
 * x86_64 and i386 programs on x86_64, AArch64 programs on arm64. */
void linux_compat_layer_register(void)
{
    lx_fd_hooks_register();
#if defined(__x86_64__)
    (void)compat_registry_register(&g_linux_compat_layer);
    linux_i386_compat_layer_register();
#elif defined(__aarch64__)
    linux_arm64_compat_layer_register();
#endif
}

uint32_t linux_heartbeat_last_num(int32_t pid)
{
    if (pid < 0 || (uint32_t)pid >= LX_HEARTBEAT_MAX_PID) return 0xFFFFFFFFu;
    return g_lx_hb_last_num[pid];
}
