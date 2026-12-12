#include "Syscall_Socket.h"

#include "Core/process/ProcessManager.h"
#include "Core/sync/Spinlock.h"
#include "Network/ipv4.h"
#include "Network/network_main.h"
#include "Network/tcp/TCP.h"
#include "Network/udp/UDP.h"
#include "Core/timer/Timer.h"
#include "Debug/serial/Serial.h"
#include "kernel/config.h"
#include "kernel/status.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* Deliberately numerically identical to Linux's SOCK_STREAM/SOCK_DGRAM
 * (Syscall_LinuxCompat.c's LINUX_SOCK_STREAM/LINUX_SOCK_DGRAM) so that
 * syscall_socket_get_type()'s return value can be compared directly
 * against those without a separate translation table. */
#define SOCKET_TYPE_STREAM 1
#define SOCKET_TYPE_DGRAM  2
#define SOCKET_SOL_SOCKET 1
#define SOCKET_SO_REUSEADDR 2
#define SOCKET_SO_ERROR 4
#define SOCKET_ERR_ETIMEDOUT 110

#define SOCKET_POLL_IN   0x0001u
#define SOCKET_POLL_OUT  0x0004u
#define SOCKET_POLL_ERR  0x0008u
#define SOCKET_POLL_HUP  0x0010u

/* One bit per process. */
#define SOCKET_HOLDER_BYTES ((OS_CONFIG_PROCESS_MAX_COUNT + 7u) / 8u)

typedef struct {
    uint8_t used;
    uint8_t type;
    /* The processes holding a descriptor for this socket: its creator, the
     * children it forked, and whoever received it over SCM_RIGHTS. Any of
     * them may use it; close() and exit drop only the caller's bit.
     *
     * This used to be a single owner_pid that every call had to match, so a
     * socket could not outlive or leave the process that created it: a
     * forked child got EBADF on the socket it inherited, and SCM_RIGHTS could
     * not carry one. Wine depends on both -- wineserver creates every
     * Windows socket, binds and connects it itself, and hands the descriptor
     * to the program over SCM_RIGHTS for send/recv/setsockopt (PuTTY's
     * "Network error: Invalid argument"; 0xC000011F, STATUS_TOO_MANY_OPENED_
     * FILES, is how Wine reports the fd that never arrived). */
    uint8_t holders[SOCKET_HOLDER_BYTES];
    /* Sent in an SCM_RIGHTS message on an AF_UNIX socket and not received
     * yet. Keeps the socket alive after the sender closes its descriptor. */
    uint16_t inflight;
    int32_t connection_id;   /* TCP only; always -1 for SOCKET_TYPE_DGRAM. */
    uint32_t bound_ip;       /* as given to bind(): for getsockname() only */
    uint16_t bound_port;
    uint16_t backlog;
    uint8_t reuse_address;
    uint8_t shutdown_read;
    uint8_t shutdown_write;
    int32_t last_error;
    /* SOCKET_TYPE_DGRAM only: the connect(2)-recorded default peer, used
     * by plain send()/recv() (as opposed to sendto()/recvfrom(), which
     * pass an explicit destination/get the real source each call). */
    uint32_t udp_peer_ip;
    uint16_t udp_peer_port;
    uint8_t udp_connected;
    /* O_NONBLOCK / SOCK_NONBLOCK / FIONBIO: tracked here because socket fds
     * live outside the generic file-descriptor table (SOCKET_FD_BASE+). */
    uint8_t nonblocking;
} kernel_socket_t;

static kernel_socket_t g_sockets[SOCKET_TABLE_SIZE];
static spinlock_t g_socket_lock;
static int g_socket_initialized;
static uint32_t g_socket_high_water;

static void socket_ensure_initialized(void)
{
    if (g_socket_initialized) return;
    spinlock_init(&g_socket_lock);
    memset(g_sockets, 0, sizeof(g_sockets));
    g_socket_initialized = 1;
}

/* Slot <-> global descriptor (Syscall_Socket.h describes the two ranges). */
static int32_t socket_index(int32_t fd)
{
    if (fd >= SOCKET_FD_BASE && fd < SOCKET_FD_BASE + SOCKET_LOW_MAX) {
        return fd - SOCKET_FD_BASE;
    }
    if (fd >= SOCKET_HIGH_FD_BASE &&
        fd < SOCKET_HIGH_FD_BASE + (SOCKET_TABLE_SIZE - SOCKET_LOW_MAX)) {
        return SOCKET_LOW_MAX + (fd - SOCKET_HIGH_FD_BASE);
    }
    return -1;
}

static int32_t socket_slot_fd(int32_t index)
{
    return index < SOCKET_LOW_MAX ? SOCKET_FD_BASE + index
                                  : SOCKET_HIGH_FD_BASE + (index - SOCKET_LOW_MAX);
}

static int socket_holder_test(const kernel_socket_t *s, int32_t pid)
{
    if (pid < 0 || pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) return 0;
    return (s->holders[pid >> 3] & (uint8_t)(1u << (pid & 7))) != 0u;
}

static void socket_holder_set(kernel_socket_t *s, int32_t pid)
{
    if (pid < 0 || pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) return;
    s->holders[pid >> 3] |= (uint8_t)(1u << (pid & 7));
}

static void socket_holder_clear(kernel_socket_t *s, int32_t pid)
{
    if (pid < 0 || pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) return;
    s->holders[pid >> 3] &= (uint8_t)~(1u << (pid & 7));
}

/* Alive while a process holds it or an SCM_RIGHTS message carries it. */
static int socket_alive(const kernel_socket_t *s)
{
    if (s->inflight != 0u) return 1;
    for (uint32_t i = 0; i < SOCKET_HOLDER_BYTES; ++i) {
        if (s->holders[i] != 0u) return 1;
    }
    return 0;
}

/* The key a datagram socket's port binding is filed under in the UDP layer's
 * user-binding table (udp_user_bind() and friends call it owner_pid). It used
 * to be the owning pid; with several holders it names the socket instead.
 * Negative, so it never equals a pid: udp_user_release_all(pid) at exit
 * still sweeps the bindings the native UDP syscalls make per pid, but leaves
 * alone a socket some other process holds. */
static int32_t socket_udp_key(const kernel_socket_t *s)
{
    return -2 - (int32_t)(s - g_sockets);
}

/* What is left to release once a socket's slot is given back -- done outside
 * g_socket_lock (tcp_close and the UDP layer take their own locks). */
typedef struct {
    int32_t connection_id;
    int32_t udp_key;
    uint16_t udp_port;
} socket_remains_t;

/* Free the slot of a socket nobody holds any more. Caller holds the lock. */
static void socket_retire_locked(kernel_socket_t *s, socket_remains_t *out)
{
    out->connection_id = s->connection_id;
    out->udp_key = socket_udp_key(s);
    out->udp_port = (s->type == SOCKET_TYPE_DGRAM) ? s->bound_port : 0u;
    memset(s, 0, sizeof(*s));
}

static void socket_remains_release(const socket_remains_t *r)
{
    /* No network_stack_deliver_loopback(): this also runs while a process is
     * torn down. A FIN to ourselves goes with the next system call's poll. */
    if (r->connection_id >= 0) (void)tcp_close(r->connection_id);
    if (r->udp_port != 0u) (void)udp_user_unbind(r->udp_key, r->udp_port);
}

/* A free slot for a socket owned by the calling process, or -1. Native
 * processes only get low slots; Linux-ABI processes prefer high ones so the
 * low range stays available to native programs. Caller holds g_socket_lock. */
static int32_t socket_find_free_slot_locked(void)
{
    int linux_abi = PROCESS_ABI_IS_LINUX(process_get_current_abi_mode());
    if (linux_abi) {
        for (int32_t index = SOCKET_LOW_MAX; index < SOCKET_TABLE_SIZE; ++index) {
            if (g_sockets[index].used == 0u) return index;
        }
    }
    for (int32_t index = 0; index < SOCKET_LOW_MAX; ++index) {
        if (g_sockets[index].used == 0u) return index;
    }
    return -1;
}

/* After a slot was claimed (or could not be): a line when the number in use
 * reaches a new high that is a multiple of 64, or when the table is full.
 * Built under g_socket_lock, printed by the caller after releasing it. */
static void socket_report_usage_locked(char *line, uint32_t cap, int failed)
{
    uint32_t used = 0u;
    for (int32_t i = 0; i < SOCKET_TABLE_SIZE; ++i) {
        used += g_sockets[i].used;
    }
    line[0] = '\0';
    if (failed) {
        static uint64_t last_full_ms;
        uint64_t now_ms = timer_monotonic_ns() / 1000000ull;
        if (last_full_ms == 0u || now_ms - last_full_ms >= 10000u) {
            last_full_ms = now_ms;
            (void)snprintf(line, cap,
                           "[inet] no free socket for pid %d at %llu ms (%u/%u in use)\n",
                           process_get_current_pid(), (unsigned long long)now_ms,
                           used, (unsigned)SOCKET_TABLE_SIZE);
        }
    } else if (used > g_socket_high_water) {
        g_socket_high_water = used;
        if ((used % 64u) == 0u) {
            (void)snprintf(line, cap,
                           "[inet] %u/%u sockets in use at %llu ms (new high)\n",
                           used, (unsigned)SOCKET_TABLE_SIZE,
                           (unsigned long long)(timer_monotonic_ns() / 1000000ull));
        }
    }
}

/* Ascending walk of a process's AF_INET sockets; -1 to start, -1 when done.
 * Third of the three descriptor tables /proc/<pid>/fd has to merge (files,
 * AF_UNIX, AF_INET), each living in its own numeric fd range. */
int32_t syscall_socket_next_open_fd(int32_t pid, int32_t after)
{
    socket_ensure_initialized();
    /* Slot order is descriptor order (the low range lies below the high one),
     * so walk the slots and skip those numbered at or below `after`. */
    int32_t found = -1;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_socket_lock);
    for (int32_t i = 0; i < SOCKET_TABLE_SIZE; ++i) {
        if (socket_slot_fd(i) <= after) continue;
        if (g_sockets[i].used && socket_holder_test(&g_sockets[i], pid)) {
            found = socket_slot_fd(i);
            break;
        }
    }
    spinlock_unlock(&g_socket_lock);
    irq_restore(irq_flags);
    return found;
}

/* The socket behind `fd` if the calling process holds it, else NULL. */
static kernel_socket_t *socket_held_locked(int32_t fd)
{
    int32_t index = socket_index(fd);
    int32_t pid = process_get_current_pid();
    if (index < 0 || pid < 0 || g_sockets[index].used == 0u ||
        !socket_holder_test(&g_sockets[index], pid))
        return NULL;
    return &g_sockets[index];
}

/* Binds `socket` to an ephemeral UDP port if it does not already have
 * one (Linux implicitly does this on the first send()/sendto() from an
 * unbound datagram socket). Caller must hold g_socket_lock. */
static int32_t socket_udp_auto_bind_locked(kernel_socket_t *socket)
{
    if (socket->bound_port != 0u) {
        return 0;
    }
    uint32_t start = (uint32_t)(timer_ticks() % 16384u);
    for (uint32_t attempt = 0; attempt < 4096u; ++attempt) {
        uint16_t candidate = (uint16_t)(49152u + ((start + attempt) % 16384u));
        if (udp_user_bind(socket_udp_key(socket), candidate) == 0) {
            socket->bound_port = candidate;
            return 0;
        }
    }
    return -1;
}

/* A free TCP port for bind() to port 0, or for listen() on a socket that was
 * never bound. Caller holds g_socket_lock (the same socket -> TCP lock order
 * bind() uses). From below the range tcp_connect() takes the ports of unbound
 * sockets from, which does not know of a port that is only bound so far. */
static uint16_t socket_pick_tcp_port_locked(void)
{
    uint32_t start = (uint32_t)(timer_ticks() % 16384u);
    for (uint32_t attempt = 0; attempt < 16384u; ++attempt) {
        uint16_t candidate = (uint16_t)(32768u + ((start + attempt) % 16384u));
        if (tcp_local_port_in_use(candidate)) continue;
        int taken = 0;
        for (int32_t i = 0; i < SOCKET_TABLE_SIZE; ++i) {
            if (g_sockets[i].used != 0u &&
                g_sockets[i].type == SOCKET_TYPE_STREAM &&
                g_sockets[i].bound_port == candidate) {
                taken = 1;
                break;
            }
        }
        if (!taken) return candidate;
    }
    return 0u;
}

int32_t syscall_socket_create(int32_t type)
{
    if (type != SOCKET_TYPE_STREAM && type != SOCKET_TYPE_DGRAM) {
        return (int32_t)OS_STATUS_NOT_SUPPORTED;
    }
    int32_t pid = process_get_current_pid();
    if (pid < 0) return (int32_t)OS_STATUS_ACCESS_DENIED;

    socket_ensure_initialized();
    char report[128];
    spinlock_lock(&g_socket_lock);
    int32_t index = socket_find_free_slot_locked();
    if (index >= 0) {
        memset(&g_sockets[index], 0, sizeof(g_sockets[index]));
        g_sockets[index].used = 1u;
        g_sockets[index].type = (uint8_t)type;
        socket_holder_set(&g_sockets[index], pid);
        g_sockets[index].connection_id = -1;
    }
    socket_report_usage_locked(report, sizeof(report), index < 0);
    spinlock_unlock(&g_socket_lock);
    if (report[0] != '\0') serial_write_string(report);
    return index >= 0 ? socket_slot_fd(index) : (int32_t)OS_STATUS_LIMIT_REACHED;
}

int32_t syscall_socket_connect(int32_t fd, uint32_t ip, uint16_t port)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL || ip == 0u) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (socket->type == SOCKET_TYPE_DGRAM) {
        /* UDP "connect" just records a default peer for plain send()/
         * recv(); there is no handshake and it never fails for being
         * unreachable (matches Linux). Port 0 is accepted, as Linux does:
         * glibc's getaddrinfo() orders its answers (RFC 3484) by connecting
         * a UDP socket to each address -- with the port the caller asked
         * for, 0 when it gave no service -- and reading the source address
         * back with getsockname(). Only sending to port 0 fails. */
        if (socket_udp_auto_bind_locked(socket) < 0) {
            spinlock_unlock(&g_socket_lock);
            return (int32_t)OS_STATUS_LIMIT_REACHED;
        }
        socket->udp_peer_ip = ip;
        socket->udp_peer_port = port;
        socket->udp_connected = 1u;
        spinlock_unlock(&g_socket_lock);
        return 0;
    }
    if (port == 0u || socket->connection_id >= 0) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    uint16_t local_port = socket->bound_port;
    spinlock_unlock(&g_socket_lock);

    /* An unbound TCP socket passes 0 to tcp_connect().  It selects and
     * reserves a port under the TCP table lock, avoiding the TOCTOU race
     * where browser connection bursts all chose the same port. */
    int32_t connection_id = tcp_connect(ip, port, local_port);
    network_stack_deliver_loopback();
    if (connection_id < 0) {
        spinlock_lock(&g_socket_lock);
        socket = socket_held_locked(fd);
        if (socket != NULL) socket->last_error = 24;
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }

    tcp_connection_info_t tcp_info;
    if (tcp_get_connection_info(connection_id, &tcp_info) < 0) {
        (void)tcp_close(connection_id);
        return (int32_t)OS_STATUS_IO_ERROR;
    }

    spinlock_lock(&g_socket_lock);
    socket = socket_held_locked(fd);
    if (socket == NULL || socket->connection_id >= 0) {
        spinlock_unlock(&g_socket_lock);
        (void)tcp_close(connection_id);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    socket->connection_id = connection_id;
    socket->bound_port = tcp_info.local_port;
    spinlock_unlock(&g_socket_lock);
    return 0;
}

/* connect(2) with AF_UNSPEC: a UDP socket forgets its default peer and takes
 * datagrams from anyone again (glibc's getaddrinfo() does this between the
 * addresses it probes; see syscall_socket_connect()). Not modelled for TCP,
 * where Linux would abort the connection. */
int32_t syscall_socket_disconnect(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL || socket->type != SOCKET_TYPE_DGRAM) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_NOT_SUPPORTED;
    }
    socket->udp_peer_ip = 0u;
    socket->udp_peer_port = 0u;
    socket->udp_connected = 0u;
    spinlock_unlock(&g_socket_lock);
    return 0;
}

int32_t syscall_socket_bind(int32_t fd, uint16_t port)
{
    return syscall_socket_bind_addr(fd, 0u, port);
}

int32_t syscall_socket_bind_addr(int32_t fd, uint32_t ip, uint16_t port)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL || socket->connection_id >= 0 || socket->bound_port != 0u) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    /* Port 0: "any free port", as on Linux. It used to be EINVAL, and
     * programs that bind before connecting -- PuTTY binds every outgoing
     * connection to 0.0.0.0:0 -- could not connect at all. The port is
     * chosen here and not by a later listen() or connect(), because
     * getsockname() may ask for it in between: wineserver does, and remembers
     * the answer. Steam asks Windows for a free port this way and was told 0,
     * so its interface tried to reach the client at ws://127.0.0.1:0/. */
    if (port == 0u) {
        int32_t rc = 0;
        if (socket->type == SOCKET_TYPE_DGRAM) {
            if (socket_udp_auto_bind_locked(socket) < 0) {
                rc = (int32_t)OS_STATUS_LIMIT_REACHED;
            }
        } else {
            socket->bound_port = socket_pick_tcp_port_locked();
            if (socket->bound_port == 0u) {
                rc = (int32_t)OS_STATUS_LIMIT_REACHED;
            }
        }
        if (rc == 0) {
            socket->bound_ip = ip;
        }
        spinlock_unlock(&g_socket_lock);
        return rc;
    }
    if (socket->type == SOCKET_TYPE_DGRAM) {
        if (udp_user_bind(socket_udp_key(socket), port) < 0) {
            spinlock_unlock(&g_socket_lock);
            return (int32_t)OS_STATUS_ACCESS_DENIED;
        }
        socket->bound_ip = ip;
        socket->bound_port = port;
        spinlock_unlock(&g_socket_lock);
        return 0;
    }
    if (tcp_local_port_in_use(port)) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    for (int32_t index = 0; index < SOCKET_TABLE_SIZE; ++index) {
        kernel_socket_t *other = &g_sockets[index];
        if (other == socket || other->used == 0u ||
            other->bound_port != port) {
            continue;
        }
        if (socket->reuse_address == 0u || other->reuse_address == 0u) {
            spinlock_unlock(&g_socket_lock);
            return (int32_t)OS_STATUS_ACCESS_DENIED;
        }
    }
    socket->bound_ip = ip;
    socket->bound_port = port;
    spinlock_unlock(&g_socket_lock);
    return 0;
}

int32_t syscall_socket_listen(int32_t fd)
{
    return syscall_socket_listen_with_backlog(fd, 16);
}

int32_t syscall_socket_listen_with_backlog(int32_t fd, int32_t backlog)
{
    if (backlog <= 0) backlog = 1;
    if (backlog > (int32_t)TCP_MAX_CONNECTIONS) {
        backlog = (int32_t)TCP_MAX_CONNECTIONS;
    }
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL || socket->type != SOCKET_TYPE_STREAM ||
        socket->connection_id >= 0) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    /* Never bound: listen() picks the port, as Linux does. */
    if (socket->bound_port == 0u) {
        uint16_t picked = socket_pick_tcp_port_locked();
        if (picked == 0u) {
            spinlock_unlock(&g_socket_lock);
            return (int32_t)OS_STATUS_LIMIT_REACHED;
        }
        socket->bound_port = picked;
    }
    uint16_t port = socket->bound_port;
    spinlock_unlock(&g_socket_lock);

    int32_t connection_id = tcp_listen(port);
    if (connection_id < 0) return (int32_t)OS_STATUS_IO_ERROR;
    if (tcp_set_listen_backlog(connection_id, (uint16_t)backlog) < 0) {
        (void)tcp_close(connection_id);
        return (int32_t)OS_STATUS_IO_ERROR;
    }

    spinlock_lock(&g_socket_lock);
    socket = socket_held_locked(fd);
    if (socket == NULL || socket->connection_id >= 0) {
        spinlock_unlock(&g_socket_lock);
        (void)tcp_close(connection_id);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    socket->connection_id = connection_id;
    socket->backlog = (uint16_t)backlog;
    spinlock_unlock(&g_socket_lock);
    return 0;
}

int32_t syscall_socket_accept(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *listener = socket_held_locked(fd);
    if (listener == NULL || listener->connection_id < 0) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t listener_id = listener->connection_id;
    /* The accepted socket belongs to whoever called accept(), which with a
     * shared listener need not be the process that created it. */
    int32_t caller_pid = process_get_current_pid();
    spinlock_unlock(&g_socket_lock);

    int32_t connection_id = tcp_accept(listener_id);
    if (connection_id < 0) return -11;

    spinlock_lock(&g_socket_lock);
    int32_t index = socket_find_free_slot_locked();
    if (index >= 0) {
        memset(&g_sockets[index], 0, sizeof(g_sockets[index]));
        g_sockets[index].used = 1u;
        g_sockets[index].type = SOCKET_TYPE_STREAM;
        socket_holder_set(&g_sockets[index], caller_pid);
        g_sockets[index].connection_id = connection_id;
        tcp_connection_info_t info;
        if (tcp_get_connection_info(connection_id, &info) == 0) {
            g_sockets[index].bound_port = info.local_port;
        }
        spinlock_unlock(&g_socket_lock);
        return socket_slot_fd(index);
    }
    spinlock_unlock(&g_socket_lock);
    (void)tcp_close(connection_id);
    return (int32_t)OS_STATUS_LIMIT_REACHED;
}

static int32_t socket_connection_id(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    int32_t connection_id = socket != NULL ? socket->connection_id : -1;
    spinlock_unlock(&g_socket_lock);
    return connection_id;
}

int32_t syscall_socket_send(int32_t fd, const void *data, uint16_t length)
{
    return syscall_socket_sendto(fd, data, length, 0u, 0u);
}

int32_t syscall_socket_recv(int32_t fd, void *data, uint16_t length)
{
    return syscall_socket_recvfrom(fd, data, length, NULL, NULL);
}

/* What a failed tcp_send/tcp_recv means, as a negative errno, or 0 for "no
 * better answer than EIO". A connection that died reports why (ECONNRESET,
 * ECONNREFUSED, ETIMEDOUT), and one still in its handshake is not ready yet
 * (EAGAIN). Both used to read back as EIO; Chromium maps an unknown errno
 * to ERR_FAILED, so a reset or timed-out connection failed the page instead
 * of being reported -- and retried -- as what it was. */
static int32_t socket_tcp_failure(int32_t connection_id)
{
    int32_t error = tcp_connection_error(connection_id);
    if (error > 0) {
        return -error;
    }
    tcp_connection_info_t info;
    if (tcp_get_connection_info(connection_id, &info) == 0 &&
        (info.state == TCP_STATE_SYN_SENT ||
         info.state == TCP_STATE_SYN_RECEIVED)) {
        return (int32_t)OS_STATUS_WOULD_BLOCK;
    }
    return 0;
}

/* sendto(2)/UDP: if dst_ip/dst_port are both 0, falls back to the
 * connect(2)-recorded default peer (matches plain send()).
 * `kernel_buffer`: `data` is a kernel copy the caller already took from user
 * memory (the Linux layer's sendmsg staging buffer), so the datagram must not
 * go through udp_syscall_send()'s user-range check -- it refused every such
 * buffer and UDP sendmsg()/sendmmsg() failed with EIO. */
static int32_t socket_sendto_common(int32_t fd, const void *data,
                                    uint16_t length, uint32_t dst_ip,
                                    uint16_t dst_port, bool kernel_buffer)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (socket->type == SOCKET_TYPE_DGRAM) {
        uint32_t effective_ip = dst_ip;
        uint16_t effective_port = dst_port;
        if (effective_ip == 0u || effective_port == 0u) {
            if (!socket->udp_connected) {
                spinlock_unlock(&g_socket_lock);
                return (int32_t)OS_STATUS_INVALID_ARG;
            }
            effective_ip = socket->udp_peer_ip;
            effective_port = socket->udp_peer_port;
        }
        if (effective_port == 0u) {
            /* connected to port 0 (see syscall_socket_connect()) */
            spinlock_unlock(&g_socket_lock);
            return (int32_t)OS_STATUS_INVALID_ARG;
        }
        if (socket_udp_auto_bind_locked(socket) < 0) {
            spinlock_unlock(&g_socket_lock);
            return (int32_t)OS_STATUS_LIMIT_REACHED;
        }
        uint16_t local_port = socket->bound_port;
        spinlock_unlock(&g_socket_lock);
        bool sent = kernel_buffer
            ? udp_send(effective_ip, local_port, effective_port, data, length)
            : udp_syscall_send(effective_ip, local_port, effective_port,
                               data, length);
        network_stack_deliver_loopback();
        return sent ? (int32_t)length : (int32_t)OS_STATUS_IO_ERROR;
    }
    if (socket->shutdown_write != 0u) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_ACCESS_DENIED;
    }
    spinlock_unlock(&g_socket_lock);
    int32_t connection_id = socket_connection_id(fd);
    if (connection_id < 0) return (int32_t)OS_STATUS_INVALID_ARG;
    int32_t result = tcp_send(connection_id, data, length);
    network_stack_deliver_loopback();
    if (result < 0) {
        int32_t failure = socket_tcp_failure(connection_id);
        if (failure != 0) {
            return failure;
        }
        /* Connection torn down (RST/FIN) -> EPIPE so the caller (and the
         * SIGPIPE path in the Linux layer) behaves like a POSIX write to a
         * broken stream; a transient failure is still EIO. */
        uint32_t pr = tcp_poll(connection_id, SOCKET_POLL_OUT);
        if ((pr & (SOCKET_POLL_HUP | SOCKET_POLL_ERR)) != 0u) {
            return (int32_t)OS_STATUS_BROKEN_PIPE;
        }
        return (int32_t)OS_STATUS_IO_ERROR;
    }
    return result;
}

int32_t syscall_socket_sendto(int32_t fd, const void *data, uint16_t length,
                              uint32_t dst_ip, uint16_t dst_port)
{
    return socket_sendto_common(fd, data, length, dst_ip, dst_port, false);
}

int32_t syscall_socket_sendto_kernel(int32_t fd, const void *data,
                                     uint16_t length, uint32_t dst_ip,
                                     uint16_t dst_port)
{
    return socket_sendto_common(fd, data, length, dst_ip, dst_port, true);
}

/* recvfrom(2)/UDP: reports the datagram's real source via *src_ip_out /
 * *src_port_out (either may be NULL, matching plain recv()). For a
 * SOCKET_TYPE_STREAM socket these instead report the connected peer. */
int32_t syscall_socket_recvfrom(int32_t fd, void *data, uint16_t length,
                                uint32_t *src_ip_out, uint16_t *src_port_out)
{
    return syscall_socket_recvfrom_flags(fd, data, length,
                                         src_ip_out, src_port_out, 0u);
}

int32_t syscall_socket_recvfrom_flags(int32_t fd, void *data, uint16_t length,
                                      uint32_t *src_ip_out,
                                      uint16_t *src_port_out,
                                      uint32_t flags)
{
    int peek = (flags & SYSCALL_SOCKET_RECV_PEEK) != 0u;
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (socket->type == SOCKET_TYPE_DGRAM) {
        int32_t udp_key = socket_udp_key(socket);
        uint16_t port = socket->bound_port;
        spinlock_unlock(&g_socket_lock);
        if (port == 0u) {
            /* Nothing bound yet => nothing can have arrived. */
            return syscall_socket_is_nonblocking(fd) ?
                (int32_t)OS_STATUS_WOULD_BLOCK : 0;
        }
        uint8_t staging[UDP_USER_HEADER_BYTES + 1472u];
        uint32_t want = (uint32_t)length + UDP_USER_HEADER_BYTES;
        if (want > sizeof(staging)) want = sizeof(staging);
        int32_t got = udp_user_recv_ex(udp_key, port, staging, want, peek);
        if (got < (int32_t)UDP_USER_HEADER_BYTES) {
            if (got < 0) return (int32_t)OS_STATUS_IO_ERROR;
            /* An empty queue on a non-blocking socket is EAGAIN, as on the
             * TCP path below. 0 means "a zero-length datagram arrived", so a
             * resolver polling its socket read every empty check as a reply
             * -- Chromium's DNS client discarded them as malformed and
             * re-sent the query. */
            return syscall_socket_is_nonblocking(fd) ?
                (int32_t)OS_STATUS_WOULD_BLOCK : 0;
        }
        uint32_t src_ip = (uint32_t)staging[0] | ((uint32_t)staging[1] << 8) |
            ((uint32_t)staging[2] << 16) | ((uint32_t)staging[3] << 24);
        uint16_t src_port = (uint16_t)(staging[4] | (uint16_t)(staging[5] << 8));
        uint16_t payload_len = (uint16_t)(staging[6] | (uint16_t)(staging[7] << 8));
        if (payload_len > length) payload_len = length;
        if (payload_len != 0u && data != NULL) {
            memcpy(data, staging + UDP_USER_HEADER_BYTES, payload_len);
        }
        if (src_ip_out != NULL) *src_ip_out = src_ip;
        if (src_port_out != NULL) *src_port_out = src_port;
        return (int32_t)payload_len;
    }
    if (socket->shutdown_read != 0u) {
        spinlock_unlock(&g_socket_lock);
        return 0;
    }
    int32_t connection_id = socket->connection_id;
    spinlock_unlock(&g_socket_lock);
    if (connection_id < 0) return (int32_t)OS_STATUS_INVALID_ARG;
    if (src_ip_out != NULL || src_port_out != NULL) {
        tcp_connection_info_t info;
        if (tcp_get_connection_info(connection_id, &info) == 0) {
            if (src_ip_out != NULL) *src_ip_out = info.remote_ip;
            if (src_port_out != NULL) *src_port_out = info.remote_port;
        }
    }
    int32_t result = peek ? tcp_peek(connection_id, data, length)
                          : tcp_recv(connection_id, data, length);
    network_stack_deliver_loopback();   /* a window update */
    if (result < 0) {
        int32_t failure = socket_tcp_failure(connection_id);
        return failure != 0 ? failure : (int32_t)OS_STATUS_IO_ERROR;
    }
    if (result == 0 && length != 0u && syscall_socket_is_nonblocking(fd)) {
        /* Non-blocking read with an empty receive buffer. Distinguish a
         * genuine EOF (peer sent FIN -> return 0) from "no data has arrived
         * yet" (-> EAGAIN, so the reader keeps polling instead of treating
         * the socket as closed). tcp_poll reports POLLIN once a FIN is
         * pending even with an empty buffer, and POLLHUP for a fully-closed
         * connection. Blocking sockets keep the legacy "return 0" behaviour
         * (this kernel cannot actually block a syscall anyway). */
        uint32_t pr = tcp_poll(connection_id, SOCKET_POLL_IN);
        if ((pr & (SOCKET_POLL_IN | SOCKET_POLL_HUP | SOCKET_POLL_ERR)) == 0u) {
            return (int32_t)OS_STATUS_WOULD_BLOCK;
        }
    }
    return result;
}

int32_t syscall_socket_close(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    /* Drop the caller's hold; the connection itself only goes with the last
     * holder, as on Linux, where a forked child or an SCM_RIGHTS receiver
     * keeps it open after the creator closes its descriptor. */
    socket_holder_clear(socket, process_get_current_pid());
    socket_remains_t remains = { -1, 0, 0u };
    int dead = !socket_alive(socket);
    if (dead) socket_retire_locked(socket, &remains);
    spinlock_unlock(&g_socket_lock);
    if (dead) socket_remains_release(&remains);
    return 0;
}

/* fork(): the child holds every socket its parent held. Called from
 * process_fork() beside unix_socket_fork_inherit(), before the child runs. */
void syscall_socket_fork_inherit(int32_t parent_pid, int32_t child_pid)
{
    if (parent_pid < 0 || child_pid < 0 ||
        child_pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        return;
    }
    socket_ensure_initialized();
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_socket_lock);
    for (int32_t i = 0; i < SOCKET_TABLE_SIZE; ++i) {
        if (g_sockets[i].used != 0u &&
            socket_holder_test(&g_sockets[i], parent_pid)) {
            socket_holder_set(&g_sockets[i], child_pid);
        }
    }
    spinlock_unlock(&g_socket_lock);
    irq_restore(irq_flags);
}

int32_t syscall_socket_pass_capture(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    int32_t rc = (int32_t)OS_STATUS_INVALID_ARG;
    if (socket != NULL && socket->inflight < 0xFFFFu) {
        ++socket->inflight;
        rc = 0;
    }
    spinlock_unlock(&g_socket_lock);
    return rc;
}

int32_t syscall_socket_pass_adopt(int32_t fd)
{
    int32_t index = socket_index(fd);
    int32_t pid = process_get_current_pid();
    if (index < 0 || pid < 0) return (int32_t)OS_STATUS_INVALID_ARG;
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = &g_sockets[index];
    int32_t rc = (int32_t)OS_STATUS_INVALID_ARG;
    if (socket->used != 0u && socket->inflight != 0u) {
        --socket->inflight;
        socket_holder_set(socket, pid);
        rc = fd;
    }
    spinlock_unlock(&g_socket_lock);
    return rc;
}

void syscall_socket_pass_release(int32_t fd)
{
    int32_t index = socket_index(fd);
    if (index < 0) return;
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = &g_sockets[index];
    socket_remains_t remains = { -1, 0, 0u };
    int dead = 0;
    if (socket->used != 0u && socket->inflight != 0u) {
        --socket->inflight;
        dead = !socket_alive(socket);
        if (dead) socket_retire_locked(socket, &remains);
    }
    spinlock_unlock(&g_socket_lock);
    if (dead) socket_remains_release(&remains);
}

int32_t syscall_socket_get_type(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    int32_t type = socket != NULL ? (int32_t)socket->type : -1;
    spinlock_unlock(&g_socket_lock);
    return type;
}

int32_t syscall_socket_get_info(int32_t fd, syscall_socket_info_t *info_out)
{
    if (info_out == NULL) return (int32_t)OS_STATUS_INVALID_ARG;
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t connection_id = socket->connection_id;
    memset(info_out, 0, sizeof(*info_out));
    const uint32_t bound_ip = socket->bound_ip;
    info_out->local_ip = bound_ip;
    info_out->local_port = socket->bound_port;
    info_out->error = socket->last_error;
    const int udp_connected = socket->type == SOCKET_TYPE_DGRAM &&
                              socket->udp_connected != 0u;
    if (udp_connected) {
        info_out->remote_ip = socket->udp_peer_ip;
        info_out->remote_port = socket->udp_peer_port;
    }
    spinlock_unlock(&g_socket_lock);

    /* A connected UDP socket has the source address the route to its peer
     * would use: the one interface's, or loopback for a loopback peer. */
    if (udp_connected && bound_ip == 0u) {
        info_out->local_ip = ipv4_source_for(info_out->remote_ip);
    }

    if (connection_id >= 0) {
        tcp_connection_info_t tcp_info;
        if (tcp_get_connection_info(connection_id, &tcp_info) == 0) {
            /* 0 while listening: on the address it was bound to. */
            info_out->local_ip = tcp_info.local_ip != 0u ? tcp_info.local_ip
                                                         : bound_ip;
            info_out->remote_ip = tcp_info.remote_ip;
            info_out->local_port = tcp_info.local_port;
            info_out->remote_port = tcp_info.remote_port;
            info_out->state = (uint32_t)tcp_info.state;
        }
    }
    return 0;
}

int32_t syscall_socket_set_option(int32_t fd, int32_t level,
                                  int32_t option, int32_t value)
{
    if (level != SOCKET_SOL_SOCKET || option != SOCKET_SO_REUSEADDR) {
        return (int32_t)OS_STATUS_NOT_SUPPORTED;
    }
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL || socket->bound_port != 0u ||
        socket->connection_id >= 0) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    socket->reuse_address = value != 0 ? 1u : 0u;
    spinlock_unlock(&g_socket_lock);
    return 0;
}

int32_t syscall_socket_get_option(int32_t fd, int32_t level,
                                  int32_t option, int32_t *value_out)
{
    if (value_out == NULL || level != SOCKET_SOL_SOCKET) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (option == SOCKET_SO_REUSEADDR) {
        *value_out = socket->reuse_address != 0u ? 1 : 0;
        spinlock_unlock(&g_socket_lock);
        return 0;
    } else if (option == SOCKET_SO_ERROR) {
        int32_t error = socket->last_error;
        int32_t connection_id = socket->connection_id;
        socket->last_error = 0;
        spinlock_unlock(&g_socket_lock);

        if (error == 0 && connection_id >= 0) {
            error = tcp_connection_error(connection_id);
        }
        if (error == 0 && connection_id >= 0) {
            tcp_connection_info_t info;
            if (tcp_get_connection_info(connection_id, &info) < 0 ||
                info.state == TCP_STATE_CLOSED) {
                error = SOCKET_ERR_ETIMEDOUT;
            }
        }
        *value_out = error;
        return 0;
    } else {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_NOT_SUPPORTED;
    }
}

int32_t syscall_socket_shutdown(int32_t fd, int32_t how)
{
    if (how < 0 || how > 2) return (int32_t)OS_STATUS_INVALID_ARG;
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL || socket->connection_id < 0) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t connection_id = socket->connection_id;
    if (how == 0 || how == 2) socket->shutdown_read = 1u;
    int close_write = 0;
    if ((how == 1 || how == 2) && socket->shutdown_write == 0u) {
        socket->shutdown_write = 1u;
        close_write = 1;
    }
    spinlock_unlock(&g_socket_lock);
    if (close_write) {
        int32_t rc = tcp_shutdown_write(connection_id);
        network_stack_deliver_loopback();
        if (rc < 0) return (int32_t)OS_STATUS_IO_ERROR;
    }
    return 0;
}

int64_t syscall_socket_available(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (socket->type == SOCKET_TYPE_DGRAM) {
        int32_t udp_key = socket_udp_key(socket);
        uint16_t port = socket->bound_port;
        spinlock_unlock(&g_socket_lock);
        if (port == 0u) return 0;
        int32_t count = udp_user_available(udp_key, port);
        /* Datagram count, not byte count, but callers (FIONREAD/select)
         * only use this as a "is there something to read" signal. */
        return count > 0 ? (int64_t)count : 0;
    }
    spinlock_unlock(&g_socket_lock);
    int32_t connection_id = socket_connection_id(fd);
    if (connection_id < 0) return (int64_t)OS_STATUS_INVALID_ARG;
    tcp_connection_info_t info;
    if (tcp_get_connection_info(connection_id, &info) < 0) {
        return (int64_t)OS_STATUS_IO_ERROR;
    }
    return (int64_t)info.receive_available;
}

/* An arrival counter for edge-triggered epoll (Syscall_Epoll.c
 * epoll_fd_ready_seq()): it moves with every segment of a TCP connection,
 * every handshake a listener completes, and every datagram queued on a UDP
 * socket, so an arrival that leaves the readiness level unchanged is still
 * an edge. 0 for a socket with nothing underneath yet. */
uint32_t syscall_socket_event_seq(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return 0u;
    }
    if (socket->type == SOCKET_TYPE_DGRAM) {
        int32_t udp_key = socket_udp_key(socket);
        uint16_t port = socket->bound_port;
        spinlock_unlock(&g_socket_lock);
        return port != 0u ? udp_user_rx_seq(udp_key, port) : 0u;
    }
    int32_t connection_id = socket->connection_id;
    spinlock_unlock(&g_socket_lock);
    return connection_id >= 0 ? tcp_event_seq(connection_id) : 0u;
}

uint32_t syscall_socket_poll(int32_t fd, uint32_t events)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return SOCKET_POLL_ERR;
    }
    if (socket->type == SOCKET_TYPE_DGRAM) {
        int32_t udp_key = socket_udp_key(socket);
        uint16_t port = socket->bound_port;
        spinlock_unlock(&g_socket_lock);
        uint32_t ready = SOCKET_POLL_OUT; /* UDP send is never backpressured here. */
        if (port != 0u && udp_user_available(udp_key, port) > 0) {
            ready |= SOCKET_POLL_IN;
        }
        return ready & events;
    }
    spinlock_unlock(&g_socket_lock);
    int32_t connection_id = socket_connection_id(fd);
    if (connection_id < 0) return SOCKET_POLL_ERR;
    return tcp_poll(connection_id, events);
}

int32_t syscall_socket_fd_in_range(int32_t fd)
{
    return socket_index(fd) >= 0 ? 1 : 0;
}

int32_t syscall_socket_set_nonblocking(int32_t fd, int32_t enabled)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    socket->nonblocking = enabled ? 1u : 0u;
    spinlock_unlock(&g_socket_lock);
    return 0;
}

int32_t syscall_socket_get_status_flags(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t flags = socket->nonblocking ? 0x0800 : 0; /* O_NONBLOCK */
    spinlock_unlock(&g_socket_lock);
    return flags;
}

int32_t syscall_socket_is_nonblocking(int32_t fd)
{
    int32_t flags = syscall_socket_get_status_flags(fd);
    return flags < 0 ? 0 : ((flags & 0x0800) != 0 ? 1 : 0);
}

void syscall_socket_close_all_for_pid(int32_t pid)
{
    if (pid < 0) return;
    socket_ensure_initialized();
    /* Drop the exiting process's hold on everything; a socket another
     * process still holds stays as it is. One socket released per pass, with
     * the lock dropped around its teardown. */
    int32_t next = 0;
    for (;;) {
        socket_remains_t remains = { -1, 0, 0u };
        int dead = 0;
        spinlock_lock(&g_socket_lock);
        for (; next < SOCKET_TABLE_SIZE; ++next) {
            kernel_socket_t *socket = &g_sockets[next];
            if (socket->used == 0u || !socket_holder_test(socket, pid)) {
                continue;
            }
            socket_holder_clear(socket, pid);
            if (!socket_alive(socket)) {
                socket_retire_locked(socket, &remains);
                dead = 1;
                ++next;
                break;
            }
        }
        spinlock_unlock(&g_socket_lock);
        if (!dead) break;
        socket_remains_release(&remains);
    }
    /* The bindings the native UDP syscalls make in the exiting pid's name
     * (sockets' bindings are filed under a socket key, never a pid). */
    udp_user_release_all(pid);
}
