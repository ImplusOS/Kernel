#pragma once
#include <stdint.h>

/* Global numbering of AF_UNIX endpoints.
 *
 * These used to sit at 192..255, squeezed under the X server's 256-client
 * limit and inside the file table's range, because Linux programs saw these
 * numbers directly. They no longer do: a Linux-ABI process has a descriptor
 * table of its own (Compat/Linux/Linux_FdTable.c) and never sees a global
 * number. Native programs do, and the POSIX layer and FD_SETSIZE index by
 * raw fd, so their endpoints have to stay below 1024. Hence two ranges:
 *
 *   slots 0..UNIX_SOCK_LOW_MAX-1    UNIX_SOCK_FD_BASE + slot       (768..1023)
 *   slots UNIX_SOCK_LOW_MAX..MAX-1  UNIX_SOCK_HIGH_FD_BASE + slot - LOW_MAX
 *
 * Layout below 1024: file table 0..511, inet sockets 512..767, AF_UNIX
 * 768..1023. The high range sits above the other synthetic ranges (epoll
 * 0x4000, eventfd 0x5000, DRM 0x6000, evdev 0x7000). Native processes get
 * low slots only; Linux-ABI processes take high slots first and fall back to
 * low ones.
 *
 * Why 1024: the 256 of the low range alone were exhausted by Chromium. Every
 * renderer has direct Mojo links to the browser and to each service process
 * (network, storage, audio) plus a crash-handler channel -- about 15
 * endpoints between its own and its peers' ends -- on top of the browser's
 * ~60, so a dozen tabs filled the table and the next socketpair() failed
 * with ENFILE, which Mojo treats as fatal (TODO_Chromium_LinuxABI.md). */
#define UNIX_SOCK_FD_BASE 768
#define UNIX_SOCK_LOW_MAX 256
#define UNIX_SOCK_HIGH_FD_BASE 0x8000
#define UNIX_SOCK_MAX 1024
/* Receive ring per endpoint, allocated from the kernel heap when the
 * endpoint is created (UNIX_SOCK_MAX of them inline would be 32 MiB of .bss). */
#define UNIX_SOCK_BUF_SIZE (32u * 1024u)
#define UNIX_SOCK_PATH_MAX 108
#define SCM_RIGHTS 1

/* O_NONBLOCK for an AF_UNIX endpoint. Sockets start blocking, so a recv with
 * an empty ring has to park the caller instead of reporting EAGAIN. */
int unix_socket_set_nonblock(int32_t fd, int on);
int unix_socket_is_nonblock(int32_t fd);
/* Nonzero when `fd` (a global descriptor) is a live AF_UNIX endpoint. */
int unix_socket_exists(int32_t fd);
/* SO_PASSCRED / SO_PEERCRED for an AF_UNIX endpoint. See UnixSocket.c. */
int unix_socket_set_passcred(int32_t fd, int on);
int unix_socket_peer_pid(int32_t fd, int32_t *pid_out);
/* Bring-up trace hook, bounded by the same cap as the other [usock] lines. */
#define AF_UNIX 1
#define SOCK_STREAM_UNIX 1

void unix_socket_init(void);
int64_t unix_socket_create(int32_t type);
int64_t unix_socket_bind(int32_t fd, const char *path);
int64_t unix_socket_listen(int32_t fd, int32_t backlog);
int64_t unix_socket_accept(int32_t fd);
int64_t unix_socket_connect(int32_t fd, const char *path);
/* Nonzero when a socket is bound to the filesystem name `path` -- what a
 * stat() of that name has to report as S_IFSOCK. */
int unix_socket_path_bound(const char *path);
int64_t unix_socket_send(int32_t fd, const void *buf, uint64_t len);
int64_t unix_socket_recv(int32_t fd, void *buf, uint64_t len);
int64_t unix_socket_sendmsg(int32_t fd, uint64_t msg_ptr);
int64_t unix_socket_recvmsg(int32_t fd, uint64_t msg_ptr);
int64_t unix_socket_close(int32_t fd);

/* AF_NETLINK, built on this table: a datagram endpoint connected to itself,
 * so blocking receives, poll/epoll, fork and close need nothing of their own.
 * Whatever is sent on it goes to `handler` (the Linux layer's NETLINK_ROUTE),
 * which queues its answer with unix_socket_netlink_deliver(); recvmsg()
 * reports the kernel (sockaddr_nl, pid 0) as the sender. */
int64_t unix_socket_create_netlink(uint32_t portid,
                                   int64_t (*handler)(int32_t fd, uint32_t portid,
                                                      const uint8_t *data,
                                                      uint64_t len));
int64_t unix_socket_netlink_deliver(int32_t fd, const void *data, uint64_t len);
int unix_socket_is_netlink(int32_t fd);
int unix_socket_netlink_get(int32_t fd, uint32_t *portid, uint32_t *groups);
int unix_socket_netlink_bind(int32_t fd, uint32_t portid, uint32_t groups);
void unix_socket_close_all_for_pid(int32_t pid);
/* Hand every endpoint the parent holds to a newly forked child, so the two
 * hold independent references to the same socket. */
void unix_socket_fork_inherit(int32_t parent_pid, int32_t child_pid);
/* socketpair(AF_UNIX, ...) - creates two already-connected endpoints
 * without bind()/listen()/connect()/accept(). Writes the two new fds to
 * out_fds[0]/out_fds[1] and returns 0, or a negative error. */
int64_t unix_socket_pair(int32_t out_fds[2]);
/* socketpair() with a socket type: SOCK_SEQPACKET/SOCK_DGRAM keep message
 * boundaries, SOCK_STREAM does not. */
int64_t unix_socket_pair_typed(int32_t type, int32_t out_fds[2]);

/* How SCM_RIGHTS maps descriptors for the calling process. A Linux-ABI
 * process names objects by its own numbers (Compat/Linux/Linux_FdTable.c):
 * `resolve` turns one of those into a kernel-global descriptor on send, and
 * `install` gives a received global one a number in the receiver's table. -1
 * from resolve means "not open". Unset hooks mean identity. */
void unix_socket_set_fd_hooks(int32_t (*resolve)(int32_t fd),
                              int32_t (*install)(int32_t global));
/* True if `fd` falls in the Unix-domain-socket fd range (regardless of
 * whether it is currently in use) - lets callers route by fd alone. */
int unix_socket_fd_in_range(int32_t fd);

/* Ascending walk of a process's AF_UNIX fds; -1 to start, -1 when done.
 * Second half of what /proc/<pid>/fd lists (the first is the file table). */
int32_t unix_socket_next_open_fd(int32_t pid, int32_t after);



/* poll(2)/epoll readiness for an AF_UNIX fd. `events`/result use EPOLL*
 * (== POLL*) bits. */
uint32_t unix_socket_poll(int32_t fd, uint32_t events);
/* FIONREAD / SIOCINQ: bytes readable now (stream), or the size of the next
 * message (seqpacket/dgram). */
int64_t unix_socket_available(int32_t fd);

/* Count of appends to this endpoint's receive queues. Only equality across
 * two reads is meaningful: it tells epoll's edge-triggered mode that data
 * arrived, which sampling readiness alone cannot. See the field comment in
 * UnixSocket.c. */
uint32_t unix_socket_rx_seq(int32_t fd);
