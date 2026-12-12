#pragma once

#include <stdint.h>

/* Global numbering of AF_INET sockets -- two ranges, like AF_UNIX
 * (IPC/UnixSocket.h):
 *
 *   slots 0..SOCKET_LOW_MAX-1          SOCKET_FD_BASE + slot        (512..767)
 *   slots SOCKET_LOW_MAX..TABLE_SIZE-1 SOCKET_HIGH_FD_BASE + slot - LOW_MAX
 *
 * Native programs see these numbers directly and the POSIX layer indexes
 * 1024-entry tables by them, so they only get low slots. A Linux-ABI process
 * never sees a global number (Compat/Linux/Linux_FdTable.c); it takes high
 * slots first and falls back to low ones. The high range sits above AF_UNIX's
 * (0x8000..0x82FF).
 *
 * Why 1024: the 256 low slots were shared by every process on the system.
 * Chromium alone holds one socket per TCP connection it keeps -- 120-odd
 * with seven ordinary tabs open (most of them idle HTTP/2 / keep-alive
 * connections it may reuse) -- plus UDP sockets for DNS, and Firefox does
 * the same. Running out made socket() fail with ENOMEM. */
#define SOCKET_FD_BASE 512
#define SOCKET_LOW_MAX 256
#define SOCKET_HIGH_FD_BASE 0x9000
#define SOCKET_TABLE_SIZE 1024

typedef struct {
    uint32_t local_ip;
    uint32_t remote_ip;
    uint16_t local_port;
    uint16_t remote_port;
    uint32_t state;
    int32_t error;
} syscall_socket_info_t;

int32_t syscall_socket_create(int32_t type);
int32_t syscall_socket_get_type(int32_t fd);
int32_t syscall_socket_connect(int32_t fd, uint32_t ip, uint16_t port);
int32_t syscall_socket_bind(int32_t fd, uint16_t port);
/* bind() with the address the caller gave (host byte order, 0 for any). It is
 * what getsockname() reports until the socket is connected; datagrams and
 * connections are accepted on every address of the machine regardless. */
int32_t syscall_socket_bind_addr(int32_t fd, uint32_t ip, uint16_t port);
int32_t syscall_socket_listen(int32_t fd);
int32_t syscall_socket_listen_with_backlog(int32_t fd, int32_t backlog);
int32_t syscall_socket_accept(int32_t fd);
int32_t syscall_socket_send(int32_t fd, const void *data, uint16_t length);
int32_t syscall_socket_recv(int32_t fd, void *data, uint16_t length);
int32_t syscall_socket_sendto(int32_t fd, const void *data, uint16_t length,
                              uint32_t dst_ip, uint16_t dst_port);
/* syscall_socket_sendto() for a `data` buffer in kernel memory (a copy the
 * caller already took from the user); the plain call accepts only user
 * addresses for a UDP datagram. */
int32_t syscall_socket_sendto_kernel(int32_t fd, const void *data,
                                     uint16_t length, uint32_t dst_ip,
                                     uint16_t dst_port);
int32_t syscall_socket_recvfrom(int32_t fd, void *data, uint16_t length,
                                uint32_t *src_ip_out, uint16_t *src_port_out);
/* recvfrom with recv(2) flags. SYSCALL_SOCKET_RECV_PEEK (MSG_PEEK) returns
 * the data without taking it off the socket. */
#define SYSCALL_SOCKET_RECV_PEEK 0x1u
int32_t syscall_socket_recvfrom_flags(int32_t fd, void *data, uint16_t length,
                                      uint32_t *src_ip_out,
                                      uint16_t *src_port_out,
                                      uint32_t flags);
int32_t syscall_socket_close(int32_t fd);
/* Arrival counter of the socket (edge-triggered epoll). */
uint32_t syscall_socket_event_seq(int32_t fd);
/* connect(2) with AF_UNSPEC on a UDP socket: drop the default peer. */
int32_t syscall_socket_disconnect(int32_t fd);
int32_t syscall_socket_get_info(int32_t fd, syscall_socket_info_t *info_out);
int32_t syscall_socket_set_option(int32_t fd, int32_t level,
                                  int32_t option, int32_t value);
int32_t syscall_socket_get_option(int32_t fd, int32_t level,
                                  int32_t option, int32_t *value_out);
int32_t syscall_socket_shutdown(int32_t fd, int32_t how);
int64_t syscall_socket_available(int32_t fd);
uint32_t syscall_socket_poll(int32_t fd, uint32_t events);

/* A socket is held by a set of processes (its creator, children forked
 * while it was open, receivers of it over SCM_RIGHTS), any of which may use
 * it. close() and exit drop the caller's hold; the socket goes away with the
 * last one. */
void syscall_socket_close_all_for_pid(int32_t pid);
/* fork(): the child holds every socket the parent holds. */
void syscall_socket_fork_inherit(int32_t parent_pid, int32_t child_pid);
/* SCM_RIGHTS (IPC/UnixSocket.c). capture: the calling process is sending
 * `fd` -- it must hold it; the socket stays alive while the message is
 * queued. adopt: the calling process received it and now holds it; returns
 * `fd`, or a negative status if it is gone. release: the message was dropped
 * without being received. */
int32_t syscall_socket_pass_capture(int32_t fd);
int32_t syscall_socket_pass_adopt(int32_t fd);
void syscall_socket_pass_release(int32_t fd);

/* Non-zero if fd is in one of the disjoint socket-fd numeric ranges (see
 * SOCKET_FD_BASE / SOCKET_HIGH_FD_BASE), i.e. it belongs to this table rather
 * than the generic file-descriptor table. */
int32_t syscall_socket_fd_in_range(int32_t fd);
/* O_NONBLOCK handling for socket fds (the generic file fd table does not cover
 * them). get returns the Linux O_NONBLOCK bit (0x800) if set, 0 if clear, and
 * a negative OS_STATUS on a bad/unowned fd. */
int32_t syscall_socket_set_nonblocking(int32_t fd, int32_t enabled);
int32_t syscall_socket_get_status_flags(int32_t fd);
int32_t syscall_socket_is_nonblocking(int32_t fd);

/* Ascending walk of a process's AF_INET socket fds; -1 to start, -1 when
 * done. Backs the AF_INET part of /proc/<pid>/fd. */
int32_t syscall_socket_next_open_fd(int32_t pid, int32_t after);
