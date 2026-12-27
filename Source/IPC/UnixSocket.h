#pragma once
#include <stdbool.h>
#include <stdint.h>

#define UNIX_SOCK_FD_BASE 768
#define UNIX_SOCK_LOW_MAX 256
#define UNIX_SOCK_HIGH_FD_BASE 0x8000
#define UNIX_SOCK_MAX 1024

#define UNIX_SOCK_BUF_SIZE (32u * 1024u)
#define UNIX_SOCK_PATH_MAX 256
#define SCM_RIGHTS 1
#define SCM_PROCESS 4

int unix_socket_set_nonblock(int32_t fd, int on);
int unix_socket_is_nonblock(int32_t fd);

int unix_socket_exists(int32_t fd);

int unix_socket_set_passcred(int32_t fd, int on);
int unix_socket_set_pass_process(int32_t fd, int on);
bool unix_socket_share(int32_t fd, int32_t from, int32_t to);
int unix_socket_peer_pid(int32_t fd, int32_t *pid_out);

#define AF_UNIX 1
#define SOCK_STREAM_UNIX 1

void unix_socket_init(void);
int64_t unix_socket_create(int32_t type);
int64_t unix_socket_peer_uid(int32_t fd);
int unix_socket_is_mine(int32_t fd);
int64_t unix_socket_bind(int32_t fd, const char *path, bool exclusive);
bool unix_socket_forget_path(const char *path);
void unix_socket_rename_path(const char *from, const char *to);
int64_t unix_socket_listen(int32_t fd, int32_t backlog);
int64_t unix_socket_accept(int32_t fd);
int64_t unix_socket_connect(int32_t fd, const char *path);

int unix_socket_path_bound(const char *path);
bool unix_socket_name(int32_t fd, int peer, char *out, uint32_t capacity);
int64_t unix_socket_send(int32_t fd, const void *buf, uint64_t len);
int64_t unix_socket_recv(int32_t fd, void *buf, uint64_t len);
int64_t unix_socket_send_user(int32_t fd, uint64_t buf, uint64_t len, const char *to);
#define UNIX_SOCKET_PEEK  0x2u
#define UNIX_SOCKET_CTRUNC 0x8u
#define UNIX_SOCKET_TRUNC 0x20u
#define UNIX_SOCKET_CLOEXEC 0x40000000u

int64_t unix_socket_recv_user(int32_t fd, uint64_t buf, uint64_t len, uint64_t flags,
                              char *from);
int64_t unix_socket_sendmsg(int32_t fd, uint64_t msg_ptr, const char *to);
int64_t unix_socket_recvmsg(int32_t fd, uint64_t msg_ptr, uint64_t flags, char *from);
int64_t unix_socket_close(int32_t fd);

int64_t unix_socket_create_netlink(uint32_t portid,
                                   int64_t (*handler)(int32_t fd, uint32_t portid,
                                                      const uint8_t *data,
                                                      uint64_t len));
int64_t unix_socket_netlink_deliver(int32_t fd, const void *data, uint64_t len);
int unix_socket_is_netlink(int32_t fd);
void unix_socket_netlink_broadcast(uint32_t group, const void *data, uint64_t len);
bool unix_socket_netlink_has_listener(uint32_t group);
int unix_socket_netlink_get(int32_t fd, uint32_t *portid, uint32_t *groups);
int unix_socket_netlink_bind(int32_t fd, uint32_t portid, uint32_t groups);
void unix_socket_close_all_for_pid(int32_t pid);

void unix_socket_fork_inherit(int32_t parent_pid, int32_t child_pid);

int64_t unix_socket_pair(int32_t out_fds[2]);

int64_t unix_socket_pair_typed(int32_t type, int32_t out_fds[2]);

void unix_socket_set_fd_hooks(int32_t (*resolve)(int32_t fd),
                              int32_t (*install)(int32_t global, bool cloexec));
void unix_socket_set_process_hook(int64_t (*give)(int32_t handle, bool thread));

int unix_socket_fd_in_range(int32_t fd);

int32_t unix_socket_next_open_fd(int32_t pid, int32_t after);

uint32_t unix_socket_poll(int32_t fd, uint32_t events);

int64_t unix_socket_available(int32_t fd);

uint32_t unix_socket_rx_seq(int32_t fd);

typedef struct {
    int32_t type;
    uint8_t listening;
    uint8_t connected;
    uint8_t passcred;
    uint8_t pass_process;
    uint8_t netlink;
} unix_socket_state_t;

int32_t unix_socket_get_state(int32_t fd, unix_socket_state_t *out);
int64_t unix_socket_shutdown(int32_t fd, int32_t how);
void unix_socket_set_timeout(int32_t fd, int sending, uint32_t ms);
uint32_t unix_socket_timeout_ms(int32_t fd, int sending);
