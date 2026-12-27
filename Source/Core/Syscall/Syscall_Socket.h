#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Network/RawSocket.h"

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

#define SOCKET_FAMILY_INET  2
#define SOCKET_FAMILY_INET6 10
#define SOCKET_FAMILY_PACKET 17

int32_t syscall_socket_create(int32_t type);
int32_t syscall_socket_create_family(int32_t family, int32_t type);
int32_t syscall_socket_create_raw(int32_t family, raw_kind_t kind, uint16_t protocol);
int32_t syscall_socket_attach_program(int32_t fd, struct ebpf_program *program);
int32_t syscall_socket_attach_filter(int32_t fd, const bpf_insn_t *program, uint32_t count);
int32_t syscall_socket_get_family(int32_t fd, int *only_v6_out);
uint32_t syscall_socket_scope(int32_t fd, bool multicast);
int32_t syscall_socket_get_type(int32_t fd);
int32_t syscall_socket_connect(int32_t fd, uint32_t ip, uint16_t port);
int32_t syscall_socket_bind(int32_t fd, uint16_t port);

int32_t syscall_socket_bind_addr(int32_t fd, uint32_t ip, uint16_t port);
int32_t syscall_socket_listen(int32_t fd);
int32_t syscall_socket_listen_with_backlog(int32_t fd, int32_t backlog);
int32_t syscall_socket_accept(int32_t fd);

typedef struct {
    uint32_t remote_ip;
    uint16_t remote_port;
    uint32_t local_ip;
    uint32_t full_length;
    uint8_t  ttl;
    uint8_t  tos;
    uint8_t  has_ttl;
    uint8_t  has_tos;
    raw_link_t link;
} socket_message_t;

#define SOCKET_MSG_PEEK 0x1u
#define SOCKET_MSG_MORE 0x2u

int64_t syscall_socket_send_message(int32_t fd, const void *data,
                                    uint32_t length,
                                    const socket_message_t *message,
                                    uint32_t flags);
int64_t syscall_socket_receive_message(int32_t fd, void *data,
                                       uint32_t length,
                                       socket_message_t *message,
                                       uint32_t flags);

int32_t syscall_socket_setsockopt(int32_t fd, int32_t level, int32_t option,
                                  const void *value, uint32_t length);
int32_t syscall_socket_getsockopt(int32_t fd, int32_t level, int32_t option,
                                  void *value, uint32_t *length);
uint32_t syscall_socket_timeout_ms(int32_t fd, int sending);

typedef struct {
    uint8_t packet_info;
    uint8_t ttl;
    uint8_t tos;
} socket_ancillary_t;
void syscall_socket_ancillary(int32_t fd, socket_ancillary_t *out);

int32_t syscall_socket_linger(int32_t fd, uint32_t *timeout_ms_out);
int64_t syscall_socket_unsent(int32_t fd);

int32_t syscall_socket_send(int32_t fd, const void *data, uint16_t length);
int32_t syscall_socket_recv(int32_t fd, void *data, uint16_t length);
int32_t syscall_socket_close(int32_t fd);

uint32_t syscall_socket_event_seq(int32_t fd);

int32_t syscall_socket_disconnect(int32_t fd);
int32_t syscall_socket_get_info(int32_t fd, syscall_socket_info_t *info_out);
int32_t syscall_socket_set_option(int32_t fd, int32_t level,
                                  int32_t option, int32_t value);
int32_t syscall_socket_get_option(int32_t fd, int32_t level,
                                  int32_t option, int32_t *value_out);
int32_t syscall_socket_shutdown(int32_t fd, int32_t how);
int64_t syscall_socket_available(int32_t fd);
uint32_t syscall_socket_poll(int32_t fd, uint32_t events);

void syscall_socket_close_all_for_pid(int32_t pid);

bool syscall_socket_share(int32_t fd, int32_t from, int32_t to);
void syscall_socket_fork_inherit(int32_t parent_pid, int32_t child_pid);

int32_t syscall_socket_pass_capture(int32_t fd);
int32_t syscall_socket_pass_adopt(int32_t fd);
void syscall_socket_pass_release(int32_t fd);

int32_t syscall_socket_fd_in_range(int32_t fd);

int32_t syscall_socket_set_nonblocking(int32_t fd, int32_t enabled);
int32_t syscall_socket_get_status_flags(int32_t fd);
int32_t syscall_socket_is_nonblocking(int32_t fd);

int32_t syscall_socket_next_open_fd(int32_t pid, int32_t after);
