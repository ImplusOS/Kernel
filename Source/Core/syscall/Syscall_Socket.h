#pragma once

#include <stdint.h>

 
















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
 


int32_t syscall_socket_bind_addr(int32_t fd, uint32_t ip, uint16_t port);
int32_t syscall_socket_listen(int32_t fd);
int32_t syscall_socket_listen_with_backlog(int32_t fd, int32_t backlog);
int32_t syscall_socket_accept(int32_t fd);
int32_t syscall_socket_send(int32_t fd, const void *data, uint16_t length);
int32_t syscall_socket_recv(int32_t fd, void *data, uint16_t length);
int32_t syscall_socket_sendto(int32_t fd, const void *data, uint16_t length,
                              uint32_t dst_ip, uint16_t dst_port);
 


int32_t syscall_socket_sendto_kernel(int32_t fd, const void *data,
                                     uint16_t length, uint32_t dst_ip,
                                     uint16_t dst_port);
int32_t syscall_socket_recvfrom(int32_t fd, void *data, uint16_t length,
                                uint32_t *src_ip_out, uint16_t *src_port_out);
 

#define SYSCALL_SOCKET_RECV_PEEK 0x1u
int32_t syscall_socket_recvfrom_flags(int32_t fd, void *data, uint16_t length,
                                      uint32_t *src_ip_out,
                                      uint16_t *src_port_out,
                                      uint32_t flags);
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
 
void syscall_socket_fork_inherit(int32_t parent_pid, int32_t child_pid);
 




int32_t syscall_socket_pass_capture(int32_t fd);
int32_t syscall_socket_pass_adopt(int32_t fd);
void syscall_socket_pass_release(int32_t fd);

 


int32_t syscall_socket_fd_in_range(int32_t fd);
 


int32_t syscall_socket_set_nonblocking(int32_t fd, int32_t enabled);
int32_t syscall_socket_get_status_flags(int32_t fd);
int32_t syscall_socket_is_nonblocking(int32_t fd);

 

int32_t syscall_socket_next_open_fd(int32_t pid, int32_t after);
