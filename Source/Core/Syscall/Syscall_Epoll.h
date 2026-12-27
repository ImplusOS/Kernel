#pragma once
#include <stdint.h>

#if defined(__x86_64__)
typedef struct __attribute__((packed)) {
    uint32_t events;
    uint64_t data;
} epoll_event_t;
#else
typedef struct {
    uint32_t events;
    uint64_t data;
} epoll_event_t;
#endif

int32_t syscall_epoll_create(uint64_t flags);
int32_t syscall_epoll_ctl(int32_t epfd, int32_t op, int32_t fd, int32_t name,
                          const epoll_event_t *event);
int32_t syscall_epoll_wait(int32_t epfd, epoll_event_t *events,
                           int32_t maxevents, int32_t timeout_ms);

int32_t syscall_epoll_wait_ex(int32_t epfd, epoll_event_t *events,
                              int32_t maxevents, int32_t timeout_ms,
                              int *should_switch_out);

uint32_t syscall_poll_one_fd(int32_t fd, uint32_t events);
uint32_t syscall_fd_ready_seq(int32_t fd);

int32_t syscall_eventfd(uint64_t initval, uint64_t flags);
int  syscall_eventfd_is_valid(int32_t fd);
int32_t syscall_eventfd_get_status_flags(int32_t fd);
int32_t syscall_eventfd_set_status_flags(int32_t fd, uint32_t flags);
int64_t syscall_eventfd_read(int32_t fd, uint8_t *buffer, uint64_t len);
int64_t syscall_eventfd_write(int32_t fd, const uint8_t *buffer, uint64_t len);
int32_t syscall_eventfd_close(int32_t fd);
void syscall_eventfd_addref(int32_t fd);

int  syscall_epoll_is_valid(int32_t epfd);
void syscall_epoll_addref(int32_t epfd);
int32_t syscall_epoll_close(int32_t epfd);
void syscall_epoll_forget_fd_for(int32_t fd, int32_t owner_pid);
