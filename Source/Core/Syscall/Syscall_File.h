#pragma once

#include <stdint.h>
#include "Core/VFS/Fanotify.h"
#include "Core/VFS/VFS.h"

void syscall_file_init(void);
int32_t syscall_file_open(const char *path, uint64_t flags);
int32_t syscall_file_creat(const char *path);

int32_t syscall_file_creat_ex(const char *path, uint64_t flags);

int32_t syscall_file_creat_excl(const char *path, uint64_t flags);

int32_t syscall_memfd_add_seals(int32_t fd, uint32_t seals);
int32_t syscall_memfd_get_seals(int32_t fd);

int32_t syscall_file_install_dev(const vfs_file_t *file);

int64_t syscall_file_read(int32_t fd, uint8_t *buffer, uint64_t len);
int64_t syscall_file_write(int32_t fd, const uint8_t *buffer, uint64_t len);
int64_t syscall_file_seek(int32_t fd, int64_t offset, int32_t whence);

int64_t syscall_file_pread(int32_t fd, uint8_t *buffer, uint64_t len,
                           uint64_t position);
int64_t syscall_file_pwrite(int32_t fd, const uint8_t *buffer, uint64_t len,
                            uint64_t position);

uint8_t *syscall_io_bounce_get(uint64_t *bytes_out);
void     syscall_io_bounce_put(uint8_t *buffer);
int32_t syscall_file_close(int32_t fd);
int32_t syscall_file_mkdir(const char *path);
int32_t syscall_file_opendir(const char *path);
int32_t syscall_file_readdir(int32_t dir_handle, vfs_dirent_t *out_entry);
int32_t syscall_file_closedir(int32_t dir_handle);
int32_t syscall_file_unlink(const char *path);
int32_t syscall_file_rename(const char *old_path, const char *new_path);

int32_t syscall_file_link(const char *old_path, const char *new_path);
void syscall_file_close_all_for_pid(int32_t pid, uint32_t *closed_fds_out, uint32_t *closed_dirs_out);

void syscall_file_close_cloexec_for_pid(int32_t pid);
int32_t syscall_file_pipe(int32_t fds_out[2]);
int32_t syscall_file_dup(int32_t oldfd);

uint64_t syscall_file_identity(int32_t fd);

typedef struct {
    const void *mount;
    uint64_t id;
    int32_t description;
    uint64_t offset;
    uint64_t size;
} file_lock_target_t;
int syscall_file_lock_target(int32_t fd, file_lock_target_t *out);

void syscall_file_drop_record_locks(int32_t fd);

typedef void (*file_write_observer_t)(int32_t fd, uint64_t offset,
                                      const uint8_t *data, uint64_t len);
void syscall_file_set_write_observer(file_write_observer_t observer);
int32_t syscall_file_dup2(int32_t oldfd, int32_t newfd);
int32_t syscall_file_dup_at_least(int32_t oldfd, int32_t minimum_fd);

int32_t syscall_file_reopen_fd(int32_t oldfd, uint64_t flags);
int32_t syscall_file_truncate(int32_t fd, uint64_t length);

int syscall_file_is_pipe(int32_t fd);

int32_t syscall_file_is_pty(int32_t fd);

int32_t syscall_file_get_status_flags(int32_t fd);
int syscall_file_std_is_console(int32_t fd);
int32_t syscall_file_set_status_flags(int32_t fd, uint32_t flags);
int32_t syscall_file_get_descriptor_flags(int32_t fd);
int32_t syscall_file_set_descriptor_flags(int32_t fd, uint32_t flags);
int64_t syscall_file_available(int32_t fd);
uint32_t syscall_file_poll(int32_t fd, uint32_t events);

uint32_t syscall_file_ready_seq(int32_t fd);
int32_t syscall_file_register_dir(const char *path);
int32_t syscall_file_get_dir_dirent(int32_t fd, vfs_dirent_t *out_entry);

int32_t syscall_file_unget_dir_dirent(int32_t fd, const vfs_dirent_t *entry);

int32_t syscall_file_get_dir_path(int32_t fd, char *out, uint32_t size);
bool syscall_file_get_path(int32_t fd, char *out, uint32_t size);
bool syscall_file_current_path(int32_t fd, char *out, uint32_t size);
bool syscall_file_get_link(int32_t fd, char *out, uint32_t size);
int32_t syscall_file_get_file_info(int32_t fd, vfs_file_t *file_out,
                                   uint32_t *writable_out);

int32_t syscall_file_create_timerfd(bool realtime);

bool syscall_timerfd_deadline_ms(int32_t fd, uint64_t *deadline_ms_out);

#define SYSCALL_FILE_TIMERFD_ABSTIME 1u
int32_t syscall_file_timerfd_settime(int32_t fd,
                                     uint32_t flags,
                                     uint64_t it_value_sec,
                                     uint64_t it_value_nsec,
                                     uint64_t it_interval_sec,
                                     uint64_t it_interval_nsec);
int32_t syscall_file_timerfd_gettime(int32_t fd,
                                     uint64_t *it_value_sec_out,
                                     uint64_t *it_value_nsec_out,
                                     uint64_t *it_interval_sec_out,
                                     uint64_t *it_interval_nsec_out);
int32_t syscall_file_create_memfd(const char *name);

char syscall_file_debug_kind(int32_t fd, const char **prefix_out, uint64_t *size_out);

int syscall_file_is_memfd(int32_t fd);

int32_t syscall_memfd_shm_handle(int32_t fd);

bool syscall_file_left_its_path(int32_t fd);
void *syscall_memfd_copy_of(int32_t fd);
void *syscall_memfd_hold(int32_t fd);
void syscall_memfd_drop(void *memory);
int32_t syscall_memfd_open(void *memory, uint64_t flags);
uint64_t syscall_memfd_size(const void *memory);
int64_t syscall_memfd_copy_out(const void *memory, uint64_t position, uint8_t *buffer,
                               uint64_t len);

int32_t syscall_memfd_install_shm(int32_t handle, uint32_t status_flags);

int32_t syscall_memfd_from_shm(int32_t handle);
int32_t syscall_file_create_signalfd(uint64_t mask);
int32_t syscall_file_signalfd_set_mask(int32_t fd, uint64_t mask);

int32_t syscall_file_create_inotify(uint32_t status_flags);
int32_t syscall_file_inotify_instance(int32_t fd);
int32_t syscall_file_create_fanotify(const fanotify_options_t *options, uint32_t status_flags);
int32_t syscall_file_fanotify_instance(int32_t fd);
int32_t syscall_file_create_process(int32_t handle, uint32_t status_flags);
int32_t syscall_file_process_handle(int32_t fd);

typedef enum {
    DESCRIPTOR_PIPE,
    DESCRIPTOR_MEMORY,
    DESCRIPTOR_TIMER,
    DESCRIPTOR_SIGNAL,
    DESCRIPTOR_INOTIFY,
    DESCRIPTOR_FANOTIFY,
    DESCRIPTOR_PROCESS,
    DESCRIPTOR_SOCKET,
    DESCRIPTOR_EVENT,
    DESCRIPTOR_EPOLL,
    DESCRIPTOR_OTHER,
} descriptor_kind_t;

descriptor_kind_t syscall_file_kind(int32_t fd, uint64_t *number_out);

int64_t syscall_file_dir_position(int32_t fd);
bool syscall_file_never_changes_readiness(int32_t fd);
int32_t syscall_file_make_special(const char *path, uint32_t mode);
bool syscall_file_named_pipe(int32_t fd, vfs_file_t *node_out);
bool syscall_file_is_opening(void);
void syscall_file_abandon_opening(void);
int64_t syscall_file_pipe_capacity(int32_t fd, uint64_t wanted);
int32_t syscall_file_open_quietly(const char *path, uint64_t flags);
int32_t syscall_file_ask_to_run(const char *path);
bool syscall_file_may_list(int32_t fd);
void syscall_file_notify_listing(int32_t fd);

bool syscall_file_is_event_source(int32_t fd);
bool syscall_file_takes_messages(int32_t fd);
int64_t syscall_file_read_message(int32_t fd, void *user_buffer, uint64_t size);
int64_t syscall_file_write_message(int32_t fd, const void *user_buffer, uint64_t size);

void syscall_file_notify_path(const char *path, uint32_t mask);
void syscall_file_notify_fd(int32_t fd, uint32_t mask);
int64_t syscall_timerfd_read(int32_t fd, uint8_t *buffer, uint64_t len);
int64_t syscall_memfd_read(int32_t fd, uint8_t *buffer, uint64_t len);
int64_t syscall_memfd_write(int32_t fd, const uint8_t *buffer, uint64_t len);
int64_t syscall_memfd_pread(int32_t fd, uint8_t *buffer, uint64_t len,
                            uint64_t position);
int64_t syscall_memfd_pwrite(int32_t fd, const uint8_t *buffer, uint64_t len,
                             uint64_t position);
int64_t syscall_signalfd_read(int32_t fd, uint8_t *buffer, uint64_t len);

int32_t syscall_file_mmap_acquire(int32_t fd);

int syscall_file_is_shareable(int32_t fd);
int32_t syscall_file_share_pages(int32_t fd, uint64_t length);
int32_t syscall_file_mmap_reacquire(int32_t handle);

const vfs_file_t *syscall_file_mmap_file(int32_t handle);
int64_t syscall_file_mmap_read(int32_t handle, uint64_t offset,
                               uint8_t *kernel_buffer, uint32_t length);
void    syscall_file_mmap_release(int32_t handle);

int     syscall_file_mmap_identity(int32_t handle, uint64_t *mount_out,
                                   uint64_t *id_out);

int syscall_file_is_dir(int32_t fd);

int32_t syscall_file_grant(int32_t fd, int32_t pid);

int32_t syscall_file_pass_hold(int32_t fd);
int32_t syscall_file_pass_adopt(int32_t fd, int32_t pid);
void syscall_file_pass_drop(int32_t fd);

int32_t syscall_file_next_open_fd(int32_t pid, int32_t after);

int32_t syscall_file_is_block(int32_t fd);
int32_t syscall_file_is_chardev(int32_t fd);

int64_t syscall_file_ioctl(int32_t fd, uint64_t request, uint64_t arg);

int64_t syscall_file_dev_mmap(int32_t fd, uint64_t offset, uint64_t length,
                              uint64_t prot, uint64_t flags);

int32_t syscall_file_share_with(int32_t fd, int32_t pid);
void syscall_file_unshare_with(int32_t fd, int32_t pid);
void syscall_file_fork_inherit(int32_t parent_pid, int32_t child_pid);
