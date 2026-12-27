#pragma once

#include <stdbool.h>
#include <stdint.h>

#define LINUX_HANDLE_BYTES 8u
#define LINUX_HANDLE_TYPE  1

typedef struct {
    char path[256];
    bool is_folder;
} linux_place_t;

int64_t linux_locate(uint64_t dirfd, uint64_t path_ptr, bool follow, linux_place_t *out);
int64_t linux_locate_descriptor(int32_t fd, linux_place_t *out);
int64_t linux_open_place(linux_place_t *place, uint64_t flags);

int64_t linux_fanotify_init(uint64_t flags, uint64_t event_flags);
int64_t linux_fanotify_mark(int32_t fd, uint64_t flags, uint64_t mask, uint64_t dirfd,
                            uint64_t path_ptr);
int64_t linux_fanotify_read(int32_t fd, uint64_t buf, uint64_t count);
int64_t linux_fanotify_write(int32_t fd, uint64_t buf, uint64_t count);

int64_t linux_name_to_handle(uint64_t dirfd, uint64_t path_ptr, uint64_t handle_ptr,
                             uint64_t mount_ptr, uint64_t flags);
int64_t linux_open_by_handle(uint64_t mount_fd, uint64_t handle_ptr, uint64_t flags);
