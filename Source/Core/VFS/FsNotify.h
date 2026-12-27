#pragma once

#include <stdbool.h>
#include <stdint.h>

#define FSNOTIFY_ACCESS        0x00000001u
#define FSNOTIFY_MODIFY        0x00000002u
#define FSNOTIFY_ATTRIB        0x00000004u
#define FSNOTIFY_CLOSE_WRITE   0x00000008u
#define FSNOTIFY_CLOSE_NOWRITE 0x00000010u
#define FSNOTIFY_OPEN          0x00000020u
#define FSNOTIFY_MOVED_FROM    0x00000040u
#define FSNOTIFY_MOVED_TO      0x00000080u
#define FSNOTIFY_CREATE        0x00000100u
#define FSNOTIFY_DELETE        0x00000200u
#define FSNOTIFY_DELETE_SELF   0x00000400u
#define FSNOTIFY_MOVE_SELF     0x00000800u
#define FSNOTIFY_ALL_EVENTS    0x00000FFFu

#define FSNOTIFY_UNMOUNT       0x00002000u
#define FSNOTIFY_Q_OVERFLOW    0x00004000u
#define FSNOTIFY_IGNORED       0x00008000u

#define FSNOTIFY_EXCL_UNLINK   0x04000000u
#define FSNOTIFY_MASK_CREATE   0x10000000u
#define FSNOTIFY_MASK_ADD      0x20000000u
#define FSNOTIFY_ISDIR         0x40000000u
#define FSNOTIFY_ONESHOT       0x80000000u

int32_t fsnotify_create(void);
void    fsnotify_retain(int32_t instance);
void    fsnotify_release(int32_t instance);

int32_t fsnotify_add_watch(int32_t instance, const char *path, uint32_t mask);
int32_t fsnotify_remove_watch(int32_t instance, int32_t wd);

int64_t  fsnotify_read(int32_t instance, uint8_t *buffer, uint64_t length);
uint32_t fsnotify_pending_bytes(int32_t instance);

bool fsnotify_active(void);
void fsnotify_emit(const char *path, uint32_t mask, bool is_dir);
void fsnotify_emit_device(const char *path, uint32_t mask);
void fsnotify_emit_removed(const char *path, bool is_dir);
void fsnotify_emit_renamed(const char *old_path, const char *new_path, bool is_dir,
                           bool replaced);

void fsnotify_wake_later(void);
void fsnotify_wake_readers(void);
