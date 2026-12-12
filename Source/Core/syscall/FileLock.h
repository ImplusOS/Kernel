#pragma once

/*
 * FileLock -- advisory file locks: POSIX record locks (fcntl F_SETLK),
 * open-file-description locks (F_OFD_SETLK) and flock().
 *
 * A lock is on a file, named by its mount and its filesystem's id for it
 * (vfs_file_t.internal_id; a file that is open keeps it), and belongs
 *   - to a process, for a POSIX record lock: gone when the process closes any
 *     descriptor of that file, or exits; a forked child has none;
 *   - to an open file description, for the other two: gone with the last
 *     descriptor (or mapping) of it, so fork and dup share it.
 * Record locks of both kinds see each other. flock() locks are apart, and
 * cover the file whole.
 *
 * They used to be granted to everybody. wineserver holds one on
 * <server dir>/lock for as long as it lives, so that the next one starts only
 * after it has written the registry back. Without it a program started right
 * after another had ended read the registry of up to 30 seconds ago, and
 * saved that over the complete one: a Wine prefix whose first program was an
 * installer (Steam) was now and then missing half of its 32-bit setup.
 */

#include <stdint.h>

typedef enum {
    FILE_LOCK_POSIX = 0,    /* owner: process id */
    FILE_LOCK_OFD   = 1,    /* owner: open file description */
    FILE_LOCK_FLOCK = 2,    /* owner: open file description */
} file_lock_kind_t;

#define FILE_LOCK_END UINT64_MAX

typedef struct {
    const void *mount;      /* the file */
    uint64_t    id;
    file_lock_kind_t kind;
    int32_t     owner;
    int32_t     pid;        /* who asked, for F_GETLK; -1 for OFD locks */
    int         exclusive;
    uint64_t    start;      /* first byte */
    uint64_t    end;        /* last byte; FILE_LOCK_END: however long it gets */
} file_lock_t;

#define FILE_LOCK_BUSY   (-11)  /* EAGAIN */
#define FILE_LOCK_NO_MEM (-12)  /* ENOMEM */

/* Give `lock->owner` this lock, in place of whatever it held in the range, or
 * answer FILE_LOCK_BUSY and change nothing. */
int file_lock_acquire(const file_lock_t *lock);

/* Take `lock`'s range out of what its owner holds. */
int file_lock_release(const file_lock_t *lock);

/* A lock that keeps `lock` from being given. 1 with it in *found, or 0. */
int file_lock_find_conflict(const file_lock_t *lock, file_lock_t *found);

/* A process closed a descriptor of this file: its record locks on it go. */
void file_lock_forget_file(const void *mount, uint64_t id, int32_t pid);

/* An open file description is gone, or a process. */
void file_lock_forget_description(int32_t description);
void file_lock_forget_process(int32_t pid);

/* Whether there is any lock at all: cheap, so a close need not look. */
int file_lock_any(void);
