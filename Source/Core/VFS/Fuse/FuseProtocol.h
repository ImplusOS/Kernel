#pragma once

#include <stdint.h>

#define FUSE_ROOT_ID       1u
#define FUSE_MAJOR         7u
#define FUSE_MINOR         31u
#define FUSE_MINOR_FH      9u
#define FUSE_MINOR_UMASK   12u
#define FUSE_REPLY_MAX     (64u * 1024u)
#define FUSE_DATA_MAX      (60u * 1024u)
#define FUSE_SMALL_WRITE   4096u

#define FUSE_LOOKUP      1u
#define FUSE_FORGET      2u
#define FUSE_GETATTR     3u
#define FUSE_SETATTR     4u
#define FUSE_READLINK    5u
#define FUSE_SYMLINK     6u
#define FUSE_MKNOD       8u
#define FUSE_MKDIR       9u
#define FUSE_UNLINK      10u
#define FUSE_RMDIR       11u
#define FUSE_RENAME      12u
#define FUSE_LINK        13u
#define FUSE_OPEN        14u
#define FUSE_READ        15u
#define FUSE_WRITE       16u
#define FUSE_STATFS      17u
#define FUSE_RELEASE     18u
#define FUSE_FLUSH       25u
#define FUSE_INIT        26u
#define FUSE_OPENDIR     27u
#define FUSE_READDIR     28u
#define FUSE_RELEASEDIR  29u
#define FUSE_CREATE      35u
#define FUSE_DESTROY     38u

#define FUSE_ASYNC_READ  (1u << 0)
#define FUSE_BIG_WRITES  (1u << 5)

#define FUSE_KEEP_CACHE  (1u << 1)

#define FUSE_SET_MODE      (1u << 0)
#define FUSE_SET_UID       (1u << 1)
#define FUSE_SET_GID       (1u << 2)
#define FUSE_SET_SIZE      (1u << 3)
#define FUSE_SET_ATIME     (1u << 4)
#define FUSE_SET_MTIME     (1u << 5)
#define FUSE_SET_HANDLE    (1u << 6)

#define FUSE_NOTIFY_INODE  2
#define FUSE_NOTIFY_ENTRY  3
#define FUSE_NOTIFY_DELETE 6

typedef struct {
    uint32_t len;
    uint32_t opcode;
    uint64_t unique;
    uint64_t nodeid;
    uint32_t uid;
    uint32_t gid;
    uint32_t pid;
    uint32_t padding;
} fuse_in_header_t;

typedef struct {
    uint32_t len;
    int32_t  error;
    uint64_t unique;
} fuse_out_header_t;

typedef struct {
    uint64_t ino;
    uint64_t size;
    uint64_t blocks;
    uint64_t atime;
    uint64_t mtime;
    uint64_t ctime;
    uint32_t atimensec;
    uint32_t mtimensec;
    uint32_t ctimensec;
    uint32_t mode;
    uint32_t nlink;
    uint32_t uid;
    uint32_t gid;
    uint32_t rdev;
    uint32_t blksize;
    uint32_t padding;
} fuse_attr_t;

typedef struct {
    uint64_t    nodeid;
    uint64_t    generation;
    uint64_t    entry_valid;
    uint64_t    attr_valid;
    uint32_t    entry_valid_nsec;
    uint32_t    attr_valid_nsec;
    fuse_attr_t attr;
} fuse_entry_out_t;

typedef struct {
    uint64_t    attr_valid;
    uint32_t    attr_valid_nsec;
    uint32_t    dummy;
    fuse_attr_t attr;
} fuse_attr_out_t;

typedef struct {
    uint32_t flags;
    uint32_t dummy;
    uint64_t fh;
} fuse_getattr_in_t;

typedef struct {
    uint32_t valid;
    uint32_t padding;
    uint64_t fh;
    uint64_t size;
    uint64_t lock_owner;
    uint64_t atime;
    uint64_t mtime;
    uint64_t ctime;
    uint32_t atimensec;
    uint32_t mtimensec;
    uint32_t ctimensec;
    uint32_t mode;
    uint32_t unused4;
    uint32_t uid;
    uint32_t gid;
    uint32_t unused5;
} fuse_setattr_in_t;

typedef struct {
    uint32_t mode;
    uint32_t rdev;
    uint32_t umask;
    uint32_t padding;
} fuse_mknod_in_t;

typedef struct {
    uint32_t mode;
    uint32_t umask;
} fuse_mkdir_in_t;

typedef struct {
    uint32_t flags;
    uint32_t mode;
    uint32_t umask;
    uint32_t padding;
} fuse_create_in_t;

typedef struct {
    uint32_t flags;
    uint32_t unused;
} fuse_open_in_t;

typedef struct {
    uint64_t fh;
    uint32_t open_flags;
    uint32_t padding;
} fuse_open_out_t;

typedef struct {
    fuse_entry_out_t entry;
    fuse_open_out_t  open;
} fuse_create_out_t;

typedef struct {
    uint64_t fh;
    uint32_t flags;
    uint32_t release_flags;
    uint64_t lock_owner;
} fuse_release_in_t;

typedef struct {
    uint64_t fh;
    uint32_t unused;
    uint32_t padding;
    uint64_t lock_owner;
} fuse_flush_in_t;

typedef struct {
    uint64_t fh;
    uint64_t offset;
    uint32_t size;
    uint32_t read_flags;
    uint64_t lock_owner;
    uint32_t flags;
    uint32_t padding;
} fuse_read_in_t;

typedef struct {
    uint64_t fh;
    uint64_t offset;
    uint32_t size;
    uint32_t write_flags;
    uint64_t lock_owner;
    uint32_t flags;
    uint32_t padding;
} fuse_write_in_t;

typedef struct {
    uint32_t size;
    uint32_t padding;
} fuse_write_out_t;

typedef struct {
    uint64_t blocks;
    uint64_t bfree;
    uint64_t bavail;
    uint64_t files;
    uint64_t ffree;
    uint32_t bsize;
    uint32_t namelen;
    uint32_t frsize;
    uint32_t padding;
    uint32_t spare[6];
} fuse_statfs_out_t;

typedef struct {
    uint32_t major;
    uint32_t minor;
    uint32_t max_readahead;
    uint32_t flags;
} fuse_init_in_t;

typedef struct {
    uint32_t major;
    uint32_t minor;
    uint32_t max_readahead;
    uint32_t flags;
    uint16_t max_background;
    uint16_t congestion_threshold;
    uint32_t max_write;
    uint32_t time_gran;
    uint32_t unused[9];
} fuse_init_out_t;

typedef struct {
    uint64_t nlookup;
} fuse_forget_in_t;

typedef struct {
    uint64_t ino;
    uint64_t off;
    uint32_t namelen;
    uint32_t type;
} fuse_dirent_t;
