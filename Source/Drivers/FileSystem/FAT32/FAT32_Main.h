#pragma once
#include <stdint.h>
#include <stdbool.h>

#include "kernel/interfaces/fs_module_ops.h"

#define FAT32_MAX_SECTOR_SIZE       4096u
#define FAT32_CLUSTER_BUFFER_SIZE   65536u
#define FAT32_PATH_MAX              512u
#define FAT32_NAME_MAX              260u

#pragma pack(push, 1)
typedef struct {
    uint16_t bytes_per_sector;
    uint8_t  sectors_per_cluster;
    uint8_t  _reserved0;
    uint16_t reserved_sectors;
    uint8_t  num_fats;
    uint8_t  _reserved1;
    uint32_t fat_size_sectors;
    uint32_t root_cluster;
    uint16_t fs_info_sector;
    uint16_t backup_boot_sector;
    uint32_t total_sectors;
} FAT32_BPB;
#pragma pack(pop)

typedef struct fat32_file {
    uint32_t first_cluster;
    uint32_t size;
    uint32_t dir_entry_sector;
    uint32_t dir_cluster;
    uint16_t dir_entry_offset;
    uint8_t  attributes;
    uint8_t  lfn_entry_count;
    char     name[FAT32_NAME_MAX];
    uint32_t cached_cluster_index;
    uint32_t cached_cluster_value;
    /* What fat32_read_at() has learnt about this file's cluster chain, so a
     * read does not walk the FAT from the first cluster every time: clusters
     * [0, run_clusters) are known to be first_cluster + index (a file mcopy
     * or this driver wrote in one go is a single run), and hint_index /
     * hint_cluster is where the last read ended. Valid only while the
     * driver's chain generation still equals chain_gen -- it moves whenever
     * a cluster is unlinked or freed (truncate, unlink). */
    uint32_t run_clusters;
    uint32_t hint_index;
    uint32_t hint_cluster;
    uint32_t chain_gen;
    /* The directory entry's times as stored (FAT date/time words). */
    uint16_t crt_time;
    uint16_t crt_date;
    uint16_t wrt_time;
    uint16_t wrt_date;
    uint16_t acc_date;
    uint8_t  crt_tenth;
    /* Set while the handle is on the open-handle list
     * (fat32_handle_register()), which is how a rename finds every open
     * handle of the entry it moves: a handle records where its directory
     * entry is, and that is what a rename changes. */
    uint8_t  registered;
    /* Set when the file's directory entry was removed (unlink, or a rename
     * onto its name) while this handle was open. POSIX keeps such a file
     * alive until its last descriptor closes, and so does this driver: the
     * clusters stay allocated, dir_entry_sector is 0 so nothing writes the
     * slot (which a new file may already be using), and the last orphan
     * handle of the chain frees it when it is released. */
    uint8_t  orphan;
    /* The id this handle reports (find_file's out_id: st_ino, FileMap's
     * key), fixed when it is registered. Normally where the directory entry
     * is; a handle opened while others of the same file are open takes
     * theirs, so a file renamed while open keeps its id as an inode keeps
     * its number; and a file in a slot whose id a handle of another file
     * still holds -- that file was renamed or deleted from it while open --
     * gets a new one (fat32_handle_register()). Wine's server shares the
     * open descriptor of whatever has the same (st_dev, st_ino) when it
     * maps an image, so two files with one id at once had a program started
     * from the new file run the old one. */
    uint64_t ident;
    struct fat32_file *open_prev;
    struct fat32_file *open_next;
} FAT32_FILE;

typedef struct {
    char     name[FAT32_NAME_MAX];
    uint32_t size;
    uint32_t first_cluster;
    uint8_t  attributes;
} FAT32_DIRENT;

bool     fat32_init();

bool     fat32_find_file(const char *path, FAT32_FILE *out);
uint32_t fat32_get_file_size(FAT32_FILE *file);

bool     fat32_read_file(FAT32_FILE *file, uint8_t *buf);
bool     fat32_write_file(FAT32_FILE *file, const uint8_t *buf);
bool     fat32_read_at(FAT32_FILE *file, uint32_t offset, uint8_t *buf, uint32_t size);
bool     fat32_write_at(FAT32_FILE *file, uint32_t offset, const uint8_t *buf, uint32_t size);
bool     fat32_truncate(FAT32_FILE *file, uint32_t new_size);

bool     fat32_creat(const char *path);
bool     fat32_mkdir(const char *path);
/* A file, or a directory that holds nothing but "." and "..". */
bool     fat32_unlink(const char *path);

/* rename(2) within the volume: the entry moves to its new name (and parent),
 * keeping its clusters, size, attributes and times, and replacing what
 * `new_path` named the way rename(2) does. Open handles of the moved entry
 * follow it. 0, or a negative errno (-2 ENOENT, -17 EEXIST, -20 ENOTDIR,
 * -21 EISDIR, -22 EINVAL, -36 ENAMETOOLONG, -39 ENOTEMPTY, -5 EIO). */
int32_t  fat32_rename(const char *old_path, const char *new_path);
bool     fat32_get_space(uint64_t *total_bytes, uint64_t *free_bytes);

/* Symbolic links, which FAT has no entry type for, are stored the way the
 * Linux and macOS SMB clients store them on servers without links
 * ("mfsymlinks", Minshall+French): a regular file of exactly
 * FAT32_SYMLINK_FILE_SIZE bytes holding "XSym\n", the target's length, the
 * MD5 of the target and the target. A file that is not exactly that is never
 * taken for a link, so ordinary data cannot turn into one by accident.
 *   symlink  : false when `linkpath` exists, the target is empty or longer
 *              than FAT32_SYMLINK_TARGET_MAX, or the entry cannot be made.
 *   readlink : the target's length (the target is copied, not
 *              NUL-terminated, truncated to `size`), or -1 when `path` is
 *              not such a link. */
#define FAT32_SYMLINK_TARGET_MAX 1024u
#define FAT32_SYMLINK_FILE_SIZE  1067u
bool     fat32_symlink(const char *target, const char *linkpath);
int32_t  fat32_readlink(const char *path, char *buf, uint32_t size);

/* The open-handle list behind fat32_rename()'s "handles follow" and the
 * handles' ids (FAT32_FILE.ident). The module registers each handle it fills
 * for the VFS and drops it in its release hook; a handle that is never
 * registered simply keeps its old location. Release returns true when the
 * handle was the last to hold an id that is not its file's directory slot
 * now -- the id is retired, and anything cached under it is stale. */
void     fat32_handle_register(FAT32_FILE *file);
bool     fat32_handle_release(FAT32_FILE *file);

int32_t  fat32_opendir(const char *path);
int32_t  fat32_readdir(int32_t handle, FAT32_DIRENT *out);
int32_t  fat32_closedir(int32_t handle);

void     fat32_list_root_files(void);

void     fat32_set_case_sensitive_lookup(bool enabled);
bool     fat32_get_case_sensitive_lookup(void);

typedef struct {
    uint32_t cluster_index;
    uint32_t cluster_value;
} fat32_cache_t;

extern fat32_cache_t g_cluster_cache;

/* The module exports a generic fs_module_ops_t (see
 * kernel/interfaces/fs_module_ops.h) as its driver_module_descriptor_t
 * .driver_api; FS_VFS_Bridge.c is the sole consumer. */
