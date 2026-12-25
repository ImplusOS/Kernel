#pragma once

 







































#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include "ExtFS_Format.h"

#define EXTFS_MOUNT_PREFIX      "/mnt"
#define EXTFS_MAX_VOLUMES       8u
#define EXTFS_INODE_CORE        256u     
#define EXTFS_INODE_MAX         1024u    
#define EXTFS_DIR_HANDLES       128u
#define EXTFS_OPEN_MAX          512u     
#define EXTFS_VOLNAME_MAX       32u
#define EXTFS_PATH_MAX          1024u

 
#define EXTFS_OK            0
#define EXTFS_ENOENT        (-2)
#define EXTFS_EIO           (-5)
#define EXTFS_ENOMEM        (-12)
#define EXTFS_EEXIST        (-17)
#define EXTFS_EXDEV         (-18)
#define EXTFS_ENOTDIR       (-20)
#define EXTFS_EISDIR        (-21)
#define EXTFS_EINVAL        (-22)
#define EXTFS_EFBIG         (-27)
#define EXTFS_ENOSPC        (-28)
#define EXTFS_EROFS         (-30)
#define EXTFS_EMLINK        (-31)
#define EXTFS_ENAMETOOLONG  (-36)
#define EXTFS_ENOTEMPTY     (-39)
#define EXTFS_ELOOP         (-40)
#define EXTFS_EUCLEAN       (-117)   

 

 

uint32_t extfs_plat_disk_count(bool scan_all);
bool     extfs_plat_disk_info(uint32_t disk, uint32_t *sector_size,
                              uint64_t *sectors, bool *writable);
bool     extfs_plat_disk_read(uint32_t disk, uint64_t lba, void *buffer,
                              uint32_t sectors);
bool     extfs_plat_disk_write(uint32_t disk, uint64_t lba,
                               const void *buffer, uint32_t sectors);
void    *extfs_plat_malloc(size_t size);
void     extfs_plat_free(void *ptr);
int64_t  extfs_plat_time_ns(void);       
void     extfs_plat_log(const char *line);
void     extfs_plat_lock(void);
void     extfs_plat_unlock(void);

void     extfs_logf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

 

typedef struct extfs_volume {
    bool        in_use;
    bool        read_only;
    bool        dirty;           
    bool        sb_dirty;        
    uint8_t     id;
    uint32_t    disk;
    uint64_t    part_lba;        
    uint64_t    part_sectors;
    char        name[EXTFS_VOLNAME_MAX];
    const char *type;            

    extfs_super_t sb;            
    uint32_t    block_size;
    uint32_t    block_log;
    uint32_t    sectors_per_block;
    uint64_t    blocks_count;
    uint32_t    first_data_block;
    uint32_t    blocks_per_group;
    uint32_t    inodes_per_group;
    uint32_t    inodes_count;
    uint32_t    inode_size;
    uint32_t    first_ino;
    uint32_t    group_count;
    uint32_t    desc_size;
    uint32_t    desc_per_block;
    uint32_t    gdt_blocks;      
    uint32_t    itb_per_group;   
    uint8_t    *gdt;             

    uint32_t    compat;
    uint32_t    incompat;
    uint32_t    ro_compat;
    bool        csum;            
    bool        gdt_csum;        
    bool        is64;
    bool        extents;         
    bool        filetype;
    bool        dir_index;
    bool        dir_nlink;
    bool        huge_file;
    bool        large_dir;
    uint32_t    csum_seed;
    uint32_t    hash_seed[4];
    uint8_t     def_hash;        

    uint64_t    map_gen;         
    uint32_t    block_group_hint;
    uint32_t    inode_group_hint;
} extfs_volume_t;

 


typedef struct {
    uint32_t ino;
    uint8_t  raw[EXTFS_INODE_CORE];
} extfs_node_t;

#define EXTFS_I(node)  ((extfs_inode_t *)(void *)(node)->raw)

 

static inline uint32_t extfs_min_u32(uint32_t a, uint32_t b) { return a < b ? a : b; }
static inline uint64_t extfs_min_u64(uint64_t a, uint64_t b) { return a < b ? a : b; }

static inline size_t extfs_strlen(const char *s)
{
    size_t n = 0;
    while (s[n] != '\0') {
        ++n;
    }
    return n;
}

static inline bool extfs_streq(const char *a, const char *b)
{
    while (*a != '\0' && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

static inline bool extfs_bit_test(const uint8_t *map, uint32_t bit)
{
    return (map[bit >> 3] & (uint8_t)(1u << (bit & 7u))) != 0u;
}

static inline void extfs_bit_set(uint8_t *map, uint32_t bit)
{
    map[bit >> 3] = (uint8_t)(map[bit >> 3] | (1u << (bit & 7u)));
}

static inline void extfs_bit_clear(uint8_t *map, uint32_t bit)
{
    map[bit >> 3] = (uint8_t)(map[bit >> 3] & ~(1u << (bit & 7u)));
}

 

uint32_t extfs_crc32c(uint32_t crc, const void *data, size_t len);
uint16_t extfs_crc16(uint16_t crc, const void *data, size_t len);

bool     extfs_probe(uint32_t disk, uint64_t part_lba, uint64_t part_sectors,
                     char label_out[17]);
int      extfs_mount(extfs_volume_t *v, uint32_t disk, uint64_t part_lba,
                     uint64_t part_sectors, bool disk_writable);
void     extfs_unmount(extfs_volume_t *v);

int      extfs_read_blocks(extfs_volume_t *v, uint64_t block, uint32_t count,
                           void *buffer);
int      extfs_write_blocks(extfs_volume_t *v, uint64_t block, uint32_t count,
                            const void *buffer);
 
int      extfs_write_blocks_any(extfs_volume_t *v, uint64_t block,
                                uint32_t count, const void *buffer);
static inline int extfs_read_block(extfs_volume_t *v, uint64_t block, void *buf)
{
    return extfs_read_blocks(v, block, 1u, buf);
}
static inline int extfs_write_block(extfs_volume_t *v, uint64_t block,
                                    const void *buf)
{
    return extfs_write_blocks(v, block, 1u, buf);
}
int      extfs_zero_blocks(extfs_volume_t *v, uint64_t block, uint32_t count);
void    *extfs_block_alloc(extfs_volume_t *v);    

void     extfs_gd_get(const extfs_volume_t *v, uint32_t group,
                      extfs_group_desc_t *out);
int      extfs_gd_put(extfs_volume_t *v, uint32_t group,
                      const extfs_group_desc_t *gd);
uint64_t extfs_gd_block_bitmap(const extfs_volume_t *v, const extfs_group_desc_t *gd);
uint64_t extfs_gd_inode_bitmap(const extfs_volume_t *v, const extfs_group_desc_t *gd);
uint64_t extfs_gd_inode_table(const extfs_volume_t *v, const extfs_group_desc_t *gd);
uint32_t extfs_gd_free_blocks(const extfs_volume_t *v, const extfs_group_desc_t *gd);
uint32_t extfs_gd_free_inodes(const extfs_volume_t *v, const extfs_group_desc_t *gd);
uint32_t extfs_gd_used_dirs(const extfs_volume_t *v, const extfs_group_desc_t *gd);
uint32_t extfs_gd_itable_unused(const extfs_volume_t *v, const extfs_group_desc_t *gd);
void     extfs_gd_set_free_blocks(const extfs_volume_t *v, extfs_group_desc_t *gd, uint32_t n);
void     extfs_gd_set_free_inodes(const extfs_volume_t *v, extfs_group_desc_t *gd, uint32_t n);
void     extfs_gd_set_used_dirs(const extfs_volume_t *v, extfs_group_desc_t *gd, uint32_t n);
void     extfs_gd_set_itable_unused(const extfs_volume_t *v, extfs_group_desc_t *gd, uint32_t n);
void     extfs_gd_set_block_bitmap_csum(const extfs_volume_t *v, extfs_group_desc_t *gd,
                                        const uint8_t *bitmap);
void     extfs_gd_set_inode_bitmap_csum(const extfs_volume_t *v, extfs_group_desc_t *gd,
                                        const uint8_t *bitmap);
 


bool     extfs_gd_block_bitmap_csum_ok(const extfs_volume_t *v,
                                       const extfs_group_desc_t *gd, const uint8_t *bitmap);
bool     extfs_gd_inode_bitmap_csum_ok(const extfs_volume_t *v,
                                       const extfs_group_desc_t *gd, const uint8_t *bitmap);
bool     extfs_group_has_super(const extfs_volume_t *v, uint32_t group);
uint32_t extfs_group_base_meta(const extfs_volume_t *v, uint32_t group);
uint64_t extfs_group_first_block(const extfs_volume_t *v, uint32_t group);
uint32_t extfs_group_block_count(const extfs_volume_t *v, uint32_t group);

uint64_t extfs_sb_free_blocks(const extfs_volume_t *v);
void     extfs_sb_set_free_blocks(extfs_volume_t *v, uint64_t n);
int      extfs_sb_write(extfs_volume_t *v);
int      extfs_sb_flush(extfs_volume_t *v);      
int      extfs_begin_write(extfs_volume_t *v);   
int      extfs_sync(extfs_volume_t *v);

 

int      extfs_alloc_blocks(extfs_volume_t *v, uint64_t goal, uint32_t want,
                            uint64_t *out_start, uint32_t *out_count);
int      extfs_free_blocks(extfs_volume_t *v, uint64_t start, uint64_t count);
int      extfs_alloc_inode(extfs_volume_t *v, uint32_t parent_ino, bool is_dir,
                           uint32_t *out_ino);
int      extfs_free_inode(extfs_volume_t *v, uint32_t ino, bool is_dir);

 

int      extfs_inode_read(extfs_volume_t *v, uint32_t ino, extfs_node_t *node);
int      extfs_inode_write(extfs_volume_t *v, extfs_node_t *node);
int      extfs_inode_write_new(extfs_volume_t *v, extfs_node_t *node);
uint32_t extfs_inode_csum_seed(const extfs_volume_t *v, const extfs_node_t *node);
bool     extfs_inode_has_field(const extfs_volume_t *v, const extfs_node_t *node,
                               size_t field_end);

uint64_t extfs_node_size(const extfs_volume_t *v, const extfs_node_t *node);
void     extfs_node_set_size(extfs_volume_t *v, extfs_node_t *node, uint64_t size);
uint64_t extfs_node_file_acl(const extfs_node_t *node);
void     extfs_node_set_file_acl(extfs_node_t *node, uint64_t block);
uint64_t extfs_node_blocks512(const extfs_volume_t *v, const extfs_node_t *node);
void     extfs_node_add_blocks(extfs_volume_t *v, extfs_node_t *node, int64_t fs_blocks);
uint16_t extfs_node_mode(const extfs_node_t *node);
bool     extfs_node_is_dir(const extfs_node_t *node);
bool     extfs_node_is_reg(const extfs_node_t *node);
bool     extfs_node_is_symlink(const extfs_node_t *node);
bool     extfs_node_is_fast_symlink(const extfs_volume_t *v, const extfs_node_t *node);
bool     extfs_node_has_inline(const extfs_node_t *node);
bool     extfs_node_writable(const extfs_volume_t *v, const extfs_node_t *node);
uint32_t extfs_node_uid(const extfs_node_t *node);
uint32_t extfs_node_gid(const extfs_node_t *node);
void     extfs_node_set_owner(extfs_node_t *node, uint32_t uid, uint32_t gid);
void     extfs_node_get_time(const extfs_volume_t *v, const extfs_node_t *node,
                             char which, int64_t *sec, uint32_t *nsec);
void     extfs_node_set_time(const extfs_volume_t *v, extfs_node_t *node,
                             char which, int64_t sec, uint32_t nsec);
void     extfs_node_touch(const extfs_volume_t *v, extfs_node_t *node,
                          bool mtime, bool ctime);
void     extfs_now(int64_t *sec, uint32_t *nsec);

 




int      extfs_bmap(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk,
                    uint64_t *pblk, uint32_t *run, bool *unwritten);
 





int      extfs_bmap_alloc(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk,
                          uint32_t count, uint64_t *pblk, uint32_t *got,
                          bool *fresh);
 
int      extfs_truncate_blocks(extfs_volume_t *v, extfs_node_t *node,
                               uint64_t first);
 
uint64_t extfs_alloc_goal(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk);

int      extfs_inline_load(extfs_volume_t *v, extfs_node_t *node, uint8_t **out,
                           uint32_t *len);    
int      extfs_inline_read(extfs_volume_t *v, extfs_node_t *node, uint64_t off,
                           uint8_t *buf, uint32_t len, uint32_t *got);
int      extfs_xattr_release(extfs_volume_t *v, extfs_node_t *node);

 

void     extfs_ext_init_root(extfs_node_t *node);
int      extfs_ext_map(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk,
                       uint64_t *pblk, uint32_t *run, bool *unwritten);
int      extfs_ext_alloc(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk,
                         uint32_t count, uint64_t *pblk, uint32_t *got,
                         bool *fresh);
int      extfs_ext_truncate(extfs_volume_t *v, extfs_node_t *node, uint64_t first);

 

int      extfs_ind_map(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk,
                       uint64_t *pblk, uint32_t *run);
int      extfs_ind_alloc(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk,
                         uint32_t count, uint64_t *pblk, uint32_t *got,
                         bool *fresh);
int      extfs_ind_truncate(extfs_volume_t *v, extfs_node_t *node, uint64_t first);

 

typedef struct {
    uint32_t ino;
    uint8_t  type;           
    uint8_t  name_len;
    char     name[EXTFS_NAME_LEN + 1];
} extfs_dir_entry_t;

 
typedef struct {
    uint64_t pos;        
    uint64_t lblk;       
    uint8_t *buf;
    uint32_t limit;      
} extfs_dir_iter_t;

uint8_t  extfs_mode_to_ft(uint16_t mode);
void     extfs_dir_iter_init(extfs_dir_iter_t *it, uint64_t pos);
void     extfs_dir_iter_done(extfs_dir_iter_t *it);
 
int      extfs_dir_next(extfs_volume_t *v, extfs_node_t *dir,
                        extfs_dir_iter_t *it, extfs_dir_entry_t *out);
int      extfs_dir_lookup(extfs_volume_t *v, extfs_node_t *dir,
                          const char *name, uint32_t len, uint32_t *out_ino,
                          uint8_t *out_type);
 


int      extfs_dir_add(extfs_volume_t *v, extfs_node_t *dir, const char *name,
                       uint32_t len, uint32_t ino, uint8_t type);
int      extfs_dir_remove(extfs_volume_t *v, extfs_node_t *dir,
                          const char *name, uint32_t len);
int      extfs_dir_set_parent(extfs_volume_t *v, extfs_node_t *dir,
                              uint32_t parent_ino);
int      extfs_dir_is_empty(extfs_volume_t *v, extfs_node_t *dir, bool *empty);
int      extfs_dir_create_block(extfs_volume_t *v, extfs_node_t *dir,
                                uint32_t parent_ino);
uint32_t extfs_dx_hash(const extfs_volume_t *v, uint8_t version,
                       const char *name, uint32_t len, uint32_t *minor);
void     extfs_dirent_set_tail(const extfs_volume_t *v, const extfs_node_t *dir,
                               uint8_t *block);

 

int      extfs_journal_recover(extfs_volume_t *v);
