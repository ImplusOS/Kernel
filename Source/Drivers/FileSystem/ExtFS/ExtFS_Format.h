#pragma once

 







#include <stdint.h>
#include <stddef.h>

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "ExtFS reads the little-endian ext2/3/4 structures in place"
#endif

#define EXTFS_SUPER_OFFSET          1024u
#define EXTFS_SUPER_SIZE            1024u
#define EXTFS_SUPER_MAGIC           0xEF53u

#define EXTFS_ROOT_INO              2u
#define EXTFS_GOOD_OLD_FIRST_INO    11u
#define EXTFS_GOOD_OLD_INODE_SIZE   128u
#define EXTFS_GOOD_OLD_REV          0u
#define EXTFS_DYNAMIC_REV           1u
#define EXTFS_MIN_BLOCK_LOG         10u    
#define EXTFS_MAX_BLOCK_LOG         16u    
#define EXTFS_N_BLOCKS              15u    
#define EXTFS_NDIR_BLOCKS           12u
#define EXTFS_IND_BLOCK             12u
#define EXTFS_DIND_BLOCK            13u
#define EXTFS_TIND_BLOCK            14u
#define EXTFS_LINK_MAX              65000u
#define EXTFS_NAME_LEN              255u

 
#define EXTFS_VALID_FS              0x0001u
#define EXTFS_ERROR_FS              0x0002u
#define EXTFS_ORPHAN_FS             0x0004u

 
#define EXTFS_FLAGS_SIGNED_HASH     0x0001u
#define EXTFS_FLAGS_UNSIGNED_HASH   0x0002u

 
#define EXTFS_COMPAT_DIR_PREALLOC   0x0001u
#define EXTFS_COMPAT_IMAGIC_INODES  0x0002u
#define EXTFS_COMPAT_HAS_JOURNAL    0x0004u
#define EXTFS_COMPAT_EXT_ATTR       0x0008u
#define EXTFS_COMPAT_RESIZE_INODE   0x0010u
#define EXTFS_COMPAT_DIR_INDEX      0x0020u
#define EXTFS_COMPAT_SPARSE_SUPER2  0x0200u
#define EXTFS_COMPAT_FAST_COMMIT    0x0400u
#define EXTFS_COMPAT_ORPHAN_FILE    0x1000u

 
#define EXTFS_INCOMPAT_COMPRESSION  0x00001u
#define EXTFS_INCOMPAT_FILETYPE     0x00002u
#define EXTFS_INCOMPAT_RECOVER      0x00004u
#define EXTFS_INCOMPAT_JOURNAL_DEV  0x00008u
#define EXTFS_INCOMPAT_META_BG      0x00010u
#define EXTFS_INCOMPAT_EXTENTS      0x00040u
#define EXTFS_INCOMPAT_64BIT        0x00080u
#define EXTFS_INCOMPAT_MMP          0x00100u
#define EXTFS_INCOMPAT_FLEX_BG      0x00200u
#define EXTFS_INCOMPAT_EA_INODE     0x00400u
#define EXTFS_INCOMPAT_DIRDATA      0x01000u
#define EXTFS_INCOMPAT_CSUM_SEED    0x02000u
#define EXTFS_INCOMPAT_LARGEDIR     0x04000u
#define EXTFS_INCOMPAT_INLINE_DATA  0x08000u
#define EXTFS_INCOMPAT_ENCRYPT      0x10000u
#define EXTFS_INCOMPAT_CASEFOLD     0x20000u

 
#define EXTFS_RO_COMPAT_SPARSE_SUPER   0x0001u
#define EXTFS_RO_COMPAT_LARGE_FILE     0x0002u
#define EXTFS_RO_COMPAT_BTREE_DIR      0x0004u
#define EXTFS_RO_COMPAT_HUGE_FILE      0x0008u
#define EXTFS_RO_COMPAT_GDT_CSUM       0x0010u
#define EXTFS_RO_COMPAT_DIR_NLINK      0x0020u
#define EXTFS_RO_COMPAT_EXTRA_ISIZE    0x0040u
#define EXTFS_RO_COMPAT_QUOTA          0x0100u
#define EXTFS_RO_COMPAT_BIGALLOC       0x0200u
#define EXTFS_RO_COMPAT_METADATA_CSUM  0x0400u
#define EXTFS_RO_COMPAT_READONLY       0x1000u
#define EXTFS_RO_COMPAT_PROJECT        0x2000u
#define EXTFS_RO_COMPAT_SHARED_BLOCKS  0x4000u
#define EXTFS_RO_COMPAT_VERITY         0x8000u
#define EXTFS_RO_COMPAT_ORPHAN_PRESENT 0x10000u

 
#define EXTFS_INCOMPAT_SUPPORTED                                              \
    (EXTFS_INCOMPAT_FILETYPE | EXTFS_INCOMPAT_RECOVER |                       \
     EXTFS_INCOMPAT_META_BG | EXTFS_INCOMPAT_EXTENTS | EXTFS_INCOMPAT_64BIT | \
     EXTFS_INCOMPAT_MMP | EXTFS_INCOMPAT_FLEX_BG | EXTFS_INCOMPAT_EA_INODE |  \
     EXTFS_INCOMPAT_CSUM_SEED | EXTFS_INCOMPAT_LARGEDIR |                     \
     EXTFS_INCOMPAT_INLINE_DATA | EXTFS_INCOMPAT_ENCRYPT |                    \
     EXTFS_INCOMPAT_CASEFOLD)
 


#define EXTFS_INCOMPAT_WRITABLE                                               \
    (EXTFS_INCOMPAT_FILETYPE | EXTFS_INCOMPAT_RECOVER |                       \
     EXTFS_INCOMPAT_META_BG | EXTFS_INCOMPAT_EXTENTS | EXTFS_INCOMPAT_64BIT | \
     EXTFS_INCOMPAT_FLEX_BG | EXTFS_INCOMPAT_CSUM_SEED |                      \
     EXTFS_INCOMPAT_LARGEDIR | EXTFS_INCOMPAT_INLINE_DATA)
#define EXTFS_RO_COMPAT_WRITABLE                                              \
    (EXTFS_RO_COMPAT_SPARSE_SUPER | EXTFS_RO_COMPAT_LARGE_FILE |              \
     EXTFS_RO_COMPAT_BTREE_DIR | EXTFS_RO_COMPAT_HUGE_FILE |                  \
     EXTFS_RO_COMPAT_GDT_CSUM | EXTFS_RO_COMPAT_DIR_NLINK |                   \
     EXTFS_RO_COMPAT_EXTRA_ISIZE | EXTFS_RO_COMPAT_METADATA_CSUM)

typedef struct __attribute__((packed)) {
    uint32_t s_inodes_count;             
    uint32_t s_blocks_count_lo;          
    uint32_t s_r_blocks_count_lo;        
    uint32_t s_free_blocks_count_lo;     
    uint32_t s_free_inodes_count;        
    uint32_t s_first_data_block;         
    uint32_t s_log_block_size;           
    uint32_t s_log_cluster_size;         
    uint32_t s_blocks_per_group;         
    uint32_t s_clusters_per_group;       
    uint32_t s_inodes_per_group;         
    uint32_t s_mtime;                    
    uint32_t s_wtime;                    
    uint16_t s_mnt_count;                
    int16_t  s_max_mnt_count;            
    uint16_t s_magic;                    
    uint16_t s_state;                    
    uint16_t s_errors;                   
    uint16_t s_minor_rev_level;          
    uint32_t s_lastcheck;                
    uint32_t s_checkinterval;            
    uint32_t s_creator_os;               
    uint32_t s_rev_level;                
    uint16_t s_def_resuid;               
    uint16_t s_def_resgid;               
    uint32_t s_first_ino;                
    uint16_t s_inode_size;               
    uint16_t s_block_group_nr;           
    uint32_t s_feature_compat;           
    uint32_t s_feature_incompat;         
    uint32_t s_feature_ro_compat;        
    uint8_t  s_uuid[16];                 
    char     s_volume_name[16];          
    char     s_last_mounted[64];         
    uint32_t s_algorithm_usage_bitmap;   
    uint8_t  s_prealloc_blocks;          
    uint8_t  s_prealloc_dir_blocks;      
    uint16_t s_reserved_gdt_blocks;      
    uint8_t  s_journal_uuid[16];         
    uint32_t s_journal_inum;             
    uint32_t s_journal_dev;              
    uint32_t s_last_orphan;              
    uint32_t s_hash_seed[4];             
    uint8_t  s_def_hash_version;         
    uint8_t  s_jnl_backup_type;          
    uint16_t s_desc_size;                
    uint32_t s_default_mount_opts;       
    uint32_t s_first_meta_bg;            
    uint32_t s_mkfs_time;                
    uint32_t s_jnl_blocks[17];           
    uint32_t s_blocks_count_hi;          
    uint32_t s_r_blocks_count_hi;        
    uint32_t s_free_blocks_count_hi;     
    uint16_t s_min_extra_isize;          
    uint16_t s_want_extra_isize;         
    uint32_t s_flags;                    
    uint16_t s_raid_stride;              
    uint16_t s_mmp_update_interval;      
    uint64_t s_mmp_block;                
    uint32_t s_raid_stripe_width;        
    uint8_t  s_log_groups_per_flex;      
    uint8_t  s_checksum_type;            
    uint8_t  s_encryption_level;         
    uint8_t  s_reserved_pad;             
    uint64_t s_kbytes_written;           
    uint32_t s_snapshot_inum;            
    uint32_t s_snapshot_id;              
    uint64_t s_snapshot_r_blocks_count;  
    uint32_t s_snapshot_list;            
    uint32_t s_error_count;              
    uint32_t s_first_error_time;         
    uint32_t s_first_error_ino;          
    uint64_t s_first_error_block;        
    uint8_t  s_first_error_func[32];     
    uint32_t s_first_error_line;         
    uint32_t s_last_error_time;          
    uint32_t s_last_error_ino;           
    uint32_t s_last_error_line;          
    uint64_t s_last_error_block;         
    uint8_t  s_last_error_func[32];      
    uint8_t  s_mount_opts[64];           
    uint32_t s_usr_quota_inum;           
    uint32_t s_grp_quota_inum;           
    uint32_t s_overhead_clusters;        
    uint32_t s_backup_bgs[2];            
    uint8_t  s_encrypt_algos[4];         
    uint8_t  s_encrypt_pw_salt[16];      
    uint32_t s_lpf_ino;                  
    uint32_t s_prj_quota_inum;           
    uint32_t s_checksum_seed;            
    uint8_t  s_wtime_hi;                 
    uint8_t  s_mtime_hi;                 
    uint8_t  s_mkfs_time_hi;             
    uint8_t  s_lastcheck_hi;             
    uint8_t  s_first_error_time_hi;      
    uint8_t  s_last_error_time_hi;       
    uint8_t  s_first_error_errcode;      
    uint8_t  s_last_error_errcode;       
    uint16_t s_encoding;                 
    uint16_t s_encoding_flags;           
    uint32_t s_orphan_file_inum;         
    uint32_t s_reserved[94];             
    uint32_t s_checksum;                 
} extfs_super_t;

_Static_assert(sizeof(extfs_super_t) == EXTFS_SUPER_SIZE, "ext superblock");

 

typedef struct __attribute__((packed)) {
    uint32_t bg_block_bitmap_lo;         
    uint32_t bg_inode_bitmap_lo;         
    uint32_t bg_inode_table_lo;          
    uint16_t bg_free_blocks_count_lo;    
    uint16_t bg_free_inodes_count_lo;    
    uint16_t bg_used_dirs_count_lo;      
    uint16_t bg_flags;                   
    uint32_t bg_exclude_bitmap_lo;       
    uint16_t bg_block_bitmap_csum_lo;    
    uint16_t bg_inode_bitmap_csum_lo;    
    uint16_t bg_itable_unused_lo;        
    uint16_t bg_checksum;                
    uint32_t bg_block_bitmap_hi;         
    uint32_t bg_inode_bitmap_hi;         
    uint32_t bg_inode_table_hi;          
    uint16_t bg_free_blocks_count_hi;    
    uint16_t bg_free_inodes_count_hi;    
    uint16_t bg_used_dirs_count_hi;      
    uint16_t bg_itable_unused_hi;        
    uint32_t bg_exclude_bitmap_hi;       
    uint16_t bg_block_bitmap_csum_hi;    
    uint16_t bg_inode_bitmap_csum_hi;    
    uint32_t bg_reserved;                
} extfs_group_desc_t;

_Static_assert(sizeof(extfs_group_desc_t) == 64, "ext group descriptor");

#define EXTFS_DESC_SIZE_MIN         32u
#define EXTFS_DESC_SIZE_64BIT       64u
#define EXTFS_GD_CHECKSUM_OFFSET    0x1Eu
#define EXTFS_GD_BLOCK_CSUM_HI_END  0x3Au
#define EXTFS_GD_INODE_CSUM_HI_END  0x3Cu

 
#define EXTFS_BG_INODE_UNINIT       0x0001u
#define EXTFS_BG_BLOCK_UNINIT       0x0002u
#define EXTFS_BG_INODE_ZEROED       0x0004u

 

typedef struct __attribute__((packed)) {
    uint16_t i_mode;                     
    uint16_t i_uid;                      
    uint32_t i_size_lo;                  
    uint32_t i_atime;                    
    uint32_t i_ctime;                    
    uint32_t i_mtime;                    
    uint32_t i_dtime;                    
    uint16_t i_gid;                      
    uint16_t i_links_count;              
    uint32_t i_blocks_lo;                
    uint32_t i_flags;                    
    uint32_t i_version;                  
    uint32_t i_block[EXTFS_N_BLOCKS];    
    uint32_t i_generation;               
    uint32_t i_file_acl_lo;              
    uint32_t i_size_high;                
    uint32_t i_obso_faddr;               
    uint16_t i_blocks_high;              
    uint16_t i_file_acl_high;            
    uint16_t i_uid_high;                 
    uint16_t i_gid_high;                 
    uint16_t i_checksum_lo;              
    uint16_t i_reserved;                 
    uint16_t i_extra_isize;              
    uint16_t i_checksum_hi;              
    uint32_t i_ctime_extra;              
    uint32_t i_mtime_extra;              
    uint32_t i_atime_extra;              
    uint32_t i_crtime;                   
    uint32_t i_crtime_extra;             
    uint32_t i_version_hi;               
    uint32_t i_projid;                   
} extfs_inode_t;

_Static_assert(sizeof(extfs_inode_t) == 160, "ext inode");

 
#define EXTFS_INODE_EXTRA_NEW       32u

 
#define EXTFS_S_IFMT                0xF000u
#define EXTFS_S_IFSOCK              0xC000u
#define EXTFS_S_IFLNK               0xA000u
#define EXTFS_S_IFREG               0x8000u
#define EXTFS_S_IFBLK               0x6000u
#define EXTFS_S_IFDIR               0x4000u
#define EXTFS_S_IFCHR               0x2000u
#define EXTFS_S_IFIFO               0x1000u
#define EXTFS_S_PERM                0x0FFFu

 
#define EXTFS_SECRM_FL              0x00000001u
#define EXTFS_COMPR_FL              0x00000004u
#define EXTFS_IMMUTABLE_FL          0x00000010u
#define EXTFS_APPEND_FL             0x00000020u
#define EXTFS_INDEX_FL              0x00001000u
#define EXTFS_JOURNAL_DATA_FL       0x00004000u
#define EXTFS_ENCRYPT_FL            0x00000800u
#define EXTFS_HUGE_FILE_FL          0x00040000u
#define EXTFS_EXTENTS_FL            0x00080000u
#define EXTFS_VERITY_FL             0x00100000u
#define EXTFS_EA_INODE_FL           0x00200000u
#define EXTFS_INLINE_DATA_FL        0x10000000u
#define EXTFS_CASEFOLD_FL           0x40000000u

 
#define EXTFS_EXT_MAGIC             0xF30Au
#define EXTFS_EXT_INIT_MAX_LEN      32768u
#define EXTFS_EXT_MAX_DEPTH         5u

typedef struct __attribute__((packed)) {
    uint16_t eh_magic;
    uint16_t eh_entries;
    uint16_t eh_max;
    uint16_t eh_depth;
    uint32_t eh_generation;
} extfs_extent_header_t;

typedef struct __attribute__((packed)) {
    uint32_t ee_block;       
    uint16_t ee_len;         
    uint16_t ee_start_hi;
    uint32_t ee_start_lo;
} extfs_extent_t;

typedef struct __attribute__((packed)) {
    uint32_t ei_block;       
    uint32_t ei_leaf_lo;
    uint16_t ei_leaf_hi;
    uint16_t ei_unused;
} extfs_extent_idx_t;

typedef struct __attribute__((packed)) {
    uint32_t et_checksum;
} extfs_extent_tail_t;

 

typedef struct __attribute__((packed)) {
    uint32_t inode;
    uint16_t rec_len;
    uint8_t  name_len;
    uint8_t  file_type;
    char     name[];
} extfs_dirent_t;

#define EXTFS_DIRENT_HEADER         8u
#define EXTFS_DIRENT_TAIL_SIZE      12u
#define EXTFS_DIRENT_TAIL_FT        0xDEu
#define EXTFS_DIR_REC_LEN(n)        (((uint32_t)(n) + 8u + 3u) & ~3u)

 
#define EXTFS_FT_UNKNOWN            0u
#define EXTFS_FT_REG_FILE           1u
#define EXTFS_FT_DIR                2u
#define EXTFS_FT_CHRDEV             3u
#define EXTFS_FT_BLKDEV             4u
#define EXTFS_FT_FIFO               5u
#define EXTFS_FT_SOCK               6u
#define EXTFS_FT_SYMLINK            7u

 

typedef struct __attribute__((packed)) {
    uint32_t reserved_zero;
    uint8_t  hash_version;
    uint8_t  info_length;    
    uint8_t  indirect_levels;
    uint8_t  unused_flags;
} extfs_dx_root_info_t;

typedef struct __attribute__((packed)) {
    uint16_t limit;
    uint16_t count;
} extfs_dx_countlimit_t;

typedef struct __attribute__((packed)) {
    uint32_t hash;
    uint32_t block;          
} extfs_dx_entry_t;

typedef struct __attribute__((packed)) {
    uint32_t dt_reserved;
    uint32_t dt_checksum;
} extfs_dx_tail_t;

#define EXTFS_DX_ROOT_INFO_OFFSET   0x18u
#define EXTFS_DX_ROOT_ENTRIES       0x20u
#define EXTFS_DX_NODE_ENTRIES       0x08u

#define EXTFS_DX_HASH_LEGACY            0u
#define EXTFS_DX_HASH_HALF_MD4          1u
#define EXTFS_DX_HASH_TEA               2u
#define EXTFS_DX_HASH_LEGACY_UNSIGNED   3u
#define EXTFS_DX_HASH_HALF_MD4_UNSIGNED 4u
#define EXTFS_DX_HASH_TEA_UNSIGNED      5u
#define EXTFS_DX_HASH_SIPHASH           6u

 
#define EXTFS_XATTR_MAGIC           0xEA020000u

typedef struct __attribute__((packed)) {
    uint32_t h_magic;
    uint32_t h_refcount;
    uint32_t h_blocks;
    uint32_t h_hash;
    uint32_t h_checksum;
    uint32_t h_reserved[3];
} extfs_xattr_header_t;

typedef struct __attribute__((packed)) {
    uint8_t  e_name_len;
    uint8_t  e_name_index;
    uint16_t e_value_offs;
    uint32_t e_value_inum;
    uint32_t e_value_size;
    uint32_t e_hash;
    char     e_name[];
} extfs_xattr_entry_t;

#define EXTFS_XATTR_INDEX_SYSTEM    7u
#define EXTFS_XATTR_ENTRY_SIZE(n)   (((uint32_t)(n) + 16u + 3u) & ~3u)

 
#define JBD2_MAGIC                  0xC03B3998u
#define JBD2_DESCRIPTOR_BLOCK       1u
#define JBD2_COMMIT_BLOCK           2u
#define JBD2_SUPERBLOCK_V1          3u
#define JBD2_SUPERBLOCK_V2          4u
#define JBD2_REVOKE_BLOCK           5u

#define JBD2_FEATURE_COMPAT_CHECKSUM        0x01u
#define JBD2_FEATURE_INCOMPAT_REVOKE        0x01u
#define JBD2_FEATURE_INCOMPAT_64BIT         0x02u
#define JBD2_FEATURE_INCOMPAT_ASYNC_COMMIT  0x04u
#define JBD2_FEATURE_INCOMPAT_CSUM_V2       0x08u
#define JBD2_FEATURE_INCOMPAT_CSUM_V3       0x10u
#define JBD2_FEATURE_INCOMPAT_FAST_COMMIT   0x20u

 
#define JBD2_FLAG_ESCAPE            0x1u
#define JBD2_FLAG_SAME_UUID         0x2u
#define JBD2_FLAG_DELETED           0x4u
#define JBD2_FLAG_LAST_TAG          0x8u

typedef struct __attribute__((packed)) {
    uint32_t h_magic;
    uint32_t h_blocktype;
    uint32_t h_sequence;
} jbd2_header_t;

typedef struct __attribute__((packed)) {
    jbd2_header_t s_header;              
    uint32_t s_blocksize;                
    uint32_t s_maxlen;                   
    uint32_t s_first;                    
    uint32_t s_sequence;                 
    uint32_t s_start;                    
    int32_t  s_errno;                    
    uint32_t s_feature_compat;           
    uint32_t s_feature_incompat;         
    uint32_t s_feature_ro_compat;        
    uint8_t  s_uuid[16];                 
    uint32_t s_nr_users;                 
    uint32_t s_dynsuper;                 
    uint32_t s_max_transaction;          
    uint32_t s_max_trans_data;           
    uint8_t  s_checksum_type;            
    uint8_t  s_padding2[3];              
    uint32_t s_num_fc_blks;              
    uint32_t s_head;                     
    uint32_t s_padding[40];              
    uint32_t s_checksum;                 
    uint8_t  s_users[16 * 48];           
} jbd2_super_t;

_Static_assert(sizeof(jbd2_super_t) == 1024, "jbd2 superblock");

static inline uint32_t extfs_be32(uint32_t v)
{
    return __builtin_bswap32(v);
}

static inline uint16_t extfs_be16(uint16_t v)
{
    return __builtin_bswap16(v);
}
