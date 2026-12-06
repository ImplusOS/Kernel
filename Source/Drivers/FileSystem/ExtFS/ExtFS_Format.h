#pragma once

/*
 * On-disk format of the second extended filesystem and its descendants
 * (ext2, ext3, ext4), as Linux (fs/ext4/ext4.h, ext4_extents.h, namei.c),
 * e2fsprogs (lib/ext2fs/ext2_fs.h) and the JBD2 journal (include/linux/jbd2.h)
 * define it. ext2/3/4 structures are little-endian and read in place; the
 * journal's are big-endian (extfs_be32()).
 */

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
#define EXTFS_MIN_BLOCK_LOG         10u   /* 1 KiB  */
#define EXTFS_MAX_BLOCK_LOG         16u   /* 64 KiB */
#define EXTFS_N_BLOCKS              15u   /* i_block[] words */
#define EXTFS_NDIR_BLOCKS           12u
#define EXTFS_IND_BLOCK             12u
#define EXTFS_DIND_BLOCK            13u
#define EXTFS_TIND_BLOCK            14u
#define EXTFS_LINK_MAX              65000u
#define EXTFS_NAME_LEN              255u

/* s_state */
#define EXTFS_VALID_FS              0x0001u
#define EXTFS_ERROR_FS              0x0002u
#define EXTFS_ORPHAN_FS             0x0004u

/* s_flags */
#define EXTFS_FLAGS_SIGNED_HASH     0x0001u
#define EXTFS_FLAGS_UNSIGNED_HASH   0x0002u

/* s_feature_compat */
#define EXTFS_COMPAT_DIR_PREALLOC   0x0001u
#define EXTFS_COMPAT_IMAGIC_INODES  0x0002u
#define EXTFS_COMPAT_HAS_JOURNAL    0x0004u
#define EXTFS_COMPAT_EXT_ATTR       0x0008u
#define EXTFS_COMPAT_RESIZE_INODE   0x0010u
#define EXTFS_COMPAT_DIR_INDEX      0x0020u
#define EXTFS_COMPAT_SPARSE_SUPER2  0x0200u
#define EXTFS_COMPAT_FAST_COMMIT    0x0400u
#define EXTFS_COMPAT_ORPHAN_FILE    0x1000u

/* s_feature_incompat */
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

/* s_feature_ro_compat */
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

/* Features this driver understands well enough to mount at all... */
#define EXTFS_INCOMPAT_SUPPORTED                                              \
    (EXTFS_INCOMPAT_FILETYPE | EXTFS_INCOMPAT_RECOVER |                       \
     EXTFS_INCOMPAT_META_BG | EXTFS_INCOMPAT_EXTENTS | EXTFS_INCOMPAT_64BIT | \
     EXTFS_INCOMPAT_MMP | EXTFS_INCOMPAT_FLEX_BG | EXTFS_INCOMPAT_EA_INODE |  \
     EXTFS_INCOMPAT_CSUM_SEED | EXTFS_INCOMPAT_LARGEDIR |                     \
     EXTFS_INCOMPAT_INLINE_DATA | EXTFS_INCOMPAT_ENCRYPT |                    \
     EXTFS_INCOMPAT_CASEFOLD)
/* ...and the subset it can also write to. RECOVER is cleared by replaying
 * the journal first; INLINE_DATA volumes are writable, their inline inodes
 * are not (extfs_node_writable()). */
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
    uint32_t s_inodes_count;            /* 0x000 */
    uint32_t s_blocks_count_lo;         /* 0x004 */
    uint32_t s_r_blocks_count_lo;       /* 0x008 */
    uint32_t s_free_blocks_count_lo;    /* 0x00C */
    uint32_t s_free_inodes_count;       /* 0x010 */
    uint32_t s_first_data_block;        /* 0x014 */
    uint32_t s_log_block_size;          /* 0x018 */
    uint32_t s_log_cluster_size;        /* 0x01C */
    uint32_t s_blocks_per_group;        /* 0x020 */
    uint32_t s_clusters_per_group;      /* 0x024 */
    uint32_t s_inodes_per_group;        /* 0x028 */
    uint32_t s_mtime;                   /* 0x02C */
    uint32_t s_wtime;                   /* 0x030 */
    uint16_t s_mnt_count;               /* 0x034 */
    int16_t  s_max_mnt_count;           /* 0x036 */
    uint16_t s_magic;                   /* 0x038 */
    uint16_t s_state;                   /* 0x03A */
    uint16_t s_errors;                  /* 0x03C */
    uint16_t s_minor_rev_level;         /* 0x03E */
    uint32_t s_lastcheck;               /* 0x040 */
    uint32_t s_checkinterval;           /* 0x044 */
    uint32_t s_creator_os;              /* 0x048 */
    uint32_t s_rev_level;               /* 0x04C */
    uint16_t s_def_resuid;              /* 0x050 */
    uint16_t s_def_resgid;              /* 0x052 */
    uint32_t s_first_ino;               /* 0x054 */
    uint16_t s_inode_size;              /* 0x058 */
    uint16_t s_block_group_nr;          /* 0x05A */
    uint32_t s_feature_compat;          /* 0x05C */
    uint32_t s_feature_incompat;        /* 0x060 */
    uint32_t s_feature_ro_compat;       /* 0x064 */
    uint8_t  s_uuid[16];                /* 0x068 */
    char     s_volume_name[16];         /* 0x078 */
    char     s_last_mounted[64];        /* 0x088 */
    uint32_t s_algorithm_usage_bitmap;  /* 0x0C8 */
    uint8_t  s_prealloc_blocks;         /* 0x0CC */
    uint8_t  s_prealloc_dir_blocks;     /* 0x0CD */
    uint16_t s_reserved_gdt_blocks;     /* 0x0CE */
    uint8_t  s_journal_uuid[16];        /* 0x0D0 */
    uint32_t s_journal_inum;            /* 0x0E0 */
    uint32_t s_journal_dev;             /* 0x0E4 */
    uint32_t s_last_orphan;             /* 0x0E8 */
    uint32_t s_hash_seed[4];            /* 0x0EC */
    uint8_t  s_def_hash_version;        /* 0x0FC */
    uint8_t  s_jnl_backup_type;         /* 0x0FD */
    uint16_t s_desc_size;               /* 0x0FE */
    uint32_t s_default_mount_opts;      /* 0x100 */
    uint32_t s_first_meta_bg;           /* 0x104 */
    uint32_t s_mkfs_time;               /* 0x108 */
    uint32_t s_jnl_blocks[17];          /* 0x10C */
    uint32_t s_blocks_count_hi;         /* 0x150 */
    uint32_t s_r_blocks_count_hi;       /* 0x154 */
    uint32_t s_free_blocks_count_hi;    /* 0x158 */
    uint16_t s_min_extra_isize;         /* 0x15C */
    uint16_t s_want_extra_isize;        /* 0x15E */
    uint32_t s_flags;                   /* 0x160 */
    uint16_t s_raid_stride;             /* 0x164 */
    uint16_t s_mmp_update_interval;     /* 0x166 */
    uint64_t s_mmp_block;               /* 0x168 */
    uint32_t s_raid_stripe_width;       /* 0x170 */
    uint8_t  s_log_groups_per_flex;     /* 0x174 */
    uint8_t  s_checksum_type;           /* 0x175 */
    uint8_t  s_encryption_level;        /* 0x176 */
    uint8_t  s_reserved_pad;            /* 0x177 */
    uint64_t s_kbytes_written;          /* 0x178 */
    uint32_t s_snapshot_inum;           /* 0x180 */
    uint32_t s_snapshot_id;             /* 0x184 */
    uint64_t s_snapshot_r_blocks_count; /* 0x188 */
    uint32_t s_snapshot_list;           /* 0x190 */
    uint32_t s_error_count;             /* 0x194 */
    uint32_t s_first_error_time;        /* 0x198 */
    uint32_t s_first_error_ino;         /* 0x19C */
    uint64_t s_first_error_block;       /* 0x1A0 */
    uint8_t  s_first_error_func[32];    /* 0x1A8 */
    uint32_t s_first_error_line;        /* 0x1C8 */
    uint32_t s_last_error_time;         /* 0x1CC */
    uint32_t s_last_error_ino;          /* 0x1D0 */
    uint32_t s_last_error_line;         /* 0x1D4 */
    uint64_t s_last_error_block;        /* 0x1D8 */
    uint8_t  s_last_error_func[32];     /* 0x1E0 */
    uint8_t  s_mount_opts[64];          /* 0x200 */
    uint32_t s_usr_quota_inum;          /* 0x240 */
    uint32_t s_grp_quota_inum;          /* 0x244 */
    uint32_t s_overhead_clusters;       /* 0x248 */
    uint32_t s_backup_bgs[2];           /* 0x24C */
    uint8_t  s_encrypt_algos[4];        /* 0x254 */
    uint8_t  s_encrypt_pw_salt[16];     /* 0x258 */
    uint32_t s_lpf_ino;                 /* 0x268 */
    uint32_t s_prj_quota_inum;          /* 0x26C */
    uint32_t s_checksum_seed;           /* 0x270 */
    uint8_t  s_wtime_hi;                /* 0x274 */
    uint8_t  s_mtime_hi;                /* 0x275 */
    uint8_t  s_mkfs_time_hi;            /* 0x276 */
    uint8_t  s_lastcheck_hi;            /* 0x277 */
    uint8_t  s_first_error_time_hi;     /* 0x278 */
    uint8_t  s_last_error_time_hi;      /* 0x279 */
    uint8_t  s_first_error_errcode;     /* 0x27A */
    uint8_t  s_last_error_errcode;      /* 0x27B */
    uint16_t s_encoding;                /* 0x27C */
    uint16_t s_encoding_flags;          /* 0x27E */
    uint32_t s_orphan_file_inum;        /* 0x280 */
    uint32_t s_reserved[94];            /* 0x284 */
    uint32_t s_checksum;                /* 0x3FC */
} extfs_super_t;

_Static_assert(sizeof(extfs_super_t) == EXTFS_SUPER_SIZE, "ext superblock");

/* Group descriptor. Only the first s_desc_size bytes exist on disk: 32 for
 * a volume without the 64bit feature, in which case every *_hi is zero. */
typedef struct __attribute__((packed)) {
    uint32_t bg_block_bitmap_lo;        /* 0x00 */
    uint32_t bg_inode_bitmap_lo;        /* 0x04 */
    uint32_t bg_inode_table_lo;         /* 0x08 */
    uint16_t bg_free_blocks_count_lo;   /* 0x0C */
    uint16_t bg_free_inodes_count_lo;   /* 0x0E */
    uint16_t bg_used_dirs_count_lo;     /* 0x10 */
    uint16_t bg_flags;                  /* 0x12 */
    uint32_t bg_exclude_bitmap_lo;      /* 0x14 */
    uint16_t bg_block_bitmap_csum_lo;   /* 0x18 */
    uint16_t bg_inode_bitmap_csum_lo;   /* 0x1A */
    uint16_t bg_itable_unused_lo;       /* 0x1C */
    uint16_t bg_checksum;               /* 0x1E */
    uint32_t bg_block_bitmap_hi;        /* 0x20 */
    uint32_t bg_inode_bitmap_hi;        /* 0x24 */
    uint32_t bg_inode_table_hi;         /* 0x28 */
    uint16_t bg_free_blocks_count_hi;   /* 0x2C */
    uint16_t bg_free_inodes_count_hi;   /* 0x2E */
    uint16_t bg_used_dirs_count_hi;     /* 0x30 */
    uint16_t bg_itable_unused_hi;       /* 0x32 */
    uint32_t bg_exclude_bitmap_hi;      /* 0x34 */
    uint16_t bg_block_bitmap_csum_hi;   /* 0x38 */
    uint16_t bg_inode_bitmap_csum_hi;   /* 0x3A */
    uint32_t bg_reserved;               /* 0x3C */
} extfs_group_desc_t;

_Static_assert(sizeof(extfs_group_desc_t) == 64, "ext group descriptor");

#define EXTFS_DESC_SIZE_MIN         32u
#define EXTFS_DESC_SIZE_64BIT       64u
#define EXTFS_GD_CHECKSUM_OFFSET    0x1Eu
#define EXTFS_GD_BLOCK_CSUM_HI_END  0x3Au
#define EXTFS_GD_INODE_CSUM_HI_END  0x3Cu

/* bg_flags */
#define EXTFS_BG_INODE_UNINIT       0x0001u
#define EXTFS_BG_BLOCK_UNINIT       0x0002u
#define EXTFS_BG_INODE_ZEROED       0x0004u

/* The inode as far as this driver reads it: the 128-byte base plus the
 * extra fields of a large inode, present when i_extra_isize covers them. */
typedef struct __attribute__((packed)) {
    uint16_t i_mode;                    /* 0x00 */
    uint16_t i_uid;                     /* 0x02 */
    uint32_t i_size_lo;                 /* 0x04 */
    uint32_t i_atime;                   /* 0x08 */
    uint32_t i_ctime;                   /* 0x0C */
    uint32_t i_mtime;                   /* 0x10 */
    uint32_t i_dtime;                   /* 0x14 */
    uint16_t i_gid;                     /* 0x18 */
    uint16_t i_links_count;             /* 0x1A */
    uint32_t i_blocks_lo;               /* 0x1C */
    uint32_t i_flags;                   /* 0x20 */
    uint32_t i_version;                 /* 0x24 (osd1) */
    uint32_t i_block[EXTFS_N_BLOCKS];   /* 0x28 */
    uint32_t i_generation;              /* 0x64 */
    uint32_t i_file_acl_lo;             /* 0x68 */
    uint32_t i_size_high;               /* 0x6C */
    uint32_t i_obso_faddr;              /* 0x70 */
    uint16_t i_blocks_high;             /* 0x74 (osd2) */
    uint16_t i_file_acl_high;           /* 0x76 */
    uint16_t i_uid_high;                /* 0x78 */
    uint16_t i_gid_high;                /* 0x7A */
    uint16_t i_checksum_lo;             /* 0x7C */
    uint16_t i_reserved;                /* 0x7E */
    uint16_t i_extra_isize;             /* 0x80 */
    uint16_t i_checksum_hi;             /* 0x82 */
    uint32_t i_ctime_extra;             /* 0x84 */
    uint32_t i_mtime_extra;             /* 0x88 */
    uint32_t i_atime_extra;             /* 0x8C */
    uint32_t i_crtime;                  /* 0x90 */
    uint32_t i_crtime_extra;            /* 0x94 */
    uint32_t i_version_hi;              /* 0x98 */
    uint32_t i_projid;                  /* 0x9C */
} extfs_inode_t;

_Static_assert(sizeof(extfs_inode_t) == 160, "ext inode");

/* i_extra_isize Linux gives a new inode: every field above. */
#define EXTFS_INODE_EXTRA_NEW       32u

/* i_mode */
#define EXTFS_S_IFMT                0xF000u
#define EXTFS_S_IFSOCK              0xC000u
#define EXTFS_S_IFLNK               0xA000u
#define EXTFS_S_IFREG               0x8000u
#define EXTFS_S_IFBLK               0x6000u
#define EXTFS_S_IFDIR               0x4000u
#define EXTFS_S_IFCHR               0x2000u
#define EXTFS_S_IFIFO               0x1000u
#define EXTFS_S_PERM                0x0FFFu

/* i_flags */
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

/* Extent tree (i_block[] when EXTFS_EXTENTS_FL, and every tree block). */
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
    uint32_t ee_block;      /* first logical block */
    uint16_t ee_len;        /* > 32768: unwritten, length - 32768 */
    uint16_t ee_start_hi;
    uint32_t ee_start_lo;
} extfs_extent_t;

typedef struct __attribute__((packed)) {
    uint32_t ei_block;      /* first logical block the child covers */
    uint32_t ei_leaf_lo;
    uint16_t ei_leaf_hi;
    uint16_t ei_unused;
} extfs_extent_idx_t;

typedef struct __attribute__((packed)) {
    uint32_t et_checksum;
} extfs_extent_tail_t;

/* Directory entries. Without the filetype feature name_len is 16 bits and
 * file_type is its high byte (always 0: names are at most 255 bytes). */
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

/* file_type */
#define EXTFS_FT_UNKNOWN            0u
#define EXTFS_FT_REG_FILE           1u
#define EXTFS_FT_DIR                2u
#define EXTFS_FT_CHRDEV             3u
#define EXTFS_FT_BLKDEV             4u
#define EXTFS_FT_FIFO               5u
#define EXTFS_FT_SOCK               6u
#define EXTFS_FT_SYMLINK            7u

/* Hashed (htree) directories: block 0 is a dx_root, the inner nodes are
 * dx_node blocks; both look like empty directory blocks to a linear reader. */
typedef struct __attribute__((packed)) {
    uint32_t reserved_zero;
    uint8_t  hash_version;
    uint8_t  info_length;   /* 8 */
    uint8_t  indirect_levels;
    uint8_t  unused_flags;
} extfs_dx_root_info_t;

typedef struct __attribute__((packed)) {
    uint16_t limit;
    uint16_t count;
} extfs_dx_countlimit_t;

typedef struct __attribute__((packed)) {
    uint32_t hash;
    uint32_t block;         /* logical block of the directory */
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

/* Extended attribute block (i_file_acl). */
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

/* ---- JBD2 (big-endian) ---- */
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

/* descriptor tag flags */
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
    jbd2_header_t s_header;             /* 0x00 */
    uint32_t s_blocksize;               /* 0x0C */
    uint32_t s_maxlen;                  /* 0x10 */
    uint32_t s_first;                   /* 0x14 */
    uint32_t s_sequence;                /* 0x18 */
    uint32_t s_start;                   /* 0x1C */
    int32_t  s_errno;                   /* 0x20 */
    uint32_t s_feature_compat;          /* 0x24 */
    uint32_t s_feature_incompat;        /* 0x28 */
    uint32_t s_feature_ro_compat;       /* 0x2C */
    uint8_t  s_uuid[16];                /* 0x30 */
    uint32_t s_nr_users;                /* 0x40 */
    uint32_t s_dynsuper;                /* 0x44 */
    uint32_t s_max_transaction;         /* 0x48 */
    uint32_t s_max_trans_data;          /* 0x4C */
    uint8_t  s_checksum_type;           /* 0x50 */
    uint8_t  s_padding2[3];             /* 0x51 */
    uint32_t s_num_fc_blks;             /* 0x54 */
    uint32_t s_head;                    /* 0x58 */
    uint32_t s_padding[40];             /* 0x5C */
    uint32_t s_checksum;                /* 0xFC */
    uint8_t  s_users[16 * 48];          /* 0x100 */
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
