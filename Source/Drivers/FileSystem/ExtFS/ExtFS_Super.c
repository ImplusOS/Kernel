#include "ExtFS.h"

#include <stdarg.h>

/* ---- logging ---- */

static void extfs_put_u64(char *out, size_t cap, size_t *pos, uint64_t value,
                          uint32_t base)
{
    char digits[24];
    uint32_t n = 0;
    do {
        uint32_t d = (uint32_t)(value % base);
        digits[n++] = (char)(d < 10u ? '0' + d : 'a' + (d - 10u));
        value /= base;
    } while (value != 0u && n < sizeof(digits));
    while (n > 0u && *pos + 1u < cap) {
        out[(*pos)++] = digits[--n];
    }
}

void extfs_logf(const char *fmt, ...)
{
    char line[192];
    size_t pos = 0;
    static const char tag[] = "[extfs] ";
    for (size_t i = 0; tag[i] != '\0'; ++i) {
        line[pos++] = tag[i];
    }

    va_list ap;
    va_start(ap, fmt);
    for (const char *p = fmt; *p != '\0' && pos + 1u < sizeof(line); ++p) {
        if (*p != '%') {
            line[pos++] = *p;
            continue;
        }
        ++p;
        bool is_long = false;
        while (*p == 'l') {
            is_long = true;
            ++p;
        }
        switch (*p) {
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (s == NULL) {
                s = "(null)";
            }
            while (*s != '\0' && pos + 1u < sizeof(line)) {
                line[pos++] = *s++;
            }
            break;
        }
        case 'u':
        case 'x': {
            uint64_t value = is_long ? va_arg(ap, unsigned long long)
                                     : va_arg(ap, unsigned int);
            extfs_put_u64(line, sizeof(line), &pos, value, *p == 'x' ? 16u : 10u);
            break;
        }
        case 'd': {
            int64_t value = is_long ? va_arg(ap, long long) : va_arg(ap, int);
            if (value < 0) {
                line[pos++] = '-';
                value = -value;
            }
            extfs_put_u64(line, sizeof(line), &pos, (uint64_t)value, 10u);
            break;
        }
        case '%':
            line[pos++] = '%';
            break;
        case '\0':
            --p;
            break;
        default:
            line[pos++] = '?';
            break;
        }
    }
    va_end(ap);
    line[pos] = '\0';   /* extfs_plat_log() ends the line */
    extfs_plat_log(line);
}

/* ---- checksums ---- */

static uint32_t g_crc32c_table[256];
static uint16_t g_crc16_table[256];
static bool     g_crc_ready;

static void extfs_crc_init(void)
{
    for (uint32_t i = 0; i < 256u; ++i) {
        uint32_t c = i;
        uint32_t h = i;
        for (uint32_t k = 0; k < 8u; ++k) {
            c = (c & 1u) ? (c >> 1) ^ 0x82F63B78u : c >> 1;  /* Castagnoli */
            h = (h & 1u) ? (h >> 1) ^ 0xA001u : h >> 1;      /* CRC-16/ARC */
        }
        g_crc32c_table[i] = c;
        g_crc16_table[i] = (uint16_t)h;
    }
    g_crc_ready = true;
}

/* Linux's crc32c()/ext4_chksum(): the raw reflected update, no pre- or
 * post-inversion -- ext4 seeds it with ~0 itself where it wants that. */
uint32_t extfs_crc32c(uint32_t crc, const void *data, size_t len)
{
    if (!g_crc_ready) {
        extfs_crc_init();
    }
    const uint8_t *p = (const uint8_t *)data;
    while (len-- > 0u) {
        crc = g_crc32c_table[(crc ^ *p++) & 0xFFu] ^ (crc >> 8);
    }
    return crc;
}

uint16_t extfs_crc16(uint16_t crc, const void *data, size_t len)
{
    if (!g_crc_ready) {
        extfs_crc_init();
    }
    const uint8_t *p = (const uint8_t *)data;
    while (len-- > 0u) {
        crc = (uint16_t)(g_crc16_table[(crc ^ *p++) & 0xFFu] ^ (crc >> 8));
    }
    return crc;
}

static uint32_t extfs_sb_csum(const extfs_super_t *sb)
{
    return extfs_crc32c(~0u, sb, offsetof(extfs_super_t, s_checksum));
}

/* ---- block I/O ---- */

/* Largest single request handed to the platform. */
static uint32_t extfs_io_chunk(const extfs_volume_t *v)
{
    uint32_t n = 131072u / v->block_size;
    return n == 0u ? 1u : n;
}

int extfs_read_blocks(extfs_volume_t *v, uint64_t block, uint32_t count,
                      void *buffer)
{
    if (count == 0u) {
        return EXTFS_OK;
    }
    if (block >= v->blocks_count || count > v->blocks_count - block) {
        extfs_logf("%s: read past the end (block %llu + %u)", v->name,
                   (unsigned long long)block, count);
        return EXTFS_EUCLEAN;
    }
    uint8_t *out = (uint8_t *)buffer;
    const uint32_t chunk = extfs_io_chunk(v);
    while (count > 0u) {
        uint32_t n = extfs_min_u32(count, chunk);
        uint64_t lba = v->part_lba + block * v->sectors_per_block;
        if (!extfs_plat_disk_read(v->disk, lba, out, n * v->sectors_per_block)) {
            extfs_logf("%s: read error at block %llu", v->name,
                       (unsigned long long)block);
            return EXTFS_EIO;
        }
        out += (size_t)n * v->block_size;
        block += n;
        count -= n;
    }
    return EXTFS_OK;
}

int extfs_write_blocks_any(extfs_volume_t *v, uint64_t block, uint32_t count,
                           const void *buffer)
{
    if (count == 0u) {
        return EXTFS_OK;
    }
    if (v->read_only) {
        return EXTFS_EROFS;
    }
    if (block >= v->blocks_count || count > v->blocks_count - block) {
        extfs_logf("%s: write past the end (block %llu + %u)", v->name,
                   (unsigned long long)block, count);
        return EXTFS_EUCLEAN;
    }
    const uint8_t *in = (const uint8_t *)buffer;
    const uint32_t chunk = extfs_io_chunk(v);
    while (count > 0u) {
        uint32_t n = extfs_min_u32(count, chunk);
        uint64_t lba = v->part_lba + block * v->sectors_per_block;
        if (!extfs_plat_disk_write(v->disk, lba, in, n * v->sectors_per_block)) {
            extfs_logf("%s: write error at block %llu", v->name,
                       (unsigned long long)block);
            return EXTFS_EIO;
        }
        in += (size_t)n * v->block_size;
        block += n;
        count -= n;
    }
    return EXTFS_OK;
}

int extfs_write_blocks(extfs_volume_t *v, uint64_t block, uint32_t count,
                       const void *buffer)
{
    /* Nothing but extfs_sb_write() (and a journal replay, through
     * extfs_write_blocks_any()) may write the block holding the superblock:
     * a mapping bug that hands out block 0 must not take the volume with it. */
    uint64_t sb_block = v->block_size == 1024u ? 1u : 0u;
    if (count != 0u && block <= sb_block) {
        extfs_logf("%s: refusing a write over the superblock (block %llu)",
                   v->name, (unsigned long long)block);
        return EXTFS_EUCLEAN;
    }
    return extfs_write_blocks_any(v, block, count, buffer);
}

void *extfs_block_alloc(extfs_volume_t *v)
{
    return extfs_plat_malloc(v->block_size);
}

int extfs_zero_blocks(extfs_volume_t *v, uint64_t block, uint32_t count)
{
    const uint32_t chunk = extfs_min_u32(count, extfs_min_u32(16u, 65536u / v->block_size));
    if (count == 0u) {
        return EXTFS_OK;
    }
    uint8_t *zero = (uint8_t *)extfs_plat_malloc((size_t)chunk * v->block_size);
    if (zero == NULL) {
        return EXTFS_ENOMEM;
    }
    memset(zero, 0, (size_t)chunk * v->block_size);
    int rc = EXTFS_OK;
    while (count > 0u && rc == EXTFS_OK) {
        uint32_t n = extfs_min_u32(count, chunk);
        rc = extfs_write_blocks(v, block, n, zero);
        block += n;
        count -= n;
    }
    extfs_plat_free(zero);
    return rc;
}

/* ---- groups ---- */

static bool extfs_is_power_of(uint32_t n, uint32_t base)
{
    while (n > 1u && n % base == 0u) {
        n /= base;
    }
    return n == 1u;
}

bool extfs_group_has_super(const extfs_volume_t *v, uint32_t group)
{
    if (group == 0u) {
        return true;
    }
    if (v->compat & EXTFS_COMPAT_SPARSE_SUPER2) {
        return group == v->sb.s_backup_bgs[0] || group == v->sb.s_backup_bgs[1];
    }
    if (group <= 1u || !(v->ro_compat & EXTFS_RO_COMPAT_SPARSE_SUPER)) {
        return true;
    }
    if ((group & 1u) == 0u) {
        return false;
    }
    return extfs_is_power_of(group, 3u) || extfs_is_power_of(group, 5u) ||
           extfs_is_power_of(group, 7u);
}

/* Blocks at the start of `group` taken by a superblock copy and the
 * descriptor table (and its reserved growth room) -- Linux's
 * ext4_num_base_meta_clusters(). */
uint32_t extfs_group_base_meta(const extfs_volume_t *v, uint32_t group)
{
    uint32_t num = extfs_group_has_super(v, group) ? 1u : 0u;
    bool meta_bg = (v->incompat & EXTFS_INCOMPAT_META_BG) != 0u;
    if (!meta_bg || group < v->sb.s_first_meta_bg * v->desc_per_block) {
        if (num != 0u) {
            num += meta_bg ? v->sb.s_first_meta_bg : v->gdt_blocks;
            num += v->sb.s_reserved_gdt_blocks;
        }
    } else {
        uint32_t first = (group / v->desc_per_block) * v->desc_per_block;
        uint32_t last = first + v->desc_per_block - 1u;
        if (group == first || group == first + 1u || group == last) {
            num += 1u;
        }
    }
    return num;
}

uint64_t extfs_group_first_block(const extfs_volume_t *v, uint32_t group)
{
    return (uint64_t)v->first_data_block + (uint64_t)group * v->blocks_per_group;
}

uint32_t extfs_group_block_count(const extfs_volume_t *v, uint32_t group)
{
    if (group + 1u < v->group_count) {
        return v->blocks_per_group;
    }
    return (uint32_t)(v->blocks_count - extfs_group_first_block(v, group));
}

/* Where descriptor block `nr` lives (Linux's descriptor_loc()). */
static uint64_t extfs_gdt_block_loc(const extfs_volume_t *v, uint32_t nr)
{
    uint64_t sb_block = v->block_size == 1024u ? 1u : 0u;
    if (!(v->incompat & EXTFS_INCOMPAT_META_BG) || nr < v->sb.s_first_meta_bg) {
        return sb_block + nr + 1u;
    }
    uint32_t bg = v->desc_per_block * nr;
    uint32_t has_super = extfs_group_has_super(v, bg) ? 1u : 0u;
    if (v->block_size == 1024u && nr == 0u && v->first_data_block == 0u) {
        has_super++;
    }
    return has_super + extfs_group_first_block(v, bg);
}

void extfs_gd_get(const extfs_volume_t *v, uint32_t group, extfs_group_desc_t *out)
{
    memset(out, 0, sizeof(*out));
    memcpy(out, v->gdt + (size_t)group * v->desc_size,
           extfs_min_u32(v->desc_size, (uint32_t)sizeof(*out)));
}

static uint16_t extfs_gd_csum(const extfs_volume_t *v, uint32_t group,
                              const uint8_t *desc)
{
    uint32_t le_group = group;
    const size_t off = EXTFS_GD_CHECKSUM_OFFSET;
    if (v->csum) {
        uint16_t zero = 0;
        uint32_t c = extfs_crc32c(v->csum_seed, &le_group, 4u);
        c = extfs_crc32c(c, desc, off);
        c = extfs_crc32c(c, &zero, 2u);
        if (off + 2u < v->desc_size) {
            c = extfs_crc32c(c, desc + off + 2u, v->desc_size - off - 2u);
        }
        return (uint16_t)(c & 0xFFFFu);
    }
    if (!v->gdt_csum) {
        return 0;
    }
    uint16_t crc = extfs_crc16(0xFFFFu, v->sb.s_uuid, 16u);
    crc = extfs_crc16(crc, &le_group, 4u);
    crc = extfs_crc16(crc, desc, off);
    if (v->is64 && off + 2u < v->desc_size) {
        crc = extfs_crc16(crc, desc + off + 2u, v->desc_size - off - 2u);
    }
    return crc;
}

int extfs_gd_put(extfs_volume_t *v, uint32_t group, const extfs_group_desc_t *gd)
{
    if (v->read_only) {
        return EXTFS_EROFS;
    }
    uint8_t *slot = v->gdt + (size_t)group * v->desc_size;
    memcpy(slot, gd, extfs_min_u32(v->desc_size, (uint32_t)sizeof(*gd)));
    if (v->csum || v->gdt_csum) {
        uint16_t c = extfs_gd_csum(v, group, slot);
        memcpy(slot + EXTFS_GD_CHECKSUM_OFFSET, &c, 2u);
    }

    /* Patch just the sector that holds the descriptor. */
    uint32_t nr = group / v->desc_per_block;
    uint32_t byte = (group % v->desc_per_block) * v->desc_size;
    uint64_t lba = v->part_lba + extfs_gdt_block_loc(v, nr) * v->sectors_per_block +
                   byte / 512u;
    uint8_t sector[512];
    if (!extfs_plat_disk_read(v->disk, lba, sector, 1u)) {
        return EXTFS_EIO;
    }
    memcpy(sector + byte % 512u, slot, v->desc_size);
    if (!extfs_plat_disk_write(v->disk, lba, sector, 1u)) {
        return EXTFS_EIO;
    }
    return EXTFS_OK;
}

uint64_t extfs_gd_block_bitmap(const extfs_volume_t *v, const extfs_group_desc_t *gd)
{
    return (uint64_t)gd->bg_block_bitmap_lo |
           (v->is64 ? (uint64_t)gd->bg_block_bitmap_hi << 32 : 0u);
}

uint64_t extfs_gd_inode_bitmap(const extfs_volume_t *v, const extfs_group_desc_t *gd)
{
    return (uint64_t)gd->bg_inode_bitmap_lo |
           (v->is64 ? (uint64_t)gd->bg_inode_bitmap_hi << 32 : 0u);
}

uint64_t extfs_gd_inode_table(const extfs_volume_t *v, const extfs_group_desc_t *gd)
{
    return (uint64_t)gd->bg_inode_table_lo |
           (v->is64 ? (uint64_t)gd->bg_inode_table_hi << 32 : 0u);
}

#define EXTFS_GD_U32(v, gd, field)                                            \
    ((uint32_t)(gd)->field##_lo |                                             \
     ((v)->is64 ? (uint32_t)(gd)->field##_hi << 16 : 0u))

#define EXTFS_GD_SET_U32(v, gd, field, n)                                     \
    do {                                                                      \
        (gd)->field##_lo = (uint16_t)((n) & 0xFFFFu);                         \
        if ((v)->is64) {                                                      \
            (gd)->field##_hi = (uint16_t)((n) >> 16);                         \
        }                                                                     \
    } while (0)

uint32_t extfs_gd_free_blocks(const extfs_volume_t *v, const extfs_group_desc_t *gd)
{
    return EXTFS_GD_U32(v, gd, bg_free_blocks_count);
}

uint32_t extfs_gd_free_inodes(const extfs_volume_t *v, const extfs_group_desc_t *gd)
{
    return EXTFS_GD_U32(v, gd, bg_free_inodes_count);
}

uint32_t extfs_gd_used_dirs(const extfs_volume_t *v, const extfs_group_desc_t *gd)
{
    return EXTFS_GD_U32(v, gd, bg_used_dirs_count);
}

uint32_t extfs_gd_itable_unused(const extfs_volume_t *v, const extfs_group_desc_t *gd)
{
    return EXTFS_GD_U32(v, gd, bg_itable_unused);
}

void extfs_gd_set_free_blocks(const extfs_volume_t *v, extfs_group_desc_t *gd, uint32_t n)
{
    EXTFS_GD_SET_U32(v, gd, bg_free_blocks_count, n);
}

void extfs_gd_set_free_inodes(const extfs_volume_t *v, extfs_group_desc_t *gd, uint32_t n)
{
    EXTFS_GD_SET_U32(v, gd, bg_free_inodes_count, n);
}

void extfs_gd_set_used_dirs(const extfs_volume_t *v, extfs_group_desc_t *gd, uint32_t n)
{
    EXTFS_GD_SET_U32(v, gd, bg_used_dirs_count, n);
}

void extfs_gd_set_itable_unused(const extfs_volume_t *v, extfs_group_desc_t *gd, uint32_t n)
{
    EXTFS_GD_SET_U32(v, gd, bg_itable_unused, n);
}

void extfs_gd_set_block_bitmap_csum(const extfs_volume_t *v, extfs_group_desc_t *gd,
                                    const uint8_t *bitmap)
{
    if (!v->csum) {
        return;
    }
    uint32_t c = extfs_crc32c(v->csum_seed, bitmap, v->blocks_per_group / 8u);
    gd->bg_block_bitmap_csum_lo = (uint16_t)(c & 0xFFFFu);
    if (v->desc_size >= EXTFS_GD_BLOCK_CSUM_HI_END) {
        gd->bg_block_bitmap_csum_hi = (uint16_t)(c >> 16);
    }
}

void extfs_gd_set_inode_bitmap_csum(const extfs_volume_t *v, extfs_group_desc_t *gd,
                                    const uint8_t *bitmap)
{
    if (!v->csum) {
        return;
    }
    uint32_t c = extfs_crc32c(v->csum_seed, bitmap, v->inodes_per_group / 8u);
    gd->bg_inode_bitmap_csum_lo = (uint16_t)(c & 0xFFFFu);
    if (v->desc_size >= EXTFS_GD_INODE_CSUM_HI_END) {
        gd->bg_inode_bitmap_csum_hi = (uint16_t)(c >> 16);
    }
}

/* Does a bitmap read from disk match its descriptor's checksum? Only the
 * low half is compared when the descriptor has no room for the high one. */
static bool extfs_bitmap_csum_ok(const extfs_volume_t *v, const uint8_t *bitmap,
                                 uint32_t bits, uint16_t lo, uint16_t hi, bool has_hi)
{
    if (!v->csum) {
        return true;
    }
    uint32_t c = extfs_crc32c(v->csum_seed, bitmap, bits / 8u);
    return (uint16_t)(c & 0xFFFFu) == lo && (!has_hi || (uint16_t)(c >> 16) == hi);
}

bool extfs_gd_block_bitmap_csum_ok(const extfs_volume_t *v, const extfs_group_desc_t *gd,
                                   const uint8_t *bitmap)
{
    return extfs_bitmap_csum_ok(v, bitmap, v->blocks_per_group, gd->bg_block_bitmap_csum_lo,
                                gd->bg_block_bitmap_csum_hi,
                                v->desc_size >= EXTFS_GD_BLOCK_CSUM_HI_END);
}

bool extfs_gd_inode_bitmap_csum_ok(const extfs_volume_t *v, const extfs_group_desc_t *gd,
                                   const uint8_t *bitmap)
{
    return extfs_bitmap_csum_ok(v, bitmap, v->inodes_per_group, gd->bg_inode_bitmap_csum_lo,
                                gd->bg_inode_bitmap_csum_hi,
                                v->desc_size >= EXTFS_GD_INODE_CSUM_HI_END);
}

/* ---- superblock ---- */

uint64_t extfs_sb_free_blocks(const extfs_volume_t *v)
{
    return (uint64_t)v->sb.s_free_blocks_count_lo |
           (v->is64 ? (uint64_t)v->sb.s_free_blocks_count_hi << 32 : 0u);
}

void extfs_sb_set_free_blocks(extfs_volume_t *v, uint64_t n)
{
    v->sb.s_free_blocks_count_lo = (uint32_t)n;
    if (v->is64) {
        v->sb.s_free_blocks_count_hi = (uint32_t)(n >> 32);
    }
}

int extfs_sb_write(extfs_volume_t *v)
{
    if (v->read_only) {
        return EXTFS_EROFS;
    }
    int64_t sec;
    uint32_t nsec;
    extfs_now(&sec, &nsec);
    v->sb.s_wtime = (uint32_t)sec;
    v->sb.s_wtime_hi = (uint8_t)((uint64_t)sec >> 32);
    if (v->csum) {
        v->sb.s_checksum = extfs_sb_csum(&v->sb);
    }
    uint64_t lba = v->part_lba + EXTFS_SUPER_OFFSET / 512u;
    if (!extfs_plat_disk_write(v->disk, lba, &v->sb, EXTFS_SUPER_SIZE / 512u)) {
        extfs_logf("%s: superblock write failed", v->name);
        return EXTFS_EIO;
    }
    v->sb_dirty = false;
    return EXTFS_OK;
}

int extfs_sb_flush(extfs_volume_t *v)
{
    return v->sb_dirty ? extfs_sb_write(v) : EXTFS_OK;
}

/* Called before the first change of an operation: a volume with changes
 * nobody has synced yet is not clean, so e2fsck and Linux check it if the
 * machine goes down before extfs_sync(). */
int extfs_begin_write(extfs_volume_t *v)
{
    if (v->read_only) {
        return EXTFS_EROFS;
    }
    if (v->dirty) {
        return EXTFS_OK;
    }
    v->sb.s_state = (uint16_t)(v->sb.s_state & ~EXTFS_VALID_FS);
    int rc = extfs_sb_write(v);
    if (rc == EXTFS_OK) {
        v->dirty = true;
    }
    return rc;
}

int extfs_sync(extfs_volume_t *v)
{
    if (v->read_only || !v->dirty) {
        return EXTFS_OK;
    }
    v->sb.s_state = (uint16_t)(v->sb.s_state | EXTFS_VALID_FS);
    int rc = extfs_sb_write(v);
    if (rc == EXTFS_OK) {
        v->dirty = false;
    }
    return rc;
}

/* ---- mount ---- */

static bool extfs_sb_sane(const extfs_super_t *sb, uint64_t part_sectors)
{
    if (sb->s_magic != EXTFS_SUPER_MAGIC) {
        return false;
    }
    if (sb->s_log_block_size > EXTFS_MAX_BLOCK_LOG - EXTFS_MIN_BLOCK_LOG ||
        sb->s_blocks_per_group == 0u || sb->s_inodes_per_group == 0u ||
        sb->s_inodes_count == 0u) {
        return false;
    }
    uint32_t block_size = 1024u << sb->s_log_block_size;
    /* A block bitmap covers a group: one bit per block -- per cluster with
     * bigalloc, where a group is clusters_per_group << ratio blocks. */
    uint32_t per_bitmap = sb->s_blocks_per_group;
    if (sb->s_log_cluster_size != sb->s_log_block_size) {
        if (!(sb->s_feature_ro_compat & EXTFS_RO_COMPAT_BIGALLOC) ||
            sb->s_log_cluster_size < sb->s_log_block_size ||
            sb->s_log_cluster_size - sb->s_log_block_size > 16u ||
            sb->s_clusters_per_group == 0u ||
            (uint64_t)sb->s_clusters_per_group
                    << (sb->s_log_cluster_size - sb->s_log_block_size) !=
                sb->s_blocks_per_group) {
            return false;
        }
        per_bitmap = sb->s_clusters_per_group;
    }
    if (per_bitmap > block_size * 8u || sb->s_inodes_per_group > block_size * 8u) {
        return false;
    }
    uint64_t blocks = sb->s_blocks_count_lo;
    if (sb->s_feature_incompat & EXTFS_INCOMPAT_64BIT) {
        blocks |= (uint64_t)sb->s_blocks_count_hi << 32;
    }
    if (blocks == 0u || sb->s_first_data_block >= blocks) {
        return false;
    }
    if (part_sectors != 0u && blocks * (block_size / 512u) > part_sectors) {
        return false;   /* larger than its partition: not this one's */
    }
    return true;
}

bool extfs_probe(uint32_t disk, uint64_t part_lba, uint64_t part_sectors,
                 char label_out[17])
{
    extfs_super_t sb;
    if (!extfs_plat_disk_read(disk, part_lba + EXTFS_SUPER_OFFSET / 512u, &sb,
                              EXTFS_SUPER_SIZE / 512u)) {
        return false;
    }
    if (!extfs_sb_sane(&sb, part_sectors)) {
        return false;
    }
    if (label_out != NULL) {
        memcpy(label_out, sb.s_volume_name, 16u);
        label_out[16] = '\0';
    }
    return true;
}

static int extfs_load_super(extfs_volume_t *v)
{
    if (!extfs_plat_disk_read(v->disk, v->part_lba + EXTFS_SUPER_OFFSET / 512u,
                              &v->sb, EXTFS_SUPER_SIZE / 512u)) {
        return EXTFS_EIO;
    }
    if (!extfs_sb_sane(&v->sb, v->part_sectors)) {
        return EXTFS_EINVAL;
    }
    return EXTFS_OK;
}

static int extfs_load_gdt(extfs_volume_t *v)
{
    size_t bytes = (size_t)v->group_count * v->desc_size;
    uint8_t *gdt = (uint8_t *)extfs_plat_malloc(bytes);
    uint8_t *block = (uint8_t *)extfs_block_alloc(v);
    if (gdt == NULL || block == NULL) {
        extfs_plat_free(gdt);
        extfs_plat_free(block);
        return EXTFS_ENOMEM;
    }
    int rc = EXTFS_OK;
    for (uint32_t nr = 0; nr < v->gdt_blocks && rc == EXTFS_OK; ++nr) {
        rc = extfs_read_block(v, extfs_gdt_block_loc(v, nr), block);
        if (rc != EXTFS_OK) {
            break;
        }
        size_t off = (size_t)nr * v->desc_per_block * v->desc_size;
        size_t n = extfs_min_u64(bytes - off, (uint64_t)v->desc_per_block * v->desc_size);
        memcpy(gdt + off, block, n);
    }
    extfs_plat_free(block);
    if (rc != EXTFS_OK) {
        extfs_plat_free(gdt);
        return rc;
    }
    extfs_plat_free(v->gdt);
    v->gdt = gdt;
    return EXTFS_OK;
}

/* Everything that follows from the superblock alone. */
static int extfs_setup_geometry(extfs_volume_t *v)
{
    extfs_super_t *sb = &v->sb;
    v->block_log = 10u + sb->s_log_block_size;
    v->block_size = 1u << v->block_log;
    v->sectors_per_block = v->block_size / 512u;
    v->compat = sb->s_feature_compat;
    v->incompat = sb->s_feature_incompat;
    v->ro_compat = sb->s_feature_ro_compat;
    v->is64 = (v->incompat & EXTFS_INCOMPAT_64BIT) != 0u;
    v->blocks_count = (uint64_t)sb->s_blocks_count_lo |
                      (v->is64 ? (uint64_t)sb->s_blocks_count_hi << 32 : 0u);
    v->first_data_block = sb->s_first_data_block;
    v->blocks_per_group = sb->s_blocks_per_group;
    v->inodes_per_group = sb->s_inodes_per_group;
    v->inodes_count = sb->s_inodes_count;
    if (sb->s_rev_level == EXTFS_GOOD_OLD_REV) {
        v->inode_size = EXTFS_GOOD_OLD_INODE_SIZE;
        v->first_ino = EXTFS_GOOD_OLD_FIRST_INO;
    } else {
        v->inode_size = sb->s_inode_size;
        v->first_ino = sb->s_first_ino;
    }
    if (v->inode_size < EXTFS_GOOD_OLD_INODE_SIZE || v->inode_size > EXTFS_INODE_MAX ||
        v->inode_size > v->block_size || (v->inode_size & (v->inode_size - 1u)) != 0u) {
        extfs_logf("unsupported inode size %u", v->inode_size);
        return EXTFS_EINVAL;
    }
    v->desc_size = v->is64 ? sb->s_desc_size : EXTFS_DESC_SIZE_MIN;
    if (v->desc_size < EXTFS_DESC_SIZE_MIN || v->desc_size > v->block_size ||
        (v->desc_size & (v->desc_size - 1u)) != 0u) {
        extfs_logf("bad descriptor size %u", v->desc_size);
        return EXTFS_EINVAL;
    }
    v->desc_per_block = v->block_size / v->desc_size;
    v->group_count = (uint32_t)((v->blocks_count - v->first_data_block +
                                 v->blocks_per_group - 1u) / v->blocks_per_group);
    if (v->group_count == 0u ||
        (uint64_t)v->group_count * v->inodes_per_group < v->inodes_count) {
        extfs_logf("inconsistent group count");
        return EXTFS_EINVAL;
    }
    v->gdt_blocks = (v->group_count + v->desc_per_block - 1u) / v->desc_per_block;
    v->itb_per_group = (v->inodes_per_group * v->inode_size + v->block_size - 1u) /
                       v->block_size;
    v->csum = (v->ro_compat & EXTFS_RO_COMPAT_METADATA_CSUM) != 0u;
    v->gdt_csum = !v->csum && (v->ro_compat & EXTFS_RO_COMPAT_GDT_CSUM) != 0u;
    v->extents = (v->incompat & EXTFS_INCOMPAT_EXTENTS) != 0u;
    v->filetype = (v->incompat & EXTFS_INCOMPAT_FILETYPE) != 0u;
    v->dir_index = (v->compat & EXTFS_COMPAT_DIR_INDEX) != 0u;
    v->dir_nlink = (v->ro_compat & EXTFS_RO_COMPAT_DIR_NLINK) != 0u;
    v->huge_file = (v->ro_compat & EXTFS_RO_COMPAT_HUGE_FILE) != 0u;
    v->large_dir = (v->incompat & EXTFS_INCOMPAT_LARGEDIR) != 0u;
    if (v->incompat & EXTFS_INCOMPAT_CSUM_SEED) {
        v->csum_seed = sb->s_checksum_seed;
    } else {
        v->csum_seed = extfs_crc32c(~0u, sb->s_uuid, 16u);
    }
    for (uint32_t i = 0; i < 4u; ++i) {
        v->hash_seed[i] = sb->s_hash_seed[i];
    }
    v->def_hash = sb->s_def_hash_version;
    if (v->def_hash <= EXTFS_DX_HASH_TEA && (sb->s_flags & EXTFS_FLAGS_UNSIGNED_HASH)) {
        v->def_hash = (uint8_t)(v->def_hash + 3u);
    }
    if ((v->incompat & (EXTFS_INCOMPAT_EXTENTS | EXTFS_INCOMPAT_64BIT |
                        EXTFS_INCOMPAT_FLEX_BG | EXTFS_INCOMPAT_INLINE_DATA)) ||
        (v->ro_compat & (EXTFS_RO_COMPAT_HUGE_FILE | EXTFS_RO_COMPAT_METADATA_CSUM |
                         EXTFS_RO_COMPAT_GDT_CSUM | EXTFS_RO_COMPAT_DIR_NLINK))) {
        v->type = "ext4";
    } else if (v->compat & EXTFS_COMPAT_HAS_JOURNAL) {
        v->type = "ext3";
    } else {
        v->type = "ext2";
    }
    return EXTFS_OK;
}

static void extfs_go_read_only(extfs_volume_t *v, const char *why)
{
    if (!v->read_only) {
        extfs_logf("%s: mounted read-only: %s", v->name, why);
    }
    v->read_only = true;
}

int extfs_mount(extfs_volume_t *v, uint32_t disk, uint64_t part_lba,
                uint64_t part_sectors, bool disk_writable)
{
    v->disk = disk;
    v->part_lba = part_lba;
    v->part_sectors = part_sectors;
    v->read_only = false;
    v->dirty = false;
    v->gdt = NULL;
    v->map_gen = 1u;

    int rc = extfs_load_super(v);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (v->sb.s_feature_incompat & ~EXTFS_INCOMPAT_SUPPORTED) {
        extfs_logf("%s: unsupported incompatible features 0x%x", v->name,
                   v->sb.s_feature_incompat & ~EXTFS_INCOMPAT_SUPPORTED);
        return EXTFS_EINVAL;
    }
    rc = extfs_setup_geometry(v);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (v->csum && v->sb.s_checksum_type != 1u) {
        extfs_logf("%s: unknown checksum type %u", v->name, v->sb.s_checksum_type);
        return EXTFS_EINVAL;
    }

    if (!disk_writable) {
        extfs_go_read_only(v, "the disk is not writable");
    }
    if (v->incompat & ~EXTFS_INCOMPAT_WRITABLE) {
        extfs_go_read_only(v, "incompatible features this driver does not write");
    }
    if (v->ro_compat & ~EXTFS_RO_COMPAT_WRITABLE) {
        extfs_go_read_only(v, "read-only-compatible features this driver does not keep");
    }
    if (v->sb.s_log_cluster_size != v->sb.s_log_block_size) {
        extfs_go_read_only(v, "bigalloc");
    }
    if (v->sb.s_state & EXTFS_ERROR_FS) {
        extfs_go_read_only(v, "the volume has errors (run e2fsck)");
    }
    if (v->csum && extfs_sb_csum(&v->sb) != v->sb.s_checksum) {
        extfs_go_read_only(v, "superblock checksum mismatch");
    }
    if (v->blocks_per_group % 8u != 0u || v->inodes_per_group % 8u != 0u) {
        extfs_go_read_only(v, "group size is not a whole number of bitmap bytes");
    }

    rc = extfs_load_gdt(v);
    if (rc != EXTFS_OK) {
        return rc;
    }

    if (v->incompat & EXTFS_INCOMPAT_RECOVER) {
        if (v->read_only) {
            extfs_logf("%s: the journal needs recovery, which a read-only mount "
                       "cannot do: recently written data may be missing", v->name);
        } else if (v->sb.s_journal_inum == 0u) {
            extfs_go_read_only(v, "the journal on another device needs recovery");
        } else {
            rc = extfs_journal_recover(v);
            if (rc != EXTFS_OK) {
                extfs_go_read_only(v, "journal recovery failed");
            } else {
                /* The replay may have rewritten the superblock and the
                 * descriptors: start over from what is on disk now. */
                rc = extfs_load_super(v);
                if (rc == EXTFS_OK) {
                    rc = extfs_setup_geometry(v);
                }
                if (rc == EXTFS_OK) {
                    rc = extfs_load_gdt(v);
                }
                if (rc != EXTFS_OK) {
                    extfs_plat_free(v->gdt);
                    v->gdt = NULL;
                    return rc;
                }
                v->sb.s_feature_incompat &= ~EXTFS_INCOMPAT_RECOVER;
                v->incompat = v->sb.s_feature_incompat;
                rc = extfs_sb_write(v);
                if (rc != EXTFS_OK) {
                    extfs_go_read_only(v, "could not clear the recovery flag");
                }
            }
        }
    }

    if (v->csum || v->gdt_csum) {
        uint32_t bad = 0;
        for (uint32_t g = 0; g < v->group_count; ++g) {
            const uint8_t *slot = v->gdt + (size_t)g * v->desc_size;
            uint16_t stored;
            memcpy(&stored, slot + EXTFS_GD_CHECKSUM_OFFSET, 2u);
            if (stored != extfs_gd_csum(v, g, slot)) {
                ++bad;
            }
        }
        if (bad != 0u) {
            extfs_logf("%s: %u group descriptor checksum(s) do not match", v->name, bad);
            extfs_go_read_only(v, "group descriptor checksums");
        }
    }

    for (uint32_t g = 0; g < v->group_count; ++g) {
        extfs_group_desc_t gd;
        extfs_gd_get(v, g, &gd);
        uint64_t itable = extfs_gd_inode_table(v, &gd);
        if (extfs_gd_block_bitmap(v, &gd) >= v->blocks_count ||
            extfs_gd_inode_bitmap(v, &gd) >= v->blocks_count ||
            itable >= v->blocks_count ||
            v->itb_per_group > v->blocks_count - itable) {
            extfs_logf("%s: group %u points outside the volume", v->name, g);
            extfs_plat_free(v->gdt);
            v->gdt = NULL;
            return EXTFS_EUCLEAN;
        }
    }
    return EXTFS_OK;
}

void extfs_unmount(extfs_volume_t *v)
{
    (void)extfs_sync(v);
    extfs_plat_free(v->gdt);
    v->gdt = NULL;
    v->in_use = false;
}
