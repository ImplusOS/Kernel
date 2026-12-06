#include "ExtFS.h"

/* ---- where an inode lives ---- */

static int extfs_inode_loc(extfs_volume_t *v, uint32_t ino, uint64_t *lba,
                           uint32_t *offset, uint32_t *sectors)
{
    if (ino == 0u || ino > v->inodes_count) {
        extfs_logf("%s: inode number %u out of range", v->name, ino);
        return EXTFS_EUCLEAN;
    }
    uint32_t group = (ino - 1u) / v->inodes_per_group;
    uint32_t index = (ino - 1u) % v->inodes_per_group;
    extfs_group_desc_t gd;
    extfs_gd_get(v, group, &gd);
    uint64_t byte = (uint64_t)index * v->inode_size;
    uint64_t block = extfs_gd_inode_table(v, &gd) + byte / v->block_size;
    uint32_t in_block = (uint32_t)(byte % v->block_size);
    *lba = v->part_lba + block * v->sectors_per_block + in_block / 512u;
    *offset = in_block % 512u;
    *sectors = (*offset + v->inode_size + 511u) / 512u;
    return EXTFS_OK;
}

/* The whole on-disk inode slot (s_inode_size bytes, at most
 * EXTFS_INODE_MAX), read sector-wise around it. `io` must hold
 * EXTFS_INODE_MAX + 512 bytes; *slot points into it. */
static int extfs_inode_io_read(extfs_volume_t *v, uint32_t ino, uint8_t *io,
                               uint8_t **slot, uint64_t *lba, uint32_t *sectors)
{
    uint32_t offset;
    int rc = extfs_inode_loc(v, ino, lba, &offset, sectors);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (!extfs_plat_disk_read(v->disk, *lba, io, *sectors)) {
        return EXTFS_EIO;
    }
    *slot = io + offset;
    return EXTFS_OK;
}

static uint32_t extfs_inode_csum(const extfs_volume_t *v, uint32_t ino,
                                 const uint8_t *slot)
{
    const extfs_inode_t *raw = (const extfs_inode_t *)(const void *)slot;
    uint32_t gen = raw->i_generation;
    uint16_t zero = 0;
    uint32_t c = extfs_crc32c(v->csum_seed, &ino, 4u);
    c = extfs_crc32c(c, &gen, 4u);

    const size_t lo = offsetof(extfs_inode_t, i_checksum_lo);
    c = extfs_crc32c(c, slot, lo);
    c = extfs_crc32c(c, &zero, 2u);
    c = extfs_crc32c(c, slot + lo + 2u, EXTFS_GOOD_OLD_INODE_SIZE - lo - 2u);
    if (v->inode_size > EXTFS_GOOD_OLD_INODE_SIZE) {
        const size_t hi = offsetof(extfs_inode_t, i_checksum_hi);
        size_t off = hi;
        c = extfs_crc32c(c, slot + EXTFS_GOOD_OLD_INODE_SIZE,
                         hi - EXTFS_GOOD_OLD_INODE_SIZE);
        if (EXTFS_GOOD_OLD_INODE_SIZE + (size_t)raw->i_extra_isize >= hi + 2u) {
            c = extfs_crc32c(c, &zero, 2u);
            off += 2u;
        }
        c = extfs_crc32c(c, slot + off, v->inode_size - off);
    }
    return c;
}

static bool extfs_inode_has_csum_hi(const extfs_volume_t *v, const uint8_t *slot)
{
    const extfs_inode_t *raw = (const extfs_inode_t *)(const void *)slot;
    return v->inode_size > EXTFS_GOOD_OLD_INODE_SIZE &&
           EXTFS_GOOD_OLD_INODE_SIZE + (size_t)raw->i_extra_isize >=
               offsetof(extfs_inode_t, i_checksum_hi) + 2u;
}

static bool extfs_inode_csum_ok(const extfs_volume_t *v, uint32_t ino,
                                const uint8_t *slot)
{
    const extfs_inode_t *raw = (const extfs_inode_t *)(const void *)slot;
    uint32_t calc = extfs_inode_csum(v, ino, slot);
    uint32_t stored = raw->i_checksum_lo;
    if (extfs_inode_has_csum_hi(v, slot)) {
        stored |= (uint32_t)raw->i_checksum_hi << 16;
    } else {
        calc &= 0xFFFFu;
    }
    return stored == calc;
}

static void extfs_inode_csum_set(const extfs_volume_t *v, uint32_t ino, uint8_t *slot)
{
    if (!v->csum) {
        return;
    }
    extfs_inode_t *raw = (extfs_inode_t *)(void *)slot;
    uint32_t c = extfs_inode_csum(v, ino, slot);
    raw->i_checksum_lo = (uint16_t)(c & 0xFFFFu);
    if (extfs_inode_has_csum_hi(v, slot)) {
        raw->i_checksum_hi = (uint16_t)(c >> 16);
    }
}

int extfs_inode_read(extfs_volume_t *v, uint32_t ino, extfs_node_t *node)
{
    uint8_t io[EXTFS_INODE_MAX + 512u];
    uint8_t *slot;
    uint64_t lba;
    uint32_t sectors;
    int rc = extfs_inode_io_read(v, ino, io, &slot, &lba, &sectors);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (v->csum && !extfs_inode_csum_ok(v, ino, slot)) {
        extfs_logf("%s: inode %u checksum mismatch", v->name, ino);
        return EXTFS_EUCLEAN;
    }
    memset(node->raw, 0, sizeof(node->raw));
    memcpy(node->raw, slot, extfs_min_u32(v->inode_size, EXTFS_INODE_CORE));
    node->ino = ino;
    extfs_inode_t *raw = EXTFS_I(node);
    if (v->inode_size > EXTFS_GOOD_OLD_INODE_SIZE &&
        (raw->i_extra_isize > v->inode_size - EXTFS_GOOD_OLD_INODE_SIZE ||
         (raw->i_extra_isize & 3u) != 0u)) {
        extfs_logf("%s: inode %u has a bad i_extra_isize %u", v->name, ino,
                   raw->i_extra_isize);
        return EXTFS_EUCLEAN;
    }
    return EXTFS_OK;
}

static int extfs_inode_store(extfs_volume_t *v, extfs_node_t *node, bool fresh)
{
    if (v->read_only) {
        return EXTFS_EROFS;
    }
    uint8_t io[EXTFS_INODE_MAX + 512u];
    uint8_t *slot;
    uint64_t lba;
    uint32_t sectors;
    int rc = extfs_inode_io_read(v, node->ino, io, &slot, &lba, &sectors);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (fresh) {
        memset(slot, 0, v->inode_size);
    }
    memcpy(slot, node->raw, extfs_min_u32(v->inode_size, EXTFS_INODE_CORE));
    extfs_inode_csum_set(v, node->ino, slot);
    /* Keep the in-memory copy's checksum in step (harmless otherwise). */
    memcpy(node->raw, slot, extfs_min_u32(v->inode_size, EXTFS_INODE_CORE));
    if (!extfs_plat_disk_write(v->disk, lba, io, sectors)) {
        extfs_logf("%s: inode %u write failed", v->name, node->ino);
        return EXTFS_EIO;
    }
    return EXTFS_OK;
}

int extfs_inode_write(extfs_volume_t *v, extfs_node_t *node)
{
    return extfs_inode_store(v, node, false);
}

int extfs_inode_write_new(extfs_volume_t *v, extfs_node_t *node)
{
    return extfs_inode_store(v, node, true);
}

uint32_t extfs_inode_csum_seed(const extfs_volume_t *v, const extfs_node_t *node)
{
    uint32_t ino = node->ino;
    uint32_t gen = EXTFS_I(node)->i_generation;
    uint32_t c = extfs_crc32c(v->csum_seed, &ino, 4u);
    return extfs_crc32c(c, &gen, 4u);
}

bool extfs_inode_has_field(const extfs_volume_t *v, const extfs_node_t *node,
                           size_t field_end)
{
    if (field_end <= EXTFS_GOOD_OLD_INODE_SIZE) {
        return true;
    }
    return v->inode_size > EXTFS_GOOD_OLD_INODE_SIZE &&
           field_end <= EXTFS_INODE_CORE &&
           EXTFS_GOOD_OLD_INODE_SIZE + (size_t)EXTFS_I(node)->i_extra_isize >= field_end;
}

/* ---- fields ---- */

uint64_t extfs_node_size(const extfs_volume_t *v, const extfs_node_t *node)
{
    const extfs_inode_t *raw = EXTFS_I(node);
    if (extfs_node_is_reg(node) || (v->large_dir && extfs_node_is_dir(node)) ||
        extfs_node_is_symlink(node)) {
        return (uint64_t)raw->i_size_lo | (uint64_t)raw->i_size_high << 32;
    }
    return raw->i_size_lo;
}

void extfs_node_set_size(extfs_volume_t *v, extfs_node_t *node, uint64_t size)
{
    extfs_inode_t *raw = EXTFS_I(node);
    raw->i_size_lo = (uint32_t)size;
    raw->i_size_high = (uint32_t)(size >> 32);
    if (size > 0x7FFFFFFFull && extfs_node_is_reg(node) &&
        !(v->sb.s_feature_ro_compat & EXTFS_RO_COMPAT_LARGE_FILE)) {
        v->sb.s_feature_ro_compat |= EXTFS_RO_COMPAT_LARGE_FILE;
        v->ro_compat = v->sb.s_feature_ro_compat;
        v->sb_dirty = true;
    }
}

uint64_t extfs_node_file_acl(const extfs_node_t *node)
{
    const extfs_inode_t *raw = EXTFS_I(node);
    return (uint64_t)raw->i_file_acl_lo | (uint64_t)raw->i_file_acl_high << 32;
}

void extfs_node_set_file_acl(extfs_node_t *node, uint64_t block)
{
    extfs_inode_t *raw = EXTFS_I(node);
    raw->i_file_acl_lo = (uint32_t)block;
    raw->i_file_acl_high = (uint16_t)(block >> 32);
}

uint64_t extfs_node_blocks512(const extfs_volume_t *v, const extfs_node_t *node)
{
    const extfs_inode_t *raw = EXTFS_I(node);
    uint64_t n = raw->i_blocks_lo;
    if (v->huge_file) {
        n |= (uint64_t)raw->i_blocks_high << 32;
        if (raw->i_flags & EXTFS_HUGE_FILE_FL) {
            n *= v->sectors_per_block;
        }
    }
    return n;
}

void extfs_node_add_blocks(extfs_volume_t *v, extfs_node_t *node, int64_t fs_blocks)
{
    extfs_inode_t *raw = EXTFS_I(node);
    uint64_t cur = extfs_node_blocks512(v, node);
    int64_t delta = fs_blocks * (int64_t)v->sectors_per_block;
    uint64_t next = (delta < 0 && (uint64_t)(-delta) > cur) ? 0u
                                                            : (uint64_t)((int64_t)cur + delta);
    raw->i_blocks_lo = (uint32_t)next;
    if (v->huge_file) {
        raw->i_blocks_high = (uint16_t)(next >> 32);
    }
}

uint16_t extfs_node_mode(const extfs_node_t *node)
{
    return EXTFS_I(node)->i_mode;
}

bool extfs_node_is_dir(const extfs_node_t *node)
{
    return (EXTFS_I(node)->i_mode & EXTFS_S_IFMT) == EXTFS_S_IFDIR;
}

bool extfs_node_is_reg(const extfs_node_t *node)
{
    return (EXTFS_I(node)->i_mode & EXTFS_S_IFMT) == EXTFS_S_IFREG;
}

bool extfs_node_is_symlink(const extfs_node_t *node)
{
    return (EXTFS_I(node)->i_mode & EXTFS_S_IFMT) == EXTFS_S_IFLNK;
}

bool extfs_node_has_inline(const extfs_node_t *node)
{
    return (EXTFS_I(node)->i_flags & EXTFS_INLINE_DATA_FL) != 0u;
}

/* Linux's ext4_inode_is_fast_symlink(): the target is in i_block itself. */
bool extfs_node_is_fast_symlink(const extfs_volume_t *v, const extfs_node_t *node)
{
    if (!extfs_node_is_symlink(node) || extfs_node_has_inline(node)) {
        return false;
    }
    if (EXTFS_I(node)->i_flags & EXTFS_EA_INODE_FL) {
        uint64_t size = extfs_node_size(v, node);
        return size != 0u && size < EXTFS_N_BLOCKS * 4u;
    }
    uint64_t ea = extfs_node_file_acl(node) != 0u ? v->sectors_per_block : 0u;
    return extfs_node_blocks512(v, node) == ea;
}

/* Whether this driver may change the node's data. Inline data, encryption,
 * verity, compression and huge-file block accounting it reads (or passes
 * over) but does not write. */
bool extfs_node_writable(const extfs_volume_t *v, const extfs_node_t *node)
{
    const uint32_t ro_flags = EXTFS_INLINE_DATA_FL | EXTFS_ENCRYPT_FL |
                              EXTFS_VERITY_FL | EXTFS_COMPR_FL |
                              EXTFS_HUGE_FILE_FL | EXTFS_EA_INODE_FL |
                              EXTFS_IMMUTABLE_FL | EXTFS_CASEFOLD_FL;
    return !v->read_only && (EXTFS_I(node)->i_flags & ro_flags) == 0u;
}

uint32_t extfs_node_uid(const extfs_node_t *node)
{
    return (uint32_t)EXTFS_I(node)->i_uid | (uint32_t)EXTFS_I(node)->i_uid_high << 16;
}

uint32_t extfs_node_gid(const extfs_node_t *node)
{
    return (uint32_t)EXTFS_I(node)->i_gid | (uint32_t)EXTFS_I(node)->i_gid_high << 16;
}

void extfs_node_set_owner(extfs_node_t *node, uint32_t uid, uint32_t gid)
{
    extfs_inode_t *raw = EXTFS_I(node);
    raw->i_uid = (uint16_t)uid;
    raw->i_uid_high = (uint16_t)(uid >> 16);
    raw->i_gid = (uint16_t)gid;
    raw->i_gid_high = (uint16_t)(gid >> 16);
}

/* ---- times ---- */

void extfs_now(int64_t *sec, uint32_t *nsec)
{
    int64_t ns = extfs_plat_time_ns();
    if (ns < 0) {
        ns = 0;
    }
    *sec = ns / 1000000000;
    *nsec = (uint32_t)(ns % 1000000000);
}

/* Byte offsets of one time's base and extra word in the inode. */
static void extfs_time_fields(char which, size_t *base, size_t *extra)
{
    switch (which) {
    case 'a':
        *base = offsetof(extfs_inode_t, i_atime);
        *extra = offsetof(extfs_inode_t, i_atime_extra);
        break;
    case 'm':
        *base = offsetof(extfs_inode_t, i_mtime);
        *extra = offsetof(extfs_inode_t, i_mtime_extra);
        break;
    case 'c':
        *base = offsetof(extfs_inode_t, i_ctime);
        *extra = offsetof(extfs_inode_t, i_ctime_extra);
        break;
    default: /* 'r': creation */
        *base = offsetof(extfs_inode_t, i_crtime);
        *extra = offsetof(extfs_inode_t, i_crtime_extra);
        break;
    }
}

void extfs_node_get_time(const extfs_volume_t *v, const extfs_node_t *node,
                         char which, int64_t *sec, uint32_t *nsec)
{
    size_t base;
    size_t extra;
    extfs_time_fields(which, &base, &extra);
    *sec = 0;
    *nsec = 0;
    if (!extfs_inode_has_field(v, node, base + 4u)) {
        return;
    }
    uint32_t word;
    memcpy(&word, node->raw + base, 4u);
    *sec = (int64_t)(int32_t)word;
    if (extfs_inode_has_field(v, node, extra + 4u)) {
        uint32_t e;
        memcpy(&e, node->raw + extra, 4u);
        *sec += (int64_t)(e & 3u) << 32;
        *nsec = e >> 2;
        if (*nsec > 999999999u) {
            *nsec = 0;
        }
    }
}

void extfs_node_set_time(const extfs_volume_t *v, extfs_node_t *node,
                         char which, int64_t sec, uint32_t nsec)
{
    size_t base;
    size_t extra;
    extfs_time_fields(which, &base, &extra);
    if (!extfs_inode_has_field(v, node, base + 4u)) {
        return;
    }
    /* What the inode can hold, as Linux clamps it: 32 signed bits of
     * seconds and no nanoseconds without the extra field, two more epoch
     * bits (to 2446) with it. */
    bool has_extra = extfs_inode_has_field(v, node, extra + 4u);
    const int64_t min = -2147483647LL - 1;
    const int64_t max = has_extra ? (1LL << 34) - 1 + min : 2147483647LL;
    if (sec < min) {
        sec = min;
        nsec = 0;
    } else if (sec > max) {
        sec = max;
        nsec = 0;
    }
    uint32_t word = (uint32_t)(int32_t)sec;
    memcpy(node->raw + base, &word, 4u);
    if (has_extra) {
        uint32_t e = (uint32_t)(((sec - (int64_t)(int32_t)sec) >> 32) & 3) |
                     (nsec << 2);
        memcpy(node->raw + extra, &e, 4u);
    }
}

void extfs_node_touch(const extfs_volume_t *v, extfs_node_t *node, bool mtime,
                      bool ctime)
{
    int64_t sec;
    uint32_t nsec;
    extfs_now(&sec, &nsec);
    if (mtime) {
        extfs_node_set_time(v, node, 'm', sec, nsec);
    }
    if (ctime) {
        extfs_node_set_time(v, node, 'c', sec, nsec);
    }
}

/* ---- mapping front end ---- */

int extfs_bmap(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk,
               uint64_t *pblk, uint32_t *run, bool *unwritten)
{
    *unwritten = false;
    if (extfs_node_has_inline(node)) {
        return EXTFS_EINVAL;
    }
    if (EXTFS_I(node)->i_flags & EXTFS_EXTENTS_FL) {
        return extfs_ext_map(v, node, lblk, pblk, run, unwritten);
    }
    return extfs_ind_map(v, node, lblk, pblk, run);
}

int extfs_bmap_alloc(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk,
                     uint32_t count, uint64_t *pblk, uint32_t *got, bool *fresh)
{
    if (!extfs_node_writable(v, node)) {
        return v->read_only ? EXTFS_EROFS : EXTFS_EINVAL;
    }
    if (count == 0u) {
        count = 1u;
    }
    if (EXTFS_I(node)->i_flags & EXTFS_EXTENTS_FL) {
        return extfs_ext_alloc(v, node, lblk, count, pblk, got, fresh);
    }
    return extfs_ind_alloc(v, node, lblk, count, pblk, got, fresh);
}

int extfs_truncate_blocks(extfs_volume_t *v, extfs_node_t *node, uint64_t first)
{
    if (extfs_node_has_inline(node) || extfs_node_is_fast_symlink(v, node)) {
        return EXTFS_OK;   /* nothing in i_block is a block number */
    }
    if (!extfs_node_writable(v, node)) {
        return v->read_only ? EXTFS_EROFS : EXTFS_EINVAL;
    }
    v->map_gen++;
    if (EXTFS_I(node)->i_flags & EXTFS_EXTENTS_FL) {
        return extfs_ext_truncate(v, node, first);
    }
    return extfs_ind_truncate(v, node, first);
}

uint64_t extfs_alloc_goal(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk)
{
    if (lblk > 0u) {
        uint64_t prev = 0;
        uint32_t run = 0;
        bool unwritten = false;
        if (extfs_bmap(v, node, lblk - 1u, &prev, &run, &unwritten) == EXTFS_OK &&
            prev != 0u && prev + 1u < v->blocks_count) {
            return prev + 1u;
        }
    }
    uint32_t group = (node->ino - 1u) / v->inodes_per_group;
    return extfs_group_first_block(v, group);
}

/* ---- inline data ---- */

/* The node's whole inline content: the 60 bytes of i_block followed by the
 * value of its "system.data" extended attribute in the inode body. */
int extfs_inline_load(extfs_volume_t *v, extfs_node_t *node, uint8_t **out,
                      uint32_t *len)
{
    uint8_t io[EXTFS_INODE_MAX + 512u];
    uint8_t *slot;
    uint64_t lba;
    uint32_t sectors;
    int rc = extfs_inode_io_read(v, node->ino, io, &slot, &lba, &sectors);
    if (rc != EXTFS_OK) {
        return rc;
    }
    const uint32_t ibody = EXTFS_N_BLOCKS * 4u;
    const uint8_t *xval = NULL;
    uint32_t xlen = 0;
    const extfs_inode_t *raw = (const extfs_inode_t *)(const void *)slot;
    uint32_t xstart = EXTFS_GOOD_OLD_INODE_SIZE + raw->i_extra_isize;
    if (v->inode_size > EXTFS_GOOD_OLD_INODE_SIZE && xstart + 4u <= v->inode_size) {
        uint32_t magic;
        memcpy(&magic, slot + xstart, 4u);
        if (magic == EXTFS_XATTR_MAGIC) {
            const uint8_t *first = slot + xstart + 4u;
            const uint8_t *end = slot + v->inode_size;
            const uint8_t *e = first;
            while (e + sizeof(extfs_xattr_entry_t) <= end) {
                const extfs_xattr_entry_t *ent = (const extfs_xattr_entry_t *)(const void *)e;
                uint32_t word;
                memcpy(&word, e, 4u);
                if (word == 0u) {
                    break;
                }
                if (e + EXTFS_XATTR_ENTRY_SIZE(ent->e_name_len) > end) {
                    break;
                }
                if (ent->e_name_index == EXTFS_XATTR_INDEX_SYSTEM &&
                    ent->e_name_len == 4u && memcmp(ent->e_name, "data", 4u) == 0 &&
                    ent->e_value_inum == 0u &&
                    first + ent->e_value_offs + ent->e_value_size <= end) {
                    xval = first + ent->e_value_offs;
                    xlen = ent->e_value_size;
                    break;
                }
                e += EXTFS_XATTR_ENTRY_SIZE(ent->e_name_len);
            }
        }
    }
    uint8_t *buf = (uint8_t *)extfs_plat_malloc(ibody + xlen + 1u);
    if (buf == NULL) {
        return EXTFS_ENOMEM;
    }
    memcpy(buf, raw->i_block, ibody);
    if (xlen != 0u) {
        memcpy(buf + ibody, xval, xlen);
    }
    *out = buf;
    *len = ibody + xlen;
    return EXTFS_OK;
}

int extfs_inline_read(extfs_volume_t *v, extfs_node_t *node, uint64_t off,
                      uint8_t *buf, uint32_t len, uint32_t *got)
{
    *got = 0;
    uint64_t size = extfs_node_size(v, node);
    if (off >= size || len == 0u) {
        return EXTFS_OK;
    }
    uint8_t *data;
    uint32_t data_len;
    int rc = extfs_inline_load(v, node, &data, &data_len);
    if (rc != EXTFS_OK) {
        return rc;
    }
    uint64_t end = extfs_min_u64(size, off + len);
    for (uint64_t pos = off; pos < end; ++pos) {
        buf[pos - off] = pos < data_len ? data[pos] : 0u;
    }
    *got = (uint32_t)(end - off);
    extfs_plat_free(data);
    return EXTFS_OK;
}

/* ---- extended attribute block ---- */

static uint32_t extfs_xattr_block_csum(const extfs_volume_t *v, uint64_t block,
                                       const uint8_t *data)
{
    uint32_t zero = 0;
    const size_t off = offsetof(extfs_xattr_header_t, h_checksum);
    uint32_t c = extfs_crc32c(v->csum_seed, &block, 8u);
    c = extfs_crc32c(c, data, off);
    c = extfs_crc32c(c, &zero, 4u);
    return extfs_crc32c(c, data + off + 4u, v->block_size - off - 4u);
}

/* Drop the node's reference to its extended attribute block (it is being
 * deleted): free the block with its last reference, else count one fewer. */
int extfs_xattr_release(extfs_volume_t *v, extfs_node_t *node)
{
    uint64_t block = extfs_node_file_acl(node);
    if (block == 0u) {
        return EXTFS_OK;
    }
    if (block >= v->blocks_count) {
        extfs_logf("%s: inode %u: xattr block %llu out of range", v->name,
                   node->ino, (unsigned long long)block);
        extfs_node_set_file_acl(node, 0u);
        return EXTFS_OK;
    }
    uint8_t *data = (uint8_t *)extfs_block_alloc(v);
    if (data == NULL) {
        return EXTFS_ENOMEM;
    }
    int rc = extfs_read_block(v, block, data);
    if (rc == EXTFS_OK) {
        extfs_xattr_header_t *h = (extfs_xattr_header_t *)(void *)data;
        if (h->h_magic != EXTFS_XATTR_MAGIC) {
            extfs_logf("%s: inode %u: bad xattr block %llu", v->name, node->ino,
                       (unsigned long long)block);
        } else if (h->h_refcount > 1u) {
            h->h_refcount--;
            if (v->csum) {
                h->h_checksum = extfs_xattr_block_csum(v, block, data);
            }
            rc = extfs_write_block(v, block, data);
        } else {
            rc = extfs_free_blocks(v, block, 1u);
        }
    }
    extfs_plat_free(data);
    if (rc == EXTFS_OK) {
        extfs_node_set_file_acl(node, 0u);
        extfs_node_add_blocks(v, node, -1);
    }
    return rc;
}
