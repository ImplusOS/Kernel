#include "ExtFS.h"

/*
 * Block and inode bitmaps. Every change is written straight through, bitmap
 * first and then its group descriptor, before the caller points anything at
 * what it was given: a crash in between leaks a block or an inode (e2fsck
 * gives it back) but never hands one out twice. The superblock's totals are
 * only updated in memory (sb_dirty); the operation writes them once at its
 * end (extfs_sb_flush()) -- e2fsck recomputes those from the descriptors.
 */

static bool extfs_has_group_csum(const extfs_volume_t *v)
{
    return v->csum || v->gdt_csum;
}

static void extfs_mark_bitmap_end(uint8_t *bitmap, uint32_t from, uint32_t to)
{
    for (uint32_t bit = from; bit < to; ++bit) {
        extfs_bit_set(bitmap, bit);
    }
}

static void extfs_mark_if_in_group(const extfs_volume_t *v, uint8_t *bitmap,
                                   uint32_t group, uint64_t block)
{
    uint64_t start = extfs_group_first_block(v, group);
    if (block >= start && block - start < extfs_group_block_count(v, group)) {
        extfs_bit_set(bitmap, (uint32_t)(block - start));
    }
}

static uint32_t extfs_count_free(const uint8_t *bitmap, uint32_t bits)
{
    uint32_t free = 0;
    for (uint32_t bit = 0; bit < bits; ++bit) {
        if (!extfs_bit_test(bitmap, bit)) {
            ++free;
        }
    }
    return free;
}

/* The block bitmap of `group` into `bitmap` (one block). A BLOCK_UNINIT
 * group has none on disk yet: it is what Linux's ext4_init_block_bitmap()
 * would build -- the superblock / descriptor copies, the group's own bitmaps
 * and inode table when they live in it, and the tail past the group's last
 * block -- and *computed is set. */
static int extfs_load_block_bitmap(extfs_volume_t *v, uint32_t group,
                                   const extfs_group_desc_t *gd,
                                   uint8_t *bitmap, bool *computed)
{
    *computed = false;
    if (!(extfs_has_group_csum(v) && (gd->bg_flags & EXTFS_BG_BLOCK_UNINIT))) {
        int rc = extfs_read_block(v, extfs_gd_block_bitmap(v, gd), bitmap);
        if (rc == EXTFS_OK && !extfs_gd_block_bitmap_csum_ok(v, gd, bitmap)) {
            extfs_logf("%s: group %u: block bitmap checksum mismatch; not using "
                       "the group (run e2fsck)", v->name, group);
            return EXTFS_EUCLEAN;
        }
        return rc;
    }
    memset(bitmap, 0, v->block_size);
    uint32_t base = extfs_group_base_meta(v, group);
    for (uint32_t bit = 0; bit < base; ++bit) {
        extfs_bit_set(bitmap, bit);
    }
    extfs_mark_if_in_group(v, bitmap, group, extfs_gd_block_bitmap(v, gd));
    extfs_mark_if_in_group(v, bitmap, group, extfs_gd_inode_bitmap(v, gd));
    uint64_t itable = extfs_gd_inode_table(v, gd);
    for (uint32_t i = 0; i < v->itb_per_group; ++i) {
        extfs_mark_if_in_group(v, bitmap, group, itable + i);
    }
    extfs_mark_bitmap_end(bitmap, extfs_group_block_count(v, group),
                          v->block_size * 8u);
    *computed = true;
    return EXTFS_OK;
}

/* Clear BLOCK_UNINIT: write the computed bitmap out. Refuses (EUCLEAN) a
 * group whose computed bitmap disagrees with its free count -- the layout
 * is not what this driver understands, and guessing would cross-link. */
static int extfs_materialize_block_bitmap(extfs_volume_t *v, uint32_t group,
                                          extfs_group_desc_t *gd,
                                          uint8_t *bitmap)
{
    uint32_t free = extfs_count_free(bitmap, extfs_group_block_count(v, group));
    if (free != extfs_gd_free_blocks(v, gd)) {
        extfs_logf("%s: group %u: uninitialised bitmap has %u free blocks, "
                   "descriptor says %u; not allocating there", v->name, group,
                   free, extfs_gd_free_blocks(v, gd));
        return EXTFS_EUCLEAN;
    }
    gd->bg_flags = (uint16_t)(gd->bg_flags & ~EXTFS_BG_BLOCK_UNINIT);
    extfs_gd_set_block_bitmap_csum(v, gd, bitmap);
    int rc = extfs_write_block(v, extfs_gd_block_bitmap(v, gd), bitmap);
    if (rc == EXTFS_OK) {
        rc = extfs_gd_put(v, group, gd);
    }
    return rc;
}

/* First clear bit in [from, to), or `to`. */
static uint32_t extfs_find_zero(const uint8_t *bitmap, uint32_t from, uint32_t to)
{
    uint32_t bit = from;
    while (bit < to) {
        if ((bit & 7u) == 0u && bit + 8u <= to && bitmap[bit >> 3] == 0xFFu) {
            bit += 8u;
            continue;
        }
        if (!extfs_bit_test(bitmap, bit)) {
            return bit;
        }
        ++bit;
    }
    return to;
}

int extfs_alloc_blocks(extfs_volume_t *v, uint64_t goal, uint32_t want,
                       uint64_t *out_start, uint32_t *out_count)
{
    if (v->read_only) {
        return EXTFS_EROFS;
    }
    if (want == 0u) {
        want = 1u;
    }
    if (goal < v->first_data_block || goal >= v->blocks_count) {
        goal = extfs_group_first_block(v, v->block_group_hint % v->group_count);
    }
    uint32_t goal_group = (uint32_t)((goal - v->first_data_block) / v->blocks_per_group);
    uint8_t *bitmap = (uint8_t *)extfs_block_alloc(v);
    if (bitmap == NULL) {
        return EXTFS_ENOMEM;
    }

    int rc = EXTFS_ENOSPC;
    for (uint32_t i = 0; i < v->group_count; ++i) {
        uint32_t g = (goal_group + i) % v->group_count;
        extfs_group_desc_t gd;
        extfs_gd_get(v, g, &gd);
        if (extfs_gd_free_blocks(v, &gd) == 0u) {
            continue;
        }
        bool computed = false;
        int lr = extfs_load_block_bitmap(v, g, &gd, bitmap, &computed);
        if (lr == EXTFS_EUCLEAN) {
            continue;   /* a damaged group: try the next one */
        }
        if (lr != EXTFS_OK) {
            rc = lr;
            break;
        }
        if (computed && extfs_materialize_block_bitmap(v, g, &gd, bitmap) != EXTFS_OK) {
            continue;
        }

        uint32_t count = extfs_group_block_count(v, g);
        uint32_t from = 0;
        if (g == goal_group) {
            from = (uint32_t)(goal - extfs_group_first_block(v, g));
        }
        uint32_t bit = extfs_find_zero(bitmap, from, count);
        if (bit >= count && from > 0u) {
            bit = extfs_find_zero(bitmap, 0u, from);
            if (bit >= from) {
                bit = count;
            }
        }
        if (bit >= count) {
            continue;   /* the descriptor's count was stale */
        }
        uint32_t n = 0;
        while (n < want && bit + n < count && !extfs_bit_test(bitmap, bit + n)) {
            extfs_bit_set(bitmap, bit + n);
            ++n;
        }

        extfs_gd_set_block_bitmap_csum(v, &gd, bitmap);
        rc = extfs_write_block(v, extfs_gd_block_bitmap(v, &gd), bitmap);
        if (rc != EXTFS_OK) {
            break;
        }
        uint32_t free = extfs_gd_free_blocks(v, &gd);
        extfs_gd_set_free_blocks(v, &gd, free >= n ? free - n : 0u);
        rc = extfs_gd_put(v, g, &gd);
        if (rc != EXTFS_OK) {
            break;
        }
        uint64_t sb_free = extfs_sb_free_blocks(v);
        extfs_sb_set_free_blocks(v, sb_free >= n ? sb_free - n : 0u);
        v->sb_dirty = true;
        *out_start = extfs_group_first_block(v, g) + bit;
        *out_count = n;
        v->block_group_hint = g;
        break;
    }
    extfs_plat_free(bitmap);
    return rc;
}

int extfs_free_blocks(extfs_volume_t *v, uint64_t start, uint64_t count)
{
    if (v->read_only) {
        return EXTFS_EROFS;
    }
    if (count == 0u) {
        return EXTFS_OK;
    }
    uint64_t sb_block = v->block_size == 1024u ? 1u : 0u;
    if (start <= sb_block + v->gdt_blocks || start >= v->blocks_count ||
        count > v->blocks_count - start) {
        extfs_logf("%s: refusing to free blocks %llu+%llu", v->name,
                   (unsigned long long)start, (unsigned long long)count);
        return EXTFS_EUCLEAN;
    }
    uint8_t *bitmap = (uint8_t *)extfs_block_alloc(v);
    if (bitmap == NULL) {
        return EXTFS_ENOMEM;
    }
    int rc = EXTFS_OK;
    uint64_t freed_total = 0;
    while (count > 0u && rc == EXTFS_OK) {
        uint32_t g = (uint32_t)((start - v->first_data_block) / v->blocks_per_group);
        uint64_t gstart = extfs_group_first_block(v, g);
        uint32_t bit = (uint32_t)(start - gstart);
        uint32_t n = (uint32_t)extfs_min_u64(count, extfs_group_block_count(v, g) - bit);

        extfs_group_desc_t gd;
        extfs_gd_get(v, g, &gd);
        bool computed = false;
        rc = extfs_load_block_bitmap(v, g, &gd, bitmap, &computed);
        if (rc == EXTFS_EUCLEAN) {
            /* A damaged group: leave its blocks allocated (e2fsck gives them
             * back) rather than fail the unlink or truncate, as Linux does. */
            rc = EXTFS_OK;
            start += n;
            count -= n;
            continue;
        }
        if (rc != EXTFS_OK) {
            break;
        }
        if (computed) {
            gd.bg_flags = (uint16_t)(gd.bg_flags & ~EXTFS_BG_BLOCK_UNINIT);
        }
        uint32_t freed = 0;
        for (uint32_t i = 0; i < n; ++i) {
            if (extfs_bit_test(bitmap, bit + i)) {
                extfs_bit_clear(bitmap, bit + i);
                ++freed;
            }
        }
        if (freed != n) {
            extfs_logf("%s: %u of blocks %llu+%u were already free", v->name,
                       n - freed, (unsigned long long)start, n);
        }
        extfs_gd_set_block_bitmap_csum(v, &gd, bitmap);
        rc = extfs_write_block(v, extfs_gd_block_bitmap(v, &gd), bitmap);
        if (rc == EXTFS_OK) {
            extfs_gd_set_free_blocks(v, &gd, extfs_gd_free_blocks(v, &gd) + freed);
            rc = extfs_gd_put(v, g, &gd);
        }
        freed_total += freed;
        start += n;
        count -= n;
    }
    extfs_plat_free(bitmap);
    if (freed_total != 0u) {
        extfs_sb_set_free_blocks(v, extfs_sb_free_blocks(v) + freed_total);
        v->sb_dirty = true;
    }
    return rc;
}

static int extfs_load_inode_bitmap(extfs_volume_t *v, const extfs_group_desc_t *gd,
                                   uint8_t *bitmap)
{
    if (extfs_has_group_csum(v) && (gd->bg_flags & EXTFS_BG_INODE_UNINIT)) {
        memset(bitmap, 0, v->block_size);
        extfs_mark_bitmap_end(bitmap, v->inodes_per_group, v->block_size * 8u);
        return EXTFS_OK;
    }
    int rc = extfs_read_block(v, extfs_gd_inode_bitmap(v, gd), bitmap);
    if (rc == EXTFS_OK && !extfs_gd_inode_bitmap_csum_ok(v, gd, bitmap)) {
        extfs_logf("%s: inode bitmap checksum mismatch at block %llu; not using "
                   "the group (run e2fsck)", v->name,
                   (unsigned long long)extfs_gd_inode_bitmap(v, gd));
        return EXTFS_EUCLEAN;
    }
    return rc;
}

int extfs_alloc_inode(extfs_volume_t *v, uint32_t parent_ino, bool is_dir,
                      uint32_t *out_ino)
{
    if (v->read_only) {
        return EXTFS_EROFS;
    }
    uint32_t start_group = parent_ino != 0u ? (parent_ino - 1u) / v->inodes_per_group
                                            : v->inode_group_hint;
    uint8_t *bitmap = (uint8_t *)extfs_block_alloc(v);
    uint8_t *block_bitmap = (uint8_t *)extfs_block_alloc(v);
    if (bitmap == NULL || block_bitmap == NULL) {
        extfs_plat_free(bitmap);
        extfs_plat_free(block_bitmap);
        return EXTFS_ENOMEM;
    }

    int rc = EXTFS_ENOSPC;
    for (uint32_t i = 0; i < v->group_count; ++i) {
        uint32_t g = (start_group + i) % v->group_count;
        extfs_group_desc_t gd;
        extfs_gd_get(v, g, &gd);
        if (extfs_gd_free_inodes(v, &gd) == 0u) {
            continue;
        }
        /* Linux sets the block bitmap of a group up before it puts the
         * group's first inode in it; do the same, so the two never
         * disagree about whether the group is in use. */
        if (extfs_has_group_csum(v) && (gd.bg_flags & EXTFS_BG_BLOCK_UNINIT)) {
            bool computed = false;
            int lr = extfs_load_block_bitmap(v, g, &gd, block_bitmap, &computed);
            if (lr == EXTFS_EUCLEAN) {
                continue;   /* a damaged group: try the next one */
            }
            if (lr != EXTFS_OK) {
                rc = lr;
                break;
            }
            if (computed &&
                extfs_materialize_block_bitmap(v, g, &gd, block_bitmap) != EXTFS_OK) {
                continue;
            }
        }
        int lr = extfs_load_inode_bitmap(v, &gd, bitmap);
        if (lr == EXTFS_EUCLEAN) {
            continue;   /* a damaged group: try the next one */
        }
        if (lr != EXTFS_OK) {
            rc = lr;
            break;
        }
        uint32_t from = (g == 0u && v->first_ino > 1u) ? v->first_ino - 1u : 0u;
        uint32_t bit = extfs_find_zero(bitmap, from, v->inodes_per_group);
        if (bit >= v->inodes_per_group) {
            continue;
        }
        extfs_bit_set(bitmap, bit);
        extfs_gd_set_inode_bitmap_csum(v, &gd, bitmap);
        rc = extfs_write_block(v, extfs_gd_inode_bitmap(v, &gd), bitmap);
        if (rc != EXTFS_OK) {
            break;
        }

        extfs_gd_set_free_inodes(v, &gd, extfs_gd_free_inodes(v, &gd) - 1u);
        if (is_dir) {
            extfs_gd_set_used_dirs(v, &gd, extfs_gd_used_dirs(v, &gd) + 1u);
        }
        if (extfs_has_group_csum(v)) {
            uint32_t used = v->inodes_per_group - extfs_gd_itable_unused(v, &gd);
            if (gd.bg_flags & EXTFS_BG_INODE_UNINIT) {
                gd.bg_flags = (uint16_t)(gd.bg_flags & ~EXTFS_BG_INODE_UNINIT);
                used = 0;
            }
            if (bit + 1u > used) {
                extfs_gd_set_itable_unused(v, &gd, v->inodes_per_group - (bit + 1u));
            }
        }
        rc = extfs_gd_put(v, g, &gd);
        if (rc != EXTFS_OK) {
            break;
        }
        v->sb.s_free_inodes_count--;
        v->sb_dirty = true;
        *out_ino = g * v->inodes_per_group + bit + 1u;
        v->inode_group_hint = g;
        break;
    }
    extfs_plat_free(bitmap);
    extfs_plat_free(block_bitmap);
    return rc;
}

int extfs_free_inode(extfs_volume_t *v, uint32_t ino, bool is_dir)
{
    if (v->read_only) {
        return EXTFS_EROFS;
    }
    if (ino < v->first_ino || ino > v->inodes_count) {
        extfs_logf("%s: refusing to free inode %u", v->name, ino);
        return EXTFS_EUCLEAN;
    }
    uint32_t g = (ino - 1u) / v->inodes_per_group;
    uint32_t bit = (ino - 1u) % v->inodes_per_group;
    uint8_t *bitmap = (uint8_t *)extfs_block_alloc(v);
    if (bitmap == NULL) {
        return EXTFS_ENOMEM;
    }
    extfs_group_desc_t gd;
    extfs_gd_get(v, g, &gd);
    int rc = extfs_load_inode_bitmap(v, &gd, bitmap);
    if (rc == EXTFS_EUCLEAN) {
        extfs_plat_free(bitmap);
        return EXTFS_OK;   /* damaged group: the inode stays allocated (leaked) */
    }
    if (rc == EXTFS_OK) {
        if (!extfs_bit_test(bitmap, bit)) {
            extfs_logf("%s: inode %u was already free", v->name, ino);
            extfs_plat_free(bitmap);
            return EXTFS_OK;
        }
        extfs_bit_clear(bitmap, bit);
        extfs_gd_set_inode_bitmap_csum(v, &gd, bitmap);
        rc = extfs_write_block(v, extfs_gd_inode_bitmap(v, &gd), bitmap);
    }
    extfs_plat_free(bitmap);
    if (rc != EXTFS_OK) {
        return rc;
    }
    extfs_gd_set_free_inodes(v, &gd, extfs_gd_free_inodes(v, &gd) + 1u);
    if (is_dir) {
        uint32_t dirs = extfs_gd_used_dirs(v, &gd);
        extfs_gd_set_used_dirs(v, &gd, dirs > 0u ? dirs - 1u : 0u);
    }
    rc = extfs_gd_put(v, g, &gd);
    if (rc != EXTFS_OK) {
        return rc;
    }
    v->sb.s_free_inodes_count++;
    v->sb_dirty = true;
    return EXTFS_OK;
}
