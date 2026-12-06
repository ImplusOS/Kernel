#include "ExtFS.h"

/*
 * ext2/ext3 block maps: i_block[0..11] point at data, i_block[12] at a block
 * of pointers, [13] at a block of pointer blocks, [14] one level deeper.
 * Pointers are 32-bit, so a block-mapped file only ever uses blocks below
 * 2^32.
 */

#define IND_ROOT_OFFSET offsetof(extfs_inode_t, i_block)

static inline uint32_t ind_get(const uint8_t *buf, uint32_t i)
{
    uint32_t v;
    memcpy(&v, buf + (size_t)i * 4u, 4u);
    return v;
}

static inline void ind_put(uint8_t *buf, uint32_t i, uint32_t value)
{
    memcpy(buf + (size_t)i * 4u, &value, 4u);
}

/* Where logical block `lblk` hangs: the root slot in i_block, how many
 * levels of pointer blocks lie below it (0 = a direct block) and the index
 * at each level. */
typedef struct {
    uint32_t root_slot;
    uint32_t levels;
    uint32_t index[3];
} ind_route_t;

static int ind_route(const extfs_volume_t *v, uint64_t lblk, ind_route_t *r)
{
    const uint64_t apb = v->block_size / 4u;
    if (lblk < EXTFS_NDIR_BLOCKS) {
        r->root_slot = (uint32_t)lblk;
        r->levels = 0;
        return EXTFS_OK;
    }
    lblk -= EXTFS_NDIR_BLOCKS;
    if (lblk < apb) {
        r->root_slot = EXTFS_IND_BLOCK;
        r->levels = 1;
        r->index[0] = (uint32_t)lblk;
        return EXTFS_OK;
    }
    lblk -= apb;
    if (lblk < apb * apb) {
        r->root_slot = EXTFS_DIND_BLOCK;
        r->levels = 2;
        r->index[0] = (uint32_t)(lblk / apb);
        r->index[1] = (uint32_t)(lblk % apb);
        return EXTFS_OK;
    }
    lblk -= apb * apb;
    if (lblk < apb * apb * apb) {
        r->root_slot = EXTFS_TIND_BLOCK;
        r->levels = 3;
        r->index[0] = (uint32_t)(lblk / (apb * apb));
        r->index[1] = (uint32_t)((lblk / apb) % apb);
        r->index[2] = (uint32_t)(lblk % apb);
        return EXTFS_OK;
    }
    return EXTFS_EFBIG;
}

static bool ind_block_ok(const extfs_volume_t *v, uint32_t block)
{
    return block > v->first_data_block && block < v->blocks_count;
}

int extfs_ind_map(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk,
                  uint64_t *pblk, uint32_t *run)
{
    *pblk = 0;
    *run = 1;
    ind_route_t r;
    if (ind_route(v, lblk, &r) != EXTFS_OK) {
        return EXTFS_OK;   /* beyond what a block map addresses: a hole */
    }
    const uint32_t apb = v->block_size / 4u;
    const uint8_t *root = node->raw + IND_ROOT_OFFSET;
    if (r.levels == 0u) {
        uint32_t p = ind_get(root, r.root_slot);
        uint32_t n = 1;
        while (r.root_slot + n < EXTFS_NDIR_BLOCKS) {
            uint32_t q = ind_get(root, r.root_slot + n);
            if (p == 0u ? q != 0u : q != p + n) {
                break;
            }
            ++n;
        }
        if (p != 0u && !ind_block_ok(v, p)) {
            return EXTFS_EUCLEAN;
        }
        *pblk = p;
        *run = n;
        return EXTFS_OK;
    }

    uint32_t block = ind_get(root, r.root_slot);
    if (block == 0u) {
        return EXTFS_OK;
    }
    uint8_t *buf = (uint8_t *)extfs_block_alloc(v);
    if (buf == NULL) {
        return EXTFS_ENOMEM;
    }
    int rc = EXTFS_OK;
    for (uint32_t level = 0; level < r.levels; ++level) {
        if (!ind_block_ok(v, block)) {
            extfs_logf("%s: inode %u: bad indirect block %u", v->name, node->ino, block);
            rc = EXTFS_EUCLEAN;
            break;
        }
        rc = extfs_read_block(v, block, buf);
        if (rc != EXTFS_OK) {
            break;
        }
        uint32_t i = r.index[level];
        if (level + 1u == r.levels) {
            uint32_t p = ind_get(buf, i);
            uint32_t n = 1;
            while (i + n < apb) {
                uint32_t q = ind_get(buf, i + n);
                if (p == 0u ? q != 0u : q != p + n) {
                    break;
                }
                ++n;
            }
            if (p != 0u && !ind_block_ok(v, p)) {
                rc = EXTFS_EUCLEAN;
                break;
            }
            *pblk = p;
            *run = n;
            break;
        }
        block = ind_get(buf, i);
        if (block == 0u) {
            break;  /* a hole at least to the end of this subtree */
        }
    }
    extfs_plat_free(buf);
    return rc;
}

static int ind_new_block(extfs_volume_t *v, extfs_node_t *node, uint64_t goal,
                         uint32_t *out)
{
    uint64_t start;
    uint32_t got;
    int rc = extfs_alloc_blocks(v, goal, 1u, &start, &got);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (start > 0xFFFFFFFFull) {
        (void)extfs_free_blocks(v, start, 1u);
        return EXTFS_ENOSPC;
    }
    rc = extfs_zero_blocks(v, start, 1u);
    if (rc != EXTFS_OK) {
        (void)extfs_free_blocks(v, start, 1u);
        return rc;
    }
    extfs_node_add_blocks(v, node, 1);
    *out = (uint32_t)start;
    return EXTFS_OK;
}

int extfs_ind_alloc(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk,
                    uint32_t count, uint64_t *pblk, uint32_t *got, bool *fresh)
{
    uint64_t p;
    uint32_t run;
    int rc = extfs_ind_map(v, node, lblk, &p, &run);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (p != 0u) {
        *pblk = p;
        *got = extfs_min_u32(run, count);
        *fresh = false;
        return EXTFS_OK;
    }
    ind_route_t r;
    rc = ind_route(v, lblk, &r);
    if (rc != EXTFS_OK) {
        return rc;
    }
    v->map_gen++;
    const uint32_t apb = v->block_size / 4u;
    const uint64_t goal = extfs_alloc_goal(v, node, lblk);
    uint8_t *root = node->raw + IND_ROOT_OFFSET;

    /* Find or build the chain of pointer blocks down to the one that holds
     * the data pointers; `leaf` is that block (or i_block for a direct one). */
    uint8_t *buf = NULL;
    uint32_t leaf_block = 0;
    uint32_t slot = r.root_slot;
    uint32_t limit = EXTFS_NDIR_BLOCKS;
    if (r.levels != 0u) {
        buf = (uint8_t *)extfs_block_alloc(v);
        if (buf == NULL) {
            return EXTFS_ENOMEM;
        }
        uint32_t block = ind_get(root, r.root_slot);
        if (block == 0u) {
            rc = ind_new_block(v, node, goal, &block);
            if (rc != EXTFS_OK) {
                extfs_plat_free(buf);
                return rc;
            }
            ind_put(root, r.root_slot, block);
            memset(buf, 0, v->block_size);
        } else {
            rc = extfs_read_block(v, block, buf);
        }
        for (uint32_t level = 0; rc == EXTFS_OK && level + 1u < r.levels; ++level) {
            uint32_t i = r.index[level];
            uint32_t child = ind_get(buf, i);
            if (child == 0u) {
                rc = ind_new_block(v, node, block + 1u, &child);
                if (rc != EXTFS_OK) {
                    break;
                }
                ind_put(buf, i, child);
                rc = extfs_write_block(v, block, buf);
                if (rc != EXTFS_OK) {
                    break;
                }
                memset(buf, 0, v->block_size);
            } else {
                rc = extfs_read_block(v, child, buf);
            }
            block = child;
        }
        if (rc != EXTFS_OK) {
            extfs_plat_free(buf);
            return rc;
        }
        leaf_block = block;
        slot = r.index[r.levels - 1u];
        limit = apb;
    }
    uint8_t *leaf = buf != NULL ? buf : root;

    uint32_t n = 0;
    while (n < count && slot + n < limit && ind_get(leaf, slot + n) == 0u) {
        ++n;
    }
    uint64_t start;
    uint32_t m;
    rc = extfs_alloc_blocks(v, goal, n, &start, &m);
    if (rc == EXTFS_OK && start + m > 0x100000000ull) {
        (void)extfs_free_blocks(v, start, m);
        rc = EXTFS_ENOSPC;
    }
    if (rc == EXTFS_OK) {
        for (uint32_t k = 0; k < m; ++k) {
            ind_put(leaf, slot + k, (uint32_t)(start + k));
        }
        if (buf != NULL) {
            rc = extfs_write_block(v, leaf_block, buf);
        }
        if (rc == EXTFS_OK) {
            extfs_node_add_blocks(v, node, (int64_t)m);
            *pblk = start;
            *got = m;
            *fresh = true;
        }
    }
    extfs_plat_free(buf);
    return rc;
}

/* Contiguous runs of blocks to free, gathered so a long file costs one
 * bitmap update per run instead of one per block. */
typedef struct {
    uint64_t start;
    uint64_t count;
    int64_t  freed;
    int      rc;
} ind_freer_t;

static void ind_free_flush(extfs_volume_t *v, ind_freer_t *f)
{
    if (f->count != 0u) {
        int rc = extfs_free_blocks(v, f->start, f->count);
        if (f->rc == EXTFS_OK) {
            f->rc = rc;
        }
        f->freed += (int64_t)f->count;
        f->count = 0;
    }
}

static void ind_free_add(extfs_volume_t *v, ind_freer_t *f, uint32_t block)
{
    if (!ind_block_ok(v, block)) {
        extfs_logf("%s: skipping bad block pointer %u", v->name, block);
        return;
    }
    if (f->count != 0u && f->start + f->count == block) {
        f->count++;
        return;
    }
    ind_free_flush(v, f);
    f->start = block;
    f->count = 1;
}

/* Free what *ptr leads to from logical block `first` on. `base` is the
 * first logical block under *ptr and `levels` how many pointer blocks deep
 * it goes (0: *ptr is a data block). *changed when *ptr's block (or *ptr)
 * had to change. */
static int ind_trunc(extfs_volume_t *v, ind_freer_t *f, uint32_t *ptr,
                     uint32_t levels, uint64_t base, uint64_t first, bool *changed)
{
    if (*ptr == 0u) {
        return EXTFS_OK;
    }
    const uint64_t apb = v->block_size / 4u;
    uint64_t span = 1;
    for (uint32_t i = 0; i < levels; ++i) {
        span *= apb;
    }
    if (base + span <= first) {
        return EXTFS_OK;
    }
    if (levels == 0u) {
        ind_free_add(v, f, *ptr);
        *ptr = 0;
        *changed = true;
        return EXTFS_OK;
    }
    if (!ind_block_ok(v, *ptr)) {
        extfs_logf("%s: dropping bad indirect block %u", v->name, *ptr);
        *ptr = 0;
        *changed = true;
        return EXTFS_OK;
    }
    uint8_t *buf = (uint8_t *)extfs_block_alloc(v);
    if (buf == NULL) {
        return EXTFS_ENOMEM;
    }
    int rc = extfs_read_block(v, *ptr, buf);
    bool dirty = false;
    bool any_left = false;
    for (uint32_t i = 0; rc == EXTFS_OK && i < apb; ++i) {
        uint32_t child = ind_get(buf, i);
        uint64_t child_base = base + (uint64_t)i * (span / apb);
        bool child_changed = false;
        rc = ind_trunc(v, f, &child, levels - 1u, child_base, first, &child_changed);
        if (child_changed) {
            ind_put(buf, i, child);
            dirty = true;
        }
        if (child != 0u) {
            any_left = true;
        }
    }
    if (rc == EXTFS_OK) {
        if (!any_left) {
            ind_free_add(v, f, *ptr);
            *ptr = 0;
            *changed = true;
        } else if (dirty) {
            rc = extfs_write_block(v, *ptr, buf);
        }
    }
    extfs_plat_free(buf);
    return rc;
}

int extfs_ind_truncate(extfs_volume_t *v, extfs_node_t *node, uint64_t first)
{
    const uint64_t apb = v->block_size / 4u;
    uint8_t *root = node->raw + IND_ROOT_OFFSET;
    ind_freer_t f = { 0, 0, 0, EXTFS_OK };
    int rc = EXTFS_OK;
    uint64_t base = 0;
    for (uint32_t slot = 0; slot < EXTFS_N_BLOCKS && rc == EXTFS_OK; ++slot) {
        uint32_t levels = slot < EXTFS_NDIR_BLOCKS ? 0u : slot - EXTFS_NDIR_BLOCKS + 1u;
        uint32_t ptr = ind_get(root, slot);
        bool changed = false;
        rc = ind_trunc(v, &f, &ptr, levels, base, first, &changed);
        if (changed) {
            ind_put(root, slot, ptr);
        }
        uint64_t span = 1;
        for (uint32_t i = 0; i < levels; ++i) {
            span *= apb;
        }
        base += span;
    }
    ind_free_flush(v, &f);
    extfs_node_add_blocks(v, node, -f.freed);
    v->map_gen++;
    return rc != EXTFS_OK ? rc : f.rc;
}
