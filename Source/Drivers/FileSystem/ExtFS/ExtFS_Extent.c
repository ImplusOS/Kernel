#include "ExtFS.h"

/*
 * ext4 extent trees. The root lives in i_block (a header and 4 entries);
 * deeper nodes are blocks with a header, entries and, on metadata_csum
 * volumes, a checksum right after eh_max entries. Index entries point at
 * the child covering logical blocks from ei_block on, and -- e2fsck checks
 * this -- ei_block always equals the first key of that child.
 *
 * A node is changed in place (and written) before anything that depends on
 * it; the root's changes reach the disk when the caller writes the inode.
 */

#define EXT_ROOT_OFFSET   offsetof(extfs_inode_t, i_block)
#define EXT_ENTRY_SIZE    12u
#define EXT_HEADER_SIZE   12u
#define EXT_ROOT_MAX      4u

typedef struct {
    uint8_t *buf;       /* node bytes; for the root, inside node->raw */
    uint64_t block;     /* 0 for the root */
    int32_t  index;     /* entry followed (index levels) / found (leaf), -1 none */
} ext_level_t;

typedef struct {
    uint32_t    depth;
    ext_level_t lv[EXTFS_EXT_MAX_DEPTH + 1u];
} ext_path_t;

static inline extfs_extent_header_t *ext_hdr(uint8_t *buf)
{
    return (extfs_extent_header_t *)(void *)buf;
}

static inline extfs_extent_t *ext_leaf(uint8_t *buf, uint32_t i)
{
    return (extfs_extent_t *)(void *)(buf + EXT_HEADER_SIZE + EXT_ENTRY_SIZE * i);
}

static inline extfs_extent_idx_t *ext_idx(uint8_t *buf, uint32_t i)
{
    return (extfs_extent_idx_t *)(void *)(buf + EXT_HEADER_SIZE + EXT_ENTRY_SIZE * i);
}

static inline uint64_t ext_start(const extfs_extent_t *e)
{
    return (uint64_t)e->ee_start_lo | (uint64_t)e->ee_start_hi << 32;
}

static inline void ext_set_start(extfs_extent_t *e, uint64_t block)
{
    e->ee_start_lo = (uint32_t)block;
    e->ee_start_hi = (uint16_t)(block >> 32);
}

static inline uint32_t ext_len(const extfs_extent_t *e)
{
    return e->ee_len <= EXTFS_EXT_INIT_MAX_LEN ? e->ee_len
                                               : (uint32_t)e->ee_len - EXTFS_EXT_INIT_MAX_LEN;
}

static inline bool ext_unwritten(const extfs_extent_t *e)
{
    return e->ee_len > EXTFS_EXT_INIT_MAX_LEN;
}

static inline void ext_set_len(extfs_extent_t *e, uint32_t len, bool unwritten)
{
    e->ee_len = (uint16_t)(unwritten ? len + EXTFS_EXT_INIT_MAX_LEN : len);
}

static inline uint64_t ext_idx_leaf(const extfs_extent_idx_t *ix)
{
    return (uint64_t)ix->ei_leaf_lo | (uint64_t)ix->ei_leaf_hi << 32;
}

static inline void ext_idx_set_leaf(extfs_extent_idx_t *ix, uint64_t block)
{
    ix->ei_leaf_lo = (uint32_t)block;
    ix->ei_leaf_hi = (uint16_t)(block >> 32);
    ix->ei_unused = 0;
}

static uint32_t ext_block_capacity(const extfs_volume_t *v)
{
    return (v->block_size - EXT_HEADER_SIZE) / EXT_ENTRY_SIZE;
}

/* First key of a node: its first extent's or index entry's logical block. */
static uint32_t ext_first_key(uint8_t *buf)
{
    return ext_hdr(buf)->eh_depth == 0u ? ext_leaf(buf, 0)->ee_block
                                        : ext_idx(buf, 0)->ei_block;
}

static uint32_t ext_tail_offset(uint8_t *buf)
{
    return EXT_HEADER_SIZE + EXT_ENTRY_SIZE * ext_hdr(buf)->eh_max;
}

static uint32_t ext_csum(const extfs_volume_t *v, const extfs_node_t *node,
                         uint8_t *buf)
{
    return extfs_crc32c(extfs_inode_csum_seed(v, node), buf, ext_tail_offset(buf));
}

static bool ext_header_ok(uint8_t *buf, uint32_t capacity, uint32_t depth)
{
    extfs_extent_header_t *h = ext_hdr(buf);
    return h->eh_magic == EXTFS_EXT_MAGIC && h->eh_max != 0u &&
           h->eh_max <= capacity && h->eh_entries <= h->eh_max &&
           h->eh_depth == depth;
}

void extfs_ext_init_root(extfs_node_t *node)
{
    uint8_t *root = node->raw + EXT_ROOT_OFFSET;
    memset(root, 0, EXTFS_N_BLOCKS * 4u);
    extfs_extent_header_t *h = ext_hdr(root);
    h->eh_magic = EXTFS_EXT_MAGIC;
    h->eh_entries = 0;
    h->eh_max = EXT_ROOT_MAX;
    h->eh_depth = 0;
    h->eh_generation = 0;
}

static int ext_read_node(extfs_volume_t *v, const extfs_node_t *node,
                         uint64_t block, uint32_t depth, uint8_t **out)
{
    *out = NULL;
    if (block == 0u || block >= v->blocks_count) {
        extfs_logf("%s: inode %u: extent node at block %llu", v->name, node->ino,
                   (unsigned long long)block);
        return EXTFS_EUCLEAN;
    }
    uint8_t *buf = (uint8_t *)extfs_block_alloc(v);
    if (buf == NULL) {
        return EXTFS_ENOMEM;
    }
    int rc = extfs_read_block(v, block, buf);
    if (rc == EXTFS_OK && !ext_header_ok(buf, ext_block_capacity(v), depth)) {
        extfs_logf("%s: inode %u: bad extent node %llu", v->name, node->ino,
                   (unsigned long long)block);
        rc = EXTFS_EUCLEAN;
    }
    if (rc == EXTFS_OK && v->csum && ext_tail_offset(buf) + 4u <= v->block_size) {
        uint32_t stored;
        memcpy(&stored, buf + ext_tail_offset(buf), 4u);
        if (stored != ext_csum(v, node, buf)) {
            extfs_logf("%s: inode %u: extent node %llu checksum mismatch", v->name,
                       node->ino, (unsigned long long)block);
            rc = EXTFS_EUCLEAN;
        }
    }
    if (rc != EXTFS_OK) {
        extfs_plat_free(buf);
        return rc;
    }
    *out = buf;
    return EXTFS_OK;
}

static int ext_write_node(extfs_volume_t *v, const extfs_node_t *node,
                          uint64_t block, uint8_t *buf)
{
    if (v->csum && ext_tail_offset(buf) + 4u <= v->block_size) {
        uint32_t c = ext_csum(v, node, buf);
        memcpy(buf + ext_tail_offset(buf), &c, 4u);
    }
    return extfs_write_block(v, block, buf);
}

static int ext_write_level(extfs_volume_t *v, const extfs_node_t *node,
                           ext_path_t *path, uint32_t level)
{
    if (level == 0u) {
        return EXTFS_OK;   /* the root: written with the inode */
    }
    return ext_write_node(v, node, path->lv[level].block, path->lv[level].buf);
}

static void ext_path_free(ext_path_t *path)
{
    for (uint32_t d = 1; d <= path->depth; ++d) {
        extfs_plat_free(path->lv[d].buf);
        path->lv[d].buf = NULL;
    }
}

/* Last entry whose key is <= lblk, or -1. */
static int32_t ext_search(uint8_t *buf, uint64_t lblk)
{
    extfs_extent_header_t *h = ext_hdr(buf);
    int32_t lo = 0;
    int32_t hi = (int32_t)h->eh_entries - 1;
    int32_t found = -1;
    while (lo <= hi) {
        int32_t mid = lo + (hi - lo) / 2;
        uint32_t key = h->eh_depth == 0u ? ext_leaf(buf, (uint32_t)mid)->ee_block
                                         : ext_idx(buf, (uint32_t)mid)->ei_block;
        if (key <= lblk) {
            found = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    return found;
}

static int ext_find(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk,
                    ext_path_t *path)
{
    memset(path, 0, sizeof(*path));
    uint8_t *root = node->raw + EXT_ROOT_OFFSET;
    extfs_extent_header_t *h = ext_hdr(root);
    if (h->eh_magic != EXTFS_EXT_MAGIC || h->eh_depth > EXTFS_EXT_MAX_DEPTH ||
        !ext_header_ok(root, EXT_ROOT_MAX, h->eh_depth)) {
        extfs_logf("%s: inode %u: bad extent root", v->name, node->ino);
        return EXTFS_EUCLEAN;
    }
    path->depth = h->eh_depth;
    path->lv[0].buf = root;
    path->lv[0].block = 0;
    for (uint32_t d = 0; d < path->depth; ++d) {
        uint8_t *buf = path->lv[d].buf;
        if (ext_hdr(buf)->eh_entries == 0u) {
            extfs_logf("%s: inode %u: empty extent index", v->name, node->ino);
            ext_path_free(path);
            return EXTFS_EUCLEAN;
        }
        int32_t i = ext_search(buf, lblk);
        if (i < 0) {
            i = 0;
        }
        path->lv[d].index = i;
        uint64_t child = ext_idx_leaf(ext_idx(buf, (uint32_t)i));
        uint8_t *cbuf;
        int rc = ext_read_node(v, node, child, path->depth - d - 1u, &cbuf);
        if (rc != EXTFS_OK) {
            path->depth = d;
            ext_path_free(path);
            return rc;
        }
        path->lv[d + 1u].buf = cbuf;
        path->lv[d + 1u].block = child;
    }
    path->lv[path->depth].index = ext_search(path->lv[path->depth].buf, lblk);
    return EXTFS_OK;
}

/* The first logical block mapped after the leaf position the path is at. */
static uint64_t ext_next_key(ext_path_t *path)
{
    uint8_t *leaf = path->lv[path->depth].buf;
    int32_t i = path->lv[path->depth].index;
    if (i + 1 < (int32_t)ext_hdr(leaf)->eh_entries) {
        return ext_leaf(leaf, (uint32_t)(i + 1))->ee_block;
    }
    for (int32_t d = (int32_t)path->depth - 1; d >= 0; --d) {
        uint8_t *buf = path->lv[d].buf;
        int32_t k = path->lv[d].index;
        if (k + 1 < (int32_t)ext_hdr(buf)->eh_entries) {
            return ext_idx(buf, (uint32_t)(k + 1))->ei_block;
        }
    }
    return UINT64_MAX;
}

int extfs_ext_map(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk,
                  uint64_t *pblk, uint32_t *run, bool *unwritten)
{
    *pblk = 0;
    *run = 1;
    *unwritten = false;
    if (lblk > 0xFFFFFFFFull) {
        return EXTFS_OK;
    }
    ext_path_t path;
    int rc = ext_find(v, node, lblk, &path);
    if (rc != EXTFS_OK) {
        return rc;
    }
    uint8_t *leaf = path.lv[path.depth].buf;
    int32_t i = path.lv[path.depth].index;
    if (i >= 0) {
        extfs_extent_t *e = ext_leaf(leaf, (uint32_t)i);
        uint32_t len = ext_len(e);
        if (lblk < (uint64_t)e->ee_block + len) {
            uint64_t start = ext_start(e);
            if (start == 0u || start + len > v->blocks_count) {
                extfs_logf("%s: inode %u: extent maps outside the volume", v->name,
                           node->ino);
                ext_path_free(&path);
                return EXTFS_EUCLEAN;
            }
            *pblk = start + (lblk - e->ee_block);
            *run = (uint32_t)((uint64_t)e->ee_block + len - lblk);
            *unwritten = ext_unwritten(e);
            ext_path_free(&path);
            return EXTFS_OK;
        }
    }
    uint64_t next = ext_next_key(&path);
    ext_path_free(&path);
    uint64_t hole = next > lblk ? next - lblk : 1u;
    *run = (uint32_t)extfs_min_u64(hole, 0xFFFFFFFFull);
    return EXTFS_OK;
}

/* After the first entry of path->lv[level] changed, carry its key up. */
static int ext_fix_keys(extfs_volume_t *v, const extfs_node_t *node,
                        ext_path_t *path, uint32_t level)
{
    for (uint32_t k = level; k > 0u; --k) {
        if (path->lv[k].index != 0) {
            break;
        }
        uint8_t *parent = path->lv[k - 1u].buf;
        extfs_extent_idx_t *ix = ext_idx(parent, (uint32_t)path->lv[k - 1u].index);
        uint32_t key = ext_first_key(path->lv[k].buf);
        if (ix->ei_block == key) {
            break;
        }
        ix->ei_block = key;
        int rc = ext_write_level(v, node, path, k - 1u);
        if (rc != EXTFS_OK) {
            return rc;
        }
    }
    return EXTFS_OK;
}

static int ext_new_node_block(extfs_volume_t *v, extfs_node_t *node, uint64_t goal,
                              uint64_t *out)
{
    uint32_t got = 0;
    int rc = extfs_alloc_blocks(v, goal, 1u, out, &got);
    if (rc == EXTFS_OK) {
        extfs_node_add_blocks(v, node, 1);
    }
    return rc;
}

/* The root is full: move its entries into a new block and make the root a
 * one-entry index above it. */
static int ext_grow(extfs_volume_t *v, extfs_node_t *node, ext_path_t *path)
{
    uint8_t *root = path->lv[0].buf;
    extfs_extent_header_t *rh = ext_hdr(root);
    if (rh->eh_depth >= EXTFS_EXT_MAX_DEPTH) {
        return EXTFS_EFBIG;
    }
    uint64_t goal = extfs_group_first_block(v, (node->ino - 1u) / v->inodes_per_group);
    uint64_t nb;
    int rc = ext_new_node_block(v, node, goal, &nb);
    if (rc != EXTFS_OK) {
        return rc;
    }
    uint8_t *buf = (uint8_t *)extfs_block_alloc(v);
    if (buf == NULL) {
        return EXTFS_ENOMEM;
    }
    memset(buf, 0, v->block_size);
    extfs_extent_header_t *h = ext_hdr(buf);
    h->eh_magic = EXTFS_EXT_MAGIC;
    h->eh_entries = rh->eh_entries;
    h->eh_max = (uint16_t)ext_block_capacity(v);
    h->eh_depth = rh->eh_depth;
    memcpy(buf + EXT_HEADER_SIZE, root + EXT_HEADER_SIZE,
           (size_t)rh->eh_entries * EXT_ENTRY_SIZE);
    rc = ext_write_node(v, node, nb, buf);
    uint32_t key = rh->eh_entries != 0u ? ext_first_key(buf) : 0u;
    extfs_plat_free(buf);
    if (rc != EXTFS_OK) {
        return rc;
    }
    memset(root + EXT_HEADER_SIZE, 0, EXTFS_N_BLOCKS * 4u - EXT_HEADER_SIZE);
    rh->eh_depth = (uint16_t)(rh->eh_depth + 1u);
    rh->eh_entries = 1;
    rh->eh_max = EXT_ROOT_MAX;
    extfs_extent_idx_t *ix = ext_idx(root, 0);
    ix->ei_block = key;
    ext_idx_set_leaf(ix, nb);
    return EXTFS_OK;
}

/* Make room in the full node path->lv[level] (for an insertion of `lblk`):
 * split it into two, or grow the tree when it is the root. The path is
 * stale afterwards; the caller finds it again. */
static int ext_split(extfs_volume_t *v, extfs_node_t *node, ext_path_t *path,
                     uint32_t level, uint64_t lblk)
{
    if (level == 0u) {
        return ext_grow(v, node, path);
    }
    uint8_t *parent = path->lv[level - 1u].buf;
    if (ext_hdr(parent)->eh_entries >= ext_hdr(parent)->eh_max) {
        return ext_split(v, node, path, level - 1u, lblk);
    }

    uint8_t *buf = path->lv[level].buf;
    extfs_extent_header_t *h = ext_hdr(buf);
    uint32_t n = h->eh_entries;
    bool leaf = h->eh_depth == 0u;
    /* Appending past the last extent of a full leaf: start an empty leaf
     * for it rather than leave two half-full ones behind. */
    bool append = leaf && n != 0u && path->lv[level].index == (int32_t)n - 1 &&
                  lblk > ext_leaf(buf, n - 1u)->ee_block;
    uint32_t move = append ? 0u : n / 2u;
    uint32_t keep = n - move;

    uint64_t nb;
    int rc = ext_new_node_block(v, node, path->lv[level].block + 1u, &nb);
    if (rc != EXTFS_OK) {
        return rc;
    }
    uint8_t *nbuf = (uint8_t *)extfs_block_alloc(v);
    if (nbuf == NULL) {
        return EXTFS_ENOMEM;
    }
    memset(nbuf, 0, v->block_size);
    extfs_extent_header_t *nh = ext_hdr(nbuf);
    nh->eh_magic = EXTFS_EXT_MAGIC;
    nh->eh_max = (uint16_t)ext_block_capacity(v);
    nh->eh_depth = h->eh_depth;
    nh->eh_entries = (uint16_t)move;
    memcpy(nbuf + EXT_HEADER_SIZE, buf + EXT_HEADER_SIZE + (size_t)keep * EXT_ENTRY_SIZE,
           (size_t)move * EXT_ENTRY_SIZE);
    uint32_t key = move != 0u ? ext_first_key(nbuf) : (uint32_t)lblk;
    rc = ext_write_node(v, node, nb, nbuf);
    extfs_plat_free(nbuf);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (move != 0u) {
        memset(buf + EXT_HEADER_SIZE + (size_t)keep * EXT_ENTRY_SIZE, 0,
               (size_t)move * EXT_ENTRY_SIZE);
        h->eh_entries = (uint16_t)keep;
        rc = ext_write_level(v, node, path, level);
        if (rc != EXTFS_OK) {
            return rc;
        }
    }

    extfs_extent_header_t *ph = ext_hdr(parent);
    uint32_t pos = (uint32_t)path->lv[level - 1u].index + 1u;
    memmove(parent + EXT_HEADER_SIZE + (size_t)(pos + 1u) * EXT_ENTRY_SIZE,
            parent + EXT_HEADER_SIZE + (size_t)pos * EXT_ENTRY_SIZE,
            (size_t)(ph->eh_entries - pos) * EXT_ENTRY_SIZE);
    extfs_extent_idx_t *ix = ext_idx(parent, pos);
    ix->ei_block = key;
    ext_idx_set_leaf(ix, nb);
    ph->eh_entries = (uint16_t)(ph->eh_entries + 1u);
    return ext_write_level(v, node, path, level - 1u);
}

/* Map [lblk, lblk + len) to [pstart, ...): merged into a neighbour when it
 * continues one, else a new extent, splitting nodes as needed. */
static int ext_insert(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk,
                      uint32_t len, uint64_t pstart, bool unwritten)
{
    const uint32_t max_len = unwritten ? EXTFS_EXT_INIT_MAX_LEN - 1u
                                       : EXTFS_EXT_INIT_MAX_LEN;
    if (len == 0u || len > max_len || lblk + len > 0x100000000ull) {
        return EXTFS_EINVAL;
    }
    v->map_gen++;
    for (uint32_t attempt = 0; attempt < 4u * (EXTFS_EXT_MAX_DEPTH + 1u); ++attempt) {
        ext_path_t path;
        int rc = ext_find(v, node, lblk, &path);
        if (rc != EXTFS_OK) {
            return rc;
        }
        uint32_t d = path.depth;
        uint8_t *leaf = path.lv[d].buf;
        extfs_extent_header_t *h = ext_hdr(leaf);
        int32_t i = path.lv[d].index;

        if (i >= 0) {
            extfs_extent_t *e = ext_leaf(leaf, (uint32_t)i);
            uint32_t el = ext_len(e);
            if (ext_unwritten(e) == unwritten &&
                (uint64_t)e->ee_block + el == lblk && ext_start(e) + el == pstart &&
                el + len <= max_len) {
                ext_set_len(e, el + len, unwritten);
                rc = ext_write_level(v, node, &path, d);
                ext_path_free(&path);
                return rc;
            }
        }
        if (i + 1 < (int32_t)h->eh_entries) {
            extfs_extent_t *e = ext_leaf(leaf, (uint32_t)(i + 1));
            uint32_t el = ext_len(e);
            if (ext_unwritten(e) == unwritten && lblk + len == e->ee_block &&
                pstart + len == ext_start(e) && el + len <= max_len) {
                e->ee_block = (uint32_t)lblk;
                ext_set_start(e, pstart);
                ext_set_len(e, el + len, unwritten);
                path.lv[d].index = i + 1;
                rc = ext_write_level(v, node, &path, d);
                if (rc == EXTFS_OK) {
                    rc = ext_fix_keys(v, node, &path, d);
                }
                ext_path_free(&path);
                return rc;
            }
        }
        if (h->eh_entries < h->eh_max) {
            uint32_t pos = (uint32_t)(i + 1);
            memmove(leaf + EXT_HEADER_SIZE + (size_t)(pos + 1u) * EXT_ENTRY_SIZE,
                    leaf + EXT_HEADER_SIZE + (size_t)pos * EXT_ENTRY_SIZE,
                    (size_t)(h->eh_entries - pos) * EXT_ENTRY_SIZE);
            extfs_extent_t *e = ext_leaf(leaf, pos);
            e->ee_block = (uint32_t)lblk;
            ext_set_start(e, pstart);
            ext_set_len(e, len, unwritten);
            h->eh_entries = (uint16_t)(h->eh_entries + 1u);
            path.lv[d].index = (int32_t)pos;
            rc = ext_write_level(v, node, &path, d);
            if (rc == EXTFS_OK && pos == 0u) {
                rc = ext_fix_keys(v, node, &path, d);
            }
            ext_path_free(&path);
            return rc;
        }
        rc = ext_split(v, node, &path, d, lblk);
        ext_path_free(&path);
        if (rc != EXTFS_OK) {
            return rc;
        }
    }
    extfs_logf("%s: inode %u: extent insert did not converge", v->name, node->ino);
    return EXTFS_EUCLEAN;
}

/* Mark [lblk, lblk + n), inside one unwritten extent, written. */
static int ext_convert(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk,
                       uint32_t n)
{
    ext_path_t path;
    int rc = ext_find(v, node, lblk, &path);
    if (rc != EXTFS_OK) {
        return rc;
    }
    int32_t i = path.lv[path.depth].index;
    if (i < 0) {
        ext_path_free(&path);
        return EXTFS_EUCLEAN;
    }
    extfs_extent_t *e = ext_leaf(path.lv[path.depth].buf, (uint32_t)i);
    uint64_t eb = e->ee_block;
    uint32_t el = ext_len(e);
    uint64_t es = ext_start(e);
    if (!ext_unwritten(e) || lblk < eb || lblk + n > eb + el) {
        ext_path_free(&path);
        return EXTFS_EUCLEAN;
    }
    uint32_t left = (uint32_t)(lblk - eb);
    uint32_t right = (uint32_t)(eb + el - (lblk + n));
    if (left == 0u) {
        ext_set_len(e, n, false);
    } else {
        ext_set_len(e, left, true);
    }
    v->map_gen++;
    rc = ext_write_level(v, node, &path, path.depth);
    ext_path_free(&path);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (left != 0u) {
        rc = ext_insert(v, node, lblk, n, es + left, false);
        if (rc != EXTFS_OK) {
            return rc;
        }
    }
    if (right != 0u) {
        rc = ext_insert(v, node, lblk + n, right, es + left + n, true);
    }
    return rc;
}

int extfs_ext_alloc(extfs_volume_t *v, extfs_node_t *node, uint64_t lblk,
                    uint32_t count, uint64_t *pblk, uint32_t *got, bool *fresh)
{
    if (lblk > 0xFFFFFFFFull) {
        return EXTFS_EFBIG;
    }
    count = (uint32_t)extfs_min_u64(count, 0x100000000ull - lblk);
    uint64_t p;
    uint32_t run;
    bool unwritten;
    int rc = extfs_ext_map(v, node, lblk, &p, &run, &unwritten);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (p != 0u && !unwritten) {
        *pblk = p;
        *got = extfs_min_u32(run, count);
        *fresh = false;
        return EXTFS_OK;
    }
    if (p != 0u) {
        uint32_t n = extfs_min_u32(run, count);
        rc = ext_convert(v, node, lblk, n);
        if (rc != EXTFS_OK) {
            return rc;
        }
        *pblk = p;
        *got = n;
        *fresh = true;
        return EXTFS_OK;
    }

    uint32_t n = extfs_min_u32(extfs_min_u32(run, count), EXTFS_EXT_INIT_MAX_LEN);
    uint64_t start;
    uint32_t m;
    rc = extfs_alloc_blocks(v, extfs_alloc_goal(v, node, lblk), n, &start, &m);
    if (rc != EXTFS_OK) {
        return rc;
    }
    rc = ext_insert(v, node, lblk, m, start, false);
    if (rc != EXTFS_OK) {
        (void)extfs_free_blocks(v, start, m);
        return rc;
    }
    extfs_node_add_blocks(v, node, (int64_t)m);
    *pblk = start;
    *got = m;
    *fresh = true;
    return EXTFS_OK;
}

/* Free everything from logical block `first` on below the node `buf`
 * (`depth` levels above its leaves); *empty when nothing is left in it. */
static int ext_trunc_level(extfs_volume_t *v, extfs_node_t *node, uint8_t *buf,
                           uint32_t depth, uint64_t first, bool *empty)
{
    extfs_extent_header_t *h = ext_hdr(buf);
    int rc = EXTFS_OK;
    if (depth == 0u) {
        while (h->eh_entries > 0u && rc == EXTFS_OK) {
            extfs_extent_t *e = ext_leaf(buf, h->eh_entries - 1u);
            uint64_t eb = e->ee_block;
            uint32_t el = ext_len(e);
            uint64_t es = ext_start(e);
            if (eb >= first) {
                rc = extfs_free_blocks(v, es, el);
                extfs_node_add_blocks(v, node, -(int64_t)el);
                memset(e, 0, sizeof(*e));
                h->eh_entries = (uint16_t)(h->eh_entries - 1u);
                continue;
            }
            if (eb + el > first) {
                uint32_t keep = (uint32_t)(first - eb);
                rc = extfs_free_blocks(v, es + keep, el - keep);
                extfs_node_add_blocks(v, node, -(int64_t)(el - keep));
                ext_set_len(e, keep, ext_unwritten(e));
            }
            break;
        }
    } else {
        while (h->eh_entries > 0u && rc == EXTFS_OK) {
            extfs_extent_idx_t *ix = ext_idx(buf, h->eh_entries - 1u);
            uint64_t child = ext_idx_leaf(ix);
            uint32_t key = ix->ei_block;
            uint8_t *cbuf;
            rc = ext_read_node(v, node, child, depth - 1u, &cbuf);
            if (rc != EXTFS_OK) {
                break;
            }
            bool child_empty = false;
            rc = ext_trunc_level(v, node, cbuf, depth - 1u, first, &child_empty);
            if (rc == EXTFS_OK) {
                if (child_empty) {
                    rc = extfs_free_blocks(v, child, 1u);
                    extfs_node_add_blocks(v, node, -1);
                    memset(ix, 0, sizeof(*ix));
                    h->eh_entries = (uint16_t)(h->eh_entries - 1u);
                } else {
                    rc = ext_write_node(v, node, child, cbuf);
                }
            }
            extfs_plat_free(cbuf);
            if (key < first || !child_empty) {
                break;  /* the children before this one hold nothing past `first` */
            }
        }
    }
    *empty = h->eh_entries == 0u;
    return rc;
}

int extfs_ext_truncate(extfs_volume_t *v, extfs_node_t *node, uint64_t first)
{
    uint8_t *root = node->raw + EXT_ROOT_OFFSET;
    extfs_extent_header_t *h = ext_hdr(root);
    if (h->eh_depth > EXTFS_EXT_MAX_DEPTH ||
        !ext_header_ok(root, EXT_ROOT_MAX, h->eh_depth)) {
        extfs_logf("%s: inode %u: bad extent root", v->name, node->ino);
        return EXTFS_EUCLEAN;
    }
    if (first > 0xFFFFFFFFull) {
        return EXTFS_OK;
    }
    bool empty = false;
    int rc = ext_trunc_level(v, node, root, h->eh_depth, first, &empty);
    if (empty && h->eh_depth != 0u) {
        h->eh_depth = 0;
        h->eh_max = EXT_ROOT_MAX;
    }
    v->map_gen++;
    return rc;
}
