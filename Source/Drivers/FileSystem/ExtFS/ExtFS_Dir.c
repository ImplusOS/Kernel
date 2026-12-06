#include "ExtFS.h"

/*
 * Directories. A directory is a file of blocks of variable-length entries
 * (linear), and, with dir_index, may carry a hash tree over them: block 0
 * then holds "." and ".." followed by the root of the index, interior
 * index blocks pose as one empty entry spanning the block, and the leaves
 * are ordinary entry blocks, each holding the names of one hash range.
 * On metadata_csum volumes each leaf ends in a 12-byte checksum "entry"
 * (the tail) and each index block in an 8-byte dx tail.
 *
 * New directories start linear; one that outgrows its first block is
 * turned into an indexed one, as Linux does (make_indexed_dir).
 */

#define DX_TAIL_SIZE        8u
#define DX_MAX_FRAMES       3u

/* ---- entry fields (entries are only 4-byte aligned) ---- */

static inline uint32_t de_ino(const uint8_t *de)
{
    uint32_t ino;
    memcpy(&ino, de, 4u);
    return ino;
}

static inline void de_set_ino(uint8_t *de, uint32_t ino)
{
    memcpy(de, &ino, 4u);
}

static inline uint32_t de_rec_len(const extfs_volume_t *v, const uint8_t *de)
{
    uint16_t raw;
    memcpy(&raw, de + 4, 2u);
    if (v->block_size >= 65536u && (raw == 0xFFFFu || raw == 0u)) {
        return v->block_size;
    }
    return raw;
}

static inline void de_set_rec_len(uint8_t *de, uint32_t len)
{
    uint16_t raw = len >= 65536u ? (uint16_t)0xFFFFu : (uint16_t)len;
    memcpy(de + 4, &raw, 2u);
}

static inline uint32_t de_name_len(const extfs_volume_t *v, const uint8_t *de)
{
    return v->filetype ? de[6] : ((uint32_t)de[6] | (uint32_t)de[7] << 8);
}

static inline uint8_t de_type(const extfs_volume_t *v, const uint8_t *de)
{
    return (v->filetype && de[7] <= EXTFS_FT_SYMLINK) ? de[7] : (uint8_t)EXTFS_FT_UNKNOWN;
}

static void de_fill(const extfs_volume_t *v, uint8_t *de, uint32_t ino,
                    const char *name, uint32_t len, uint8_t type, uint32_t rec_len)
{
    de_set_ino(de, ino);
    de_set_rec_len(de, rec_len);
    de[6] = (uint8_t)len;
    de[7] = v->filetype ? type : 0u;
    memcpy(de + EXTFS_DIRENT_HEADER, name, len);
    uint32_t used = EXTFS_DIR_REC_LEN(len);
    if (used > EXTFS_DIRENT_HEADER + len) {
        memset(de + EXTFS_DIRENT_HEADER + len, 0, used - EXTFS_DIRENT_HEADER - len);
    }
}

uint8_t extfs_mode_to_ft(uint16_t mode)
{
    switch (mode & EXTFS_S_IFMT) {
    case EXTFS_S_IFREG:  return EXTFS_FT_REG_FILE;
    case EXTFS_S_IFDIR:  return EXTFS_FT_DIR;
    case EXTFS_S_IFCHR:  return EXTFS_FT_CHRDEV;
    case EXTFS_S_IFBLK:  return EXTFS_FT_BLKDEV;
    case EXTFS_S_IFIFO:  return EXTFS_FT_FIFO;
    case EXTFS_S_IFSOCK: return EXTFS_FT_SOCK;
    case EXTFS_S_IFLNK:  return EXTFS_FT_SYMLINK;
    default:             return EXTFS_FT_UNKNOWN;
    }
}

/* ---- leaf checksums ---- */

static bool de_has_tail(const extfs_volume_t *v, const uint8_t *block)
{
    const uint8_t *t = block + v->block_size - EXTFS_DIRENT_TAIL_SIZE;
    uint16_t rec_len;
    memcpy(&rec_len, t + 4, 2u);
    return de_ino(t) == 0u && rec_len == EXTFS_DIRENT_TAIL_SIZE && t[6] == 0u &&
           t[7] == EXTFS_DIRENT_TAIL_FT;
}

static uint32_t de_block_csum(const extfs_volume_t *v, const extfs_node_t *dir,
                              const uint8_t *block)
{
    return extfs_crc32c(extfs_inode_csum_seed(v, dir), block,
                        v->block_size - EXTFS_DIRENT_TAIL_SIZE);
}

void extfs_dirent_set_tail(const extfs_volume_t *v, const extfs_node_t *dir,
                           uint8_t *block)
{
    if (!v->csum) {
        return;
    }
    uint8_t *t = block + v->block_size - EXTFS_DIRENT_TAIL_SIZE;
    memset(t, 0, EXTFS_DIRENT_TAIL_SIZE);
    de_set_rec_len(t, EXTFS_DIRENT_TAIL_SIZE);
    t[7] = EXTFS_DIRENT_TAIL_FT;
    uint32_t c = de_block_csum(v, dir, block);
    memcpy(t + 8, &c, 4u);
}

/* Where the entries of a leaf end. */
static uint32_t leaf_limit(const extfs_volume_t *v)
{
    return v->block_size - (v->csum ? EXTFS_DIRENT_TAIL_SIZE : 0u);
}

static bool dir_is_dx(const extfs_volume_t *v, const extfs_node_t *dir)
{
    return v->dir_index && (EXTFS_I(dir)->i_flags & EXTFS_INDEX_FL) != 0u &&
           !extfs_node_has_inline(dir);
}

/* An interior index block: one empty entry spanning the whole block. */
static bool dx_is_node_block(const extfs_volume_t *v, const uint8_t *block)
{
    return de_ino(block) == 0u && de_rec_len(v, block) == v->block_size &&
           block[6] == 0u;
}

/* Whether a directory block read from disk may be used: its checksum
 * matches, or it is an index block (checked separately), or the volume has
 * no checksums. *limit is where its entries end. */
static bool dir_block_ok(const extfs_volume_t *v, const extfs_node_t *dir,
                         uint64_t lblk, const uint8_t *block, uint32_t *limit)
{
    if (!v->csum) {
        *limit = v->block_size;
        return true;
    }
    if (de_has_tail(v, block)) {
        *limit = v->block_size - EXTFS_DIRENT_TAIL_SIZE;
        uint32_t stored;
        memcpy(&stored, block + v->block_size - 4u, 4u);
        return stored == de_block_csum(v, dir, block);
    }
    *limit = v->block_size;
    return dir_is_dx(v, dir) && (lblk == 0u || dx_is_node_block(v, block));
}

/* Check the entry at `off` of a block whose entries end at `limit`. */
static bool de_valid(const extfs_volume_t *v, const uint8_t *block, uint32_t off,
                     uint32_t limit, uint32_t *rec_len)
{
    if (off + EXTFS_DIRENT_HEADER > limit) {
        return false;
    }
    const uint8_t *de = block + off;
    uint32_t rl = de_rec_len(v, de);
    uint32_t nl = de_name_len(v, de);
    if (rl < EXTFS_DIRENT_HEADER || (rl & 3u) != 0u || off + rl > limit ||
        nl > EXTFS_NAME_LEN || EXTFS_DIRENT_HEADER + nl > rl ||
        (de_ino(de) != 0u && (nl == 0u || de_ino(de) > v->inodes_count))) {
        return false;
    }
    *rec_len = rl;
    return true;
}

static void dir_corrupt(const extfs_volume_t *v, const extfs_node_t *dir,
                        uint64_t lblk, const char *what)
{
    extfs_logf("%s: directory inode %u block %llu: %s", v->name, dir->ino,
               (unsigned long long)lblk, what);
}

static uint64_t dir_nblocks(const extfs_volume_t *v, const extfs_node_t *dir)
{
    return (extfs_node_size(v, dir) + v->block_size - 1u) >> v->block_log;
}

/* Physical block of directory block `lblk`; 0 for a hole. */
static int dir_map(extfs_volume_t *v, extfs_node_t *dir, uint64_t lblk,
                   uint64_t *pblk)
{
    uint32_t run;
    bool unwritten;
    int rc = extfs_bmap(v, dir, lblk, pblk, &run, &unwritten);
    if (rc == EXTFS_OK && unwritten) {
        *pblk = 0;
    }
    return rc;
}

/* ---- name hashing (fs/ext4/hash.c) ---- */

static uint32_t rol32(uint32_t x, uint32_t s)
{
    return (x << s) | (x >> (32u - s));
}

static void tea_transform(uint32_t buf[4], const uint32_t in[4])
{
    uint32_t sum = 0;
    uint32_t b0 = buf[0];
    uint32_t b1 = buf[1];
    const uint32_t a = in[0], b = in[1], c = in[2], d = in[3];
    for (int n = 0; n < 16; ++n) {
        sum += 0x9E3779B9u;
        b0 += ((b1 << 4) + a) ^ (b1 + sum) ^ ((b1 >> 5) + b);
        b1 += ((b0 << 4) + c) ^ (b0 + sum) ^ ((b0 >> 5) + d);
    }
    buf[0] += b0;
    buf[1] += b1;
}

#define MD4_F(x, y, z) ((z) ^ ((x) & ((y) ^ (z))))
#define MD4_G(x, y, z) (((x) & (y)) + (((x) ^ (y)) & (z)))
#define MD4_H(x, y, z) ((x) ^ (y) ^ (z))
#define MD4_ROUND(f, a, b, c, d, x, s) ((a) += f((b), (c), (d)) + (x), (a) = rol32((a), (s)))
#define MD4_K2 013240474631u
#define MD4_K3 015666365641u

static void half_md4_transform(uint32_t buf[4], const uint32_t in[8])
{
    uint32_t a = buf[0], b = buf[1], c = buf[2], d = buf[3];

    MD4_ROUND(MD4_F, a, b, c, d, in[0], 3);
    MD4_ROUND(MD4_F, d, a, b, c, in[1], 7);
    MD4_ROUND(MD4_F, c, d, a, b, in[2], 11);
    MD4_ROUND(MD4_F, b, c, d, a, in[3], 19);
    MD4_ROUND(MD4_F, a, b, c, d, in[4], 3);
    MD4_ROUND(MD4_F, d, a, b, c, in[5], 7);
    MD4_ROUND(MD4_F, c, d, a, b, in[6], 11);
    MD4_ROUND(MD4_F, b, c, d, a, in[7], 19);

    MD4_ROUND(MD4_G, a, b, c, d, in[1] + MD4_K2, 3);
    MD4_ROUND(MD4_G, d, a, b, c, in[3] + MD4_K2, 5);
    MD4_ROUND(MD4_G, c, d, a, b, in[5] + MD4_K2, 9);
    MD4_ROUND(MD4_G, b, c, d, a, in[7] + MD4_K2, 13);
    MD4_ROUND(MD4_G, a, b, c, d, in[0] + MD4_K2, 3);
    MD4_ROUND(MD4_G, d, a, b, c, in[2] + MD4_K2, 5);
    MD4_ROUND(MD4_G, c, d, a, b, in[4] + MD4_K2, 9);
    MD4_ROUND(MD4_G, b, c, d, a, in[6] + MD4_K2, 13);

    MD4_ROUND(MD4_H, a, b, c, d, in[3] + MD4_K3, 3);
    MD4_ROUND(MD4_H, d, a, b, c, in[7] + MD4_K3, 9);
    MD4_ROUND(MD4_H, c, d, a, b, in[2] + MD4_K3, 11);
    MD4_ROUND(MD4_H, b, c, d, a, in[6] + MD4_K3, 15);
    MD4_ROUND(MD4_H, a, b, c, d, in[1] + MD4_K3, 3);
    MD4_ROUND(MD4_H, d, a, b, c, in[5] + MD4_K3, 9);
    MD4_ROUND(MD4_H, c, d, a, b, in[0] + MD4_K3, 11);
    MD4_ROUND(MD4_H, b, c, d, a, in[4] + MD4_K3, 15);

    buf[0] += a;
    buf[1] += b;
    buf[2] += c;
    buf[3] += d;
}

/* A byte of the name as the hash sees it: sign-extended for the "signed"
 * variants (what x86 Linux computed before the unsigned flag existed). */
static inline uint32_t hash_char(const char *name, uint32_t i, bool is_unsigned)
{
    uint8_t c = (uint8_t)name[i];
    return is_unsigned ? (uint32_t)c : (uint32_t)(int32_t)(int8_t)c;
}

static uint32_t dx_hack_hash(const char *name, uint32_t len, bool is_unsigned)
{
    uint32_t hash0 = 0x12A3FE2Du;
    uint32_t hash1 = 0x37ABE8F9u;
    for (uint32_t i = 0; i < len; ++i) {
        uint32_t hash = hash1 + (hash0 ^ (hash_char(name, i, is_unsigned) * 7152373u));
        if (hash & 0x80000000u) {
            hash -= 0x7FFFFFFFu;
        }
        hash1 = hash0;
        hash0 = hash;
    }
    return hash0 << 1;
}

static void str2hashbuf(const char *msg, uint32_t len, uint32_t *buf, int num,
                        bool is_unsigned)
{
    uint32_t pad = len | (len << 8);
    pad |= pad << 16;
    uint32_t val = pad;
    if (len > (uint32_t)num * 4u) {
        len = (uint32_t)num * 4u;
    }
    for (uint32_t i = 0; i < len; ++i) {
        val = hash_char(msg, i, is_unsigned) + (val << 8);
        if ((i % 4u) == 3u) {
            *buf++ = val;
            val = pad;
            num--;
        }
    }
    if (--num >= 0) {
        *buf++ = val;
    }
    while (--num >= 0) {
        *buf++ = pad;
    }
}

uint32_t extfs_dx_hash(const extfs_volume_t *v, uint8_t version, const char *name,
                       uint32_t len, uint32_t *minor)
{
    uint32_t buf[4] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u };
    for (uint32_t i = 0; i < 4u; ++i) {
        if (v->hash_seed[i] != 0u) {
            memcpy(buf, v->hash_seed, sizeof(buf));
            break;
        }
    }
    uint32_t hash = 0;
    uint32_t minor_hash = 0;
    uint32_t in[8];
    bool is_unsigned = version >= EXTFS_DX_HASH_LEGACY_UNSIGNED;
    switch (version) {
    case EXTFS_DX_HASH_LEGACY:
    case EXTFS_DX_HASH_LEGACY_UNSIGNED:
        hash = dx_hack_hash(name, len, is_unsigned);
        break;
    case EXTFS_DX_HASH_HALF_MD4:
    case EXTFS_DX_HASH_HALF_MD4_UNSIGNED: {
        const char *p = name;
        int32_t left = (int32_t)len;
        while (left > 0) {
            str2hashbuf(p, (uint32_t)left, in, 8, is_unsigned);
            half_md4_transform(buf, in);
            left -= 32;
            p += 32;
        }
        minor_hash = buf[2];
        hash = buf[1];
        break;
    }
    case EXTFS_DX_HASH_TEA:
    case EXTFS_DX_HASH_TEA_UNSIGNED: {
        const char *p = name;
        int32_t left = (int32_t)len;
        while (left > 0) {
            str2hashbuf(p, (uint32_t)left, in, 4, is_unsigned);
            tea_transform(buf, in);
            left -= 16;
            p += 16;
        }
        hash = buf[0];
        minor_hash = buf[1];
        break;
    }
    default:
        hash = 0;
        break;
    }
    hash &= ~1u;
    if (hash == (0x7FFFFFFFu << 1)) {
        hash = (0x7FFFFFFFu - 1u) << 1;
    }
    if (minor != NULL) {
        *minor = minor_hash;
    }
    return hash;
}

/* The version a tree's root names, adjusted for the volume's char sign. */
static uint8_t dx_effective_version(const extfs_volume_t *v, uint8_t on_disk)
{
    if (on_disk <= EXTFS_DX_HASH_TEA && (v->sb.s_flags & EXTFS_FLAGS_UNSIGNED_HASH)) {
        return (uint8_t)(on_disk + 3u);
    }
    return on_disk;
}

/* ---- index blocks ---- */

typedef struct {
    uint8_t *buf;
    uint64_t lblk;
    uint64_t pblk;
    uint32_t count_off;     /* where the count/limit pair (entry 0) is */
    uint32_t at;            /* entry followed */
} dx_frame_t;

typedef struct {
    dx_frame_t f[DX_MAX_FRAMES];
    uint32_t   n;
    uint8_t    version;     /* effective hash version */
} dx_path_t;

static inline uint32_t dx_u16(const uint8_t *p)
{
    uint16_t x;
    memcpy(&x, p, 2u);
    return x;
}

static inline uint32_t dx_limit(const dx_frame_t *f)
{
    return dx_u16(f->buf + f->count_off);
}

static inline uint32_t dx_count(const dx_frame_t *f)
{
    return dx_u16(f->buf + f->count_off + 2u);
}

static inline void dx_set_count(dx_frame_t *f, uint32_t n)
{
    uint16_t x = (uint16_t)n;
    memcpy(f->buf + f->count_off + 2u, &x, 2u);
}

static inline void dx_set_limit_at(uint8_t *buf, uint32_t count_off, uint32_t n)
{
    uint16_t x = (uint16_t)n;
    memcpy(buf + count_off, &x, 2u);
}

static inline uint32_t dx_hash_at(const dx_frame_t *f, uint32_t i)
{
    if (i == 0u) {
        return 0u;
    }
    uint32_t h;
    memcpy(&h, f->buf + f->count_off + 8u * i, 4u);
    return h;
}

static inline uint32_t dx_block_at(const dx_frame_t *f, uint32_t i)
{
    uint32_t b;
    memcpy(&b, f->buf + f->count_off + 8u * i + 4u, 4u);
    return b & 0x0FFFFFFFu;
}

static inline void dx_set_entry(dx_frame_t *f, uint32_t i, uint32_t hash, uint32_t block)
{
    uint8_t *e = f->buf + f->count_off + 8u * i;
    if (i != 0u) {
        memcpy(e, &hash, 4u);
    }
    memcpy(e + 4, &block, 4u);
}

static uint32_t dx_root_limit(const extfs_volume_t *v)
{
    return (v->block_size - EXTFS_DX_ROOT_ENTRIES - (v->csum ? DX_TAIL_SIZE : 0u)) / 8u;
}

static uint32_t dx_node_limit(const extfs_volume_t *v)
{
    return (v->block_size - EXTFS_DX_NODE_ENTRIES - (v->csum ? DX_TAIL_SIZE : 0u)) / 8u;
}

static uint32_t dx_max_frames(const extfs_volume_t *v)
{
    return v->large_dir ? 3u : 2u;
}

static uint32_t dx_csum(const extfs_volume_t *v, const extfs_node_t *dir,
                        const uint8_t *buf, uint32_t count_off)
{
    uint32_t limit = dx_u16(buf + count_off);
    uint32_t count = dx_u16(buf + count_off + 2u);
    uint32_t zero = 0;
    uint32_t c = extfs_crc32c(extfs_inode_csum_seed(v, dir), buf, count_off + 8u * count);
    c = extfs_crc32c(c, buf + count_off + 8u * limit, 4u);
    return extfs_crc32c(c, &zero, 4u);
}

static bool dx_tail_fits(const extfs_volume_t *v, const uint8_t *buf, uint32_t count_off)
{
    return count_off + 8u * dx_u16(buf + count_off) + DX_TAIL_SIZE <= v->block_size;
}

static int dx_frame_write(extfs_volume_t *v, const extfs_node_t *dir, dx_frame_t *f)
{
    if (v->csum && dx_tail_fits(v, f->buf, f->count_off)) {
        uint8_t *t = f->buf + f->count_off + 8u * dx_limit(f);
        memset(t, 0, 4u);
        uint32_t c = dx_csum(v, dir, f->buf, f->count_off);
        memcpy(t + 4, &c, 4u);
    }
    return extfs_write_block(v, f->pblk, f->buf);
}

static void dx_path_free(dx_path_t *p)
{
    for (uint32_t k = 0; k < DX_MAX_FRAMES; ++k) {
        extfs_plat_free(p->f[k].buf);
        p->f[k].buf = NULL;
    }
}

/* Read an index block into frame k. */
static int dx_read_frame(extfs_volume_t *v, extfs_node_t *dir, dx_path_t *p,
                         uint32_t k, uint64_t lblk)
{
    dx_frame_t *f = &p->f[k];
    if (f->buf == NULL) {
        f->buf = (uint8_t *)extfs_block_alloc(v);
        if (f->buf == NULL) {
            return EXTFS_ENOMEM;
        }
    }
    uint64_t pblk;
    int rc = dir_map(v, dir, lblk, &pblk);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (pblk == 0u) {
        dir_corrupt(v, dir, lblk, "hole in the hash index");
        return EXTFS_EUCLEAN;
    }
    rc = extfs_read_block(v, pblk, f->buf);
    if (rc != EXTFS_OK) {
        return rc;
    }
    f->lblk = lblk;
    f->pblk = pblk;
    f->at = 0;
    uint32_t expect;
    if (k == 0u) {
        const uint8_t *info = f->buf + EXTFS_DX_ROOT_INFO_OFFSET;
        if (de_rec_len(v, f->buf) != 12u || f->buf[6] != 1u || f->buf[8] != '.' ||
            info[5] != 8u || (info[7] & 1u) != 0u ||
            info[4] > EXTFS_DX_HASH_TEA_UNSIGNED ||
            info[6] >= dx_max_frames(v)) {
            dir_corrupt(v, dir, lblk, "bad hash index root");
            return EXTFS_EUCLEAN;
        }
        p->n = info[6] + 1u;
        p->version = dx_effective_version(v, info[4]);
        f->count_off = EXTFS_DX_ROOT_ENTRIES;
        expect = dx_root_limit(v);
    } else {
        if (!dx_is_node_block(v, f->buf)) {
            dir_corrupt(v, dir, lblk, "bad hash index node");
            return EXTFS_EUCLEAN;
        }
        f->count_off = EXTFS_DX_NODE_ENTRIES;
        expect = dx_node_limit(v);
    }
    if (dx_limit(f) != expect || dx_count(f) == 0u || dx_count(f) > dx_limit(f)) {
        dir_corrupt(v, dir, lblk, "bad hash index count");
        return EXTFS_EUCLEAN;
    }
    if (v->csum) {
        uint32_t stored;
        memcpy(&stored, f->buf + f->count_off + 8u * dx_limit(f) + 4u, 4u);
        if (stored != dx_csum(v, dir, f->buf, f->count_off)) {
            dir_corrupt(v, dir, lblk, "hash index checksum mismatch");
            return EXTFS_EUCLEAN;
        }
    }
    return EXTFS_OK;
}

/* Last entry of frame f whose hash is <= hash. */
static uint32_t dx_search(const dx_frame_t *f, uint32_t hash)
{
    uint32_t lo = 1;
    uint32_t hi = dx_count(f);
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (dx_hash_at(f, mid) > hash) {
            hi = mid;
        } else {
            lo = mid + 1u;
        }
    }
    return lo - 1u;
}

/* With frames 0..from loaded, choose entries from level `from` down (by
 * hash, or the leftmost), reading the index blocks below. */
static int dx_walk(extfs_volume_t *v, extfs_node_t *dir, dx_path_t *p,
                   uint32_t from, uint32_t hash, bool leftmost)
{
    for (uint32_t k = from; k < p->n; ++k) {
        p->f[k].at = leftmost ? 0u : dx_search(&p->f[k], hash);
        if (k + 1u < p->n) {
            int rc = dx_read_frame(v, dir, p, k + 1u, dx_block_at(&p->f[k], p->f[k].at));
            if (rc != EXTFS_OK) {
                return rc;
            }
        }
    }
    return EXTFS_OK;
}

static int dx_probe(extfs_volume_t *v, extfs_node_t *dir, dx_path_t *p,
                    const char *name, uint32_t len, uint32_t *hash)
{
    memset(p, 0, sizeof(*p));
    int rc = dx_read_frame(v, dir, p, 0, 0);
    if (rc != EXTFS_OK) {
        return rc;
    }
    *hash = extfs_dx_hash(v, p->version, name, len, NULL);
    return dx_walk(v, dir, p, 0, *hash, false);
}

static inline uint32_t dx_leaf(const dx_path_t *p)
{
    return dx_block_at(&p->f[p->n - 1u], p->f[p->n - 1u].at);
}

/* ---- finding a name ---- */

typedef struct {
    uint64_t lblk;
    uint64_t pblk;
    uint8_t *buf;       /* the block, owned by the caller once found */
    uint32_t limit;
    uint32_t off;
    int32_t  prev;      /* previous entry in the block, -1 for none */
    uint32_t ino;
    uint8_t  type;
} dir_hit_t;

/* Look for `name` in a block; *off / *prev on success. */
static int block_find(const extfs_volume_t *v, const extfs_node_t *dir, uint64_t lblk,
                      const uint8_t *buf, uint32_t limit, const char *name,
                      uint32_t len, uint32_t *off, int32_t *prev)
{
    int32_t last = -1;
    uint32_t o = 0;
    while (o < limit) {
        uint32_t rl;
        if (!de_valid(v, buf, o, limit, &rl)) {
            dir_corrupt(v, dir, lblk, "bad entry");
            return EXTFS_EUCLEAN;
        }
        const uint8_t *de = buf + o;
        if (de_ino(de) != 0u && de_name_len(v, de) == len &&
            memcmp(de + EXTFS_DIRENT_HEADER, name, len) == 0) {
            *off = o;
            *prev = last;
            return EXTFS_OK;
        }
        last = (int32_t)o;
        o += rl;
    }
    return EXTFS_ENOENT;
}

/* Read directory block `lblk` into hit->buf and look for the name there. */
static int dir_find_in(extfs_volume_t *v, extfs_node_t *dir, uint64_t lblk,
                       const char *name, uint32_t len, dir_hit_t *hit)
{
    uint64_t pblk;
    int rc = dir_map(v, dir, lblk, &pblk);
    if (rc != EXTFS_OK || pblk == 0u) {
        return rc != EXTFS_OK ? rc : EXTFS_ENOENT;
    }
    rc = extfs_read_block(v, pblk, hit->buf);
    if (rc != EXTFS_OK) {
        return rc;
    }
    uint32_t limit;
    if (!dir_block_ok(v, dir, lblk, hit->buf, &limit)) {
        dir_corrupt(v, dir, lblk, "checksum mismatch");
        return EXTFS_EUCLEAN;
    }
    rc = block_find(v, dir, lblk, hit->buf, limit, name, len, &hit->off, &hit->prev);
    if (rc == EXTFS_OK) {
        hit->lblk = lblk;
        hit->pblk = pblk;
        hit->limit = limit;
        hit->ino = de_ino(hit->buf + hit->off);
        hit->type = de_type(v, hit->buf + hit->off);
    }
    return rc;
}

static int dx_find(extfs_volume_t *v, extfs_node_t *dir, const char *name,
                   uint32_t len, dir_hit_t *hit)
{
    dx_path_t p;
    uint32_t hash;
    int rc = dx_probe(v, dir, &p, name, len, &hash);
    while (rc == EXTFS_OK) {
        rc = dir_find_in(v, dir, dx_leaf(&p), name, len, hit);
        if (rc != EXTFS_ENOENT) {
            break;
        }
        /* Names of one hash may continue into the next leaf, whose index
         * entry then carries the hash with the low bit set. */
        int32_t k = (int32_t)p.n - 1;
        while (k >= 0 && p.f[k].at + 1u >= dx_count(&p.f[k])) {
            --k;
        }
        if (k < 0 || (dx_hash_at(&p.f[k], p.f[k].at + 1u) & ~1u) != hash) {
            break;
        }
        p.f[k].at++;
        if ((uint32_t)k + 1u < p.n) {
            rc = dx_read_frame(v, dir, &p, (uint32_t)k + 1u,
                               dx_block_at(&p.f[k], p.f[k].at));
            if (rc == EXTFS_OK) {
                rc = dx_walk(v, dir, &p, (uint32_t)k + 1u, hash, true);
            }
        }
    }
    dx_path_free(&p);
    return rc;
}

static int dir_find(extfs_volume_t *v, extfs_node_t *dir, const char *name,
                    uint32_t len, dir_hit_t *hit)
{
    memset(hit, 0, sizeof(*hit));
    hit->buf = (uint8_t *)extfs_block_alloc(v);
    if (hit->buf == NULL) {
        return EXTFS_ENOMEM;
    }
    int rc = EXTFS_ENOENT;
    bool linear = true;
    if (dir_is_dx(v, dir)) {
        rc = dx_find(v, dir, name, len, hit);
        linear = rc == EXTFS_EUCLEAN;
        if (linear) {
            extfs_logf("%s: directory inode %u: searching it linearly", v->name, dir->ino);
        }
    }
    if (linear) {
        rc = EXTFS_ENOENT;
        uint64_t n = dir_nblocks(v, dir);
        for (uint64_t lblk = 0; lblk < n && rc == EXTFS_ENOENT; ++lblk) {
            rc = dir_find_in(v, dir, lblk, name, len, hit);
        }
    }
    if (rc != EXTFS_OK) {
        extfs_plat_free(hit->buf);
        hit->buf = NULL;
    }
    return rc;
}

/* ---- iteration ---- */

void extfs_dir_iter_init(extfs_dir_iter_t *it, uint64_t pos)
{
    it->pos = pos;
    it->lblk = UINT64_MAX;
    it->buf = NULL;
    it->limit = 0;
}

void extfs_dir_iter_done(extfs_dir_iter_t *it)
{
    extfs_plat_free(it->buf);
    it->buf = NULL;
    it->lblk = UINT64_MAX;
}

static void dir_entry_out(const extfs_volume_t *v, const uint8_t *de,
                          extfs_dir_entry_t *out)
{
    out->ino = de_ino(de);
    out->type = de_type(v, de);
    out->name_len = (uint8_t)de_name_len(v, de);
    memcpy(out->name, de + EXTFS_DIRENT_HEADER, out->name_len);
    out->name[out->name_len] = '\0';
}

/* Inline directories: positions 0 and 1 are "." and ".."; from 4 on they
 * are offsets into i_block followed by the system.data value, whose first
 * 4 bytes hold the parent's inode number. */
static int dir_next_inline(extfs_volume_t *v, extfs_node_t *dir,
                           extfs_dir_iter_t *it, extfs_dir_entry_t *out)
{
    if (it->buf == NULL) {
        uint32_t len;
        int rc = extfs_inline_load(v, dir, &it->buf, &len);
        if (rc != EXTFS_OK) {
            return rc;
        }
        it->limit = (uint32_t)extfs_min_u64(len, extfs_node_size(v, dir));
        it->lblk = 0;
    }
    if (it->pos == 0u || it->pos == 1u) {
        out->ino = it->pos == 0u ? dir->ino : de_ino(it->buf);
        out->type = EXTFS_FT_DIR;
        out->name_len = (uint8_t)(it->pos + 1u);
        out->name[0] = '.';
        out->name[1] = '.';
        out->name[out->name_len] = '\0';
        it->pos = it->pos == 0u ? 1u : 4u;
        return EXTFS_OK;
    }
    const uint32_t ibody = EXTFS_N_BLOCKS * 4u;
    while (it->pos < it->limit) {
        uint32_t off = (uint32_t)it->pos;
        uint32_t end = off < ibody ? ibody : it->limit;
        uint32_t rl;
        if (!de_valid(v, it->buf, off, end, &rl)) {
            dir_corrupt(v, dir, 0, "bad inline entry");
            it->pos = it->limit;
            return EXTFS_EUCLEAN;
        }
        it->pos += rl;
        if (de_ino(it->buf + off) != 0u) {
            dir_entry_out(v, it->buf + off, out);
            return EXTFS_OK;
        }
    }
    return EXTFS_ENOENT;
}

int extfs_dir_next(extfs_volume_t *v, extfs_node_t *dir, extfs_dir_iter_t *it,
                   extfs_dir_entry_t *out)
{
    if (extfs_node_has_inline(dir)) {
        return dir_next_inline(v, dir, it, out);
    }
    const uint64_t n = dir_nblocks(v, dir);
    const uint32_t bs = v->block_size;
    for (;;) {
        uint64_t lblk = it->pos >> v->block_log;
        uint32_t off = (uint32_t)(it->pos & (bs - 1u));
        if (lblk >= n) {
            return EXTFS_ENOENT;
        }
        if (it->lblk != lblk) {
            if (it->buf == NULL) {
                it->buf = (uint8_t *)extfs_block_alloc(v);
                if (it->buf == NULL) {
                    return EXTFS_ENOMEM;
                }
            }
            it->lblk = UINT64_MAX;
            uint64_t pblk;
            int rc = dir_map(v, dir, lblk, &pblk);
            if (rc != EXTFS_OK) {
                return rc;
            }
            if (pblk == 0u) {
                it->pos = (lblk + 1u) << v->block_log;
                continue;
            }
            rc = extfs_read_block(v, pblk, it->buf);
            if (rc != EXTFS_OK) {
                return rc;
            }
            if (!dir_block_ok(v, dir, lblk, it->buf, &it->limit)) {
                dir_corrupt(v, dir, lblk, "checksum mismatch, skipped");
                it->pos = (lblk + 1u) << v->block_log;
                continue;
            }
            it->lblk = lblk;
        }
        if (off >= it->limit) {
            it->pos = (lblk + 1u) << v->block_log;
            continue;
        }
        uint32_t rl;
        if (!de_valid(v, it->buf, off, it->limit, &rl)) {
            dir_corrupt(v, dir, lblk, "bad entry, rest of block skipped");
            it->pos = (lblk + 1u) << v->block_log;
            continue;
        }
        it->pos += rl;
        if (de_ino(it->buf + off) != 0u) {
            dir_entry_out(v, it->buf + off, out);
            return EXTFS_OK;
        }
    }
}

int extfs_dir_lookup(extfs_volume_t *v, extfs_node_t *dir, const char *name,
                     uint32_t len, uint32_t *out_ino, uint8_t *out_type)
{
    if (len == 0u || len > EXTFS_NAME_LEN) {
        return len == 0u ? EXTFS_ENOENT : EXTFS_ENAMETOOLONG;
    }
    if (extfs_node_has_inline(dir)) {
        extfs_dir_iter_t it;
        extfs_dir_entry_t e;
        extfs_dir_iter_init(&it, 0);
        int rc;
        while ((rc = extfs_dir_next(v, dir, &it, &e)) == EXTFS_OK) {
            if (e.name_len == len && memcmp(e.name, name, len) == 0) {
                *out_ino = e.ino;
                *out_type = e.type;
                break;
            }
        }
        extfs_dir_iter_done(&it);
        return rc;
    }
    dir_hit_t hit;
    int rc = dir_find(v, dir, name, len, &hit);
    if (rc == EXTFS_OK) {
        *out_ino = hit.ino;
        *out_type = hit.type;
        extfs_plat_free(hit.buf);
    }
    return rc;
}

int extfs_dir_is_empty(extfs_volume_t *v, extfs_node_t *dir, bool *empty)
{
    extfs_dir_iter_t it;
    extfs_dir_entry_t e;
    extfs_dir_iter_init(&it, 0);
    int rc;
    *empty = true;
    while ((rc = extfs_dir_next(v, dir, &it, &e)) == EXTFS_OK) {
        bool dot = (e.name_len == 1u && e.name[0] == '.') ||
                   (e.name_len == 2u && e.name[0] == '.' && e.name[1] == '.');
        if (!dot) {
            *empty = false;
            break;
        }
    }
    extfs_dir_iter_done(&it);
    return rc == EXTFS_ENOENT || rc == EXTFS_OK ? EXTFS_OK : rc;
}

/* ---- adding ---- */

/* Put an entry into a leaf whose entries end at `limit`: into a free entry
 * or the slack after a live one. EXTFS_ENOSPC when it does not fit. */
static int leaf_insert(const extfs_volume_t *v, const extfs_node_t *dir, uint64_t lblk,
                       uint8_t *buf, uint32_t limit, const char *name, uint32_t len,
                       uint32_t ino, uint8_t type)
{
    const uint32_t need = EXTFS_DIR_REC_LEN(len);
    uint32_t off = 0;
    while (off < limit) {
        uint32_t rl;
        if (!de_valid(v, buf, off, limit, &rl)) {
            dir_corrupt(v, dir, lblk, "bad entry");
            return EXTFS_EUCLEAN;
        }
        uint8_t *de = buf + off;
        uint32_t used = de_ino(de) != 0u ? EXTFS_DIR_REC_LEN(de_name_len(v, de)) : 0u;
        if (rl >= used + need) {
            if (used == 0u) {
                de_fill(v, de, ino, name, len, type, rl);
            } else {
                de_set_rec_len(de, used);
                de_fill(v, de + used, ino, name, len, type, rl - used);
            }
            return EXTFS_OK;
        }
        off += rl;
    }
    return EXTFS_ENOSPC;
}

/* A fresh leaf: one entry (or none) spanning it, and the tail. */
static void leaf_init(const extfs_volume_t *v, const extfs_node_t *dir, uint8_t *buf,
                      const char *name, uint32_t len, uint32_t ino, uint8_t type)
{
    memset(buf, 0, v->block_size);
    if (len != 0u) {
        de_fill(v, buf, ino, name, len, type, leaf_limit(v));
    } else {
        de_set_rec_len(buf, leaf_limit(v));
    }
    extfs_dirent_set_tail(v, dir, buf);
}

/* Give the directory one more block at its end. */
static int dir_append_block(extfs_volume_t *v, extfs_node_t *dir, uint64_t *lblk,
                            uint64_t *pblk)
{
    uint64_t n = dir_nblocks(v, dir);
    if (!v->large_dir && ((n + 1u) << v->block_log) > 0xFFFFFFFFull) {
        return EXTFS_ENOSPC;
    }
    uint32_t got;
    bool fresh;
    int rc = extfs_bmap_alloc(v, dir, n, 1u, pblk, &got, &fresh);
    if (rc != EXTFS_OK) {
        return rc;
    }
    extfs_node_set_size(v, dir, (n + 1u) << v->block_log);
    *lblk = n;
    return EXTFS_OK;
}

/* Read a leaf about to be changed. */
static int leaf_read(extfs_volume_t *v, extfs_node_t *dir, uint64_t lblk, uint8_t *buf,
                     uint64_t *pblk, uint32_t *limit)
{
    int rc = dir_map(v, dir, lblk, pblk);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (*pblk == 0u) {
        dir_corrupt(v, dir, lblk, "hole where a leaf should be");
        return EXTFS_EUCLEAN;
    }
    rc = extfs_read_block(v, *pblk, buf);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (!dir_block_ok(v, dir, lblk, buf, limit) || (v->csum && !de_has_tail(v, buf))) {
        dir_corrupt(v, dir, lblk, "checksum mismatch");
        return EXTFS_EUCLEAN;
    }
    return EXTFS_OK;
}

static int leaf_write(extfs_volume_t *v, const extfs_node_t *dir, uint64_t pblk,
                      uint8_t *buf)
{
    extfs_dirent_set_tail(v, dir, buf);
    return extfs_write_block(v, pblk, buf);
}

typedef struct {
    uint32_t hash;
    uint32_t off;
    uint32_t size;
} dx_map_t;

static void dx_sort_map(dx_map_t *map, uint32_t count)
{
    /* Shell sort by hash (ties in any order). */
    for (uint32_t gap = count / 2u; gap > 0u; gap /= 2u) {
        for (uint32_t i = gap; i < count; ++i) {
            dx_map_t t = map[i];
            uint32_t j = i;
            while (j >= gap && map[j - gap].hash > t.hash) {
                map[j] = map[j - gap];
                j -= gap;
            }
            map[j] = t;
        }
    }
}

/* Lay map[from, to) out as a leaf in dst, entries copied from src. */
static void leaf_build(const extfs_volume_t *v, const extfs_node_t *dir, uint8_t *dst,
                       const uint8_t *src, const dx_map_t *map, uint32_t from,
                       uint32_t to)
{
    memset(dst, 0, v->block_size);
    uint32_t off = 0;
    uint32_t last = 0;
    for (uint32_t i = from; i < to; ++i) {
        memcpy(dst + off, src + map[i].off, map[i].size);
        de_set_rec_len(dst + off, map[i].size);
        last = off;
        off += map[i].size;
    }
    if (from == to) {
        de_set_rec_len(dst, leaf_limit(v));
    } else {
        de_set_rec_len(dst + last, leaf_limit(v) - last);
    }
    extfs_dirent_set_tail(v, dir, dst);
}

/* Insert (hash, lblk) after the entry frame f follows. */
static void dx_insert_entry(dx_frame_t *f, uint32_t hash, uint32_t lblk)
{
    uint32_t count = dx_count(f);
    uint32_t pos = f->at + 1u;
    uint8_t *e = f->buf + f->count_off + 8u * pos;
    memmove(e + 8, e, 8u * (count - pos));
    dx_set_entry(f, pos, hash, lblk);
    dx_set_count(f, count + 1u);
}

/* The leaf under p (in `buf`, at pblk) is full and its index has room:
 * move the upper half of its hashes to a new leaf, then add the entry. */
static int dx_split_leaf(extfs_volume_t *v, extfs_node_t *dir, dx_path_t *p,
                         uint8_t *buf, uint64_t pblk, uint32_t limit, const char *name,
                         uint32_t len, uint32_t hash, uint32_t ino, uint8_t type)
{
    const uint64_t lblk = dx_leaf(p);
    uint32_t max = v->block_size / 12u + 1u;
    dx_map_t *map = (dx_map_t *)extfs_plat_malloc(sizeof(dx_map_t) * max);
    uint8_t *a = (uint8_t *)extfs_block_alloc(v);
    uint8_t *b = (uint8_t *)extfs_block_alloc(v);
    if (map == NULL || a == NULL || b == NULL) {
        extfs_plat_free(map);
        extfs_plat_free(a);
        extfs_plat_free(b);
        return EXTFS_ENOMEM;
    }
    int rc = EXTFS_OK;
    uint32_t count = 0;
    uint32_t off = 0;
    while (off < limit && count < max) {
        uint32_t rl;
        if (!de_valid(v, buf, off, limit, &rl)) {
            dir_corrupt(v, dir, lblk, "bad entry");
            rc = EXTFS_EUCLEAN;
            break;
        }
        const uint8_t *de = buf + off;
        if (de_ino(de) != 0u) {
            uint32_t nl = de_name_len(v, de);
            map[count].hash = extfs_dx_hash(v, p->version,
                                            (const char *)de + EXTFS_DIRENT_HEADER, nl, NULL);
            map[count].off = off;
            map[count].size = EXTFS_DIR_REC_LEN(nl);
            ++count;
        }
        off += rl;
    }
    if (rc == EXTFS_OK && count < 2u) {
        dir_corrupt(v, dir, lblk, "full leaf with fewer than two entries");
        rc = EXTFS_EUCLEAN;
    }
    uint64_t new_lblk = 0;
    uint64_t new_pblk = 0;
    if (rc == EXTFS_OK) {
        rc = dir_append_block(v, dir, &new_lblk, &new_pblk);
    }
    if (rc == EXTFS_OK) {
        dx_sort_map(map, count);
        /* Split size-wise, as Linux's do_split() does. */
        uint32_t size = 0;
        uint32_t move = 0;
        int32_t i;
        for (i = (int32_t)count - 1; i >= 0; --i) {
            if (size + map[i].size / 2u > v->block_size / 2u) {
                break;
            }
            size += map[i].size;
            ++move;
        }
        uint32_t split = i > 0 ? count - move : count / 2u;
        uint32_t hash2 = map[split].hash;
        uint32_t continued = hash2 == map[split - 1u].hash ? 1u : 0u;

        leaf_build(v, dir, a, buf, map, 0, split);
        leaf_build(v, dir, b, buf, map, split, count);
        uint8_t *target = hash >= hash2 ? b : a;
        rc = leaf_insert(v, dir, lblk, target, leaf_limit(v), name, len, ino, type);
        if (rc == EXTFS_OK) {
            rc = leaf_write(v, dir, new_pblk, b);
        }
        if (rc == EXTFS_OK) {
            rc = leaf_write(v, dir, pblk, a);
        }
        if (rc == EXTFS_OK) {
            dx_frame_t *f = &p->f[p->n - 1u];
            dx_insert_entry(f, hash2 + continued, (uint32_t)new_lblk);
            rc = dx_frame_write(v, dir, f);
        }
    }
    extfs_plat_free(map);
    extfs_plat_free(a);
    extfs_plat_free(b);
    return rc;
}

/* Index block k (k >= 1) is full and its parent is not: split it. */
static int dx_split_node(extfs_volume_t *v, extfs_node_t *dir, dx_path_t *p, uint32_t k)
{
    dx_frame_t *f = &p->f[k];
    uint64_t new_lblk;
    uint64_t new_pblk;
    int rc = dir_append_block(v, dir, &new_lblk, &new_pblk);
    if (rc != EXTFS_OK) {
        return rc;
    }
    dx_frame_t nf;
    nf.buf = (uint8_t *)extfs_block_alloc(v);
    if (nf.buf == NULL) {
        return EXTFS_ENOMEM;
    }
    memset(nf.buf, 0, v->block_size);
    de_set_rec_len(nf.buf, v->block_size);
    nf.count_off = EXTFS_DX_NODE_ENTRIES;
    nf.lblk = new_lblk;
    nf.pblk = new_pblk;
    nf.at = 0;

    uint32_t count = dx_count(f);
    uint32_t keep = count / 2u;
    uint32_t move = count - keep;
    uint32_t hash2 = dx_hash_at(f, keep);
    memcpy(nf.buf + nf.count_off, f->buf + f->count_off + 8u * keep, 8u * move);
    dx_set_limit_at(nf.buf, nf.count_off, dx_node_limit(v));
    dx_set_count(&nf, move);
    memset(f->buf + f->count_off + 8u * keep, 0, 8u * move);
    dx_set_count(f, keep);

    rc = dx_frame_write(v, dir, &nf);
    if (rc == EXTFS_OK) {
        rc = dx_frame_write(v, dir, f);
    }
    if (rc == EXTFS_OK) {
        dx_insert_entry(&p->f[k - 1u], hash2, (uint32_t)new_lblk);
        rc = dx_frame_write(v, dir, &p->f[k - 1u]);
    }
    extfs_plat_free(nf.buf);
    return rc;
}

/* The root is full: move its entries one level down. */
static int dx_add_level(extfs_volume_t *v, extfs_node_t *dir, dx_path_t *p)
{
    dx_frame_t *root = &p->f[0];
    uint64_t new_lblk;
    uint64_t new_pblk;
    int rc = dir_append_block(v, dir, &new_lblk, &new_pblk);
    if (rc != EXTFS_OK) {
        return rc;
    }
    dx_frame_t nf;
    nf.buf = (uint8_t *)extfs_block_alloc(v);
    if (nf.buf == NULL) {
        return EXTFS_ENOMEM;
    }
    memset(nf.buf, 0, v->block_size);
    de_set_rec_len(nf.buf, v->block_size);
    nf.count_off = EXTFS_DX_NODE_ENTRIES;
    nf.lblk = new_lblk;
    nf.pblk = new_pblk;
    nf.at = 0;
    uint32_t count = dx_count(root);
    memcpy(nf.buf + nf.count_off, root->buf + root->count_off, 8u * count);
    dx_set_limit_at(nf.buf, nf.count_off, dx_node_limit(v));
    dx_set_count(&nf, count);
    rc = dx_frame_write(v, dir, &nf);
    extfs_plat_free(nf.buf);
    if (rc != EXTFS_OK) {
        return rc;
    }
    memset(root->buf + root->count_off + 8u, 0, 8u * (count - 1u));
    dx_set_count(root, 1u);
    dx_set_entry(root, 0, 0, (uint32_t)new_lblk);
    root->buf[EXTFS_DX_ROOT_INFO_OFFSET + 6u]++;
    return dx_frame_write(v, dir, root);
}

static int dx_add(extfs_volume_t *v, extfs_node_t *dir, const char *name, uint32_t len,
                  uint32_t ino, uint8_t type)
{
    uint8_t *buf = (uint8_t *)extfs_block_alloc(v);
    if (buf == NULL) {
        return EXTFS_ENOMEM;
    }
    int rc = EXTFS_EUCLEAN;
    for (uint32_t attempt = 0; attempt < 8u; ++attempt) {
        dx_path_t p;
        uint32_t hash;
        rc = dx_probe(v, dir, &p, name, len, &hash);
        uint64_t lblk = rc == EXTFS_OK ? dx_leaf(&p) : 0u;
        uint64_t pblk = 0;
        uint32_t limit = 0;
        if (rc == EXTFS_OK) {
            rc = leaf_read(v, dir, lblk, buf, &pblk, &limit);
        }
        if (rc == EXTFS_OK) {
            rc = leaf_insert(v, dir, lblk, buf, limit, name, len, ino, type);
            if (rc == EXTFS_OK) {
                rc = leaf_write(v, dir, pblk, buf);
                dx_path_free(&p);
                break;
            }
        }
        if (rc != EXTFS_ENOSPC) {
            dx_path_free(&p);
            break;
        }
        uint32_t last = p.n - 1u;
        if (dx_count(&p.f[last]) < dx_limit(&p.f[last])) {
            rc = dx_split_leaf(v, dir, &p, buf, pblk, limit, name, len, hash, ino, type);
            dx_path_free(&p);
            break;
        }
        /* The index above the leaf is full: make room, then start over. */
        uint32_t k = last;
        while (k > 0u && dx_count(&p.f[k - 1u]) >= dx_limit(&p.f[k - 1u])) {
            --k;
        }
        if (k == 0u) {
            if (p.n >= dx_max_frames(v)) {
                extfs_logf("%s: directory inode %u: hash index is full%s", v->name,
                           dir->ino, v->large_dir ? "" : " (no large_dir feature)");
                rc = EXTFS_ENOSPC;
            } else {
                rc = dx_add_level(v, dir, &p);
            }
        } else {
            rc = dx_split_node(v, dir, &p, k);
        }
        dx_path_free(&p);
        if (rc != EXTFS_OK) {
            break;
        }
        rc = EXTFS_EUCLEAN;
    }
    extfs_plat_free(buf);
    return rc;
}

/* Turn a one-block linear directory into an indexed one: its entries move
 * to a new block 1 and block 0 becomes the root of the index. */
static int dx_make_indexed(extfs_volume_t *v, extfs_node_t *dir)
{
    uint8_t *root = (uint8_t *)extfs_block_alloc(v);
    uint8_t *leaf = (uint8_t *)extfs_block_alloc(v);
    if (root == NULL || leaf == NULL) {
        extfs_plat_free(root);
        extfs_plat_free(leaf);
        return EXTFS_ENOMEM;
    }
    uint64_t root_pblk = 0;
    uint32_t limit = 0;
    int rc = leaf_read(v, dir, 0, root, &root_pblk, &limit);
    uint32_t dotdot_len = 0;
    if (rc == EXTFS_OK) {
        uint32_t rl0;
        bool ok = de_valid(v, root, 0, limit, &rl0) && rl0 == 12u &&
                  de_name_len(v, root) == 1u && root[8] == '.' &&
                  de_valid(v, root, 12, limit, &dotdot_len) &&
                  de_name_len(v, root + 12) == 2u && root[20] == '.' && root[21] == '.' &&
                  12u + dotdot_len < limit;
        if (!ok) {
            rc = EXTFS_EINVAL;   /* not the usual layout: stay linear */
        }
    }
    uint64_t leaf_lblk = 0;
    uint64_t leaf_pblk = 0;
    if (rc == EXTFS_OK) {
        rc = dir_append_block(v, dir, &leaf_lblk, &leaf_pblk);
    }
    if (rc == EXTFS_OK) {
        uint32_t first = 12u + dotdot_len;
        uint32_t len = limit - first;
        memset(leaf, 0, v->block_size);
        memcpy(leaf, root + first, len);
        uint32_t off = 0;
        uint32_t last = 0;
        while (off < len) {
            uint32_t rl;
            if (!de_valid(v, leaf, off, len, &rl)) {
                dir_corrupt(v, dir, 0, "bad entry");
                rc = EXTFS_EUCLEAN;
                break;
            }
            last = off;
            off += rl;
        }
        if (rc == EXTFS_OK) {
            de_set_rec_len(leaf + last, leaf_limit(v) - last);
            rc = leaf_write(v, dir, leaf_pblk, leaf);
        }
    }
    if (rc == EXTFS_OK) {
        de_set_rec_len(root + 12, v->block_size - 12u);
        memset(root + 24, 0, v->block_size - 24u);
        uint8_t *info = root + EXTFS_DX_ROOT_INFO_OFFSET;
        info[4] = v->sb.s_def_hash_version;
        info[5] = 8u;
        dx_frame_t f;
        f.buf = root;
        f.count_off = EXTFS_DX_ROOT_ENTRIES;
        f.lblk = 0;
        f.pblk = root_pblk;
        f.at = 0;
        dx_set_limit_at(root, f.count_off, dx_root_limit(v));
        dx_set_count(&f, 1u);
        dx_set_entry(&f, 0, 0, (uint32_t)leaf_lblk);
        rc = dx_frame_write(v, dir, &f);
    }
    if (rc == EXTFS_OK) {
        EXTFS_I(dir)->i_flags |= EXTFS_INDEX_FL;
    }
    extfs_plat_free(root);
    extfs_plat_free(leaf);
    return rc;
}

static int linear_add(extfs_volume_t *v, extfs_node_t *dir, const char *name,
                      uint32_t len, uint32_t ino, uint8_t type)
{
    uint8_t *buf = (uint8_t *)extfs_block_alloc(v);
    if (buf == NULL) {
        return EXTFS_ENOMEM;
    }
    int rc = EXTFS_ENOSPC;
    uint64_t n = dir_nblocks(v, dir);
    for (uint64_t lblk = 0; lblk < n; ++lblk) {
        uint64_t pblk;
        uint32_t limit;
        rc = dir_map(v, dir, lblk, &pblk);
        if (rc != EXTFS_OK) {
            break;
        }
        if (pblk == 0u) {
            rc = EXTFS_ENOSPC;
            continue;
        }
        rc = leaf_read(v, dir, lblk, buf, &pblk, &limit);
        if (rc == EXTFS_OK) {
            rc = leaf_insert(v, dir, lblk, buf, limit, name, len, ino, type);
        }
        if (rc == EXTFS_OK) {
            rc = leaf_write(v, dir, pblk, buf);
            extfs_plat_free(buf);
            return rc;
        }
        if (rc != EXTFS_ENOSPC) {
            break;
        }
    }
    if (rc == EXTFS_ENOSPC && v->dir_index && n == 1u &&
        v->sb.s_def_hash_version <= EXTFS_DX_HASH_TEA) {
        rc = dx_make_indexed(v, dir);
        if (rc == EXTFS_OK) {
            extfs_plat_free(buf);
            return dx_add(v, dir, name, len, ino, type);
        }
        if (rc == EXTFS_EINVAL) {
            rc = EXTFS_ENOSPC;
        }
    }
    if (rc == EXTFS_ENOSPC) {
        uint64_t lblk;
        uint64_t pblk;
        rc = dir_append_block(v, dir, &lblk, &pblk);
        if (rc == EXTFS_OK) {
            leaf_init(v, dir, buf, name, len, ino, type);
            rc = extfs_write_block(v, pblk, buf);
        }
    }
    extfs_plat_free(buf);
    return rc;
}

int extfs_dir_add(extfs_volume_t *v, extfs_node_t *dir, const char *name,
                  uint32_t len, uint32_t ino, uint8_t type)
{
    if (len == 0u) {
        return EXTFS_EINVAL;
    }
    if (len > EXTFS_NAME_LEN) {
        return EXTFS_ENAMETOOLONG;
    }
    if (!extfs_node_writable(v, dir)) {
        return EXTFS_EROFS;
    }
    if (dir_is_dx(v, dir)) {
        return dx_add(v, dir, name, len, ino, type);
    }
    return linear_add(v, dir, name, len, ino, type);
}

int extfs_dir_remove(extfs_volume_t *v, extfs_node_t *dir, const char *name,
                     uint32_t len)
{
    if (!extfs_node_writable(v, dir)) {
        return EXTFS_EROFS;
    }
    dir_hit_t hit;
    int rc = dir_find(v, dir, name, len, &hit);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (v->csum && !de_has_tail(v, hit.buf)) {
        dir_corrupt(v, dir, hit.lblk, "no checksum tail");
        extfs_plat_free(hit.buf);
        return EXTFS_EUCLEAN;
    }
    uint8_t *de = hit.buf + hit.off;
    if (hit.prev >= 0) {
        uint8_t *pde = hit.buf + hit.prev;
        de_set_rec_len(pde, de_rec_len(v, pde) + de_rec_len(v, de));
    } else {
        de_set_ino(de, 0);
    }
    rc = leaf_write(v, dir, hit.pblk, hit.buf);
    extfs_plat_free(hit.buf);
    return rc;
}

int extfs_dir_set_parent(extfs_volume_t *v, extfs_node_t *dir, uint32_t parent_ino)
{
    if (!extfs_node_writable(v, dir)) {
        return EXTFS_EROFS;
    }
    uint8_t *buf = (uint8_t *)extfs_block_alloc(v);
    if (buf == NULL) {
        return EXTFS_ENOMEM;
    }
    uint64_t pblk;
    int rc = dir_map(v, dir, 0, &pblk);
    if (rc == EXTFS_OK && pblk == 0u) {
        rc = EXTFS_EUCLEAN;
    }
    if (rc == EXTFS_OK) {
        rc = extfs_read_block(v, pblk, buf);
    }
    uint32_t limit = v->block_size;
    if (rc == EXTFS_OK && !dir_block_ok(v, dir, 0, buf, &limit)) {
        dir_corrupt(v, dir, 0, "checksum mismatch");
        rc = EXTFS_EUCLEAN;
    }
    uint32_t rl0;
    uint32_t rl1;
    if (rc == EXTFS_OK &&
        !(de_valid(v, buf, 0, limit, &rl0) && de_valid(v, buf, rl0, limit, &rl1) &&
          de_name_len(v, buf + rl0) == 2u && buf[rl0 + 8u] == '.' &&
          buf[rl0 + 9u] == '.')) {
        dir_corrupt(v, dir, 0, "no \"..\" entry");
        rc = EXTFS_EUCLEAN;
    }
    if (rc == EXTFS_OK) {
        de_set_ino(buf + rl0, parent_ino);
        if (dir_is_dx(v, dir)) {
            dx_frame_t f;
            f.buf = buf;
            f.count_off = EXTFS_DX_ROOT_ENTRIES;
            f.pblk = pblk;
            f.lblk = 0;
            f.at = 0;
            rc = dx_frame_write(v, dir, &f);
        } else {
            if (v->csum && de_has_tail(v, buf)) {
                extfs_dirent_set_tail(v, dir, buf);
            }
            rc = extfs_write_block(v, pblk, buf);
        }
    }
    extfs_plat_free(buf);
    return rc;
}

int extfs_dir_create_block(extfs_volume_t *v, extfs_node_t *dir, uint32_t parent_ino)
{
    uint8_t *buf = (uint8_t *)extfs_block_alloc(v);
    if (buf == NULL) {
        return EXTFS_ENOMEM;
    }
    uint64_t lblk;
    uint64_t pblk;
    int rc = dir_append_block(v, dir, &lblk, &pblk);
    if (rc == EXTFS_OK) {
        memset(buf, 0, v->block_size);
        de_fill(v, buf, dir->ino, ".", 1u, EXTFS_FT_DIR, 12u);
        de_fill(v, buf + 12, parent_ino, "..", 2u, EXTFS_FT_DIR, leaf_limit(v) - 12u);
        extfs_dirent_set_tail(v, dir, buf);
        rc = extfs_write_block(v, pblk, buf);
    }
    extfs_plat_free(buf);
    return rc;
}
