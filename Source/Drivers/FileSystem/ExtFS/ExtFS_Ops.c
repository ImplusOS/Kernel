#include "ExtFS.h"
#include "ExtFS_Ops.h"

/*
 * Volumes, the /mnt namespace and the file operations.
 *
 * Disks are scanned the first time anything under /mnt is asked for (late
 * enough that every storage driver module has loaded): a whole-disk volume,
 * GPT partitions, MBR primary and logical partitions. Each ext volume found
 * is mounted (replaying its journal when it needs it) as /mnt/<label>, or
 * /mnt/disk<D>p<P> when the label is empty, unusable or taken.
 *
 * A file deleted while it is open keeps its inode on the volume's orphan
 * list until the last close, as on Linux; a crash meanwhile leaves it to
 * the next mount (here, or Linux's, or e2fsck) to free.
 */

#define EXTFS_ID_TAG      0xEFull   /* top byte of the ids find_file reports */

typedef struct {
    uint32_t ino;
    uint16_t count;
    uint8_t  vol;
    uint8_t  orphan;    /* unlinked while open: deleted at the last close */
} extfs_open_t;

typedef struct {
    bool             used;
    bool             is_mnt;    /* the /mnt directory: lists the volumes */
    uint8_t          vol;
    uint32_t         ino;
    uint32_t         gen;
    uint32_t         next_vol;
    extfs_dir_iter_t it;
} extfs_dirh_t;

static extfs_volume_t g_vol[EXTFS_MAX_VOLUMES];
static extfs_open_t   g_open[EXTFS_OPEN_MAX];
static extfs_dirh_t   g_dirh[EXTFS_DIR_HANDLES];
static bool           g_scanned;
static int            g_last_error;
static uint32_t       g_next_gen;

/* A place a path leads to: the /mnt directory itself, or a node. */
typedef struct {
    extfs_volume_t *v;      /* NULL for /mnt */
    extfs_node_t    node;
} extfs_loc_t;

/* ---- small string helpers ---- */

static void str_add(char *out, size_t cap, size_t *pos, const char *s)
{
    while (*s != '\0' && *pos + 1u < cap) {
        out[(*pos)++] = *s++;
    }
    out[*pos] = '\0';
}

static void u32_add(char *out, size_t cap, size_t *pos, uint32_t value)
{
    char tmp[11];
    size_t n = 0;
    do {
        tmp[n++] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value != 0u);
    while (n > 0u && *pos + 1u < cap) {
        out[(*pos)++] = tmp[--n];
    }
    out[*pos] = '\0';
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

static uint64_t rd64(const uint8_t *p)
{
    return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32;
}

/* ---- inode helpers ---- */

static uint16_t node_links(const extfs_node_t *node)
{
    return EXTFS_I(node)->i_links_count;
}

static void node_set_links(extfs_node_t *node, uint32_t n)
{
    EXTFS_I(node)->i_links_count = (uint16_t)n;
}

/* A directory gained a subdirectory. With dir_nlink a count past the
 * limit becomes 1, "too many to count", as Linux keeps it. */
static int dir_link_inc(extfs_volume_t *v, extfs_node_t *dir)
{
    uint32_t n = node_links(dir);
    if (n == 1u && v->dir_nlink) {
        return EXTFS_OK;
    }
    if (n + 1u >= EXTFS_LINK_MAX) {
        if (!v->dir_nlink) {
            return EXTFS_EMLINK;
        }
        node_set_links(dir, 1u);
        return EXTFS_OK;
    }
    node_set_links(dir, n + 1u);
    return EXTFS_OK;
}

static void dir_link_dec(extfs_node_t *dir)
{
    uint32_t n = node_links(dir);
    if (n > 2u) {
        node_set_links(dir, n - 1u);
    }
}

static bool node_in_use(const extfs_node_t *node)
{
    return EXTFS_I(node)->i_mode != 0u;
}

static extfs_open_t *open_find(uint8_t vol, uint32_t ino)
{
    for (uint32_t i = 0; i < EXTFS_OPEN_MAX; ++i) {
        if (g_open[i].count != 0u && g_open[i].vol == vol && g_open[i].ino == ino) {
            return &g_open[i];
        }
    }
    return NULL;
}

/* Free an inode with no names left: its blocks, its xattr block, then the
 * inode itself. */
static int inode_delete(extfs_volume_t *v, extfs_node_t *node)
{
    bool dir = extfs_node_is_dir(node);
    int rc = extfs_truncate_blocks(v, node, 0);
    if (rc == EXTFS_OK) {
        rc = extfs_xattr_release(v, node);
    }
    int64_t sec;
    uint32_t nsec;
    extfs_now(&sec, &nsec);
    node_set_links(node, 0);
    EXTFS_I(node)->i_dtime = (uint32_t)sec;
    if (rc == EXTFS_OK) {
        extfs_node_set_size(v, node, 0);
    }
    int wrc = extfs_inode_write(v, node);
    if (rc == EXTFS_OK && wrc == EXTFS_OK) {
        rc = extfs_free_inode(v, node->ino, dir);
    } else {
        extfs_logf("%s: inode %u not freed (blocks may be lost until e2fsck)", v->name,
                   node->ino);
    }
    return rc != EXTFS_OK ? rc : wrc;
}

/* The on-disk orphan list: s_last_orphan, chained through i_dtime. */
static void orphan_add(extfs_volume_t *v, extfs_node_t *node)
{
    EXTFS_I(node)->i_dtime = v->sb.s_last_orphan;
    v->sb.s_last_orphan = node->ino;
    v->sb_dirty = true;
}

static int orphan_remove(extfs_volume_t *v, uint32_t ino, uint32_t next)
{
    if (v->sb.s_last_orphan == ino) {
        v->sb.s_last_orphan = next;
        v->sb_dirty = true;
        return EXTFS_OK;
    }
    uint32_t cur = v->sb.s_last_orphan;
    for (uint32_t guard = 0; cur != 0u && guard < v->inodes_count; ++guard) {
        extfs_node_t node;
        int rc = extfs_inode_read(v, cur, &node);
        if (rc != EXTFS_OK) {
            return rc;
        }
        if (EXTFS_I(&node)->i_dtime == ino) {
            EXTFS_I(&node)->i_dtime = next;
            return extfs_inode_write(v, &node);
        }
        cur = EXTFS_I(&node)->i_dtime;
    }
    extfs_logf("%s: inode %u is not on the orphan list", v->name, ino);
    return EXTFS_OK;
}

/* What a crash left on the orphan list: unlinked inodes still open then
 * (freed now) and truncations in progress (finished now). */
static void volume_orphans(extfs_volume_t *v)
{
    uint32_t ino = v->sb.s_last_orphan;
    if (ino == 0u || v->read_only || extfs_begin_write(v) != EXTFS_OK) {
        return;
    }
    uint32_t done = 0;
    for (uint32_t guard = 0; ino != 0u && guard < v->inodes_count; ++guard) {
        extfs_node_t node;
        if (ino < v->first_ino || extfs_inode_read(v, ino, &node) != EXTFS_OK) {
            extfs_logf("%s: bad orphan inode %u, list dropped", v->name, ino);
            break;
        }
        uint32_t next = EXTFS_I(&node)->i_dtime;
        if (node_links(&node) == 0u) {
            (void)inode_delete(v, &node);
        } else {
            uint64_t size = extfs_node_size(v, &node);
            (void)extfs_truncate_blocks(v, &node,
                                        (size + v->block_size - 1u) >> v->block_log);
            EXTFS_I(&node)->i_dtime = 0;
            (void)extfs_inode_write(v, &node);
        }
        ++done;
        ino = next;
    }
    v->sb.s_last_orphan = 0;
    v->sb_dirty = true;
    (void)extfs_sb_flush(v);
    extfs_logf("%s: %u orphan inode(s) cleaned up", v->name, done);
}

/* ---- finding volumes ---- */

static bool volume_name_taken(const char *name)
{
    for (uint32_t i = 0; i < EXTFS_MAX_VOLUMES; ++i) {
        if (g_vol[i].in_use && extfs_streq(g_vol[i].name, name)) {
            return true;
        }
    }
    return false;
}

static void volume_name(char *out, uint32_t disk, uint32_t part, const char *label)
{
    size_t pos = 0;
    out[0] = '\0';
    for (const char *s = label; *s != '\0' && pos + 1u < EXTFS_VOLNAME_MAX; ++s) {
        char c = *s;
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        out[pos++] = ok ? c : '_';
        out[pos] = '\0';
    }
    bool dots_only = true;
    for (size_t i = 0; i < pos; ++i) {
        if (out[i] != '.') {
            dots_only = false;
        }
    }
    if (pos != 0u && !dots_only && !volume_name_taken(out)) {
        return;
    }
    pos = 0;
    str_add(out, EXTFS_VOLNAME_MAX, &pos, "disk");
    u32_add(out, EXTFS_VOLNAME_MAX, &pos, disk);
    if (part != 0u) {
        str_add(out, EXTFS_VOLNAME_MAX, &pos, "p");
        u32_add(out, EXTFS_VOLNAME_MAX, &pos, part);
    }
}

static void volume_try(uint32_t disk, uint64_t lba, uint64_t sectors, bool writable,
                       uint32_t part)
{
    char label[17];
    if (!extfs_probe(disk, lba, sectors, label)) {
        return;
    }
    extfs_volume_t *v = NULL;
    for (uint32_t i = 0; i < EXTFS_MAX_VOLUMES; ++i) {
        if (!g_vol[i].in_use) {
            v = &g_vol[i];
            memset(v, 0, sizeof(*v));
            v->id = (uint8_t)i;
            break;
        }
    }
    if (v == NULL) {
        extfs_logf("no room for another volume (disk %u partition %u)", disk, part);
        return;
    }
    volume_name(v->name, disk, part, label);
    int rc = extfs_mount(v, disk, lba, sectors, writable);
    if (rc != EXTFS_OK) {
        extfs_logf("%s: not mounted (error %d)", v->name, rc);
        memset(v, 0, sizeof(*v));
        return;
    }
    v->in_use = true;
    volume_orphans(v);
    extfs_logf("%s: %s, %llu blocks of %u bytes, %s, at %s/%s", v->name, v->type,
               (unsigned long long)v->blocks_count, v->block_size,
               v->read_only ? "read-only" : "read-write", EXTFS_MOUNT_PREFIX, v->name);
}

static void scan_mbr_logical(uint32_t disk, uint8_t *buf, uint64_t base, uint32_t scale,
                             uint64_t sectors, bool writable)
{
    uint64_t ebr = base;
    uint32_t part = 5;
    for (uint32_t guard = 0; guard < 128u; ++guard) {
        if ((ebr + 1u) * scale > sectors ||
            !extfs_plat_disk_read(disk, ebr * scale, buf, 1u) ||
            buf[510] != 0x55u || buf[511] != 0xAAu) {
            return;
        }
        const uint8_t *e0 = buf + 446;
        const uint8_t *e1 = buf + 462;
        uint64_t start = ebr + rd32(e0 + 8);
        uint64_t count = rd32(e0 + 12);
        uint8_t next_type = e1[4];
        uint64_t next = base + rd32(e1 + 8);
        if (e0[4] != 0u && count != 0u && (start + count) * scale <= sectors) {
            volume_try(disk, start * scale, count * scale, writable, part);
            /* volume_try reads through `buf`'s disk but not into it */
        }
        ++part;
        if (!(next_type == 0x05u || next_type == 0x0Fu || next_type == 0x85u) ||
            next == ebr) {
            return;
        }
        ebr = next;
    }
}

static bool scan_gpt(uint32_t disk, uint8_t *buf, uint32_t scale, uint64_t sectors,
                     bool writable)
{
    if (!extfs_plat_disk_read(disk, scale, buf, 1u) ||
        memcmp(buf, "EFI PART", 8u) != 0) {
        return false;
    }
    uint64_t entries_lba = rd64(buf + 72);
    uint32_t count = rd32(buf + 80);
    uint32_t esize = rd32(buf + 84);
    if (count == 0u || count > 1024u || esize < 128u || esize > 4096u || (esize % 8u) != 0u) {
        return false;
    }
    uint8_t *entry = (uint8_t *)extfs_plat_malloc(esize);
    if (entry == NULL) {
        return true;
    }
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t byte = (uint64_t)i * esize;
        uint64_t lba = entries_lba * scale + byte / 512u;
        uint32_t off = (uint32_t)(byte % 512u);
        /* An entry may straddle two sectors: read it 512 bytes at a time. */
        bool ok = true;
        for (uint32_t got = 0; got < esize && ok;) {
            ok = extfs_plat_disk_read(disk, lba, buf, 1u);
            uint32_t n = extfs_min_u32(512u - off, esize - got);
            memcpy(entry + got, buf + off, n);
            got += n;
            off = 0;
            ++lba;
        }
        if (!ok) {
            break;
        }
        bool empty = true;
        for (uint32_t k = 0; k < 16u; ++k) {
            if (entry[k] != 0u) {
                empty = false;
            }
        }
        uint64_t first = rd64(entry + 32);
        uint64_t last = rd64(entry + 40);
        if (empty || last < first || (last + 1u) * scale > sectors) {
            continue;
        }
        volume_try(disk, first * scale, (last - first + 1u) * scale, writable, i + 1u);
    }
    extfs_plat_free(entry);
    return true;
}

static void scan_disk(uint32_t disk)
{
    uint32_t sector_size = 512;
    uint64_t sectors = 0;
    bool writable = false;
    if (!extfs_plat_disk_info(disk, &sector_size, &sectors, &writable) || sectors == 0u) {
        return;
    }
    if (sector_size < 512u || (sector_size % 512u) != 0u) {
        sector_size = 512u;
    }
    const uint32_t scale = sector_size / 512u;
    if (extfs_probe(disk, 0, sectors, NULL)) {
        volume_try(disk, 0, sectors, writable, 0);
        return;
    }
    uint8_t *buf = (uint8_t *)extfs_plat_malloc(512u);
    if (buf == NULL || !extfs_plat_disk_read(disk, 0, buf, 1u)) {
        extfs_plat_free(buf);
        return;
    }
    bool mbr = buf[510] == 0x55u && buf[511] == 0xAAu;
    uint8_t table[64];
    memcpy(table, buf + 446, sizeof(table));
    bool protective = false;
    for (uint32_t i = 0; i < 4u; ++i) {
        if (table[16u * i + 4u] == 0xEEu) {
            protective = true;
        }
    }
    if ((protective || !mbr) && scan_gpt(disk, buf, scale, sectors, writable)) {
        extfs_plat_free(buf);
        return;
    }
    if (mbr && !protective) {
        for (uint32_t i = 0; i < 4u; ++i) {
            const uint8_t *e = table + 16u * i;
            uint8_t type = e[4];
            uint64_t start = rd32(e + 8);
            uint64_t count = rd32(e + 12);
            if (type == 0u || count == 0u || (start + count) * scale > sectors) {
                continue;
            }
            if (type == 0x05u || type == 0x0Fu || type == 0x85u) {
                scan_mbr_logical(disk, buf, start, scale, sectors, writable);
            } else {
                volume_try(disk, start * scale, count * scale, writable, i + 1u);
            }
        }
    }
    extfs_plat_free(buf);
}

static void ensure_scanned(void)
{
    if (g_scanned) {
        return;
    }
    g_scanned = true;
    uint32_t disks = extfs_plat_disk_count(true);
    for (uint32_t d = 0; d < disks; ++d) {
        scan_disk(d);
    }
    uint32_t volumes = 0;
    for (uint32_t i = 0; i < EXTFS_MAX_VOLUMES; ++i) {
        volumes += g_vol[i].in_use ? 1u : 0u;
    }
    extfs_logf("%u disk(s) scanned, %u ext2/3/4 volume(s) under %s", disks, volumes,
               EXTFS_MOUNT_PREFIX);
}

/* ---- paths ---- */

/* -1: not under the mount prefix; 0: the prefix itself; 1: *rest is what
 * follows it (no leading slashes). */
static int path_split_prefix(const char *path, const char **rest)
{
    static const char prefix[] = EXTFS_MOUNT_PREFIX;
    if (path == NULL) {
        return -1;
    }
    size_t i = 0;
    for (; prefix[i] != '\0'; ++i) {
        if (path[i] != prefix[i]) {
            return -1;
        }
    }
    const char *p = path + i;
    if (*p != '\0' && *p != '/') {
        return -1;
    }
    while (*p == '/') {
        ++p;
    }
    *rest = p;
    return *p == '\0' ? 0 : 1;
}

static int walk(extfs_volume_t *v, const char *p, extfs_node_t *node)
{
    int rc = extfs_inode_read(v, EXTFS_ROOT_INO, node);
    while (rc == EXTFS_OK) {
        while (*p == '/') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        const char *s = p;
        while (*p != '\0' && *p != '/') {
            ++p;
        }
        uint32_t len = (uint32_t)(p - s);
        if (len > EXTFS_NAME_LEN) {
            return EXTFS_ENAMETOOLONG;
        }
        if (len == 1u && s[0] == '.') {
            continue;
        }
        if (!extfs_node_is_dir(node)) {
            return EXTFS_ENOTDIR;
        }
        uint32_t ino = 0;
        uint8_t type = 0;
        rc = extfs_dir_lookup(v, node, s, len, &ino, &type);
        if (rc == EXTFS_OK) {
            rc = extfs_inode_read(v, ino, node);
        }
        if (rc == EXTFS_OK && !node_in_use(node)) {
            extfs_logf("%s: entry names free inode %u", v->name, ino);
            rc = EXTFS_EUCLEAN;
        }
    }
    return rc;
}

/* EXTFS_EXDEV: the path is not on any volume of this driver. */
static int lookup(const char *path, extfs_loc_t *loc)
{
    const char *rest;
    int k = path_split_prefix(path, &rest);
    if (k < 0) {
        return EXTFS_EXDEV;
    }
    ensure_scanned();
    loc->v = NULL;
    if (k == 0) {
        return EXTFS_OK;
    }
    const char *end = rest;
    while (*end != '\0' && *end != '/') {
        ++end;
    }
    size_t len = (size_t)(end - rest);
    for (uint32_t i = 0; i < EXTFS_MAX_VOLUMES; ++i) {
        extfs_volume_t *v = &g_vol[i];
        if (v->in_use && extfs_strlen(v->name) == len && memcmp(v->name, rest, len) == 0) {
            loc->v = v;
            return walk(v, end, &loc->node);
        }
    }
    return EXTFS_EXDEV;
}

/* The directory a new name goes in and the name. */
static int lookup_parent(const char *path, extfs_loc_t *parent, char *name,
                         uint32_t *name_len)
{
    if (path == NULL) {
        return EXTFS_EXDEV;
    }
    size_t len = extfs_strlen(path);
    while (len > 1u && path[len - 1u] == '/') {
        --len;
    }
    size_t slash = len;
    while (slash > 0u && path[slash - 1u] != '/') {
        --slash;
    }
    size_t nlen = len - slash;
    if (slash == 0u || nlen == 0u) {
        return EXTFS_EXDEV;
    }
    if (nlen > EXTFS_NAME_LEN) {
        return EXTFS_ENAMETOOLONG;
    }
    if (slash >= EXTFS_PATH_MAX) {
        return EXTFS_ENAMETOOLONG;
    }
    if ((nlen == 1u && path[slash] == '.') ||
        (nlen == 2u && path[slash] == '.' && path[slash + 1u] == '.')) {
        return EXTFS_EINVAL;
    }
    char dir[EXTFS_PATH_MAX];
    memcpy(dir, path, slash);
    dir[slash] = '\0';
    memcpy(name, path + slash, nlen);
    name[nlen] = '\0';
    *name_len = (uint32_t)nlen;
    int rc = lookup(dir, parent);
    if (rc == EXTFS_OK && parent->v == NULL) {
        return EXTFS_EXDEV;   /* a name directly in /mnt: not a volume's */
    }
    if (rc == EXTFS_OK && !extfs_node_is_dir(&parent->node)) {
        return EXTFS_ENOTDIR;
    }
    return rc;
}

/* The node an open handle stands for, if it still exists. */
static int handle_node(void *handle, extfs_volume_t **vout, extfs_node_t *node)
{
    extfs_handle_t *h = (extfs_handle_t *)handle;
    if (h == NULL || h->magic != EXTFS_HANDLE_MAGIC || h->vol >= EXTFS_MAX_VOLUMES ||
        !g_vol[h->vol].in_use) {
        return EXTFS_EINVAL;
    }
    extfs_volume_t *v = &g_vol[h->vol];
    int rc = extfs_inode_read(v, h->ino, node);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (!node_in_use(node) || EXTFS_I(node)->i_generation != h->gen ||
        (node_links(node) == 0u && open_find(h->vol, h->ino) == NULL)) {
        return EXTFS_ENOENT;
    }
    *vout = v;
    return EXTFS_OK;
}

/* ---- file data ---- */

static int file_read(extfs_volume_t *v, extfs_node_t *node, uint64_t off, uint8_t *buf,
                     uint64_t len)
{
    if (len == 0u) {
        return EXTFS_OK;
    }
    if (extfs_node_has_inline(node)) {
        uint32_t got;
        return extfs_inline_read(v, node, off, buf, (uint32_t)len, &got);
    }
    const uint32_t bs = v->block_size;
    uint8_t *tmp = NULL;
    int rc = EXTFS_OK;
    uint64_t pos = off;
    const uint64_t end = off + len;
    while (pos < end && rc == EXTFS_OK) {
        uint64_t lblk = pos >> v->block_log;
        uint32_t boff = (uint32_t)(pos & (bs - 1u));
        uint64_t pblk;
        uint32_t run;
        bool unwritten;
        rc = extfs_bmap(v, node, lblk, &pblk, &run, &unwritten);
        if (rc != EXTFS_OK) {
            break;
        }
        uint64_t avail = extfs_min_u64(((uint64_t)run << v->block_log) - boff, end - pos);
        uint8_t *dst = buf + (pos - off);
        if (pblk == 0u || unwritten) {
            memset(dst, 0, (size_t)avail);
            pos += avail;
        } else if (boff == 0u && avail >= bs) {
            uint32_t n = (uint32_t)extfs_min_u64(avail >> v->block_log, 0xFFFFFFFFull);
            rc = extfs_read_blocks(v, pblk, n, dst);
            pos += (uint64_t)n << v->block_log;
        } else {
            if (tmp == NULL) {
                tmp = (uint8_t *)extfs_block_alloc(v);
                if (tmp == NULL) {
                    rc = EXTFS_ENOMEM;
                    break;
                }
            }
            rc = extfs_read_block(v, pblk, tmp);
            uint32_t n = (uint32_t)extfs_min_u64(bs - boff, end - pos);
            memcpy(dst, tmp + boff, n);
            pos += n;
        }
    }
    extfs_plat_free(tmp);
    return rc;
}

/* Zero [from, to) inside the block that holds `from` (a file's old tail
 * after EOF, which may hold stale bytes from before a truncate). */
static int zero_tail(extfs_volume_t *v, extfs_node_t *node, uint64_t from, uint64_t to)
{
    const uint32_t bs = v->block_size;
    uint32_t boff = (uint32_t)(from & (bs - 1u));
    if (boff == 0u || to <= from) {
        return EXTFS_OK;
    }
    uint64_t pblk;
    uint32_t run;
    bool unwritten;
    int rc = extfs_bmap(v, node, from >> v->block_log, &pblk, &run, &unwritten);
    if (rc != EXTFS_OK || pblk == 0u || unwritten) {
        return rc;
    }
    uint8_t *tmp = (uint8_t *)extfs_block_alloc(v);
    if (tmp == NULL) {
        return EXTFS_ENOMEM;
    }
    rc = extfs_read_block(v, pblk, tmp);
    if (rc == EXTFS_OK) {
        uint32_t end = (uint32_t)extfs_min_u64(bs, boff + (to - from));
        memset(tmp + boff, 0, end - boff);
        rc = extfs_write_block(v, pblk, tmp);
    }
    extfs_plat_free(tmp);
    return rc;
}

static int file_write(extfs_volume_t *v, extfs_node_t *node, uint64_t off,
                      const uint8_t *buf, uint64_t len)
{
    if (!extfs_node_writable(v, node)) {
        return EXTFS_EROFS;
    }
    int rc = extfs_begin_write(v);
    if (rc != EXTFS_OK) {
        return rc;
    }
    const uint32_t bs = v->block_size;
    const uint64_t size = extfs_node_size(v, node);
    if (off > size) {
        rc = zero_tail(v, node, size, off);
    }
    uint8_t *tmp = NULL;
    uint64_t pos = off;
    const uint64_t end = off + len;
    while (pos < end && rc == EXTFS_OK) {
        uint64_t lblk = pos >> v->block_log;
        uint64_t last = (end - 1u) >> v->block_log;
        uint32_t want = (uint32_t)extfs_min_u64(last - lblk + 1u, 0x10000u);
        uint64_t pblk;
        uint32_t got;
        bool fresh;
        rc = extfs_bmap_alloc(v, node, lblk, want, &pblk, &got, &fresh);
        for (uint32_t i = 0; rc == EXTFS_OK && i < got && pos < end;) {
            uint32_t boff = (uint32_t)(pos & (bs - 1u));
            uint64_t remain = end - pos;
            const uint8_t *src = buf + (pos - off);
            if (boff == 0u && remain >= bs) {
                uint32_t n = (uint32_t)extfs_min_u64(got - i, remain >> v->block_log);
                rc = extfs_write_blocks(v, pblk + i, n, src);
                pos += (uint64_t)n << v->block_log;
                i += n;
                continue;
            }
            if (tmp == NULL) {
                tmp = (uint8_t *)extfs_block_alloc(v);
                if (tmp == NULL) {
                    rc = EXTFS_ENOMEM;
                    break;
                }
            }
            if (fresh) {
                memset(tmp, 0, bs);
            } else {
                rc = extfs_read_block(v, pblk + i, tmp);
                if (rc != EXTFS_OK) {
                    break;
                }
            }
            uint32_t n = (uint32_t)extfs_min_u64(bs - boff, remain);
            memcpy(tmp + boff, src, n);
            rc = extfs_write_block(v, pblk + i, tmp);
            pos += n;
            ++i;
        }
    }
    extfs_plat_free(tmp);
    /* Whatever was written (and allocated) is recorded, even on an error. */
    if (pos > size) {
        extfs_node_set_size(v, node, pos);
    }
    extfs_node_touch(v, node, true, true);
    int wrc = extfs_inode_write(v, node);
    int frc = extfs_sb_flush(v);
    return rc != EXTFS_OK ? rc : (wrc != EXTFS_OK ? wrc : frc);
}

static int file_truncate(extfs_volume_t *v, extfs_node_t *node, uint64_t new_size)
{
    if (!extfs_node_writable(v, node)) {
        return EXTFS_EROFS;
    }
    int rc = extfs_begin_write(v);
    if (rc != EXTFS_OK) {
        return rc;
    }
    uint64_t size = extfs_node_size(v, node);
    if (new_size < size) {
        rc = extfs_truncate_blocks(v, node, (new_size + v->block_size - 1u) >> v->block_log);
        if (rc == EXTFS_OK) {
            rc = zero_tail(v, node, new_size, size);
        }
    } else if (new_size > size) {
        rc = zero_tail(v, node, size, new_size);
    }
    if (rc == EXTFS_OK) {
        extfs_node_set_size(v, node, new_size);
    }
    extfs_node_touch(v, node, true, true);
    int wrc = extfs_inode_write(v, node);
    int frc = extfs_sb_flush(v);
    return rc != EXTFS_OK ? rc : (wrc != EXTFS_OK ? wrc : frc);
}

/* ---- creating ---- */

static uint32_t new_generation(void)
{
    if (g_next_gen == 0u) {
        uint64_t t = (uint64_t)extfs_plat_time_ns();
        g_next_gen = (uint32_t)(t ^ (t >> 29) ^ (t >> 47)) | 1u;
    }
    g_next_gen = g_next_gen * 1664525u + 1013904223u;
    return g_next_gen;
}

/* Make `path` a new node of type/permissions `mode`. *out holds it on
 * success. A symlink's target is `target`. */
static int node_create(const char *path, uint16_t mode, const char *target,
                       extfs_volume_t **vout, extfs_node_t *out)
{
    extfs_loc_t parent;
    char name[EXTFS_NAME_LEN + 1u];
    uint32_t len = 0;
    int rc = lookup_parent(path, &parent, name, &len);
    if (rc != EXTFS_OK) {
        return rc;
    }
    extfs_volume_t *v = parent.v;
    extfs_node_t *dir = &parent.node;
    if (!extfs_node_writable(v, dir)) {
        return EXTFS_EROFS;
    }
    uint32_t existing;
    uint8_t type;
    rc = extfs_dir_lookup(v, dir, name, len, &existing, &type);
    if (rc == EXTFS_OK) {
        return EXTFS_EEXIST;
    }
    if (rc != EXTFS_ENOENT) {
        return rc;
    }
    const bool is_dir = (mode & EXTFS_S_IFMT) == EXTFS_S_IFDIR;
    const bool is_link = (mode & EXTFS_S_IFMT) == EXTFS_S_IFLNK;
    const uint32_t target_len = is_link ? (uint32_t)extfs_strlen(target) : 0u;
    if (is_link && (target_len == 0u || target_len >= v->block_size ||
                    target_len >= EXTFS_PATH_MAX)) {
        return target_len == 0u ? EXTFS_EINVAL : EXTFS_ENAMETOOLONG;
    }
    if (is_dir && node_links(dir) + 1u >= EXTFS_LINK_MAX && !v->dir_nlink) {
        return EXTFS_EMLINK;
    }
    rc = extfs_begin_write(v);
    if (rc != EXTFS_OK) {
        return rc;
    }
    uint32_t ino;
    rc = extfs_alloc_inode(v, dir->ino, is_dir, &ino);
    if (rc != EXTFS_OK) {
        (void)extfs_sb_flush(v);
        return rc;
    }

    extfs_node_t *node = out;
    memset(node, 0, sizeof(*node));
    node->ino = ino;
    extfs_inode_t *raw = EXTFS_I(node);
    raw->i_mode = mode;
    raw->i_links_count = is_dir ? 2u : 1u;
    raw->i_generation = new_generation();
    extfs_node_set_owner(node, extfs_node_uid(dir), extfs_node_gid(dir));
    if (v->inode_size > EXTFS_GOOD_OLD_INODE_SIZE) {
        uint32_t room = extfs_min_u32(v->inode_size, EXTFS_INODE_CORE) -
                        EXTFS_GOOD_OLD_INODE_SIZE;
        uint32_t want = v->sb.s_want_extra_isize > EXTFS_INODE_EXTRA_NEW
                            ? v->sb.s_want_extra_isize
                            : EXTFS_INODE_EXTRA_NEW;
        raw->i_extra_isize = (uint16_t)(extfs_min_u32(want, room) & ~3u);
    }
    int64_t sec;
    uint32_t nsec;
    extfs_now(&sec, &nsec);
    extfs_node_set_time(v, node, 'a', sec, nsec);
    extfs_node_set_time(v, node, 'm', sec, nsec);
    extfs_node_set_time(v, node, 'c', sec, nsec);
    extfs_node_set_time(v, node, 'r', sec, nsec);
    bool fast_link = is_link && target_len < EXTFS_N_BLOCKS * 4u;
    if (v->extents && !fast_link) {
        raw->i_flags |= EXTFS_EXTENTS_FL;
        extfs_ext_init_root(node);
    }

    if (is_dir) {
        rc = extfs_dir_create_block(v, node, dir->ino);
    } else if (fast_link) {
        memcpy(raw->i_block, target, target_len);
        extfs_node_set_size(v, node, target_len);
    } else if (is_link) {
        uint64_t pblk;
        uint32_t got;
        bool fresh;
        rc = extfs_bmap_alloc(v, node, 0, 1u, &pblk, &got, &fresh);
        uint8_t *blk = rc == EXTFS_OK ? (uint8_t *)extfs_block_alloc(v) : NULL;
        if (rc == EXTFS_OK && blk == NULL) {
            rc = EXTFS_ENOMEM;
        }
        if (rc == EXTFS_OK) {
            memset(blk, 0, v->block_size);
            memcpy(blk, target, target_len);
            rc = extfs_write_block(v, pblk, blk);
        }
        extfs_plat_free(blk);
        extfs_node_set_size(v, node, target_len);
    }
    if (rc == EXTFS_OK) {
        rc = extfs_inode_write_new(v, node);
    }
    if (rc == EXTFS_OK) {
        rc = extfs_dir_add(v, dir, name, len, ino, extfs_mode_to_ft(mode));
    }
    if (rc == EXTFS_OK && is_dir) {
        rc = dir_link_inc(v, dir);
    }
    if (rc != EXTFS_OK) {
        /* Undo: the node never got a name. */
        if (extfs_inode_write_new(v, node) == EXTFS_OK) {
            (void)inode_delete(v, node);
        }
        (void)extfs_inode_write(v, dir);
        (void)extfs_sb_flush(v);
        return rc;
    }
    extfs_node_touch(v, dir, true, true);
    rc = extfs_inode_write(v, dir);
    int frc = extfs_sb_flush(v);
    *vout = v;
    return rc != EXTFS_OK ? rc : frc;
}

/* ---- removing ---- */

/* `node` lost a name: delete it when that was its last, unless it is
 * open, then it waits on the orphan list for the last close. */
static int drop_link(extfs_volume_t *v, extfs_node_t *node)
{
    if (extfs_node_is_dir(node)) {
        node_set_links(node, 0);
        return inode_delete(v, node);
    }
    uint32_t n = node_links(node);
    if (n > 1u) {
        node_set_links(node, n - 1u);
        extfs_node_touch(v, node, false, true);
        return extfs_inode_write(v, node);
    }
    extfs_open_t *o = open_find(v->id, node->ino);
    if (o != NULL) {
        node_set_links(node, 0);
        extfs_node_touch(v, node, false, true);
        orphan_add(v, node);
        o->orphan = 1u;
        return extfs_inode_write(v, node);
    }
    return inode_delete(v, node);
}

static int do_unlink(const char *path)
{
    extfs_loc_t parent;
    char name[EXTFS_NAME_LEN + 1u];
    uint32_t len = 0;
    int rc = lookup_parent(path, &parent, name, &len);
    if (rc != EXTFS_OK) {
        return rc;
    }
    extfs_volume_t *v = parent.v;
    extfs_node_t *dir = &parent.node;
    uint32_t ino;
    uint8_t type;
    rc = extfs_dir_lookup(v, dir, name, len, &ino, &type);
    if (rc != EXTFS_OK) {
        return rc;
    }
    extfs_node_t child;
    rc = extfs_inode_read(v, ino, &child);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (!extfs_node_writable(v, dir)) {
        return EXTFS_EROFS;
    }
    const bool is_dir = extfs_node_is_dir(&child);
    if (is_dir) {
        bool empty = false;
        rc = extfs_dir_is_empty(v, &child, &empty);
        if (rc != EXTFS_OK) {
            return rc;
        }
        if (!empty) {
            return EXTFS_ENOTEMPTY;
        }
    }
    rc = extfs_begin_write(v);
    if (rc != EXTFS_OK) {
        return rc;
    }
    rc = extfs_dir_remove(v, dir, name, len);
    if (rc == EXTFS_OK) {
        if (is_dir) {
            dir_link_dec(dir);
        }
        extfs_node_touch(v, dir, true, true);
        rc = extfs_inode_write(v, dir);
        int drc = drop_link(v, &child);
        if (rc == EXTFS_OK) {
            rc = drc;
        }
    }
    int frc = extfs_sb_flush(v);
    return rc != EXTFS_OK ? rc : frc;
}

/* Is `ancestor` the directory `dir` or one above it? */
static int dir_is_under(extfs_volume_t *v, const extfs_node_t *dir, uint32_t ancestor,
                        bool *under)
{
    *under = false;
    uint32_t cur = dir->ino;
    for (uint32_t depth = 0; depth < 4096u; ++depth) {
        if (cur == ancestor) {
            *under = true;
            return EXTFS_OK;
        }
        if (cur == EXTFS_ROOT_INO) {
            return EXTFS_OK;
        }
        extfs_node_t node;
        int rc = extfs_inode_read(v, cur, &node);
        if (rc != EXTFS_OK) {
            return rc;
        }
        uint32_t parent;
        uint8_t type;
        rc = extfs_dir_lookup(v, &node, "..", 2u, &parent, &type);
        if (rc != EXTFS_OK) {
            return rc;
        }
        if (parent == cur) {
            return EXTFS_OK;
        }
        cur = parent;
    }
    return EXTFS_ELOOP;
}

static int do_rename(const char *old_path, const char *new_path)
{
    extfs_loc_t op;
    extfs_loc_t np;
    char oname[EXTFS_NAME_LEN + 1u];
    char nname[EXTFS_NAME_LEN + 1u];
    uint32_t olen = 0;
    uint32_t nlen = 0;
    int rc = lookup_parent(old_path, &op, oname, &olen);
    if (rc != EXTFS_OK) {
        return rc;
    }
    extfs_volume_t *v = op.v;
    uint32_t ino;
    uint8_t type;
    rc = extfs_dir_lookup(v, &op.node, oname, olen, &ino, &type);
    if (rc != EXTFS_OK) {
        return rc;
    }
    rc = lookup_parent(new_path, &np, nname, &nlen);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (np.v != v) {
        return EXTFS_EXDEV;
    }
    /* One directory renamed within itself: one copy of its inode. */
    extfs_node_t *odir = &op.node;
    extfs_node_t *ndir = np.node.ino == op.node.ino ? &op.node : &np.node;
    extfs_node_t child;
    rc = extfs_inode_read(v, ino, &child);
    if (rc != EXTFS_OK) {
        return rc;
    }
    const bool is_dir = extfs_node_is_dir(&child);
    if (!extfs_node_writable(v, odir) || !extfs_node_writable(v, ndir) ||
        (is_dir && ndir != odir && !extfs_node_writable(v, &child))) {
        return EXTFS_EROFS;
    }
    if (is_dir && ndir != odir) {
        bool under = false;
        rc = dir_is_under(v, ndir, ino, &under);
        if (rc != EXTFS_OK) {
            return rc;
        }
        if (under) {
            return EXTFS_EINVAL;
        }
    }
    uint32_t vino = 0;
    uint8_t vtype;
    bool replace = false;
    extfs_node_t victim;
    rc = extfs_dir_lookup(v, ndir, nname, nlen, &vino, &vtype);
    if (rc == EXTFS_OK) {
        if (vino == ino) {
            return EXTFS_OK;   /* two names of one file: nothing to do */
        }
        rc = extfs_inode_read(v, vino, &victim);
        if (rc != EXTFS_OK) {
            return rc;
        }
        if (extfs_node_is_dir(&victim)) {
            if (!is_dir) {
                return EXTFS_EISDIR;
            }
            bool empty = false;
            rc = extfs_dir_is_empty(v, &victim, &empty);
            if (rc != EXTFS_OK) {
                return rc;
            }
            if (!empty) {
                return EXTFS_ENOTEMPTY;
            }
        } else if (is_dir) {
            return EXTFS_ENOTDIR;
        }
        replace = true;
    } else if (rc != EXTFS_ENOENT) {
        return rc;
    }
    if (is_dir && !replace && ndir != odir && node_links(ndir) + 1u >= EXTFS_LINK_MAX &&
        !v->dir_nlink) {
        return EXTFS_EMLINK;
    }

    rc = extfs_begin_write(v);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (replace) {
        rc = extfs_dir_remove(v, ndir, nname, nlen);
    }
    if (rc == EXTFS_OK) {
        rc = extfs_dir_add(v, ndir, nname, nlen, ino,
                           v->filetype ? extfs_mode_to_ft(extfs_node_mode(&child))
                                       : (uint8_t)EXTFS_FT_UNKNOWN);
    }
    if (rc == EXTFS_OK) {
        rc = extfs_dir_remove(v, odir, oname, olen);
    }
    if (rc == EXTFS_OK && is_dir && ndir != odir) {
        rc = extfs_dir_set_parent(v, &child, ndir->ino);
        dir_link_dec(odir);
        if (rc == EXTFS_OK) {
            rc = dir_link_inc(v, ndir);
        }
    }
    if (rc == EXTFS_OK && replace && extfs_node_is_dir(&victim)) {
        dir_link_dec(ndir);
    }
    extfs_node_touch(v, odir, true, true);
    if (ndir != odir) {
        extfs_node_touch(v, ndir, true, true);
    }
    extfs_node_touch(v, &child, false, true);
    int wrc = extfs_inode_write(v, odir);
    if (ndir != odir && wrc == EXTFS_OK) {
        wrc = extfs_inode_write(v, ndir);
    }
    if (wrc == EXTFS_OK) {
        wrc = extfs_inode_write(v, &child);
    }
    if (rc == EXTFS_OK && replace) {
        rc = drop_link(v, &victim);
    }
    int frc = extfs_sb_flush(v);
    if (rc == EXTFS_OK) {
        rc = wrc != EXTFS_OK ? wrc : frc;
    }
    return rc;
}

/* ---- operations ---- */

static bool op_done(int rc)
{
    g_last_error = rc;
    if (rc == EXTFS_EIO || rc == EXTFS_EUCLEAN || rc == EXTFS_ENOMEM) {
        extfs_logf("operation failed: %d", rc);
    }
    return rc == EXTFS_OK;
}

int extfs_op_last_error(void)
{
    return g_last_error;
}

bool extfs_op_init(void)
{
    return true;   /* the disks are scanned on first use of /mnt */
}

static void handle_fill(extfs_handle_t *h, const extfs_volume_t *v, const extfs_node_t *node)
{
    memset(h, 0, sizeof(*h));
    h->magic = EXTFS_HANDLE_MAGIC;
    h->ino = node->ino;
    h->gen = EXTFS_I(node)->i_generation;
    h->vol = v->id;
}

static uint32_t size_u32(uint64_t size)
{
    return size > 0xFFFFFFFFull ? 0xFFFFFFFFu : (uint32_t)size;
}

bool extfs_op_find_file(const char *path, void *handle, uint64_t *out_id,
                        uint32_t *out_size)
{
    extfs_plat_lock();
    extfs_loc_t loc;
    int rc = lookup(path, &loc);
    if (rc == EXTFS_OK && (loc.v == NULL || !extfs_node_is_reg(&loc.node))) {
        rc = loc.v == NULL || extfs_node_is_dir(&loc.node) ? EXTFS_EISDIR : EXTFS_EINVAL;
    }
    if (rc == EXTFS_OK) {
        handle_fill((extfs_handle_t *)handle, loc.v, &loc.node);
        /* st_ino: unique across volumes and other filesystems, and a
         * reused inode number is another file. */
        *out_id = (EXTFS_ID_TAG << 56) | ((uint64_t)loc.v->id << 48) |
                  ((uint64_t)(EXTFS_I(&loc.node)->i_generation & 0xFFFFu) << 32) |
                  loc.node.ino;
        *out_size = size_u32(extfs_node_size(loc.v, &loc.node));
    }
    extfs_plat_unlock();
    return rc == EXTFS_OK ? op_done(rc) : (g_last_error = rc, false);
}

bool extfs_op_open(void *handle, uint64_t flags)
{
    (void)flags;
    extfs_plat_lock();
    extfs_volume_t *v;
    extfs_node_t node;
    int rc = handle_node(handle, &v, &node);
    extfs_handle_t *h = (extfs_handle_t *)handle;
    if (rc == EXTFS_OK && !h->opened) {
        extfs_open_t *o = open_find(h->vol, h->ino);
        if (o == NULL) {
            for (uint32_t i = 0; i < EXTFS_OPEN_MAX; ++i) {
                if (g_open[i].count == 0u) {
                    o = &g_open[i];
                    o->vol = h->vol;
                    o->ino = h->ino;
                    o->orphan = 0;
                    break;
                }
            }
        }
        if (o != NULL && o->count < 0xFFFFu) {
            o->count++;
            h->opened = 1u;
        }
    }
    extfs_plat_unlock();
    return op_done(rc);
}

void extfs_op_release(void *handle)
{
    extfs_handle_t *h = (extfs_handle_t *)handle;
    if (h == NULL || h->magic != EXTFS_HANDLE_MAGIC) {
        return;
    }
    extfs_plat_lock();
    if (h->opened) {
        extfs_open_t *o = open_find(h->vol, h->ino);
        if (o != NULL && --o->count == 0u && o->orphan) {
            extfs_volume_t *v = &g_vol[h->vol];
            extfs_node_t node;
            if (v->in_use && extfs_inode_read(v, h->ino, &node) == EXTFS_OK &&
                node_links(&node) == 0u && extfs_begin_write(v) == EXTFS_OK) {
                (void)orphan_remove(v, h->ino, EXTFS_I(&node)->i_dtime);
                (void)inode_delete(v, &node);
                (void)extfs_sb_flush(v);
            }
            o->orphan = 0;
        }
    }
    h->magic = 0;
    extfs_plat_unlock();
}

bool extfs_op_read_at(void *handle, uint32_t offset, uint8_t *buffer, uint32_t size)
{
    extfs_plat_lock();
    extfs_volume_t *v;
    extfs_node_t node;
    int rc = handle_node(handle, &v, &node);
    if (rc == EXTFS_OK) {
        uint64_t fsize = extfs_node_size(v, &node);
        if (offset > fsize) {
            rc = EXTFS_EINVAL;
        } else {
            uint64_t n = extfs_min_u64(size, fsize - offset);
            rc = file_read(v, &node, offset, buffer, n);
            if (rc == EXTFS_OK && n < size) {
                memset(buffer + n, 0, size - (uint32_t)n);
            }
        }
    }
    extfs_plat_unlock();
    return op_done(rc);
}

bool extfs_op_read_file(void *handle, uint8_t *buffer)
{
    extfs_plat_lock();
    extfs_volume_t *v;
    extfs_node_t node;
    int rc = handle_node(handle, &v, &node);
    if (rc == EXTFS_OK) {
        rc = file_read(v, &node, 0, buffer, size_u32(extfs_node_size(v, &node)));
    }
    extfs_plat_unlock();
    return op_done(rc);
}

bool extfs_op_write_at(void *handle, uint32_t offset, const uint8_t *buffer, uint32_t size)
{
    if (size == 0u) {
        return true;
    }
    extfs_plat_lock();
    extfs_volume_t *v;
    extfs_node_t node;
    int rc = handle_node(handle, &v, &node);
    if (rc == EXTFS_OK) {
        rc = file_write(v, &node, offset, buffer, size);
    }
    extfs_plat_unlock();
    return op_done(rc);
}

bool extfs_op_write_file(void *handle, const uint8_t *buffer)
{
    extfs_plat_lock();
    extfs_volume_t *v;
    extfs_node_t node;
    int rc = handle_node(handle, &v, &node);
    if (rc == EXTFS_OK) {
        uint32_t size = size_u32(extfs_node_size(v, &node));
        if (size != 0u) {
            rc = file_write(v, &node, 0, buffer, size);
        }
    }
    extfs_plat_unlock();
    return op_done(rc);
}

bool extfs_op_truncate(void *handle, uint32_t new_size)
{
    extfs_plat_lock();
    extfs_volume_t *v;
    extfs_node_t node;
    int rc = handle_node(handle, &v, &node);
    if (rc == EXTFS_OK) {
        rc = file_truncate(v, &node, new_size);
    }
    extfs_plat_unlock();
    return op_done(rc);
}

uint32_t extfs_op_get_file_size(void *handle)
{
    extfs_plat_lock();
    extfs_volume_t *v;
    extfs_node_t node;
    uint32_t size = 0;
    if (handle_node(handle, &v, &node) == EXTFS_OK) {
        size = size_u32(extfs_node_size(v, &node));
    }
    extfs_plat_unlock();
    return size;
}

bool extfs_op_creat(const char *path)
{
    extfs_plat_lock();
    extfs_loc_t loc;
    int rc = lookup(path, &loc);
    if (rc == EXTFS_OK) {
        /* creat() over an existing file empties it. */
        if (loc.v == NULL || !extfs_node_is_reg(&loc.node)) {
            rc = EXTFS_EISDIR;
        } else if (extfs_node_size(loc.v, &loc.node) != 0u) {
            rc = file_truncate(loc.v, &loc.node, 0);
        }
    } else if (rc == EXTFS_ENOENT) {
        extfs_volume_t *v;
        rc = node_create(path, EXTFS_S_IFREG | 0644u, NULL, &v, &loc.node);
    }
    extfs_plat_unlock();
    return op_done(rc);
}

int32_t extfs_op_creat_excl(const char *path, const uint8_t *data, uint32_t size)
{
    extfs_plat_lock();
    extfs_volume_t *v;
    extfs_node_t node;
    int rc = node_create(path, EXTFS_S_IFREG | 0644u, NULL, &v, &node);
    if (rc == EXTFS_OK && size != 0u) {
        rc = file_write(v, &node, 0, data, size);
        if (rc != EXTFS_OK) {
            (void)do_unlink(path);
        }
    }
    extfs_plat_unlock();
    (void)op_done(rc);
    return rc;
}

bool extfs_op_mkdir(const char *path)
{
    extfs_plat_lock();
    extfs_volume_t *v;
    extfs_node_t node;
    int rc = node_create(path, EXTFS_S_IFDIR | 0755u, NULL, &v, &node);
    extfs_plat_unlock();
    return op_done(rc);
}

bool extfs_op_symlink(const char *target, const char *linkpath)
{
    if (target == NULL) {
        return false;
    }
    extfs_plat_lock();
    extfs_volume_t *v;
    extfs_node_t node;
    int rc = node_create(linkpath, EXTFS_S_IFLNK | 0777u, target, &v, &node);
    extfs_plat_unlock();
    return op_done(rc);
}

bool extfs_op_unlink(const char *path)
{
    extfs_plat_lock();
    int rc = do_unlink(path);
    extfs_plat_unlock();
    return op_done(rc);
}

int32_t extfs_op_rename(const char *old_path, const char *new_path)
{
    extfs_plat_lock();
    int rc = do_rename(old_path, new_path);
    extfs_plat_unlock();
    (void)op_done(rc);
    return rc;
}

int32_t extfs_op_readlink(const char *path, char *buf, uint32_t size)
{
    extfs_plat_lock();
    extfs_loc_t loc;
    int rc = lookup(path, &loc);
    int32_t result = -1;
    if (rc == EXTFS_OK && (loc.v == NULL || !extfs_node_is_symlink(&loc.node))) {
        rc = EXTFS_EINVAL;
    }
    if (rc == EXTFS_OK) {
        extfs_volume_t *v = loc.v;
        uint64_t len = extfs_node_size(v, &loc.node);
        uint32_t n = (uint32_t)extfs_min_u64(len, size);
        if (len >= v->block_size || len >= EXTFS_PATH_MAX) {
            rc = EXTFS_EUCLEAN;
        } else if (extfs_node_is_fast_symlink(v, &loc.node)) {
            memcpy(buf, EXTFS_I(&loc.node)->i_block, n);
        } else {
            rc = file_read(v, &loc.node, 0, (uint8_t *)buf, n);
        }
        if (rc == EXTFS_OK) {
            result = (int32_t)n;
        }
    }
    extfs_plat_unlock();
    (void)op_done(rc);
    return result;
}

bool extfs_op_set_mode(const char *path, void *handle, uint32_t mode)
{
    extfs_plat_lock();
    extfs_loc_t loc;
    int rc;
    if (handle != NULL) {
        rc = handle_node(handle, &loc.v, &loc.node);
    } else {
        rc = lookup(path, &loc);
    }
    if (rc == EXTFS_OK && loc.v == NULL) {
        rc = EXTFS_EROFS;
    }
    if (rc == EXTFS_OK && loc.v->read_only) {
        rc = EXTFS_EROFS;
    }
    if (rc == EXTFS_OK) {
        rc = extfs_begin_write(loc.v);
    }
    if (rc == EXTFS_OK) {
        extfs_inode_t *raw = EXTFS_I(&loc.node);
        raw->i_mode = (uint16_t)((raw->i_mode & EXTFS_S_IFMT) | (mode & EXTFS_S_PERM));
        extfs_node_touch(loc.v, &loc.node, false, true);
        rc = extfs_inode_write(loc.v, &loc.node);
    }
    extfs_plat_unlock();
    return op_done(rc);
}

int32_t extfs_op_get_mode(const char *path, void *handle)
{
    extfs_plat_lock();
    extfs_loc_t loc;
    int rc;
    if (handle != NULL) {
        rc = handle_node(handle, &loc.v, &loc.node);
    } else {
        rc = lookup(path, &loc);
    }
    int32_t mode = -1;
    if (rc == EXTFS_OK) {
        mode = loc.v == NULL ? 0755 : (int32_t)(extfs_node_mode(&loc.node) & EXTFS_S_PERM);
    }
    extfs_plat_unlock();
    g_last_error = rc;
    return mode;
}

bool extfs_op_get_times(const char *path, void *handle, vfs_times_t *out)
{
    extfs_plat_lock();
    extfs_loc_t loc;
    int rc;
    if (handle != NULL) {
        rc = handle_node(handle, &loc.v, &loc.node);
    } else {
        rc = lookup(path, &loc);
    }
    if (rc == EXTFS_OK && loc.v == NULL) {
        rc = EXTFS_EINVAL;   /* /mnt itself keeps no times */
    }
    if (rc == EXTFS_OK) {
        extfs_volume_t *v = loc.v;
        memset(out, 0, sizeof(*out));
        extfs_node_get_time(v, &loc.node, 'a', &out->atime.sec, &out->atime.nsec);
        extfs_node_get_time(v, &loc.node, 'm', &out->mtime.sec, &out->mtime.nsec);
        extfs_node_get_time(v, &loc.node, 'c', &out->ctime.sec, &out->ctime.nsec);
        if (extfs_inode_has_field(v, &loc.node, offsetof(extfs_inode_t, i_crtime) + 4u)) {
            extfs_node_get_time(v, &loc.node, 'r', &out->btime.sec, &out->btime.nsec);
            out->flags |= VFS_TIMES_HAS_BTIME;
        }
    }
    extfs_plat_unlock();
    g_last_error = rc;
    return rc == EXTFS_OK;
}

bool extfs_op_set_times(const char *path, void *handle, const vfs_timespec_t *atime,
                        const vfs_timespec_t *mtime)
{
    extfs_plat_lock();
    extfs_loc_t loc;
    int rc;
    if (handle != NULL) {
        rc = handle_node(handle, &loc.v, &loc.node);
    } else {
        rc = lookup(path, &loc);
    }
    if (rc == EXTFS_OK && (loc.v == NULL || loc.v->read_only)) {
        rc = EXTFS_EROFS;
    }
    if (rc == EXTFS_OK) {
        rc = extfs_begin_write(loc.v);
    }
    if (rc == EXTFS_OK) {
        if (atime != NULL) {
            extfs_node_set_time(loc.v, &loc.node, 'a', atime->sec, atime->nsec);
        }
        if (mtime != NULL) {
            extfs_node_set_time(loc.v, &loc.node, 'm', mtime->sec, mtime->nsec);
        }
        extfs_node_touch(loc.v, &loc.node, false, true);
        rc = extfs_inode_write(loc.v, &loc.node);
    }
    extfs_plat_unlock();
    return op_done(rc);
}

/* ---- directories ---- */

int32_t extfs_op_opendir(const char *path)
{
    extfs_plat_lock();
    extfs_loc_t loc;
    int rc = lookup(path, &loc);
    int32_t result = -1;
    if (rc == EXTFS_OK && loc.v != NULL && !extfs_node_is_dir(&loc.node)) {
        rc = EXTFS_ENOTDIR;
    }
    if (rc == EXTFS_OK) {
        rc = EXTFS_ENOMEM;
        for (uint32_t i = 0; i < EXTFS_DIR_HANDLES; ++i) {
            extfs_dirh_t *d = &g_dirh[i];
            if (!d->used) {
                memset(d, 0, sizeof(*d));
                d->used = true;
                d->is_mnt = loc.v == NULL;
                if (!d->is_mnt) {
                    d->vol = loc.v->id;
                    d->ino = loc.node.ino;
                    d->gen = EXTFS_I(&loc.node)->i_generation;
                }
                extfs_dir_iter_init(&d->it, 0);
                result = (int32_t)i;
                rc = EXTFS_OK;
                break;
            }
        }
    }
    extfs_plat_unlock();
    g_last_error = rc;
    return result;
}

int32_t extfs_op_readdir(int32_t handle, vfs_dirent_t *out_entry)
{
    if (handle < 0 || (uint32_t)handle >= EXTFS_DIR_HANDLES || out_entry == NULL) {
        return -1;
    }
    extfs_plat_lock();
    extfs_dirh_t *d = &g_dirh[handle];
    int32_t result = -1;
    if (!d->used) {
        extfs_plat_unlock();
        return -1;
    }
    memset(out_entry, 0, sizeof(*out_entry));
    if (d->is_mnt) {
        result = 0;
        while (d->next_vol < EXTFS_MAX_VOLUMES) {
            extfs_volume_t *v = &g_vol[d->next_vol++];
            if (v->in_use) {
                memcpy(out_entry->name, v->name, extfs_strlen(v->name) + 1u);
                out_entry->is_directory = true;
                result = 1;
                break;
            }
        }
        extfs_plat_unlock();
        return result;
    }
    extfs_volume_t *v = &g_vol[d->vol];
    extfs_node_t dir;
    int rc = v->in_use ? extfs_inode_read(v, d->ino, &dir) : EXTFS_ENOENT;
    if (rc == EXTFS_OK && (EXTFS_I(&dir)->i_generation != d->gen || !node_in_use(&dir))) {
        rc = EXTFS_ENOENT;
    }
    while (rc == EXTFS_OK) {
        extfs_dir_entry_t e;
        rc = extfs_dir_next(v, &dir, &d->it, &e);
        if (rc == EXTFS_ENOENT) {
            result = 0;
            rc = EXTFS_OK;
            break;
        }
        if (rc != EXTFS_OK) {
            break;
        }
        if ((e.name_len == 1u && e.name[0] == '.') ||
            (e.name_len == 2u && e.name[0] == '.' && e.name[1] == '.')) {
            continue;
        }
        memcpy(out_entry->name, e.name, (size_t)e.name_len + 1u);
        extfs_node_t node;
        if (extfs_inode_read(v, e.ino, &node) == EXTFS_OK && node_in_use(&node)) {
            out_entry->is_directory = extfs_node_is_dir(&node);
            out_entry->size = out_entry->is_directory
                                  ? 0u
                                  : size_u32(extfs_node_size(v, &node));
        } else {
            out_entry->is_directory = e.type == EXTFS_FT_DIR;
        }
        result = 1;
        break;
    }
    g_last_error = rc;
    extfs_plat_unlock();
    return result;
}

int32_t extfs_op_closedir(int32_t handle)
{
    if (handle < 0 || (uint32_t)handle >= EXTFS_DIR_HANDLES) {
        return -1;
    }
    extfs_plat_lock();
    extfs_dirh_t *d = &g_dirh[handle];
    int32_t result = -1;
    if (d->used) {
        extfs_dir_iter_done(&d->it);
        d->used = false;
        result = 0;
    }
    extfs_plat_unlock();
    return result;
}

bool extfs_op_get_space(const char *path, void *handle,
                        uint64_t *total_bytes, uint64_t *free_bytes)
{
    extfs_plat_lock();
    extfs_loc_t loc;
    int rc = handle != NULL ? handle_node(handle, &loc.v, &loc.node)
                            : lookup(path, &loc);
    if (rc == EXTFS_OK && loc.v == NULL) {
        rc = EXTFS_EROFS;       /* the directory the volumes are listed in */
    }
    if (rc == EXTFS_OK) {
        *total_bytes = loc.v->blocks_count * loc.v->block_size;
        *free_bytes = extfs_sb_free_blocks(loc.v) * loc.v->block_size;
    }
    extfs_plat_unlock();
    return rc == EXTFS_OK;
}

void extfs_op_sync(void)
{
    extfs_plat_lock();
    for (uint32_t i = 0; i < EXTFS_MAX_VOLUMES; ++i) {
        if (g_vol[i].in_use) {
            (void)extfs_sb_flush(&g_vol[i]);
            (void)extfs_sync(&g_vol[i]);
        }
    }
    extfs_plat_unlock();
}

void extfs_op_shutdown(void)
{
    extfs_plat_lock();
    for (uint32_t i = 0; i < EXTFS_DIR_HANDLES; ++i) {
        if (g_dirh[i].used) {
            extfs_dir_iter_done(&g_dirh[i].it);
        }
    }
    memset(g_dirh, 0, sizeof(g_dirh));
    for (uint32_t i = 0; i < EXTFS_MAX_VOLUMES; ++i) {
        if (g_vol[i].in_use) {
            (void)extfs_sb_flush(&g_vol[i]);
            extfs_unmount(&g_vol[i]);
        }
    }
    memset(g_vol, 0, sizeof(g_vol));
    memset(g_open, 0, sizeof(g_open));
    g_scanned = false;
    extfs_plat_unlock();
}
