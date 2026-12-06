/*
 * extfs_test -- the ext2/3/4 driver on the build host, over disk image
 * files, through the same extfs_op_* calls the kernel module exports.
 *
 *   extfs_test COMMAND ARGS... -- DISK...
 *
 * A DISK is an image file, optionally "@4096" (its logical sector size)
 * and/or ":ro". Commands:
 *   list                    print the mounted volumes
 *   tree FIXTURE VOL        compare /mnt/VOL with the host directory FIXTURE
 *   cat PATH                write a file's bytes to stdout
 *   rm PATH                 unlink a file or remove an empty directory
 *   workout VOL NFILES      create/write/truncate/rename/unlink/... with a
 *                           model of what should be there; check it, remount,
 *                           check again
 *   orphan VOL              unlink a file while it is open and "crash"
 *   readonly VOL            every change must fail, reads must work
 *   fill VOL                write until the volume is full, then free it
 *
 * run.sh makes the images with mke2fs and checks them with e2fsck after.
 */
#include "../ExtFS.h"
#include "../ExtFS_Ops.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ---- platform ---- */

typedef struct {
    int      fd;
    uint32_t sector;
    uint64_t sectors;
    bool     writable;
} host_disk_t;

static host_disk_t g_disk[8];
static uint32_t    g_ndisk;
static long        g_allocs;
static int         g_locked;
static int         g_verbose;
static int         g_failures;

uint32_t extfs_plat_disk_count(bool scan_all)
{
    (void)scan_all;
    return g_ndisk;
}

bool extfs_plat_disk_info(uint32_t disk, uint32_t *sector_size, uint64_t *sectors,
                          bool *writable)
{
    if (disk >= g_ndisk) {
        return false;
    }
    *sector_size = g_disk[disk].sector;
    *sectors = g_disk[disk].sectors;
    *writable = g_disk[disk].writable;
    return true;
}

bool extfs_plat_disk_read(uint32_t disk, uint64_t lba, void *buffer, uint32_t sectors)
{
    if (!g_locked) {
        fprintf(stderr, "disk read without the driver lock\n");
        abort();
    }
    size_t n = (size_t)sectors * 512u;
    if (disk >= g_ndisk || lba + sectors > g_disk[disk].sectors) {
        return false;
    }
    return pread(g_disk[disk].fd, buffer, n, (off_t)(lba * 512u)) == (ssize_t)n;
}

bool extfs_plat_disk_write(uint32_t disk, uint64_t lba, const void *buffer,
                           uint32_t sectors)
{
    size_t n = (size_t)sectors * 512u;
    if (disk >= g_ndisk || !g_disk[disk].writable || lba + sectors > g_disk[disk].sectors) {
        return false;
    }
    return pwrite(g_disk[disk].fd, buffer, n, (off_t)(lba * 512u)) == (ssize_t)n;
}

void *extfs_plat_malloc(size_t size)
{
    void *p = malloc(size);
    if (p != NULL) {
        g_allocs++;
    }
    return p;
}

void extfs_plat_free(void *ptr)
{
    if (ptr != NULL) {
        g_allocs--;
        free(ptr);
    }
}

int64_t extfs_plat_time_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

void extfs_plat_log(const char *line)
{
    if (g_verbose) {
        fprintf(stderr, "%s\n", line);
    }
}

void extfs_plat_lock(void)
{
    if (g_locked) {
        fprintf(stderr, "driver lock taken twice\n");
        abort();
    }
    g_locked = 1;
}

void extfs_plat_unlock(void)
{
    g_locked = 0;
}

/* ---- helpers ---- */

static void fail(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void fail(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "FAIL: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, " (last error %d)\n", extfs_op_last_error());
    va_end(ap);
    if (++g_failures > 40) {
        fprintf(stderr, "too many failures\n");
        exit(1);
    }
}

#define CHECK(cond, ...) do { if (!(cond)) fail(__VA_ARGS__); } while (0)

static uint32_t g_rng = 12345u;
static uint32_t rnd(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return g_rng;
}

static void fill_pattern(uint8_t *buf, size_t n, uint32_t seed)
{
    uint32_t x = seed * 2654435761u + 1u;
    for (size_t i = 0; i < n; ++i) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        buf[i] = (uint8_t)x;
    }
}

static bool vread(const char *path, uint8_t **data, uint32_t *size)
{
    extfs_handle_t h;
    uint64_t id;
    uint32_t n;
    *data = NULL;
    if (!extfs_op_find_file(path, &h, &id, &n)) {
        return false;
    }
    uint8_t *buf = malloc(n + 1u);
    bool ok = buf != NULL && extfs_op_read_at(&h, 0, buf, n);
    extfs_op_release(&h);
    if (!ok) {
        free(buf);
        return false;
    }
    *data = buf;
    *size = n;
    return true;
}

static bool vwrite(const char *path, uint32_t off, const void *data, uint32_t n)
{
    extfs_handle_t h;
    uint64_t id;
    uint32_t size;
    if (!extfs_op_find_file(path, &h, &id, &size)) {
        return false;
    }
    bool ok = extfs_op_write_at(&h, off, (const uint8_t *)data, n);
    extfs_op_release(&h);
    return ok;
}

static bool vtruncate(const char *path, uint32_t size)
{
    extfs_handle_t h;
    uint64_t id;
    uint32_t cur;
    if (!extfs_op_find_file(path, &h, &id, &cur)) {
        return false;
    }
    bool ok = extfs_op_truncate(&h, size);
    extfs_op_release(&h);
    return ok;
}

static bool vis_dir(const char *path)
{
    int32_t d = extfs_op_opendir(path);
    if (d < 0) {
        return false;
    }
    extfs_op_closedir(d);
    return true;
}

/* ---- tree: compare with a host directory ---- */

static int name_cmp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static void tree_compare(const char *host, const char *vpath)
{
    DIR *dir = opendir(host);
    if (dir == NULL) {
        fail("cannot open fixture %s", host);
        return;
    }
    char *hnames[4096];
    size_t hn = 0;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL && hn < 4096u) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
            strcmp(de->d_name, "lost+found") == 0) {
            continue;
        }
        hnames[hn++] = strdup(de->d_name);
    }
    closedir(dir);
    qsort(hnames, hn, sizeof(char *), name_cmp);

    char *vnames[4096];
    size_t vn = 0;
    int32_t d = extfs_op_opendir(vpath);
    CHECK(d >= 0, "opendir %s", vpath);
    if (d >= 0) {
        vfs_dirent_t e;
        while (extfs_op_readdir(d, &e) > 0 && vn < 4096u) {
            if (strcmp(e.name, "lost+found") != 0) {
                vnames[vn++] = strdup(e.name);
            }
        }
        extfs_op_closedir(d);
    }
    qsort(vnames, vn, sizeof(char *), name_cmp);
    CHECK(hn == vn, "%s: %zu names on the host, %zu on the volume", vpath, hn, vn);
    for (size_t i = 0; i < hn && i < vn; ++i) {
        CHECK(strcmp(hnames[i], vnames[i]) == 0, "%s: name %s vs %s", vpath, hnames[i],
              vnames[i]);
    }

    for (size_t i = 0; i < hn; ++i) {
        char hp[2048];
        char vp[2048];
        snprintf(hp, sizeof(hp), "%s/%s", host, hnames[i]);
        snprintf(vp, sizeof(vp), "%s/%s", vpath, hnames[i]);
        struct stat st;
        if (lstat(hp, &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            CHECK(vis_dir(vp), "%s is not a directory", vp);
            CHECK(extfs_op_get_mode(vp, NULL) == (int32_t)(st.st_mode & 07777),
                  "%s mode %o vs %o", vp, extfs_op_get_mode(vp, NULL),
                  (unsigned)(st.st_mode & 07777));
            tree_compare(hp, vp);
        } else if (S_ISLNK(st.st_mode)) {
            char ht[4096];
            char vt[4096];
            ssize_t hl = readlink(hp, ht, sizeof(ht));
            int32_t vl = extfs_op_readlink(vp, vt, sizeof(vt));
            CHECK(hl == vl && memcmp(ht, vt, (size_t)hl) == 0, "symlink %s", vp);
        } else if (S_ISREG(st.st_mode)) {
            uint8_t *data;
            uint32_t size;
            if (!vread(vp, &data, &size)) {
                fail("read %s", vp);
                continue;
            }
            CHECK((off_t)size == st.st_size, "%s: size %u vs %lld", vp, size,
                  (long long)st.st_size);
            int fd = open(hp, O_RDONLY);
            uint8_t *hd = malloc((size_t)st.st_size + 1u);
            ssize_t got = read(fd, hd, (size_t)st.st_size);
            close(fd);
            CHECK(got == st.st_size && memcmp(hd, data, (size_t)got) == 0,
                  "%s: content differs", vp);
            /* mke2fs -d clamps a time past 2038 to 0x7fffffff on some
             * volumes (ext2, 128-byte inodes); the workout checks the
             * extra epoch bits instead, through debugfs. */
            vfs_times_t t;
            bool got_times = extfs_op_get_times(vp, NULL, &t);
            bool clamped = st.st_mtime > 2147483647 && t.mtime.sec == 2147483647;
            CHECK(got_times && (clamped || t.mtime.sec == st.st_mtime),
                  "%s: mtime %lld vs %lld", vp, (long long)t.mtime.sec,
                  (long long)st.st_mtime);
            free(hd);
            free(data);
        }
    }
    for (size_t i = 0; i < hn; ++i) {
        free(hnames[i]);
    }
    for (size_t i = 0; i < vn; ++i) {
        free(vnames[i]);
    }
}

/* ---- workout ---- */

typedef struct {
    char     path[512];
    uint8_t *data;
    uint32_t size;
    bool     live;
} model_file_t;

static model_file_t g_model[256];
static uint32_t     g_nmodel;

static model_file_t *model_get(const char *path)
{
    for (uint32_t i = 0; i < g_nmodel; ++i) {
        if (g_model[i].live && strcmp(g_model[i].path, path) == 0) {
            return &g_model[i];
        }
    }
    model_file_t *m = &g_model[g_nmodel++];
    memset(m, 0, sizeof(*m));
    snprintf(m->path, sizeof(m->path), "%s", path);
    m->live = true;
    return m;
}

static void model_write(model_file_t *m, uint32_t off, const uint8_t *data, uint32_t n)
{
    if (off + n > m->size) {
        m->data = realloc(m->data, off + n);
        memset(m->data + m->size, 0, off + n - m->size);
        m->size = off + n;
    }
    memcpy(m->data + off, data, n);
}

static void model_truncate(model_file_t *m, uint32_t size)
{
    if (size > m->size) {
        m->data = realloc(m->data, size);
        memset(m->data + m->size, 0, size - m->size);
    }
    m->size = size;
}

static void model_check(void)
{
    for (uint32_t i = 0; i < g_nmodel; ++i) {
        model_file_t *m = &g_model[i];
        uint8_t *data;
        uint32_t size;
        if (!m->live) {
            if (m->path[0] == '\0') {
                continue;
            }
            extfs_handle_t h;
            uint64_t id;
            CHECK(!extfs_op_find_file(m->path, &h, &id, &size), "%s still exists", m->path);
            continue;
        }
        if (!vread(m->path, &data, &size)) {
            fail("read %s", m->path);
            continue;
        }
        CHECK(size == m->size, "%s: size %u, expected %u", m->path, size, m->size);
        if (size == m->size && memcmp(data, m->data, size) != 0) {
            uint32_t k = 0;
            while (data[k] == m->data[k]) {
                ++k;
            }
            fail("%s: content differs from byte %u", m->path, k);
        }
        free(data);
    }
}

static void model_write_through(const char *path, uint32_t off, uint32_t n, uint32_t seed)
{
    uint8_t *buf = malloc(n);
    fill_pattern(buf, n, seed);
    CHECK(vwrite(path, off, buf, n), "write %s @%u +%u", path, off, n);
    model_write(model_get(path), off, buf, n);
    free(buf);
}

static void make_name(char *out, size_t cap, const char *dir, uint32_t i)
{
    /* Names of 1..~200 bytes, deterministic per index. */
    uint32_t len = 1u + (i * 7919u) % 120u + (i % 5u == 0 ? 80u : 0u);
    char name[256];
    int n = snprintf(name, sizeof(name), "f%u_", i);
    for (uint32_t k = (uint32_t)n; k < len && k < 250u; ++k) {
        name[k] = (char)('a' + (i * 31u + k * 17u) % 26u);
        name[k + 1u] = '\0';
    }
    snprintf(out, cap, "%s/%s", dir, name);
}

static void list_count(const char *dir, uint32_t *count)
{
    *count = 0;
    int32_t d = extfs_op_opendir(dir);
    if (d < 0) {
        return;
    }
    vfs_dirent_t e;
    while (extfs_op_readdir(d, &e) > 0) {
        (*count)++;
    }
    extfs_op_closedir(d);
}

static void many_check(const char *dir, uint32_t n, uint32_t step_removed)
{
    uint32_t expect = 0;
    for (uint32_t i = 0; i < n; ++i) {
        char p[600];
        make_name(p, sizeof(p), dir, i);
        bool gone = step_removed != 0u && i % step_removed == 0u;
        extfs_handle_t h;
        uint64_t id;
        uint32_t size;
        bool found = extfs_op_find_file(p, &h, &id, &size);
        if (found) {
            extfs_op_release(&h);
        }
        CHECK(found != gone, "%s %s", p, gone ? "still there" : "missing");
        if (!gone) {
            ++expect;
        }
    }
    uint32_t listed;
    list_count(dir, &listed);
    CHECK(listed == expect, "%s lists %u entries, expected %u", dir, listed, expect);
}

static void workout_checks(const char *base, uint32_t nmany)
{
    char p[600];
    model_check();
    snprintf(p, sizeof(p), "%s/many", base);
    many_check(p, nmany, 3u);
    snprintf(p, sizeof(p), "%s/link_fast", base);
    char t[512];
    int32_t n = extfs_op_readlink(p, t, sizeof(t));
    CHECK(n == 9 && memcmp(t, "data/file", 9) == 0, "fast symlink");
    snprintf(p, sizeof(p), "%s/link_slow", base);
    n = extfs_op_readlink(p, t, sizeof(t));
    CHECK(n == 150 && t[0] == '/' && t[149] == 'z', "slow symlink (%d)", n);
    snprintf(p, sizeof(p), "%s/moved_dir/inner/x", base);
    CHECK(model_get(p)->size == 5u, "moved file");
    snprintf(p, sizeof(p), "%s/data/mode", base);
    CHECK(extfs_op_get_mode(p, NULL) == 0600, "mode %o", extfs_op_get_mode(p, NULL));
    /* 128-byte inodes keep 32-bit seconds and no nanoseconds: 2100 is
     * clamped to 2038-01-19, as Linux does. */
    bool small = getenv("EXTFS_SMALL_INODES") != NULL;
    vfs_times_t tm;
    CHECK(extfs_op_get_times(p, NULL, &tm) && tm.atime.sec == 1234567890 &&
              tm.mtime.nsec == (small ? 0u : 5000u) &&
              tm.mtime.sec == (small ? 2147483647LL : 4102444800LL),
          "times (m %lld.%u a %lld)", (long long)tm.mtime.sec, tm.mtime.nsec,
          (long long)tm.atime.sec);
}

static int cmd_workout(const char *vol, uint32_t nmany)
{
    char base[256];
    char p[600];
    char q[600];
    snprintf(base, sizeof(base), "/mnt/%s/work", vol);
    CHECK(extfs_op_mkdir(base), "mkdir %s", base);
    CHECK(!extfs_op_mkdir(base) && extfs_op_last_error() == EXTFS_EEXIST, "mkdir twice");

    snprintf(p, sizeof(p), "%s/data", base);
    CHECK(extfs_op_mkdir(p), "mkdir data");

    /* Files of awkward sizes, sparse writes, overwrites, truncates. */
    const uint32_t sizes[] = { 0, 1, 1023, 1024, 1025, 4095, 4096, 4097, 65536, 300001,
                               1u << 20 };
    for (uint32_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        snprintf(p, sizeof(p), "%s/data/s%u", base, sizes[i]);
        CHECK(extfs_op_creat(p), "creat %s", p);
        model_get(p);
        if (sizes[i] != 0u) {
            model_write_through(p, 0, sizes[i], i + 1u);
        }
    }
    snprintf(p, sizeof(p), "%s/data/sparse", base);
    CHECK(extfs_op_creat(p), "creat sparse");
    model_get(p);
    model_write_through(p, 5u << 20, 100, 77);
    model_write_through(p, 1000, 10, 78);
    model_write_through(p, (3u << 20) + 17u, 70000, 79);
    /* Past 64 MiB + 268 KiB: triple-indirect blocks on 1 KiB ext2/3. */
    model_write_through(p, 70u << 20, 5000, 84);
    CHECK(vtruncate(p, (70u << 20) + 100u), "truncate inside the triple-indirect range");
    model_truncate(model_get(p), (70u << 20) + 100u);
    snprintf(q, sizeof(q), "%s/data/tind", base);
    CHECK(extfs_op_creat(q), "creat tind");
    model_get(q);
    model_write_through(q, 0, 3000, 85);
    model_write_through(q, 69u << 20, 9000, 86);
    model_write_through(q, 80u << 20, 10, 87);
    CHECK(vtruncate(q, 1u << 20), "truncate the triple-indirect range away");
    model_truncate(model_get(q), 1u << 20);

    snprintf(p, sizeof(p), "%s/data/s%u", base, 1u << 20);
    model_write_through(p, 4000, 9000, 80);          /* overwrite inside */
    model_write_through(p, (1u << 20) + 5000u, 3000, 81);   /* past EOF: a gap */
    CHECK(vtruncate(p, 777777), "truncate down");
    model_truncate(model_get(p), 777777);
    CHECK(vtruncate(p, 900000), "truncate up");
    model_truncate(model_get(p), 900000);
    model_write_through(p, 899990, 20, 82);

    snprintf(p, sizeof(p), "%s/data/s65536", base);
    CHECK(vtruncate(p, 0), "truncate to 0");
    model_truncate(model_get(p), 0);
    model_write_through(p, 100, 50, 83);

    /* A file grown by many small appends: many extents / indirect blocks. */
    snprintf(p, sizeof(p), "%s/data/appended", base);
    CHECK(extfs_op_creat(p), "creat appended");
    model_get(p);
    for (uint32_t i = 0; i < 400u; ++i) {
        model_write_through(p, i * 3001u, 3001, 1000u + i);
    }
    /* Fragmented on purpose: interleaved growth of two files. */
    for (uint32_t i = 0; i < 300u; ++i) {
        snprintf(q, sizeof(q), "%s/data/frag%u", base, i % 2u);
        if (i < 2u) {
            CHECK(extfs_op_creat(q), "creat frag");
            model_get(q);
        }
        model_write_through(q, (i / 2u) * 4096u, 4096, 2000u + i);
    }

    /* creat over an existing file empties it; exclusive create refuses. */
    snprintf(p, sizeof(p), "%s/data/s4097", base);
    CHECK(extfs_op_creat(p), "creat existing");
    model_truncate(model_get(p), 0);
    CHECK(extfs_op_creat_excl(p, (const uint8_t *)"x", 1) == EXTFS_EEXIST, "creat_excl");
    snprintf(p, sizeof(p), "%s/data/excl", base);
    CHECK(extfs_op_creat_excl(p, (const uint8_t *)"exclusive", 9) == 0, "creat_excl new");
    model_write(model_get(p), 0, (const uint8_t *)"exclusive", 9);

    /* A big directory: hashed index splits (and on 1 KiB blocks a second
     * index level), then every third name removed. */
    snprintf(q, sizeof(q), "%s/many", base);
    CHECK(extfs_op_mkdir(q), "mkdir many");
    for (uint32_t i = 0; i < nmany; ++i) {
        make_name(p, sizeof(p), q, i);
        if (!extfs_op_creat(p)) {
            fail("creat %s", p);
            break;
        }
    }
    many_check(q, nmany, 0);
    for (uint32_t i = 0; i < nmany; i += 3u) {
        make_name(p, sizeof(p), q, i);
        CHECK(extfs_op_unlink(p), "unlink %s", p);
    }
    many_check(q, nmany, 3u);

    /* Symlinks. */
    snprintf(p, sizeof(p), "%s/link_fast", base);
    CHECK(extfs_op_symlink("data/file", p), "fast symlink");
    char target[151];
    memset(target, 'z', 150);
    target[0] = '/';
    target[150] = '\0';
    snprintf(p, sizeof(p), "%s/link_slow", base);
    CHECK(extfs_op_symlink(target, p), "slow symlink");
    CHECK(!extfs_op_symlink("x", p), "symlink over an existing name");

    /* Directories: nesting, rename across parents, replace, rmdir. */
    snprintf(p, sizeof(p), "%s/d1", base);
    CHECK(extfs_op_mkdir(p), "mkdir d1");
    snprintf(p, sizeof(p), "%s/d1/inner", base);
    CHECK(extfs_op_mkdir(p), "mkdir inner");
    snprintf(p, sizeof(p), "%s/d1/inner/x", base);
    CHECK(extfs_op_creat(p), "creat x");
    model_get(p);
    model_write_through(p, 0, 5, 90);
    snprintf(p, sizeof(p), "%s/d2", base);
    CHECK(extfs_op_mkdir(p), "mkdir d2");
    snprintf(p, sizeof(p), "%s/d1", base);
    snprintf(q, sizeof(q), "%s/d1/inner/deeper", base);
    CHECK(extfs_op_rename(p, q) == EXTFS_EINVAL, "rename into itself");
    snprintf(q, sizeof(q), "%s/d2/moved_dir", base);
    CHECK(extfs_op_rename(p, q) == 0, "rename dir across parents");
    snprintf(p, sizeof(p), "%s/d2/moved_dir", base);
    snprintf(q, sizeof(q), "%s/moved_dir", base);
    CHECK(extfs_op_rename(p, q) == 0, "rename dir back up");
    for (uint32_t i = 0; i < g_nmodel; ++i) {
        const char *old = "/d1/inner/x";
        char *at = strstr(g_model[i].path, old);
        if (at != NULL) {
            snprintf(at, sizeof(g_model[i].path) - (size_t)(at - g_model[i].path),
                     "/moved_dir/inner/x");
        }
    }
    snprintf(p, sizeof(p), "%s/d2", base);
    CHECK(extfs_op_mkdir(p) == false, "d2 exists");
    snprintf(q, sizeof(q), "%s/empty", base);
    CHECK(extfs_op_mkdir(q), "mkdir empty");
    CHECK(extfs_op_rename(p, q) == 0, "rename dir over an empty dir");
    snprintf(p, sizeof(p), "%s/moved_dir", base);
    CHECK(!extfs_op_unlink(p) && extfs_op_last_error() == EXTFS_ENOTEMPTY, "rmdir non-empty");
    snprintf(p, sizeof(p), "%s/empty", base);
    CHECK(extfs_op_unlink(p), "rmdir");
    CHECK(!vis_dir(p), "rmdir'ed dir still there");

    /* Files: rename within and across directories, over another file. */
    snprintf(p, sizeof(p), "%s/data/s1", base);
    snprintf(q, sizeof(q), "%s/data/s1_renamed", base);
    CHECK(extfs_op_rename(p, q) == 0, "rename file");
    model_file_t *m = model_get(p);
    snprintf(m->path, sizeof(m->path), "%s", q);
    snprintf(p, sizeof(p), "%s/data/s1023", base);
    snprintf(q, sizeof(q), "%s/data/s1_renamed", base);
    CHECK(extfs_op_rename(p, q) == 0, "rename over a file");
    m = model_get(q);
    m->live = false;
    m->path[0] = '\0';   /* replaced: its name now belongs to s1023 */
    m = model_get(p);
    snprintf(m->path, sizeof(m->path), "%s", q);
    snprintf(p, sizeof(p), "%s/data/s4095", base);
    snprintf(q, sizeof(q), "%s/moved_dir/s4095", base);
    CHECK(extfs_op_rename(p, q) == 0, "rename across dirs");
    m = model_get(p);
    snprintf(m->path, sizeof(m->path), "%s", q);
    snprintf(p, sizeof(p), "%s/data/nonexistent", base);
    CHECK(extfs_op_rename(p, q) == EXTFS_ENOENT, "rename a missing file");
    snprintf(p, sizeof(p), "%s/moved_dir", base);
    snprintf(q, sizeof(q), "%s/data/s1_renamed", base);
    CHECK(extfs_op_rename(p, q) == EXTFS_ENOTDIR, "rename dir over a file");

    /* Unlink while open: readable until the last close, then gone. */
    snprintf(p, sizeof(p), "%s/data/s4096", base);
    extfs_handle_t h;
    uint64_t id;
    uint32_t size;
    CHECK(extfs_op_find_file(p, &h, &id, &size) && extfs_op_open(&h, 0), "open s4096");
    CHECK(extfs_op_unlink(p), "unlink open file");
    uint8_t buf[4096];
    CHECK(extfs_op_read_at(&h, 0, buf, 4096), "read unlinked open file");
    uint8_t ref[4096];
    fill_pattern(ref, 4096, 7);   /* s4096 is sizes[6]: seed 7 */
    CHECK(memcmp(buf, ref, 4096) == 0, "unlinked open file content");
    CHECK(extfs_op_write_at(&h, 10, (const uint8_t *)"still", 5), "write unlinked file");
    extfs_op_release(&h);
    model_get(p)->live = false;

    /* Permissions and times. */
    snprintf(p, sizeof(p), "%s/data/mode", base);
    CHECK(extfs_op_creat(p), "creat mode");
    model_get(p);
    CHECK(extfs_op_set_mode(p, NULL, 0600), "chmod");
    /* mtime in 2100, past 2038: the extra epoch bits. rdump_compare in
     * run.sh has debugfs decode them too. */
    vfs_timespec_t at = { 1234567890, 0 };
    vfs_timespec_t mt = { 4102444800LL, 5000 };
    CHECK(extfs_op_set_times(p, NULL, &at, &mt), "utimens");

    /* Unlink of a missing name, of a directory's file. */
    snprintf(p, sizeof(p), "%s/data/nope", base);
    CHECK(!extfs_op_unlink(p) && extfs_op_last_error() == EXTFS_ENOENT, "unlink missing");

    workout_checks(base, nmany);
    extfs_op_sync();
    extfs_op_shutdown();
    CHECK(g_allocs == 0, "%ld allocations leaked", g_allocs);

    /* Everything again from the disk. */
    workout_checks(base, nmany);
    extfs_op_shutdown();
    CHECK(g_allocs == 0, "%ld allocations leaked after remount", g_allocs);
    return g_failures != 0;
}

/* ---- the rest ---- */

static int cmd_list(void)
{
    int32_t d = extfs_op_opendir("/mnt");
    if (d < 0) {
        return 1;
    }
    vfs_dirent_t e;
    while (extfs_op_readdir(d, &e) > 0) {
        char probe[300];
        snprintf(probe, sizeof(probe), "/mnt/%s/.extfs-rw-probe", e.name);
        bool rw = extfs_op_creat(probe);
        if (rw) {
            (void)extfs_op_unlink(probe);
        }
        printf("%s %s\n", e.name, rw ? "rw" : "ro");
    }
    extfs_op_closedir(d);
    return 0;
}

static int cmd_cat(const char *path)
{
    uint8_t *data;
    uint32_t size;
    if (!vread(path, &data, &size)) {
        fprintf(stderr, "cannot read %s (%d)\n", path, extfs_op_last_error());
        return 1;
    }
    fwrite(data, 1, size, stdout);
    free(data);
    return 0;
}

static int cmd_orphan(const char *vol)
{
    char p[300];
    snprintf(p, sizeof(p), "/mnt/%s/orphan", vol);
    CHECK(extfs_op_creat(p), "creat orphan");
    model_write_through(p, 0, 200000, 5);
    extfs_handle_t h;
    uint64_t id;
    uint32_t size;
    CHECK(extfs_op_find_file(p, &h, &id, &size) && extfs_op_open(&h, 0), "open orphan");
    CHECK(extfs_op_unlink(p), "unlink orphan");
    /* No release: the machine "goes down" with the file open. */
    extfs_op_sync();
    return g_failures != 0;
}

static int cmd_readonly(const char *vol)
{
    char p[300];
    snprintf(p, sizeof(p), "/mnt/%s/newfile", vol);
    CHECK(!extfs_op_creat(p) && extfs_op_last_error() == EXTFS_EROFS, "creat on read-only");
    snprintf(p, sizeof(p), "/mnt/%s/newdir", vol);
    CHECK(!extfs_op_mkdir(p), "mkdir on read-only");
    return g_failures != 0;
}

static int cmd_fill(const char *vol)
{
    char p[300];
    snprintf(p, sizeof(p), "/mnt/%s/fill", vol);
    CHECK(extfs_op_mkdir(p), "mkdir fill");
    uint8_t *chunk = malloc(1u << 20);
    fill_pattern(chunk, 1u << 20, 1);
    uint32_t files = 0;
    bool full = false;
    for (uint32_t i = 0; i < 100000u && !full; ++i) {
        snprintf(p, sizeof(p), "/mnt/%s/fill/f%u", vol, i);
        if (!extfs_op_creat(p)) {
            full = true;
            break;
        }
        ++files;
        uint32_t n = (rnd() % (1u << 20)) + 1u;
        if (!vwrite(p, 0, chunk, n)) {
            full = true;
        }
    }
    CHECK(full && extfs_op_last_error() == EXTFS_ENOSPC, "volume never filled (%d)",
          extfs_op_last_error());
    printf("filled with %u files\n", files);
    for (uint32_t i = 0; i < files; i += 2u) {
        snprintf(p, sizeof(p), "/mnt/%s/fill/f%u", vol, i);
        CHECK(extfs_op_unlink(p), "unlink %s", p);
    }
    free(chunk);
    extfs_op_sync();
    extfs_op_shutdown();
    return g_failures != 0;
}

static void open_disk(const char *spec)
{
    char path[1024];
    snprintf(path, sizeof(path), "%s", spec);
    host_disk_t *d = &g_disk[g_ndisk];
    d->sector = 512;
    d->writable = true;
    char *colon = strchr(path, ':');
    if (colon != NULL) {
        *colon = '\0';
        d->writable = strcmp(colon + 1, "ro") != 0;
    }
    char *at = strchr(path, '@');
    if (at != NULL) {
        *at = '\0';
        d->sector = (uint32_t)atoi(at + 1);
    }
    d->fd = open(path, d->writable ? O_RDWR : O_RDONLY);
    if (d->fd < 0) {
        perror(path);
        exit(2);
    }
    struct stat st;
    fstat(d->fd, &st);
    d->sectors = (uint64_t)st.st_size / 512u;
    g_ndisk++;
}

int main(int argc, char **argv)
{
    g_verbose = getenv("EXTFS_VERBOSE") != NULL;
    int sep = 1;
    while (sep < argc && strcmp(argv[sep], "--") != 0) {
        ++sep;
    }
    if (sep >= argc - 0 || sep < 2) {
        fprintf(stderr, "usage: extfs_test COMMAND ARGS... -- DISK...\n");
        return 2;
    }
    for (int i = sep + 1; i < argc && g_ndisk < 8u; ++i) {
        open_disk(argv[i]);
    }
    const char *cmd = argv[1];
    int rc;
    if (strcmp(cmd, "list") == 0) {
        rc = cmd_list();
    } else if (strcmp(cmd, "tree") == 0 && sep >= 4) {
        char v[300];
        snprintf(v, sizeof(v), "/mnt/%s", argv[3]);
        tree_compare(argv[2], v);
        rc = g_failures != 0;
    } else if (strcmp(cmd, "cat") == 0 && sep >= 3) {
        rc = cmd_cat(argv[2]);
    } else if (strcmp(cmd, "rm") == 0 && sep >= 3) {
        rc = extfs_op_unlink(argv[2]) ? 0 : 1;
        if (rc != 0) {
            fprintf(stderr, "cannot remove %s (%d)\n", argv[2], extfs_op_last_error());
        }
    } else if (strcmp(cmd, "workout") == 0 && sep >= 4) {
        rc = cmd_workout(argv[2], (uint32_t)atoi(argv[3]));
    } else if (strcmp(cmd, "orphan") == 0 && sep >= 3) {
        rc = cmd_orphan(argv[2]);
    } else if (strcmp(cmd, "readonly") == 0 && sep >= 3) {
        rc = cmd_readonly(argv[2]);
    } else if (strcmp(cmd, "fill") == 0 && sep >= 3) {
        rc = cmd_fill(argv[2]);
    } else {
        fprintf(stderr, "unknown command %s\n", cmd);
        return 2;
    }
    if (strcmp(cmd, "orphan") != 0) {
        extfs_op_sync();
    }
    extfs_op_shutdown();
    if (strcmp(cmd, "orphan") != 0) {
        CHECK(g_allocs == 0, "%ld allocations leaked", g_allocs);
    }
    if (g_failures != 0) {
        fprintf(stderr, "%s: %d failure(s)\n", cmd, g_failures);
    }
    return rc != 0 || g_failures != 0;
}
