/* tmpfs_test.c -- the tmpfs driver's file contents against a reference.
 *
 * Large files are stored in 64 KiB chunks (TmpFS.c): every read, write,
 * hole, truncate, trim on close and MAP_SHARED move into a shared-memory
 * object and back has to cross chunk boundaries correctly. Random operations
 * on a few files are mirrored in plain buffers and compared after each one,
 * and the page allocator is checked for leaks at the end. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Core/memory/SharedMemory.h"
#include "Core/vfs/TmpFS.h"
#include "MemoryManagement/Memory_Main.h"

/* ---- stand-ins ---------------------------------------------------- */

static long g_pages_live;
static int g_fail_after = -1; /* page-run allocations left before failing */

void *alloc_contiguous_pages(uint32_t page_count, uint32_t align_pages)
{
    (void)align_pages;
    if (g_fail_after == 0) {
        return NULL;
    }
    if (g_fail_after > 0) {
        --g_fail_after;
    }
    void *p = malloc((size_t)page_count * 4096u);
    if (p != NULL) {
        g_pages_live += page_count;
        memset(p, 0xA5, (size_t)page_count * 4096u); /* garbage, as fresh RAM */
    }
    return p;
}

void free_contiguous_pages(void *addr, uint32_t page_count)
{
    free(addr);
    g_pages_live -= page_count;
}

uint64_t get_total_memory_pages(void) { return 1u << 20; }
uint64_t memory_free_pages(void) { return 1u << 19; }

#define SHM_MAX 16
static uint8_t *g_shm[SHM_MAX];
static uint32_t g_shm_size[SHM_MAX];

int32_t shared_memory_create(uint32_t size)
{
    for (int32_t i = 1; i < SHM_MAX; ++i) {
        if (g_shm[i] == NULL) {
            g_shm[i] = calloc(1, size);
            g_shm_size[i] = size;
            return i;
        }
    }
    return -1;
}
int32_t shared_memory_release(int32_t h) { free(g_shm[h]); g_shm[h] = NULL; return 0; }
int32_t shared_memory_set_public(int32_t h) { (void)h; return 0; }
int32_t shared_memory_copy_in(int32_t h, uint32_t off, const uint8_t *d, uint32_t n)
{
    if (off + n > g_shm_size[h]) return -1;
    memcpy(g_shm[h] + off, d, n);
    return 0;
}
int32_t shared_memory_copy_out(int32_t h, uint32_t off, uint8_t *o, uint32_t n)
{
    if (off + n > g_shm_size[h]) return -1;
    memcpy(o, g_shm[h] + off, n);
    return 0;
}

void vfs_time_now(vfs_timespec_t *out)
{
    static int64_t t;
    out->sec = ++t;
    out->nsec = 0;
}

void vfs_boot_times(vfs_times_t *out)
{
    memset(out, 0, sizeof(*out));
}

/* ---- the test ------------------------------------------------------ */

#define FILES 3
#define MAXSZ (3u * 1024u * 1024u)

static uint8_t *g_ref[FILES];
static uint32_t g_ref_size[FILES];
static int g_failures;

static uint32_t rnd(void)
{
    static uint64_t s = 0x9E3779B97F4A7C15ull;
    s ^= s << 13; s ^= s >> 7; s ^= s << 17;
    return (uint32_t)s;
}

static void check(const vfs_driver_t *drv, vfs_file_t *f, int i, const char *what)
{
    uint32_t size = drv->get_file_size(f);
    if (size != g_ref_size[i]) {
        printf("FAIL file %d after %s: size %u, want %u\n", i, what, size, g_ref_size[i]);
        ++g_failures;
        return;
    }
    uint8_t *buf = malloc(size + 1u);
    if (size != 0u && !drv->read_at(f, 0, buf, size)) {
        printf("FAIL file %d after %s: read failed\n", i, what);
        ++g_failures;
    } else if (memcmp(buf, g_ref[i], size) != 0) {
        uint32_t k = 0;
        while (buf[k] == g_ref[i][k]) ++k;
        printf("FAIL file %d after %s: differs at %u (size %u)\n", i, what, k, size);
        ++g_failures;
    }
    free(buf);
}

/* ---- rename(2) ------------------------------------------------------ */

#define EXPECT(cond, ...) do { if (!(cond)) { printf("FAIL " __VA_ARGS__); printf("\n"); ++g_failures; } } while (0)

static bool make_file(const vfs_driver_t *drv, const char *p, const char *text)
{
    vfs_file_t file;
    if (!drv->creat(p) || !drv->find_file(p, &file)) return false;
    uint32_t n = (uint32_t)strlen(text);
    return n == 0u || drv->write_at(&file, 0, (const uint8_t *)text, n);
}

static bool has_text(const vfs_driver_t *drv, const char *p, const char *text)
{
    vfs_file_t file;
    char buf[64];
    uint32_t n = (uint32_t)strlen(text);
    if (!drv->find_file(p, &file) || drv->get_file_size(&file) != n) return false;
    if (n != 0u && !drv->read_at(&file, 0, (uint8_t *)buf, n)) return false;
    return memcmp(buf, text, n) == 0;
}

/* get_mode() has only the permission bits: a directory is a node that has
 * a mode but cannot be opened as a file. */
static bool is_dir(const vfs_driver_t *drv, const char *p)
{
    vfs_file_t file;
    return drv->get_mode(p, NULL) >= 0 && !drv->find_file(p, &file);
}

static void test_rename(const vfs_driver_t *drv)
{
    /* An installer's staging tree, renamed into place with a file in it
     * still open (Discord's updater: .app-<v>.installing -> app-<v>). */
    EXPECT(drv->mkdir("/tmp/stage"), "mkdir stage");
    EXPECT(drv->mkdir("/tmp/stage/sub"), "mkdir stage/sub");
    EXPECT(make_file(drv, "/tmp/stage/a", "alpha"), "create stage/a");
    EXPECT(make_file(drv, "/tmp/stage/sub/b", "bravo"), "create stage/sub/b");
    vfs_file_t open_b;
    EXPECT(drv->find_file("/tmp/stage/sub/b", &open_b) &&
           drv->open_file(&open_b, 0), "open stage/sub/b");
    int32_t rc = drv->rename("/tmp/stage", "/tmp/app");
    EXPECT(rc == 0, "rename dir: %d", rc);
    EXPECT(has_text(drv, "/tmp/app/a", "alpha"), "app/a after rename");
    EXPECT(has_text(drv, "/tmp/app/sub/b", "bravo"), "app/sub/b after rename");
    EXPECT(is_dir(drv, "/tmp/app") && is_dir(drv, "/tmp/app/sub"), "renamed dirs are dirs");
    vfs_file_t gone;
    EXPECT(!drv->find_file("/tmp/stage/a", &gone), "stage/a still there");
    EXPECT(!is_dir(drv, "/tmp/stage"), "stage still a dir");
    char buf[8];
    EXPECT(drv->read_at(&open_b, 0, (uint8_t *)buf, 5) && memcmp(buf, "bravo", 5) == 0,
           "open handle lost its file");
    (void)drv->close_file(&open_b);

    /* Errors, as rename(2) reports them. */
    EXPECT(drv->rename("/tmp/app", "/tmp/app/sub/x") == -22, "into itself");
    EXPECT(drv->rename("/tmp/nothing", "/tmp/x") == -2, "missing source");
    EXPECT(drv->rename("/home/x", "/tmp/x") == VFS_RENAME_NOT_MINE, "not tmpfs");
    EXPECT(drv->rename("/tmp/app/a", "/tmp/app/sub") == -21, "file onto dir");
    EXPECT(drv->rename("/tmp/app/sub", "/tmp/app/a") == -20, "dir onto file");
    EXPECT(drv->mkdir("/tmp/full"), "mkdir full");
    EXPECT(make_file(drv, "/tmp/full/x", ""), "create full/x");
    EXPECT(drv->rename("/tmp/app", "/tmp/full") == -39, "onto non-empty dir");
    EXPECT(drv->mkdir("/tmp/empty"), "mkdir empty");
    EXPECT(drv->rename("/tmp/app", "/tmp/empty") == 0, "onto empty dir");
    EXPECT(has_text(drv, "/tmp/empty/sub/b", "bravo"), "empty/sub/b");

    /* A file replaces a file. */
    EXPECT(make_file(drv, "/tmp/new", "new"), "create new");
    EXPECT(make_file(drv, "/tmp/old", "old!"), "create old");
    EXPECT(drv->rename("/tmp/new", "/tmp/old") == 0, "file onto file");
    EXPECT(has_text(drv, "/tmp/old", "new"), "replaced contents");
    EXPECT(!drv->find_file("/tmp/new", &gone), "source name left behind");

    /* A directory that exists only through its contents (never mkdir'ed). */
    EXPECT(make_file(drv, "/tmp/implicit/deep/f", "f"), "create implicit/deep/f");
    EXPECT(drv->rename("/tmp/implicit", "/tmp/explicit") == 0, "implicit dir");
    EXPECT(has_text(drv, "/tmp/explicit/deep/f", "f"), "explicit/deep/f");

    const char *const leftovers[] = {
        "/tmp/empty/a", "/tmp/empty/sub/b", "/tmp/empty/sub", "/tmp/empty",
        "/tmp/full/x", "/tmp/full", "/tmp/old", "/tmp/explicit/deep/f",
    };
    for (size_t i = 0; i < sizeof(leftovers) / sizeof(leftovers[0]); ++i) {
        (void)drv->unlink(leftovers[i]);
    }
}

/* ---- opens, lookups and the size ------------------------------------ */

/* Chromium's shared memory on Linux: open a /dev/shm file read-write and
 * read-only, ftruncate the read-write one, unlink the name, write through
 * the read-write one and close it, then hand the read-only one to a child.
 * vfs_unlink() looks its victim up first and closes that lookup again, and
 * the close used to take a real open off the count: the file was freed under
 * the read-only descriptor. That descriptor also kept the size it saw at
 * open(), 0. Every Electron child mapped zeros for its pseudonymization salt
 * and died on a CHECK. */
static void test_open_count(const vfs_driver_t *drv)
{
    const char *p = "/tmp/shm-region";
    vfs_file_t rw, ro, lookup;
    memset(&rw, 0, sizeof(rw));
    memset(&ro, 0, sizeof(ro));
    memset(&lookup, 0, sizeof(lookup));
    EXPECT(drv->creat(p) && drv->find_file(p, &rw), "create region");
    rw.fs_driver = drv;
    EXPECT(drv->open_file(&rw, 2), "open read-write");
    EXPECT(drv->find_file(p, &ro), "find region again");
    ro.fs_driver = drv;
    EXPECT(drv->open_file(&ro, 0), "open read-only");
    EXPECT(drv->truncate(&rw, 4), "ftruncate");
    uint32_t n = 0;
    EXPECT(tmpfs_file_size_now(&ro, &n) && n == 4u, "read-only open sees size %u, want 4", n);
    EXPECT(drv->get_file_size(&ro) == 4u, "get_file_size of the read-only open");

    EXPECT(drv->find_file(p, &lookup), "lookup");
    lookup.fs_driver = drv;
    (void)drv->close_file(&lookup);          /* what vfs_unlink() does first */
    EXPECT(drv->unlink(p), "unlink");
    EXPECT(drv->write_at(&rw, 0, (const uint8_t *)"salt", 4), "write");
    (void)drv->close_file(&rw);

    char buf[4] = {0};
    EXPECT(tmpfs_file_size_now(&ro, &n) && n == 4u, "unlinked file gone under the read-only open");
    EXPECT(drv->read_at(&ro, 0, (uint8_t *)buf, 4) && memcmp(buf, "salt", 4) == 0,
           "read-only open lost the contents");
    EXPECT(tmpfs_share_mapping(&ro, 4) > 0, "MAP_SHARED of the read-only open");
    (void)drv->close_file(&ro);
    (void)drv->close_file(&ro);              /* a second close is a no-op */

    vfs_file_t again;
    EXPECT(!drv->find_file(p, &again), "unlinked name still found");
}

int main(void)
{
    tmpfs_init();
    const vfs_driver_t *drv = tmpfs_vfs_get_driver();
    vfs_file_t f[FILES];
    char path[FILES][32];
    for (int i = 0; i < FILES; ++i) {
        snprintf(path[i], sizeof(path[i]), "/tmp/t%d", i);
        g_ref[i] = calloc(1, MAXSZ);
        if (!drv->creat(path[i]) || !drv->find_file(path[i], &f[i])) {
            printf("FAIL create %s\n", path[i]);
            return 1;
        }
        f[i].fs_driver = drv;
        (void)drv->open_file(&f[i], 0);
    }
    uint8_t *data = malloc(MAXSZ);
    for (int step = 0; step < 6000 && g_failures == 0; ++step) {
        const int i = (int)(rnd() % FILES);
        const uint32_t op = rnd() % 100u;
        char what[64];
        if (op < 55) {
            /* write somewhere, often across a 64 KiB boundary, sometimes
             * past the end (a hole) */
            uint32_t off = rnd() % (g_ref_size[i] + 200000u);
            if (rnd() % 3u == 0u) off = (off & ~0xFFFFu) + 0x10000u - (rnd() % 64u);
            uint32_t n = rnd() % 3u == 0u ? rnd() % 300000u : rnd() % 5000u;
            if (off >= MAXSZ) off = MAXSZ - 1u;
            if (off + n > MAXSZ) n = MAXSZ - off;
            for (uint32_t k = 0; k < n; ++k) data[k] = (uint8_t)rnd();
            if (!drv->write_at(&f[i], off, data, n)) {
                printf("FAIL write file %d off %u n %u\n", i, off, n);
                ++g_failures;
                break;
            }
            memcpy(g_ref[i] + off, data, n);
            if (off + n > g_ref_size[i]) g_ref_size[i] = off + n;
            snprintf(what, sizeof(what), "write %u+%u", off, n);
        } else if (op < 70) {
            uint32_t sz = rnd() % 2u ? rnd() % (g_ref_size[i] + 1u) : rnd() % MAXSZ;
            if (!drv->truncate(&f[i], sz)) {
                printf("FAIL truncate file %d to %u\n", i, sz);
                ++g_failures;
                break;
            }
            if (sz > g_ref_size[i]) memset(g_ref[i] + g_ref_size[i], 0, sz - g_ref_size[i]);
            else memset(g_ref[i] + sz, 0, MAXSZ - sz);
            g_ref_size[i] = sz;
            snprintf(what, sizeof(what), "truncate %u", sz);
        } else if (op < 85) {
            /* last close (trims the growth slack), then open again */
            (void)drv->close_file(&f[i]);
            (void)drv->find_file(path[i], &f[i]);
            f[i].fs_driver = drv;
            (void)drv->open_file(&f[i], 0);
            snprintf(what, sizeof(what), "close/open");
        } else if (op < 92 && g_ref_size[i] <= 1u << 20) {
            /* MAP_SHARED: the bytes move into a shared-memory object; a
             * later write past it moves them back into chunks */
            if (tmpfs_share_mapping(&f[i], g_ref_size[i] + 4096u) <= 0) {
                printf("FAIL share file %d (size %u)\n", i, g_ref_size[i]);
                ++g_failures;
                break;
            }
            snprintf(what, sizeof(what), "share");
        } else {
            uint32_t off = g_ref_size[i] ? rnd() % g_ref_size[i] : 0u;
            uint32_t n = g_ref_size[i] - off;
            if (n > 200000u) n = rnd() % 200000u;
            uint8_t *buf = malloc(n + 1u);
            if (n != 0u && (!drv->read_at(&f[i], off, buf, n) ||
                            memcmp(buf, g_ref[i] + off, n) != 0)) {
                printf("FAIL partial read file %d %u+%u\n", i, off, n);
                ++g_failures;
            }
            free(buf);
            continue;
        }
        f[i].size = drv->get_file_size(&f[i]);
        check(drv, &f[i], i, what);
    }

    /* A failed allocation part-way through a big write leaves the file as it
     * was (the write reports failure) and the next write still works. */
    if (g_failures == 0) {
        g_fail_after = 3;
        bool ok = drv->write_at(&f[0], 0, data, 2u * 1024u * 1024u + 12345u);
        g_fail_after = -1;
        if (ok && g_ref_size[0] < 2u * 1024u * 1024u) {
            printf("FAIL write with failing allocator reported success\n");
            ++g_failures;
        }
        if (!ok) {
            f[0].size = drv->get_file_size(&f[0]);
            check(drv, &f[0], 0, "failed write");
        } else {
            memcpy(g_ref[0], data, 2u * 1024u * 1024u + 12345u);
            if (g_ref_size[0] < 2u * 1024u * 1024u + 12345u) g_ref_size[0] = 2u * 1024u * 1024u + 12345u;
        }
    }

    for (int i = 0; i < FILES; ++i) {
        (void)drv->close_file(&f[i]);
        (void)drv->unlink(path[i]);
    }

    test_rename(drv);
    test_open_count(drv);

    if (g_pages_live != 0) {
        printf("FAIL %ld pages still allocated after unlinking every file\n", g_pages_live);
        ++g_failures;
    }
    printf(g_failures == 0 ? "tmpfs: all checks passed\n" : "tmpfs: %d failure(s)\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
