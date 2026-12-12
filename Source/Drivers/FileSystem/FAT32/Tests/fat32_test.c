/*
 * fat32_test.c -- host harness for the FAT32 driver, run by run.sh.
 *
 * The real FAT32_Main.c, compiled against the stand-ins in stub/, drives a
 * GPT + FAT32 disk image that Tools/fat_image.py built with mtools from a
 * fixture tree -- the same way the boot images are made -- so what is
 * checked here is the driver against the on-disk format it meets at boot:
 *
 *   - names come back with the case they were stored with (bare 8.3 entries
 *     carry it in the NT flags, the rest in long-name slots), and lookups
 *     still match in any case;
 *   - reads return the fixture's bytes at any offset, in any order, and a
 *     front-to-back read of a contiguous file costs O(1) FAT lookups per
 *     read instead of a walk from the first cluster;
 *   - names the driver creates keep their case the same way;
 *   - a fragmented file and a file truncated and regrown under an open
 *     handle still read back right (the chain-position cache is dropped
 *     when the chain changes);
 *   - a file keeps its id (st_ino) while open across a rename, and the
 *     file that takes the directory slot of one renamed or deleted while
 *     open gets an id of its own;
 *   - a file grows by runs of clusters, at a handful of disk writes per
 *     append instead of several per cluster, and what a write does not
 *     cover still reads as zeros even on clusters a deleted file left
 *     its data in;
 *   - what an append, a write anywhere and a delete cost does not grow with
 *     the file, whether it is one run or split;
 *   - the free space the driver reports is what the FAT holds, down to a
 *     full volume.
 *
 *   usage: fat32_test IMAGE FIXTURE_ROOT PARTITION_LBA
 */
#include "Drivers/FileSystem/FAT32/FAT32_Main.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

fat32_cache_t g_cluster_cache;

static FILE    *g_disk;
static uint64_t g_part_lba;
static uint64_t g_fat_first, g_fat_end;  /* absolute LBAs of the FAT copies */
static uint64_t g_fat_reads;             /* disk_read() calls inside the FATs */
static uint64_t g_disk_writes;           /* disk_write() calls */

bool disk_read(uint64_t lba, uint8_t *buffer, uint32_t sectors)
{
    if (lba >= g_fat_first && lba < g_fat_end) {
        ++g_fat_reads;
    }
    if (fseeko(g_disk, (off_t)(lba * 512u), SEEK_SET) != 0) return false;
    return fread(buffer, 512u, sectors, g_disk) == sectors;
}

bool disk_write(uint64_t lba, const uint8_t *buffer, uint32_t sectors)
{
    ++g_disk_writes;
    if (fseeko(g_disk, (off_t)(lba * 512u), SEEK_SET) != 0) return false;
    return fwrite(buffer, 512u, sectors, g_disk) == sectors;
}

uint64_t disk_get_partition_lba(void) { return g_part_lba; }

int64_t clock_realtime_ns(void) { return 1764900000LL * 1000000000LL; }

static int g_failures;
#define EXPECT(cond, ...)                                                   \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);            \
            fprintf(stderr, __VA_ARGS__);                                   \
            fputc('\n', stderr);                                            \
            ++g_failures;                                                   \
        }                                                                   \
    } while (0)

static uint8_t *slurp(const char *root, const char *rel, size_t *len_out)
{
    char path[1024];
    snprintf(path, sizeof(path), "%s/%s", root, rel);
    FILE *f = fopen(path, "rb");
    if (f == NULL) return NULL;
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc((size_t)len + 1u);
    if (buf != NULL && fread(buf, 1u, (size_t)len, f) != (size_t)len) {
        free(buf);
        buf = NULL;
    }
    fclose(f);
    *len_out = (size_t)len;
    return buf;
}

/* Every name readdir() gives for `dir`, one per slot. */
static int list_dir(const char *dir, char names[][FAT32_NAME_MAX], int max)
{
    int32_t h = fat32_opendir(dir);
    if (h < 0) return -1;
    int n = 0;
    FAT32_DIRENT de;
    while (n < max && fat32_readdir(h, &de) > 0) {
        snprintf(names[n++], FAT32_NAME_MAX, "%s", de.name);
    }
    fat32_closedir(h);
    return n;
}

static bool dir_has(const char *dir, const char *name)
{
    static char names[512][FAT32_NAME_MAX];
    int n = list_dir(dir, names, 512);
    for (int i = 0; i < n; ++i) {
        if (strcmp(names[i], name) == 0) return true;
    }
    return false;
}

static uint32_t rnd(void)
{
    static uint32_t s = 0x12345678u;
    s ^= s << 13;
    s ^= s >> 17;
    s ^= s << 5;
    return s;
}

static void test_names(void)
{
    /* Bare 8.3 entries with the NT lower-case flags (mtools' choice for
     * these) and long names, as the image root lays them out. */
    EXPECT(dir_has("/", "bin"), "root lists bin");
    EXPECT(dir_has("/", "etc"), "root lists etc");
    EXPECT(dir_has("/", "usr"), "root lists usr");
    EXPECT(dir_has("/", "Mixed"), "root lists Mixed");
    EXPECT(dir_has("/", "UPPER.TXT"), "root lists UPPER.TXT");
    EXPECT(dir_has("/", "big.bin"), "root lists big.bin");
    EXPECT(dir_has("/usr/lib", "libglx.so"), "usr/lib lists libglx.so");
    EXPECT(dir_has("/etc/fonts", "fonts.conf"), "etc/fonts lists fonts.conf");
    EXPECT(dir_has("/Mixed", "ReadMe.TXT"), "Mixed lists ReadMe.TXT");
    EXPECT(!dir_has("/", "BIN"), "root does not list BIN");

    static char names[512][FAT32_NAME_MAX];
    int n = list_dir("/many", names, 512);
    EXPECT(n == 300, "many/ has 300 entries (got %d)", n);

    FAT32_FILE f;
    EXPECT(fat32_find_file("/bin/sh", &f), "lookup bin/sh");
    EXPECT(fat32_find_file("/BIN/SH", &f), "lookup BIN/SH (any case)");
    EXPECT(fat32_find_file("/usr/lib/libglx.so", &f) && f.size == 300000u,
           "lookup usr/lib/libglx.so");
    EXPECT(fat32_find_file("/many/file-299.txt", &f), "lookup many/file-299.txt");
}

/* Read `rel` through the driver in pieces of `chunk` bytes (0: random
 * offsets and sizes) and compare with the fixture. */
static void check_read(const char *root, const char *rel, uint32_t chunk,
                       FAT32_FILE *handle)
{
    size_t len = 0;
    uint8_t *want = slurp(root, rel, &len);
    EXPECT(want != NULL, "fixture %s", rel);
    if (want == NULL) return;
    char path[512];
    snprintf(path, sizeof(path), "/%s", rel);
    FAT32_FILE local;
    FAT32_FILE *f = handle;
    if (f == NULL) {
        f = &local;
        EXPECT(fat32_find_file(path, f), "lookup %s", path);
    }
    EXPECT(f->size == len, "%s: size %u, want %zu", rel, f->size, len);
    uint8_t *got = malloc(len + 65536u);
    if (chunk != 0u) {
        for (uint32_t off = 0; off < len; off += chunk) {
            uint32_t n = (uint32_t)((len - off) < chunk ? (len - off) : chunk);
            EXPECT(fat32_read_at(f, off, got + off, n), "%s: read at %u", rel, off);
        }
        EXPECT(memcmp(got, want, len) == 0, "%s: sequential content (%u)", rel, chunk);
    } else {
        for (int i = 0; i < 2000; ++i) {
            uint32_t off = rnd() % (uint32_t)len;
            uint32_t n = rnd() % 70000u;
            if (n > len - off) n = (uint32_t)(len - off);
            memset(got, 0xA5, n);
            bool ok = fat32_read_at(f, off, got, n);
            EXPECT(ok && memcmp(got, want + off, n) == 0,
                   "%s: random read %u+%u", rel, off, n);
            if (!ok) break;
        }
    }
    free(got);
    free(want);
}

static void test_reads(const char *root)
{
    check_read(root, "bin/sh", 7u, NULL);
    check_read(root, "usr/lib/libglx.so", 4096u, NULL);
    check_read(root, "usr/lib/libglx.so", 1000u, NULL);
    check_read(root, "big.bin", 0u, NULL);

    /* Front to back in 4 KiB reads through one handle: the chain position
     * carries over, so this costs a bounded number of FAT sector reads
     * instead of one walk from the first cluster per read. */
    FAT32_FILE f;
    EXPECT(fat32_find_file("/big.bin", &f), "lookup big.bin");
    g_fat_reads = 0;
    check_read(root, "big.bin", 4096u, &f);
    EXPECT(g_fat_reads < 64u, "sequential read of 8 MiB took %llu FAT reads",
           (unsigned long long)g_fat_reads);
    EXPECT(f.run_clusters == (f.size + 4095u) / 4096u,
           "big.bin known as one run (%u clusters)", f.run_clusters);
    /* ...and once known, any offset costs none. */
    g_fat_reads = 0;
    check_read(root, "big.bin", 0u, &f);
    EXPECT(g_fat_reads == 0u, "random reads after the run is known took %llu",
           (unsigned long long)g_fat_reads);
}

static bool write_file(const char *path, const uint8_t *data, uint32_t len)
{
    FAT32_FILE f;
    return fat32_creat(path) && fat32_find_file(path, &f) &&
           fat32_write_at(&f, 0u, data, len);
}

static void test_created_names(void)
{
    static const uint8_t hello[] = "hello\n";
    EXPECT(write_file("/newfile.txt", hello, 6u), "create newfile.txt");
    EXPECT(write_file("/MixedCase.Txt", hello, 6u), "create MixedCase.Txt");
    EXPECT(write_file("/UPPER2.TXT", hello, 6u), "create UPPER2.TXT");
    EXPECT(write_file("/a+b.c", hello, 6u), "create a+b.c");
    EXPECT(write_file("/Kernel.log", hello, 6u), "create Kernel.log");
    EXPECT(fat32_mkdir("/newdir"), "mkdir newdir");
    EXPECT(fat32_mkdir("/NewDir2"), "mkdir NewDir2");
    EXPECT(dir_has("/", "newfile.txt"), "lists newfile.txt");
    EXPECT(dir_has("/", "MixedCase.Txt"), "lists MixedCase.Txt");
    EXPECT(dir_has("/", "UPPER2.TXT"), "lists UPPER2.TXT");
    EXPECT(dir_has("/", "a+b.c"), "lists a+b.c");
    EXPECT(dir_has("/", "Kernel.log"), "lists Kernel.log");
    EXPECT(dir_has("/", "newdir"), "lists newdir");
    EXPECT(dir_has("/", "NewDir2"), "lists NewDir2");
    EXPECT(write_file("/newdir/x.so", hello, 6u), "create newdir/x.so");
    EXPECT(dir_has("/newdir", "x.so"), "newdir lists x.so");
}

static void test_fragmented(void)
{
    /* Two files grown a cluster at a time in turn end up interleaved. */
    enum { CL = 4096, N = 24 };
    static uint8_t a[CL * N], b[CL * N];
    for (uint32_t i = 0; i < sizeof(a); ++i) {
        a[i] = (uint8_t)(rnd() >> 3);
        b[i] = (uint8_t)(rnd() >> 5);
    }
    FAT32_FILE fa, fb;
    EXPECT(fat32_creat("/fragA.bin") && fat32_find_file("/fragA.bin", &fa), "create fragA");
    EXPECT(fat32_creat("/fragB.bin") && fat32_find_file("/fragB.bin", &fb), "create fragB");
    for (uint32_t i = 0; i < N; ++i) {
        EXPECT(fat32_write_at(&fa, i * CL, a + i * CL, CL), "grow fragA");
        EXPECT(fat32_write_at(&fb, i * CL, b + i * CL, CL), "grow fragB");
    }

    FAT32_FILE r;
    EXPECT(fat32_find_file("/fragA.bin", &r), "lookup fragA");
    static uint8_t got[CL * N];
    for (int i = 0; i < 3000; ++i) {
        uint32_t off = rnd() % sizeof(a);
        uint32_t n = rnd() % (CL * 3);
        if (n > sizeof(a) - off) n = (uint32_t)(sizeof(a) - off);
        bool ok = fat32_read_at(&r, off, got, n);
        EXPECT(ok && memcmp(got, a + off, n) == 0, "fragA read %u+%u", off, n);
        if (!ok) break;
    }
    EXPECT(r.run_clusters < N, "fragA is not one run (%u)", r.run_clusters);

    /* Truncate and regrow through another handle while `r` still holds
     * positions learnt from the old chain. */
    FAT32_FILE w;
    EXPECT(fat32_find_file("/fragA.bin", &w), "lookup fragA (writer)");
    EXPECT(fat32_truncate(&w, CL + 100u), "truncate fragA");
    EXPECT(fat32_write_at(&fb, N * CL, b, CL), "grow fragB again");
    for (uint32_t i = 0; i < sizeof(a); ++i) a[i] = (uint8_t)(a[i] ^ 0x5Au);
    EXPECT(fat32_write_at(&w, 0u, a, sizeof(a)), "regrow fragA");
    r.size = w.size;          /* the bridge refreshes the size the same way */
    for (int i = 0; i < 2000; ++i) {
        uint32_t off = rnd() % sizeof(a);
        uint32_t n = rnd() % (CL * 3);
        if (n > sizeof(a) - off) n = (uint32_t)(sizeof(a) - off);
        bool ok = fat32_read_at(&r, off, got, n);
        EXPECT(ok && memcmp(got, a + off, n) == 0, "regrown fragA read %u+%u", off, n);
        if (!ok) break;
    }

    EXPECT(fat32_unlink("/fragB.bin"), "unlink fragB");
    EXPECT(!fat32_find_file("/fragB.bin", &fb), "fragB gone");
}

static bool read_whole(const char *path, uint8_t *buf, uint32_t cap, uint32_t *len)
{
    FAT32_FILE f;
    if (!fat32_find_file(path, &f) || f.size > cap) return false;
    *len = f.size;
    return fat32_read_at(&f, 0u, buf, f.size);
}

static void test_rename(void)
{
    static const uint8_t one[] = "one\n", two[] = "second file\n";
    uint8_t got[64];
    uint32_t n = 0;

    EXPECT(fat32_mkdir("/home") && fat32_mkdir("/home/user"), "mkdir /home/user");
    EXPECT(write_file("/home/user/a.txt", one, 4u), "create a.txt");

    /* An open handle follows its entry to the new name. */
    FAT32_FILE h;
    EXPECT(fat32_find_file("/home/user/a.txt", &h), "open a.txt");
    h.registered = 0u;
    fat32_handle_register(&h);
    EXPECT(fat32_rename("/home/user/a.txt", "/home/user/A long name.txt") == 0, "rename a.txt");
    EXPECT(!dir_has("/home/user", "a.txt"), "a.txt gone");
    EXPECT(dir_has("/home/user", "A long name.txt"), "lists the new name");
    EXPECT(fat32_write_at(&h, 4u, two, 12u), "write through the moved handle");
    fat32_handle_release(&h);
    EXPECT(read_whole("/home/user/A long name.txt", got, sizeof(got), &n) && n == 16u &&
           memcmp(got, "one\nsecond file\n", 16u) == 0, "moved handle's write landed (%u)", n);

    /* Replacing a file. */
    EXPECT(write_file("/home/user/b.txt", two, 12u), "create b.txt");
    EXPECT(fat32_rename("/home/user/A long name.txt", "/home/user/b.txt") == 0, "rename over b.txt");
    EXPECT(read_whole("/home/user/b.txt", got, sizeof(got), &n) && n == 16u, "b.txt replaced");
    EXPECT(!dir_has("/home/user", "A long name.txt"), "old name gone after replace");

    /* A change of case only. */
    EXPECT(fat32_rename("/home/user/b.txt", "/home/user/B.TXT") == 0, "case-only rename");
    EXPECT(dir_has("/home/user", "B.TXT") && !dir_has("/home/user", "b.txt"), "case changed");
    EXPECT(fat32_rename("/home/user/B.TXT", "/home/user/B.TXT") == 0, "rename to itself");

    /* Directories: across parents, with their contents. */
    EXPECT(fat32_mkdir("/home/user/d1") && fat32_mkdir("/home/user/d1/sub") &&
           fat32_mkdir("/home/user/d2"), "mkdir d1/sub d2");
    EXPECT(write_file("/home/user/d1/sub/in.txt", one, 4u), "create d1/sub/in.txt");
    EXPECT(fat32_rename("/home/user/d1/sub", "/home/user/d2/Moved Here") == 0, "move dir");
    EXPECT(read_whole("/home/user/d2/Moved Here/in.txt", got, sizeof(got), &n) && n == 4u,
           "file inside the moved dir");
    EXPECT(!dir_has("/home/user/d1", "sub"), "sub left d1");
    EXPECT(fat32_mkdir("/home/user/d2/Moved Here/deeper"), "mkdir inside the moved dir");
    EXPECT(fat32_rename("/home/user/d2", "/home/user/d2/Moved Here/deeper/x") == -22,
           "no move into itself");
    EXPECT(fat32_rename("/home/user/d2", "/home/user/d2") == 0, "dir onto itself");

    /* rename(2)'s refusals. */
    EXPECT(fat32_mkdir("/home/user/empty"), "mkdir empty");
    EXPECT(fat32_rename("/home/user/B.TXT", "/home/user/empty") == -21, "file onto dir");
    EXPECT(fat32_rename("/home/user/d1", "/home/user/B.TXT") == -20, "dir onto file");
    EXPECT(fat32_rename("/home/user/d1", "/home/user/d2") == -39, "dir onto populated dir");
    EXPECT(fat32_rename("/home/user/d1", "/home/user/empty") == 0, "dir onto empty dir");
    EXPECT(!dir_has("/home/user", "d1") && dir_has("/home/user", "empty"), "d1 became empty");
    EXPECT(fat32_rename("/home/user/nothing", "/home/user/x") == -2, "ENOENT");
    EXPECT(fat32_rename("/home/user/B.TXT", "/home/user/nodir/x") == -2, "missing parent");

    /* rmdir: only an empty directory goes. */
    EXPECT(!fat32_unlink("/home/user/d2"), "populated dir stays");
    EXPECT(fat32_unlink("/home/user/empty"), "empty dir removed");
    EXPECT(!dir_has("/home/user", "empty"), "empty dir gone");
}

static void test_symlinks(void)
{
    char buf[300];
    EXPECT(fat32_mkdir("/home/user/prefix") && fat32_mkdir("/home/user/prefix/dosdevices"),
           "mkdir dosdevices");
    EXPECT(fat32_symlink("../drive_c", "/home/user/prefix/dosdevices/c:"), "symlink c:");
    EXPECT(fat32_symlink("/", "/home/user/prefix/dosdevices/z:"), "symlink z:");
    EXPECT(!fat32_symlink("/elsewhere", "/home/user/prefix/dosdevices/c:"), "no overwrite");
    int32_t n = fat32_readlink("/home/user/prefix/dosdevices/c:", buf, sizeof(buf));
    EXPECT(n == 10 && memcmp(buf, "../drive_c", 10u) == 0, "readlink c: (%d)", n);
    n = fat32_readlink("/home/user/prefix/dosdevices/Z:", buf, sizeof(buf));
    EXPECT(n == 1 && buf[0] == '/', "readlink z: in any case (%d)", n);
    n = fat32_readlink("/home/user/prefix/dosdevices/c:", buf, 3u);
    EXPECT(n == 10 && memcmp(buf, "../", 3u) == 0, "truncated readlink (%d)", n);
    EXPECT(fat32_readlink("/home/user/B.TXT", buf, sizeof(buf)) == -1, "file is no link");
    EXPECT(fat32_readlink("/home/user/prefix", buf, sizeof(buf)) == -1, "dir is no link");
    EXPECT(fat32_readlink("/home/user/none", buf, sizeof(buf)) == -1, "missing is no link");

    /* The on-disk form is the SMB clients' "mfsymlinks" file. */
    EXPECT(fat32_symlink("abc", "/home/user/abc-link"), "symlink abc");
    static uint8_t raw[2048];
    uint32_t len = 0;
    EXPECT(read_whole("/home/user/abc-link", raw, sizeof(raw), &len) &&
           len == FAT32_SYMLINK_FILE_SIZE, "link file size %u", len);
    EXPECT(memcmp(raw, "XSym\n0003\n900150983cd24fb0d6963f7d28e17f72\nabc\n", 47u) == 0,
           "link file contents");
    EXPECT(raw[47] == ' ' && raw[len - 1u] == ' ', "space padded");

    /* A file of the right size that is not a link stays a file. */
    memset(raw, 'x', FAT32_SYMLINK_FILE_SIZE);
    EXPECT(write_file("/home/user/notalink", raw, FAT32_SYMLINK_FILE_SIZE), "create 1067 B file");
    EXPECT(fat32_readlink("/home/user/notalink", buf, sizeof(buf)) == -1, "1067 B file is no link");
    /* A damaged checksum makes it one no more. */
    EXPECT(fat32_symlink("target", "/home/user/damaged"), "symlink damaged");
    FAT32_FILE f;
    EXPECT(fat32_find_file("/home/user/damaged", &f) &&
           fat32_write_at(&f, 10u, (const uint8_t *)"0", 1u), "damage md5");
    EXPECT(fat32_readlink("/home/user/damaged", buf, sizeof(buf)) == -1, "damaged is no link");

    /* A link is renamed and removed like a file. */
    EXPECT(fat32_rename("/home/user/abc-link", "/home/user/prefix/abc") == 0, "rename link");
    n = fat32_readlink("/home/user/prefix/abc", buf, sizeof(buf));
    EXPECT(n == 3 && memcmp(buf, "abc", 3u) == 0, "renamed link reads (%d)", n);
    EXPECT(fat32_unlink("/home/user/prefix/abc"), "unlink link");
}

static void pattern(uint8_t *p, uint32_t n, uint8_t seed)
{
    for (uint32_t i = 0; i < n; ++i) p[i] = (uint8_t)(seed + i * 7u + (i >> 9));
}

static bool open_handle(const char *path, FAT32_FILE *h)
{
    if (!fat32_find_file(path, h)) return false;
    h->registered = 0u;
    h->orphan = 0u;
    fat32_handle_register(h);
    return true;
}

static bool file_is(const char *path, const uint8_t *want, uint32_t len)
{
    static uint8_t got[4096 * 16];
    uint32_t n = 0;
    return read_whole(path, got, sizeof(got), &n) && n == len && memcmp(got, want, len) == 0;
}

/* Files removed or replaced while open, and several handles on one file:
 * what a browser profile does all the time. Before orphan handles, the
 * removed file's clusters were freed at once and its handle went on writing
 * them -- and its old directory slot -- after other files had been given
 * them. */
static void test_open_files(void)
{
    enum { CL = 4096 };
    static uint8_t a[CL * 6], b[CL * 6], c[CL * 8], got[CL * 8];
    pattern(a, sizeof(a), 1u);
    pattern(b, sizeof(b), 2u);
    pattern(c, sizeof(c), 3u);

    /* unlink while open */
    EXPECT(fat32_mkdir("/open"), "mkdir /open");
    EXPECT(write_file("/open/gone.bin", a, sizeof(a)), "create gone.bin");
    FAT32_FILE h;
    EXPECT(open_handle("/open/gone.bin", &h), "open gone.bin");
    EXPECT(fat32_unlink("/open/gone.bin"), "unlink open gone.bin");
    EXPECT(!dir_has("/open", "gone.bin"), "gone.bin no longer listed");
    EXPECT(write_file("/open/new.bin", b, sizeof(b)), "create new.bin after the unlink");
    EXPECT(fat32_read_at(&h, 0u, got, sizeof(a)) && memcmp(got, a, sizeof(a)) == 0,
           "the unlinked file still reads its data");
    EXPECT(fat32_write_at(&h, sizeof(a), a, CL * 2u), "the unlinked file grows");
    EXPECT(fat32_truncate(&h, CL + 5u), "the unlinked file shrinks");
    EXPECT(fat32_write_at(&h, 0u, c, CL * 3u), "the unlinked file is rewritten");
    EXPECT(file_is("/open/new.bin", b, sizeof(b)), "new.bin untouched by the unlinked file");
    fat32_handle_release(&h);
    EXPECT(file_is("/open/new.bin", b, sizeof(b)), "new.bin intact after the last close");

    /* rename over an open file (an atomic save) */
    EXPECT(write_file("/open/Preferences", a, CL * 2u + 10u), "create Preferences");
    FAT32_FILE old;
    EXPECT(open_handle("/open/Preferences", &old), "open Preferences");
    EXPECT(write_file("/open/Preferences.tmp", b, CL * 3u), "create Preferences.tmp");
    EXPECT(fat32_rename("/open/Preferences.tmp", "/open/Preferences") == 0,
           "rename over the open Preferences");
    EXPECT(write_file("/open/other.bin", c, sizeof(c)), "create other.bin");
    EXPECT(fat32_write_at(&old, 0u, a, sizeof(a)), "the replaced file's handle writes");
    EXPECT(fat32_read_at(&old, 0u, got, sizeof(a)) && memcmp(got, a, sizeof(a)) == 0,
           "the replaced file reads back");
    EXPECT(file_is("/open/Preferences", b, CL * 3u), "Preferences is the new file");
    EXPECT(file_is("/open/other.bin", c, sizeof(c)), "other.bin untouched");
    fat32_handle_release(&old);
    EXPECT(file_is("/open/Preferences", b, CL * 3u), "Preferences intact after the close");

    /* two handles on one file share its size and first cluster */
    EXPECT(fat32_creat("/open/shared.bin"), "create shared.bin");
    FAT32_FILE s1, s2;
    EXPECT(open_handle("/open/shared.bin", &s1) && open_handle("/open/shared.bin", &s2),
           "open shared.bin twice");
    EXPECT(fat32_write_at(&s1, 0u, a, CL * 2u), "first handle writes");
    EXPECT(s2.first_cluster == s1.first_cluster && s2.size == CL * 2u,
           "second handle sees the first cluster and size (%u)", s2.size);
    EXPECT(fat32_write_at(&s2, CL * 2u, b, CL), "second handle appends");
    EXPECT(s1.size == CL * 3u, "first handle sees the append (%u)", s1.size);
    fat32_handle_release(&s1);
    fat32_handle_release(&s2);
    memcpy(got, a, CL * 2u);
    memcpy(got + CL * 2u, b, CL);
    EXPECT(file_is("/open/shared.bin", got, CL * 3u), "shared.bin has both writes");

    /* creat over an open file truncates it for every handle */
    FAT32_FILE t;
    EXPECT(open_handle("/open/shared.bin", &t), "open shared.bin again");
    EXPECT(fat32_creat("/open/shared.bin"), "creat truncates shared.bin");
    EXPECT(t.size == 0u && t.first_cluster == 0u, "the handle sees the truncation");
    EXPECT(fat32_write_at(&t, 0u, b, CL), "write after the truncation");
    fat32_handle_release(&t);
    EXPECT(file_is("/open/shared.bin", b, CL), "shared.bin is the new write");

    /* a position one handle learnt, after another freed the chain under it */
    EXPECT(write_file("/open/cache.bin", a, sizeof(a)), "create cache.bin");
    FAT32_FILE x, y;
    EXPECT(open_handle("/open/cache.bin", &x) && open_handle("/open/cache.bin", &y),
           "open cache.bin twice");
    EXPECT(fat32_write_at(&x, CL * 5u, b, 16u), "x learns the cluster at index 5");
    EXPECT(fat32_truncate(&y, CL), "y truncates cache.bin to one cluster");
    EXPECT(write_file("/open/filler.bin", c, sizeof(c)), "filler.bin takes the freed clusters");
    EXPECT(fat32_write_at(&x, CL * 6u, b, CL), "x writes past its old position");
    EXPECT(file_is("/open/filler.bin", c, sizeof(c)), "filler.bin untouched by x");
    fat32_handle_release(&x);
    fat32_handle_release(&y);

    /* The same with a read by x between the truncate and its write: the read
     * takes note of the change, and must not vouch for the position the
     * write path kept from before it. */
    EXPECT(write_file("/open/seed.bin", c, CL), "create seed.bin");
    EXPECT(write_file("/open/cache2.bin", a, CL), "create cache2.bin");
    EXPECT(write_file("/open/split.bin", c, CL), "create split.bin");
    EXPECT(open_handle("/open/cache2.bin", &x) && open_handle("/open/cache2.bin", &y),
           "open cache2.bin twice");
    for (uint32_t i = 1u; i < 6u; ++i) {
        EXPECT(fat32_write_at(&x, CL * i, a + CL * i, CL), "x appends cluster %u", i);
    }
    EXPECT(fat32_write_at(&x, CL * 5u, b, 16u), "x learns the cluster at index 5 again");
    EXPECT(fat32_truncate(&y, CL), "y truncates cache2.bin");
    EXPECT(write_file("/open/filler2.bin", c, sizeof(c)), "filler2.bin takes the freed clusters");
    EXPECT(fat32_read_at(&x, 0u, got, CL) && memcmp(got, a, CL) == 0, "x reads its first cluster");
    EXPECT(fat32_write_at(&y, CL, b, CL * 5u), "y regrows cache2.bin");
    EXPECT(fat32_write_at(&x, CL * 5u, a, CL), "x writes at index 5");
    EXPECT(file_is("/open/filler2.bin", c, sizeof(c)), "filler2.bin untouched by x");
    memcpy(got, a, CL);
    memcpy(got + CL, b, CL * 4u);
    memcpy(got + CL * 5u, a, CL);
    EXPECT(file_is("/open/cache2.bin", got, CL * 6u), "cache2.bin has x's write");
    fat32_handle_release(&x);
    fat32_handle_release(&y);
}

static uint64_t slot_of(const FAT32_FILE *f)
{
    return ((uint64_t)f->dir_entry_sector << 32) | f->dir_entry_offset;
}

/* Ids (st_ino, FileMap's key) are unique among files that exist or are
 * open, and stay put while a file is open across a rename -- replayed with
 * what Steam's updater does to its running steam.exe. */
static void test_identity(void)
{
    static uint8_t a[4096], b[4096];
    pattern(a, sizeof(a), 4u);
    pattern(b, sizeof(b), 5u);
    EXPECT(fat32_mkdir("/ident") && fat32_mkdir("/ident/tmp"), "mkdir /ident/tmp");
    EXPECT(write_file("/ident/steam.exe", a, sizeof(a)), "create steam.exe");
    EXPECT(write_file("/ident/tmp/steam.exe_", b, sizeof(b)), "create tmp/steam.exe_");

    FAT32_FILE run, second, moved, fresh, later, other;
    EXPECT(open_handle("/ident/steam.exe", &run), "open steam.exe");
    const uint64_t id = run.ident;
    EXPECT(id == slot_of(&run), "an id is the entry's slot");
    EXPECT(open_handle("/ident/steam.exe", &second) && second.ident == id,
           "a second open has the same id");
    EXPECT(!fat32_handle_release(&second), "closing one of two keeps the id");

    EXPECT(fat32_rename("/ident/steam.exe", "/ident/steam.exe.old") == 0,
           "rename the running steam.exe");
    EXPECT(open_handle("/ident/steam.exe.old", &moved) && moved.ident == id,
           "the renamed file keeps its id while open");
    EXPECT(!fat32_handle_release(&moved), "and keeps it past a lookup's close");
    EXPECT(fat32_unlink("/ident/steam.exe.old"), "delete it, still open");
    EXPECT(fat32_rename("/ident/tmp/steam.exe_", "/ident/steam.exe") == 0,
           "move the new steam.exe into place");

    EXPECT(open_handle("/ident/steam.exe", &fresh), "open the new steam.exe");
    EXPECT(slot_of(&fresh) == id, "it took the old file's slot (the case at hand)");
    EXPECT(fresh.ident != id, "but not the open old file's id");
    EXPECT(open_handle("/ident/steam.exe", &other) && other.ident == fresh.ident,
           "every open of it has its id");
    EXPECT(!fat32_handle_release(&other), "a second handle's close retires nothing");
    static uint8_t got[4096];
    EXPECT(fat32_read_at(&run, 0u, got, sizeof(got)) && memcmp(got, a, sizeof(a)) == 0,
           "the old handle still reads the old file");

    EXPECT(fat32_handle_release(&run), "the old file's last close retires its id");
    EXPECT(fat32_handle_release(&fresh), "and the new file's last close its own");
    EXPECT(open_handle("/ident/steam.exe", &later) && later.ident == id,
           "the slot's id is the new file's once nothing holds it");
    EXPECT(!fat32_handle_release(&later), "an id that is the file's slot is not retired");
    EXPECT(file_is("/ident/steam.exe", b, sizeof(b)), "steam.exe is the new file");
}

static bool all_zero(const uint8_t *p, uint32_t n)
{
    for (uint32_t i = 0; i < n; ++i) {
        if (p[i] != 0u) return false;
    }
    return true;
}

/* Growing files: the cost of an append, and zeros wherever a write does not
 * reach -- checked on clusters a deleted file left its bytes in, since only
 * the clusters a write covers whole skip the zeroing. */
static void test_growth(void)
{
    enum { CL = 4096, CHUNK = 64 * 1024, TOTAL = 4 * 1024 * 1024 };
    static uint8_t data[TOTAL], got[TOTAL];
    pattern(data, sizeof(data), 9u);

    FAT32_FILE f;
    EXPECT(fat32_mkdir("/grow"), "mkdir /grow");
    EXPECT(fat32_creat("/grow/big.bin") && fat32_find_file("/grow/big.bin", &f), "create big.bin");
    uint64_t before = g_disk_writes;
    for (uint32_t off = 0; off < TOTAL; off += CHUNK) {
        EXPECT(fat32_write_at(&f, off, data + off, CHUNK), "append at %u", off);
    }
    uint64_t per_append = (g_disk_writes - before) / (TOTAL / CHUNK);
    EXPECT(per_append <= 10u, "an append of %u KiB took %llu disk writes",
           CHUNK / 1024u, (unsigned long long)per_append);
    uint32_t n = 0;
    EXPECT(read_whole("/grow/big.bin", got, sizeof(got), &n) && n == TOTAL &&
           memcmp(got, data, TOTAL) == 0, "big.bin reads back (%u)", n);

    /* Leave clusters full of non-zero bytes free, right at the hint. */
    EXPECT(fat32_unlink("/grow/big.bin"), "unlink big.bin");

    /* A write past the end: the gap before it reads as zeros. */
    static const uint8_t tail[] = "tail";
    EXPECT(fat32_creat("/grow/sparse.bin") && fat32_find_file("/grow/sparse.bin", &f),
           "create sparse.bin");
    EXPECT(fat32_write_at(&f, 3u * CL + 100u, tail, 4u), "write past the end");
    EXPECT(read_whole("/grow/sparse.bin", got, sizeof(got), &n) && n == 3u * CL + 104u &&
           all_zero(got, 3u * CL + 100u) && memcmp(got + 3u * CL + 100u, tail, 4u) == 0,
           "sparse.bin's gap is zeros (%u)", n);

    /* A write that ends inside a cluster, then a truncate that grows the
     * file over the rest of that cluster and beyond. */
    EXPECT(fat32_creat("/grow/part.bin") && fat32_find_file("/grow/part.bin", &f),
           "create part.bin");
    EXPECT(fat32_write_at(&f, 0u, data, CL + 1000u), "write 1.25 clusters");
    EXPECT(fat32_truncate(&f, 5u * CL), "grow part.bin by truncate");
    EXPECT(read_whole("/grow/part.bin", got, sizeof(got), &n) && n == 5u * CL &&
           memcmp(got, data, CL + 1000u) == 0 && all_zero(got + CL + 1000u, 4u * CL - 1000u),
           "part.bin past the write is zeros (%u)", n);

    /* An unaligned write that spans clusters, past the end. */
    EXPECT(fat32_write_at(&f, 7u * CL + 123u, data, 3u * CL), "unaligned write past the end");
    EXPECT(read_whole("/grow/part.bin", got, sizeof(got), &n) && n == 10u * CL + 123u &&
           all_zero(got + 5u * CL, 2u * CL + 123u) &&
           memcmp(got + 7u * CL + 123u, data, 3u * CL) == 0,
           "part.bin's second gap is zeros and the write is there (%u)", n);
    EXPECT(fat32_truncate(&f, 12u * CL), "grow part.bin again");
    EXPECT(read_whole("/grow/part.bin", got, sizeof(got), &n) && n == 12u * CL &&
           all_zero(got + 10u * CL + 123u, 2u * CL - 123u),
           "part.bin's new tail is zeros");
}

/* What an append, a write anywhere and a delete cost must not depend on how
 * long the file is: positions are remembered, and a chain is freed a FAT
 * sector at a time. */
static void test_large_file_costs(void)
{
    enum { CL = 4096, CHUNK = 64 * 1024, N = 320 }; /* 20 MiB */
    static uint8_t data[CHUNK], got[CHUNK];
    pattern(data, sizeof(data), 21u);
    FAT32_FILE f, g;
    EXPECT(fat32_creat("/large.bin") && fat32_find_file("/large.bin", &f), "create large.bin");
    uint64_t r0 = g_fat_reads;
    for (uint32_t i = 0; i < N; ++i) {
        data[0] = (uint8_t)i;
        EXPECT(fat32_write_at(&f, i * CHUNK, data, CHUNK), "append %u", i);
    }
    uint64_t per = (g_fat_reads - r0) / N;
    EXPECT(per <= 10u, "an append read the FAT %llu times", (unsigned long long)per);

    /* Two files growing in turn: neither is one run. */
    EXPECT(fat32_creat("/inter.bin") && fat32_find_file("/inter.bin", &g), "create inter.bin");
    EXPECT(fat32_creat("/inter2.bin"), "create inter2.bin");
    FAT32_FILE g2;
    EXPECT(fat32_find_file("/inter2.bin", &g2), "lookup inter2.bin");
    r0 = g_fat_reads;
    for (uint32_t i = 0; i < N; ++i) {
        data[0] = (uint8_t)(i ^ 0x80u);
        EXPECT(fat32_write_at(&g, i * CHUNK, data, CHUNK), "append %u to inter.bin", i);
        EXPECT(fat32_write_at(&g2, i * CL, data, CL), "append %u to inter2.bin", i);
    }
    per = (g_fat_reads - r0) / (2u * N);
    EXPECT(per <= 10u, "an append to a split file read the FAT %llu times",
           (unsigned long long)per);

    /* Writes all over the file through a handle that knows nothing yet. */
    FAT32_FILE h;
    EXPECT(fat32_find_file("/large.bin", &h), "lookup large.bin");
    EXPECT(fat32_write_at(&h, (N - 1u) * CHUNK + 5u, data, 1u), "write near the end");
    r0 = g_fat_reads;
    for (uint32_t i = 0; i < 1000u; ++i) {
        uint32_t off = (rnd() % N) * CHUNK + 5u;
        EXPECT(fat32_write_at(&h, off, data + 5, 1000u), "write at %u", off);
    }
    per = (g_fat_reads - r0) / 1000u;
    EXPECT(per <= 2u, "a write at a random offset read the FAT %llu times",
           (unsigned long long)per);
    for (uint32_t i = 0; i < N; ++i) {
        data[0] = (uint8_t)i;
        EXPECT(fat32_read_at(&f, i * CHUNK, got, CHUNK) && memcmp(got, data, CHUNK) == 0,
               "large.bin chunk %u reads back", i);
        data[0] = (uint8_t)(i ^ 0x80u);
        EXPECT(fat32_read_at(&g, i * CHUNK, got, CHUNK) && memcmp(got, data, CHUNK) == 0,
               "inter.bin chunk %u reads back", i);
    }

    uint64_t w0 = g_disk_writes;
    EXPECT(fat32_unlink("/large.bin"), "unlink large.bin");
    uint64_t writes = g_disk_writes - w0;
    EXPECT(writes <= 2u * (N * CHUNK / CL / 128u + 2u) + 16u,
           "deleting large.bin took %llu disk writes", (unsigned long long)writes);
    EXPECT(fat32_unlink("/inter.bin") && fat32_unlink("/inter2.bin"), "unlink the split files");
}

/* Free clusters, counted from the first FAT on the disk. */
static uint32_t free_on_disk(uint32_t clusters)
{
    uint32_t n = 0;
    uint8_t s[512];
    for (uint32_t c = 2u; c < clusters + 2u; ++c) {
        if (c == 2u || c % 128u == 0u) {
            EXPECT(disk_read(g_fat_first + c / 128u, s, 1u), "read the FAT");
        }
        const uint8_t *p = s + (c % 128u) * 4u;
        n += (p[0] | p[1] | p[2] | (p[3] & 0x0Fu)) == 0u;
    }
    return n;
}

/* What fat32_get_space() says is what the FAT says, through allocations,
 * frees and a full volume -- and full means full, the last cluster too. */
static void test_space(void)
{
    enum { CL = 4096, CHUNK = 64 * 1024 };
    static uint8_t data[CHUNK];
    uint64_t total = 0, before = 0, available = 0;
    EXPECT(fat32_get_space(&total, &before) && total != 0u, "get_space");
    const uint32_t clusters = (uint32_t)(total / CL);
    EXPECT(before == (uint64_t)free_on_disk(clusters) * CL, "free %llu, the FAT has %llu",
           (unsigned long long)before, (unsigned long long)free_on_disk(clusters) * CL);

    FAT32_FILE f;
    EXPECT(fat32_creat("/fill.bin") && fat32_find_file("/fill.bin", &f), "create fill.bin");
    EXPECT(fat32_write_at(&f, 0u, data, 3u * CL + 1u), "write 3 clusters and a byte");
    (void)fat32_get_space(&total, &available);
    EXPECT(before - available == 4u * CL, "4 clusters taken, not %lld",
           (long long)(before - available) / CL);

    uint32_t size = 4u * CL;
    while (fat32_write_at(&f, size, data, CHUNK)) size += CHUNK;
    while (fat32_write_at(&f, size, data, CL)) size += CL;
    (void)fat32_get_space(&total, &available);
    EXPECT(available == 0u && free_on_disk(clusters) == 0u,
           "a full volume has %llu bytes free, %u clusters in the FAT",
           (unsigned long long)available, free_on_disk(clusters));

    EXPECT(fat32_unlink("/fill.bin"), "unlink fill.bin");
    (void)fat32_get_space(&total, &available);
    EXPECT(available == before, "all of it back: %llu of %llu",
           (unsigned long long)available, (unsigned long long)before);
    EXPECT(before == (uint64_t)free_on_disk(clusters) * CL, "and in the FAT");
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: %s IMAGE FIXTURE_ROOT PARTITION_LBA\n", argv[0]);
        return 2;
    }
    g_disk = fopen(argv[1], "r+b");
    if (g_disk == NULL) {
        perror(argv[1]);
        return 2;
    }
    g_part_lba = strtoull(argv[3], NULL, 0);

    uint8_t bs[512];
    if (!disk_read(g_part_lba, bs, 1u)) return 2;
    uint32_t reserved = (uint32_t)bs[14] | ((uint32_t)bs[15] << 8);
    uint32_t fatsz = (uint32_t)bs[36] | ((uint32_t)bs[37] << 8) |
                     ((uint32_t)bs[38] << 16) | ((uint32_t)bs[39] << 24);
    g_fat_first = g_part_lba + reserved;
    g_fat_end = g_fat_first + (uint64_t)bs[16] * fatsz;

    EXPECT(fat32_init(), "fat32_init");
    test_names();
    test_reads(argv[2]);
    test_created_names();
    test_fragmented();
    test_rename();
    test_symlinks();
    test_open_files();
    test_identity();
    test_growth();
    test_large_file_costs();
    test_space();

    fclose(g_disk);
    if (g_failures != 0) {
        fprintf(stderr, "%d failure(s)\n", g_failures);
        return 1;
    }
    printf("fat32_test: all checks passed\n");
    return 0;
}
