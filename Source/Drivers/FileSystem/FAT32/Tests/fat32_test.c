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
 *     when the chain changes).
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

    fclose(g_disk);
    if (g_failures != 0) {
        fprintf(stderr, "%d failure(s)\n", g_failures);
        return 1;
    }
    printf("fat32_test: all checks passed\n");
    return 0;
}
