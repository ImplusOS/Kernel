#include "Drivers/FileSystem/FAT32/FAT32_Main.h"
#include "kernel/config.h"
#include <string.h>
#include <stddef.h>
#include <stdlib.h>

#ifdef IMPLUS_DRIVER_MODULE
#include "Drivers/Module/DriverBinary.h"

fat32_cache_t g_cluster_cache;

static const driver_binary_t *g_driver_api = NULL;

#define hal_cpu_pause       g_driver_api->hal.cpu_pause
#define hal_cpu_save_interrupts     g_driver_api->hal.cpu_save_interrupts
#define hal_cpu_restore_interrupts  g_driver_api->hal.cpu_restore_interrupts
#define disk_read           g_driver_api->hw.disk_read
#define disk_write          g_driver_api->hw.disk_write
#define disk_get_partition_lba g_driver_api->hw.disk_get_partition_lba
#define fat32_realtime_ns() \
    ((g_driver_api != NULL && g_driver_api->timer.realtime_ns != NULL) \
         ? g_driver_api->timer.realtime_ns() : 0)

typedef struct { volatile int locked; } spinlock_t;
static inline void spinlock_init(spinlock_t *l)   { l->locked = 0; }
static inline void spinlock_lock(spinlock_t *l)   {
    while (__sync_lock_test_and_set(&l->locked, 1)) {
        while (l->locked) { hal_cpu_pause(); }
    }
}
static inline void spinlock_unlock(spinlock_t *l) { __sync_lock_release(&l->locked); }

void *memcpy(void *dest, const void *src, size_t n) {
    if (!g_driver_api || !g_driver_api->memcpy) {
        char *d = dest;
        const char *s = src;
        for (size_t i = 0; i < n; i++) d[i] = s[i];
        return dest;
    }
    return g_driver_api->memcpy(dest, src, n);
}

void *memset(void *s, int c, size_t n) {
    if (!g_driver_api || !g_driver_api->memset) {
        char *p = s;
        for (size_t i = 0; i < n; i++) p[i] = (char)c;
        return s;
    }
    return g_driver_api->memset(s, c, n);
}

#else
#include "Core/sync/Spinlock.h"
#include "Core/syscall/Syscall_Clock.h"
#include "Platform/io/IO_Main.h"
#define fat32_realtime_ns() clock_realtime_ns()
#endif

#define FAT32_ATTR_VOLUME_ID        0x08u
#define FAT32_ATTR_DIRECTORY        0x10u
#define FAT32_ATTR_ARCHIVE          0x20u
#define FAT32_ATTR_LFN              0x0Fu
#define FAT32_DIR_ENTRY_SIZE        32u

#define FAT32_MAX_NAME_LEN          260u
#define FAT32_PATH_MAX              512u
#define FAT32_LFN_CHARS_PER_ENTRY   13u
#define FAT32_MAX_LFN_ORDER \
    ((FAT32_MAX_NAME_LEN + FAT32_LFN_CHARS_PER_ENTRY - 1u) / FAT32_LFN_CHARS_PER_ENTRY)

#define FAT32_MIN_SECTOR_SIZE           512u
#define FAT32_MAX_SECTORS_PER_CLUSTER   128u
#define FAT32_MAX_RESERVED_SECTORS      32768u
#define FAT32_MAX_NUM_FATS              2u
#define FAT32_MAX_FAT_SIZE_SECTORS      0x10000000UL
#define FAT32_EOC_MARKER                0x0FFFFFFFu
#define FAT32_DIR_HANDLE_MAX            FILE_MAX_DIR_HANDLE_CONFIG

static FAT32_BPB bpb;
static uint8_t g_sector_buffer[FAT32_MAX_SECTOR_SIZE] __attribute__((aligned(4096)));
static uint8_t g_read_buffer[FAT32_CLUSTER_BUFFER_SIZE] __attribute__((aligned(4096)));
static bool    g_case_sensitive_lookup = false;
static spinlock_t g_fat32_lock;

static uint32_t g_cached_fat_sector = 0xFFFFFFFFu;
static uint8_t  g_fat_cache_buf[FAT32_MAX_SECTOR_SIZE];
static uint32_t g_fat32_partition_lba = 0;
static uint32_t g_next_free_cluster_hint = 2u;
static bool     g_fsinfo_valid = false;
static uint32_t g_fsinfo_free_count = 0xFFFFFFFFu;
/* Moves whenever an existing link in a cluster chain changes or a cluster
 * is freed -- anything after which a FAT32_FILE's remembered chain
 * positions (run_clusters, hint_*) could name a cluster the file no longer
 * owns. Allocating a free cluster and appending it to a chain leaves every
 * position already learnt true, so growing a file does not move it. Only
 * changed and read under g_fat32_lock. */
static uint32_t g_fat32_chain_gen = 0u;

/* Every handle the VFS bridge holds open (fat32_handle_register()). */
static FAT32_FILE *g_open_files;

typedef struct {
    uint8_t  used;
    uint32_t directory_cluster;
    uint32_t current_cluster;
    uint32_t entry_offset;
} fat32_dir_handle_t;

static fat32_dir_handle_t g_dir_handles[FAT32_DIR_HANDLE_MAX];

static bool _fat32_truncate(FAT32_FILE *file, uint32_t new_size);
static bool _fat32_write_at(FAT32_FILE *file, uint32_t offset, const uint8_t *buffer, uint32_t size);

static uint32_t fat_get_next_cluster(uint32_t cluster);
static bool     fat_set_next_cluster(uint32_t cluster, uint32_t next);
static bool     fat32_free_cluster_chain(uint32_t first_cluster);
static bool     fat32_ensure_cluster_count(FAT32_FILE *file, uint32_t required_clusters,
                                           uint32_t keep_first, uint32_t keep_end);
static bool     fat32_get_cluster_at_index_cached(const FAT32_FILE *file, uint32_t index, uint32_t *cluster_out);
static bool     fat32_update_file_directory_entry(FAT32_FILE *file);
static void     fat32_note_write(FAT32_FILE *file);
static uint32_t cluster_to_lba(uint32_t cluster);
static uint32_t fat32_cluster_size_bytes(void);
static bool     fat32_zero_fill_range(FAT32_FILE *file, uint32_t offset, uint32_t size);
static bool     fat32_read_boot_sector_bpb(FAT32_BPB *out_bpb);
static bool     fat32_read_boot_sector_bpb_at_lba(uint64_t lba, FAT32_BPB *out_bpb);
static bool     fat32_detect_partition_start(uint64_t *out_lba);
static bool     fat32_try_init_at_lba(uint64_t lba);
static void     fat32_parse_bpb_from_sector(const uint8_t *sector, FAT32_BPB *out_bpb);
static bool     fat32_validate_bpb(void);
static bool     fat32_load_fsinfo(void);
static bool     fat32_store_fsinfo(void);

static uint16_t read_u16(const uint8_t *p) {
    if (!p) return 0;
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t read_u32(const uint8_t *p) {
    if (!p) return 0;
    return (uint32_t)p[0]        |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16)|
           ((uint32_t)p[3] << 24);
}

static uint64_t read_u64(const uint8_t *p) {
    if (!p) return 0;
    return (uint64_t)p[0]         |
           ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

/* ---- directory-entry times ----
 * A FAT entry keeps a creation time (2 s steps plus a 10 ms byte), a
 * modification time (2 s steps) and an access *date*. FAT stores local time;
 * this system's clock is UTC (as Linux's vfat assumes with tz=UTC), so they
 * are UTC here. Linux has no ctime on FAT either and reports the modification
 * time for it. A date word of 0 means "never recorded" -- every file this
 * driver created before it kept times. */
typedef struct {
    uint16_t date;
    uint16_t time;
    uint8_t  tenth;   /* 10 ms units, 0-199: the odd second and below */
} fat32_stamp_t;

static void fat32_stamp_from(int64_t sec, uint32_t nsec, fat32_stamp_t *out) {
    if (sec < 315532800) {            /* before 1980-01-01, FAT's epoch */
        sec = 315532800;
        nsec = 0u;
    } else if (sec > 4354819198LL) {  /* after 2107-12-31 23:59:58 */
        sec = 4354819198LL;
        nsec = 0u;
    }
    int64_t year;
    uint32_t month, day;
    vfs_civil_from_days(sec / 86400, &year, &month, &day);
    uint32_t rem = (uint32_t)(sec % 86400);
    out->date = (uint16_t)(((uint32_t)(year - 1980) << 9) | (month << 5) | day);
    out->time = (uint16_t)(((rem / 3600u) << 11) | (((rem % 3600u) / 60u) << 5) |
                           ((rem % 60u) / 2u));
    out->tenth = (uint8_t)((rem % 2u) * 100u + nsec / 10000000u);
}

static void fat32_stamp_now(fat32_stamp_t *out) {
    int64_t ns = fat32_realtime_ns();
    fat32_stamp_from(ns / 1000000000LL, (uint32_t)(ns % 1000000000LL), out);
}

static bool fat32_stamp_to_unix(uint16_t date, uint16_t time, uint8_t tenth,
                                vfs_timespec_t *out) {
    uint32_t day = date & 0x1Fu, month = (date >> 5) & 0x0Fu;
    uint32_t sec2 = time & 0x1Fu, minute = (time >> 5) & 0x3Fu, hour = time >> 11;
    if (day == 0u || month == 0u || month > 12u ||
        hour > 23u || minute > 59u || sec2 > 29u) {
        return false;
    }
    if (tenth > 199u) tenth = 0u;
    out->sec = vfs_days_from_civil(1980 + (int64_t)(date >> 9), month, day) * 86400 +
               (int64_t)hour * 3600 + (int64_t)minute * 60 + (int64_t)sec2 * 2 +
               (int64_t)(tenth / 100u);
    out->nsec = (uint32_t)(tenth % 100u) * 10000000u;
    return true;
}

static void fat32_put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)(v >> 8);
}

/* Modification time and access date; `created` also sets the creation time. */
static void fat32_entry_put_stamp(uint8_t *entry, const fat32_stamp_t *st,
                                  bool created) {
    if (created) {
        entry[13] = st->tenth;
        fat32_put_u16(&entry[14], st->time);
        fat32_put_u16(&entry[16], st->date);
    }
    fat32_put_u16(&entry[18], st->date);
    fat32_put_u16(&entry[22], st->time);
    fat32_put_u16(&entry[24], st->date);
}

static bool fat32_file_times(const FAT32_FILE *file, vfs_times_t *out) {
    if (!fat32_stamp_to_unix(file->wrt_date, file->wrt_time, 0u, &out->mtime)) {
        return false;
    }
    out->ctime = out->mtime;
    if (!fat32_stamp_to_unix(file->acc_date, 0u, 0u, &out->atime)) {
        out->atime = out->mtime;
    }
    out->flags = 0u;
    if (fat32_stamp_to_unix(file->crt_date, file->crt_time, file->crt_tenth,
                            &out->btime)) {
        out->flags = VFS_TIMES_HAS_BTIME;
    }
    return true;
}


static bool is_guid_zero(const uint8_t *guid) {
    if (!guid) return true;
    for (uint32_t i = 0; i < 16u; ++i) {
        if (guid[i] != 0u) return false;
    }
    return true;
}

static uint32_t fat32_read_u32_unaligned(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static bool fat32_read_boot_sector_bpb_at_lba(uint64_t lba, FAT32_BPB *out_bpb) {
    if (!out_bpb || lba > 0xFFFFFFFFULL) return false;
    if (!disk_read((uint32_t)lba, g_sector_buffer, 1)) {
        return false;
    }
    fat32_parse_bpb_from_sector(g_sector_buffer, out_bpb);
    return true;
}

static bool fat32_try_init_at_lba(uint64_t lba) {
    FAT32_BPB temp_bpb;
    if (!fat32_read_boot_sector_bpb_at_lba(lba, &temp_bpb)) {
        return false;
    }

    FAT32_BPB previous_bpb = bpb;
    uint32_t previous_partition_lba = g_fat32_partition_lba;

    bpb = temp_bpb;
    if (!fat32_validate_bpb()) {
        bpb = previous_bpb;
        g_fat32_partition_lba = previous_partition_lba;
        return false;
    }

    g_fat32_partition_lba = (uint32_t)lba;
    g_cached_fat_sector = 0xFFFFFFFFu;
    g_cluster_cache.cluster_value = 0;
    g_next_free_cluster_hint = 2u;
    g_fsinfo_valid = false;
    g_fsinfo_free_count = 0xFFFFFFFFu;
    (void)fat32_load_fsinfo();
    return true;
}

static bool fat32_detect_partition_start(uint64_t *out_lba) {
    if (!out_lba) return false;
    if (!disk_read(0, g_sector_buffer, 1)) return false;

    if (g_sector_buffer[510] != 0x55u || g_sector_buffer[511] != 0xAAu) {
        return false;
    }

    bool protective_mbr = false;
    for (uint32_t i = 0; i < 4u; ++i) {
        uint32_t offset = 446u + i * 16u;
        uint8_t  type   = g_sector_buffer[offset + 4u];
        uint64_t start  = read_u32(&g_sector_buffer[offset + 8u]);

        if (type == 0xEEu) {
            protective_mbr = true;
            continue;
        }

        if ((type == 0x0Bu || type == 0x0Cu) && start != 0u) {
            if (fat32_try_init_at_lba(start)) {
                *out_lba = start;
                return true;
            }
        }
    }

    if (!protective_mbr) {
        return false;
    }

    if (!disk_read(1, g_sector_buffer, 1)) {
        return false;
    }

    if (memcmp(g_sector_buffer, "EFI PART", 8) != 0) {
        return false;
    }

    uint32_t entries_lba      = read_u32(&g_sector_buffer[72]);
    uint32_t num_entries      = read_u32(&g_sector_buffer[80]);
    uint32_t entry_size       = read_u32(&g_sector_buffer[84]);
    if (entry_size < 128u || entry_size > 4096u) {
        return false;
    }

    uint32_t entries_per_sector = 512u / entry_size;
    if (entries_per_sector == 0u) {
        return false;
    }

    uint32_t sectors_to_read = (num_entries + entries_per_sector - 1u) / entries_per_sector;
    for (uint32_t sector = 0u; sector < sectors_to_read; ++sector) {
        if (!disk_read(entries_lba + sector, g_sector_buffer, 1)) {
            return false;
        }

        for (uint32_t entry_index = 0u;
             entry_index < entries_per_sector && entry_index * entry_size + 40u <= 512u;
             ++entry_index) {
            uint8_t *entry = g_sector_buffer + entry_index * entry_size;
            if (is_guid_zero(entry)) {
                continue;
            }

            uint64_t first_lba = read_u64(entry + 32u);
            if (first_lba == 0u || first_lba > 0xFFFFFFFFULL) {
                continue;
            }

            if (fat32_try_init_at_lba(first_lba)) {
                *out_lba = first_lba;
                return true;
            }
        }
    }

    return false;
}

static void fat32_write_u32_unaligned(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

static void fat32_parse_bpb_from_sector(const uint8_t *sector, FAT32_BPB *out_bpb) {
    if (!sector || !out_bpb) return;

    uint16_t total16 = read_u16(&sector[19]);
    uint32_t total32 = read_u32(&sector[32]);

    out_bpb->bytes_per_sector    = read_u16(&sector[11]);
    out_bpb->sectors_per_cluster = sector[13];
    out_bpb->reserved_sectors    = read_u16(&sector[14]);
    out_bpb->num_fats            = sector[16];
    out_bpb->fat_size_sectors    = read_u32(&sector[36]);
    out_bpb->root_cluster        = read_u32(&sector[44]);
    out_bpb->fs_info_sector      = read_u16(&sector[48]);
    out_bpb->backup_boot_sector  = read_u16(&sector[50]);
    out_bpb->total_sectors       = (total16 != 0u) ? (uint32_t)total16 : total32;
}

static bool fat32_read_boot_sector_bpb(FAT32_BPB *out_bpb) {
    if (!out_bpb) return false;
    if (!disk_read(g_fat32_partition_lba + 0, g_sector_buffer, 1)) {
        return false;
    }
    fat32_parse_bpb_from_sector(g_sector_buffer, out_bpb);
    return true;
}

static bool fat32_load_fsinfo(void)
{
    g_fsinfo_valid = false;
    g_fsinfo_free_count = 0xFFFFFFFFu;
    g_next_free_cluster_hint = 2u;

    if (bpb.fs_info_sector == 0u || bpb.fs_info_sector >= bpb.reserved_sectors) {
        return false;
    }

    uint32_t lba = g_fat32_partition_lba + bpb.fs_info_sector;
    if (!disk_read(lba, g_sector_buffer, 1)) {
        return false;
    }

    if (read_u32(&g_sector_buffer[0]) != 0x41615252u ||
        read_u32(&g_sector_buffer[484]) != 0x61417272u) {
        return false;
    }

    g_fsinfo_free_count = read_u32(&g_sector_buffer[488]);
    g_next_free_cluster_hint = read_u32(&g_sector_buffer[492]);
    if (g_next_free_cluster_hint < 2u) {
        g_next_free_cluster_hint = 2u;
    }
    g_fsinfo_valid = true;
    return true;
}

static bool fat32_store_fsinfo(void)
{
    if (!g_fsinfo_valid ||
        bpb.fs_info_sector == 0u ||
        bpb.fs_info_sector >= bpb.reserved_sectors) {
        return false;
    }

    uint32_t lba = g_fat32_partition_lba + bpb.fs_info_sector;
    if (!disk_read(lba, g_sector_buffer, 1)) {
        return false;
    }

    fat32_write_u32_unaligned(&g_sector_buffer[0], 0x41615252u);
    fat32_write_u32_unaligned(&g_sector_buffer[484], 0x61417272u);
    fat32_write_u32_unaligned(&g_sector_buffer[488], g_fsinfo_free_count);
    fat32_write_u32_unaligned(&g_sector_buffer[492], g_next_free_cluster_hint);
    g_sector_buffer[508] = 0x00u;
    g_sector_buffer[509] = 0x00u;
    g_sector_buffer[510] = 0x55u;
    g_sector_buffer[511] = 0xAAu;
    return disk_write(lba, g_sector_buffer, 1);
}

static uint32_t fat32_strlen(const char *s)
{
    if (!s) return 0;
    uint32_t n = 0;
    while (s[n]) ++n;
    return n;
}

static char to_upper_ascii(char c) {
    if (c >= 'a' && c <= 'z') return (char)(c - ('a' - 'A'));
    return c;
}

static char to_lower_ascii(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + ('a' - 'A'));
    return c;
}

static bool string_case_equal(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (to_upper_ascii(*a) != to_upper_ascii(*b)) return false;
        ++a; ++b;
    }
    return (*a == '\0' && *b == '\0');
}

static bool string_exact_equal(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (*a != *b) return false;
        ++a; ++b;
    }
    return (*a == '\0' && *b == '\0');
}

static bool fat32_name_equal(const char *a, const char *b) {
    return g_case_sensitive_lookup ? string_exact_equal(a, b)
                                   : string_case_equal(a, b);
}

/* Sets the file's size. Clusters added at chain indexes [keep_first,
 * keep_end) are left unzeroed for the caller to fill (fat32_ensure_cluster_count). */
static bool fat32_resize(FAT32_FILE *file, uint32_t new_size,
                         uint32_t keep_first, uint32_t keep_end) {
    if (!file) return false;
    if (new_size == file->size) return true;

    uint32_t cluster_size = (uint32_t)bpb.sectors_per_cluster * bpb.bytes_per_sector;

    if (new_size == 0u) {
        if (file->first_cluster >= 2u) {
            fat32_free_cluster_chain(file->first_cluster);
            file->first_cluster = 0u;
        }
    } else {
        uint32_t needed = (new_size - 1u) / cluster_size + 1u;
        if (!fat32_ensure_cluster_count(file, needed, keep_first, keep_end)) return false;

        if (new_size < file->size) {
            uint32_t last_keep;
            if (fat32_get_cluster_at_index_cached(file, needed - 1, &last_keep)) {
                uint32_t tail = fat_get_next_cluster(last_keep);
                fat_set_next_cluster(last_keep, FAT32_EOC_MARKER);
                if (tail >= 2u && tail < 0x0FFFFFF8u) fat32_free_cluster_chain(tail);
            }
        }
    }

    file->size = new_size;
    g_cluster_cache.cluster_value = 0;
    bool ok = fat32_update_file_directory_entry(file);
    return ok;
}

static bool _fat32_truncate(FAT32_FILE *file, uint32_t new_size) {
    return fat32_resize(file, new_size, 0u, 0u);
}

bool fat32_truncate(FAT32_FILE *file, uint32_t new_size) {
    spinlock_lock(&g_fat32_lock);
    /* ftruncate()/open(O_TRUNC) count as a modification even when the size
     * stays; _fat32_truncate() only rewrites the entry when it changes. */
    bool unchanged = file != NULL && new_size == file->size;
    bool ret = _fat32_truncate(file, new_size);
    if (ret && unchanged) fat32_note_write(file);
    spinlock_unlock(&g_fat32_lock);
    return ret;
}

static void string_copy_limit(char *dst, uint32_t dst_size, const char *src) {
    if (!dst || dst_size == 0) return;
    uint32_t i = 0;
    if (src) {
        while (src[i] != '\0' && i + 1 < dst_size) {
            dst[i] = src[i]; ++i;
        }
    }
    dst[i] = '\0';
}

static const char *skip_path_separators(const char *path) {
    if (!path) return NULL;
    while (*path == '/' || *path == '\\') ++path;
    return path;
}

static const char *extract_path_component(const char *path,
                                           char *component,
                                           uint32_t component_size,
                                           bool *has_more) {
    if (!path || !component || component_size == 0 || !has_more) return NULL;
    const char *p = skip_path_separators(path);
    uint32_t len = 0;
    while (*p != '\0' && *p != '/' && *p != '\\') {
        if (len + 1 >= component_size) return NULL;
        component[len++] = *p++;
    }
    component[len] = '\0';
    p = skip_path_separators(p);
    *has_more = (*p != '\0');
    return p;
}

/* NT reserved byte (entry[12]) case flags. VFAT keeps a name that is a
 * valid 8.3 name with an all-lower-case base and/or extension as a bare
 * short entry -- no long-name slots -- and records the case here; every
 * VFAT reader (Windows NT+, Linux vfat, mtools) applies it. mtools writes
 * every such name of the image this way (bin, etc, usr, libglx.so, ...),
 * so without these flags a directory listing came back as BIN, ETC, USR,
 * LIBGLX.SO -- lookups still matched case-insensitively, but a program that
 * compares names it got from readdir() (Xorg's module loader, for one)
 * found nothing. */
#define FAT32_NTRES_LOWER_BASE 0x08u
#define FAT32_NTRES_LOWER_EXT  0x10u

static void fat32_short_name_to_string(const uint8_t *entry, char out_name[13]) {
    uint32_t n = 0;
    uint8_t first_char = entry[0];
    if (first_char == 0x05) first_char = 0xE5;
    const bool lower_base = (entry[12] & FAT32_NTRES_LOWER_BASE) != 0u;
    const bool lower_ext  = (entry[12] & FAT32_NTRES_LOWER_EXT) != 0u;

    for (int i = 0; i < 8; i++) {
        uint8_t ch = (i == 0) ? first_char : entry[i];
        if (ch == ' ') break;
        out_name[n++] = lower_base ? to_lower_ascii((char)ch) : (char)ch;
    }

    bool has_ext = false;
    for (int i = 8; i < 11; i++) { if (entry[i] != ' ') { has_ext = true; break; } }

    if (has_ext) {
        out_name[n++] = '.';
        for (int i = 8; i < 11; i++) {
            if (entry[i] == ' ') break;
            out_name[n++] = lower_ext ? to_lower_ascii((char)entry[i])
                                      : (char)entry[i];
        }
    }
    out_name[n] = '\0';
}

static bool fat32_is_valid_83_char(char c);

/* A name that is itself a valid 8.3 name (up to 8 + 3 characters a short
 * entry can hold), whatever its case. */
static bool fat32_name_is_simple_83(const char *name) {
    if (!name || name[0] == '\0') return false;
    uint32_t base_len = 0, ext_len = 0;
    int seen_dot = 0;
    for (const char *p = name; *p != '\0'; ++p) {
        char ch = *p;
        if (ch == '.' && !seen_dot) { seen_dot = 1; continue; }
        if (!fat32_is_valid_83_char(to_upper_ascii(ch))) return false;
        if (seen_dot) ++ext_len; else ++base_len;
    }
    if (seen_dot && ext_len == 0u) return false;     /* "name." */
    return (base_len > 0 && base_len <= 8 && ext_len <= 3);
}

/* Whether `name` can be stored as a bare short entry: a simple 8.3 name
 * whose base and extension are each of one case. *ntres_out gets the NT
 * case flags to store with it. Anything else -- "Makefile", "README.md" --
 * needs long-name slots to keep its case. */
static bool fat32_name_fits_short_entry(const char *name, uint8_t *ntres_out)
{
    if (!fat32_name_is_simple_83(name)) return false;
    bool upper[2] = { false, false }, lower[2] = { false, false };
    int part = 0;
    for (const char *p = name; *p != '\0'; ++p) {
        if (*p == '.') { part = 1; continue; }
        if (*p >= 'a' && *p <= 'z') lower[part] = true;
        if (*p >= 'A' && *p <= 'Z') upper[part] = true;
    }
    if ((upper[0] && lower[0]) || (upper[1] && lower[1])) return false;
    uint8_t ntres = 0u;
    if (lower[0]) ntres |= FAT32_NTRES_LOWER_BASE;
    if (lower[1]) ntres |= FAT32_NTRES_LOWER_EXT;
    if (ntres_out) *ntres_out = ntres;
    return true;
}

static bool fat32_build_short_name_83(const char *name, uint8_t out_name[11]) {
    if (!fat32_name_is_simple_83(name) || !out_name) return false;
    for (uint32_t i = 0; i < 11; ++i) out_name[i] = ' ';
    uint32_t base_idx = 0, ext_idx = 0;
    int seen_dot = 0;
    for (const char *p = name; *p != '\0'; ++p) {
        char ch = *p;
        if (ch == '.') { seen_dot = 1; continue; }
        if (ch >= 'a' && ch <= 'z') ch = (char)(ch - ('a' - 'A'));
        if (!seen_dot) out_name[base_idx++] = (uint8_t)ch;
        else           out_name[8u + ext_idx++] = (uint8_t)ch;
    }
    return true;
}

static void fat32_lfn_store_char(char *lfn_name, uint32_t lfn_size,
                                  uint32_t index, uint16_t value) {
    if (!lfn_name || lfn_size == 0 || index >= lfn_size - 1u) return;
    if (value == 0x0000u || value == 0xFFFFu) {
        if (lfn_name[index] == '\0') return;
        lfn_name[index] = '\0';
        return;
    }
    lfn_name[index] = (value < 0x80u) ? (char)value : '?';
}

static bool fat32_decode_lfn_entry(const uint8_t *entry,
                                    char *lfn_name, uint32_t lfn_size) {
    uint8_t order = entry[0] & 0x1Fu;
    if (order == 0 || order > FAT32_MAX_LFN_ORDER) return false;

    uint32_t base = (uint32_t)(order - 1u) * FAT32_LFN_CHARS_PER_ENTRY;
    static const uint8_t offsets[FAT32_LFN_CHARS_PER_ENTRY] = {
        1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30
    };
    for (uint32_t i = 0; i < FAT32_LFN_CHARS_PER_ENTRY; ++i) {
        if (base + i >= lfn_size - 1u) break;
        fat32_lfn_store_char(lfn_name, lfn_size,
                             base + i, read_u16(&entry[offsets[i]]));
    }
    return true;
}

static uint8_t fat32_lfn_checksum(const uint8_t name11[11])
{
    uint8_t sum = 0;
    for (int i = 0; i < 11; ++i)
        sum = (uint8_t)(((sum & 1u) ? 0x80u : 0u) + (sum >> 1) + name11[i]);
    return sum;
}

static uint8_t fat32_lfn_count_needed(const char *name)
{
    uint32_t len = fat32_strlen(name);
    if (len == 0) return 0;
    return (uint8_t)((len + FAT32_LFN_CHARS_PER_ENTRY - 1u) / FAT32_LFN_CHARS_PER_ENTRY);
}

static void fat32_build_lfn_entry(uint8_t *buf,
                                   uint8_t  order,
                                   bool     is_last,
                                   uint8_t  checksum,
                                   const char *name,
                                   uint32_t    name_len)
{
    static const uint8_t char_offsets[FAT32_LFN_CHARS_PER_ENTRY] = {
        1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30
    };

    memset(buf, 0xFF, FAT32_DIR_ENTRY_SIZE);
    buf[0]  = order | (is_last ? 0x40u : 0u);
    buf[11] = FAT32_ATTR_LFN;
    buf[12] = 0x00u;
    buf[13] = checksum;
    buf[26] = 0x00u;
    buf[27] = 0x00u;

    uint32_t base = (uint32_t)(order - 1u) * FAT32_LFN_CHARS_PER_ENTRY;
    bool end_reached = false;

    for (uint32_t i = 0; i < FAT32_LFN_CHARS_PER_ENTRY; ++i) {
        uint32_t pos = base + i;
        uint16_t val;
        if (end_reached) {
            val = 0xFFFFu;
        } else if (pos < name_len) {
            val = (uint8_t)name[pos];
        } else if (pos == name_len) {
            val = 0x0000u;
            end_reached = true;
        } else {
            val = 0xFFFFu;
            end_reached = true;
        }
        buf[char_offsets[i]]     = (uint8_t)(val & 0xFFu);
        buf[char_offsets[i] + 1] = (uint8_t)(val >> 8);
    }
}

static bool fat32_is_valid_83_char(char c)
{
    if ((unsigned char)c < 0x21u) return false;
    switch (c) {
        case '"': case '*': case '+': case ',': case '.':
        case '/': case ':': case ';': case '<': case '=':
        case '>': case '?': case '[': case '\\': case ']':
        case '|':
            return false;
    }
    return true;
}

static uint8_t fat32_sanitize_83_char(char c)
{
    c = to_upper_ascii(c);
    return fat32_is_valid_83_char(c) ? (uint8_t)c : (uint8_t)'_';
}

static uint32_t fat32_u32_to_str(uint32_t n, char buf[10])
{
    if (n == 0) { buf[0] = '0'; return 1u; }
    uint32_t len = 0;
    char tmp[10];
    while (n > 0) { tmp[len++] = (char)('0' + (n % 10u)); n /= 10u; }
    for (uint32_t i = 0; i < len; ++i) buf[i] = tmp[len - 1u - i];
    return len;
}

static uint32_t fat_start_lba(void) { return bpb.reserved_sectors; }

static uint32_t data_start_lba(void) {
    return bpb.reserved_sectors + (bpb.num_fats * bpb.fat_size_sectors);
}

/* Absolute disk LBA of a cluster's first sector -- g_fat32_partition_lba
 * included, so the result can be handed straight to disk_read()/disk_write().
 *
 * It used to return a volume-relative sector and leave every caller to add the
 * partition base itself, which three of them forgot: _fat32_readdir() and
 * _fat32_list_root_files() read, and _fat32_mkdir() *wrote*, that many sectors
 * too early. On the ISO LiveCD of the time that was invisible (ISO9660/UDF
 * served the root, and a bare FAT32 image starts at LBA 0), but on an
 * installed disk -- and on today's boot images, whose ESP starts at LBA
 * 2048 -- the partition base is nonzero, so readdir() walked whatever precedes the volume, saw a
 * zero byte where a directory entry should be, and reported every directory as
 * empty. Xorg's FindModuleInSubdir() is opendir/readdir-driven, which is why
 * "module does not exist" came back for glx/modesetting/evdev -- and hence
 * "No drivers available" and no X server for Chromium to connect to.
 *
 * 0 still means "invalid cluster": the first data sector of a FAT32 volume is
 * never absolute LBA 0 (reserved_sectors is at least 1 even at LBA 0). */
static uint32_t cluster_to_lba(uint32_t cluster) {
    if (cluster < 2u) return 0u;
    uint64_t lba = (uint64_t)g_fat32_partition_lba + (uint64_t)data_start_lba() +
                   (uint64_t)(cluster - 2u) * bpb.sectors_per_cluster;
    if (lba > 0xFFFFFFFFULL) return 0u;
    return (uint32_t)lba;
}

static uint32_t fat_get_next_cluster(uint32_t cluster) {
    if (cluster < 2u || cluster >= 0x0FFFFFF8u) return FAT32_EOC_MARKER;

    uint32_t fat_offset = cluster * 4u;
    uint32_t sector = g_fat32_partition_lba + fat_start_lba() + (fat_offset / bpb.bytes_per_sector);
    uint32_t offset = fat_offset % bpb.bytes_per_sector;

    if (g_cached_fat_sector != sector) {
        if (!disk_read(sector, g_fat_cache_buf, 1)) {
            return FAT32_EOC_MARKER;
        }
        g_cached_fat_sector = sector;
    }

    uint32_t val = fat32_read_u32_unaligned(&g_fat_cache_buf[offset]);
    uint32_t next_cluster = val & 0x0FFFFFFFu;

    if (next_cluster == cluster) return FAT32_EOC_MARKER;
    return next_cluster;
}

static uint32_t fat_get_next_cluster_uncached(uint32_t cluster,
                                              uint32_t *cached_sector_io,
                                              uint8_t *fat_sector_buf)
{
    if (cluster < 2u || cluster >= 0x0FFFFFF8u || cached_sector_io == NULL || fat_sector_buf == NULL) {
        return FAT32_EOC_MARKER;
    }

    uint32_t fat_offset = cluster * 4u;
    uint32_t sector = g_fat32_partition_lba + fat_start_lba() + (fat_offset / bpb.bytes_per_sector);
    uint32_t offset = fat_offset % bpb.bytes_per_sector;

    if (*cached_sector_io != sector) {
        if (!disk_read(sector, fat_sector_buf, 1)) {
            return FAT32_EOC_MARKER;
        }
        *cached_sector_io = sector;
    }

    uint32_t val = fat32_read_u32_unaligned(&fat_sector_buf[offset]);
    uint32_t next_cluster = val & 0x0FFFFFFFu;
    if (next_cluster == cluster) return FAT32_EOC_MARKER;
    return next_cluster;
}

static bool fat_set_next_cluster(uint32_t cluster, uint32_t next_val) {
    if (cluster < 2u) return false;

    uint32_t fat_offset = cluster * 4u;
    uint32_t sector_offset = fat_offset / bpb.bytes_per_sector;
    uint32_t offset = fat_offset % bpb.bytes_per_sector;

    next_val &= 0x0FFFFFFFu;

    for (uint32_t i = 0; i < bpb.num_fats; i++) {
        uint32_t sector = g_fat32_partition_lba + fat_start_lba() + (i * bpb.fat_size_sectors) + sector_offset;
        if (!disk_read(sector, g_sector_buffer, 1)) {
            return false;
        }

        uint32_t val = fat32_read_u32_unaligned(&g_sector_buffer[offset]);
        uint32_t tmp = val & 0xF0000000u;
        if (i == 0u) {
            uint32_t old = val & 0x0FFFFFFFu;
            if (next_val == 0u ||
                (old >= 2u && old < 0x0FFFFFF8u && old != next_val)) {
                ++g_fat32_chain_gen;
            }
        }
        fat32_write_u32_unaligned(&g_sector_buffer[offset], tmp | next_val);

        if (!disk_write(sector, g_sector_buffer, 1)) {
            return false;
        }
        g_cached_fat_sector = 0xFFFFFFFFu;
    }
    if (next_val == 0u && cluster < g_next_free_cluster_hint) {
        g_next_free_cluster_hint = cluster;
        (void)fat32_store_fsinfo();
    }
    return true;
}

static uint32_t fat32_cluster_size_bytes(void) {
    return (uint32_t)bpb.sectors_per_cluster * bpb.bytes_per_sector;
}

static uint32_t fat32_total_clusters(void) {
    uint32_t fat_entries = (bpb.fat_size_sectors * bpb.bytes_per_sector) / 4u;
    if (bpb.total_sectors <= data_start_lba()) return 0u;
    uint32_t data_sectors = bpb.total_sectors - data_start_lba();
    if (bpb.sectors_per_cluster == 0) return 0u;
    uint32_t data_clusters = data_sectors / bpb.sectors_per_cluster;
    return (fat_entries < data_clusters) ? fat_entries : data_clusters;
}

/* One past the last cluster number: they count from 2. */
static uint32_t fat32_cluster_end(void) {
    uint32_t fat_entries = (bpb.fat_size_sectors * bpb.bytes_per_sector) / 4u;
    uint32_t end = fat32_total_clusters() + 2u;
    return end < fat_entries ? end : fat_entries;
}

static bool fat32_zero_cluster(uint32_t cluster) {
    uint32_t lba = cluster_to_lba(cluster);
    if (lba == 0u) return false;
    uint32_t cluster_size = fat32_cluster_size_bytes();
    if (cluster_size == 0u || cluster_size > FAT32_CLUSTER_BUFFER_SIZE) return false;
    memset(g_read_buffer, 0, cluster_size);
    return disk_write(lba, g_read_buffer, bpb.sectors_per_cluster);
}

static uint32_t fat32_find_free_cluster(void) {
    uint32_t end = fat32_cluster_end();
    if (end <= 2u) return 0u;

    uint32_t start = g_next_free_cluster_hint;
    if (start < 2u || start >= end) start = 2u;

    for (uint32_t c = start; c < end; ++c) {
        if (fat_get_next_cluster(c) == 0u) {
            g_next_free_cluster_hint = c;
            return c;
        }
    }
    for (uint32_t c = 2u; c < start; ++c) {
        if (fat_get_next_cluster(c) == 0u) {
            g_next_free_cluster_hint = c;
            return c;
        }
    }
    return 0u;
}

static uint32_t fat32_allocate_cluster_zeroed(void) {
    uint32_t cluster = fat32_find_free_cluster();
    if (cluster < 2u) return 0u;
    if (!fat_set_next_cluster(cluster, FAT32_EOC_MARKER)) return 0u;
    if (!fat32_zero_cluster(cluster)) {
        (void)fat_set_next_cluster(cluster, 0u);
        return 0u;
    }
    g_next_free_cluster_hint = cluster + 1u;
    if (g_fsinfo_valid && g_fsinfo_free_count != 0xFFFFFFFFu && g_fsinfo_free_count > 0u) {
        --g_fsinfo_free_count;
    }
    (void)fat32_store_fsinfo();
    return cluster;
}

/* A FAT sector at a time: an entry at a time took a read and a write per FAT
 * for every cluster, a minute of them for a 2 GiB file, with the lock held.
 * Stops where the chain ends, or where it runs into a cluster that is free
 * already or not on the volume (false: the chain was damaged). */
static bool fat32_free_cluster_chain(uint32_t first_cluster) {
    if (first_cluster < 2u) return true;
    const uint32_t per_sector = bpb.bytes_per_sector / 4u;
    const uint32_t end = fat32_cluster_end();
    uint32_t cluster = first_cluster, lowest = first_cluster, freed = 0u;
    bool ok = true;
    ++g_fat32_chain_gen;
    g_cached_fat_sector = 0xFFFFFFFFu;
    while (ok && cluster < 0x0FFFFFF8u) {
        if (cluster < 2u || cluster >= end) {
            ok = false;
            break;
        }
        const uint32_t sector_offset = cluster / per_sector;
        const uint32_t sector = g_fat32_partition_lba + fat_start_lba() + sector_offset;
        if (!disk_read(sector, g_sector_buffer, 1)) {
            ok = false;
            break;
        }
        uint32_t here = 0u;
        while (cluster >= 2u && cluster < end && cluster / per_sector == sector_offset) {
            uint8_t *p = &g_sector_buffer[(cluster % per_sector) * 4u];
            uint32_t val = fat32_read_u32_unaligned(p);
            uint32_t next = val & 0x0FFFFFFFu;
            if (next == 0u) {
                cluster = 0u;
                break;
            }
            fat32_write_u32_unaligned(p, val & 0xF0000000u);
            if (cluster < lowest) lowest = cluster;
            ++here;
            cluster = next;
        }
        for (uint32_t f = 0u; here != 0u && f < bpb.num_fats; ++f) {
            if (!disk_write(sector + f * bpb.fat_size_sectors, g_sector_buffer, 1)) ok = false;
        }
        freed += here;
    }
    if (freed != 0u) {
        if (lowest < g_next_free_cluster_hint) g_next_free_cluster_hint = lowest;
        if (g_fsinfo_valid && g_fsinfo_free_count != 0xFFFFFFFFu) g_fsinfo_free_count += freed;
        (void)fat32_store_fsinfo();
    }
    return ok;
}

/* Size and free space of the volume. The free count is FSInfo's, kept current
 * by every allocation; counted from the FAT when the volume came without a
 * valid one. */
bool fat32_get_space(uint64_t *total_bytes, uint64_t *free_bytes)
{
    spinlock_lock(&g_fat32_lock);
    const uint32_t total = fat32_total_clusters();
    if (total != 0u && (!g_fsinfo_valid || g_fsinfo_free_count > total)) {
        const uint32_t end = fat32_cluster_end();
        uint32_t count = 0u;
        for (uint32_t c = 2u; c < end; ++c) {
            if (fat_get_next_cluster(c) == 0u) ++count;
        }
        g_fsinfo_free_count = count;
    }
    const uint64_t cluster_bytes = fat32_cluster_size_bytes();
    *total_bytes = (uint64_t)total * cluster_bytes;
    *free_bytes = (uint64_t)g_fsinfo_free_count * cluster_bytes;
    spinlock_unlock(&g_fat32_lock);
    return total != 0u;
}

/* Growing a file used to take a cluster at a time: mark it EOC (a sector
 * read-modify-write in each FAT), zero it, store FSInfo, then link the old
 * last cluster to it (another write per FAT) -- six synchronous disk writes
 * per 4 KiB, on top of a walk of the whole chain from the first cluster to
 * find its end. Writing a large file ran at under 2 MB/s, and a Wine prefix
 * (hundreds of MiB of DLLs) took over ten minutes to create. Now a file
 * grows by runs of free clusters: a run's FAT entries are written one FAT
 * sector at a time, its clusters are zeroed in multi-cluster writes (or not
 * at all where the caller overwrites them whole), FSInfo is stored once per
 * call, and the end of the chain is found from the handle's position cache. */

/* Never written: the source of every zeroing write. */
static uint8_t g_zero_run[FAT32_CLUSTER_BUFFER_SIZE] __attribute__((aligned(4096)));

/* The first free cluster from the allocation hint on, and in *count_out how
 * many free clusters follow on from it (it included, at most `max`). */
static uint32_t fat32_find_free_run(uint32_t max, uint32_t *count_out) {
    uint32_t first = fat32_find_free_cluster();
    if (first < 2u) return 0u;
    uint32_t end = fat32_cluster_end();
    uint32_t n = 1u;
    while (n < max && first + n < end && fat_get_next_cluster(first + n) == 0u) {
        ++n;
    }
    *count_out = n;
    return first;
}

/* Makes the free clusters [start, start + count) one chain -- each entry
 * pointing at the next, the last at EOC -- writing each FAT sector touched
 * once per FAT copy. */
static bool fat32_fat_write_run(uint32_t start, uint32_t count) {
    const uint32_t per_sector = bpb.bytes_per_sector / 4u;
    const uint32_t end = start + count;
    g_cached_fat_sector = 0xFFFFFFFFu;
    for (uint32_t c = start; c < end;) {
        uint32_t sector_offset = c / per_sector;
        uint32_t stop = (sector_offset + 1u) * per_sector;
        if (stop > end) stop = end;
        for (uint32_t f = 0u; f < bpb.num_fats; ++f) {
            uint32_t sector = g_fat32_partition_lba + fat_start_lba() +
                              f * bpb.fat_size_sectors + sector_offset;
            if (!disk_read(sector, g_sector_buffer, 1)) return false;
            for (uint32_t k = c; k < stop; ++k) {
                uint8_t *p = &g_sector_buffer[(k % per_sector) * 4u];
                uint32_t next = (k + 1u < end) ? k + 1u : FAT32_EOC_MARKER;
                fat32_write_u32_unaligned(p, (fat32_read_u32_unaligned(p) & 0xF0000000u) | next);
            }
            if (!disk_write(sector, g_sector_buffer, 1)) return false;
        }
        c = stop;
    }
    return true;
}

static bool fat32_zero_clusters(uint32_t first, uint32_t count) {
    uint32_t cluster_size = fat32_cluster_size_bytes();
    if (cluster_size == 0u || cluster_size > (uint32_t)sizeof(g_zero_run)) return false;
    uint32_t per_write = (uint32_t)sizeof(g_zero_run) / cluster_size;
    while (count > 0u) {
        uint32_t n = count < per_write ? count : per_write;
        uint32_t lba = cluster_to_lba(first);
        if (lba == 0u || !disk_write(lba, g_zero_run, n * bpb.sectors_per_cluster)) {
            return false;
        }
        first += n;
        count -= n;
    }
    return true;
}

/* The file's last cluster and chain length. Starts at the cluster its size
 * makes last -- found through the handle's position cache, so appending to
 * a file does not walk its chain from the first cluster every time -- and
 * follows the chain from there in case it runs on. */
static bool fat32_find_last_cluster(FAT32_FILE *file,
                                    uint32_t *cluster_out, uint32_t *count_out) {
    uint32_t cluster_size = fat32_cluster_size_bytes();
    uint32_t index = 0u, cluster = file->first_cluster;
    if (cluster_size != 0u && file->size > 0u) {
        uint32_t want = (file->size - 1u) / cluster_size, at = 0u;
        if (fat32_get_cluster_at_index_cached(file, want, &at)) {
            index = want;
            cluster = at;
        }
    }
    uint32_t guard = fat32_total_clusters();
    for (uint32_t i = 0u; i < guard; ++i) {
        uint32_t next = fat_get_next_cluster(cluster);
        if (next < 2u || next >= FAT32_EOC_MARKER) {
            *cluster_out = cluster;
            *count_out = index + 1u;
            return true;
        }
        cluster = next;
        ++index;
    }
    return false;
}

/* Grows the file's chain to `required_clusters`. The new clusters are
 * zeroed, except those at chain indexes [keep_first, keep_end): the caller
 * is about to overwrite those whole (a write past the end of the file), and
 * zeroing them first only doubled what went to the disk. */
static bool fat32_ensure_cluster_count(FAT32_FILE *file, uint32_t required_clusters,
                                       uint32_t keep_first, uint32_t keep_end) {
    if (!file) return false;
    uint32_t last = 0u, current = 0u;
    if (file->first_cluster >= 2u && !fat32_find_last_cluster(file, &last, &current)) {
        return false;
    }
    const uint32_t orig_last = last, orig_current = current;
    bool ok = true;
    while (current < required_clusters) {
        uint32_t count = 0u;
        uint32_t first = fat32_find_free_run(required_clusters - current, &count);
        if (first < 2u) {
            ok = false;
            break;
        }
        ok = fat32_fat_write_run(first, count);
        for (uint32_t k = 0u; ok && k < count;) {
            uint32_t index = current + k;
            uint32_t n = 1u;
            if (index >= keep_first && index < keep_end) {
                while (k + n < count && index + n < keep_end) ++n;
            } else {
                while (k + n < count && !(index + n >= keep_first && index + n < keep_end)) ++n;
                ok = fat32_zero_clusters(first + k, n);
            }
            k += n;
        }
        if (ok) {
            ok = last >= 2u ? fat_set_next_cluster(last, first) : true;
        }
        if (!ok) {
            /* Not linked into the file: give the run back. FSInfo's count
             * no longer matches; "unknown" makes the next mount count. */
            (void)fat32_free_cluster_chain(first);
            g_fsinfo_free_count = 0xFFFFFFFFu;
            break;
        }
        if (last < 2u) {
            file->first_cluster = first;
            file->run_clusters = count;
            file->hint_cluster = 0u;
            file->cached_cluster_value = 0u;
            file->chain_gen = g_fat32_chain_gen;
        } else if (first == last + 1u && file->run_clusters == current &&
                   file->chain_gen == g_fat32_chain_gen) {
            file->run_clusters += count;
        }
        g_next_free_cluster_hint = first + count;
        if (g_fsinfo_valid && g_fsinfo_free_count != 0xFFFFFFFFu) {
            g_fsinfo_free_count = g_fsinfo_free_count > count ? g_fsinfo_free_count - count : 0u;
        }
        last = first + count - 1u;
        current += count;
    }
    if (!ok && current > orig_current) {
        /* Runs already linked go too: past the file's size they would be
         * taken as its clusters by the next growth, unzeroed. */
        if (orig_last >= 2u) {
            uint32_t tail = fat_get_next_cluster(orig_last);
            (void)fat_set_next_cluster(orig_last, FAT32_EOC_MARKER);
            if (tail >= 2u && tail < 0x0FFFFFF8u) (void)fat32_free_cluster_chain(tail);
        } else {
            (void)fat32_free_cluster_chain(file->first_cluster);
            file->first_cluster = 0u;
        }
        g_fsinfo_free_count = 0xFFFFFFFFu;
        current = orig_current;
        last = orig_last;
    }
    (void)fat32_store_fsinfo();
    /* The cached position stays at what was the last cluster: a write that
     * grew the file starts there, and every append from a position after it
     * would walk the chain from the first cluster. */
    return ok;
}

static bool fat32_get_cluster_at_index_cached(const FAT32_FILE *file_const, uint32_t index, uint32_t *cluster_out) {
    if (!file_const || !cluster_out || file_const->first_cluster < 2u) return false;

    FAT32_FILE *file = (FAT32_FILE *)file_const;
    if (file->chain_gen != g_fat32_chain_gen) {
        /* A link was changed or a cluster freed since this handle learnt
         * its positions: any of them may now name another file's cluster,
         * and a truncate starting from one would free that file's chain. */
        file->run_clusters = 0u;
        file->hint_index = 0u;
        file->hint_cluster = 0u;
        file->cached_cluster_index = 0u;
        file->cached_cluster_value = 0u;
        file->chain_gen = g_fat32_chain_gen;
    }
    if (file->run_clusters == 0u) file->run_clusters = 1u;
    if (index < file->run_clusters) {
        *cluster_out = file->first_cluster + index;
        return true;
    }
    /* From the nearest known position at or before it, learning how far the
     * run from the first cluster goes on the way. */
    uint32_t i = file->run_clusters - 1u;
    uint32_t cluster = file->first_cluster + i;
    if (file->cached_cluster_value >= 2u && file->cached_cluster_index > i &&
        file->cached_cluster_index <= index) {
        i = file->cached_cluster_index;
        cluster = file->cached_cluster_value;
    }
    if (file->hint_cluster >= 2u && file->hint_index > i && file->hint_index <= index) {
        i = file->hint_index;
        cluster = file->hint_cluster;
    }
    for (; i < index; ++i) {
        uint32_t next = fat_get_next_cluster(cluster);
        if (next < 2u || next >= 0x0FFFFFF8u) return false;
        if (next == cluster + 1u && file->run_clusters == i + 1u) ++file->run_clusters;
        cluster = next;
    }

    file->cached_cluster_index = index;
    file->cached_cluster_value = cluster;
    *cluster_out = cluster;
    return true;
}

/* Chain lookups for fat32_read_at(), which works on a private copy of the
 * handle (`file`) and so never needs g_fat32_lock while it walks. Each one
 * starts from what the copy already knows -- the contiguous prefix
 * [0, run_clusters) and the (hint_index, hint_cluster) point -- and extends
 * the prefix as it confirms more of it. The caller has already dropped the
 * learnt fields if the chain generation moved. */

/* The cluster after the one at chain index `i` (`c`). */
static bool fat32_chain_next(FAT32_FILE *file, uint32_t i, uint32_t c,
                             uint32_t *next_out,
                             uint32_t *cached_sector_io,
                             uint8_t *fat_sector_buf)
{
    if (i + 1u < file->run_clusters) {
        *next_out = c + 1u;
        return true;
    }
    uint32_t next = fat_get_next_cluster_uncached(c, cached_sector_io,
                                                  fat_sector_buf);
    if (next < 2u || next >= FAT32_EOC_MARKER) {
        return false;
    }
    if (i + 1u == file->run_clusters && next == c + 1u) {
        file->run_clusters = i + 2u;
        /* The FAT sector that held c's link is in hand: confirm as much
         * more of the run as it covers (128 links for 512-byte sectors), so
         * learning a contiguous file costs one FAT read per 128 clusters
         * rather than one per read call. */
        uint32_t per_sector = (uint32_t)bpb.bytes_per_sector / 4u;
        uint32_t last = c + 1u;
        while (per_sector != 0u && last / per_sector == c / per_sector) {
            uint32_t after = fat_get_next_cluster_uncached(last,
                                                           cached_sector_io,
                                                           fat_sector_buf);
            if (after != last + 1u) {
                break;
            }
            ++file->run_clusters;
            ++last;
        }
    }
    *next_out = next;
    return true;
}

/* The cluster at chain index `index`. */
static bool fat32_chain_locate(FAT32_FILE *file, uint32_t index,
                               uint32_t *cluster_out,
                               uint32_t *cached_sector_io,
                               uint8_t *fat_sector_buf)
{
    if (file->first_cluster < 2u) return false;
    if (file->run_clusters == 0u) file->run_clusters = 1u;
    if (index < file->run_clusters) {
        *cluster_out = file->first_cluster + index;
        return true;
    }
    uint32_t i = file->run_clusters - 1u;
    uint32_t c = file->first_cluster + i;
    if (file->hint_cluster >= 2u && file->hint_index > i &&
        file->hint_index <= index) {
        i = file->hint_index;
        c = file->hint_cluster;
    }
    while (i < index) {
        uint32_t next = 0u;
        if (!fat32_chain_next(file, i, c, &next, cached_sector_io,
                              fat_sector_buf)) {
            return false;
        }
        c = next;
        ++i;
    }
    *cluster_out = c;
    return true;
}

/* How many clusters from index `i` (`c`) on, at most `max`, sit back to
 * back on disk -- the ones one disk_read() can fetch together. */
static uint32_t fat32_chain_contiguous(FAT32_FILE *file, uint32_t i,
                                       uint32_t c, uint32_t max,
                                       uint32_t *cached_sector_io,
                                       uint8_t *fat_sector_buf)
{
    uint32_t count = 1u;
    while (count < max) {
        uint32_t next = 0u;
        if (!fat32_chain_next(file, i + count - 1u, c + count - 1u, &next,
                              cached_sector_io, fat_sector_buf) ||
            next != c + count) {
            break;
        }
        ++count;
    }
    return count;
}

static uint32_t fat32_count_contiguous_clusters_uncached(uint32_t start_cluster,
                                                         uint32_t max_clusters,
                                                         uint32_t *cached_sector_io,
                                                         uint8_t *fat_sector_buf)
{
    if (start_cluster < 2u || max_clusters == 0u) return 0u;

    uint32_t count = 1u;
    uint32_t cluster = start_cluster;
    while (count < max_clusters) {
        uint32_t next = fat_get_next_cluster_uncached(cluster, cached_sector_io, fat_sector_buf);
        if (next != cluster + 1u || next < 2u || next >= FAT32_EOC_MARKER) {
            break;
        }
        cluster = next;
        ++count;
    }
    return count;
}

static bool fat32_dir_pos_advance(uint32_t *sector, uint16_t *offset)
{
    if (!sector || !offset) return false;

    uint16_t next_off = (uint16_t)(*offset + FAT32_DIR_ENTRY_SIZE);
    if (next_off < (uint16_t)bpb.bytes_per_sector) {
        *offset = next_off;
        return true;
    }

    *offset = 0u;
    uint32_t data_lba      = g_fat32_partition_lba + data_start_lba();
    if (*sector < data_lba) return false;

    uint32_t rel           = *sector - data_lba;
    uint32_t sec_in_cluster = rel % bpb.sectors_per_cluster;

    if (sec_in_cluster + 1u < bpb.sectors_per_cluster) {
        (*sector)++;
        return true;
    }

    uint32_t cluster = rel / bpb.sectors_per_cluster + 2u;
    uint32_t next_c  = fat_get_next_cluster(cluster);
    if (next_c < 2u || next_c >= FAT32_EOC_MARKER) return false;
    *sector = cluster_to_lba(next_c);
    return true;
}

static bool fat32_dir_pos_prev(uint32_t dir_cluster,
                                uint32_t *sector, uint16_t *offset)
{
    if (!sector || !offset) return false;

    if (*offset >= FAT32_DIR_ENTRY_SIZE) {
        *offset = (uint16_t)(*offset - FAT32_DIR_ENTRY_SIZE);
        return true;
    }

    uint32_t data_lba = g_fat32_partition_lba + data_start_lba();
    if (*sector <= data_lba) return false;

    uint32_t rel            = *sector - data_lba;
    uint32_t cur_cluster    = rel / bpb.sectors_per_cluster + 2u;
    uint32_t sec_in_cluster = rel % bpb.sectors_per_cluster;

    if (sec_in_cluster > 0u) {
        (*sector)--;
        *offset = (uint16_t)(bpb.bytes_per_sector - FAT32_DIR_ENTRY_SIZE);
        return true;
    }

    if (cur_cluster == dir_cluster) return false;

    uint32_t prev = dir_cluster;
    uint32_t guard = fat32_total_clusters();
    for (uint32_t i = 0u; i < guard; ++i) {
        uint32_t nc = fat_get_next_cluster(prev);
        if (nc == cur_cluster) {
            *sector = cluster_to_lba(prev) + bpb.sectors_per_cluster - 1u;
            *offset = (uint16_t)(bpb.bytes_per_sector - FAT32_DIR_ENTRY_SIZE);
            return true;
        }
        if (nc < 2u || nc >= FAT32_EOC_MARKER) break;
        prev = nc;
    }
    return false;
}

static bool fat32_short_name_exists_impl(uint32_t dir_cluster,
                                          const uint8_t name11[11])
{
    uint32_t cluster = dir_cluster;
    uint32_t guard   = fat32_total_clusters();

    for (uint32_t g = 0u; g < guard; ++g) {
        if (cluster < 2u) break;
        uint32_t lba = cluster_to_lba(cluster);
        if (lba == 0u) return false;

        for (uint8_t sec = 0u; sec < bpb.sectors_per_cluster; ++sec) {
            if (!disk_read(lba + sec, g_sector_buffer, 1)) return false;
            for (uint32_t off = 0u; off < bpb.bytes_per_sector; off += FAT32_DIR_ENTRY_SIZE) {
                uint8_t first = g_sector_buffer[off];
                if (first == 0x00u) goto next_cluster;
                if (first == 0xE5u) continue;
                uint8_t attr = g_sector_buffer[off + 11u];
                if (attr == FAT32_ATTR_LFN) continue;
                if (attr & FAT32_ATTR_VOLUME_ID) continue;
                bool match = true;
                for (int i = 0; i < 11; ++i) {
                    if (g_sector_buffer[off + (uint32_t)i] != name11[i]) { match = false; break; }
                }
                if (match) return true;
            }
        }
next_cluster:
        uint32_t next = fat_get_next_cluster(cluster);
        if (next < 2u || next >= FAT32_EOC_MARKER) break;
        cluster = next;
    }
    return false;
}

static bool fat32_gen_short_name(const char *long_name,
                                  uint32_t    dir_cluster,
                                  uint8_t     out11[11])
{
    if (!long_name || !out11) return false;

    if (fat32_name_is_simple_83(long_name))
        return fat32_build_short_name_83(long_name, out11);

    const char *last_dot = NULL;
    for (const char *p = long_name; *p; ++p)
        if (*p == '.') last_dot = p;

    uint8_t ext[3] = {' ', ' ', ' '};
    if (last_dot) {
        uint32_t ei = 0u;
        for (const char *p = last_dot + 1u; *p && ei < 3u; ++p) {
            if (*p == ' ' || *p == '.') continue;
            ext[ei++] = fat32_sanitize_83_char(*p);
        }
    }

    uint8_t base_chars[6];
    uint32_t base_len = 0u;
    for (const char *p = long_name;
         (last_dot ? (p < last_dot) : (*p != '\0')) && base_len < 6u;
         ++p) {
        if (*p == ' ' || *p == '.') continue;
        base_chars[base_len++] = fat32_sanitize_83_char(*p);
    }
    if (base_len == 0u) base_chars[base_len++] = '_';

    for (uint32_t n = 1u; n <= 9999u; ++n) {
        char     num_str[10];
        uint32_t num_len    = fat32_u32_to_str(n, num_str);
        uint32_t suffix_len = 1u + num_len;
        uint32_t base_part  = (8u > suffix_len) ? (8u - suffix_len) : 0u;
        if (base_part > base_len) base_part = base_len;

        uint8_t candidate[11];
        for (int i = 0; i < 11; ++i) candidate[i] = ' ';

        for (uint32_t i = 0u; i < base_part; ++i) candidate[i] = base_chars[i];

        candidate[base_part] = '~';
        for (uint32_t i = 0u; i < num_len; ++i)
            candidate[base_part + 1u + i] = (uint8_t)num_str[i];

        for (uint32_t i = 0u; i < 3u; ++i) candidate[8u + i] = ext[i];

        if (!fat32_short_name_exists_impl(dir_cluster, candidate)) {
            memcpy(out11, candidate, 11u);
            return true;
        }
    }
    return false;
}

static bool fat32_find_consecutive_free(uint32_t  dir_cluster,
                                         uint32_t  count,
                                         uint32_t *first_sector_out,
                                         uint16_t *first_offset_out)
{
    if (!first_sector_out || !first_offset_out || count == 0u || dir_cluster < 2u)
        return false;

    uint32_t run_sector = 0u;
    uint16_t run_offset = 0u;
    uint32_t run_len    = 0u;

    uint32_t cluster = dir_cluster;
    uint32_t guard   = fat32_total_clusters();
    uint32_t last_cluster = dir_cluster;

    for (uint32_t g = 0u; g <= guard; ++g) {
        if (cluster < 2u) break;
        last_cluster = cluster;

        uint32_t lba = cluster_to_lba(cluster);
        if (lba == 0u) return false;

        for (uint8_t sec = 0u; sec < bpb.sectors_per_cluster; ++sec) {
            if (!disk_read(lba + sec, g_sector_buffer, 1)) return false;

            for (uint32_t off = 0u; off < bpb.bytes_per_sector; off += FAT32_DIR_ENTRY_SIZE) {
                uint8_t first = g_sector_buffer[off];
                bool is_free  = (first == 0x00u || first == 0xE5u);

                if (is_free) {
                    if (run_len == 0u) {
                        run_sector = lba + sec;
                        run_offset = (uint16_t)off;
                    }
                    ++run_len;
                    if (run_len >= count) {
                        *first_sector_out = run_sector;
                        *first_offset_out = run_offset;
                        return true;
                    }

                    if (first == 0x00u) {
                        uint32_t entries_left_in_sector =
                            (bpb.bytes_per_sector - off) / FAT32_DIR_ENTRY_SIZE - 1u;
                        uint32_t entries_left =
                            entries_left_in_sector +
                            (uint32_t)(bpb.sectors_per_cluster - sec - 1u) *
                            (bpb.bytes_per_sector / FAT32_DIR_ENTRY_SIZE);
                        if (run_len + entries_left >= count) {
                            *first_sector_out = run_sector;
                            *first_offset_out = run_offset;
                            return true;
                        }
                        goto need_new_cluster;
                    }
                } else {
                    run_len = 0u;
                }
            }
        }

        uint32_t next = fat_get_next_cluster(cluster);
        if (next < 2u || next >= FAT32_EOC_MARKER) goto need_new_cluster;
        cluster = next;
    }

need_new_cluster:;
    uint32_t new_cluster = fat32_allocate_cluster_zeroed();
    if (new_cluster < 2u) return false;

    if (!fat_set_next_cluster(last_cluster, new_cluster)) {
        (void)fat_set_next_cluster(new_cluster, 0u);
        return false;
    }

    uint32_t entries_in_new =
        ((uint32_t)bpb.sectors_per_cluster * bpb.bytes_per_sector) / FAT32_DIR_ENTRY_SIZE;

    if (run_len + entries_in_new >= count) {
        *first_sector_out = (run_len > 0u) ? run_sector : (cluster_to_lba(new_cluster));
        *first_offset_out = (run_len > 0u) ? run_offset : 0u;
        return (*first_sector_out != 0u);
    }
    return false;
}

static bool fat32_write_entry_sequence(uint32_t    first_sector,
                                        uint16_t    first_offset,
                                        const char *long_name,
                                        const uint8_t short_name83[11],
                                        uint8_t     attr,
                                        uint32_t    first_cluster,
                                        uint32_t    file_size,
                                        uint32_t   *short_sector_out,
                                        uint16_t   *short_offset_out)
{
    uint32_t sector = first_sector;
    uint16_t offset = first_offset;

    uint32_t name_len  = fat32_strlen(long_name);
    uint8_t  ntres     = 0u;
    bool     needs_lfn = !fat32_name_fits_short_entry(long_name, &ntres);
    uint8_t  lfn_count = needs_lfn ? fat32_lfn_count_needed(long_name) : 0u;
    uint8_t  checksum  = fat32_lfn_checksum(short_name83);

    for (uint8_t k = 0u; k < lfn_count; ++k) {
        uint8_t order   = (uint8_t)(lfn_count - k);
        bool    is_last = (k == 0u);

        uint8_t lfn_buf[FAT32_DIR_ENTRY_SIZE];
        fat32_build_lfn_entry(lfn_buf, order, is_last, checksum, long_name, name_len);

        if (!disk_read(sector, g_sector_buffer, 1)) return false;
        memcpy(&g_sector_buffer[offset], lfn_buf, FAT32_DIR_ENTRY_SIZE);
        if (!disk_write(sector, g_sector_buffer, 1)) return false;

        if (k + 1u < lfn_count) {
            if (!fat32_dir_pos_advance(&sector, &offset)) return false;
        }
    }

    if (lfn_count > 0u) {
        if (!fat32_dir_pos_advance(&sector, &offset)) return false;
    }

    if (!disk_read(sector, g_sector_buffer, 1)) return false;
    uint8_t *entry = &g_sector_buffer[offset];
    memset(entry, 0, FAT32_DIR_ENTRY_SIZE);
    memcpy(entry, short_name83, 11u);
    entry[11] = attr;
    entry[12] = needs_lfn ? 0u : ntres;
    fat32_stamp_t now;
    fat32_stamp_now(&now);
    fat32_entry_put_stamp(entry, &now, true);

    entry[20] = (uint8_t)((first_cluster >> 16) & 0xFFu);
    entry[21] = (uint8_t)((first_cluster >> 24) & 0xFFu);
    entry[26] = (uint8_t)( first_cluster        & 0xFFu);
    entry[27] = (uint8_t)((first_cluster >>  8) & 0xFFu);

    entry[28] = (uint8_t)( file_size        & 0xFFu);
    entry[29] = (uint8_t)((file_size >>  8) & 0xFFu);
    entry[30] = (uint8_t)((file_size >> 16) & 0xFFu);
    entry[31] = (uint8_t)((file_size >> 24) & 0xFFu);
    if (short_sector_out) *short_sector_out = sector;
    if (short_offset_out) *short_offset_out = offset;
    return disk_write(sector, g_sector_buffer, 1);
}

static bool fat32_delete_preceding_lfn(uint32_t dir_cluster,
                                        uint32_t short_name_sector,
                                        uint16_t short_name_offset,
                                        uint8_t  lfn_count)
{
    if (lfn_count == 0u) return true;

    uint32_t sector = short_name_sector;
    uint16_t offset = short_name_offset;

    for (uint8_t i = 0u; i < lfn_count; ++i) {
        if (!fat32_dir_pos_prev(dir_cluster, &sector, &offset)) {
            return false;
        }
        if (!disk_read(sector, g_sector_buffer, 1)) return false;
        g_sector_buffer[offset] = 0xE5u;
        if (!disk_write(sector, g_sector_buffer, 1)) return false;
    }
    return true;
}

static void fat32_fill_file_from_entry(const uint8_t *entry,
                                        const char    *resolved_name,
                                        FAT32_FILE    *file,
                                        uint32_t       entry_sector,
                                        uint16_t       entry_offset,
                                        uint8_t        lfn_entry_count,
                                        uint32_t       dir_cluster)
{
    uint16_t high = read_u16(&entry[20]);
    uint16_t low  = read_u16(&entry[26]);
    file->first_cluster    = ((uint32_t)high << 16) | low;
    file->size             = read_u32(&entry[28]);
    file->attributes       = entry[11];
    file->dir_entry_sector = entry_sector;
    file->dir_entry_offset = entry_offset;
    file->lfn_entry_count  = lfn_entry_count;
    file->dir_cluster      = dir_cluster;
    file->cached_cluster_index = 0;
    file->cached_cluster_value = 0;
    file->run_clusters = 0u;
    file->hint_index = 0u;
    file->hint_cluster = 0u;
    file->chain_gen = g_fat32_chain_gen;
    file->orphan = 0u;
    file->crt_tenth = entry[13];
    file->crt_time  = read_u16(&entry[14]);
    file->crt_date  = read_u16(&entry[16]);
    file->acc_date  = read_u16(&entry[18]);
    file->wrt_time  = read_u16(&entry[22]);
    file->wrt_date  = read_u16(&entry[24]);
    string_copy_limit(file->name, sizeof(file->name), resolved_name);
}

/* Write the file's cluster and size back to its directory entry. Every caller
 * is recording a change to the content, so this also stamps the
 * modification time (and the access date, as Linux's vfat does). */
/* The file's other open handles see what `file` just wrote to the entry:
 * its size and first cluster are the file's, not one descriptor's. A
 * handle that still thought an empty file had no cluster would otherwise
 * allocate a second chain and write it over the first, and one with an old
 * size would shrink the entry back. */
static void fat32_sync_open_handles(const FAT32_FILE *file)
{
    for (FAT32_FILE *h = g_open_files; h; h = h->open_next) {
        if (h == file || h->orphan ||
            h->dir_entry_sector != file->dir_entry_sector ||
            h->dir_entry_offset != file->dir_entry_offset) continue;
        if (h->first_cluster != file->first_cluster) {
            h->first_cluster = file->first_cluster;
            h->run_clusters = 0u;
            h->hint_index = 0u;
            h->hint_cluster = 0u;
            h->cached_cluster_index = 0u;
            h->cached_cluster_value = 0u;
            h->chain_gen = g_fat32_chain_gen;
        }
        h->size     = file->size;
        h->wrt_time = file->wrt_time;
        h->wrt_date = file->wrt_date;
        h->acc_date = file->acc_date;
    }
}

static bool fat32_update_file_directory_entry(FAT32_FILE *file) {
    /* An unlinked file that is still open has no entry to update. */
    if (file && file->orphan) return true;
    if (!file || file->dir_entry_sector == 0u ||
        file->dir_entry_offset + FAT32_DIR_ENTRY_SIZE > bpb.bytes_per_sector)
        return false;
    if (!disk_read(file->dir_entry_sector, g_sector_buffer, 1)) return false;

    fat32_stamp_t now;
    fat32_stamp_now(&now);
    uint8_t *entry = &g_sector_buffer[file->dir_entry_offset];
    fat32_entry_put_stamp(entry, &now, false);
    entry[20] = (uint8_t)((file->first_cluster >> 16) & 0xFFu);
    entry[21] = (uint8_t)((file->first_cluster >> 24) & 0xFFu);
    entry[26] = (uint8_t)( file->first_cluster        & 0xFFu);
    entry[27] = (uint8_t)((file->first_cluster >>  8) & 0xFFu);
    entry[28] = (uint8_t)( file->size        & 0xFFu);
    entry[29] = (uint8_t)((file->size >>  8) & 0xFFu);
    entry[30] = (uint8_t)((file->size >> 16) & 0xFFu);
    entry[31] = (uint8_t)((file->size >> 24) & 0xFFu);
    if (!disk_write(file->dir_entry_sector, g_sector_buffer, 1)) return false;
    file->wrt_time = now.time;
    file->wrt_date = now.date;
    file->acc_date = now.date;
    fat32_sync_open_handles(file);
    return true;
}

/* A write that left the size alone did not touch the entry: stamp it, at
 * most once per FAT time step (2 s) for each open file, since it costs a
 * sector read and write. */
static void fat32_note_write(FAT32_FILE *file) {
    fat32_stamp_t now;
    fat32_stamp_now(&now);
    if (now.date != file->wrt_date || now.time != file->wrt_time) {
        (void)fat32_update_file_directory_entry(file);
    }
}

/* utimensat(2): a NULL time is left as it is. */
static bool fat32_apply_times(FAT32_FILE *file, const vfs_timespec_t *atime,
                              const vfs_timespec_t *mtime) {
    fat32_stamp_t st;
    if (file->orphan) {
        /* No entry left to stamp: only what fstat() on it reports. */
        if (mtime != NULL) {
            fat32_stamp_from(mtime->sec, mtime->nsec, &st);
            file->wrt_time = st.time;
            file->wrt_date = st.date;
        }
        if (atime != NULL) {
            fat32_stamp_from(atime->sec, atime->nsec, &st);
            file->acc_date = st.date;
        }
        return true;
    }
    if (file->dir_entry_sector == 0u ||
        file->dir_entry_offset + FAT32_DIR_ENTRY_SIZE > bpb.bytes_per_sector)
        return false;
    if (!disk_read(file->dir_entry_sector, g_sector_buffer, 1)) return false;
    uint8_t *entry = &g_sector_buffer[file->dir_entry_offset];
    if (mtime != NULL) {
        fat32_stamp_from(mtime->sec, mtime->nsec, &st);
        fat32_put_u16(&entry[22], st.time);
        fat32_put_u16(&entry[24], st.date);
        file->wrt_time = st.time;
        file->wrt_date = st.date;
    }
    if (atime != NULL) {
        fat32_stamp_from(atime->sec, atime->nsec, &st);
        fat32_put_u16(&entry[18], st.date);
        file->acc_date = st.date;
    }
    return disk_write(file->dir_entry_sector, g_sector_buffer, 1);
}

static bool fat32_lookup_entry_in_directory(uint32_t    dir_cluster,
                                             const char *target_name,
                                             FAT32_FILE *out_file)
{
    if (dir_cluster < 2u || !target_name || !out_file || target_name[0] == '\0')
        return false;

    char    lfn_name[FAT32_MAX_NAME_LEN];
    int     lfn_valid       = 0;
    uint8_t lfn_entry_count = 0u;
    uint8_t lfn_expected_order = 0u;
    uint8_t lfn_expected_checksum = 0u;
    memset(lfn_name, 0, sizeof(lfn_name));

    uint32_t cluster      = dir_cluster;
    uint32_t total        = fat32_total_clusters();
    uint32_t max_clusters = (total > 65536u) ? 65536u : total;

    for (uint32_t c = 0u; c < max_clusters; ++c) {
        uint32_t lba = cluster_to_lba(cluster);
        if (lba == 0u) {
            return false;
        }
        for (uint8_t sec = 0u; sec < bpb.sectors_per_cluster; ++sec) {
            if (!disk_read(lba + sec, g_sector_buffer, 1)) {
                return false;
            }

            for (uint32_t i = 0u; i < bpb.bytes_per_sector; i += FAT32_DIR_ENTRY_SIZE) {
                const uint8_t *entry = &g_sector_buffer[i];
                uint8_t first = entry[0];

                if (first == 0x00u) {
                    return false;
                }
                if (first == 0xE5u) {
                    lfn_valid = 0; lfn_entry_count = 0;
                    lfn_expected_order = 0u;
                    lfn_expected_checksum = 0u;
                    memset(lfn_name, 0, sizeof(lfn_name));
                    continue;
                }

                uint8_t attr = entry[11];

                if (attr == FAT32_ATTR_LFN) {
                    uint8_t seq   = entry[0];
                    uint8_t order = seq & 0x1Fu;
                    uint8_t checksum = entry[13];
                    if (order == 0u || order > FAT32_MAX_LFN_ORDER) {
                        lfn_valid = 0; lfn_entry_count = 0;
                        lfn_expected_order = 0u;
                        lfn_expected_checksum = 0u;
                        memset(lfn_name, 0, sizeof(lfn_name));
                        continue;
                    }
                    if (seq & 0x40u) {
                        memset(lfn_name, 0, sizeof(lfn_name));
                        lfn_valid = 1;
                        lfn_entry_count = 0;
                        lfn_expected_order = order;
                        lfn_expected_checksum = checksum;
                    } else {
                        if (!lfn_valid ||
                            lfn_expected_order == 0u ||
                            (uint8_t)(order + 1u) != lfn_expected_order ||
                            checksum != lfn_expected_checksum) {
                            lfn_valid = 0; lfn_entry_count = 0;
                            lfn_expected_order = 0u;
                            lfn_expected_checksum = 0u;
                            memset(lfn_name, 0, sizeof(lfn_name));
                            continue;
                        }
                        lfn_expected_order = order;
                    }
                    if (!lfn_valid ||
                        !fat32_decode_lfn_entry(entry, lfn_name, sizeof(lfn_name))) {
                        lfn_valid = 0; lfn_entry_count = 0;
                        lfn_expected_order = 0u;
                        lfn_expected_checksum = 0u;
                        memset(lfn_name, 0, sizeof(lfn_name));
                    } else if (lfn_entry_count < 0xFFu) {
                        ++lfn_entry_count;
                    }
                    continue;
                }

                if (attr & FAT32_ATTR_VOLUME_ID) {
                    lfn_valid = 0; lfn_entry_count = 0;
                    lfn_expected_order = 0u;
                    lfn_expected_checksum = 0u;
                    memset(lfn_name, 0, sizeof(lfn_name));
                    continue;
                }

                char short_name[13];
                fat32_short_name_to_string(entry, short_name);
                uint8_t short_checksum = fat32_lfn_checksum(entry);
                int lfn_chain_ok =
                    lfn_valid &&
                    lfn_expected_order == 1u &&
                    lfn_entry_count > 0u &&
                    lfn_name[0] != '\0' &&
                    short_checksum == lfn_expected_checksum;
                const char *candidate =
                    lfn_chain_ok ? lfn_name : short_name;

                if (fat32_name_equal(candidate, target_name)) {
                    fat32_fill_file_from_entry(entry, candidate, out_file,
                                               lba + sec, (uint16_t)i,
                                               lfn_chain_ok ? lfn_entry_count : 0u,
                                               dir_cluster);
                    return true;
                }

                lfn_valid = 0; lfn_entry_count = 0;
                lfn_expected_order = 0u;
                lfn_expected_checksum = 0u;
                memset(lfn_name, 0, sizeof(lfn_name));
            }
        }
        uint32_t next = fat_get_next_cluster(cluster);
        if (next < 2u || next >= 0x0FFFFFF8u) break;
        cluster = next;
    }
    if (dir_cluster == bpb.root_cluster) {
        uint32_t dump_lba = cluster_to_lba(bpb.root_cluster);
        uint8_t *dump_buf = g_read_buffer;
        if (disk_read(dump_lba, dump_buf, 1)) {
            for (uint32_t i = 0u; i < 4u; ++i) {
                const uint8_t *entry = dump_buf + i * 32u;
                if (entry[0] == 0x00u || entry[0] == 0xE5u) continue;
                if ((entry[11] & 0x0Fu) == 0x0Fu) continue;
                if (entry[11] & 0x08u) continue;
                char ename[13];
                fat32_short_name_to_string(entry, ename);
            }
        }
    }
    return false;
}

static bool fat32_validate_bpb(void) {
    if (bpb.bytes_per_sector < FAT32_MIN_SECTOR_SIZE ||
        bpb.bytes_per_sector > FAT32_MAX_SECTOR_SIZE) {
        return false;
    }
    if (bpb.sectors_per_cluster == 0 ||
        bpb.sectors_per_cluster > FAT32_MAX_SECTORS_PER_CLUSTER) {
        return false;
    }
    if (bpb.reserved_sectors == 0 ||
        bpb.reserved_sectors > FAT32_MAX_RESERVED_SECTORS) {
        return false;
    }
    if (bpb.num_fats == 0 || bpb.num_fats > FAT32_MAX_NUM_FATS) {
        return false;
    }
    if (bpb.fat_size_sectors == 0 ||
        bpb.fat_size_sectors > FAT32_MAX_FAT_SIZE_SECTORS) {
        return false;
    }
    if (bpb.num_fats > FAT32_MAX_FAT_SIZE_SECTORS / bpb.fat_size_sectors) {
        return false;
    }
    if (bpb.root_cluster < 2u) {
        return false;
    }
    uint32_t cluster_size = (uint32_t)bpb.sectors_per_cluster * bpb.bytes_per_sector;
    if (cluster_size == 0u || cluster_size > FAT32_CLUSTER_BUFFER_SIZE) {
        return false;
    }
    if (data_start_lba() == 0u &&
        bpb.reserved_sectors + bpb.num_fats * bpb.fat_size_sectors > 0u) {
        return false;
    }
    uint16_t boot_sig = (uint16_t)g_sector_buffer[510] |
                        ((uint16_t)g_sector_buffer[511] << 8);
    if (boot_sig != 0xAA55u) {
        return false;
    }
    bool has_fat_string = false;
    if (memcmp(g_sector_buffer + 82u, "FAT32   ", 8u) == 0) {
        has_fat_string = true;
    }
    if (memcmp(g_sector_buffer + 54u, "FAT16   ", 8u) == 0) {
        has_fat_string = true;
    }
    if (memcmp(g_sector_buffer + 54u, "FAT12   ", 8u) == 0) {
        has_fat_string = true;
    }
    if (!has_fat_string) {
        return false;
    }
    return true;
}

static bool fat32_lookup_path(const char *path, FAT32_FILE *out_entry) {
    if (!path || !out_entry) return false;
    const char *cursor = skip_path_separators(path);
    if (!cursor || *cursor == '\0') return false;

    uint32_t   current_dir_cluster = bpb.root_cluster;
    FAT32_FILE current_entry;
    char       component[FAT32_MAX_NAME_LEN];
    bool       has_more = false;

    while (1) {
        const char *next = extract_path_component(cursor, component,
                                                   sizeof(component), &has_more);
        if (!next || component[0] == '\0') return false;
        if (!fat32_lookup_entry_in_directory(current_dir_cluster, component,
                                              &current_entry)) return false;
        if (!has_more) { *out_entry = current_entry; return true; }
        if ((current_entry.attributes & FAT32_ATTR_DIRECTORY) == 0) return false;
        if (current_entry.first_cluster < 2u) return false;
        current_dir_cluster = current_entry.first_cluster;
        cursor = next;
    }
}

uint32_t fat32_get_file_size(FAT32_FILE *file) {
    return file ? file->size : 0u;
}

static bool fat32_seek_to_offset(const FAT32_FILE *file, uint32_t offset,
                                  uint32_t cluster_size,
                                  uint32_t *cluster_out,
                                  uint32_t *offset_in_cluster_out)
{
    if (!file || !cluster_out || !offset_in_cluster_out || cluster_size == 0u)
        return false;

    uint32_t index = offset / cluster_size;

    if (!fat32_get_cluster_at_index_cached(file, index, cluster_out))
        return false;

    *offset_in_cluster_out = offset % cluster_size;
    return true;
}

static bool fat32_write_existing_range(FAT32_FILE *file, uint32_t offset,
                                        const uint8_t *buffer, uint32_t size) {
    if (!file || !buffer) return false;
    if (size == 0u) return true;

    uint32_t cluster_size = fat32_cluster_size_bytes();
    if (cluster_size == 0u || cluster_size > FAT32_CLUSTER_BUFFER_SIZE) {
        return false;
    }
    if (file->first_cluster < 2u) {
        return false;
    }

    uint32_t cluster = 0u, offset_in_cluster = 0u;
    if (!fat32_seek_to_offset(file, offset, cluster_size, &cluster, &offset_in_cluster)) {
        return false;
    }

    uint8_t fat_sector_buf[FAT32_MAX_SECTOR_SIZE];
    uint32_t cached_fat_sector = 0xFFFFFFFFu;
    uint32_t bytes_left = size;
    while (bytes_left) {
        uint32_t lba = cluster_to_lba(cluster);
        if (lba == 0u) {
            return false;
        }

        uint32_t bytes_in_cluster = cluster_size - offset_in_cluster;
        uint32_t n_write = bytes_left > bytes_in_cluster ? bytes_in_cluster : bytes_left;

        if (offset_in_cluster == 0u && n_write == cluster_size) {
            uint32_t full_clusters = bytes_left / cluster_size;
            if (full_clusters > 512u) full_clusters = 512u;

            uint32_t contiguous_clusters =
                fat32_count_contiguous_clusters_uncached(cluster,
                                                         full_clusters,
                                                         &cached_fat_sector,
                                                         fat_sector_buf);
            if (contiguous_clusters == 0u) {
                return false;
            }

            uint32_t sectors_to_write =
                contiguous_clusters * (uint32_t)bpb.sectors_per_cluster;
            uint32_t bytes_to_write = contiguous_clusters * cluster_size;
            if (!disk_write(lba, buffer, sectors_to_write)) {
                return false;
            }
            buffer += bytes_to_write;
            bytes_left -= bytes_to_write;
            offset_in_cluster = 0u;
            if (bytes_left != 0u) {
                uint32_t last_cluster = cluster + contiguous_clusters - 1u;
                uint32_t next = fat_get_next_cluster_uncached(last_cluster,
                                                              &cached_fat_sector,
                                                              fat_sector_buf);
                if (next < 2u || next >= FAT32_EOC_MARKER) {
                    return false;
                }
                cluster = next;
            }
            continue;
        } else {
            if (!disk_read(lba, g_read_buffer, bpb.sectors_per_cluster)) {
                return false;
            }
            memcpy(g_read_buffer + offset_in_cluster, buffer, n_write);
            if (!disk_write(lba, g_read_buffer, bpb.sectors_per_cluster)) {
                return false;
            }
        }
        buffer += n_write; bytes_left -= n_write; offset_in_cluster = 0u;
        if (bytes_left) {
            uint32_t next = fat_get_next_cluster_uncached(cluster,
                                                          &cached_fat_sector,
                                                          fat_sector_buf);
            if (next < 2u || next >= FAT32_EOC_MARKER) {
                return false;
            }
            cluster = next;
        }
    }
    return true;
}

static bool fat32_zero_fill_range(FAT32_FILE *file, uint32_t offset, uint32_t size) {
    if (!file || size == 0u) return true;
    uint32_t max_chunk = fat32_cluster_size_bytes();
    if (max_chunk == 0u || max_chunk > (uint32_t)sizeof(g_zero_run)) {
        max_chunk = (uint32_t)sizeof(g_zero_run);
    }
    uint32_t remaining = size, cursor = offset;
    while (remaining > 0u) {
        uint32_t chunk = remaining > max_chunk ? max_chunk : remaining;
        if (!fat32_write_existing_range(file, cursor, g_zero_run, chunk)) return false;
        cursor += chunk; remaining -= chunk;
    }
    return true;
}

/* Reads run on a private copy of the handle with g_fat32_lock dropped (a
 * page fault reads through here, and disk_read() takes the block layer's own
 * lock), so concurrent readers of one file never wait on each other.
 *
 * Where the read starts in the cluster chain comes from what earlier reads
 * through the same handle learnt (FAT32_FILE run_clusters / hint_*), not
 * from a walk from the first cluster: that walk made every read cost
 * O(file offset) FAT lookups, so reading a file front to back was quadratic
 * -- the installer's 2.5 GiB image, or a 500 MiB browser binary paged in
 * by faults in any order. A file written in one go is one contiguous run,
 * and once a read has confirmed that, any offset in it maps straight to its
 * cluster. What was learnt goes back into the handle at the end, unless a
 * truncate or unlink moved the chain generation meanwhile. */
bool fat32_read_at(FAT32_FILE *file, uint32_t offset, uint8_t *buffer, uint32_t size) {
    if (!file || !buffer) return false;

    spinlock_lock(&g_fat32_lock);
    FAT32_FILE local_file = *file;
    const uint32_t gen = g_fat32_chain_gen;
    spinlock_unlock(&g_fat32_lock);

    if (local_file.chain_gen != gen) {
        local_file.run_clusters = 0u;
        local_file.hint_index = 0u;
        local_file.hint_cluster = 0u;
    }

    if (offset > local_file.size) return false;
    if (size == 0u) return true;
    if (size > local_file.size - offset) size = local_file.size - offset;
    if (size == 0u) return true;

    uint32_t cluster_size = fat32_cluster_size_bytes();
    if (cluster_size == 0u || cluster_size > FAT32_CLUSTER_BUFFER_SIZE) return false;

    uint8_t fat_sector_buf[FAT32_MAX_SECTOR_SIZE];
    uint32_t cached_fat_sector = 0xFFFFFFFFu;
    uint8_t *cluster_buf = NULL;

    uint32_t bytes_left = size;
    uint32_t in_cluster_off = offset % cluster_size;
    uint32_t index = offset / cluster_size;   /* chain index of `cluster` */
    uint32_t cluster = 0u;
    bool ok = true;

    if (!fat32_chain_locate(&local_file, index, &cluster,
                            &cached_fat_sector, fat_sector_buf)) {
        return false;
    }

    while (bytes_left > 0u) {
        uint32_t lba = cluster_to_lba(cluster);
        if (lba == 0u) {
            ok = false;
            break;
        }

        uint32_t can_read = cluster_size - in_cluster_off;
        uint32_t chunk = (bytes_left < can_read) ? bytes_left : can_read;

        if (in_cluster_off == 0u && chunk == cluster_size) {
            uint32_t full_clusters = bytes_left / cluster_size;
            if (full_clusters > 512u) full_clusters = 512u;

            uint32_t contiguous_clusters =
                fat32_chain_contiguous(&local_file, index, cluster,
                                       full_clusters, &cached_fat_sector,
                                       fat_sector_buf);
            uint32_t sectors_to_read = contiguous_clusters * (uint32_t)bpb.sectors_per_cluster;
            uint32_t bytes_to_read = contiguous_clusters * cluster_size;
            if (!disk_read(lba, buffer, sectors_to_read)) {
                ok = false;
                break;
            }
            buffer += bytes_to_read;
            bytes_left -= bytes_to_read;
            index += contiguous_clusters - 1u;
            cluster += contiguous_clusters - 1u;
            if (bytes_left == 0u) {
                break;
            }
            uint32_t next = 0u;
            if (!fat32_chain_next(&local_file, index, cluster, &next,
                                  &cached_fat_sector, fat_sector_buf)) {
                ok = false;
                break;
            }
            cluster = next;
            ++index;
            in_cluster_off = 0u;
            continue;
        }

        if (cluster_buf == NULL) {
            cluster_buf = (uint8_t *)malloc(cluster_size);
            if (cluster_buf == NULL) {
                ok = false;
                break;
            }
        }
        if (!disk_read(lba, cluster_buf, bpb.sectors_per_cluster)) {
            ok = false;
            break;
        }
        memcpy(buffer, cluster_buf + in_cluster_off, chunk);
        buffer += chunk;
        bytes_left -= chunk;
        in_cluster_off += chunk;
        if (bytes_left != 0u && in_cluster_off == cluster_size) {
            uint32_t next = 0u;
            if (!fat32_chain_next(&local_file, index, cluster, &next,
                                  &cached_fat_sector, fat_sector_buf)) {
                ok = false;
                break;
            }
            cluster = next;
            ++index;
            in_cluster_off = 0u;
        }
    }

    if (cluster_buf != NULL) {
        free(cluster_buf);
    }

    if (ok) {
        spinlock_lock(&g_fat32_lock);
        if (g_fat32_chain_gen == gen &&
            file->first_cluster == local_file.first_cluster) {
            if (file->chain_gen != gen) {
                /* The write path's position is from before the change. */
                file->cached_cluster_index = 0u;
                file->cached_cluster_value = 0u;
                file->run_clusters = local_file.run_clusters;
            } else if (file->run_clusters < local_file.run_clusters) {
                file->run_clusters = local_file.run_clusters;
            }
            file->chain_gen = gen;
            file->hint_index = index;
            file->hint_cluster = cluster;
        }
        spinlock_unlock(&g_fat32_lock);
    }
    return ok;
}

static bool _fat32_write_at(FAT32_FILE *file, uint32_t offset, const uint8_t *buffer, uint32_t size) {
    if (!file) return false;
    if (size == 0u) return _fat32_truncate(file, offset);
    if (!buffer) return false;
    if (offset > 0xFFFFFFFFu - size) return false;

    uint32_t final_size = offset + size;
    uint32_t old_size   = file->size;
    bool     grown      = false;

    if (final_size > file->size) {
        /* The clusters this write covers whole are not zeroed first. */
        uint32_t cluster_size = fat32_cluster_size_bytes();
        uint32_t keep_first = 0u, keep_end = 0u;
        if (cluster_size != 0u) {
            keep_first = offset / cluster_size + (offset % cluster_size != 0u ? 1u : 0u);
            keep_end   = final_size / cluster_size;
        }
        if (!fat32_resize(file, final_size, keep_first, keep_end)) return false;
        grown = true;
        if (offset > old_size) {
            if (!fat32_zero_fill_range(file, old_size, offset - old_size)) {
                (void)_fat32_truncate(file, old_size);
                return false;
            }
        }
    }
    if (offset > file->size || size > file->size - offset) return false;
    if (!fat32_write_existing_range(file, offset, buffer, size)) {
        /* Clusters left unzeroed for this write would show whatever an
         * earlier file left in them: take the growth back. */
        if (grown) (void)_fat32_truncate(file, old_size);
        return false;
    }
    fat32_note_write(file);
    return true;
}

bool fat32_write_at(FAT32_FILE *file, uint32_t offset, const uint8_t *buffer, uint32_t size) {
    spinlock_lock(&g_fat32_lock);
    bool ret = _fat32_write_at(file, offset, buffer, size);
    spinlock_unlock(&g_fat32_lock);
    return ret;
}

bool fat32_write_file(FAT32_FILE *file, const uint8_t *buffer) {
    if (!file || !buffer) return false;
    return fat32_write_at(file, 0u, buffer, file->size);
}

bool fat32_read_file(FAT32_FILE *file, uint8_t *buffer) {
    if (!file || !buffer) return false;
    return fat32_read_at(file, 0u, buffer, file->size);
}

static bool fat32_split_parent_and_name(const char *path,
                                         char *parent_out, uint32_t parent_size,
                                         char *name_out,   uint32_t name_size) {
    if (!path || !parent_out || !name_out || parent_size == 0u || name_size == 0u) return false;
    const char *clean = skip_path_separators(path);
    if (!clean || clean[0] == '\0') return false;

    uint32_t len = fat32_strlen(clean);
    if (len + 1u > FAT32_PATH_MAX) return false;

    char tmp[FAT32_PATH_MAX];
    string_copy_limit(tmp, sizeof(tmp), clean);

    int32_t sep = -1;
    for (int32_t i = (int32_t)len - 1; i >= 0; --i) {
        if (tmp[i] == '/' || tmp[i] == '\\') { sep = i; break; }
    }
    if (sep < 0) {
        parent_out[0] = '/'; parent_out[1] = '\0';
        string_copy_limit(name_out, name_size, tmp);
        return name_out[0] != '\0';
    }
    tmp[sep] = '\0';
    string_copy_limit(name_out, name_size, tmp + sep + 1);
    if (name_out[0] == '\0') return false;
    if (tmp[0] == '\0') { parent_out[0] = '/'; parent_out[1] = '\0'; }
    else string_copy_limit(parent_out, parent_size, tmp);
    return true;
}

static bool fat32_resolve_directory_cluster(const char *path, uint32_t *cluster_out) {
    if (!cluster_out || !path) return false;
    const char *clean = skip_path_separators(path);
    if (!clean || clean[0] == '\0') { *cluster_out = bpb.root_cluster; return true; }

    FAT32_FILE dir;
    if (!fat32_lookup_path(path, &dir)) return false;
    if ((dir.attributes & FAT32_ATTR_DIRECTORY) == 0u) return false;
    if (dir.first_cluster < 2u) return false;
    *cluster_out = dir.first_cluster;
    return true;
}

static void fat32_write_cluster_to_entry(uint8_t *entry, uint32_t cluster) {
    if (!entry) return;
    entry[20] = (uint8_t)((cluster >> 16) & 0xFFu);
    entry[21] = (uint8_t)((cluster >> 24) & 0xFFu);
    entry[26] = (uint8_t)( cluster        & 0xFFu);
    entry[27] = (uint8_t)((cluster >>  8) & 0xFFu);
}

static bool _fat32_init() {
    g_fat32_partition_lba = disk_get_partition_lba();
    if (fat32_read_boot_sector_bpb(&bpb) && fat32_validate_bpb()) {
        g_cached_fat_sector = 0xFFFFFFFFu;
        g_cluster_cache.cluster_value = 0;
        g_fsinfo_valid = false;
        g_fsinfo_free_count = 0xFFFFFFFFu;
        (void)fat32_load_fsinfo();
        return true;
    }

    uint64_t fallback_lba = 0;
    if (fat32_detect_partition_start(&fallback_lba) && fat32_try_init_at_lba(fallback_lba)) {
        return true;
    }

    return false;
}

bool fat32_init() {
    uint64_t flags = hal_cpu_save_interrupts();
    spinlock_lock(&g_fat32_lock);
    g_next_free_cluster_hint = 2u;
    bool ret = _fat32_init();
    spinlock_unlock(&g_fat32_lock);
    hal_cpu_restore_interrupts(flags);
    return ret;
}

static bool _fat32_find_file(const char *filename, FAT32_FILE *file) {
    if (!filename || !file) return false;
    if (!fat32_lookup_path(filename, file)) return false;
    if (file->attributes & FAT32_ATTR_DIRECTORY) return false;
    return true;
}

bool fat32_find_file(const char *filename, FAT32_FILE *file) {
    spinlock_lock(&g_fat32_lock);
    bool ret = _fat32_find_file(filename, file);
    spinlock_unlock(&g_fat32_lock);
    return ret;
}

/* A name was added to or removed from directory `parent` (a path): stamp the
 * directory's own entry, which sits in its parent. The root has none. */
static void fat32_touch_directory(const char *parent) {
    const char *clean = skip_path_separators(parent);
    if (!clean || clean[0] == '\0') return;
    FAT32_FILE dir;
    if (!fat32_lookup_path(parent, &dir) ||
        (dir.attributes & FAT32_ATTR_DIRECTORY) == 0u) return;
    (void)fat32_update_file_directory_entry(&dir);
}

static bool _fat32_creat(const char *path)
{
    if (!path || path[0] == '\0') return false;

    char parent[FAT32_PATH_MAX], name[FAT32_PATH_MAX];
    if (!fat32_split_parent_and_name(path, parent, sizeof(parent),
                                      name,   sizeof(name)))  return false;

    uint32_t name_len = fat32_strlen(name);
    if (name_len == 0u || name_len >= FAT32_MAX_NAME_LEN) {
        return false;
    }

    uint32_t parent_cluster = 0u;
    if (!fat32_resolve_directory_cluster(parent, &parent_cluster)) return false;

    FAT32_FILE existing;
    if (fat32_lookup_entry_in_directory(parent_cluster, name, &existing)) {
        if (existing.attributes & FAT32_ATTR_DIRECTORY) return false;
        return _fat32_truncate(&existing, 0u);
    }

    uint8_t short_name83[11];
    if (!fat32_gen_short_name(name, parent_cluster, short_name83)) {
        return false;
    }

    bool    needs_lfn = !fat32_name_fits_short_entry(name, NULL);
    uint8_t lfn_count = needs_lfn ? fat32_lfn_count_needed(name) : 0u;
    uint32_t total_slots = (uint32_t)lfn_count + 1u;

    uint32_t first_sector = 0u;
    uint16_t first_offset = 0u;
    if (!fat32_find_consecutive_free(parent_cluster, total_slots,
                                      &first_sector, &first_offset)) {
        return false;
    }

    if (!fat32_write_entry_sequence(first_sector, first_offset,
                                    name, short_name83,
                                    FAT32_ATTR_ARCHIVE, 0u, 0u, NULL, NULL)) {
        return false;
    }
    fat32_touch_directory(parent);
    return true;
}

bool fat32_creat(const char *path) {
    spinlock_lock(&g_fat32_lock);
    bool ret = _fat32_creat(path);
    spinlock_unlock(&g_fat32_lock);
    return ret;
}

static bool _fat32_mkdir(const char *path)
{
    if (!path || path[0] == '\0') return false;

    char parent[FAT32_PATH_MAX], name[FAT32_PATH_MAX];
    if (!fat32_split_parent_and_name(path, parent, sizeof(parent),
                                      name,   sizeof(name)))  return false;

    uint32_t name_len = fat32_strlen(name);
    if (name_len == 0u || name_len >= FAT32_MAX_NAME_LEN) {
        return false;
    }

    uint32_t parent_cluster = 0u;
    if (!fat32_resolve_directory_cluster(parent, &parent_cluster)) return false;

    FAT32_FILE existing;
    if (fat32_lookup_entry_in_directory(parent_cluster, name, &existing)) return false;

    uint8_t short_name83[11];
    if (!fat32_gen_short_name(name, parent_cluster, short_name83)) {
        return false;
    }

    uint32_t new_dir_cluster = fat32_allocate_cluster_zeroed();
    if (new_dir_cluster < 2u) return false;

    uint32_t dot_dot_cluster =
        (parent_cluster == bpb.root_cluster) ? 0u : parent_cluster;

    uint32_t lba = cluster_to_lba(new_dir_cluster);
    if (lba == 0u || !disk_read(lba, g_sector_buffer, 1)) {
        (void)fat32_free_cluster_chain(new_dir_cluster); return false;
    }
    memset(&g_sector_buffer[0],                    0, FAT32_DIR_ENTRY_SIZE * 2u);
    for (uint32_t i = 0u; i < 11u; ++i) {
        g_sector_buffer[i]                    = ' ';
        g_sector_buffer[FAT32_DIR_ENTRY_SIZE + i] = ' ';
    }
    g_sector_buffer[0]  = '.';
    g_sector_buffer[11] = FAT32_ATTR_DIRECTORY;
    fat32_write_cluster_to_entry(&g_sector_buffer[0], new_dir_cluster);

    g_sector_buffer[FAT32_DIR_ENTRY_SIZE + 0] = '.';
    g_sector_buffer[FAT32_DIR_ENTRY_SIZE + 1] = '.';
    g_sector_buffer[FAT32_DIR_ENTRY_SIZE + 11] = FAT32_ATTR_DIRECTORY;
    fat32_write_cluster_to_entry(&g_sector_buffer[FAT32_DIR_ENTRY_SIZE], dot_dot_cluster);
    {
        fat32_stamp_t now;
        fat32_stamp_now(&now);
        fat32_entry_put_stamp(&g_sector_buffer[0], &now, true);
        fat32_entry_put_stamp(&g_sector_buffer[FAT32_DIR_ENTRY_SIZE], &now, true);
    }

    if (!disk_write(lba, g_sector_buffer, 1)) {
        (void)fat32_free_cluster_chain(new_dir_cluster); return false;
    }

    bool    needs_lfn  = !fat32_name_fits_short_entry(name, NULL);
    uint8_t lfn_count  = needs_lfn ? fat32_lfn_count_needed(name) : 0u;
    uint32_t total_slots = (uint32_t)lfn_count + 1u;

    uint32_t first_sector = 0u;
    uint16_t first_offset = 0u;
    if (!fat32_find_consecutive_free(parent_cluster, total_slots,
                                      &first_sector, &first_offset)) {
        (void)fat32_free_cluster_chain(new_dir_cluster);
        return false;
    }

    if (!fat32_write_entry_sequence(first_sector, first_offset,
                                     name, short_name83,
                                     FAT32_ATTR_DIRECTORY,
                                     new_dir_cluster, 0u, NULL, NULL)) {
        (void)fat32_free_cluster_chain(new_dir_cluster); return false;
    }
    fat32_touch_directory(parent);
    return true;
}

bool fat32_mkdir(const char *path) {
    spinlock_lock(&g_fat32_lock);
    bool ret = _fat32_mkdir(path);
    spinlock_unlock(&g_fat32_lock);
    return ret;
}

/* Mark `file`'s directory entry -- its long-name slots and its short entry --
 * deleted. Its clusters are left alone: the caller frees them, or a rename
 * hands them to the entry it made. */
static bool fat32_delete_entry(const FAT32_FILE *file)
{
    if (file->dir_entry_sector == 0u ||
        file->dir_entry_offset + FAT32_DIR_ENTRY_SIZE > bpb.bytes_per_sector) return false;

    if (file->lfn_entry_count > 0u) {
        if (!fat32_delete_preceding_lfn(file->dir_cluster,
                                         file->dir_entry_sector,
                                         file->dir_entry_offset,
                                         file->lfn_entry_count)) {
            return false;
        }
    }

    if (!disk_read(file->dir_entry_sector, g_sector_buffer, 1)) return false;
    uint32_t off = file->dir_entry_offset;
    g_sector_buffer[off]      = 0xE5u;
    g_sector_buffer[off + 20] = 0u;
    g_sector_buffer[off + 21] = 0u;
    g_sector_buffer[off + 26] = 0u;
    g_sector_buffer[off + 27] = 0u;
    g_sector_buffer[off + 28] = 0u;
    g_sector_buffer[off + 29] = 0u;
    g_sector_buffer[off + 30] = 0u;
    g_sector_buffer[off + 31] = 0u;
    return disk_write(file->dir_entry_sector, g_sector_buffer, 1);
}

/* Whether the directory starting at `dir_cluster` holds anything besides
 * "." and "..". A read error counts as "not empty", so nothing is removed
 * that could not be looked at. */
static bool fat32_dir_is_empty(uint32_t dir_cluster)
{
    uint32_t cluster = dir_cluster;
    uint32_t guard   = fat32_total_clusters();
    for (uint32_t g = 0u; g < guard; ++g) {
        if (cluster < 2u) return false;
        uint32_t lba = cluster_to_lba(cluster);
        if (lba == 0u) return false;
        for (uint8_t sec = 0u; sec < bpb.sectors_per_cluster; ++sec) {
            if (!disk_read(lba + sec, g_sector_buffer, 1)) return false;
            for (uint32_t off = 0u; off < bpb.bytes_per_sector; off += FAT32_DIR_ENTRY_SIZE) {
                uint8_t first = g_sector_buffer[off];
                if (first == 0x00u) return true;
                if (first == 0xE5u) continue;
                uint8_t attr = g_sector_buffer[off + 11u];
                if (attr == FAT32_ATTR_LFN || (attr & FAT32_ATTR_VOLUME_ID)) continue;
                if (first == '.' &&
                    (g_sector_buffer[off + 1u] == ' ' ||
                     (g_sector_buffer[off + 1u] == '.' && g_sector_buffer[off + 2u] == ' ')))
                    continue;
                return false;
            }
        }
        uint32_t next = fat_get_next_cluster(cluster);
        if (next < 2u || next >= FAT32_EOC_MARKER) return true;
        cluster = next;
    }
    return false;
}

/* The entry `entry` is about to be removed: every handle open on it
 * becomes an orphan (see FAT32_FILE.orphan). true when there was one, in
 * which case the caller leaves the clusters to fat32_handle_release(). */
static bool fat32_orphan_open_handles(const FAT32_FILE *entry)
{
    bool any = false;
    for (FAT32_FILE *h = g_open_files; h; h = h->open_next) {
        if (h->orphan ||
            h->dir_entry_sector != entry->dir_entry_sector ||
            h->dir_entry_offset != entry->dir_entry_offset) continue;
        h->orphan = 1u;
        h->first_cluster = entry->first_cluster;
        h->dir_entry_sector = 0u;
        h->dir_entry_offset = 0u;
        h->lfn_entry_count = 0u;
        any = true;
    }
    return any;
}

static bool _fat32_unlink(const char *path)
{
    FAT32_FILE file;
    if (!path || !fat32_lookup_path(path, &file)) return false;
    /* rmdir(2) comes here too: a directory goes only once it is empty (the
     * Linux layer then tells ENOTEMPTY from other failures). */
    if ((file.attributes & FAT32_ATTR_DIRECTORY) &&
        (file.first_cluster < 2u || !fat32_dir_is_empty(file.first_cluster)))
        return false;

    /* A file that is still open keeps its clusters until it is closed. */
    bool still_open = fat32_orphan_open_handles(&file);
    if (!fat32_delete_entry(&file)) return false;
    if (!still_open) (void)fat32_free_cluster_chain(file.first_cluster);

    char parent[FAT32_PATH_MAX], name[FAT32_PATH_MAX];
    if (fat32_split_parent_and_name(path, parent, sizeof(parent),
                                    name, sizeof(name))) {
        fat32_touch_directory(parent);
    }
    return true;
}

bool fat32_unlink(const char *path) {
    spinlock_lock(&g_fat32_lock);
    bool ret = _fat32_unlink(path);
    spinlock_unlock(&g_fat32_lock);
    return ret;
}

/* ------------------------------------------------------------------ */
/* open handles                                                        */
/* ------------------------------------------------------------------ */

/* A file's id by where its directory entry is (sector, byte offset): what
 * every file reports unless FAT32_FILE.ident says otherwise. 0 for the root
 * directory, which has no entry. */
static uint64_t fat32_slot_ident(const FAT32_FILE *file)
{
    return ((uint64_t)file->dir_entry_sector << 32) | (uint64_t)file->dir_entry_offset;
}

/* Ids handed out in place of a slot's: a low half no entry offset reaches. */
#define FAT32_IDENT_FRESH 0x80000000u
static uint32_t g_fat32_ident_seq;

/* The id for a handle about to be registered on `file`. */
static uint64_t fat32_ident_for(const FAT32_FILE *file)
{
    const uint64_t slot = fat32_slot_ident(file);
    if (slot == 0u) return 0u;
    bool taken = false;
    for (FAT32_FILE *h = g_open_files; h; h = h->open_next) {
        if (!h->orphan && h->dir_entry_sector == file->dir_entry_sector &&
            h->dir_entry_offset == file->dir_entry_offset) {
            return h->ident;        /* the same file, open already */
        }
        if (h->ident == slot) taken = true;
    }
    if (!taken) return slot;
    /* Another file is open under this slot's id: it was renamed away from
     * here, or deleted, while open. Steam's updater renames its running
     * steam.exe to steam.exe.old, deletes that and moves the new steam.exe
     * into the slot the old one had. */
    ++g_fat32_ident_seq;
    return ((uint64_t)g_fat32_ident_seq << 32) | FAT32_IDENT_FRESH;
}

static void _fat32_handle_register(FAT32_FILE *file)
{
    if (file->registered) return;
    file->ident = fat32_ident_for(file);
    file->open_prev = NULL;
    file->open_next = g_open_files;
    if (g_open_files) g_open_files->open_prev = file;
    g_open_files = file;
    file->registered = 1u;
}

void fat32_handle_register(FAT32_FILE *file)
{
    if (!file) return;
    spinlock_lock(&g_fat32_lock);
    _fat32_handle_register(file);
    spinlock_unlock(&g_fat32_lock);
}

bool fat32_handle_release(FAT32_FILE *file)
{
    if (!file) return false;
    bool retired = false;
    spinlock_lock(&g_fat32_lock);
    if (file->registered) {
        if (file->open_prev) file->open_prev->open_next = file->open_next;
        else                 g_open_files = file->open_next;
        if (file->open_next) file->open_next->open_prev = file->open_prev;
        file->open_prev = file->open_next = NULL;
        file->registered = 0u;
        /* An id that is not where the file is now (it moved, or was
         * deleted, or never had its slot's id) goes with its last handle. */
        if (file->ident != 0u &&
            (file->orphan || file->ident != fat32_slot_ident(file))) {
            retired = true;
            for (FAT32_FILE *h = g_open_files; h && retired; h = h->open_next)
                retired = h->ident != file->ident;
        }
        /* The last handle of an unlinked file takes its clusters with it. */
        if (file->orphan && file->first_cluster >= 2u) {
            bool shared = false;
            for (FAT32_FILE *h = g_open_files; h && !shared; h = h->open_next)
                shared = h->orphan && h->first_cluster == file->first_cluster;
            if (!shared) (void)fat32_free_cluster_chain(file->first_cluster);
        }
        file->orphan = 0u;
        file->first_cluster = 0u;
    }
    spinlock_unlock(&g_fat32_lock);
    return retired;
}

/* ------------------------------------------------------------------ */
/* rename                                                              */
/* ------------------------------------------------------------------ */

#define FAT32_ENOENT       (-2)
#define FAT32_EIO          (-5)
#define FAT32_EEXIST       (-17)
#define FAT32_ENOTDIR      (-20)
#define FAT32_EISDIR       (-21)
#define FAT32_EINVAL       (-22)
#define FAT32_ENAMETOOLONG (-36)
#define FAT32_ENOTEMPTY    (-39)

/* The directory a directory sits in, from its ".." entry (0 there means the
 * root). 0 when it cannot be read. */
static uint32_t fat32_dir_parent_cluster(uint32_t dir_cluster)
{
    if (dir_cluster < 2u || dir_cluster == bpb.root_cluster) return bpb.root_cluster;
    uint32_t lba = cluster_to_lba(dir_cluster);
    if (lba == 0u || !disk_read(lba, g_sector_buffer, 1)) return 0u;
    const uint8_t *dotdot = &g_sector_buffer[FAT32_DIR_ENTRY_SIZE];
    if (dotdot[0] != '.' || dotdot[1] != '.') return 0u;
    uint32_t c = ((uint32_t)read_u16(&dotdot[20]) << 16) | read_u16(&dotdot[26]);
    return c < 2u ? bpb.root_cluster : c;
}

/* Whether `dir_cluster` is `ancestor` or lies anywhere below it. */
static bool fat32_dir_is_within(uint32_t dir_cluster, uint32_t ancestor)
{
    uint32_t c = dir_cluster;
    for (uint32_t depth = 0u; depth < 4096u; ++depth) {
        if (c == ancestor) return true;
        if (c < 2u || c == bpb.root_cluster) return false;
        c = fat32_dir_parent_cluster(c);
    }
    return true;   /* a loop on disk: refuse rather than make it worse */
}

static int32_t _fat32_rename(const char *old_path, const char *new_path)
{
    FAT32_FILE src;
    if (!old_path || !new_path || !fat32_lookup_path(old_path, &src)) return FAT32_ENOENT;

    char old_parent[FAT32_PATH_MAX], old_name[FAT32_PATH_MAX];
    char new_parent[FAT32_PATH_MAX], new_name[FAT32_PATH_MAX];
    if (!fat32_split_parent_and_name(old_path, old_parent, sizeof(old_parent),
                                     old_name, sizeof(old_name)) ||
        !fat32_split_parent_and_name(new_path, new_parent, sizeof(new_parent),
                                     new_name, sizeof(new_name)))
        return FAT32_ENOENT;
    if (fat32_strlen(new_name) >= FAT32_MAX_NAME_LEN) return FAT32_ENAMETOOLONG;
    if (new_name[0] == '.' && (new_name[1] == '\0' ||
                               (new_name[1] == '.' && new_name[2] == '\0')))
        return FAT32_EINVAL;

    uint32_t new_parent_cluster = 0u;
    if (!fat32_resolve_directory_cluster(new_parent, &new_parent_cluster)) return FAT32_ENOENT;

    bool src_dir = (src.attributes & FAT32_ATTR_DIRECTORY) != 0u;
    /* A directory cannot be moved into itself or below itself. */
    if (src_dir && src.first_cluster >= 2u &&
        fat32_dir_is_within(new_parent_cluster, src.first_cluster))
        return FAT32_EINVAL;

    FAT32_FILE dst;
    bool dst_exists = fat32_lookup_entry_in_directory(new_parent_cluster, new_name, &dst);
    if (dst_exists && dst.dir_entry_sector == src.dir_entry_sector &&
        dst.dir_entry_offset == src.dir_entry_offset) {
        /* The same entry under another spelling (lookups ignore case): only
         * a change of case is left to do -- or nothing at all. */
        if (string_exact_equal(src.name, new_name)) return 0;
        dst_exists = false;
    }
    if (dst_exists) {
        bool dst_dir = (dst.attributes & FAT32_ATTR_DIRECTORY) != 0u;
        if (src_dir && !dst_dir) return FAT32_ENOTDIR;
        if (!src_dir && dst_dir) return FAT32_EISDIR;
        if (dst_dir && (dst.first_cluster < 2u || !fat32_dir_is_empty(dst.first_cluster)))
            return FAT32_ENOTEMPTY;
    }

    /* The old entry's own bytes, for the times the new one inherits. */
    uint8_t old_entry[FAT32_DIR_ENTRY_SIZE];
    if (!disk_read(src.dir_entry_sector, g_sector_buffer, 1)) return FAT32_EIO;
    memcpy(old_entry, &g_sector_buffer[src.dir_entry_offset], FAT32_DIR_ENTRY_SIZE);

    /* The new entry goes in first: a failure from here on leaves the old
     * name (and whatever the new one named) in place. */
    uint8_t short_name83[11];
    if (!fat32_gen_short_name(new_name, new_parent_cluster, short_name83)) return FAT32_EIO;
    bool    needs_lfn = !fat32_name_fits_short_entry(new_name, NULL);
    uint8_t lfn_count = needs_lfn ? fat32_lfn_count_needed(new_name) : 0u;
    uint32_t first_sector = 0u, short_sector = 0u;
    uint16_t first_offset = 0u, short_offset = 0u;
    if (!fat32_find_consecutive_free(new_parent_cluster, (uint32_t)lfn_count + 1u,
                                     &first_sector, &first_offset))
        return FAT32_EIO;
    if (!fat32_write_entry_sequence(first_sector, first_offset, new_name, short_name83,
                                    src.attributes, src.first_cluster, src.size,
                                    &short_sector, &short_offset))
        return FAT32_EIO;
    /* Keep the creation, access and modification stamps: a rename changes
     * the name, not the file. */
    if (disk_read(short_sector, g_sector_buffer, 1)) {
        uint8_t *e = &g_sector_buffer[short_offset];
        memcpy(&e[13], &old_entry[13], 7u);   /* crt tenth/time/date, acc date */
        memcpy(&e[22], &old_entry[22], 4u);   /* wrt time/date */
        (void)disk_write(short_sector, g_sector_buffer, 1);
    }

    /* What the new name named goes -- its clusters too, unless it is
     * still open, when its last handle frees them. */
    if (dst_exists) {
        bool still_open = fat32_orphan_open_handles(&dst);
        (void)fat32_delete_entry(&dst);
        if (!still_open) (void)fat32_free_cluster_chain(dst.first_cluster);
    }
    /* The old name goes; its clusters now belong to the new entry. */
    if (!fat32_delete_entry(&src)) return FAT32_EIO;

    /* A directory that changed parents points its ".." at the new one. */
    if (src_dir && src.first_cluster >= 2u && src.dir_cluster != new_parent_cluster) {
        uint32_t lba = cluster_to_lba(src.first_cluster);
        if (lba != 0u && disk_read(lba, g_sector_buffer, 1) &&
            g_sector_buffer[FAT32_DIR_ENTRY_SIZE] == '.' &&
            g_sector_buffer[FAT32_DIR_ENTRY_SIZE + 1u] == '.') {
            fat32_write_cluster_to_entry(&g_sector_buffer[FAT32_DIR_ENTRY_SIZE],
                new_parent_cluster == bpb.root_cluster ? 0u : new_parent_cluster);
            (void)disk_write(lba, g_sector_buffer, 1);
        }
    }

    /* Every open handle of the entry now finds it under its new name. */
    for (FAT32_FILE *h = g_open_files; h; h = h->open_next) {
        if (h->dir_entry_sector != src.dir_entry_sector ||
            h->dir_entry_offset != src.dir_entry_offset) continue;
        h->dir_entry_sector = short_sector;
        h->dir_entry_offset = short_offset;
        h->lfn_entry_count  = lfn_count;
        h->dir_cluster      = new_parent_cluster;
        string_copy_limit(h->name, sizeof(h->name), new_name);
    }

    fat32_touch_directory(old_parent);
    if (!string_case_equal(old_parent, new_parent)) fat32_touch_directory(new_parent);
    return 0;
}

int32_t fat32_rename(const char *old_path, const char *new_path)
{
    spinlock_lock(&g_fat32_lock);
    int32_t ret = _fat32_rename(old_path, new_path);
    spinlock_unlock(&g_fat32_lock);
    return ret;
}

/* ------------------------------------------------------------------ */
/* symbolic links (Minshall+French "XSym" files)                       */
/* ------------------------------------------------------------------ */

/* MD5 (RFC 1321), only for the checksum line of a link file. */
typedef struct { uint32_t a, b, c, d; } fat32_md5_t;

static uint32_t fat32_md5_rol(uint32_t x, uint32_t n) { return (x << n) | (x >> (32u - n)); }

static void fat32_md5_block(fat32_md5_t *h, const uint8_t blk[64])
{
    static const uint32_t K[64] = {
        0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu, 0xf57c0fafu, 0x4787c62au,
        0xa8304613u, 0xfd469501u, 0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
        0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u, 0xf61e2562u, 0xc040b340u,
        0x265e5a51u, 0xe9b6c7aau, 0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
        0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu, 0xa9e3e905u, 0xfcefa3f8u,
        0x676f02d9u, 0x8d2a4c8au, 0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
        0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u, 0x289b7ec6u, 0xeaa127fau,
        0xd4ef3085u, 0x04881d05u, 0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
        0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u, 0x655b59c3u, 0x8f0ccc92u,
        0xffeff47du, 0x85845dd1u, 0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
        0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u,
    };
    static const uint8_t R[16] = { 7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21 };
    uint32_t m[16];
    for (uint32_t i = 0u; i < 16u; ++i) m[i] = read_u32(&blk[i * 4u]);
    uint32_t a = h->a, b = h->b, c = h->c, d = h->d;
    for (uint32_t i = 0u; i < 64u; ++i) {
        uint32_t f, g;
        if (i < 16u)      { f = (b & c) | (~b & d); g = i; }
        else if (i < 32u) { f = (d & b) | (~d & c); g = (5u * i + 1u) & 15u; }
        else if (i < 48u) { f = b ^ c ^ d;          g = (3u * i + 5u) & 15u; }
        else              { f = c ^ (b | ~d);       g = (7u * i) & 15u; }
        uint32_t t = d;
        d = c;
        c = b;
        b = b + fat32_md5_rol(a + f + K[i] + m[g], R[(i / 16u) * 4u + (i & 3u)]);
        a = t;
    }
    h->a += a; h->b += b; h->c += c; h->d += d;
}

/* The lower-case hex MD5 of `len` bytes at `data` into out[32]. */
static void fat32_md5_hex(const uint8_t *data, uint32_t len, char out[32])
{
    fat32_md5_t h = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u };
    uint8_t blk[64];
    uint32_t done = 0u;
    while (len - done >= 64u) { fat32_md5_block(&h, data + done); done += 64u; }
    uint32_t rest = len - done;
    memset(blk, 0, sizeof(blk));
    memcpy(blk, data + done, rest);
    blk[rest] = 0x80u;
    if (rest >= 56u) { fat32_md5_block(&h, blk); memset(blk, 0, sizeof(blk)); }
    uint64_t bits = (uint64_t)len * 8u;
    for (uint32_t i = 0u; i < 8u; ++i) blk[56u + i] = (uint8_t)(bits >> (8u * i));
    fat32_md5_block(&h, blk);
    const uint32_t words[4] = { h.a, h.b, h.c, h.d };
    static const char hexd[] = "0123456789abcdef";
    for (uint32_t w = 0u; w < 4u; ++w)
        for (uint32_t i = 0u; i < 4u; ++i) {
            uint8_t byte = (uint8_t)(words[w] >> (8u * i));
            out[w * 8u + i * 2u]      = hexd[byte >> 4];
            out[w * 8u + i * 2u + 1u] = hexd[byte & 15u];
        }
}

/* Layout of the link file: "XSym\n" "%04u\n" "<md5 hex>\n" target "\n",
 * padded with spaces to FAT32_SYMLINK_FILE_SIZE. */
#define FAT32_SYMLINK_LEN_OFFSET  5u
#define FAT32_SYMLINK_MD5_OFFSET  10u
#define FAT32_SYMLINK_LINK_OFFSET 43u

static bool _fat32_symlink(const char *target, const char *linkpath)
{
    uint32_t tlen = target ? fat32_strlen(target) : 0u;
    if (tlen == 0u || tlen > FAT32_SYMLINK_TARGET_MAX || !linkpath) return false;

    FAT32_FILE file;
    if (fat32_lookup_path(linkpath, &file)) return false;   /* EEXIST */
    if (!_fat32_creat(linkpath) || !fat32_lookup_path(linkpath, &file)) return false;

    static uint8_t buf[FAT32_SYMLINK_FILE_SIZE];
    memset(buf, ' ', sizeof(buf));
    memcpy(buf, "XSym\n", 5u);
    buf[FAT32_SYMLINK_LEN_OFFSET + 0u] = (uint8_t)('0' + (tlen / 1000u) % 10u);
    buf[FAT32_SYMLINK_LEN_OFFSET + 1u] = (uint8_t)('0' + (tlen / 100u) % 10u);
    buf[FAT32_SYMLINK_LEN_OFFSET + 2u] = (uint8_t)('0' + (tlen / 10u) % 10u);
    buf[FAT32_SYMLINK_LEN_OFFSET + 3u] = (uint8_t)('0' + tlen % 10u);
    buf[FAT32_SYMLINK_LEN_OFFSET + 4u] = '\n';
    fat32_md5_hex((const uint8_t *)target, tlen, (char *)&buf[FAT32_SYMLINK_MD5_OFFSET]);
    buf[FAT32_SYMLINK_MD5_OFFSET + 32u] = '\n';
    memcpy(&buf[FAT32_SYMLINK_LINK_OFFSET], target, tlen);
    if (FAT32_SYMLINK_LINK_OFFSET + tlen < sizeof(buf))
        buf[FAT32_SYMLINK_LINK_OFFSET + tlen] = '\n';

    if (_fat32_write_at(&file, 0u, buf, (uint32_t)sizeof(buf))) return true;
    (void)fat32_free_cluster_chain(file.first_cluster);
    (void)fat32_delete_entry(&file);
    return false;
}

bool fat32_symlink(const char *target, const char *linkpath)
{
    spinlock_lock(&g_fat32_lock);
    bool ret = _fat32_symlink(target, linkpath);
    spinlock_unlock(&g_fat32_lock);
    return ret;
}

int32_t fat32_readlink(const char *path, char *buf, uint32_t size)
{
    if (!path || !buf) return -1;
    FAT32_FILE file;
    spinlock_lock(&g_fat32_lock);
    bool found = fat32_lookup_path(path, &file);
    spinlock_unlock(&g_fat32_lock);
    /* The size alone rules out almost every file without reading it. */
    if (!found || (file.attributes & FAT32_ATTR_DIRECTORY) ||
        file.size != FAT32_SYMLINK_FILE_SIZE)
        return -1;

    uint8_t data[FAT32_SYMLINK_FILE_SIZE];
    if (!fat32_read_at(&file, 0u, data, (uint32_t)sizeof(data))) return -1;
    if (memcmp(data, "XSym\n", 5u) != 0 || data[FAT32_SYMLINK_LEN_OFFSET + 4u] != '\n' ||
        data[FAT32_SYMLINK_MD5_OFFSET + 32u] != '\n')
        return -1;
    uint32_t tlen = 0u;
    for (uint32_t i = 0u; i < 4u; ++i) {
        uint8_t ch = data[FAT32_SYMLINK_LEN_OFFSET + i];
        if (ch < '0' || ch > '9') return -1;
        tlen = tlen * 10u + (uint32_t)(ch - '0');
    }
    if (tlen == 0u || tlen > FAT32_SYMLINK_TARGET_MAX) return -1;
    char md5[32];
    fat32_md5_hex(&data[FAT32_SYMLINK_LINK_OFFSET], tlen, md5);
    if (memcmp(md5, &data[FAT32_SYMLINK_MD5_OFFSET], 32u) != 0) return -1;

    uint32_t n = tlen < size ? tlen : size;
    memcpy(buf, &data[FAT32_SYMLINK_LINK_OFFSET], n);
    return (int32_t)tlen;
}

static void _fat32_list_root_files(void) {
    uint32_t cluster = bpb.root_cluster;
    char     lfn_name[FAT32_MAX_NAME_LEN];
    int      lfn_valid = 0;
    memset(lfn_name, 0, sizeof(lfn_name));
    uint32_t max_clusters = fat32_total_clusters();

    for (uint32_t c = 0u; c < max_clusters; ++c) {
        uint32_t lba = cluster_to_lba(cluster);
        if (!lba) return;

        for (uint8_t sec = 0u; sec < bpb.sectors_per_cluster; ++sec) {
            if (!disk_read(lba + sec, g_sector_buffer, 1)) return;

            for (uint32_t i = 0u; i < bpb.bytes_per_sector; i += FAT32_DIR_ENTRY_SIZE) {
                uint8_t first = g_sector_buffer[i];
                if (first == 0x00u) return;
                if (first == 0xE5u) { lfn_valid = 0; memset(lfn_name, 0, sizeof(lfn_name)); continue; }

                uint8_t attr = g_sector_buffer[i + 11];
                if (attr == FAT32_ATTR_LFN) {
                    uint8_t seq   = g_sector_buffer[i];
                    uint8_t order = seq & 0x1Fu;
                    if (order == 0u || order > FAT32_MAX_LFN_ORDER) {
                        lfn_valid = 0; memset(lfn_name, 0, sizeof(lfn_name)); continue;
                    }
                    if (seq & 0x40u) { memset(lfn_name, 0, sizeof(lfn_name)); lfn_valid = 1; }
                    if (!lfn_valid ||
                        !fat32_decode_lfn_entry(&g_sector_buffer[i], lfn_name, sizeof(lfn_name))) {
                        lfn_valid = 0; memset(lfn_name, 0, sizeof(lfn_name));
                    }
                    continue;
                }
                if (attr & FAT32_ATTR_VOLUME_ID) { lfn_valid = 0; memset(lfn_name, 0, sizeof(lfn_name)); continue; }

                char short_name[13];
                fat32_short_name_to_string(&g_sector_buffer[i], short_name);

                lfn_valid = 0;
                memset(lfn_name, 0, sizeof(lfn_name));
            }
        }
        uint32_t next = fat_get_next_cluster(cluster);
        if (next < 2u || next >= 0x0FFFFFF8u) break;
        cluster = next;
    }
}

void fat32_list_root_files(void) {
    spinlock_lock(&g_fat32_lock);
    _fat32_list_root_files();
    spinlock_unlock(&g_fat32_lock);
}

static int32_t _fat32_opendir(const char *path)
{
    uint32_t directory_cluster = 0u;
    if (!fat32_resolve_directory_cluster(path ? path : "/", &directory_cluster)) return -1;
    for (int32_t i = 0; i < FAT32_DIR_HANDLE_MAX; ++i) {
        if (!g_dir_handles[i].used) {
            g_dir_handles[i].used              = 1u;
            g_dir_handles[i].directory_cluster = directory_cluster;
            g_dir_handles[i].current_cluster   = directory_cluster;
            g_dir_handles[i].entry_offset      = 0u;
            return i;
        }
    }
    return -1;
}

int32_t fat32_opendir(const char *path) {
    spinlock_lock(&g_fat32_lock);
    int32_t ret = _fat32_opendir(path);
    spinlock_unlock(&g_fat32_lock);
    return ret;
}

static int32_t _fat32_readdir(int32_t dir_handle, FAT32_DIRENT *out_entry)
{
    if (dir_handle < 0 || dir_handle >= FAT32_DIR_HANDLE_MAX || !out_entry) return -1;
    fat32_dir_handle_t *h = &g_dir_handles[dir_handle];
    if (!h->used || h->current_cluster < 2u) return -1;

    uint32_t cluster_size = fat32_cluster_size_bytes();
    if (cluster_size == 0u) return -1;

    char lfn_name[FAT32_MAX_NAME_LEN];
    int  lfn_valid = 0;
    uint8_t lfn_entry_count = 0u;
    uint8_t lfn_expected_order = 0u;
    uint8_t lfn_expected_checksum = 0u;
    memset(lfn_name, 0, sizeof(lfn_name));

    while (1) {
        if (h->entry_offset >= cluster_size) {
            uint32_t next = fat_get_next_cluster(h->current_cluster);
            if (next < 2u || next >= FAT32_EOC_MARKER) return 0;
            h->current_cluster = next;
            h->entry_offset    = 0u;
        }

        uint32_t lba = cluster_to_lba(h->current_cluster);
        if (lba == 0u) return -1;

        uint32_t sec = h->entry_offset / bpb.bytes_per_sector;
        uint32_t off = h->entry_offset % bpb.bytes_per_sector;
        h->entry_offset += FAT32_DIR_ENTRY_SIZE;

        if (!disk_read(lba + sec, g_sector_buffer, 1)) return -1;

        const uint8_t *entry = &g_sector_buffer[off];
        uint8_t first = entry[0];

        if (first == 0x00u) return 0;
        if (first == 0xE5u) {
            lfn_valid = 0;
            lfn_entry_count = 0u;
            lfn_expected_order = 0u;
            lfn_expected_checksum = 0u;
            memset(lfn_name, 0, sizeof(lfn_name));
            continue;
        }

        uint8_t attr = entry[11];
        if (attr == FAT32_ATTR_LFN) {
            uint8_t seq = entry[0];
            uint8_t order = seq & 0x1Fu;
            uint8_t checksum = entry[13];
            if (order == 0u || order > FAT32_MAX_LFN_ORDER) {
                lfn_valid = 0;
                lfn_entry_count = 0u;
                lfn_expected_order = 0u;
                lfn_expected_checksum = 0u;
                memset(lfn_name, 0, sizeof(lfn_name));
                continue;
            }
            if ((seq & 0x40u) != 0u) {
                lfn_valid = 1;
                lfn_entry_count = 0u;
                lfn_expected_order = order;
                lfn_expected_checksum = checksum;
                memset(lfn_name, 0, sizeof(lfn_name));
            } else if (!lfn_valid ||
                       lfn_expected_order == 0u ||
                       (uint8_t)(order + 1u) != lfn_expected_order ||
                       checksum != lfn_expected_checksum) {
                lfn_valid = 0;
                lfn_entry_count = 0u;
                lfn_expected_order = 0u;
                lfn_expected_checksum = 0u;
                memset(lfn_name, 0, sizeof(lfn_name));
                continue;
            } else {
                lfn_expected_order = order;
            }

            if (!lfn_valid || !fat32_decode_lfn_entry(entry, lfn_name, sizeof(lfn_name))) {
                lfn_valid = 0;
                lfn_entry_count = 0u;
                lfn_expected_order = 0u;
                lfn_expected_checksum = 0u;
                memset(lfn_name, 0, sizeof(lfn_name));
            } else if (lfn_entry_count < 0xFFu) {
                ++lfn_entry_count;
            }
            continue;
        }
        if (attr & FAT32_ATTR_VOLUME_ID) {
            lfn_valid = 0;
            lfn_entry_count = 0u;
            lfn_expected_order = 0u;
            lfn_expected_checksum = 0u;
            memset(lfn_name, 0, sizeof(lfn_name));
            continue;
        }

        char short_name[13];
        fat32_short_name_to_string(entry, short_name);
        uint8_t short_checksum = fat32_lfn_checksum(entry);
        const char *candidate =
            (lfn_valid && lfn_name[0] != '\0' &&
             lfn_expected_order == 1u &&
             lfn_entry_count > 0u &&
             short_checksum == lfn_expected_checksum)
                ? lfn_name
                : short_name;

        if ((candidate[0] == '.' && candidate[1] == '\0') ||
            (candidate[0] == '.' && candidate[1] == '.' && candidate[2] == '\0')) {
            lfn_valid = 0;
            lfn_entry_count = 0u;
            lfn_expected_order = 0u;
            lfn_expected_checksum = 0u;
            memset(lfn_name, 0, sizeof(lfn_name));
            continue;
        }

        /* Copy before anything else touches lfn_name: `candidate` may point
         * into it. (The state used to be cleared first, which returned an
         * empty name for every entry that has a long name.) */
        string_copy_limit(out_entry->name, sizeof(out_entry->name), candidate);
        out_entry->attributes   = attr;
        out_entry->size         = read_u32(&entry[28]);
        out_entry->first_cluster = ((uint32_t)read_u16(&entry[20]) << 16) | read_u16(&entry[26]);
        return 1;
    }
}

int32_t fat32_readdir(int32_t dir_handle, FAT32_DIRENT *out_entry) {
    spinlock_lock(&g_fat32_lock);
    int32_t ret = _fat32_readdir(dir_handle, out_entry);
    spinlock_unlock(&g_fat32_lock);
    return ret;
}

static int32_t _fat32_closedir(int32_t dir_handle)
{
    if (dir_handle < 0 || dir_handle >= FAT32_DIR_HANDLE_MAX) return -1;
    memset(&g_dir_handles[dir_handle], 0, sizeof(g_dir_handles[dir_handle]));
    return 0;
}

int32_t fat32_closedir(int32_t dir_handle) {
    spinlock_lock(&g_fat32_lock);
    int32_t ret = _fat32_closedir(dir_handle);
    spinlock_unlock(&g_fat32_lock);
    return ret;
}

void fat32_set_case_sensitive_lookup(bool enabled) { g_case_sensitive_lookup = enabled; }
bool fat32_get_case_sensitive_lookup(void)          { return g_case_sensitive_lookup; }

#ifdef IMPLUS_DRIVER_MODULE

/* ---- fs_module_ops_t shims: opaque void *handle == FAT32_FILE *, and
 * FAT32_DIRENT -> vfs_dirent_t (directory bit from the FAT attribute
 * byte). ---- */

static bool fat32_ops_find_file(const char *path, void *handle,
                                uint64_t *out_id, uint32_t *out_size)
{
    FAT32_FILE *file = (FAT32_FILE *)handle;
    if (!fat32_find_file(path, file)) {
        return false;
    }
    /* Per-file identity: the on-disk location of the file's directory
     * entry (sector + byte offset within it), which is unique per file and
     * the same for every open of it -- unless the file, or one that was in
     * its slot, is open across a rename or unlink (FAT32_FILE.ident).
     *
     * NOT the handle pointer this used to return. The Linux compat layer maps
     * this to st_ino, and glibc's ld.so treats two objects with the same
     * (st_dev, st_ino) as *the same shared object*: it keeps the first link
     * map and just adds the second name as an alias, never loading the file.
     * The bridge malloc()s a fresh handle per open and free()s it on close, so
     * recycled heap addresses made unrelated libraries collide -- on a FAT32
     * root, LD_PRELOAD=libgbm.so.1 (loaded first) swallowed libc.so.6, and
     * Xorg died with "no version information available (required by Xorg)"
     * followed by "undefined symbol: stderr, version GLIBC_2.2.5". ISO9660 and
     * UDF always returned a real on-disk identity (extent/FE LBA), which is
     * why this only ever reproduced off the installed disk and never from the
     * ISO LiveCD under QEMU. (The boot images are FAT32 themselves now.)
     *
     * FileMap's shared page cache keys on this too; the VFS tells it when
     * the file behind an id changes or goes away (vfs_set_content_watch()),
     * since a new file can be given a deleted one's directory entry; and the
     * bridge tells it when an id a moved or deleted file kept is retired
     * (fat32_handle_release()).
     *
     * first_cluster would not do: it is 0 for every empty file. The directory
     * entry location is unique even for those, and fat32_find_file() leaves
     * dir_entry_sector == 0 only for a file it did not find. */
    /* The handle is the bridge's until its release hook: on the list so a
     * rename can move it along with its entry. */
    file->registered = 0u;
    file->orphan = 0u;
    fat32_handle_register(file);
    *out_id = file->ident;
    *out_size = file->size;
    return true;
}

static bool fat32_ops_release_id(void *handle)
{
    return fat32_handle_release((FAT32_FILE *)handle);
}

/* One volume is mounted: path and handle do not matter. */
static bool fat32_ops_get_space(const char *path, void *handle,
                                uint64_t *total_bytes, uint64_t *free_bytes)
{
    (void)path;
    (void)handle;
    return fat32_get_space(total_bytes, free_bytes);
}

static bool fat32_ops_get_times(const char *path, void *handle,
                                vfs_times_t *out)
{
    if (handle != NULL) {
        return fat32_file_times((const FAT32_FILE *)handle, out);
    }
    if (path == NULL) {
        return false;
    }
    FAT32_FILE node;
    spinlock_lock(&g_fat32_lock);
    bool found = fat32_lookup_path(path, &node);
    spinlock_unlock(&g_fat32_lock);
    return found && fat32_file_times(&node, out);
}

static bool fat32_ops_set_times(const char *path, void *handle,
                                const vfs_timespec_t *atime,
                                const vfs_timespec_t *mtime)
{
    FAT32_FILE node;
    FAT32_FILE *file = (FAT32_FILE *)handle;
    spinlock_lock(&g_fat32_lock);
    bool ok;
    if (file != NULL) {
        ok = fat32_apply_times(file, atime, mtime);
    } else {
        ok = path != NULL && fat32_lookup_path(path, &node) &&
             fat32_apply_times(&node, atime, mtime);
    }
    spinlock_unlock(&g_fat32_lock);
    return ok;
}

static bool fat32_ops_read_file(void *handle, uint8_t *buffer)
{
    return fat32_read_file((FAT32_FILE *)handle, buffer);
}

static bool fat32_ops_write_file(void *handle, const uint8_t *buffer)
{
    return fat32_write_file((FAT32_FILE *)handle, buffer);
}

static bool fat32_ops_read_at(void *handle, uint32_t offset,
                              uint8_t *buffer, uint32_t size)
{
    return fat32_read_at((FAT32_FILE *)handle, offset, buffer, size);
}

static bool fat32_ops_write_at(void *handle, uint32_t offset,
                               const uint8_t *buffer, uint32_t size)
{
    return fat32_write_at((FAT32_FILE *)handle, offset, buffer, size);
}

static bool fat32_ops_truncate(void *handle, uint32_t new_size)
{
    return fat32_truncate((FAT32_FILE *)handle, new_size);
}

static uint32_t fat32_ops_get_file_size(void *handle)
{
    return fat32_get_file_size((FAT32_FILE *)handle);
}

static int32_t fat32_ops_readdir(int32_t handle, vfs_dirent_t *out_entry)
{
    FAT32_DIRENT dirent;
    memset(&dirent, 0, sizeof(dirent));
    int32_t result = fat32_readdir(handle, &dirent);
    if (result <= 0) {
        return result;
    }
    fs_dirent_set_name(out_entry, dirent.name);
    out_entry->size = dirent.size;
    out_entry->is_directory = (dirent.attributes & 0x10u) != 0u;
    return result;
}

/* Probe for FAT32/FAT16/FAT12 at the given partition LBA.
 * The read_sector callback reads one 512-byte sector from the device. */
static bool fat32_probe_media(bool (*read_sector)(uint64_t lba, uint8_t *buffer),
                              uint64_t partition_lba)
{
    if (!read_sector) return false;

    uint8_t buffer[512];
    if (!read_sector(partition_lba, buffer)) {
        return false;
    }

    /* Check boot signature */
    if (buffer[510] != 0x55u || buffer[511] != 0xAAu) {
        return false;
    }

    /* Check for FAT32/FAT16/FAT12 BPB signature */
    if (memcmp(buffer + 82, "FAT32   ", 8) == 0) return true;
    if (memcmp(buffer + 54, "FAT16   ", 8) == 0) return true;
    if (memcmp(buffer + 54, "FAT12   ", 8) == 0) return true;

    return false;
}

static const fs_module_ops_t g_fat32_driver = {
    .fs_type            = "fat32",
    .media_kind         = VFS_MEDIA_KIND_DISK,
    .handle_size        = (uint32_t)sizeof(FAT32_FILE),
    .init               = fat32_init,
    .find_file          = fat32_ops_find_file,
    .read_file          = fat32_ops_read_file,
    .write_file         = fat32_ops_write_file,
    .read_at            = fat32_ops_read_at,
    .write_at           = fat32_ops_write_at,
    .truncate           = fat32_ops_truncate,
    .get_file_size      = fat32_ops_get_file_size,
    .creat              = fat32_creat,
    .mkdir              = fat32_mkdir,
    .unlink             = fat32_unlink,
    .opendir            = fat32_opendir,
    .readdir            = fat32_ops_readdir,
    .closedir           = fat32_closedir,
    .list_root          = fat32_list_root_files,
    .set_case_sensitive = fat32_set_case_sensitive_lookup,
    .get_case_sensitive = fat32_get_case_sensitive_lookup,
    .probe_media        = fat32_probe_media,
    .get_times          = fat32_ops_get_times,
    .set_times          = fat32_ops_set_times,
    .release_id         = fat32_ops_release_id,
    .get_space          = fat32_ops_get_space,
    .symlink            = fat32_symlink,
    .readlink           = fat32_readlink,
    .rename             = fat32_rename,
};

static void fat32_driver_shutdown(void)
{
    g_driver_api = NULL;
    g_case_sensitive_lookup = false;
    g_cached_fat_sector = 0xFFFFFFFFu;
}

static const driver_module_descriptor_t g_fat32_module = {
    .magic = DRIVER_DESCRIPTOR_MAGIC,
    .version = DRIVER_DESCRIPTOR_VERSION,
    .kind = DEVICE_TYPE_FILESYSTEM,
    .load_priority = 100u,
    .deps = { NULL },
    .driver_api = &g_fat32_driver,
    .shutdown = fat32_driver_shutdown,
};

#undef hal_cpu_pause
#undef hal_cpu_save_interrupts
#undef hal_cpu_restore_interrupts
#undef disk_read
#undef disk_write
#undef disk_get_partition_lba
#undef memset
#undef memcpy

const driver_module_descriptor_t *driver_module_init(const driver_binary_t *api)
{
    if (!api) return NULL;
    
    if (!api->disk_read || !api->disk_write || !api->disk_get_partition_lba ||
         !api->memset || !api->memcpy)
        return NULL;
    
    g_driver_api = api;
    spinlock_init(&g_fat32_lock);
    
    return &g_fat32_module;
}
#endif
