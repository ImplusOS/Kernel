#pragma once

/*
 * File timestamps as the VFS hands them around (vfs_driver_t::get_times /
 * ::set_times, fs_module_ops_t::get_times / ::set_times, vfs_get_times()).
 * Kept apart from vfs_types.h for the same reason vfs_file.h is: a
 * freestanding filesystem driver module includes it through
 * fs_module_ops.h and must not pull in the kernel's Mutex/Spinlock headers.
 */

#include <stdint.h>

/* A point in time: seconds and nanoseconds since 1970-01-01 00:00:00 UTC. */
typedef struct {
    int64_t  sec;
    uint32_t nsec;
} vfs_timespec_t;

/* vfs_times_t.flags: btime holds a real creation time. */
#define VFS_TIMES_HAS_BTIME 0x1u

typedef struct {
    vfs_timespec_t atime;   /* last read of the content */
    vfs_timespec_t mtime;   /* last change of the content */
    vfs_timespec_t ctime;   /* last change of the content or the metadata */
    vfs_timespec_t btime;   /* creation, iff flags & VFS_TIMES_HAS_BTIME */
    uint32_t       flags;
} vfs_times_t;

/* -1 / 0 / 1 as a is earlier than / equal to / later than b. */
static inline int vfs_timespec_cmp(const vfs_timespec_t *a,
                                   const vfs_timespec_t *b)
{
    if (a->sec != b->sec) {
        return a->sec < b->sec ? -1 : 1;
    }
    if (a->nsec != b->nsec) {
        return a->nsec < b->nsec ? -1 : 1;
    }
    return 0;
}

/* Days from 1970-01-01 to a proleptic Gregorian date (month 1-12, day 1-31),
 * and back. The filesystems that store calendar dates rather than a count
 * of seconds (UDF, ISO9660, FAT) convert with these; driver modules have no
 * libc to do it for them. H. Hinnant's days_from_civil / civil_from_days. */
static inline int64_t vfs_days_from_civil(int64_t year, uint32_t month,
                                          uint32_t day)
{
    year -= month <= 2u ? 1 : 0;
    int64_t era = (year >= 0 ? year : year - 399) / 400;
    uint32_t yoe = (uint32_t)(year - era * 400);
    uint32_t doy = (153u * (month > 2u ? month - 3u : month + 9u) + 2u) / 5u +
                   day - 1u;
    uint32_t doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static inline void vfs_civil_from_days(int64_t days, int64_t *year,
                                       uint32_t *month, uint32_t *day)
{
    days += 719468;
    int64_t era = (days >= 0 ? days : days - 146096) / 146097;
    uint32_t doe = (uint32_t)(days - era * 146097);
    uint32_t yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    uint32_t doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    uint32_t mp = (5u * doy + 2u) / 153u;
    *day = doy - (153u * mp + 2u) / 5u + 1u;
    *month = mp < 10u ? mp + 3u : mp - 9u;
    *year = (int64_t)yoe + era * 400 + (*month <= 2u ? 1 : 0);
}
