#pragma once

/*
 * SharedFile -- mmap(MAP_SHARED) of a file on a disk filesystem.
 *
 * Every writable shared mapping of one file, in whatever process, maps the
 * same physical pages, so a store through one is seen through all of them at
 * once, and by read() on any descriptor of the file; a write() shows up in
 * the mappings. Changed pages go back to the file on msync(), when a mapping
 * goes away (munmap, MAP_FIXED on top of it, execve, exit -- also by a
 * signal) and at the latest with the last one. (tmpfs files and memfds have
 * their own shared pages, vfs_driver_t::share_map; this is for the rest.)
 *
 * Before, such a mapping was a private copy made at mmap() time, written
 * back on munmap() only. Windows programs under Wine share memory through
 * named sections of files in the user's profile: WinINet's cache index
 * (index.dat) is one. The process that created it wrote the header into its
 * own copy and others read a file full of zeros; since Wine puts a fixed
 * PROT_NONE mapping over a view instead of calling munmap(), the header
 * never reached the disk either. The next program to open the index found it
 * broken, could not replace it while others had it open, and recursed until
 * its stack ran out -- Steam's updater, on its first start.
 *
 * What stays different from Linux: a child made by fork() gets copies of the
 * pages (both architectures copy shared mappings on fork), and a read-only
 * MAP_SHARED mapping joins in only when a writable one exists already.
 */

#include <stdint.h>

/* Map [offset, offset + length) of the file `fd` names for the calling
 * process: at `addr`, whose old contents the caller has disposed of, or where
 * there is room when `addr` is 0. A mapping that is not `writable` succeeds
 * only if the file already has shared pages. Returns the address, or NULL
 * when this file cannot be shared (or there is no memory) and the caller has
 * to make do with a copy. */
void *shared_file_mmap(int32_t fd, uint64_t addr, uint64_t offset,
                       uint64_t length, int writable);

/* mremap(MREMAP_MAYMOVE) of a mapping made by shared_file_mmap(): the same
 * file range, `new_length` long, somewhere else, and the old mapping gone.
 * NULL when [addr, addr + old_length) is not one (or there is no memory). */
void *shared_file_mremap(uint64_t addr, uint64_t old_length, uint64_t new_length);

/* msync(): write back the files the calling process has mapped inside
 * [addr, addr + length). */
void shared_file_msync(uint64_t addr, uint64_t length);

/* To be called after mappings went away (shared_memory_unmap_range(),
 * shared_memory_replace_range(), shared_memory_cleanup_process()), with no
 * lock held: writes those files back, and lets go of the ones nobody maps
 * any more. Costs nothing while no file is shared. */
void shared_file_unmapped(void);

/* Files with shared pages right now (diagnostics). */
uint32_t shared_file_count(void);
