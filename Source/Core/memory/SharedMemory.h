#pragma once

#include <stdint.h>

int32_t shared_memory_create(uint32_t size);
int32_t shared_memory_grant(int32_t handle, int32_t pid);
void *shared_memory_map(int32_t handle);

/* As shared_memory_map(), but always returns a fresh mapping of the same
 * pages rather than aliasing one this address space already has. mmap(2)
 * semantics -- see the note on shared_memory_map_ex(). */
void *shared_memory_map_new(int32_t handle);
int32_t shared_memory_unmap(int32_t handle, void *address);

/* mmap(MAP_SHARED | MAP_FIXED): map `length` bytes of the object starting at
 * byte `offset` (page aligned) at the fixed user `address`, replacing
 * whatever the range held. Returns `address`, or NULL. */
void *shared_memory_map_fixed(int32_t handle, uint64_t address,
                              uint64_t offset, uint64_t length);
int32_t shared_memory_close(int32_t handle);

/* Release whatever shared-memory mapping the calling address space holds at
 * `address`, whichever object it belongs to. Returns 1 if one was found and
 * released, 0 if `address` is not the start of a shared mapping.
 *
 * munmap(2) names an address, not a handle, so the Linux ABI has no handle to
 * pass to shared_memory_unmap(). Without this, munmap() of a shared region
 * freed the address range through the plain user allocator while the object
 * still recorded a mapping there -- and the next map of that object handed
 * back the stale address, by then owned by some other allocation. */
int shared_memory_unmap_any(void *address);

/* As shared_memory_unmap_any(), but releases every mapping of the calling
 * address space that intersects [address, address + length). munmap(2) names
 * a range, and allocators coalesce neighbouring regions before unmapping
 * them, so matching only the exact start address left mappings behind and
 * let the next allocation at that range fight over the page tables. A
 * length of 0 keeps the exact-address behaviour shmdt(2) needs.
 *
 * A mapping shared_memory_map() placed goes whole, its address range with it
 * (SHARED_MEMORY_UNMAPPED_OWN: by the time this returns another thread may
 * have been given that range, so the caller must not touch it again). One at
 * an address the caller chose loses the part in the range and no more
 * (SHARED_MEMORY_UNMAPPED_FIXED); the range itself is the caller's to free. */
#define SHARED_MEMORY_UNMAPPED_FIXED 1
#define SHARED_MEMORY_UNMAPPED_OWN   2
int shared_memory_unmap_range(void *address, uint64_t length);

/* A new mapping is about to take [address, address + length) over
 * (MAP_FIXED): release what shared_memory_map_fixed() mapped there. Wine
 * gives up a view inside its reserved address space exactly this way, with
 * a PROT_NONE mapping on top rather than munmap(). Left on record, the old
 * mapping kept its object alive, and the next munmap() that touched any of
 * it tore down page-table entries that belonged to something else by then. */
int shared_memory_replace_range(uint64_t address, uint64_t length);

/* 1 if `addr` lies inside a shared-memory object this address space has
 * mapped. Shared pages are not private anonymous memory, so
 * madvise(MADV_DONTNEED) must leave them alone. */
int shared_memory_addr_is_mapped(uint64_t addr);

/* A process-independent identity for a user address inside a shared-memory
 * mapping of the calling process (object + offset), or 0 when the address is
 * not in one. Shared (non-PRIVATE) futexes are keyed on this so that a waiter
 * and a waker in different processes -- which map the object at different
 * addresses -- find each other. */
uint64_t shared_memory_addr_key(uint64_t addr);

void shared_memory_cleanup_process(int32_t pid);

/* Bump the reference count on an existing object without mapping it. Used
 * when an fd that owns a share (e.g. a memfd backed by shared memory) is
 * duplicated, so the object outlives the first close(). Any caller. */
int32_t shared_memory_addref(int32_t handle);

/* Drop a reference taken by shared_memory_addref()/shared_memory_map()'s
 * bookkeeping from a process that is NOT the owner (the owner uses
 * shared_memory_close()). Destroys the object when the count hits zero.
 * Used by the SCM_RIGHTS receiver's fd close path. */
int32_t shared_memory_release(int32_t handle);

/* Size in bytes of the object behind `handle`, or 0 if unknown/invalid. */
uint32_t shared_memory_size(int32_t handle);

/* Number of shared-memory objects currently in use (diagnostics). */
uint32_t shared_memory_object_count(void);

/* Diagnostics: pages held by all shared-memory objects. Unlocked. */
uint64_t shared_memory_debug_pages(void);

/* Number of mappings the object behind `handle` has in this address space
 * (diagnostics; useful when shared_memory_map_new() refuses). */
uint32_t shared_memory_mapping_count(int32_t handle);

/* Let any address space map the object (see shared_object_t.is_public). */
int32_t shared_memory_set_public(int32_t handle);

/* Byte-level access to the object's pages from kernel code: copy `len` bytes
 * at `offset` in or out. Fails if the range runs past the object. */
int32_t shared_memory_copy_in(int32_t handle, uint32_t offset,
                              const uint8_t *data, uint32_t len);
int32_t shared_memory_copy_out(int32_t handle, uint32_t offset,
                               uint8_t *out, uint32_t len);

/* ---- Sparse objects -------------------------------------------------------
 *
 * The shared pages of a file mapped MAP_SHARED (Core/memory/SharedFile.c):
 * an object that starts with no pages and is given them one by one, where
 * the file is mapped. It belongs to no process; its creator holds the one
 * reference, dropped with shared_memory_release(), and serialises every call
 * below as well as shared_memory_map_fixed() of it. */
int32_t shared_memory_create_sparse(void);
/* Make room for `page_count` pages. 0, or -1 without memory for the table. */
int shared_memory_sparse_extend(int32_t handle, uint32_t page_count);
/* The frame of a page, NULL for a hole. */
uint8_t *shared_memory_sparse_page(int32_t handle, uint32_t page);
/* Fill a hole with `frame` (from alloc_page()), which is the object's now. */
void shared_memory_sparse_set_page(int32_t handle, uint32_t page, void *frame);
/* 1 when a mapping of it has gone away (munmap, MAP_FIXED on top, exit)
 * since the last call. */
int shared_memory_take_unmapped(int32_t handle);
/* 1 when this address space maps part of the object inside [start, start +
 * length); that mapping's start, and where in the object it begins. */
int shared_memory_find_mapping(int32_t handle, uint64_t start, uint64_t length,
                               uint64_t *address_out, uint64_t *offset_out);
