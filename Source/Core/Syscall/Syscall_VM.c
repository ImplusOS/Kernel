#include "Core/Memory/Swap.h"
#include "Syscall.h"
#include "Syscall_VM.h"
#include "MMU/Paging.h"
#include "Core/Memory/FileMap.h"
#include "Core/Memory/Vma.h"
#include "Core/Process/ProcessManager.h"
#include "Kernel/Config.h"
#include "Core/Usercopy/Usercopy.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#define USER_VA_LIMIT USER_MMAP_FIXED_LIMIT

int64_t syscall_vm_mprotect(uint64_t addr, uint64_t len, uint64_t prot)
{
    enum { PROT_READ = 1u, PROT_WRITE = 2u, PROT_EXEC = 4u };
    if ((addr & (PAGE_SIZE - 1ULL)) != 0u ||
        (prot & ~(uint64_t)(PROT_READ | PROT_WRITE | PROT_EXEC)) != 0u)
        return -22;

    if (len == 0)
        return 0;

    uint64_t cr3 = process_get_current_cr3();
    if (cr3 == 0) return -14;
    uint64_t flags = 0u;
    if ((prot & (PROT_READ | PROT_WRITE | PROT_EXEC)) != 0u)
        flags |= PAGE_USER;
    if ((prot & PROT_WRITE) != 0u) flags |= PAGE_RW;
    if ((prot & PROT_EXEC) == 0u) flags |= PAGE_NX;
    const int32_t pid = process_get_current_pid();
    const int gap = vma_protect(pid, addr, len, (uint32_t)prot);
    if (gap < 0) {
        if (addr < USER_MMAP_BASE) {
            if (vma_set(pid, addr, len, (uint32_t)prot) < 0) return -12;
        } else if (OS_CONFIG_VMA_STRICT != 0) {
            return -12;
        }
    }
    return paging_protect_user_range(cr3, addr, len, flags) < 0 ? -14 : 0;
}

static uint32_t mapping_flags(uint64_t address)
{
    vma_t area;
    return vma_find(process_get_current_pid(), address, &area) ? area.flags : VMA_PROT;
}

static void take_mapping_flags(uint64_t start, uint64_t length, uint32_t flags)
{
    (void)vma_set(process_get_current_pid(), start, length, flags);
    if ((flags & VMA_PROT) != VMA_PROT) {
        (void)paging_protect_user_range(process_get_current_cr3(), start, length,
                                        vma_page_flags(flags));
    }
}

int64_t syscall_vm_munmap(uint64_t addr, uint64_t len)
{
    if (len == 0) {
        return 0;
    }

    int rc = process_user_munmap((void *)(uintptr_t)addr, len);
    return (rc < 0) ? -14 : 0;
}

#define LINUX_MREMAP_MAYMOVE   1u
#define LINUX_MREMAP_FIXED     2u
#define LINUX_MREMAP_DONTUNMAP 4u

#define VM_STAGE_CHUNK (64u * 1024u)

int64_t syscall_vm_mremap(uint64_t old_addr, uint64_t old_size,
                          uint64_t new_size, uint64_t flags)
{
    return syscall_vm_mremap5(old_addr, old_size, new_size, flags, 0u);
}

int64_t syscall_vm_mremap5(uint64_t old_addr, uint64_t old_size,
                           uint64_t new_size, uint64_t flags,
                           uint64_t new_addr)
{
    enum { EINVAL_ = -22, ENOMEM_ = -12, EFAULT_ = -14 };

    const int want_fixed = (flags & LINUX_MREMAP_FIXED) != 0u;
    const int want_dontunmap = (flags & LINUX_MREMAP_DONTUNMAP) != 0u;

    if (old_addr == 0u || (old_addr & (PAGE_SIZE - 1ULL)) != 0u ||
        new_size == 0u) {
        return EINVAL_;
    }

    if (want_fixed) {
        if ((flags & LINUX_MREMAP_MAYMOVE) == 0u) {
            return EINVAL_;
        }
        if (new_addr == 0u || (new_addr & (PAGE_SIZE - 1ULL)) != 0u ||
            new_addr < 0x1000u || new_size > USER_VA_LIMIT - new_addr) {
            return EINVAL_;
        }
        uint64_t copy_len = old_size < new_size ? old_size : new_size;
        if (copy_len != 0u &&
            !process_user_buffer_is_valid((const void *)(uintptr_t)old_addr,
                                          copy_len)) {
            return EFAULT_;
        }
        uint64_t cr3 = process_get_current_cr3();
        swap_make_room(new_size / PAGE_SIZE);
        if (cr3 == 0u ||
            paging_map_user_range_alloc(cr3, new_addr, new_size,
                                        PAGE_RW | PAGE_USER) < 0) {
            return ENOMEM_;
        }
        if (copy_len != 0u) {
            uint8_t *stage = (uint8_t *)malloc(VM_STAGE_CHUNK);
            if (stage == NULL) {
                (void)process_user_munmap((void *)(uintptr_t)new_addr, new_size);
                return ENOMEM_;
            }
            uint64_t done = 0;
            while (done < copy_len) {
                uint64_t chunk = copy_len - done;
                if (chunk > VM_STAGE_CHUNK) {
                    chunk = VM_STAGE_CHUNK;
                }
                if (copy_from_user_trusted(stage,
                        (const uint8_t *)(uintptr_t)old_addr + done, chunk) != 0u ||
                    copy_to_user_trusted((uint8_t *)(uintptr_t)new_addr + done,
                                         stage, chunk) != 0u) {
                    free(stage);
                    (void)process_user_munmap((void *)(uintptr_t)new_addr, new_size);
                    return EFAULT_;
                }
                done += chunk;
            }
            free(stage);
        }
        take_mapping_flags(new_addr, new_size, mapping_flags(old_addr));
        if (!want_dontunmap) {
            (void)process_user_munmap((void *)(uintptr_t)old_addr, old_size);
            (void)process_user_free((void *)(uintptr_t)old_addr);
        }
        return (int64_t)new_addr;
    }

    uint64_t old_aligned = (old_size + PAGE_SIZE - 1ULL) & ~(PAGE_SIZE - 1ULL);
    uint64_t new_aligned = (new_size + PAGE_SIZE - 1ULL) & ~(PAGE_SIZE - 1ULL);
    if (new_aligned <= old_aligned && !want_dontunmap) {
        if (new_aligned < old_aligned) {
            filemap_unregister_range(process_get_current_pid(), old_addr + new_aligned,
                                     old_aligned - new_aligned);
            (void)process_user_munmap((void *)(uintptr_t)(old_addr + new_aligned),
                                      old_aligned - new_aligned);
        }
        return (int64_t)old_addr;
    }
    if ((flags & LINUX_MREMAP_MAYMOVE) == 0u) {
        return ENOMEM_;
    }
    const uint32_t old_flags = mapping_flags(old_addr);

    uint64_t copy_len = old_size < new_size ? old_size : new_size;
    if (copy_len != 0u &&
        !process_user_buffer_is_valid((const void *)(uintptr_t)old_addr, copy_len)) {
        return EFAULT_;
    }

    void *new_region = process_user_reserve(new_size);
    if (new_region == NULL) {
        return ENOMEM_;
    }

    if (copy_len != 0u) {
        uint8_t *stage = (uint8_t *)malloc(VM_STAGE_CHUNK);
        if (stage == NULL) {
            (void)process_user_free(new_region);
            return ENOMEM_;
        }
        uint64_t done = 0;
        while (done < copy_len) {
            uint64_t chunk = copy_len - done;
            if (chunk > VM_STAGE_CHUNK) {
                chunk = VM_STAGE_CHUNK;
            }
            if (copy_from_user_trusted(stage,
                                       (const uint8_t *)(uintptr_t)old_addr + done,
                                       chunk) != 0u ||
                copy_to_user_trusted((uint8_t *)new_region + done, stage,
                                     chunk) != 0u) {
                free(stage);
                (void)process_user_free(new_region);
                return EFAULT_;
            }
            done += chunk;
        }
        free(stage);
    }
    take_mapping_flags((uint64_t)(uintptr_t)new_region, new_size, old_flags);

    if (!want_dontunmap) {
        (void)process_user_munmap((void *)(uintptr_t)old_addr, old_size);
        (void)process_user_free((void *)(uintptr_t)old_addr);
    }

    return (int64_t)(uintptr_t)new_region;
}
