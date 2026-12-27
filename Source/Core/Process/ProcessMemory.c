#include "Core/Process/ProcessMemory.h"

#include "Core/Memory/FileMap.h"
#include "Core/Memory/Swap.h"
#include "Core/Memory/Vma.h"
#include "Core/Process/Capability.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessTable.h"
#include "Interfaces/HAL_CPU.h"
#include "MMU/Paging.h"
#include "MemoryManagement/Memory.h"

#include <stddef.h>
#include <string.h>

#define RESOLVE_TURNS 4u

typedef enum {
    ACCESS_READ,
    ACCESS_WRITE,
    ACCESS_FORCE,
} access_t;

static bool bring_in(int32_t pid, uint64_t space, uint64_t page)
{
    return paging_swap_in(space, page) > 0 || filemap_handle_fault(pid, space, page) > 0 ||
           vma_fault_in(pid, space, page) > 0;
}

static bool make_writable(int32_t pid, uint64_t space, uint64_t page, access_t access)
{
    if (paging_user_range_break_cow(space, page, PAGE_SIZE) < 0) {
        return false;
    }
    if (paging_user_range_is_writable(space, page, PAGE_SIZE)) {
        return true;
    }
    vma_t area;
    if (access != ACCESS_FORCE || !vma_find(pid, page, &area) ||
        (area.flags & VMA_SHARED) != 0u) {
        return false;
    }
    const uint64_t flags = vma_page_flags(area.flags);
    const bool ready = paging_protect_user_range(space, page, PAGE_SIZE, flags | PAGE_RW) == 0 &&
                       paging_user_range_break_cow(space, page, PAGE_SIZE) == 0;
    (void)paging_protect_user_range(space, page, PAGE_SIZE, flags);
    return ready;
}

static uint64_t hold_page(int32_t pid, uint64_t space, uint64_t page, access_t access)
{
    for (uint32_t turn = 0; turn < RESOLVE_TURNS; ++turn) {
        if (paging_virt_to_phys(space, page) == 0u && !bring_in(pid, space, page)) {
            return 0u;
        }
        if (access != ACCESS_READ && !make_writable(pid, space, page, access)) {
            return 0u;
        }
        const uint64_t phys = paging_virt_to_phys(space, page) & ~((uint64_t)PAGE_SIZE - 1u);
        if (phys == 0u) {
            continue;
        }
        pmm_page_ref_inc(phys);
        if ((paging_virt_to_phys(space, page) & ~((uint64_t)PAGE_SIZE - 1u)) == phys) {
            return phys;
        }
        free_page((void *)(uintptr_t)phys);
    }
    return 0u;
}

static uint64_t transfer_in(int32_t pid, uint64_t space, uint64_t address, uint8_t *buffer,
                            uint64_t length, access_t access)
{
    uint64_t done = 0;
    while (done < length) {
        const uint64_t at = address + done;
        const uint64_t inside = at & (PAGE_SIZE - 1u);
        uint64_t part = PAGE_SIZE - inside;
        part = part > length - done ? length - done : part;
        const uint64_t phys = paging_addr_is_user(at)
                                  ? hold_page(pid, space, at - inside, access) : 0u;
        if (phys == 0u) {
            break;
        }
        uint8_t *bytes = (uint8_t *)user_page_ptr(phys) + inside;
        if (access == ACCESS_READ) {
            memcpy(buffer + done, bytes, (size_t)part);
        } else {
            memcpy(bytes, buffer + done, (size_t)part);
            hal_arch_sync_instruction_cache((uintptr_t)bytes, (uintptr_t)bytes + part);
        }
        free_page((void *)(uintptr_t)phys);
        done += part;
    }
    return done;
}

static uint64_t transfer(int32_t pid, uint64_t address, uint8_t *buffer, uint64_t length,
                         access_t access)
{
    uint64_t space = 0;
    swap_make_room(length / PAGE_SIZE + 1u);
    if (!process_space_hold(pid, &space)) {
        return 0u;
    }
    const uint64_t done = transfer_in(pid, space, address, buffer, length, access);
    process_space_release();
    return done;
}

uint64_t process_memory_read_ended(int32_t pid, uint64_t space, uint64_t address, void *buffer,
                                   uint64_t length)
{
    swap_make_room(length / PAGE_SIZE + 1u);
    return transfer_in(pid, space, address, buffer, length, ACCESS_READ);
}

uint64_t process_memory_read(int32_t pid, uint64_t address, void *buffer, uint64_t length)
{
    return transfer(pid, address, buffer, length, ACCESS_READ);
}

uint64_t process_memory_write(int32_t pid, uint64_t address, const void *buffer,
                              uint64_t length, bool ignore_protection)
{
    return transfer(pid, address, (uint8_t *)(uintptr_t)buffer, length,
                    ignore_protection ? ACCESS_FORCE : ACCESS_WRITE);
}

bool process_may_inspect(int32_t pid)
{
    const bool privileged = process_has_capability(CAPABILITY_SYS_PTRACE);
    bool allowed = false;
    const uint64_t irq = process_table_enter();
    process_t *target = process_table_at(pid);
    process_t *self = process_table_at(process_get_current_tid());
    const process_t *owner = target != NULL ? process_table_owner_of(target) : NULL;
    const process_t *mine = self != NULL ? process_table_owner_of(self) : NULL;
    if (owner != NULL && mine != NULL) {
        allowed = owner == mine || privileged ||
                  (owner->undumpable == 0u && mine->uid == owner->uid && mine->uid == owner->suid &&
                   mine->uid == owner->ruid && mine->gid == owner->rgid &&
                   mine->gid == owner->gid && mine->gid == owner->sgid);
    }
    process_table_leave(irq);
    return allowed;
}

void process_heap_range(int32_t pid, uint64_t *start, uint64_t *end)
{
    const uint64_t irq = process_table_enter();
    process_t *proc = process_table_at(pid);
    const process_t *owner = proc != NULL ? process_table_owner_of(proc) : NULL;
    const bool grows_by_break = owner != NULL && PROCESS_ABI_IS_LINUX(owner->abi_mode);
    const uint64_t reached = owner == NULL ? 0u :
                             grows_by_break ? owner->user_brk_cursor : owner->user_heap_cursor;
    *start = owner == NULL ? 0u : grows_by_break ? owner->user_brk_base : owner->user_heap_base;
    *end = (reached + PAGE_SIZE - 1u) & ~((uint64_t)PAGE_SIZE - 1u);
    process_table_leave(irq);
}

void process_stack_range(int32_t pid, uint64_t *start, uint64_t *end)
{
    const uint64_t irq = process_table_enter();
    process_t *proc = process_table_at(pid);
    const process_t *owner = proc != NULL ? process_table_owner_of(proc) : NULL;
    *start = owner != NULL ? owner->user_stack_base : 0u;
    *end = owner != NULL ? owner->user_stack_top : 0u;
    process_table_leave(irq);
}
