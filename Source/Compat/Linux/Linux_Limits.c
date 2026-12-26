#include "Compat/Linux/Linux_Limits.h"

#include "Compat/Linux/Linux_FdTable.h"
#include "Core/Process/ProcessLimits.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Usercopy/Usercopy.h"

#define ERROR_PERMISSION (-1)
#define ERROR_FAULT      (-14)
#define ERROR_INVALID    (-22)

static uint32_t descriptor_limit(uint64_t wanted)
{
    return wanted > LXFD_MAX ? LXFD_MAX + 1u : (uint32_t)wanted;
}

static process_limit_t current_limit(uint32_t resource)
{
    process_limit_t limit = process_get_limit(process_get_current_pid(), resource);
    uint32_t soft = 0u;
    uint32_t hard = 0u;
    if (resource == PROCESS_LIMIT_NOFILE &&
        lxfd_get_nofile(process_get_current_pid(), &soft, &hard) == 0) {
        limit = (process_limit_t){ soft, hard };
    }
    return limit;
}

static int64_t change_limit(uint32_t resource, process_limit_t old, process_limit_t wanted)
{
    if (wanted.soft > wanted.hard) {
        return ERROR_INVALID;
    }
    if (resource == PROCESS_LIMIT_NOFILE) {
        return lxfd_set_nofile(descriptor_limit(wanted.soft), descriptor_limit(wanted.hard));
    }
    if (wanted.hard > old.hard && process_access_uid(process_get_current_pid()) != 0u) {
        return ERROR_PERMISSION;
    }
    process_set_limit(resource, wanted);
    return 0;
}

int64_t linux_limit(uint64_t resource, uint64_t new_ptr, uint64_t old_ptr)
{
    if (resource >= PROCESS_LIMIT_COUNT) {
        return ERROR_INVALID;
    }
    const process_limit_t old = current_limit((uint32_t)resource);
    if (new_ptr != 0u) {
        process_limit_t wanted;
        if (copy_from_user(&wanted, (const void *)(uintptr_t)new_ptr, sizeof(wanted)) != 0u) {
            return ERROR_FAULT;
        }
        const int64_t rc = change_limit((uint32_t)resource, old, wanted);
        if (rc != 0) {
            return rc;
        }
    }
    if (old_ptr != 0u && copy_to_user((void *)(uintptr_t)old_ptr, &old, sizeof(old)) != 0u) {
        return ERROR_FAULT;
    }
    return 0;
}
