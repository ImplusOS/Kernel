#include "Compat/Linux/Linux_Capability.h"

#include "Core/Process/ProcessManager.h"
#include "Core/Usercopy/Usercopy.h"

#define EPERM_  (-1)
#define ESRCH_  (-3)
#define EFAULT_ (-14)
#define EINVAL_ (-22)

#define VERSION_1 0x19980330u
#define VERSION_2 0x20071026u
#define VERSION_3 0x20080522u

#define PRCTL_GET_KEEPCAPS 7u
#define PRCTL_SET_KEEPCAPS 8u
#define PRCTL_BOUNDING_READ 23u
#define PRCTL_BOUNDING_DROP 24u
#define PRCTL_AMBIENT 47u

#define AMBIENT_IS_SET 1u
#define AMBIENT_RAISE  2u
#define AMBIENT_LOWER  3u
#define AMBIENT_CLEAR  4u

typedef struct {
    uint32_t version;
    int32_t pid;
} capability_header_t;

typedef struct {
    uint32_t effective;
    uint32_t permitted;
    uint32_t inheritable;
} capability_words_t;

static int64_t read_header(uint64_t header_ptr, bool asks_version, int32_t *pid_out,
                           uint32_t *words_out)
{
    capability_header_t header;
    if (copy_from_user(&header, (const void *)(uintptr_t)header_ptr, sizeof(header)) != 0u) {
        return EFAULT_;
    }
    if (header.version != VERSION_1 && header.version != VERSION_2 &&
        header.version != VERSION_3) {
        const uint32_t version = VERSION_3;
        if (copy_to_user((void *)(uintptr_t)header_ptr, &version, sizeof(version)) != 0u) {
            return EFAULT_;
        }
        *words_out = 0u;
        return asks_version ? 0 : EINVAL_;
    }
    if (header.pid < 0) {
        return EINVAL_;
    }
    *words_out = header.version == VERSION_1 ? 1u : 2u;
    *pid_out = header.pid == 0 ? process_get_current_pid()
                               : process_pid_from_current_view(header.pid);
    return 0;
}

int64_t linux_capget(uint64_t header_ptr, uint64_t data_ptr)
{
    int32_t pid = 0;
    uint32_t words = 0u;
    capability_set_t set;
    const int64_t rc = read_header(header_ptr, data_ptr == 0u, &pid, &words);
    if (rc != 0 || words == 0u || data_ptr == 0u) {
        return rc;
    }
    if (!process_read_capability_set(pid, &set)) {
        return ESRCH_;
    }
    const capability_words_t data[2] = {
        { (uint32_t)set.effective, (uint32_t)set.permitted, (uint32_t)set.inheritable },
        { (uint32_t)(set.effective >> 32), (uint32_t)(set.permitted >> 32),
          (uint32_t)(set.inheritable >> 32) },
    };
    return copy_to_user((void *)(uintptr_t)data_ptr, data, words * sizeof(data[0])) != 0u
               ? EFAULT_ : 0;
}

int64_t linux_capset(uint64_t header_ptr, uint64_t data_ptr)
{
    int32_t pid = 0;
    uint32_t words = 0u;
    capability_words_t data[2] = { { 0u, 0u, 0u }, { 0u, 0u, 0u } };
    capability_set_t set;
    const int64_t rc = read_header(header_ptr, false, &pid, &words);
    if (rc != 0) {
        return rc;
    }
    if (process_memory_owner_pid_of(pid) !=
        process_memory_owner_pid_of(process_get_current_pid())) {
        return EPERM_;
    }
    if (copy_from_user(data, (const void *)(uintptr_t)data_ptr, words * sizeof(data[0])) != 0u) {
        return EFAULT_;
    }
    const uint64_t effective = data[0].effective | ((uint64_t)data[1].effective << 32);
    const uint64_t permitted = data[0].permitted | ((uint64_t)data[1].permitted << 32);
    const uint64_t inheritable = data[0].inheritable | ((uint64_t)data[1].inheritable << 32);
    if (!process_read_capability_set(pid, &set)) {
        return ESRCH_;
    }
    if ((permitted & CAPABILITY_ALL & ~set.permitted) != 0u ||
        (effective & CAPABILITY_ALL & ~permitted) != 0u ||
        (inheritable & CAPABILITY_ALL & ~(set.inheritable | set.permitted)) != 0u) {
        return EPERM_;
    }
    set.effective = effective & CAPABILITY_ALL;
    set.permitted = permitted & CAPABILITY_ALL;
    set.inheritable = inheritable & CAPABILITY_ALL;
    set.ambient &= set.permitted & set.inheritable;
    process_store_capability_set(&set);
    return 0;
}

static int64_t change_ambient(capability_set_t *set, uint64_t action, uint64_t capability)
{
    if (action == AMBIENT_CLEAR) {
        set->ambient = 0u;
        process_store_capability_set(set);
        return 0;
    }
    if (capability > CAPABILITY_LAST) {
        return EINVAL_;
    }
    const uint64_t bit = UINT64_C(1) << capability;
    switch (action) {
        case AMBIENT_IS_SET:
            return (set->ambient & bit) != 0u ? 1 : 0;
        case AMBIENT_RAISE:
            if ((set->permitted & set->inheritable & bit) == 0u) {
                return EPERM_;
            }
            set->ambient |= bit;
            break;
        case AMBIENT_LOWER:
            set->ambient &= ~bit;
            break;
        default:
            return EINVAL_;
    }
    process_store_capability_set(set);
    return 0;
}

bool linux_capability_prctl(uint64_t option, uint64_t arg2, uint64_t arg3, int64_t *result)
{
    capability_set_t set;
    if (option != PRCTL_GET_KEEPCAPS && option != PRCTL_SET_KEEPCAPS &&
        option != PRCTL_BOUNDING_READ && option != PRCTL_BOUNDING_DROP &&
        option != PRCTL_AMBIENT) {
        return false;
    }
    if (!process_read_capability_set(process_get_current_pid(), &set)) {
        *result = ESRCH_;
        return true;
    }
    *result = 0;
    if (option == PRCTL_GET_KEEPCAPS) {
        *result = set.keep_on_setuid ? 1 : 0;
    } else if (option == PRCTL_AMBIENT) {
        *result = change_ambient(&set, arg2, arg3);
    } else if (option == PRCTL_SET_KEEPCAPS) {
        set.keep_on_setuid = arg2 != 0u;
        process_store_capability_set(&set);
    } else if (arg2 > CAPABILITY_LAST) {
        *result = EINVAL_;
    } else if (option == PRCTL_BOUNDING_READ) {
        *result = (set.bounding & (UINT64_C(1) << arg2)) != 0u ? 1 : 0;
    } else {
        set.bounding &= ~(UINT64_C(1) << arg2);
        process_store_capability_set(&set);
    }
    return true;
}
