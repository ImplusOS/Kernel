#include "Compat/Linux/Linux_Uring.h"

#include <stdlib.h>
#include <string.h>

#include "Compat/Linux/Linux_FdTable.h"
#include "Compat/Linux/Linux_UringInternal.h"
#include "Compat/Linux/Syscall_LinuxCompat.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Syscall/Syscall_Epoll.h"
#include "Core/Timer/Timer.h"
#include "Core/Usercopy/Usercopy.h"
#include "MMU/Paging.h"

enum {
    REGISTER_BUFFERS = 0, UNREGISTER_BUFFERS = 1, REGISTER_FILES = 2, UNREGISTER_FILES = 3,
    REGISTER_EVENTFD = 4, UNREGISTER_EVENTFD = 5, REGISTER_FILES_UPDATE = 6,
    REGISTER_EVENTFD_ASYNC = 7, REGISTER_PROBE = 8, REGISTER_RESTRICTIONS = 11,
    REGISTER_ENABLE_RINGS = 12, REGISTER_FILES2 = 13, REGISTER_FILES_UPDATE2 = 14,
    REGISTER_BUFFERS2 = 15, REGISTER_BUFFERS_UPDATE = 16, REGISTER_IOWQ_AFFINITY = 17,
    UNREGISTER_IOWQ_AFFINITY = 18, REGISTER_IOWQ_WORKERS = 19, REGISTER_PBUF_RING = 22,
    UNREGISTER_PBUF_RING = 23, REGISTER_SYNC_CANCEL = 24, REGISTER_FILE_RANGE = 25,
    REGISTER_COUNT = 26
};

#define FILES_MAX          4096u
#define BUFFERS_MAX        16384u
#define BUFFER_BYTES_MAX   (1ull << 30)
#define FILE_SKIP          (-2)
#define SPARSE             0x1u
#define RESTRICTIONS_MAX   64u
#define SLICES_MAX         65536u
#define PBUF_ENTRIES_MAX   32768u
#define OP_SUPPORTED       1u
#define WORKERS_BOUNDED    4u
#define WORKERS_UNBOUNDED  1024u
#define CANCEL_SLICE_MS    20u
#define NS_PER_MS          1000000ull

typedef struct {
    uint32_t count;
    uint32_t flags;
    uint64_t reserved;
    uint64_t data;
    uint64_t tags;
} resource_register_t;

typedef struct {
    uint32_t offset;
    uint32_t reserved;
    uint64_t data;
    uint64_t tags;
    uint32_t count;
    uint32_t reserved2;
} resource_update_t;

typedef struct {
    uint8_t last_op;
    uint8_t count;
    uint16_t reserved;
    uint32_t reserved2[3];
} probe_t;

typedef struct {
    uint8_t op;
    uint8_t reserved;
    uint16_t flags;
    uint32_t reserved2;
} probe_op_t;

typedef struct {
    uint16_t opcode;
    uint8_t value;
    uint8_t reserved;
    uint32_t reserved2[3];
} restriction_t;

typedef struct {
    uint64_t addr;
    uint32_t entries;
    uint16_t group;
    uint16_t flags;
    uint64_t reserved[3];
} pbuf_register_t;

typedef struct {
    uint64_t addr;
    uint32_t len;
    uint16_t id;
    uint16_t tail;
} pbuf_entry_t;

_Static_assert(sizeof(pbuf_entry_t) == 16u, "io_uring provided buffer");

typedef struct {
    uint64_t user_data;
    int32_t fd;
    uint32_t flags;
    int64_t timeout[2];
    uint64_t reserved[4];
} sync_cancel_t;

static bool copy_in(void *to, uint64_t from, uint64_t bytes)
{
    return copy_from_user(to, (const void *)(uintptr_t)from, bytes) == 0u;
}

int32_t uring_file_get(uring_t *ring, const uring_sqe_t *sqe, bool *holds)
{
    *holds = false;
    int32_t number;
    if ((sqe->flags & URING_SQE_FIXED_FILE) != 0u) {
        const uint64_t flags = uring_enter_lock(ring);
        const uint32_t index = (uint32_t)sqe->fd;
        number = index < ring->file_count ? ring->files[index] : URING_NO_FILE;
        const bool held = number != URING_NO_FILE && lxfd_hold_number(number);
        uring_leave_lock(ring, flags);
        if (!held) {
            return number != URING_NO_FILE ? URING_ENOMEM : URING_EBADF;
        }
    } else {
        number = lxfd_hold(sqe->fd);
        if (number < 0) {
            return number;
        }
        if (uring_is_ring(number)) {
            uring_release_file(ring, number);
            return number;
        }
    }
    *holds = true;
    return number;
}

static int32_t exchange_file(uring_t *ring, uint32_t index, int32_t number, int32_t *before)
{
    const uint64_t flags = uring_enter_lock(ring);
    const bool exists = index < ring->file_count;
    *before = URING_NO_FILE;
    if (exists) {
        *before = ring->files[index];
        ring->files[index] = number;
    }
    uring_leave_lock(ring, flags);
    return exists ? 0 : URING_EINVAL;
}

static int32_t find_slot(uring_t *ring, int32_t number)
{
    int32_t found = URING_ENFILE;
    const uint64_t flags = uring_enter_lock(ring);
    const uint32_t end = ring->file_range_start + ring->file_range_count;
    for (uint32_t i = ring->file_range_start; i < end && i < ring->file_count; ++i) {
        if (ring->files[i] == URING_NO_FILE) {
            ring->files[i] = number;
            found = (int32_t)i;
            break;
        }
    }
    uring_leave_lock(ring, flags);
    return found;
}

int32_t uring_file_install(uring_t *ring, uint32_t index, int32_t number)
{
    if (!lxfd_hold_number(number)) {
        linux_close_number(number);
        return URING_ENOMEM;
    }
    int32_t before = URING_NO_FILE;
    const int32_t result = index == URING_INDEX_ALLOCATE ? find_slot(ring, number)
                           : ring->files == NULL         ? URING_ENXIO
                                                 : exchange_file(ring, index - 1u, number, &before);
    if (before != URING_NO_FILE) {
        uring_release_file(ring, before);
    }
    if (result < 0) {
        uring_release_file(ring, number);
    }
    return result;
}

int32_t uring_file_remove(uring_t *ring, uint32_t index)
{
    int32_t before;
    if (ring->files == NULL) {
        return URING_ENXIO;
    }
    const int32_t error = exchange_file(ring, index, URING_NO_FILE, &before);
    if (error != 0 || before == URING_NO_FILE) {
        return error != 0 ? error : URING_EBADF;
    }
    uring_release_file(ring, before);
    return 0;
}

static int32_t set_file(uring_t *ring, uint32_t index, int32_t fd)
{
    int32_t number = URING_NO_FILE;
    if (fd != URING_NO_FILE) {
        number = lxfd_hold(fd);
        if (number < 0) {
            return number;
        }
        if (uring_is_ring(number)) {
            uring_release_file(ring, number);
            return URING_EBADF;
        }
    }
    int32_t before;
    const int32_t error = exchange_file(ring, index, number, &before);
    if (before != URING_NO_FILE) {
        uring_release_file(ring, before);
    }
    return error;
}

static int32_t allocate_file(uring_t *ring, uint64_t user, uint64_t i)
{
    int32_t fd;
    int32_t *const place = (int32_t *)(uintptr_t)user + i;
    if (!copy_in(&fd, (uint64_t)(uintptr_t)place, sizeof(fd))) {
        return URING_EFAULT;
    }
    const int32_t number = lxfd_get(fd);
    if (number < 0 || uring_is_ring(number)) {
        return URING_EBADF;
    }
    const int32_t slot = uring_file_install(ring, URING_INDEX_ALLOCATE, number);
    if (slot >= 0 && copy_to_user(place, &slot, sizeof(slot)) != 0u) {
        (void)uring_file_remove(ring, (uint32_t)slot);
        return URING_EFAULT;
    }
    return slot < 0 ? slot : 0;
}

int64_t uring_files_update(uring_t *ring, uint64_t start, uint64_t user, uint64_t count,
                           bool allocate)
{
    if (ring->files == NULL) {
        return URING_ENXIO;
    }
    if (count == 0u || count > ring->file_count ||
        (!allocate && start > ring->file_count - count)) {
        return URING_EINVAL;
    }
    int32_t error = 0;
    uint64_t done = 0u;
    while (done < count && error == 0) {
        int32_t fd;
        if (allocate) {
            error = allocate_file(ring, user, done);
        } else if (!copy_in(&fd, user + done * sizeof(fd), sizeof(fd))) {
            error = URING_EFAULT;
        } else if (fd != FILE_SKIP) {
            error = set_file(ring, (uint32_t)(start + done), fd);
        }
        done += error == 0 ? 1u : 0u;
    }
    return done != 0u ? (int64_t)done : error;
}

static void release_files(uring_t *ring)
{
    const uint64_t flags = uring_enter_lock(ring);
    int32_t *files = ring->files;
    const uint32_t count = ring->file_count;
    ring->files = NULL;
    ring->file_count = 0u;
    uring_leave_lock(ring, flags);
    for (uint32_t i = 0; files != NULL && i < count; ++i) {
        if (files[i] != URING_NO_FILE) {
            uring_release_file(ring, files[i]);
        }
    }
    free(files);
}

static int64_t register_files(uring_t *ring, uint64_t user, uint64_t count, bool sparse)
{
    if (ring->files != NULL) {
        return URING_EBUSY;
    }
    if (count == 0u || (sparse && user != 0u)) {
        return URING_EINVAL;
    }
    if (count > FILES_MAX) {
        return -24;
    }
    int32_t *files = malloc(count * sizeof(*files));
    if (files == NULL) {
        return URING_ENOMEM;
    }
    for (uint64_t i = 0; i < count; ++i) {
        files[i] = URING_NO_FILE;
    }
    const uint64_t flags = uring_enter_lock(ring);
    ring->files = files;
    ring->file_count = (uint32_t)count;
    ring->file_range_start = 0u;
    ring->file_range_count = (uint32_t)count;
    uring_leave_lock(ring, flags);
    if (sparse) {
        return 0;
    }
    int32_t error = 0;
    for (uint64_t i = 0; i < count && error == 0; ++i) {
        int32_t fd;
        error = copy_in(&fd, user + i * sizeof(fd), sizeof(fd)) ? set_file(ring, (uint32_t)i, fd)
                                                                 : URING_EFAULT;
    }
    if (error != 0) {
        release_files(ring);
    }
    return error;
}

static bool range_is_present(uint64_t address, uint64_t length)
{
    const uint64_t last = address + length - 1u;
    for (uint64_t at = address; at <= last; at = (at | (PAGE_SIZE - 1u)) + 1u) {
        uint8_t byte;
        if (!copy_in(&byte, at, sizeof(byte))) {
            return false;
        }
    }
    return true;
}

static bool vector_is_valid(const uring_buffer_t *vector)
{
    if (vector->addr == 0u) {
        return vector->len == 0u;
    }
    return vector->len != 0u && vector->len <= BUFFER_BYTES_MAX &&
           process_user_buffer_is_valid((const void *)(uintptr_t)vector->addr, vector->len) &&
           range_is_present(vector->addr, vector->len);
}

static int64_t buffers_update(uring_t *ring, uint64_t start, uint64_t user, uint64_t count)
{
    if (ring->buffers == NULL) {
        return URING_ENXIO;
    }
    if (count == 0u || count > ring->buffer_count || start > ring->buffer_count - count) {
        return URING_EINVAL;
    }
    for (uint64_t i = 0; i < count; ++i) {
        uring_buffer_t vector;
        const bool read = copy_in(&vector, user + i * sizeof(vector), sizeof(vector));
        if (!read || !vector_is_valid(&vector)) {
            return i != 0u ? (int64_t)i : read && vector.addr == 0u ? URING_EINVAL : URING_EFAULT;
        }
        const uint64_t flags = uring_enter_lock(ring);
        ring->buffers[start + i] = vector;
        uring_leave_lock(ring, flags);
    }
    return (int64_t)count;
}

static void release_buffers(uring_t *ring)
{
    const uint64_t flags = uring_enter_lock(ring);
    uring_buffer_t *buffers = ring->buffers;
    ring->buffers = NULL;
    ring->buffer_count = 0u;
    uring_leave_lock(ring, flags);
    free(buffers);
}

static int64_t register_buffers(uring_t *ring, uint64_t user, uint64_t count, bool sparse)
{
    if (ring->buffers != NULL) {
        return URING_EBUSY;
    }
    if (count == 0u || count > BUFFERS_MAX || (sparse && user != 0u)) {
        return URING_EINVAL;
    }
    uring_buffer_t *buffers = malloc(count * sizeof(*buffers));
    if (buffers == NULL) {
        return URING_ENOMEM;
    }
    memset(buffers, 0, count * sizeof(*buffers));
    const uint64_t flags = uring_enter_lock(ring);
    ring->buffers = buffers;
    ring->buffer_count = (uint32_t)count;
    uring_leave_lock(ring, flags);
    if (sparse) {
        return 0;
    }
    const int64_t done = buffers_update(ring, 0u, user, count);
    if (done == (int64_t)count) {
        return 0;
    }
    release_buffers(ring);
    return done < 0 ? done : URING_EFAULT;
}

bool uring_buffer_covers(uring_t *ring, uint32_t index, uint64_t addr, uint64_t len)
{
    const uint64_t flags = uring_enter_lock(ring);
    const uring_buffer_t buffer = index < ring->buffer_count ? ring->buffers[index]
                                                              : (uring_buffer_t){ 0u, 0u };
    uring_leave_lock(ring, flags);
    return buffer.len != 0u && addr >= buffer.addr && len <= buffer.len &&
           addr - buffer.addr <= buffer.len - len;
}

static uring_group_t *find_group(uring_t *ring, uint16_t id)
{
    uring_group_t *group = ring->groups;
    while (group != NULL && group->id != id) {
        group = group->next;
    }
    return group;
}

bool uring_slice_pick(uring_t *ring, uint16_t id, uring_slice_t *out)
{
    uint64_t flags = uring_enter_lock(ring);
    uring_group_t *group = find_group(ring, id);
    uring_slice_t *slice = group != NULL ? group->slices : NULL;
    const uint64_t shared = group != NULL ? group->ring : 0u;
    if (slice != NULL) {
        group->slices = slice->next;
        *out = *slice;
    }
    uring_leave_lock(ring, flags);
    if (slice != NULL) {
        free(slice);
        return true;
    }
    pbuf_entry_t entry;
    if (shared == 0u || !copy_in(&entry, shared, sizeof(entry))) {
        return false;
    }
    flags = uring_enter_lock(ring);
    group = find_group(ring, id);
    const bool found = group != NULL && group->ring == shared && group->head != entry.tail;
    const uint16_t place = found ? group->head & group->mask : 0u;
    group = found ? group : NULL;
    if (group != NULL) {
        ++group->head;
    }
    uring_leave_lock(ring, flags);
    if (!found || !copy_in(&entry, shared + place * sizeof(entry), sizeof(entry))) {
        return false;
    }
    out->addr = entry.addr;
    out->len = entry.len;
    out->id = entry.id;
    return true;
}

static bool add_slice(uring_t *ring, uint16_t id, const uring_slice_t *slice, bool first)
{
    uring_slice_t *copy = malloc(sizeof(*copy));
    if (copy == NULL) {
        return false;
    }
    *copy = *slice;
    copy->next = NULL;
    const uint64_t flags = uring_enter_lock(ring);
    uring_group_t *group = find_group(ring, id);
    if (group != NULL) {
        uring_slice_t **link = &group->slices;
        while (!first && *link != NULL) {
            link = &(*link)->next;
        }
        copy->next = *link;
        *link = copy;
    }
    uring_leave_lock(ring, flags);
    if (group == NULL) {
        free(copy);
    }
    return group != NULL;
}

void uring_slice_return(uring_t *ring, uint16_t id, const uring_slice_t *slice)
{
    (void)add_slice(ring, id, slice, true);
}

static bool make_group(uring_t *ring, uint16_t id, uint64_t shared, uint16_t mask)
{
    uring_group_t *group = malloc(sizeof(*group));
    if (group == NULL) {
        return false;
    }
    memset(group, 0, sizeof(*group));
    group->id = id;
    group->ring = shared;
    group->mask = mask;
    const uint64_t flags = uring_enter_lock(ring);
    const bool taken = find_group(ring, id) != NULL;
    if (!taken) {
        group->next = ring->groups;
        ring->groups = group;
    }
    uring_leave_lock(ring, flags);
    if (taken) {
        free(group);
    }
    return true;
}

static uint32_t group_kind(uring_t *ring, uint16_t id)
{
    const uint64_t flags = uring_enter_lock(ring);
    const uring_group_t *group = find_group(ring, id);
    const uint32_t kind = group == NULL ? 0u : group->ring != 0u ? 2u : 1u;
    uring_leave_lock(ring, flags);
    return kind;
}

int32_t uring_slices_provide(uring_t *ring, const uring_sqe_t *sqe)
{
    const uint64_t count = (uint32_t)sqe->fd;
    const uint64_t bytes = count * sqe->len;
    if (count == 0u || count > SLICES_MAX || sqe->len == 0u || sqe->op_flags != 0u ||
        sqe->off + count > SLICES_MAX) {
        return URING_EINVAL;
    }
    if (!process_user_buffer_is_valid((const void *)(uintptr_t)sqe->addr, bytes)) {
        return URING_EFAULT;
    }
    if (group_kind(ring, sqe->buffer) == 2u) {
        return URING_EINVAL;
    }
    if (!make_group(ring, sqe->buffer, 0u, 0u)) {
        return URING_ENOMEM;
    }
    for (uint64_t i = 0; i < count; ++i) {
        const uring_slice_t slice = {
            .addr = sqe->addr + i * sqe->len, .len = sqe->len, .id = (uint16_t)(sqe->off + i),
        };
        if (!add_slice(ring, sqe->buffer, &slice, false)) {
            return i != 0u ? 0 : URING_ENOMEM;
        }
    }
    return 0;
}

int32_t uring_slices_remove(uring_t *ring, const uring_sqe_t *sqe)
{
    const uint32_t count = (uint32_t)sqe->fd;
    if (count == 0u || count > SLICES_MAX || sqe->op_flags != 0u || sqe->addr != 0u ||
        sqe->len != 0u || sqe->off != 0u) {
        return URING_EINVAL;
    }
    const uint32_t kind = group_kind(ring, sqe->buffer);
    if (kind != 1u) {
        return kind == 0u ? URING_ENOENT : URING_EINVAL;
    }
    uint32_t done = 0u;
    uring_slice_t slice;
    while (done < count && uring_slice_pick(ring, sqe->buffer, &slice)) {
        ++done;
    }
    return (int32_t)done;
}

static void free_group(uring_group_t *group)
{
    while (group->slices != NULL) {
        uring_slice_t *next = group->slices->next;
        free(group->slices);
        group->slices = next;
    }
    free(group);
}

static int64_t register_pbuf(uring_t *ring, uint64_t user, bool adds)
{
    pbuf_register_t wanted;
    if (!copy_in(&wanted, user, sizeof(wanted))) {
        return URING_EFAULT;
    }
    if (wanted.flags != 0u || wanted.reserved[0] != 0u || wanted.reserved[1] != 0u ||
        wanted.reserved[2] != 0u) {
        return URING_EINVAL;
    }
    if (adds) {
        const uint32_t entries = wanted.entries;
        if (wanted.addr == 0u || (wanted.addr & 0xFFFu) != 0u) {
            return wanted.addr == 0u ? URING_EFAULT : URING_EINVAL;
        }
        if (entries == 0u || (entries & (entries - 1u)) != 0u || entries > PBUF_ENTRIES_MAX) {
            return URING_EINVAL;
        }
        if (!process_user_buffer_is_valid((const void *)(uintptr_t)wanted.addr,
                                          (uint64_t)entries * sizeof(pbuf_entry_t))) {
            return URING_EFAULT;
        }
        if (group_kind(ring, wanted.group) != 0u) {
            return URING_EEXIST;
        }
        return make_group(ring, wanted.group, wanted.addr, (uint16_t)(entries - 1u))
                   ? 0 : URING_ENOMEM;
    }
    const uint64_t flags = uring_enter_lock(ring);
    uring_group_t **link = &ring->groups;
    while (*link != NULL && (*link)->id != wanted.group) {
        link = &(*link)->next;
    }
    uring_group_t *group = *link;
    const bool matches = group != NULL && group->ring != 0u;
    if (matches) {
        *link = group->next;
    }
    uring_leave_lock(ring, flags);
    if (matches) {
        free_group(group);
        return 0;
    }
    return group == NULL ? URING_ENOENT : URING_EINVAL;
}

static int64_t register_eventfd(uring_t *ring, uint64_t user, bool async)
{
    int32_t fd;
    if (ring->eventfd != URING_NO_FILE) {
        return URING_EBUSY;
    }
    if (!copy_in(&fd, user, sizeof(fd))) {
        return URING_EFAULT;
    }
    const int32_t number = lxfd_hold(fd);
    if (number < 0) {
        return number;
    }
    if (!syscall_eventfd_is_valid(number)) {
        uring_release_file(ring, number);
        return URING_EINVAL;
    }
    ring->eventfd_async = async;
    __atomic_store_n(&ring->eventfd, number, __ATOMIC_RELEASE);
    return 0;
}

static int64_t unregister_eventfd(uring_t *ring)
{
    const int32_t number = __atomic_exchange_n(&ring->eventfd, URING_NO_FILE, __ATOMIC_ACQ_REL);
    if (number == URING_NO_FILE) {
        return URING_ENXIO;
    }
    uring_release_file(ring, number);
    return 0;
}

static int64_t describe_operations(uint64_t user, uint64_t count)
{
    probe_t probe;
    if (count > 256u) {
        return URING_EINVAL;
    }
    const uint32_t listed = count < URING_OP_COUNT ? (uint32_t)count : URING_OP_COUNT;
    if (!copy_in(&probe, user, sizeof(probe))) {
        return URING_EFAULT;
    }
    const probe_t nothing = { 0 };
    if (memcmp(&probe, &nothing, sizeof(probe)) != 0) {
        return URING_EINVAL;
    }
    probe.last_op = URING_OP_COUNT - 1;
    probe.count = (uint8_t)listed;
    if (copy_to_user((void *)(uintptr_t)user, &probe, sizeof(probe)) != 0u) {
        return URING_EFAULT;
    }
    for (uint32_t i = 0; i < listed; ++i) {
        const probe_op_t op = {
            .op = (uint8_t)i, .flags = uring_operation_known((uint8_t)i) ? OP_SUPPORTED : 0u,
        };
        if (copy_to_user((void *)(uintptr_t)(user + sizeof(probe) + i * sizeof(op)), &op,
                         sizeof(op)) != 0u) {
            return URING_EFAULT;
        }
    }
    return 0;
}

static int64_t restrict_ring(uring_t *ring, uint64_t user, uint64_t count)
{
    enum { ALLOW_REGISTER, ALLOW_OPERATION, ALLOW_FLAGS, REQUIRE_FLAGS };
    if (!ring->disabled) {
        return URING_EBADFD;
    }
    if (ring->restricted) {
        return URING_EBUSY;
    }
    if (count > RESTRICTIONS_MAX) {
        return URING_EINVAL;
    }
    uint64_t registers = 0u, operations = 0u;
    uint32_t allowed = 0u, required = 0u;
    for (uint64_t i = 0; i < count; ++i) {
        restriction_t rule;
        if (!copy_in(&rule, user + i * sizeof(rule), sizeof(rule))) {
            return URING_EFAULT;
        }
        if (rule.opcode == ALLOW_REGISTER && rule.value < REGISTER_COUNT) {
            registers |= 1ull << rule.value;
        } else if (rule.opcode == ALLOW_OPERATION && rule.value < URING_OP_COUNT) {
            operations |= 1ull << rule.value;
        } else if (rule.opcode == ALLOW_FLAGS) {
            allowed = rule.value;
        } else if (rule.opcode == REQUIRE_FLAGS) {
            required = rule.value;
        } else {
            return URING_EINVAL;
        }
    }
    ring->allowed_registers = registers;
    ring->allowed_operations = operations;
    ring->allowed_flags = allowed;
    ring->required_flags = required;
    ring->restricted = true;
    return 0;
}

static int64_t enable_ring(uring_t *ring)
{
    if (!ring->disabled) {
        return URING_EBADFD;
    }
    if ((ring->flags & URING_SETUP_SINGLE_ISSUER) != 0u && ring->issuer == 0) {
        ring->issuer = process_get_current_tid();
    }
    uring_enable(ring);
    return 0;
}

static int64_t cancel_and_wait(uring_t *ring, uint64_t user)
{
    sync_cancel_t wanted;
    if (!copy_in(&wanted, user, sizeof(wanted))) {
        return URING_EFAULT;
    }
    if ((wanted.flags & ~URING_CANCEL_KNOWN) != 0u || wanted.reserved[0] != 0u ||
        wanted.reserved[1] != 0u || wanted.reserved[2] != 0u || wanted.reserved[3] != 0u) {
        return URING_EINVAL;
    }
    int32_t number = URING_NO_FILE;
    if ((wanted.flags & URING_CANCEL_FD) != 0u) {
        const uring_sqe_t place = {
            .fd = wanted.fd,
            .flags = (wanted.flags & URING_CANCEL_FD_FIXED) != 0u ? URING_SQE_FIXED_FILE : 0u,
        };
        bool holds = false;
        number = uring_file_get(ring, &place, &holds);
        if (number < 0) {
            return number;
        }
        if (holds) {
            uring_release_file(ring, number);
        }
    }
    const bool limited = wanted.timeout[0] != -1 || wanted.timeout[1] != -1;
    const uint64_t limit = !limited ? 0u : timer_monotonic_ns() +
        (uint64_t)(wanted.timeout[0] > 0 ? wanted.timeout[0] : 0) * 1000000000ull +
        (uint64_t)(wanted.timeout[1] > 0 ? wanted.timeout[1] : 0);
    for (;;) {
        const int32_t result = uring_cancel(ring, NULL, wanted.user_data, number, wanted.flags, -1);
        if (result != URING_EALREADY) {
            return result;
        }
        if (limited && timer_monotonic_ns() >= limit) {
            return URING_ETIME;
        }
        if ((process_get_current_pending_signals() & ~process_signal_get_mask()) != 0u) {
            return URING_EINTR;
        }
        if (process_sleep_current_ms(CANCEL_SLICE_MS) == 0) {
            (void)process_park_current();
        }
    }
}

static int64_t set_workers(uint64_t user, uint64_t count)
{
    const uint32_t before[2] = { WORKERS_BOUNDED, WORKERS_UNBOUNDED };
    uint32_t wanted[2];
    if (count != 2u) {
        return URING_EINVAL;
    }
    if (!copy_in(wanted, user, sizeof(wanted)) ||
        copy_to_user((void *)(uintptr_t)user, before, sizeof(before)) != 0u) {
        return URING_EFAULT;
    }
    return 0;
}

static int64_t set_file_range(uring_t *ring, uint64_t user, uint64_t count)
{
    struct { uint32_t start, length; uint64_t reserved; } range;
    if (count != 0u) {
        return URING_EINVAL;
    }
    if (!copy_in(&range, user, sizeof(range))) {
        return URING_EFAULT;
    }
    if (range.start + range.length < range.start) {
        return URING_EOVERFLOW;
    }
    if (range.reserved != 0u || range.start + range.length > ring->file_count) {
        return URING_EINVAL;
    }
    ring->file_range_start = range.start;
    ring->file_range_count = range.length;
    return 0;
}

static int64_t register_resources(uring_t *ring, uint64_t user, uint64_t size, bool files)
{
    resource_register_t wanted;
    if (size != sizeof(wanted)) {
        return URING_EINVAL;
    }
    if (!copy_in(&wanted, user, sizeof(wanted))) {
        return URING_EFAULT;
    }
    if (wanted.count == 0u || wanted.reserved != 0u || wanted.tags != 0u ||
        (wanted.flags & ~SPARSE) != 0u) {
        return URING_EINVAL;
    }
    const bool sparse = (wanted.flags & SPARSE) != 0u;
    return files ? register_files(ring, wanted.data, wanted.count, sparse)
                 : register_buffers(ring, wanted.data, wanted.count, sparse);
}

static int64_t update_resources(uring_t *ring, uint64_t user, uint64_t size, bool files)
{
    resource_update_t wanted;
    if (size != sizeof(wanted)) {
        return URING_EINVAL;
    }
    if (!copy_in(&wanted, user, sizeof(wanted))) {
        return URING_EFAULT;
    }
    if (wanted.count == 0u || wanted.reserved != 0u || wanted.reserved2 != 0u ||
        wanted.tags != 0u) {
        return URING_EINVAL;
    }
    return files ? uring_files_update(ring, wanted.offset, wanted.data, wanted.count, false)
                 : buffers_update(ring, wanted.offset, wanted.data, wanted.count);
}

static int64_t update_files(uring_t *ring, uint64_t user, uint64_t count)
{
    struct { uint32_t offset, reserved; uint64_t files; } wanted;
    if (!copy_in(&wanted, user, sizeof(wanted))) {
        return URING_EFAULT;
    }
    return wanted.reserved != 0u
               ? URING_EINVAL
               : uring_files_update(ring, wanted.offset, wanted.files, count, false);
}

static int64_t perform(uring_t *ring, uint64_t operation, uint64_t user, uint64_t count)
{
    const bool nothing = user == 0u && count == 0u;
    switch (operation) {
    case REGISTER_BUFFERS:
        return user == 0u ? URING_EFAULT : register_buffers(ring, user, count, false);
    case UNREGISTER_BUFFERS:
        if (!nothing || ring->buffers == NULL) {
            return nothing ? URING_ENXIO : URING_EINVAL;
        }
        release_buffers(ring);
        return 0;
    case REGISTER_FILES:
        return user == 0u ? URING_EFAULT : register_files(ring, user, count, false);
    case UNREGISTER_FILES:
        if (!nothing || ring->files == NULL) {
            return nothing ? URING_ENXIO : URING_EINVAL;
        }
        release_files(ring);
        return 0;
    case REGISTER_FILES_UPDATE:
        return update_files(ring, user, count);
    case REGISTER_FILES2: case REGISTER_BUFFERS2:
        return register_resources(ring, user, count, operation == REGISTER_FILES2);
    case REGISTER_FILES_UPDATE2: case REGISTER_BUFFERS_UPDATE:
        return update_resources(ring, user, count, operation == REGISTER_FILES_UPDATE2);
    case REGISTER_EVENTFD: case REGISTER_EVENTFD_ASYNC:
        return count != 1u ? URING_EINVAL
                           : register_eventfd(ring, user, operation == REGISTER_EVENTFD_ASYNC);
    case UNREGISTER_EVENTFD:
        return nothing ? unregister_eventfd(ring) : URING_EINVAL;
    case REGISTER_PROBE:
        return user == 0u ? URING_EINVAL : describe_operations(user, count);
    case REGISTER_RESTRICTIONS:
        return restrict_ring(ring, user, count);
    case REGISTER_ENABLE_RINGS:
        return nothing ? enable_ring(ring) : URING_EINVAL;
    case REGISTER_IOWQ_AFFINITY:
        return user == 0u || count == 0u ? URING_EINVAL : 0;
    case UNREGISTER_IOWQ_AFFINITY:
        return nothing ? 0 : URING_EINVAL;
    case REGISTER_IOWQ_WORKERS:
        return set_workers(user, count);
    case REGISTER_PBUF_RING: case UNREGISTER_PBUF_RING:
        return count != 1u ? URING_EINVAL
                           : register_pbuf(ring, user, operation == REGISTER_PBUF_RING);
    case REGISTER_SYNC_CANCEL:
        return count != 1u ? URING_EINVAL : cancel_and_wait(ring, user);
    case REGISTER_FILE_RANGE:
        return set_file_range(ring, user, count);
    default:
        return URING_EINVAL;
    }
}

int64_t linux_uring_register(uint64_t fd, uint64_t operation, uint64_t argument, uint64_t count)
{
    if (operation >= REGISTER_COUNT) {
        return URING_EINVAL;
    }
    const int32_t number = lxfd_get((int32_t)fd);
    if (number < 0) {
        return URING_EBADF;
    }
    uring_t *ring = uring_find(number);
    if (ring == NULL) {
        return URING_ENOTSUP;
    }
    int64_t result = URING_EPERM;
    if (ring->owner == process_get_current_pid() && !ring->gone) {
        const bool allowed = !ring->restricted || ring->disabled ||
                             (ring->allowed_registers & (1ull << operation)) != 0u;
        result = allowed ? perform(ring, operation, argument, (uint32_t)count) : URING_EACCES;
    }
    uring_drop(ring);
    return result;
}

void uring_release_tables(uring_t *ring)
{
    release_files(ring);
    release_buffers(ring);
    (void)unregister_eventfd(ring);
    while (ring->groups != NULL) {
        uring_group_t *next = ring->groups->next;
        free_group(ring->groups);
        ring->groups = next;
    }
}
