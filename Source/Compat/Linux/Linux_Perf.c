#include "Compat/Linux/Linux_Perf.h"

#include <string.h>

#include "Compat/Linux/Linux_BpfInternal.h"
#include "Compat/Linux/Linux_FdTable.h"
#include "Compat/Linux/Syscall_LinuxCompat.h"
#include "Core/Perf/PerfEvents.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessMemory.h"
#include "Core/Syscall/Syscall_File.h"
#include "Core/Usercopy/Usercopy.h"
#include "Core/VFS/VFS.h"
#include "MMU/Paging.h"
#include "SMP/SMP.h"

#define ERROR_NOT_FOUND    (-2)
#define ERROR_NO_PROCESS   (-3)
#define ERROR_TOO_BIG      (-7)
#define ERROR_BAD_FILE     (-9)
#define ERROR_ACCESS       (-13)
#define ERROR_FAULT        (-14)
#define ERROR_NO_DEVICE    (-19)
#define ERROR_INVALID      (-22)
#define ERROR_TOO_MANY     (-24)
#define ERROR_NOT_TTY      (-25)
#define ERROR_UNSUPPORTED  (-95)

#define CAPABILITY_PERFMON  38u
#define CAPABILITY_IPC_LOCK 14u
#define CAPABILITY_ADMIN    21u

#define OPEN_NO_GROUP  1u
#define OPEN_OUTPUT    2u
#define OPEN_CGROUP    4u
#define OPEN_CLOEXEC   8u
#define OPEN_KNOWN     15u

#define ATTRIBUTES_FIRST 64u
#define ATTRIBUTES_MAX   4096u

#define CONTROL_ENABLE     0x2400u
#define CONTROL_DISABLE    0x2401u
#define CONTROL_REFRESH    0x2402u
#define CONTROL_RESET      0x2403u
#define CONTROL_PERIOD     0x40082404u
#define CONTROL_SET_OUTPUT 0x2405u
#define CONTROL_ID         0x80082407u
#define CONTROL_PAUSE      0x40042409u
#define CONTROL_SET_PROGRAM 0x40042408u
#define CONTROL_GROUP      1u

#define PROTECT_WRITE      2u
#define MAP_SHARED_FLAG    1u

#define FILE_ID_BASE       0xE8000000ull
#define FILE_ID_MASK       0xFFFFFFull

static bool event_file_close(vfs_file_t *file);
static int64_t event_file_read(vfs_file_t *file, uint8_t *buffer, uint64_t length, uint32_t nonblock);
static uint32_t event_file_poll(vfs_file_t *file, uint32_t events);
static int64_t event_file_ioctl(vfs_file_t *file, uint64_t request, uint64_t argument);
static int64_t event_file_mmap(vfs_file_t *file, uint64_t offset, uint64_t length, uint64_t prot,
                               uint64_t flags);

static const vfs_driver_t g_event_files = {
    .fs_type = "[perf_event]",
    .close_file = event_file_close,
    .dev_read = event_file_read,
    .dev_poll = event_file_poll,
    .dev_ioctl = event_file_ioctl,
    .dev_mmap = event_file_mmap,
};

static uint64_t event_of(const vfs_file_t *file)
{
    return (uint64_t)(uintptr_t)file->driver_data;
}

uint64_t linux_perf_event_of(int32_t fd)
{
    vfs_file_t file;
    const int32_t number = lxfd_get(fd);
    if (number < 0 || syscall_file_get_file_info(number, &file, NULL) < 0 ||
        file.fs_driver != &g_event_files) {
        return 0u;
    }
    return event_of(&file);
}

static bool event_file_close(vfs_file_t *file)
{
    perf_event_close(event_of(file));
    return true;
}

static int64_t event_file_read(vfs_file_t *file, uint8_t *buffer, uint64_t length, uint32_t nonblock)
{
    (void)nonblock;
    uint64_t words[PERF_READ_WORDS_MAX];
    uint32_t used = 0u;
    const uint64_t room = length / sizeof(uint64_t);
    const int32_t rc = perf_event_read(event_of(file), words,
                                       room < PERF_READ_WORDS_MAX ? (uint32_t)room : PERF_READ_WORDS_MAX, &used);
    if (rc != 0) return rc;
    memcpy(buffer, words, used * sizeof(uint64_t));
    return (int64_t)(used * sizeof(uint64_t));
}

static uint32_t event_file_poll(vfs_file_t *file, uint32_t events)
{
    enum { ALWAYS_REPORTED = 0x18u };
    return perf_event_poll(event_of(file)) & (events | ALWAYS_REPORTED);
}

static int64_t event_file_ioctl(vfs_file_t *file, uint64_t request, uint64_t argument)
{
    const uint64_t id = event_of(file);
    const bool group = (argument & CONTROL_GROUP) != 0u;
    uint64_t value = 0u;
    switch (request) {
    case CONTROL_ENABLE:
        return perf_event_control(id, PERF_CONTROL_ENABLE, group, 0u);
    case CONTROL_DISABLE:
        return perf_event_control(id, PERF_CONTROL_DISABLE, group, 0u);
    case CONTROL_RESET:
        return perf_event_control(id, PERF_CONTROL_RESET, group, 0u);
    case CONTROL_REFRESH:
        return perf_event_control(id, PERF_CONTROL_REFRESH, false, argument);
    case CONTROL_PAUSE:
        return perf_event_control(id, PERF_CONTROL_PAUSE, false, argument);
    case CONTROL_PERIOD:
        if (copy_from_user(&value, (const void *)(uintptr_t)argument, sizeof(value)) != 0u) {
            return ERROR_FAULT;
        }
        return perf_event_control(id, PERF_CONTROL_PERIOD, false, value);
    case CONTROL_ID:
        return copy_to_user((void *)(uintptr_t)argument, &id, sizeof(id)) != 0u ? ERROR_FAULT : 0;
    case CONTROL_SET_OUTPUT: {
        if ((int32_t)argument == -1) return perf_event_share_ring(id, 0u);
        const uint64_t other = linux_perf_event_of((int32_t)argument);
        return other != 0u ? perf_event_share_ring(id, other) : ERROR_BAD_FILE;
    }
    case CONTROL_SET_PROGRAM: {
        ebpf_program_t *program = linux_bpf_program_of((int32_t)argument);
        if (program == NULL) return ERROR_BAD_FILE;
        const int32_t rc = program->shape.type == EBPF_PROGRAM_PERF_EVENT
                               ? perf_event_set_program(id, program) : ERROR_INVALID;
        ebpf_object_drop(&program->object, false);
        return rc;
    }
    default:
        return ERROR_NOT_TTY;
    }
}

static bool may_watch_kernel(void)
{
    return process_has_capability(CAPABILITY_PERFMON) || process_has_capability(CAPABILITY_ADMIN);
}

static uint64_t allowed_pages(void)
{
    if (process_has_capability(CAPABILITY_IPC_LOCK) || may_watch_kernel()) return UINT64_MAX;
    return (uint64_t)(PERF_MLOCK_KIB / 4u) * smp_get_cpu_count();
}

static int64_t event_file_mmap(vfs_file_t *file, uint64_t offset, uint64_t length, uint64_t prot,
                               uint64_t flags)
{
    void *mapped = NULL;
    if (offset != 0u || (flags & MAP_SHARED_FLAG) == 0u) return ERROR_INVALID;
    const int32_t rc = perf_event_map(event_of(file), length, (prot & PROTECT_WRITE) != 0u,
                                      allowed_pages(), &mapped);
    return rc != 0 ? rc : (int64_t)(uintptr_t)mapped;
}

static int32_t tell_known_size(uint64_t at)
{
    const uint32_t size = sizeof(perf_attributes_t);
    (void)copy_to_user((void *)(uintptr_t)(at + offsetof(perf_attributes_t, size)), &size, sizeof(size));
    return ERROR_TOO_BIG;
}

static int32_t read_attributes(uint64_t at, perf_attributes_t *out)
{
    uint32_t size = 0u;
    memset(out, 0, sizeof(*out));
    if (copy_from_user(&size, (const void *)(uintptr_t)(at + offsetof(perf_attributes_t, size)),
                       sizeof(size)) != 0u) {
        return ERROR_FAULT;
    }
    if (size == 0u) size = ATTRIBUTES_FIRST;
    if (size < ATTRIBUTES_FIRST || size > ATTRIBUTES_MAX) return tell_known_size(at);
    const uint32_t known = size < sizeof(*out) ? size : (uint32_t)sizeof(*out);
    if (copy_from_user(out, (const void *)(uintptr_t)at, known) != 0u) return ERROR_FAULT;
    for (uint32_t i = known; i < size; ++i) {
        uint8_t extra = 0u;
        if (copy_from_user(&extra, (const void *)(uintptr_t)(at + i), 1u) != 0u) return ERROR_FAULT;
        if (extra != 0u) return tell_known_size(at);
    }
    out->size = size;
    return 0;
}

static bool clock_is_known(int32_t clock)
{
    enum { REAL = 0, MONOTONIC = 1, MONOTONIC_RAW = 4, BOOT = 7, INTERNATIONAL = 11 };
    return clock == REAL || clock == MONOTONIC || clock == MONOTONIC_RAW || clock == BOOT ||
           clock == INTERNATIONAL;
}

static int32_t check_layout(const perf_attributes_t *how)
{
    const uint64_t wanted = how->sample_type;
    const uint64_t weights = PERF_SAMPLE_WEIGHT | PERF_SAMPLE_WEIGHT_STRUCT;
    if ((how->flags & ~PERF_ATTR_KNOWN) != 0u || how->reserved2 != 0u ||
        (wanted & ~(uint64_t)PERF_SAMPLE_KNOWN) != 0u ||
        (how->read_format & ~(uint64_t)PERF_FORMAT_KNOWN) != 0u || (wanted & weights) == weights) {
        return ERROR_INVALID;
    }
    if ((wanted & PERF_SAMPLE_REGS_USER) != 0u &&
        (how->registers_user == 0u || (how->registers_user & ~perf_registers_known()) != 0u)) {
        return ERROR_INVALID;
    }
    if ((wanted & PERF_SAMPLE_REGS_INTR) != 0u &&
        (how->registers_interrupted == 0u ||
         (how->registers_interrupted & ~perf_registers_known()) != 0u)) {
        return ERROR_INVALID;
    }
    if ((wanted & PERF_SAMPLE_STACK_USER) != 0u &&
        (how->stack_user == 0u || how->stack_user % sizeof(uint64_t) != 0u ||
         how->stack_user >= UINT16_MAX)) {
        return ERROR_INVALID;
    }
    if ((how->flags & (PERF_ATTR_AUX_OUTPUT | PERF_ATTR_SIGTRAP)) != 0u ||
        how->aux_action != 0u || (wanted & PERF_SAMPLE_AUX) != 0u ||
        ((how->flags & PERF_ATTR_INHERIT_THREAD) != 0u && (how->flags & PERF_ATTR_INHERIT) == 0u) ||
        ((how->flags & PERF_ATTR_INHERIT) != 0u && (wanted & PERF_SAMPLE_READ) != 0u) ||
        ((how->flags & PERF_ATTR_REMOVE_ON_EXEC) != 0u &&
         (how->flags & PERF_ATTR_ENABLE_ON_EXEC) != 0u)) {
        return ERROR_INVALID;
    }
    return 0;
}

static int32_t check_rights(const perf_attributes_t *how, bool whole_cpu)
{
    if (((how->flags & PERF_ATTR_EXCLUDE_KERNEL) == 0u ||
         (how->sample_type & PERF_SAMPLE_PHYS_ADDR) != 0u || whole_cpu) && !may_watch_kernel()) {
        return ERROR_ACCESS;
    }
    return (how->flags & PERF_ATTR_NAMESPACES) != 0u && !process_has_capability(CAPABILITY_ADMIN)
               ? ERROR_ACCESS : 0;
}

static int32_t check_rate(const perf_attributes_t *how)
{
    if ((how->flags & PERF_ATTR_FREQ) != 0u) return how->period > PERF_RATE_MAX ? ERROR_INVALID : 0;
    return (how->period >> 63) != 0u ? ERROR_INVALID : 0;
}

static int32_t check_kind(const perf_attributes_t *how)
{
    if (how->type != PERF_TYPE_SOFTWARE || how->config >= PERF_SOFTWARE_COUNT) return ERROR_NOT_FOUND;
    if ((how->sample_type & PERF_SAMPLE_BRANCH_STACK) != 0u) return ERROR_UNSUPPORTED;
    return (how->flags & PERF_ATTR_USE_CLOCKID) != 0u && !clock_is_known(how->clock) ? ERROR_INVALID : 0;
}

static int32_t check_place(int32_t task, int32_t cpu, uint32_t flags)
{
    if ((flags & OPEN_CGROUP) != 0u || cpu < -1 || (task == -1 && cpu == -1) || task < -1) {
        return ERROR_INVALID;
    }
    if (cpu >= (int32_t)smp_get_possible_cpu_count()) return ERROR_INVALID;
    return cpu >= (int32_t)smp_get_cpu_count() ? ERROR_NO_DEVICE : 0;
}

static int32_t find_task(int32_t seen, int32_t *task)
{
    *task = seen == 0 ? process_get_current_tid() : seen < 0 ? -1 : process_pid_from_current_view(seen);
    if (seen < 0) return 0;
    if (*task < 0 || process_task_is_live(*task) == 0) return ERROR_NO_PROCESS;
    return process_may_inspect(*task) ? 0 : ERROR_ACCESS;
}

static int64_t install(uint64_t id, bool cloexec)
{
    vfs_file_t file;
    memset(&file, 0, sizeof(file));
    file.driver_data = (void *)(uintptr_t)id;
    file.fs_driver = &g_event_files;
    file.internal_id = FILE_ID_BASE | (id & FILE_ID_MASK);
    const int32_t number = syscall_file_install_dev(&file);
    if (number < 0) {
        perf_event_close(id);
        return ERROR_TOO_MANY;
    }
    const int32_t fd = lxfd_install(number, cloexec ? 1 : 0, 0);
    if (fd < 0) linux_close_number(number);
    return fd;
}

int64_t linux_perf_event_open(uint64_t attributes_at, uint64_t task_seen, uint64_t cpu_wanted,
                              uint64_t group_fd, uint64_t flags)
{
    perf_attributes_t how;
    const int32_t cpu = (int32_t)cpu_wanted;
    int32_t task = -1;
    if ((flags & ~(uint64_t)OPEN_KNOWN) != 0u) return ERROR_INVALID;
    int32_t rc = read_attributes(attributes_at, &how);
    if (rc == 0) rc = check_layout(&how);
    if (rc == 0) rc = check_rights(&how, (int32_t)task_seen == -1);
    if (rc == 0) rc = check_rate(&how);
    if (rc == 0) rc = check_place((int32_t)task_seen, cpu, (uint32_t)flags);
    if (rc != 0) return rc;
    uint64_t leader = 0u;
    if ((int32_t)group_fd != -1) {
        leader = linux_perf_event_of((int32_t)group_fd);
        if (leader == 0u) return ERROR_BAD_FILE;
    }
    rc = find_task((int32_t)task_seen, &task);
    if (rc == 0) rc = check_kind(&how);
    if (rc != 0) return rc;
    uint64_t id = 0u;
    const uint64_t output = (flags & OPEN_OUTPUT) != 0u ? leader : 0u;
    if ((flags & OPEN_NO_GROUP) != 0u) leader = 0u;
    rc = perf_event_create(&how, task, cpu, leader, output, &id);
    return rc != 0 ? rc : install(id, (flags & OPEN_CLOEXEC) != 0u);
}
