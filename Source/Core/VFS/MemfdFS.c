#include "MemfdFS.h"

#include <stdio.h>
#include <string.h>

#include "Core/Process/ProcessManager.h"
#include "Core/Sync/SleepLock.h"
#include "Core/Syscall/Syscall_File.h"
#include "Kernel/Status.h"

#define PROGRAMS_MAX   64u
#define MODE_OF_MEMFD  0777
#define EXE_PATH_BYTES 256u

typedef struct {
    void *memory;
    uint32_t number;
    int32_t publisher;
} program_t;

static program_t g_programs[PROGRAMS_MAX];
static uint32_t g_last_number;
static sleep_lock_t g_programs_lock;

static bool number_in_path(const char *path, uint32_t *number)
{
    const size_t prefix = sizeof(MEMFD_FS_PREFIX) - 1u;
    if (path == NULL || strncmp(path, MEMFD_FS_PREFIX "/", prefix + 1u) != 0) {
        return false;
    }
    const char *at = path + prefix + 1u;
    uint64_t value = 0u;
    for (; *at >= '0' && *at <= '9' && value <= UINT32_MAX; ++at) {
        value = value * 10u + (uint64_t)(*at - '0');
    }
    *number = (uint32_t)value;
    return *at == '\0' && value != 0u && value <= UINT32_MAX;
}

static program_t *program_numbered(uint32_t number)
{
    for (uint32_t i = 0u; i < PROGRAMS_MAX; ++i) {
        if (g_programs[i].memory != NULL && g_programs[i].number == number) {
            return &g_programs[i];
        }
    }
    return NULL;
}

static program_t *program_for_caller(uint32_t number)
{
    char path[EXE_PATH_BYTES];
    uint32_t own;
    const int32_t self = process_get_current_pid();
    program_t *program = program_numbered(number);
    if (program == NULL || program->publisher == self || process_access_uid(self) == 0u) {
        return program;
    }
    return process_copy_exe_path_of(self, path, sizeof(path)) > 0 &&
           number_in_path(path, &own) && own == number ? program : NULL;
}

static void drop_unused_programs(void)
{
    bool in_use[PROGRAMS_MAX] = { false };
    for (int32_t pid = 1; pid < process_get_capacity(); ++pid) {
        char path[EXE_PATH_BYTES];
        uint32_t number;
        if (process_copy_exe_path_of(pid, path, sizeof(path)) <= 0 ||
            !number_in_path(path, &number)) {
            continue;
        }
        const program_t *program = program_numbered(number);
        if (program != NULL) {
            in_use[program - g_programs] = true;
        }
    }
    for (uint32_t i = 0u; i < PROGRAMS_MAX; ++i) {
        program_t *program = &g_programs[i];
        const bool pending = program->publisher != 0 &&
                             process_is_alive(program->publisher);
        if (program->memory != NULL && !in_use[i] && !pending) {
            syscall_memfd_drop(program->memory);
            memset(program, 0, sizeof(*program));
        }
    }
}

int32_t memfd_fs_publish(int32_t fd, char *path, uint32_t capacity)
{
    void *memory = syscall_file_is_memfd(fd) ? syscall_memfd_hold(fd)
                                             : syscall_memfd_copy_of(fd);
    if (memory == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t result = (int32_t)OS_STATUS_LIMIT_REACHED;
    sleep_lock_take(&g_programs_lock);
    drop_unused_programs();
    for (uint32_t i = 0u; i < PROGRAMS_MAX; ++i) {
        if (g_programs[i].memory == NULL) {
            g_last_number = g_last_number == UINT32_MAX ? 1u : g_last_number + 1u;
            g_programs[i].memory = memory;
            g_programs[i].number = g_last_number;
            g_programs[i].publisher = process_get_current_pid();
            snprintf(path, capacity, MEMFD_FS_PREFIX "/%u", g_last_number);
            result = 0;
            break;
        }
    }
    sleep_lock_drop(&g_programs_lock);
    if (result != 0) {
        syscall_memfd_drop(memory);
    }
    return result;
}

void memfd_fs_settle(int32_t publisher)
{
    sleep_lock_take(&g_programs_lock);
    for (uint32_t i = 0u; i < PROGRAMS_MAX; ++i) {
        if (g_programs[i].publisher == publisher) {
            g_programs[i].publisher = 0;
        }
    }
    drop_unused_programs();
    sleep_lock_drop(&g_programs_lock);
}

int32_t memfd_fs_open(const char *path, uint64_t flags)
{
    uint32_t number;
    if (!number_in_path(path, &number)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    sleep_lock_take(&g_programs_lock);
    const program_t *program = program_for_caller(number);
    const int32_t fd = program != NULL ? syscall_memfd_open(program->memory, flags)
                                       : (int32_t)OS_STATUS_NOT_FOUND;
    sleep_lock_drop(&g_programs_lock);
    return fd;
}

static uint64_t size_of_program(uint32_t number)
{
    sleep_lock_take(&g_programs_lock);
    const program_t *program = program_for_caller(number);
    const uint64_t size = program != NULL ? syscall_memfd_size(program->memory) : 0u;
    sleep_lock_drop(&g_programs_lock);
    return size;
}

static bool find_file(const char *path, vfs_file_t *out)
{
    uint32_t number;
    if (out == NULL || !number_in_path(path, &number)) {
        return false;
    }
    const uint64_t size = size_of_program(number);
    if (size == 0u) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->internal_id = number;
    out->size = size;
    return true;
}

static bool read_at(vfs_file_t *file, uint64_t offset, uint8_t *buffer, uint32_t size)
{
    sleep_lock_take(&g_programs_lock);
    const program_t *program = program_for_caller((uint32_t)file->internal_id);
    const bool done = program != NULL &&
        syscall_memfd_copy_out(program->memory, offset, buffer, size) == (int64_t)size;
    sleep_lock_drop(&g_programs_lock);
    return done;
}

static bool read_file(vfs_file_t *file, uint8_t *buffer)
{
    return file->size <= UINT32_MAX && read_at(file, 0u, buffer, (uint32_t)file->size);
}

static uint64_t get_file_size(vfs_file_t *file)
{
    return size_of_program((uint32_t)file->internal_id);
}

static bool close_file(vfs_file_t *file)
{
    (void)file;
    return true;
}

static int32_t get_mode(const char *path, vfs_file_t *file)
{
    (void)path;
    (void)file;
    return MODE_OF_MEMFD;
}

static const vfs_driver_t g_driver = {
    .fs_type = "memfd",
    .media_kind = VFS_MEDIA_KIND_PSEUDO,
    .find_file = find_file,
    .read_file = read_file,
    .read_at = read_at,
    .get_file_size = get_file_size,
    .close_file = close_file,
    .get_mode = get_mode,
};

const vfs_driver_t *memfd_fs_get_vfs_driver(void)
{
    return &g_driver;
}
