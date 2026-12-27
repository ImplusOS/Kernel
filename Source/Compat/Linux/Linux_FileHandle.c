#include <string.h>

#include "Compat/Linux/Linux_Fanotify.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Usercopy/Usercopy.h"
#include "Core/VFS/FileHandle.h"
#include "Core/VFS/MountTable.h"
#include "Core/VFS/VFS.h"

#define ERROR_PERMISSION (-1)
#define ERROR_NOT_FOUND  (-2)
#define ERROR_NO_MEMORY  (-12)
#define ERROR_FAULT      (-14)
#define ERROR_INVALID    (-22)
#define ERROR_OVERFLOW   (-75)
#define ERROR_STALE      (-116)

#define AT_HANDLE_WIDE_MOUNT 0x1u
#define AT_HANDLE_REACHABLE  0x2u
#define AT_HANDLE_ID_ONLY    0x200u
#define AT_FOLLOW            0x400u
#define AT_EMPTY             0x1000u
#define AT_KNOWN             (AT_HANDLE_WIDE_MOUNT | AT_HANDLE_REACHABLE | AT_HANDLE_ID_ONLY | \
                              AT_FOLLOW | AT_EMPTY)
#define HANDLE_BYTES_MAX     128u

typedef struct {
    uint32_t bytes;
    int32_t  type;
} handle_header_t;

static int64_t find_named(uint64_t dirfd, uint64_t path_ptr, uint64_t flags, linux_place_t *place)
{
    char first = '\0';
    if (path_ptr != 0u &&
        copy_from_user(&first, (const void *)(uintptr_t)path_ptr, sizeof(first)) != 0u) {
        return ERROR_FAULT;
    }
    if (first != '\0') {
        return linux_locate(dirfd, path_ptr, (flags & AT_FOLLOW) != 0u, place);
    }
    return (flags & AT_EMPTY) != 0u ? linux_locate_descriptor((int32_t)dirfd, place)
                                    : ERROR_NOT_FOUND;
}

static void find_real(const char *path, char real[MOUNT_PATH_MAX])
{
    bool read_only = false;
    if (!mount_translate(path, real, MOUNT_PATH_MAX, &read_only)) {
        memcpy(real, path, strlen(path) + 1u);
    }
    vfs_canonicalize_path(real);
}

static int64_t put_mount(uint64_t mount_ptr, const char *path, bool wide)
{
    const uint64_t id = vfs_mount_id(path);
    const uint32_t narrow = (uint32_t)id;
    const uint64_t left = wide ? copy_to_user((void *)(uintptr_t)mount_ptr, &id, sizeof(id))
                               : copy_to_user((void *)(uintptr_t)mount_ptr, &narrow,
                                              sizeof(narrow));
    return left != 0u ? ERROR_FAULT : 0;
}

int64_t linux_name_to_handle(uint64_t dirfd, uint64_t path_ptr, uint64_t handle_ptr,
                             uint64_t mount_ptr, uint64_t flags)
{
    linux_place_t place;
    char real[MOUNT_PATH_MAX];
    handle_header_t header;
    if ((flags & ~(uint64_t)AT_KNOWN) != 0u) {
        return ERROR_INVALID;
    }
    int64_t result = find_named(dirfd, path_ptr, flags, &place);
    if (result < 0) {
        return result;
    }
    if (copy_from_user(&header, (const void *)(uintptr_t)handle_ptr, sizeof(header)) != 0u) {
        return ERROR_FAULT;
    }
    if (header.bytes > HANDLE_BYTES_MAX) {
        return ERROR_INVALID;
    }
    const bool fits = header.bytes >= LINUX_HANDLE_BYTES;
    find_real(place.path, real);
    const uint64_t handle = fits ? file_handle_of(real, strlen(real)) : FILE_HANDLE_NONE;
    if (fits && handle == FILE_HANDLE_NONE) {
        return ERROR_NO_MEMORY;
    }
    header.bytes = LINUX_HANDLE_BYTES;
    header.type = LINUX_HANDLE_TYPE;
    result = put_mount(mount_ptr, place.path, (flags & AT_HANDLE_WIDE_MOUNT) != 0u);
    if (result < 0 ||
        copy_to_user((void *)(uintptr_t)handle_ptr, &header, sizeof(header)) != 0u ||
        (fits && copy_to_user((void *)(uintptr_t)(handle_ptr + sizeof(header)), &handle,
                              sizeof(handle)) != 0u)) {
        return ERROR_FAULT;
    }
    return fits ? 0 : ERROR_OVERFLOW;
}

int64_t linux_open_by_handle(uint64_t mount_fd, uint64_t handle_ptr, uint64_t flags)
{
    struct {
        handle_header_t header;
        uint64_t handle;
    } given;
    linux_place_t place;
    linux_place_t mount;
    char real[MOUNT_PATH_MAX];
    if (!process_may_administer()) {
        return ERROR_PERMISSION;
    }
    if (copy_from_user(&given, (const void *)(uintptr_t)handle_ptr, sizeof(given.header)) != 0u) {
        return ERROR_FAULT;
    }
    if (given.header.bytes == 0u || given.header.bytes > HANDLE_BYTES_MAX) {
        return ERROR_INVALID;
    }
    const int64_t result = linux_locate_descriptor((int32_t)mount_fd, &mount);
    if (result < 0) {
        return result;
    }
    if (given.header.bytes != LINUX_HANDLE_BYTES || given.header.type != LINUX_HANDLE_TYPE) {
        return ERROR_STALE;
    }
    if (copy_from_user(&given.handle,
                       (const void *)(uintptr_t)(handle_ptr + sizeof(given.header)),
                       sizeof(given.handle)) != 0u) {
        return ERROR_FAULT;
    }
    if (!file_handle_find(given.handle, real, sizeof(real)) ||
        vfs_device_of_source(real) != vfs_device_number(mount.path)) {
        return ERROR_STALE;
    }
    mount_express_near(real, mount.path, place.path, sizeof(place.path));
    const int64_t fd = linux_open_place(&place, flags);
    return fd == ERROR_NOT_FOUND ? ERROR_STALE : fd;
}
