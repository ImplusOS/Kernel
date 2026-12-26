#include "Core/VFS/Fuse/FuseConnection.h"
#include "Core/VFS/Fuse/FuseFS.h"

#include <string.h>

#define EVENT_IN  0x001u
#define EVENT_OUT 0x004u
#define EVENT_ERR 0x008u

#define ERROR_NOT_PERMITTED (-1)
#define ERROR_NO_DEVICE     (-19)
#define ERROR_NOT_TTY       (-25)

static bool device_find(const char *path, vfs_file_t *out)
{
    if (strcmp(path, FUSE_DEVICE_PREFIX) != 0) {
        return false;
    }
    out->internal_id = (uint64_t)(uintptr_t)fuse_device_get_vfs_driver();
    out->size = 0u;
    out->driver_data = NULL;
    return true;
}

static bool device_open(vfs_file_t *file, uint64_t flags)
{
    (void)flags;
    file->driver_data = fuse_connection_open();
    return file->driver_data != NULL;
}

static bool device_close(vfs_file_t *file)
{
    fuse_connection_t *c = (fuse_connection_t *)file->driver_data;
    if (c != NULL) {
        fuse_fs_daemon_gone(file);
    }
    file->driver_data = NULL;
    if (c != NULL) {
        fuse_connection_abort(c);
        fuse_connection_drop(c);
    }
    return true;
}

static int64_t device_read(vfs_file_t *file, uint8_t *buffer, uint64_t length, uint32_t nonblock)
{
    fuse_connection_t *c = (fuse_connection_t *)file->driver_data;
    (void)nonblock;
    if (c != NULL && !c->connected) {
        return ERROR_NO_DEVICE;
    }
    return c == NULL || !c->mounted ? ERROR_NOT_PERMITTED : fuse_take_request(c, buffer, length);
}

static int64_t device_write(vfs_file_t *file, const uint8_t *buffer, uint64_t length,
                            uint32_t nonblock)
{
    fuse_connection_t *c = (fuse_connection_t *)file->driver_data;
    (void)nonblock;
    return c == NULL ? ERROR_NOT_PERMITTED : fuse_give_reply(c, buffer, length);
}

static uint32_t device_poll(vfs_file_t *file, uint32_t events)
{
    const fuse_connection_t *c = (const fuse_connection_t *)file->driver_data;
    if (c == NULL || !c->connected) {
        return EVENT_ERR;
    }
    return events & (EVENT_OUT | (fuse_has_request(c) ? EVENT_IN : 0u));
}

static int64_t device_wait(vfs_file_t *file)
{
    fuse_connection_t *c = (fuse_connection_t *)file->driver_data;
    return c == NULL || !c->mounted ? 0 : fuse_wait_request(c);
}

static int64_t device_ioctl(vfs_file_t *file, uint64_t request, uint64_t arg)
{
    (void)file;
    (void)request;
    (void)arg;
    return ERROR_NOT_TTY;
}

static uint64_t device_size(vfs_file_t *file)
{
    (void)file;
    return 0u;
}

static int32_t device_mode(const char *path, vfs_file_t *file)
{
    return file != NULL || strcmp(path, FUSE_DEVICE_PREFIX) == 0 ? 0666 : -1;
}

static const vfs_driver_t g_fuse_device = {
    .fs_type = "fuse",
    .media_kind = VFS_MEDIA_KIND_PSEUDO,
    .find_file = device_find,
    .open_file = device_open,
    .close_file = device_close,
    .get_file_size = device_size,
    .get_mode = device_mode,
    .dev_read = device_read,
    .dev_write = device_write,
    .dev_poll = device_poll,
    .dev_ioctl = device_ioctl,
    .dev_wait = device_wait,
};

const vfs_driver_t *fuse_device_get_vfs_driver(void)
{
    return &g_fuse_device;
}
