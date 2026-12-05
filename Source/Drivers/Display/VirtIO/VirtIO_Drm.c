/*
 * VirtIO_Drm.c -- the virtio_gpu half of the Linux DRM UAPI
 * (include/uapi/drm/virtgpu_drm.h).
 *
 * The kernel's DRM layer (Core/drm/DRM_Kms.c) owns the generic part of a DRM
 * file -- GEM handles, PRIME, sync_file, modesetting -- and, as Linux's DRM
 * core hands a driver its own ioctl table, passes every driver-private
 * command (DRM_COMMAND_BASE and up) here through
 * driver_display_t.gpu_drm_ioctl. This file decodes the DRM_IOCTL_VIRTGPU_*
 * structures Mesa's virgl winsys sends, checks them against what this device
 * offers (capsets, context-init), and carries them out through the core's
 * driver_drm_services_t, which keeps the buffer objects and does the
 * locking. The command numbers, structure layouts and parameter semantics
 * are virtio_gpu's, so they live with the virtio_gpu driver rather than in
 * the kernel.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "Drivers/Module/DriverBinary.h"
#include "VirtIO.h"

/* ---- errno (negated) ---------------------------------------------------- */
#define E_NOENT   (-2)
#define E_NOMEM   (-12)
#define E_FAULT   (-14)
#define E_BUSY    (-16)
#define E_EXIST   (-17)
#define E_INVAL   (-22)
#define E_NOTTY   (-25)
#define E_NOSYS   (-38)
#define E_NOTSUPP (-95)

/* ---- command numbers (virtgpu_drm.h) ------------------------------------ */
#define DRM_COMMAND_BASE 0x40u
#define VIRTGPU_NR_MAP                (DRM_COMMAND_BASE + 0x01u)
#define VIRTGPU_NR_EXECBUFFER         (DRM_COMMAND_BASE + 0x02u)
#define VIRTGPU_NR_GETPARAM           (DRM_COMMAND_BASE + 0x03u)
#define VIRTGPU_NR_RESOURCE_CREATE    (DRM_COMMAND_BASE + 0x04u)
#define VIRTGPU_NR_RESOURCE_INFO      (DRM_COMMAND_BASE + 0x05u)
#define VIRTGPU_NR_TRANSFER_FROM_HOST (DRM_COMMAND_BASE + 0x06u)
#define VIRTGPU_NR_TRANSFER_TO_HOST   (DRM_COMMAND_BASE + 0x07u)
#define VIRTGPU_NR_WAIT               (DRM_COMMAND_BASE + 0x08u)
#define VIRTGPU_NR_GET_CAPS           (DRM_COMMAND_BASE + 0x09u)
#define VIRTGPU_NR_RESOURCE_CREATE_BLOB (DRM_COMMAND_BASE + 0x0Au)
#define VIRTGPU_NR_CONTEXT_INIT       (DRM_COMMAND_BASE + 0x0Bu)

#define VIRTGPU_EXECBUF_FENCE_FD_IN  0x01u
#define VIRTGPU_EXECBUF_FENCE_FD_OUT 0x02u
#define VIRTGPU_EXECBUF_RING_IDX     0x04u
#define VIRTGPU_EXECBUF_FLAGS (VIRTGPU_EXECBUF_FENCE_FD_IN | \
                               VIRTGPU_EXECBUF_FENCE_FD_OUT | \
                               VIRTGPU_EXECBUF_RING_IDX)

#define VIRTGPU_PARAM_3D_FEATURES          1u
#define VIRTGPU_PARAM_CAPSET_QUERY_FIX     2u
#define VIRTGPU_PARAM_RESOURCE_BLOB        3u
#define VIRTGPU_PARAM_HOST_VISIBLE         4u
#define VIRTGPU_PARAM_CROSS_DEVICE         5u
#define VIRTGPU_PARAM_CONTEXT_INIT         6u
#define VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS 7u
#define VIRTGPU_PARAM_EXPLICIT_DEBUG_NAME  8u
#define VIRTGPU_PARAM_BLOB_ALIGNMENT       9u

#define VIRTGPU_WAIT_NOWAIT 1u

#define VIRTGPU_CONTEXT_PARAM_CAPSET_ID       0x0001u
#define VIRTGPU_CONTEXT_PARAM_NUM_RINGS       0x0002u
#define VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK 0x0003u
#define VIRTGPU_CONTEXT_PARAM_DEBUG_NAME      0x0004u

#define VIRTIO_GPU_CAPSET_VIRGL 1u

/* Limits the kernel used to apply before this moved out of it. */
#define VIRTGPU_EXEC_MAX_BYTES   (16u * 1024u * 1024u)
#define VIRTGPU_EXEC_MAX_BOS     16384u
#define VIRTGPU_CAPS_MAX_BYTES   (64u * 1024u)
#define VIRTGPU_CAPSET_SCAN      16u

/* ---- argument layouts (x86-64 and AArch64 alike) ------------------------ */
struct drm_virtgpu_map {
    uint64_t offset;
    uint32_t handle;
    uint32_t pad;
};
struct drm_virtgpu_getparam {
    uint64_t param;
    uint64_t value;
};
struct drm_virtgpu_resource_create {
    uint32_t target, format, bind, width, height, depth;
    uint32_t array_size, last_level, nr_samples, flags;
    uint32_t bo_handle, res_handle, size, stride;
};
struct drm_virtgpu_resource_info {
    uint32_t bo_handle, res_handle, size, blob_mem;
};
struct drm_virtgpu_3d_box {
    uint32_t x, y, z, w, h, d;
};
struct drm_virtgpu_3d_transfer {
    uint32_t bo_handle;
    struct drm_virtgpu_3d_box box;
    uint32_t level, offset, stride, layer_stride;
};
struct drm_virtgpu_3d_wait {
    uint32_t handle, flags;
};
struct drm_virtgpu_get_caps {
    uint32_t cap_set_id, cap_set_ver;
    uint64_t addr;
    uint32_t size, pad;
};
struct drm_virtgpu_context_set_param {
    uint64_t param, value;
};
struct drm_virtgpu_context_init {
    uint32_t num_params, pad;
    uint64_t ctx_set_params;
};
/* The current UAPI has syncobj arrays at the tail; the ioctl's encoded size
 * tells the legacy 40-byte layout from the 64-byte one, and the syncobj
 * fields of a legacy caller stay zero. */
struct drm_virtgpu_execbuffer {
    uint32_t flags, size;
    uint64_t command, bo_handles;
    uint32_t num_bo_handles;
    int32_t  fence_fd;
    uint32_t ring_idx, syncobj_stride;
    uint32_t num_in_syncobjs, num_out_syncobjs;
    uint64_t in_syncobjs, out_syncobjs;
};
#define VIRTGPU_EXECBUFFER_LEGACY_SIZE 40u

_Static_assert(sizeof(struct drm_virtgpu_map) == 16u, "DRM_VIRTGPU_MAP ABI");
_Static_assert(sizeof(struct drm_virtgpu_execbuffer) == 64u, "DRM_VIRTGPU_EXECBUFFER ABI");
_Static_assert(sizeof(struct drm_virtgpu_getparam) == 16u, "DRM_VIRTGPU_GETPARAM ABI");
_Static_assert(sizeof(struct drm_virtgpu_resource_create) == 56u, "DRM_VIRTGPU_RESOURCE_CREATE ABI");
_Static_assert(sizeof(struct drm_virtgpu_resource_info) == 16u, "DRM_VIRTGPU_RESOURCE_INFO ABI");
_Static_assert(sizeof(struct drm_virtgpu_3d_transfer) == 44u, "DRM_VIRTGPU_TRANSFER ABI");
_Static_assert(sizeof(struct drm_virtgpu_3d_wait) == 8u, "DRM_VIRTGPU_WAIT ABI");
_Static_assert(sizeof(struct drm_virtgpu_get_caps) == 24u, "DRM_VIRTGPU_GET_CAPS ABI");
_Static_assert(sizeof(struct drm_virtgpu_context_init) == 16u, "DRM_VIRTGPU_CONTEXT_INIT ABI");

/* No libc in a module: byte loops the compiler cannot turn back into calls. */
static void vdrm_zero(void *dst, size_t n)
{
    volatile uint8_t *p = (volatile uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) p[i] = 0u;
}

/* ---- capsets ------------------------------------------------------------- */

static uint32_t vdrm_capset_mask(void)
{
    uint32_t mask = 0u;
    for (uint32_t index = 0u; index < VIRTGPU_CAPSET_SCAN; ++index) {
        uint32_t id = 0u, version = 0u, size = 0u;
        if (!virtio_gpu_get_capset_info(index, &id, &version, &size)) break;
        /* GETPARAM returns the mask through a 32-bit int. */
        if (id < 32u) mask |= (1u << id);
    }
    return mask;
}

/* The size of capset `id` at `version` or newer, 0 when the device has none. */
static uint32_t vdrm_capset_size(uint32_t id, uint32_t version)
{
    for (uint32_t index = 0u; index < VIRTGPU_CAPSET_SCAN; ++index) {
        uint32_t cid = 0u, cver = 0u, csize = 0u;
        if (!virtio_gpu_get_capset_info(index, &cid, &cver, &csize)) break;
        if (cid == id && version <= cver) return csize;
    }
    return 0u;
}

/* ---- the commands -------------------------------------------------------- */

static int64_t vdrm_map(const driver_drm_services_t *drm,
                        driver_drm_file_t *file, void *uarg)
{
    struct drm_virtgpu_map map;
    if (uarg == NULL || drm->copy_from_user(&map, uarg, sizeof(map)) != 0u) {
        return E_FAULT;
    }
    uint64_t offset = 0u;
    int64_t rc = drm->bo_query(file, map.handle, NULL, NULL, &offset);
    if (rc < 0) return rc;
    map.offset = offset;
    return drm->copy_to_user(uarg, &map, sizeof(map)) == 0u ? 0 : E_FAULT;
}

static int64_t vdrm_getparam(const driver_drm_services_t *drm, void *uarg)
{
    struct drm_virtgpu_getparam param;
    if (uarg == NULL || drm->copy_from_user(&param, uarg, sizeof(param)) != 0u) {
        return E_FAULT;
    }
    if (param.param > UINT32_MAX) return E_INVAL;
    uint32_t value = 0u;
    switch ((uint32_t)param.param) {
    case VIRTGPU_PARAM_3D_FEATURES:
    case VIRTGPU_PARAM_CAPSET_QUERY_FIX:
        value = virtio_gpu_has_3d() ? 1u : 0u;
        break;
    case VIRTGPU_PARAM_RESOURCE_BLOB:
    case VIRTGPU_PARAM_HOST_VISIBLE:
    case VIRTGPU_PARAM_CROSS_DEVICE:
        value = 0u;
        break;
    case VIRTGPU_PARAM_CONTEXT_INIT:
    case VIRTGPU_PARAM_EXPLICIT_DEBUG_NAME:
        value = virtio_gpu_has_context_init() ? 1u : 0u;
        break;
    case VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS:
        value = vdrm_capset_mask();
        break;
    case VIRTGPU_PARAM_BLOB_ALIGNMENT:
        /* RESOURCE_CREATE_BLOB is deliberately not advertised yet. */
        return E_NOENT;
    default:
        return E_INVAL;
    }
    return drm->copy_to_user((void *)(uintptr_t)param.value, &value,
                             sizeof(value)) == 0u ? 0 : E_FAULT;
}

static int64_t vdrm_context_init(const driver_drm_services_t *drm,
                                 driver_drm_file_t *file, void *uarg)
{
    struct drm_virtgpu_context_init init;
    struct drm_virtgpu_context_set_param params[4];
    char debug_name[64];
    bool have_debug_name = false;
    uint32_t capset_id = 0u;
    uint32_t seen = 0u;

    if (!virtio_gpu_has_context_init()) return E_NOSYS;
    if (uarg == NULL || drm->copy_from_user(&init, uarg, sizeof(init)) != 0u) {
        return E_FAULT;
    }
    if (init.num_params > 4u) return E_INVAL;
    if (drm->context_exists(file)) return E_EXIST;
    vdrm_zero(params, sizeof(params));
    vdrm_zero(debug_name, sizeof(debug_name));
    if (init.num_params != 0u &&
        (init.ctx_set_params == 0u ||
         drm->copy_from_user(params,
                             (const void *)(uintptr_t)init.ctx_set_params,
                             (uint64_t)init.num_params * sizeof(params[0])) != 0u)) {
        return E_FAULT;
    }
    for (uint32_t i = 0u; i < init.num_params; ++i) {
        uint64_t value = params[i].value;
        uint32_t bit;
        switch (params[i].param) {
        case VIRTGPU_CONTEXT_PARAM_CAPSET_ID:
            bit = 1u << 0;
            if ((seen & bit) != 0u || value > 63u ||
                vdrm_capset_size((uint32_t)value, 1u) == 0u) return E_INVAL;
            capset_id = (uint32_t)value;
            break;
        case VIRTGPU_CONTEXT_PARAM_NUM_RINGS:
            bit = 1u << 1;
            /* One in-order control timeline. */
            if ((seen & bit) != 0u || value > 1u) return E_INVAL;
            break;
        case VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK:
            bit = 1u << 2;
            /* No poll ring is exposed. */
            if ((seen & bit) != 0u || value != 0u) return E_INVAL;
            break;
        case VIRTGPU_CONTEXT_PARAM_DEBUG_NAME:
            bit = 1u << 3;
            if ((seen & bit) != 0u || value == 0u ||
                drm->copy_user_string(debug_name, sizeof(debug_name),
                                      (const char *)(uintptr_t)value) < 0) {
                return E_FAULT;
            }
            have_debug_name = true;
            break;
        default:
            return E_INVAL;
        }
        seen |= bit;
    }
    /* Without a name of its own the context is named after the caller, as
     * Linux's virtio_gpu uses the task's comm. */
    return drm->context_init(file, capset_id,
                             have_debug_name ? debug_name : NULL);
}

static int64_t vdrm_resource_create(const driver_drm_services_t *drm,
                                    driver_drm_file_t *file, void *uarg)
{
    struct drm_virtgpu_resource_create create;
    if (uarg == NULL || drm->copy_from_user(&create, uarg, sizeof(create)) != 0u) {
        return E_FAULT;
    }
    /* target is a gallium pipe_texture_target. 0 is PIPE_BUFFER -- every
     * vertex, index, uniform and staging buffer Mesa makes -- so it is the
     * most common value, not an invalid one; refusing it turned each
     * glBufferData() into GL_OUT_OF_MEMORY. 9 is PIPE_MAX_TEXTURE_TYPES. */
    if (create.width == 0u || create.height == 0u || create.depth == 0u ||
        create.target >= 9u || create.array_size == 0u) {
        return E_INVAL;
    }
    /* The backing is allocated together with the resource; rebinding an
     * existing GEM handle is not implemented. */
    if (create.bo_handle != 0u) return E_NOTSUPP;

    driver_drm_resource_desc_t desc;
    vdrm_zero(&desc, sizeof(desc));
    desc.target = create.target;
    desc.format = create.format;
    desc.bind = create.bind;
    desc.width = create.width;
    desc.height = create.height;
    desc.depth = create.depth;
    desc.array_size = create.array_size;
    desc.last_level = create.last_level;
    desc.nr_samples = create.nr_samples;
    desc.flags = create.flags;
    desc.stride = create.stride;
    desc.size = create.size;

    uint32_t handle = 0u, resource = 0u, size = 0u;
    int64_t rc = drm->bo_create(file, &desc, &handle, &resource, &size);
    if (rc < 0) return rc;
    create.bo_handle = handle;
    create.res_handle = resource;
    create.size = size;
    if (drm->copy_to_user(uarg, &create, sizeof(create)) != 0u) {
        /* Nobody learnt the handle: take it back. */
        (void)drm->bo_close(file, handle);
        return E_FAULT;
    }
    return 0;
}

static int64_t vdrm_resource_info(const driver_drm_services_t *drm,
                                  driver_drm_file_t *file, void *uarg)
{
    struct drm_virtgpu_resource_info info;
    if (uarg == NULL || drm->copy_from_user(&info, uarg, sizeof(info)) != 0u) {
        return E_FAULT;
    }
    /* An imported PRIME handle resolves to the exporter's resource. Mesa's
     * virgl winsys calls RESOURCE_INFO on every import (DRI3 pixmaps,
     * EGLImages), so a handle without a resource of its own must still
     * answer. */
    uint32_t resource = 0u;
    uint64_t size = 0u;
    if (drm->bo_query(file, info.bo_handle, &resource, &size, NULL) < 0 ||
        resource == 0u) {
        return E_INVAL;
    }
    info.res_handle = resource;
    info.size = (uint32_t)size;
    info.blob_mem = 0u;
    return drm->copy_to_user(uarg, &info, sizeof(info)) == 0u ? 0 : E_FAULT;
}

static int64_t vdrm_execbuffer(const driver_drm_services_t *drm,
                               driver_drm_file_t *file, uint32_t arg_size,
                               void *uarg)
{
    struct drm_virtgpu_execbuffer exec;
    if (uarg == NULL || (arg_size != VIRTGPU_EXECBUFFER_LEGACY_SIZE &&
                         arg_size != sizeof(exec))) {
        return E_INVAL;
    }
    vdrm_zero(&exec, sizeof(exec));
    if (drm->copy_from_user(&exec, uarg, arg_size) != 0u) return E_FAULT;

    /* One timeline, ring zero (a selected ring zero is the implicit
     * default). Fence fds are sync_files; DRM syncobjs are not implemented
     * and not advertised (DRM_CAP_SYNCOBJ = 0). */
    if ((exec.flags & ~VIRTGPU_EXECBUF_FLAGS) != 0u ||
        ((exec.flags & VIRTGPU_EXECBUF_RING_IDX) != 0u && exec.ring_idx != 0u) ||
        exec.num_in_syncobjs != 0u || exec.num_out_syncobjs != 0u ||
        exec.syncobj_stride != 0u ||
        exec.in_syncobjs != 0u || exec.out_syncobjs != 0u) {
        return E_NOTSUPP;
    }
    if ((exec.flags & VIRTGPU_EXECBUF_FENCE_FD_IN) != 0u) {
        /* The in-fence must be one of this device's: every fence is on the
         * same in-order control queue, so work queued now already runs
         * after it and there is nothing to wait for. */
        uint64_t in_fence = 0u;
        if (drm->sync_file_fence(exec.fence_fd, &in_fence) < 0) return E_INVAL;
    }
    if (exec.size == 0u || exec.size > VIRTGPU_EXEC_MAX_BYTES ||
        (exec.size & 3u) != 0u || exec.command == 0u ||
        exec.num_bo_handles > VIRTGPU_EXEC_MAX_BOS ||
        (exec.num_bo_handles != 0u && exec.bo_handles == 0u)) {
        return E_INVAL;
    }

    int64_t rc = drm->context_ensure(file);
    if (rc < 0) return rc;

    uint8_t *commands = (uint8_t *)drm->malloc(exec.size);
    if (commands == NULL) return E_NOMEM;
    if (drm->copy_from_user(commands, (const void *)(uintptr_t)exec.command,
                            exec.size) != 0u) {
        drm->free(commands);
        return E_FAULT;
    }
    uint32_t *handles = NULL;
    if (exec.num_bo_handles != 0u) {
        uint64_t bytes = (uint64_t)exec.num_bo_handles * sizeof(uint32_t);
        handles = (uint32_t *)drm->malloc(bytes);
        if (handles == NULL) {
            drm->free(commands);
            return E_NOMEM;
        }
        if (drm->copy_from_user(handles,
                                (const void *)(uintptr_t)exec.bo_handles,
                                bytes) != 0u) {
            drm->free(handles);
            drm->free(commands);
            return E_FAULT;
        }
    }

    uint64_t fence = 0u;
    rc = drm->submit(file, commands, exec.size, handles, exec.num_bo_handles,
                     &fence);
    if (handles != NULL) drm->free(handles);
    drm->free(commands);
    if (rc < 0) return rc;

    if ((exec.flags & VIRTGPU_EXECBUF_FENCE_FD_OUT) != 0u) {
        int32_t fd = drm->sync_file_create(fence);
        if (fd < 0) return fd;
        exec.fence_fd = fd;
        if (drm->copy_to_user(uarg, &exec, arg_size) != 0u) return E_FAULT;
    }
    return 0;
}

static int64_t vdrm_transfer(const driver_drm_services_t *drm,
                             driver_drm_file_t *file, bool to_host, void *uarg)
{
    struct drm_virtgpu_3d_transfer transfer;
    if (uarg == NULL ||
        drm->copy_from_user(&transfer, uarg, sizeof(transfer)) != 0u) {
        return E_FAULT;
    }
    if (transfer.box.w == 0u || transfer.box.h == 0u || transfer.box.d == 0u) {
        return E_INVAL;
    }
    int64_t rc = drm->context_ensure(file);
    if (rc < 0) return rc;

    driver_drm_box_t box;
    box.x = transfer.box.x;
    box.y = transfer.box.y;
    box.z = transfer.box.z;
    box.w = transfer.box.w;
    box.h = transfer.box.h;
    box.d = transfer.box.d;
    uint64_t fence = 0u;
    /* Fenced: Mesa waits on the buffer (VIRTGPU_WAIT) before it reads what a
     * TRANSFER_FROM_HOST brought back. */
    return drm->transfer(file, transfer.bo_handle, to_host, &box,
                         (uint64_t)transfer.offset, transfer.level,
                         transfer.stride, transfer.layer_stride, &fence);
}

static int64_t vdrm_wait(const driver_drm_services_t *drm,
                         driver_drm_file_t *file, void *uarg)
{
    struct drm_virtgpu_3d_wait wait;
    if (uarg == NULL || drm->copy_from_user(&wait, uarg, sizeof(wait)) != 0u) {
        return E_FAULT;
    }
    if ((wait.flags & ~VIRTGPU_WAIT_NOWAIT) != 0u) return E_INVAL;
    /* NOWAIT is Mesa's "is it busy?" probe (buffer cache reuse); a blocking
     * wait parks the thread and runs the ioctl again when fences retire. */
    return drm->bo_wait(file, wait.handle,
                        (wait.flags & VIRTGPU_WAIT_NOWAIT) != 0u);
}

static int64_t vdrm_get_caps(const driver_drm_services_t *drm, void *uarg)
{
    struct drm_virtgpu_get_caps caps;
    if (uarg == NULL || drm->copy_from_user(&caps, uarg, sizeof(caps)) != 0u) {
        return E_FAULT;
    }
    if (caps.size == 0u || caps.size > VIRTGPU_CAPS_MAX_BYTES || caps.addr == 0u) {
        return E_INVAL;
    }
    uint32_t cap_size = vdrm_capset_size(caps.cap_set_id, caps.cap_set_ver);
    if (cap_size == 0u) return E_INVAL;
    uint32_t copy_size = caps.size < cap_size ? caps.size : cap_size;
    uint8_t *buffer = (uint8_t *)drm->malloc(copy_size);
    if (buffer == NULL) return E_NOMEM;
    vdrm_zero(buffer, copy_size);
    int64_t rc = 0;
    if (!virtio_gpu_get_capset(caps.cap_set_id, caps.cap_set_ver, buffer,
                               copy_size)) {
        rc = E_INVAL;
    } else if (drm->copy_to_user((void *)(uintptr_t)caps.addr, buffer,
                                 copy_size) != 0u) {
        rc = E_FAULT;
    }
    drm->free(buffer);
    return rc;
}

/* driver_display_t.gpu_drm_ioctl */
int64_t virtio_gpu_drm_ioctl(const driver_drm_services_t *drm,
                             driver_drm_file_t *file, uint32_t nr,
                             uint32_t arg_size, void *user_arg)
{
    if (drm == NULL || file == NULL) return E_INVAL;
    if (!virtio_gpu_has_3d()) return E_NOSYS;
    switch (nr) {
    case VIRTGPU_NR_MAP:
        return vdrm_map(drm, file, user_arg);
    case VIRTGPU_NR_EXECBUFFER:
        return vdrm_execbuffer(drm, file, arg_size, user_arg);
    case VIRTGPU_NR_GETPARAM:
        return vdrm_getparam(drm, user_arg);
    case VIRTGPU_NR_RESOURCE_CREATE:
        return vdrm_resource_create(drm, file, user_arg);
    case VIRTGPU_NR_RESOURCE_INFO:
        return vdrm_resource_info(drm, file, user_arg);
    case VIRTGPU_NR_TRANSFER_FROM_HOST:
        return vdrm_transfer(drm, file, false, user_arg);
    case VIRTGPU_NR_TRANSFER_TO_HOST:
        return vdrm_transfer(drm, file, true, user_arg);
    case VIRTGPU_NR_WAIT:
        return vdrm_wait(drm, file, user_arg);
    case VIRTGPU_NR_GET_CAPS:
        return vdrm_get_caps(drm, user_arg);
    case VIRTGPU_NR_RESOURCE_CREATE_BLOB:
        return E_NOTSUPP;
    case VIRTGPU_NR_CONTEXT_INIT:
        return vdrm_context_init(drm, file, user_arg);
    default:
        return E_NOTTY;
    }
}

/* driver_display_t.gpu_drm_version: 0.1 says sync_file fence fds
 * (EXECBUFFER FENCE_FD_IN/OUT) work, which is what Mesa's virgl winsys checks
 * before using them -- and what gives EGL_ANDROID_native_fence_sync. Every
 * request this driver queues is fenced. */
void virtio_gpu_drm_version(int32_t *out_major, int32_t *out_minor,
                            int32_t *out_patchlevel)
{
    if (out_major != NULL) *out_major = 0;
    if (out_minor != NULL) *out_minor = 1;
    if (out_patchlevel != NULL) *out_patchlevel = 0;
}

/* driver_display_t.gpu_get_render_info: virgl, when the device offers it. */
bool virtio_gpu_get_render_info(driver_gpu_render_info_t *out_info)
{
    if (out_info == NULL || !virtio_gpu_has_3d()) return false;
    for (uint32_t index = 0u; index < VIRTGPU_CAPSET_SCAN; ++index) {
        uint32_t id = 0u, version = 0u, size = 0u;
        if (!virtio_gpu_get_capset_info(index, &id, &version, &size)) break;
        if (id == VIRTIO_GPU_CAPSET_VIRGL) {
            vdrm_zero(out_info, sizeof(*out_info));
            static const char api[] = "virgl";
            for (size_t i = 0; i < sizeof(api) && i < sizeof(out_info->api); ++i) {
                out_info->api[i] = api[i];
            }
            out_info->capset_id = id;
            out_info->capset_version = version;
            return true;
        }
    }
    return false;
}
