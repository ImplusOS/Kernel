#include "DRM_Client.h"
#include "Drivers/Module/Display.h"
#include "MemoryManagement/Memory.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Syscall/Syscall_Desktop.h"
#include "Core/Usercopy/Usercopy.h"
#include <stddef.h>
#include <string.h>

#define DRM_MAX_DUMB 16
#define DRM_MAX_FB   16

#define DRM_MAX_SIDE 16384u

typedef struct {
    uint8_t used;
    int32_t owner_pid;
    uint32_t handle;
    uint32_t width, height, bpp, pitch;
    uint64_t size;
    void *buffer;
} drm_dumb_t;

typedef struct {
    uint8_t used;
    int32_t owner_pid;
    uint32_t fb_id;
    uint32_t handle;
    uint32_t width, height, pitch;
} drm_fb_t;

static drm_dumb_t g_dumbs[DRM_MAX_DUMB];
static drm_fb_t g_fbs[DRM_MAX_FB];
static uint32_t g_next_handle = 1;
static uint32_t g_next_fb_id = 1;
static spinlock_t g_drm_lock;
static int g_drm_init_done = 0;

void drm_client_init(void) {
    spinlock_init(&g_drm_lock);
    memset(g_dumbs, 0, sizeof(g_dumbs));
    memset(g_fbs, 0, sizeof(g_fbs));
    g_drm_init_done = 1;
}

int64_t drm_client_open(void) {
    if (!g_drm_init_done) drm_client_init();
    return DRM_DEV_FD_BASE;
}

void drm_client_notify_process_exit(int32_t pid) {
    if (!g_drm_init_done) return;
    spinlock_lock(&g_drm_lock);
    for (int i = 0; i < DRM_MAX_DUMB; i++) {
        if (g_dumbs[i].used && g_dumbs[i].owner_pid == pid) g_dumbs[i].used = 0;
    }
    for (int i = 0; i < DRM_MAX_FB; i++) {
        if (g_fbs[i].used && g_fbs[i].owner_pid == pid) g_fbs[i].used = 0;
    }
    spinlock_unlock(&g_drm_lock);
}

static int copy_in(void *dst, uint64_t arg, uint64_t size) {
    return copy_from_user(dst, (const void *)(uintptr_t)arg, size) == 0u;
}

static int64_t copy_out(uint64_t arg, const void *src, uint64_t size) {
    return copy_to_user((void *)(uintptr_t)arg, src, size) == 0u ? 0 : -14;
}

static int64_t drm_ioctl_create_dumb(uint64_t arg) {
    drm_create_dumb_t d;
    if (!copy_in(&d, arg, sizeof(d))) return -14;
    if (d.width == 0u || d.width > DRM_MAX_SIDE || d.height == 0u ||
        d.height > DRM_MAX_SIDE || d.bpp < 8u || d.bpp > 32u) return -22;
    d.pitch = d.width * (d.bpp / 8u);
    d.size = (uint64_t)d.pitch * d.height;
    void *buffer = process_user_alloc(d.size);
    if (buffer == NULL) return -12;

    int64_t rc = -12;
    spinlock_lock(&g_drm_lock);
    for (int i = 0; i < DRM_MAX_DUMB; i++) {
        if (g_dumbs[i].used) continue;
        d.handle = g_next_handle++;
        g_dumbs[i] = (drm_dumb_t){
            .used = 1, .owner_pid = process_get_current_pid(),
            .handle = d.handle, .width = d.width, .height = d.height,
            .bpp = d.bpp, .pitch = d.pitch, .size = d.size, .buffer = buffer,
        };
        rc = 0;
        break;
    }
    spinlock_unlock(&g_drm_lock);
    if (rc != 0) {
        (void)process_user_free(buffer);
        return rc;
    }
    return copy_out(arg, &d, sizeof(d));
}

static int64_t drm_ioctl_map_dumb(uint64_t arg) {
    drm_map_dumb_t m;
    if (!copy_in(&m, arg, sizeof(m))) return -14;
    const int32_t pid = process_get_current_pid();
    int64_t rc = -22;
    spinlock_lock(&g_drm_lock);
    for (int i = 0; i < DRM_MAX_DUMB; i++) {
        if (g_dumbs[i].used && g_dumbs[i].owner_pid == pid &&
            g_dumbs[i].handle == m.handle) {
            m.offset = (uint64_t)(uintptr_t)g_dumbs[i].buffer;
            rc = 0;
            break;
        }
    }
    spinlock_unlock(&g_drm_lock);
    return rc != 0 ? rc : copy_out(arg, &m, sizeof(m));
}

static int64_t drm_ioctl_addfb(uint64_t arg) {
    drm_mode_fb_cmd_t f;
    if (!copy_in(&f, arg, sizeof(f))) return -14;
    int64_t rc = -12;
    spinlock_lock(&g_drm_lock);
    for (int i = 0; i < DRM_MAX_FB; i++) {
        if (g_fbs[i].used) continue;
        f.fb_id = g_next_fb_id++;
        g_fbs[i] = (drm_fb_t){
            .used = 1, .owner_pid = process_get_current_pid(),
            .fb_id = f.fb_id, .handle = f.handle,
            .width = f.width, .height = f.height, .pitch = f.pitch,
        };
        rc = 0;
        break;
    }
    spinlock_unlock(&g_drm_lock);
    return rc != 0 ? rc : copy_out(arg, &f, sizeof(f));
}

static int64_t drm_ioctl_page_flip(uint64_t arg) {
    struct { uint32_t crtc_id; uint32_t fb_id; uint32_t flags; uint32_t reserved; uint64_t user_data; } pf;
    if (!copy_in(&pf, arg, sizeof(pf))) return -14;
    const int32_t pid = process_get_current_pid();
    drm_dumb_t dumb = {0};
    spinlock_lock(&g_drm_lock);
    for (int fi = 0; fi < DRM_MAX_FB; fi++) {
        if (!g_fbs[fi].used || g_fbs[fi].owner_pid != pid || g_fbs[fi].fb_id != pf.fb_id) continue;
        for (int di = 0; di < DRM_MAX_DUMB; di++) {
            if (g_dumbs[di].used && g_dumbs[di].owner_pid == pid &&
                g_dumbs[di].handle == g_fbs[fi].handle) {
                dumb = g_dumbs[di];
                break;
            }
        }
        break;
    }
    spinlock_unlock(&g_drm_lock);

    uint8_t *hw_fb = desktop_may_use_screen(process_get_current_pid())
                         ? (uint8_t *)display_get_framebuffer() : NULL;
    if (!dumb.used || hw_fb == NULL) return 0;
    const uint32_t hw_w = display_width();
    const uint32_t hw_h = display_height();
    const uint32_t hw_pitch = display_stride() * 4u;
    const uint32_t copy_h = dumb.height < hw_h ? dumb.height : hw_h;
    const uint32_t row = dumb.pitch < hw_w * 4u ? dumb.pitch : hw_w * 4u;
    for (uint32_t y = 0; y < copy_h; y++) {
        if (copy_from_user(hw_fb + (uint64_t)y * hw_pitch,
                           (const uint8_t *)dumb.buffer + (uint64_t)y * dumb.pitch,
                           row) != 0u) {
            return -14;
        }
    }
    display_present();
    return 0;
}

int64_t drm_client_ioctl(int32_t fd, uint64_t request, uint64_t arg) {
    (void)fd;
    if (!g_drm_init_done) drm_client_init();
    switch (request) {
        case DRM_IOCTL_VERSION: {
            struct { int32_t major, minor, patch;
                     uint64_t name_len; char *name;
                     uint64_t date_len; char *date;
                     uint64_t desc_len; char *desc; } v;
            if (!copy_in(&v, arg, sizeof(v))) return -14;
            v.major = 1; v.minor = 0; v.patch = 0;
            v.name_len = 6; v.date_len = 0; v.desc_len = 0;
            return copy_out(arg, &v, sizeof(v));
        }
        case DRM_IOCTL_GET_CAP: {
            struct { uint64_t cap; uint64_t val; } c;
            if (!copy_in(&c, arg, sizeof(c))) return -14;
            c.val = (c.cap == DRM_CAP_DUMB_BUFFER) ? 1 : 0;
            return copy_out(arg, &c, sizeof(c));
        }
        case DRM_IOCTL_MODE_GETRESOURCES: {
            struct { uint64_t fb_id_ptr; uint64_t crtc_id_ptr; uint64_t conn_id_ptr; uint64_t enc_id_ptr;
                     uint32_t count_fbs, count_crtcs, count_conns, count_encs;
                     uint32_t min_w, max_w, min_h, max_h; } r;
            if (!copy_in(&r, arg, sizeof(r))) return -14;
            r.count_fbs = 0; r.count_crtcs = 1; r.count_conns = 1; r.count_encs = 1;
            r.min_w = 1; r.max_w = 4096; r.min_h = 1; r.max_h = 4096;
            const uint32_t id = 1;
            const uint64_t lists[3] = { r.crtc_id_ptr, r.conn_id_ptr, r.enc_id_ptr };
            for (int i = 0; i < 3; i++) {
                if (lists[i] != 0u && copy_out(lists[i], &id, sizeof(id)) != 0) return -14;
            }
            return copy_out(arg, &r, sizeof(r));
        }
        case DRM_IOCTL_MODE_GETCRTC: {
            struct { uint32_t crtc_id, fb_id, x, y, gamma_size, mode_valid; } c;
            if (arg == 0u) return 0;
            if (!copy_in(&c, arg, sizeof(c))) return -14;
            c.fb_id = 0; c.x = 0; c.y = 0; c.gamma_size = 0; c.mode_valid = 1;
            return copy_out(arg, &c, sizeof(c));
        }
        case DRM_IOCTL_MODE_GETCONNECTOR: {
            struct { uint64_t enc; uint32_t conn_id, conn_type, conn_type_id, connection, mm_w, mm_h, subpixel,
                     count_modes; uint64_t modes_ptr; uint32_t count_props; uint64_t props_ptr, prop_values_ptr;
                     uint32_t count_encoders; uint64_t encoders_ptr; uint32_t encoder_id; } cn;
            if (arg == 0u) return 0;
            if (!copy_in(&cn, arg, sizeof(cn))) return -14;
            cn.connection = 1; cn.count_modes = 1; cn.encoder_id = 1; cn.mm_w = 530; cn.mm_h = 300;
            return copy_out(arg, &cn, sizeof(cn));
        }
        case DRM_IOCTL_MODE_CREATE_DUMB: return drm_ioctl_create_dumb(arg);
        case DRM_IOCTL_MODE_MAP_DUMB:    return drm_ioctl_map_dumb(arg);
        case DRM_IOCTL_MODE_ADDFB:       return drm_ioctl_addfb(arg);
        case DRM_IOCTL_MODE_PAGE_FLIP:   return drm_ioctl_page_flip(arg);
        case DRM_IOCTL_SET_MASTER:
        case DRM_IOCTL_DROP_MASTER: return 0;
        default: return 0;
    }
}

void *drm_client_mmap(int32_t fd, uint64_t offset, uint64_t size) {
    (void)fd; (void)size;
    return (void*)(uintptr_t)offset;
}

int64_t drm_client_close(int32_t fd) {
    (void)fd;
    return 0;
}
