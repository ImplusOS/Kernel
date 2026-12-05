#pragma once
#include <stdint.h>

/*
 * DRM_Kms — Linux DRM/KMS emulation for Xorg's "modesetting" DDX and a
 * render node. card0 exposes one CRTC / connector / encoder and dumb-buffer
 * scanout blitted to display_get_framebuffer(). renderD128 exposes the
 * generic half of a DRM file -- GEM handles, mmap, PRIME, sync_file -- and
 * hands every driver-private command (DRM_COMMAND_BASE ..) to the render
 * engine's driver, which owns that UAPI (driver_display_t.gpu_drm_ioctl;
 * virtio_gpu's lives in Drivers/Display/VirtIO/VirtIO_Drm.c) and reaches
 * back here through driver_drm_services_t. No syncobj, no blob resources.
 * See Docs/Others/TODO_Doom_Xorg_MethodA.md M3.
 *
 * Entry points are called from the devfs /dev/dri/card0 node (Kernel/Core/vfs/
 * DevFS.c) via the vfs_driver_t dev_* hooks.
 *
 * Two device nodes are exposed:
 *   /dev/dri/card0      — full KMS: modeset, scanout, atomic, prime
 *   /dev/dri/renderD128 — render-only: GEM, mmap, PRIME and the render
 *                         driver's commands. No modesetting.
 *   Mesa opens renderD128 for GL contexts; Xorg opens card0 for display.
 */

void    drm_kms_init(void);

/* ---- card0 (full KMS) ------------------------------------------------- */
/* Linux _IOC-encoded request. Returns 0 / >=0 on success, -errno on failure. */
int64_t drm_kms_ioctl(int32_t slot, uint64_t request, uint64_t arg);

/* read(2) on the DRM fd: drains completed page-flip events as struct
 * drm_event_vblank records. nonblock != 0 -> return -11 (EAGAIN) when empty. */
int64_t drm_kms_read(uint8_t *user_buf, uint64_t len, uint32_t nonblock);

/* poll(2): returns POLLIN (0x1) when a flip-complete event is queued. */
uint32_t drm_kms_poll(uint32_t events);

/* mmap(2) on the DRM fd at the offset a prior MODE_MAP_DUMB handed back:
 * maps the dumb buffer's pages into the current process. Returns user VA or
 * -errno. */
int64_t drm_kms_mmap(int32_t slot, uint64_t offset, uint64_t length,
                     uint64_t prot, uint64_t flags);

void    drm_kms_close(void);

/* Returned by drm_kms_ioctl()/drm_render_ioctl() when the call has to wait
 * (a driver's wait on a busy buffer, WAIT_VBLANK for a future vblank). The
 * kernel cannot sleep inside a syscall, so the Linux ABI layer parks the
 * thread on the poll-wait generation and runs the same ioctl again;
 * drm_timer_tick() calls poll_wait_notify() when a fence retires or a vblank
 * a waiter asked for has passed. Never returned to userspace. (-513 is
 * Linux's ERESTARTNOINTR; ALSA's would-block code is -512.) */
#define DRM_WOULD_BLOCK (-513)

/* Called from the timer interrupt (CPU 0). Lock-free: wakes parked pollers
 * when a GPU fence retires or a pending vblank event / wait comes due. */
void drm_timer_tick(void);

/* High-resolution timer client (Core/timer): the earliest pending vblank
 * deadline, and its servicing from the timer interrupt. Lock-free. */
uint64_t drm_hires_next_due_ns(void);
void     drm_hires_service(uint64_t now_ns);

/* ---- renderD128 (render-only) ----------------------------------------- */
/* Separate namespace: GEM buffers, engine resources and PRIME descriptors;
 * driver-private commands go to the render engine's driver. Rejects modeset
 * ioctls. */
int64_t drm_render_ioctl(int32_t slot, uint64_t request, uint64_t arg);

/* read(2) on render fd: no events on render node, always EAGAIN. */
int64_t drm_render_read(uint8_t *user_buf, uint64_t len, uint32_t nonblock);

/* poll(2) on render fd: no event sources. */
uint32_t drm_render_poll(uint32_t events);

/* mmap(2) on render fd: maps dumb buffer pages (same as card0 path). */
int64_t drm_render_mmap(int32_t slot, uint64_t offset, uint64_t length,
                        uint64_t prot, uint64_t flags);

/* open(2) of renderD128 or card0: gives the new open file its own render
 * session -- GEM handle namespace plus host GL context, Linux's drm_file --
 * and returns its slot, which the file keeps and passes to every call below
 * (ioctl/mmap), or -1 when the table is full. `slot` is that value. */
int32_t drm_render_open(void);

/* Last close of that open file (whichever process it ends up in): frees
 * the session's buffers and its GPU context. */
void    drm_render_close(int32_t slot);

/* ---- PRIME dma-buf descriptors -----------------------------------------
 *
 * drmPrimeHandleToFD() does not open a node -- there is no path behind the
 * descriptor it hands back -- so DevFS cannot build the vfs_file_t and the
 * fd layer cannot open one either. DevFS makes the descriptor with
 * syscall_file_install_dev() and then routes its three operations here,
 * identifying the buffer by the prime slot packed into the descriptor's
 * driver_data (the same carrier a pty pair uses for its index).
 *
 * The buffer itself is refcounted from the moment it is first exported: the
 * GEM handle holds one reference, every descriptor another, and importing it
 * back into a session one more. The last one out frees the pages. That is
 * what lets a dma-buf fd outlive both DESTROY_DUMB and the close of
 * /dev/dri/card0, which is exactly the order Mesa writes them in before
 * passing the fd to the X server over DRI3. */
int64_t  drm_prime_ioctl(int32_t slot, uint64_t request, uint64_t arg);
int64_t  drm_prime_mmap(int32_t slot, uint64_t offset, uint64_t length,
                        uint64_t prot, uint64_t flags);
void     drm_prime_close(int32_t slot);
uint32_t drm_prime_size(int32_t slot);
/* poll(2) on a dma-buf: POLLIN/POLLOUT once its implicit fence retired. */
uint32_t drm_prime_poll(int32_t slot, uint32_t events);

/* ---- sync_file descriptors ----------------------------------------------
 * A pathless fd that signals (POLLIN) when one GPU fence retires: what a
 * driver's submit (virtio_gpu EXECBUFFER FENCE_FD_OUT) and
 * DMA_BUF_IOCTL_EXPORT_SYNC_FILE return.
 * drm_sync_file_create() returns a global fd or -errno and must not be
 * called with DRM's lock held. ioctl: SYNC_IOC_MERGE, SYNC_IOC_FILE_INFO. */
int32_t  drm_sync_file_create(uint64_t fence);
int64_t  drm_sync_file_ioctl(int32_t slot, uint64_t request, uint64_t arg);
uint32_t drm_sync_file_poll(int32_t slot, uint32_t events);
void     drm_sync_file_close(int32_t slot);

/* How fence descriptors a driver reads from or writes into its own ioctl
 * arguments (driver_drm_services_t.sync_file_*) map for the calling process.
 * A Linux-ABI process names objects by its own numbers (Compat/Linux/
 * Linux_FdTable.c): `resolve` turns one into the kernel-global descriptor
 * (-1: not open), `install` gives a new global one a close-on-exec number in
 * the caller's table (or -errno, having closed it). Unset hooks mean
 * identity, as for unix_socket_set_fd_hooks(). */
void     drm_set_fd_hooks(int32_t (*resolve)(int32_t fd),
                          int32_t (*install)(int32_t global_fd));

/* ---- Scanout redirection ("mirror") -------------------------------------
 *
 * By default a flip is blitted straight to display_get_framebuffer(), i.e.
 * Xorg owns the panel. That cannot coexist with the ImplusOS window manager,
 * which owns the same framebuffer: whoever presented last wins and the screen
 * tears between two unrelated desktops.
 *
 * A native client (the Doom launcher) instead creates an ordinary WM window,
 * hands the pixels of its backing store here, and X scans out into that
 * surface; the compositor then draws it like any other window. `pixels` is a
 * user VA in the CALLING process -- its physical pages are resolved once and
 * pinned by the shared-memory object behind them, so the blit works from any
 * process's context (Xorg's, when its ioctl runs).
 *
 * Passing pixels == NULL clears the redirection and restores direct scanout.
 * Returns 0 on success, -errno otherwise. */
int drm_kms_set_mirror(uint64_t pixels, uint32_t width, uint32_t height);

/* Non-zero once at least one flip/dirty has been blitted into the mirror, so
 * the client knows there is something to damage. Clears the flag. */
int drm_kms_mirror_take_dirty(void);

/* Called when a process goes away: drops the redirection if that process owned
 * it, so scanout returns to the panel instead of writing into freed pages. */
void drm_kms_notify_process_exit(int32_t pid);
