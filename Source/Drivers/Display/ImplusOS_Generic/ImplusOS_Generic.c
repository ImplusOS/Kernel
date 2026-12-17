#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "Platform/io/IO_Main.h"
#include "MemoryManagement/Memory_Main.h"
#include "../Display_Driver.h"
#ifndef IMPLUS_DRIVER_MODULE
#include "mmu/Paging_Main.h"
#include "Drivers/Module/DriverSelect.h"
#include "interfaces/hal_cpu.h"
#endif

#include "Drivers/Module/DriverBinary.h"

#define GENERIC_FB_DEVICE_NAME "Generic Framebuffer"
#define GENERIC_FB_BYTES_PER_PIXEL 4U
#if defined(PLATFORM_ARM64)
#define GENERIC_FB_MAP_GRANULE (1ULL * 1024ULL * 1024ULL)
#else
#define GENERIC_FB_MAP_GRANULE (2ULL * 1024ULL * 1024ULL)
#endif
#define GENERIC_FB_MAX_MAPPINGS 1028

/* fb_present() の差分転送で、変更スパンを丸める単位(ピクセル)。
 * 16px = 64B = WC バッファ 1 本分。部分ライン書き込みを避ける。 */
#define GENERIC_FB_DIFF_ALIGN_PIXELS 16u

#ifdef IMPLUS_DRIVER_MODULE
static const driver_binary_t *g_driver_api = NULL;

#define malloc g_driver_api->malloc
#define free g_driver_api->free
#define map_mmio_virt g_driver_api->map_mmio_virt
#define memcpy g_driver_api->memcpy
#define memset g_driver_api->memset

/* Interrupt-control comes through the driver vtable when this file is built
 * as a loadable module: the kernel build links the inline-able hal directly
 * and the module accesses the same functions through g_driver_api. */
#define FB_HAL_SAVE_INTERRUPTS()      g_driver_api->hal.cpu_save_interrupts()
#define FB_HAL_DISABLE_INTERRUPTS()   g_driver_api->hal.cpu_disable_interrupts()
#define FB_HAL_ENABLE_INTERRUPTS()    g_driver_api->hal.cpu_enable_interrupts()
#define FB_HAL_RESTORE_INTERRUPTS(s)  g_driver_api->hal.cpu_restore_interrupts(s)
#define FB_HAL_PAUSE()                g_driver_api->hal.cpu_pause()

static int driver_module_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return (int)(unsigned char)(*a) - (int)(unsigned char)(*b);
}
#define strcmp driver_module_strcmp

#else
#include <string.h>
#endif

#ifndef IMPLUS_DRIVER_MODULE
#define FB_HAL_SAVE_INTERRUPTS()      hal_cpu_save_interrupts()
#define FB_HAL_DISABLE_INTERRUPTS()   hal_cpu_disable_interrupts()
#define FB_HAL_ENABLE_INTERRUPTS()    hal_cpu_enable_interrupts()
#define FB_HAL_RESTORE_INTERRUPTS(s)  hal_cpu_restore_interrupts(s)
#define FB_HAL_PAUSE()                hal_cpu_pause()
#endif

typedef struct {
    uint32_t width;
    uint32_t height;
    uint32_t pixels_per_scan_line;
    uint64_t size_bytes;
    uint64_t map_offset_bytes;
    uint32_t mapped_chunks;
    uint8_t *mapped_bases[GENERIC_FB_MAX_MAPPINGS];
    uint8_t *mapped_linear;
    bool is_linear;
} framebuffer_t;

typedef struct {
    uint32_t *buffer;
    uint64_t buffer_size;
    /* 最後に実フレームバッファへ書いた内容のキャッシュ(通常RAM)。
     * フレームバッファ(WC/UC)は読み出しが極端に遅いので、差分検出は
     * VRAM ではなくこのシャドウとバックバッファの比較で行う。 */
    uint32_t *shadow;
    bool shadow_valid;
} double_buffer_t;

static framebuffer_t g_fb;
static double_buffer_t g_double_buffer = {
    .buffer = NULL,
    .buffer_size = 0u,
    .shadow = NULL,
    .shadow_valid = false,
};
static int g_ready = 0;
static uint32_t g_generation = 1u;
static bool g_copy_available = false;
static bool g_sse2_available = false;

static void *generic_map_framebuffer_chunk(uint64_t phys_addr)
{
#ifdef IMPLUS_DRIVER_MODULE
    return g_driver_api->hw.map_mmio_wc_range(phys_addr,
                                                GENERIC_FB_MAP_GRANULE);
#else
    return map_mmio_wc_virt(phys_addr);
#endif
}

static bool generic_cpu_has_sse2(void)
{
#if defined(PLATFORM_X86_64)
    uint32_t eax = 0u;
    uint32_t edx = 0u;
#ifdef IMPLUS_DRIVER_MODULE
    if (g_driver_api == NULL || g_driver_api->hal.cpu_get_id == NULL ||
        g_driver_api->hal.cpu_save_interrupts == NULL ||
        g_driver_api->hal.cpu_restore_interrupts == NULL ||
        g_driver_api->hal.cpu_disable_interrupts == NULL) {
        return false;
    }
    g_driver_api->hal.cpu_get_id(1u, 0u, &eax, NULL, NULL, &edx);
#else
    hal_cpu_get_id(1u, 0u, &eax, NULL, NULL, &edx);
#endif
    return (edx & (1u << 26)) != 0u;
#else
    return false;
#endif
}

#if defined(PLATFORM_X86_64)
/* Slicing bound for generic_copy_bytes(): the SSE blit to (potentially)
 * write-through framebuffer memory runs one bounded cli window per slice,
 * with the interrupts a pending timer tick needs enabled in between. The
 * whole shadow buffer is ~8 MB at 1080p (~14 MB at WQHD); copying all of it
 * under a single cli once took long enough to drop timer ticks (tick loss,
 * TODO_Performance_LinuxApps.md §10.8), which showed up as input stalls and
 * a lagging clock on slow framebuffer memory. 64 KiB per window stays well
 * under a millisecond even at sluggish (hundreds of MB/s) WC/WT rates while
 * the per-window fxsave cost remains negligible. */
#define GENERIC_FB_COPY_WINDOW_BYTES (64u * 1024u)

/* Copies exactly `bytes` (a multiple of 16) with interrupts OFF on entry.
 * Interrupt handling lives in generic_copy_bytes() so the slicing there can
 * open bounded gaps between windows.
 *
 * 1 反復 16B だった旧ループ(命令8本/16B)を、64B(=キャッシュライン/WC
 * バッファ 1 本)単位に展開した。WC バッファへ 1 ライン分を連続して
 * 書き切ることでバーストとしてフラッシュされやすくなり、解像度が上がって
 * 転送量が増えた時の命令オーバーヘッドも約 1/4 になる。端数(16B 単位)は
 * 後段の 16B ループで処理する。 */
static void generic_copy_sse2(void *destination, const void *source,
                              size_t bytes)
{
    uint8_t fpu_state[512] __attribute__((aligned(16)));
    uint8_t *dst = (uint8_t *)destination;
    const uint8_t *src = (const uint8_t *)source;

    /* Kernel entry paths do not save XMM state; preserve it around the store. */
    __asm__ volatile(
        "fxsave %[state]\n\t"
        "1:\n\t"
        "cmp $64, %[bytes]\n\t"
        "jb 3f\n\t"
        "prefetcht0 256(%[src])\n\t"
        "movdqu 0(%[src]), %%xmm0\n\t"
        "movdqu 16(%[src]), %%xmm1\n\t"
        "movdqu 32(%[src]), %%xmm2\n\t"
        "movdqu 48(%[src]), %%xmm3\n\t"
        "movntdq %%xmm0, 0(%[dst])\n\t"
        "movntdq %%xmm1, 16(%[dst])\n\t"
        "movntdq %%xmm2, 32(%[dst])\n\t"
        "movntdq %%xmm3, 48(%[dst])\n\t"
        "add $64, %[src]\n\t"
        "add $64, %[dst]\n\t"
        "sub $64, %[bytes]\n\t"
        "jmp 1b\n\t"
        "3:\n\t"
        "test %[bytes], %[bytes]\n\t"
        "jz 2f\n\t"
        "movdqu (%[src]), %%xmm0\n\t"
        "movntdq %%xmm0, (%[dst])\n\t"
        "add $16, %[src]\n\t"
        "add $16, %[dst]\n\t"
        "sub $16, %[bytes]\n\t"
        "jmp 3b\n\t"
        "2:\n\t"
        "sfence\n\t"
        "fxrstor %[state]"
        : [dst] "+r"(dst), [src] "+r"(src), [bytes] "+r"(bytes),
          [state] "+m"(fpu_state)
        :
        /* XMM0-3 are deliberately omitted from the clobber list: this file is
         * compiled with -mgeneral-regs-only, and the FXSAVE/FXRSTOR pair
         * restores the complete vector state before returning. */
        : "cc", "memory");
}
#endif

static void generic_copy_bytes(void *destination, const void *source,
                               uint64_t bytes)
{
    uint8_t *dst = (uint8_t *)destination;
    const uint8_t *src = (const uint8_t *)source;
    size_t length = (size_t)bytes;

#if defined(PLATFORM_X86_64)
    if (g_copy_available && g_sse2_available && length >= 64u) {
        /* FB_HAL_SAVE_INTERRUPTS() returns EFLAGS with interrupts cleared,
         * so EFLAGS.IF (bit 9) records whether the caller was running with
         * them enabled. Only then may this re-open them between windows --
         * if the caller had interrupts off (present under some spinlock),
         * the whole copy stays closed and the gaps honour that. */
        uint64_t interrupt_state = FB_HAL_SAVE_INTERRUPTS();
        bool gaps_allowed = (interrupt_state & (1ULL << 9)) != 0u;

        size_t lead = (size_t)(-(uintptr_t)dst) & 15u;
        if (lead > length) lead = length;
        if (lead != 0u) {
            memcpy(dst, src, lead);
            dst += lead;
            src += lead;
            length -= lead;
        }
        size_t simd_bytes = length & ~(size_t)15u;
        size_t tail = length - simd_bytes;
        while (simd_bytes != 0u) {
            size_t window = simd_bytes > GENERIC_FB_COPY_WINDOW_BYTES
                                ? GENERIC_FB_COPY_WINDOW_BYTES
                                : simd_bytes;
            FB_HAL_DISABLE_INTERRUPTS();
            generic_copy_sse2(dst, src, window);
            dst += window;
            src += window;
            simd_bytes -= window;
            /* A pending timer tick becomes deliverable in the gap; pause
             * briefly so a just-asserted line gets latched before the next
             * window closes again. All XMM state is back in the owning
             * thread's fxsave region by now (fxrstor ran at window end), so
             * a preemption here cannot lose anything but integer state. */
            if (gaps_allowed && simd_bytes != 0u) {
                FB_HAL_ENABLE_INTERRUPTS();
                FB_HAL_PAUSE();
            }
        }
        if (tail != 0u) memcpy(dst, src, tail);
        FB_HAL_RESTORE_INTERRUPTS(interrupt_state);
        return;
    }
#endif
    memcpy(dst, src, length);
}

static void generic_copy_string(char *dst, uint32_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0u) {
        return;
    }
    uint32_t i = 0u;
    if (src != NULL) {
        while (i + 1u < dst_size && src[i] != '\0') {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

static void generic_publish_display_event(uint16_t action, const char *detail) {
#ifdef IMPLUS_DRIVER_MODULE
    if (g_driver_api == NULL || g_driver_api->pnp_notify == NULL) {
        return;
    }

    pnp_event_t event;
    pnp_event_init(&event,
                   action,
                   PNP_BUS_DISPLAY,
                   PNP_CLASS_DISPLAY,
                   "ImplusOS_Generic_Display_Driver.ELF",
                   "ImplusOS Generic Display",
                   detail);
    event.location0 = g_fb.width;
    event.location1 = g_fb.height;
    g_driver_api->pnp_notify(&event);
#else
    (void)action;
    (void)detail;
#endif
}

static bool map_framebuffer_chunks(uint64_t phys_addr, uint64_t size_bytes) {
    if (size_bytes == 0) {
        return false;
    }

    uint64_t base_phys = phys_addr & ~(GENERIC_FB_MAP_GRANULE - 1ULL);
    uint64_t base_offset = phys_addr - base_phys;
    uint64_t total_span = base_offset + size_bytes;
    uint64_t chunks_u64 =
        (total_span + GENERIC_FB_MAP_GRANULE - 1ULL) / GENERIC_FB_MAP_GRANULE;

    if (chunks_u64 == 0 || chunks_u64 > GENERIC_FB_MAX_MAPPINGS) {
        return false;
    }

    for (uint32_t i = 0; i < GENERIC_FB_MAX_MAPPINGS; ++i) {
        g_fb.mapped_bases[i] = NULL;
    }

    for (uint32_t i = 0; i < (uint32_t)chunks_u64; ++i) {
        uint64_t chunk_phys = base_phys + ((uint64_t)i * GENERIC_FB_MAP_GRANULE);
        void *chunk_virt = generic_map_framebuffer_chunk(chunk_phys);
        if (chunk_virt == NULL) {
            return false;
        }
        g_fb.mapped_bases[i] = (uint8_t *)chunk_virt;
    }

    g_fb.map_offset_bytes = base_offset;
    g_fb.mapped_chunks = (uint32_t)chunks_u64;
    g_fb.mapped_linear = g_fb.mapped_bases[0] + base_offset;
    g_fb.is_linear = true;
    for (uint32_t i = 1u; i < g_fb.mapped_chunks; ++i) {
        if (g_fb.mapped_bases[i] !=
            g_fb.mapped_bases[0] + ((uint64_t)i * GENERIC_FB_MAP_GRANULE)) {
            g_fb.is_linear = false;
            break;
        }
    }
    return true;
}

static inline volatile uint8_t *resolve_pixel_addr(uint64_t pixel_index) {
    uint64_t byte_offset =
        g_fb.map_offset_bytes + (pixel_index * (uint64_t)GENERIC_FB_BYTES_PER_PIXEL);
    uint64_t chunk_index = byte_offset / GENERIC_FB_MAP_GRANULE;
    if (chunk_index >= g_fb.mapped_chunks) {
        return NULL;
    }

    uint64_t chunk_offset = byte_offset % GENERIC_FB_MAP_GRANULE;
    return (volatile uint8_t *)(g_fb.mapped_bases[chunk_index] + chunk_offset);
}

bool generic_fb_set(const driver_boot_framebuffer_t *framebuffer) {
    int was_ready = g_ready;

    if (framebuffer == NULL && was_ready) {
        generic_publish_display_event(PNP_EVENT_DEVICE_REMOVED,
                                      "boot framebuffer detached");
    }

    g_ready = 0;
    g_copy_available = false;
    g_sse2_available = false;
    g_fb.mapped_chunks = 0;
    ++g_generation;

    g_double_buffer.shadow_valid = false;
    if (g_double_buffer.shadow != NULL) {
        free(g_double_buffer.shadow);
        g_double_buffer.shadow = NULL;
    }
    if (g_double_buffer.buffer != NULL) {
        free(g_double_buffer.buffer);
        g_double_buffer.buffer = NULL;
        g_double_buffer.buffer_size = 0u;
    }

    if (!framebuffer || !framebuffer->addr ||
        framebuffer->width == 0 || framebuffer->height == 0 ||
        framebuffer->pixels_per_scan_line < framebuffer->width) {
        if (framebuffer == NULL) {
            memset(&g_fb, 0, sizeof(g_fb));
        }
        return false;
    }

    uint32_t bytes_per_pixel = framebuffer->bytes_per_pixel;
    if (bytes_per_pixel == 0) {
        bytes_per_pixel = GENERIC_FB_BYTES_PER_PIXEL;
    }
    if (bytes_per_pixel != GENERIC_FB_BYTES_PER_PIXEL) {
        return false;
    }

    uint64_t required_bytes =
        (uint64_t)framebuffer->pixels_per_scan_line *
        (uint64_t)framebuffer->height *
        (uint64_t)bytes_per_pixel;
    if (framebuffer->size_bytes != 0 &&
        required_bytes > framebuffer->size_bytes) {
        return false;
    }

    if ((((uint64_t)(uintptr_t)framebuffer->addr) &
         (GENERIC_FB_BYTES_PER_PIXEL - 1ULL)) != 0ULL) {
        return false;
    }

    if (!map_framebuffer_chunks((uint64_t)(uintptr_t)framebuffer->addr, required_bytes)) {
        return false;
    }

#ifdef IMPLUS_DRIVER_MODULE
    /* driver_module_init() validates the memcpy callback before publishing
     * the descriptor; avoid the local memcpy macro expanding this access. */
    g_copy_available = g_driver_api != NULL;
#else
    g_copy_available = true;
#endif
    g_sse2_available = generic_cpu_has_sse2();

    g_fb.width = framebuffer->width;
    g_fb.height = framebuffer->height;
    g_fb.pixels_per_scan_line = framebuffer->pixels_per_scan_line;
    g_fb.size_bytes = required_bytes;

    uint64_t buffer_size = (uint64_t)g_fb.pixels_per_scan_line * g_fb.height * sizeof(uint32_t);
    uint32_t *buffer = (uint32_t *)malloc(buffer_size);
    if (buffer == NULL) {
        return false;
    }

    memset(buffer, 0, (size_t)buffer_size);

    g_double_buffer.buffer = buffer;
    g_double_buffer.buffer_size = buffer_size;

    /* シャドウは任意。確保に失敗したら従来どおり毎回全面転送にフォールバック。
     * 差分比較は 64bit 単位で行うので、両バッファの 8B アライメントが
     * 一致していることを要求する。 */
    uint32_t *shadow = (uint32_t *)malloc(buffer_size);
    if (shadow != NULL &&
        (((uintptr_t)shadow ^ (uintptr_t)buffer) & 7u) == 0u) {
        g_double_buffer.shadow = shadow;
        g_double_buffer.shadow_valid = false; /* 初回 present で全面同期 */
    } else if (shadow != NULL) {
        free(shadow);
    }

    g_ready = 1;
    generic_publish_display_event(was_ready ?
                                  PNP_EVENT_DEVICE_CHANGED :
                                  PNP_EVENT_DEVICE_ADDED,
                                  was_ready ?
                                  "boot framebuffer changed" :
                                  "boot framebuffer ready");

    return true;
}

bool fb_probe(void) {
    return g_ready != 0;
}

bool fb_init(void) {
    return g_ready != 0;
}

bool fb_is_ready(void) {
    return g_ready != 0;
}

uint32_t fb_width(void) {
    return g_fb.width;
}

uint32_t fb_height(void) {
    return g_fb.height;
}

uint32_t fb_generation(void) {
    return g_generation;
}

bool fb_poll_config(void) {
    return false;
}

uint32_t fb_monitor_count(void) {
    return g_ready ? 1u : 0u;
}

bool fb_get_topology(display_topology_t *out_topology) {
    if (!g_ready || out_topology == NULL) {
        return false;
    }
    memset(out_topology, 0, sizeof(*out_topology));
    out_topology->generation = g_generation;
    out_topology->monitor_count = 1u;
    out_topology->primary_monitor = 0u;
    out_topology->origin_x = 0;
    out_topology->origin_y = 0;
    out_topology->width = g_fb.width;
    out_topology->height = g_fb.height;
    return true;
}

bool fb_get_monitor_info(uint32_t monitor_index, display_monitor_info_t *out_info) {
    if (!g_ready || out_info == NULL || monitor_index != 0u) {
        return false;
    }
    memset(out_info, 0, sizeof(*out_info));
    out_info->index = 0u;
    out_info->id = 0u;
    out_info->flags = DISPLAY_MONITOR_FLAG_CONNECTED |
                      DISPLAY_MONITOR_FLAG_PRIMARY |
                      DISPLAY_MONITOR_FLAG_SYNTHETIC_MODE;
    out_info->output_type = DISPLAY_OUTPUT_FRAMEBUFFER;
    out_info->x = 0;
    out_info->y = 0;
    out_info->width = g_fb.width;
    out_info->height = g_fb.height;
    out_info->refresh_millihz = 60000u;
    out_info->current_mode = 0u;
    out_info->mode_count = 1u;
    out_info->generation = g_generation;
    generic_copy_string(out_info->name, sizeof(out_info->name),
                        "ImplusOS Generic Display");
    generic_copy_string(out_info->output_name, sizeof(out_info->output_name),
                        "framebuffer0");
    return true;
}

bool fb_get_mode_info(uint32_t monitor_index, uint32_t mode_index,
                      display_mode_info_t *out_info) {
    if (!g_ready || out_info == NULL ||
        monitor_index != 0u || mode_index != 0u) {
        return false;
    }
    memset(out_info, 0, sizeof(*out_info));
    out_info->monitor_index = 0u;
    out_info->mode_index = 0u;
    out_info->flags = DISPLAY_MODE_FLAG_CURRENT |
                      DISPLAY_MODE_FLAG_PREFERRED |
                      DISPLAY_MODE_FLAG_SYNTHETIC;
    out_info->width = g_fb.width;
    out_info->height = g_fb.height;
    out_info->stride = g_fb.pixels_per_scan_line;
    out_info->bits_per_pixel = 32u;
    out_info->refresh_millihz = 60000u;
    generic_copy_string(out_info->name, sizeof(out_info->name), "Current");
    return true;
}

bool fb_set_mode(uint32_t monitor_index, uint32_t mode_index) {
    (void)monitor_index;
    (void)mode_index;
    return false;
}

void fb_draw_pixel(uint32_t x, uint32_t y, uint32_t color) {
    if (!g_ready || !g_double_buffer.buffer) return;
    if (x >= g_fb.width || y >= g_fb.height) return;

    uint64_t pixel_index = (uint64_t)y * g_fb.pixels_per_scan_line + x;
    if (pixel_index < g_double_buffer.buffer_size / sizeof(uint32_t)) {
        g_double_buffer.buffer[pixel_index] = color;
    }
}

void fb_fill_rect(uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t color) {
    if (!g_ready || !g_double_buffer.buffer || w == 0 || h == 0) {
        return;
    }
    if (x >= g_fb.width || y >= g_fb.height) {
        return;
    }

    uint64_t x_end64 = (uint64_t)x + (uint64_t)w;
    uint64_t y_end64 = (uint64_t)y + (uint64_t)h;
    if (x_end64 > g_fb.width) {
        x_end64 = g_fb.width;
    }
    if (y_end64 > g_fb.height) {
        y_end64 = g_fb.height;
    }

    uint32_t x_end = (uint32_t)x_end64;
    uint32_t y_end = (uint32_t)y_end64;
    if (x_end <= x || y_end <= y) {
        return;
    }

    uint64_t buffer_pixels = g_double_buffer.buffer_size / sizeof(uint32_t);
    for (uint32_t py = y; py < y_end; ++py) {
        uint64_t row_start = (uint64_t)py * g_fb.pixels_per_scan_line;
        uint64_t paint_begin = row_start + (uint64_t)x;
        uint64_t paint_end = row_start + (uint64_t)x_end;
        if (paint_begin >= buffer_pixels) {
            break;
        }
        if (paint_end > buffer_pixels) {
            paint_end = buffer_pixels;
        }

        uint64_t count = paint_end - paint_begin;
        uint32_t *row = &g_double_buffer.buffer[paint_begin];
        while (count != 0u && (((uintptr_t)row & 7u) != 0u)) {
            *row++ = color;
            --count;
        }
        uint64_t pair = ((uint64_t)color << 32) | color;
        uint64_t *row64 = (uint64_t *)row;
        while (count >= 2u) {
            *row64++ = pair;
            count -= 2u;
        }
        if (count != 0u) {
            *(uint32_t *)row64 = color;
        }
    }
}

void fb_blit(uint32_t x, uint32_t y, uint32_t w, uint32_t h,
             const uint32_t *pixels, uint32_t src_stride) {
    if (!g_ready || !g_double_buffer.buffer || pixels == NULL ||
        w == 0u || h == 0u || src_stride < w) {
        return;
    }
    if (x >= g_fb.width || y >= g_fb.height) {
        return;
    }
    if (w > g_fb.width - x) {
        w = g_fb.width - x;
    }
    if (h > g_fb.height - y) {
        h = g_fb.height - y;
    }
    if (w == 0u || h == 0u) {
        return;
    }

    uint64_t buffer_pixels = g_double_buffer.buffer_size / sizeof(uint32_t);
    for (uint32_t row = 0u; row < h; ++row) {
        uint64_t dst_off = (uint64_t)(y + row) * g_fb.pixels_per_scan_line + x;
        if (dst_off >= buffer_pixels) {
            break;
        }
        uint64_t copy_w = (uint64_t)w;
        uint64_t remaining = buffer_pixels - dst_off;
        if (copy_w > remaining) {
            copy_w = remaining;
        }
        memcpy(&g_double_buffer.buffer[dst_off],
               &pixels[(uint64_t)row * src_stride],
               (size_t)copy_w * sizeof(uint32_t));
    }
}

static void copy_row_to_framebuffer(uint64_t pixel_index,
                                    const uint8_t *src,
                                    uint64_t row_bytes)
{
    uint64_t byte_offset = g_fb.map_offset_bytes + (pixel_index * sizeof(uint32_t));
    uint64_t chunk_index = byte_offset / GENERIC_FB_MAP_GRANULE;

    if (chunk_index >= g_fb.mapped_chunks) {
        return;
    }

    uint64_t chunk_offset = byte_offset % GENERIC_FB_MAP_GRANULE;
    uint8_t *dst = g_fb.mapped_bases[chunk_index] + chunk_offset;
    uint64_t remaining_in_chunk = GENERIC_FB_MAP_GRANULE - chunk_offset;

    uint64_t remaining = row_bytes;
    uint64_t copied = 0u;
    while (remaining != 0u && chunk_index < g_fb.mapped_chunks) {
        uint64_t part = remaining < remaining_in_chunk ? remaining : remaining_in_chunk;
        generic_copy_bytes((void *)dst, (const void *)(src + copied), part);
        copied += part;
        remaining -= part;
        ++chunk_index;
        if (remaining != 0u) {
            dst = g_fb.mapped_bases[chunk_index];
            remaining_in_chunk = GENERIC_FB_MAP_GRANULE;
        }
    }
}

static bool clip_rect_to_framebuffer(const display_rect_t *input,
                                     uint32_t *x_out,
                                     uint32_t *y_out,
                                     uint32_t *w_out,
                                     uint32_t *h_out)
{
    if (input == NULL || input->w == 0u || input->h == 0u ||
        g_fb.width == 0u || g_fb.height == 0u) {
        return false;
    }

    int64_t x0 = input->x;
    int64_t y0 = input->y;
    int64_t x1 = x0 + (int64_t)input->w;
    int64_t y1 = y0 + (int64_t)input->h;
    if (x1 <= 0 || y1 <= 0 ||
        x0 >= (int64_t)g_fb.width ||
        y0 >= (int64_t)g_fb.height) {
        return false;
    }

    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > (int64_t)g_fb.width) x1 = (int64_t)g_fb.width;
    if (y1 > (int64_t)g_fb.height) y1 = (int64_t)g_fb.height;
    if (x1 <= x0 || y1 <= y0) {
        return false;
    }

    *x_out = (uint32_t)x0;
    *y_out = (uint32_t)y0;
    *w_out = (uint32_t)(x1 - x0);
    *h_out = (uint32_t)(y1 - y0);
    return true;
}

/* バックバッファ a とシャドウ b の n ピクセルを比較し、変更のあった範囲
 * [*first, *last) を返す。変更が無ければ false。
 * 比較は通常RAM同士(キャッシュ可能)なので、WC/UC の VRAM への書き込みに
 * 比べて桁違いに速い。a と b は 8B アライメントが一致している前提
 * (generic_fb_set で保証)。 */
static bool find_changed_span(const uint32_t *a, const uint32_t *b, uint32_t n,
                              uint32_t *first, uint32_t *last)
{
    uint32_t lo = 0u;

    if ((((uintptr_t)a) & 7u) != 0u && n != 0u) {
        if (a[0] != b[0]) {
            goto lo_found;
        }
        lo = 1u;
    }
    while (lo + 2u <= n &&
           *(const uint64_t *)(a + lo) == *(const uint64_t *)(b + lo)) {
        lo += 2u;
    }
    while (lo < n && a[lo] == b[lo]) {
        ++lo;
    }
    if (lo >= n) {
        return false;
    }

lo_found:;
    uint32_t hi = n;
    while (hi > lo && (((uintptr_t)(a + hi)) & 7u) != 0u) {
        if (a[hi - 1u] != b[hi - 1u]) {
            *first = lo;
            *last = hi;
            return true;
        }
        --hi;
    }
    while (hi >= lo + 2u &&
           *(const uint64_t *)(a + hi - 2u) == *(const uint64_t *)(b + hi - 2u)) {
        hi -= 2u;
    }
    while (hi > lo && a[hi - 1u] == b[hi - 1u]) {
        --hi;
    }
    *first = lo;
    *last = hi;
    return true;
}

/* 変更のあった行・範囲だけを実フレームバッファへ転送する。
 * 静止画面が多いデスクトップでは転送量が劇的に減り、解像度に比例して
 * 増える WC 書き込みコストをほぼ回避できる。 */
static void present_diff(void)
{
    const uint32_t ppl = g_fb.pixels_per_scan_line;
    const uint32_t width = g_fb.width;
    uint32_t *back = g_double_buffer.buffer;
    uint32_t *shadow = g_double_buffer.shadow;

    for (uint32_t y = 0u; y < g_fb.height; ++y) {
        uint64_t row_pix = (uint64_t)y * ppl;
        uint32_t first = 0u;
        uint32_t last = 0u;
        if (!find_changed_span(back + row_pix, shadow + row_pix, width,
                               &first, &last)) {
            continue;
        }

        first &= ~(GENERIC_FB_DIFF_ALIGN_PIXELS - 1u);
        last = (last + GENERIC_FB_DIFF_ALIGN_PIXELS - 1u) &
               ~(GENERIC_FB_DIFF_ALIGN_PIXELS - 1u);
        if (last > width) {
            last = width;
        }

        uint64_t pixel_index = row_pix + first;
        uint64_t bytes = (uint64_t)(last - first) * sizeof(uint32_t);
        const uint8_t *src = (const uint8_t *)(back + pixel_index);

        if (g_fb.is_linear) {
            generic_copy_bytes(g_fb.mapped_linear +
                                   pixel_index * sizeof(uint32_t),
                               src, bytes);
        } else {
            copy_row_to_framebuffer(pixel_index, src, bytes);
        }
        memcpy(shadow + pixel_index, src, (size_t)bytes);
    }
}

void fb_present(void) {
    if (!g_ready || !g_double_buffer.buffer) {
        return;
    }

    if (g_double_buffer.shadow != NULL && g_double_buffer.shadow_valid) {
        present_diff();
        return;
    }

    uint8_t *src_bytes = (uint8_t *)g_double_buffer.buffer;
    uint64_t row_bytes = (uint64_t)g_fb.width * sizeof(uint32_t);
    uint64_t scan_line_bytes = (uint64_t)g_fb.pixels_per_scan_line * sizeof(uint32_t);

    if (g_fb.is_linear) {
        generic_copy_bytes(g_fb.mapped_linear, src_bytes,
                           scan_line_bytes * g_fb.height);
    } else {
        for (uint32_t y = 0; y < g_fb.height; ++y) {
            uint64_t pixel_index = (uint64_t)y * g_fb.pixels_per_scan_line;
            uint8_t *src = src_bytes + (y * scan_line_bytes);
            copy_row_to_framebuffer(pixel_index, src, row_bytes);
        }
    }

    /* 全面転送した内容でシャドウを同期し、以降は差分転送に切り替える。 */
    if (g_double_buffer.shadow != NULL) {
        memcpy(g_double_buffer.shadow, g_double_buffer.buffer,
               (size_t)g_double_buffer.buffer_size);
        g_double_buffer.shadow_valid = true;
    }
}

void fb_present_rects(const display_rect_t *rects, uint32_t count)
{
    if (!g_ready || !g_double_buffer.buffer || rects == NULL || count == 0u) {
        fb_present();
        return;
    }

    uint8_t *src_bytes = (uint8_t *)g_double_buffer.buffer;
    uint64_t scan_line_bytes = (uint64_t)g_fb.pixels_per_scan_line * sizeof(uint32_t);
    bool sync_shadow = (g_double_buffer.shadow != NULL &&
                        g_double_buffer.shadow_valid);

    for (uint32_t i = 0u; i < count; ++i) {
        uint32_t x = 0u;
        uint32_t y = 0u;
        uint32_t w = 0u;
        uint32_t h = 0u;
        if (!clip_rect_to_framebuffer(&rects[i], &x, &y, &w, &h)) {
            continue;
        }

        uint64_t row_bytes = (uint64_t)w * sizeof(uint32_t);
        for (uint32_t row = 0u; row < h; ++row) {
            uint64_t pixel_index =
                (uint64_t)(y + row) * g_fb.pixels_per_scan_line + x;
            const uint8_t *src =
                src_bytes + ((uint64_t)(y + row) * scan_line_bytes) +
                ((uint64_t)x * sizeof(uint32_t));
            copy_row_to_framebuffer(pixel_index, src, row_bytes);
            /* VRAM に書いた分はシャドウにも反映する。反映しないと、後の
             * fb_present() の差分判定が実際の VRAM 内容とずれる。 */
            if (sync_shadow) {
                memcpy(g_double_buffer.shadow + pixel_index, src,
                       (size_t)row_bytes);
            }
        }
    }
}

static void *generic_fb_get_framebuffer(void) {
    return g_double_buffer.buffer;
}

static const driver_display_t g_generic_fb_driver = {
    .name = GENERIC_FB_DEVICE_NAME,
    .probe = fb_probe,
    .init = fb_init,
    .is_ready = fb_is_ready,
    .width = fb_width,
    .height = fb_height,
    .draw_pixel = fb_draw_pixel,
    .fill_rect = fb_fill_rect,
    .present = fb_present,
    .blit = fb_blit,
    .present_rects = fb_present_rects,
    .set_framebuffer = generic_fb_set,
    .get_framebuffer = generic_fb_get_framebuffer,
    .get_generation = fb_generation,
    .poll_config = fb_poll_config,
    .get_monitor_count = fb_monitor_count,
    .get_topology = fb_get_topology,
    .get_monitor_info = fb_get_monitor_info,
    .get_mode_info = fb_get_mode_info,
    .set_mode = fb_set_mode,
};

#ifdef IMPLUS_DRIVER_MODULE

static void generic_fb_driver_shutdown(void)
{
    (void)generic_fb_set(NULL);
    g_driver_api = NULL;
}

static const driver_module_descriptor_t g_generic_fb_module = {
    .magic = DRIVER_DESCRIPTOR_MAGIC,
    .version = DRIVER_DESCRIPTOR_VERSION,
    .kind = DEVICE_TYPE_DISPLAY,
    .load_priority = 90u,
    .deps = { NULL },
    .driver_api = &g_generic_fb_driver,
    .shutdown = generic_fb_driver_shutdown,
};

#undef malloc
#undef free
#undef map_mmio_virt
#undef memcpy
#undef memset
#undef strcmp

const driver_module_descriptor_t *driver_module_init(const driver_binary_t *api) {
    if (!api) return NULL;

    if (!api->malloc || !api->free ||
        !api->map_mmio_virt || !api->hw.map_mmio_wc_range ||
        !api->memcpy || !api->memset) {
        return NULL;
    }

    g_driver_api = api;
    return &g_generic_fb_module;
}

#endif