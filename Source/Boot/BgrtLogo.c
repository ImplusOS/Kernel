#include "BgrtLogo.h"

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "Platform/acpi/ACPI.h"
#include "Drivers/Module/Display_Main.h"
#include "MemoryManagement/Memory_Main.h"
#include "mmu/Paging_Main.h"
#include "../../../BootManager/Source/Bgrt.h"

#if defined(PLATFORM_ARM64)
#define BGRT_LOGO_MAP_GRANULE (1024ULL * 1024ULL)
#else
#define BGRT_LOGO_MAP_GRANULE (2ULL * 1024ULL * 1024ULL)
#endif

#define BGRT_LOGO_BUFFER_BYTES (64u * 1024u)

/*
 * Maps a physically contiguous range through map_mmio_virt(), whose mapping
 * granularity differs per architecture, and verifies that the resulting
 * virtual chunks are contiguous. Returns NULL if any chunk cannot be mapped.
 */
static uint8_t *bgrt_map_phys_range(uint64_t phys_addr, uint64_t size)
{
    if (phys_addr == 0 || size == 0) {
        return NULL;
    }
    if (phys_addr + size < phys_addr) {
        return NULL;
    }

    uint64_t base = phys_addr & ~(BGRT_LOGO_MAP_GRANULE - 1ULL);
    uint64_t offset = phys_addr - base;
    uint64_t span = offset + size;
    if (span < offset) {
        return NULL;
    }

    uint64_t chunks = (span + BGRT_LOGO_MAP_GRANULE - 1ULL) /
                      BGRT_LOGO_MAP_GRANULE;
    if (chunks == 0 || chunks > 256ULL) {
        return NULL;
    }

    uint8_t *first = NULL;
    for (uint64_t i = 0; i < chunks; ++i) {
        uint64_t chunk_phys = base + i * BGRT_LOGO_MAP_GRANULE;
        uint8_t *mapped = (uint8_t *)map_mmio_virt(chunk_phys);
        if (mapped == NULL) {
            return NULL;
        }
        if (i == 0) {
            first = mapped;
        } else if (mapped != first + i * BGRT_LOGO_MAP_GRANULE) {
            return NULL;
        }
    }
    return first + offset;
}

bool bgrt_logo_draw(void)
{
    const acpi_info_t *acpi = acpi_get_info();
    if (acpi == NULL || !acpi->has_bgrt || acpi->bgrt_image_address == 0 ||
        acpi->bgrt_image_type != BGRT_IMAGE_TYPE_BITMAP) {
        return false;
    }
    if (display_width() == 0u || display_height() == 0u) {
        return false;
    }

    uint8_t *header = bgrt_map_phys_range(acpi->bgrt_image_address,
                                          sizeof(BGRT_BITMAP_HEADER));
    if (header == NULL) {
        return false;
    }

    bgrt_bitmap_info_t info;
    if (!bgrt_parse_bitmap_header(header, &info)) {
        return false;
    }

    uint8_t *image = bgrt_map_phys_range(acpi->bgrt_image_address,
                                         info.total_size);
    if (image == NULL) {
        return false;
    }
    if (!bgrt_parse_bitmap(image, info.total_size, &info) ||
        info.pixels == NULL) {
        return false;
    }

    uint32_t screen_w = display_width();
    uint32_t screen_h = display_height();
    if (screen_w == 0u || screen_h == 0u) {
        return false;
    }

    uint32_t offset_x = acpi->bgrt_image_offset_x;
    uint32_t offset_y = acpi->bgrt_image_offset_y;
    if (offset_x >= screen_w || offset_y >= screen_h) {
        return true;
    }

    uint32_t draw_w = (info.width < screen_w - offset_x)
                          ? info.width
                          : (screen_w - offset_x);
    uint32_t draw_h = (info.height < screen_h - offset_y)
                          ? info.height
                          : (screen_h - offset_y);
    if (draw_w == 0u || draw_h == 0u) {
        return true;
    }

    uint64_t row_bytes = (uint64_t)draw_w * sizeof(uint32_t);
    if (row_bytes == 0u || row_bytes > BGRT_LOGO_BUFFER_BYTES) {
        return false;
    }
    uint32_t rows_per_chunk = (uint32_t)(BGRT_LOGO_BUFFER_BYTES / row_bytes);
    if (rows_per_chunk == 0u) {
        rows_per_chunk = 1u;
    }
    if (rows_per_chunk > draw_h) {
        rows_per_chunk = draw_h;
    }

    uint32_t *buffer =
        (uint32_t *)malloc((uint64_t)rows_per_chunk * row_bytes);
    if (buffer == NULL) {
        return false;
    }

    uint32_t bpp = info.bytes_per_pixel;
    for (uint32_t y0 = 0u; y0 < draw_h; y0 += rows_per_chunk) {
        uint32_t rows = draw_h - y0;
        if (rows > rows_per_chunk) {
            rows = rows_per_chunk;
        }
        for (uint32_t r = 0u; r < rows; ++r) {
            uint32_t y = y0 + r;
            uint32_t src_y = info.top_down ? y : (info.height - 1u - y);
            const uint8_t *src =
                info.pixels + (uint64_t)src_y * info.row_size;
            uint32_t *dst = buffer + (uint64_t)r * draw_w;
            if (bpp == 3u) {
                for (uint32_t x = 0u; x < draw_w; ++x, src += 3) {
                    dst[x] = 0xFF000000u |
                             ((uint32_t)src[2] << 16) |
                             ((uint32_t)src[1] << 8) |
                             (uint32_t)src[0];
                }
            } else {
                /* 32-bpp BGRX: the fourth byte is reserved, never alpha. */
                for (uint32_t x = 0u; x < draw_w; ++x, src += 4) {
                    dst[x] = 0xFF000000u |
                             ((uint32_t)src[2] << 16) |
                             ((uint32_t)src[1] << 8) |
                             (uint32_t)src[0];
                }
            }
        }
        display_blit(offset_x, offset_y + y0, draw_w, rows, buffer, draw_w);
    }

    free(buffer);
    display_present();
    return true;
}
