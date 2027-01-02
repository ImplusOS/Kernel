#include "Printf.h"

#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Debug/Serial/Serial.h"
#include "Drivers/Module/Display.h"
#include "Drivers/Module/DisplayManager.h"
#include "Kernel/Config.h"

#define STB_TRUETYPE_IMPLEMENTATION
#define STBTT_STATIC
#define STB_TRUETYPE_NO_STDIO
#define STBTT_assert(x)

#define STBTT_memcpy  memcpy
#define STBTT_memset  memset
#define STBTT_memmove memmove
#define STBTT_strlen  strlen

#define STBTT_sqrt(x)   sqrt(x)
#define STBTT_pow(x,y)  pow(x,y)
#define STBTT_fmod(x,y) fmod(x,y)
#define STBTT_cos(x)    cos(x)
#define STBTT_acos(x)   acos(x)
#define STBTT_fabs(x)   fabs(x)
#define STBTT_ifloor(x) ((int)floor(x))
#define STBTT_iceil(x)  ((int)ceil(x))

#include "../../../../Vendor/Header/stb_truetype.h"

#define ROW_PIXELS   18
#define GLYPH_PIXELS 24
#define GLYPH_FIRST  0x20
#define GLYPH_COUNT  95u
#define ROWS_MAX     240u
#define ROW_CHARS    320u
#define TAB_SPACES   4u
#define TEXT_LEVEL   0xD8u

typedef struct {
    uint8_t cover[ROW_PIXELS][GLYPH_PIXELS];
    uint32_t advance;
} glyph_t;

static uint32_t *g_frame;
static uint32_t g_frame_stride;
static uint32_t g_frame_width;
static uint32_t g_frame_height;
static const uint8_t *g_font_data;

static glyph_t *g_glyphs;
static char (*g_text)[ROW_CHARS];
static uint32_t *g_strip;
static uint32_t g_width;
static uint32_t g_rows;
static uint32_t g_row;
static uint32_t g_used;
static uint32_t g_pen;
static bool g_on_driver;
static bool g_loading;

void debugger_init(const BOOT_INFO *boot_info)
{
    if (boot_info == NULL) {
        return;
    }
    g_frame = (uint32_t *)(uintptr_t)boot_info->FrameBufferBase;
    g_frame_stride = boot_info->PixelsPerScanLine;
    g_frame_width = boot_info->HorizontalResolution;
    g_frame_height = boot_info->VerticalResolution;
    g_font_data = (const uint8_t *)(uintptr_t)boot_info->FontDataAddress;
}

static void glyph_load(const stbtt_fontinfo *font, float scale, int ascent, uint32_t index)
{
    glyph_t *glyph = &g_glyphs[index];
    const int code = GLYPH_FIRST + (int)index;
    int advance = 0;
    int left = 0;
    int top = 0;
    int right = 0;
    int bottom = 0;
    stbtt_GetCodepointHMetrics(font, code, &advance, NULL);
    stbtt_GetCodepointBitmapBox(font, code, scale, scale, &left, &top, &right, &bottom);
    const int x = left > 0 ? left : 0;
    const int y = ascent + top > 0 ? ascent + top : 0;
    const int width = right - left < GLYPH_PIXELS - x ? right - left : GLYPH_PIXELS - x;
    const int height = bottom - top < ROW_PIXELS - y ? bottom - top : ROW_PIXELS - y;
    if (width > 0 && height > 0) {
        stbtt_MakeCodepointBitmap(font, &glyph->cover[y][x], width, height, GLYPH_PIXELS, scale,
                                  scale, code);
    }
    const uint32_t step = (uint32_t)((float)advance * scale + 0.5f);
    glyph->advance = step == 0u ? 1u : step > GLYPH_PIXELS ? GLYPH_PIXELS : step;
}

static bool glyphs_load(void)
{
    if (g_glyphs != NULL) {
        return true;
    }
    stbtt_fontinfo font;
    if (g_font_data == NULL ||
        stbtt_InitFont(&font, g_font_data, stbtt_GetFontOffsetForIndex(g_font_data, 0)) == 0) {
        return false;
    }
    g_glyphs = malloc(GLYPH_COUNT * sizeof(*g_glyphs));
    g_text = malloc(ROWS_MAX * sizeof(*g_text));
    if (g_glyphs == NULL || g_text == NULL) {
        return false;
    }
    memset(g_glyphs, 0, GLYPH_COUNT * sizeof(*g_glyphs));
    const float scale = stbtt_ScaleForPixelHeight(&font, (float)ROW_PIXELS);
    int ascent = 0;
    int descent = 0;
    int gap = 0;
    stbtt_GetFontVMetrics(&font, &ascent, &descent, &gap);
    for (uint32_t i = 0u; i < GLYPH_COUNT; ++i) {
        glyph_load(&font, scale, (int)((float)ascent * scale), i);
    }
    return true;
}

static const glyph_t *glyph_of(char c)
{
    const uint32_t index = (uint32_t)(uint8_t)c - GLYPH_FIRST;
    return &g_glyphs[index < GLYPH_COUNT ? index : (uint32_t)('?' - GLYPH_FIRST)];
}

static void strip_draw(const char *text)
{
    memset(g_strip, 0, (size_t)g_width * ROW_PIXELS * sizeof(*g_strip));
    uint32_t pen = 0u;
    for (; *text != '\0'; ++text) {
        const glyph_t *glyph = glyph_of(*text);
        for (uint32_t y = 0u; y < ROW_PIXELS; ++y) {
            uint32_t *out = g_strip + (size_t)y * g_width + pen;
            for (uint32_t x = 0u; x < GLYPH_PIXELS && pen + x < g_width; ++x) {
                const uint32_t level = glyph->cover[y][x] * TEXT_LEVEL / 255u;
                if (level > (out[x] & 0xFFu)) {
                    out[x] = level * 0x010101u;
                }
            }
        }
        pen += glyph->advance;
    }
}

static void row_paint(uint32_t row)
{
    const uint32_t top = row * ROW_PIXELS;
    strip_draw(g_text[row]);
    if (g_on_driver) {
        display_blit(0u, top, g_width, ROW_PIXELS, g_strip, g_width);
        return;
    }
    for (uint32_t y = 0u; y < ROW_PIXELS; ++y) {
        const uint32_t *from = g_strip + (size_t)y * g_width;
        uint32_t *to = g_frame + (size_t)(top + y) * g_frame_stride;
        for (uint32_t x = 0u; x < g_width; ++x) {
            to[x] = from[x];
        }
    }
}

static void rows_show(uint32_t first, uint32_t count)
{
    for (uint32_t i = 0u; i < count; ++i) {
        row_paint(first + i);
    }
    if (g_on_driver) {
        const display_rect_t area = { 0, (int32_t)(first * ROW_PIXELS), g_width, count * ROW_PIXELS };
        display_manager_present_rects(&area, 1u);
    }
}

static void row_end(void)
{
    g_text[g_row][g_used] = '\0';
    if (!g_loading) {
        rows_show(g_row, 1u);
    }
    g_used = 0u;
    g_pen = 0u;
    if (++g_row < g_rows) {
        return;
    }
    const uint32_t kept = g_rows / 2u;
    memmove(g_text[0], g_text[g_rows - kept], (size_t)kept * sizeof(*g_text));
    memset(g_text[kept], 0, (size_t)(g_rows - kept) * sizeof(*g_text));
    g_row = kept;
    if (!g_loading) {
        rows_show(0u, g_rows);
    }
}

static void put(char c)
{
    if (c == '\n') {
        row_end();
        return;
    }
    if (c == '\t') {
        for (uint32_t i = 0u; i < TAB_SPACES; ++i) {
            put(' ');
        }
        return;
    }
    if (c == '\r') {
        return;
    }
    const uint32_t advance = glyph_of(c)->advance;
    if (g_pen + advance > g_width || g_used + 1u >= ROW_CHARS) {
        row_end();
    }
    g_text[g_row][g_used++] = c;
    g_pen += advance;
}

static void clear_rest(void)
{
    const uint32_t top = g_rows * ROW_PIXELS;
    const uint32_t height = g_on_driver ? display_manager_height() : g_frame_height;
    if (g_on_driver) {
        display_manager_fill_rect(0u, top, g_width, height - top, 0u);
        display_manager_present();
        return;
    }
    for (uint32_t y = top; y < height; ++y) {
        for (uint32_t x = 0u; x < g_width; ++x) {
            g_frame[(size_t)y * g_frame_stride + x] = 0u;
        }
    }
}

static void log_loaded(void)
{
    rows_show(0u, g_rows);
    clear_rest();
    g_loading = false;
}

static bool screen_open(uint32_t width, uint32_t height, bool on_driver)
{
    serial_set_screen_mirror(NULL);
    if (width < GLYPH_PIXELS || height < 2u * ROW_PIXELS || !glyphs_load()) {
        return false;
    }
    free(g_strip);
    g_strip = malloc((size_t)width * ROW_PIXELS * sizeof(*g_strip));
    if (g_strip == NULL) {
        return false;
    }
    memset(g_text, 0, ROWS_MAX * sizeof(*g_text));
    g_width = width;
    g_rows = height / ROW_PIXELS < ROWS_MAX ? height / ROW_PIXELS : ROWS_MAX;
    g_row = 0u;
    g_used = 0u;
    g_pen = 0u;
    g_on_driver = on_driver;
    g_loading = true;
    serial_replay_to_screen(put, log_loaded);
    return true;
}

bool debugger_start(void)
{
    return OS_CONFIG_LOG_ON_SCREEN && g_frame != NULL && g_frame_stride >= g_frame_width &&
           screen_open(g_frame_width, g_frame_height, false);
}

bool debugger_display_init(void)
{
    return OS_CONFIG_LOG_ON_SCREEN && display_manager_is_ready() &&
           screen_open(display_manager_width(), display_manager_height(), true);
}

void debugger_stop(void)
{
    serial_set_screen_mirror(NULL);
    free(g_strip);
    free(g_text);
    free(g_glyphs);
    g_strip = NULL;
    g_text = NULL;
    g_glyphs = NULL;
}
