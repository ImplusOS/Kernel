#pragma once

#include <stdbool.h>

/*
 * Draws the ACPI BGRT (Boot Graphics Resource Table) firmware image onto the
 * active display, if the platform exported one with a usable bitmap. Returns
 * true when a BGRT image was drawn (or was valid but entirely off-screen).
 *
 * The BGRT image is a BITMAPINFOHEADER-headed DIB (no 14-byte BMP file
 * header), 24-bpp BGR or 32-bpp BGRX, placed at the table's screen-relative
 * ImageOffsetX/Y. It is drawn opaque; the 32-bpp fourth byte is reserved.
 */
bool bgrt_logo_draw(void);
