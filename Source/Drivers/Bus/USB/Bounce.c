#include "Bounce.h"

#include <stddef.h>

#include "Drivers/Module/DriverBinary.h"

#define ALIGNMENT          64u
#define ADDRESS_MAX        0xFFFFFFFFull
#define REQUEST_BYTES      64u
#define USB_ADDRESSES      128u
#define IN_ENDPOINTS       16u
#define ENDPOINT_MASK      0x0Fu
#define DIRECTION_IN       0x80u

#define CLEAR_FEATURE      1u
#define SET_ADDRESS        5u
#define SET_CONFIGURATION  9u
#define SET_INTERFACE      11u
#define TO_ENDPOINT        0x02u

extern const driver_binary_t *g_api;

typedef struct {
    uint8_t *memory;
    size_t   bytes;
} bounce_t;

static uint32_t g_toggles[USB_ADDRESSES];

static bool take(bounce_t *bounce, size_t bytes)
{
    uint64_t address = 0u;
    bounce->bytes = bytes != 0u ? bytes : 1u;
    bounce->memory = (uint8_t *)g_api->mem.dma_alloc_ex(bounce->bytes, ALIGNMENT, ADDRESS_MAX,
                                                        &address);
    return bounce->memory != NULL;
}

static void drop(const bounce_t *bounce)
{
    g_api->mem.dma_free(bounce->memory, bounce->bytes);
}

static uint32_t toggle_bit(uint8_t endpoint, bool in)
{
    return 1u << ((endpoint & ENDPOINT_MASK) + (in ? IN_ENDPOINTS : 0u));
}

static void note_request(uint8_t address, const struct usb_device_request *request)
{
    uint32_t *toggles = &g_toggles[address % USB_ADDRESSES];
    if (request->bmRequestType == 0u && request->bRequest == SET_ADDRESS) {
        g_toggles[request->wValue % USB_ADDRESSES] = 0u;
    } else if (request->bmRequestType <= 1u && (request->bRequest == SET_CONFIGURATION ||
                                                request->bRequest == SET_INTERFACE)) {
        *toggles = 0u;
    } else if (request->bmRequestType == TO_ENDPOINT && request->bRequest == CLEAR_FEATURE &&
               request->wValue == 0u) {
        *toggles &= ~toggle_bit((uint8_t)request->wIndex, (request->wIndex & DIRECTION_IN) != 0u);
    }
}

bool usb_bounce_control(usb_control_fn transfer, uint8_t address, uint8_t endpoint,
                        uint16_t packet, const struct usb_device_request *request, void *data,
                        uint32_t timeout_ms)
{
    bounce_t bounce;
    const uint32_t length = request->wLength;
    if ((data == NULL && length != 0u) || !take(&bounce, REQUEST_BYTES + length)) {
        return false;
    }
    const bool in = (request->bmRequestType & DIRECTION_IN) != 0u;
    uint8_t *copy = bounce.memory + REQUEST_BYTES;
    g_api->memcpy(bounce.memory, request, sizeof(*request));
    if (in) {
        g_api->memset(copy, 0, length);
    } else if (length != 0u) {
        g_api->memcpy(copy, data, length);
    }
    const bool good = transfer(address, endpoint, packet,
                               (struct usb_device_request *)(void *)bounce.memory, copy,
                               timeout_ms);
    if (in && length != 0u) {
        g_api->memcpy(data, copy, length);
    }
    if (good) {
        note_request(address, request);
    }
    drop(&bounce);
    return good;
}

static void advance_toggle(const usb_bulk_part_t *part)
{
    const uint32_t packets = part->moved == 0u ? 1u : (part->moved - 1u) / part->packet + 1u;
    if ((packets & 1u) != 0u) {
        g_toggles[part->address % USB_ADDRESSES] ^= toggle_bit(part->endpoint, part->in);
    }
}

bool usb_bounce_bulk(usb_bulk_fn transfer, uint32_t part_max, uint8_t address, uint8_t endpoint,
                     uint16_t packet, uint8_t in, void *data, uint32_t length)
{
    bounce_t bounce;
    if (packet == 0u || (data == NULL && length != 0u) ||
        !take(&bounce, length < part_max ? length : part_max)) {
        return false;
    }
    uint32_t done = 0u;
    bool good = true;
    bool more = true;
    while (good && more) {
        const uint32_t left = length - done;
        usb_bulk_part_t part = {
            .address = address,
            .endpoint = endpoint,
            .packet = packet,
            .in = in != 0u,
            .toggle = (g_toggles[address % USB_ADDRESSES] & toggle_bit(endpoint, in != 0u)) != 0u,
            .data = bounce.memory,
            .length = left < part_max ? left : part_max,
        };
        if (!part.in && part.length != 0u) {
            g_api->memcpy(bounce.memory, (const uint8_t *)data + done, part.length);
        }
        good = transfer(&part) && part.moved <= part.length;
        if (good) {
            advance_toggle(&part);
            if (part.in && part.moved != 0u) {
                g_api->memcpy((uint8_t *)data + done, bounce.memory, part.moved);
            }
            done += part.moved;
            more = part.moved == part.length && done < length;
        }
    }
    drop(&bounce);
    return good;
}

bool usb_bounce_interrupt(usb_interrupt_fn transfer, uint8_t address, uint8_t endpoint,
                          uint16_t packet, void *data, uint16_t length)
{
    bounce_t bounce;
    if (!take(&bounce, length)) {
        return false;
    }
    g_api->memcpy(bounce.memory, data, length);
    const bool good = transfer(address, endpoint, packet, bounce.memory, length);
    if (good) {
        g_api->memcpy(data, bounce.memory, length);
    }
    drop(&bounce);
    return good;
}
