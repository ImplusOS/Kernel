#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "USB.h"

typedef bool (*usb_control_fn)(uint8_t address, uint8_t endpoint, uint16_t packet,
                               struct usb_device_request *request, void *data,
                               uint32_t timeout_ms);
typedef bool (*usb_interrupt_fn)(uint8_t address, uint8_t endpoint, uint16_t packet, void *data,
                                 uint16_t length);

typedef struct {
    uint8_t   address;
    uint8_t   endpoint;
    uint16_t  packet;
    bool      in;
    bool      toggle;
    void     *data;
    uint32_t  length;
    uint32_t  moved;
} usb_bulk_part_t;

typedef bool (*usb_bulk_fn)(usb_bulk_part_t *part);

bool usb_bounce_control(usb_control_fn transfer, uint8_t address, uint8_t endpoint,
                        uint16_t packet, const struct usb_device_request *request, void *data,
                        uint32_t timeout_ms);
bool usb_bounce_bulk(usb_bulk_fn transfer, uint32_t part_max, uint8_t address, uint8_t endpoint,
                     uint16_t packet, uint8_t in, void *data, uint32_t length);
bool usb_bounce_interrupt(usb_interrupt_fn transfer, uint8_t address, uint8_t endpoint,
                          uint16_t packet, void *data, uint16_t length);
