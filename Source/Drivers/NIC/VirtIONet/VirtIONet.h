#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef void (*virtio_net_rx_callback_t)(uint32_t card, const uint8_t *frame, uint16_t frame_len);

bool virtio_net_init(void);
uint32_t virtio_net_card_count(void);
bool virtio_net_is_ready(uint32_t card);
uint16_t virtio_net_mtu(uint32_t card);
void virtio_net_get_mac(uint32_t card, uint8_t mac_out[6]);

bool virtio_net_send(uint32_t card, const uint8_t *frame, uint16_t frame_len);
void virtio_net_poll(void);

void virtio_net_set_rx_callback(virtio_net_rx_callback_t cb, uint32_t first_card);
