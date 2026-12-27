#pragma once

#include <stdbool.h>
#include <stdint.h>

#define INTERFACE_NAME_BYTES 16u
#define INTERFACE_MAX        16u
#define INTERFACE_NONE       0u
#define INTERFACE_LOOPBACK   1u
#define INTERFACE_ETHERNET   2u

typedef bool (*interface_send_t)(void *context, const uint8_t *packet, uint32_t length);

typedef struct {
    uint32_t index;
    char name[INTERFACE_NAME_BYTES];
    uint32_t address;
    uint32_t mask;
    uint32_t peer;
    uint32_t mtu;
    bool up;
    bool carrier;
    uint64_t received_packets;
    uint64_t received_bytes;
    uint64_t sent_packets;
    uint64_t sent_bytes;
    uint64_t dropped;
} interface_t;

typedef enum {
    INTERFACE_CHANGED,
    INTERFACE_REMOVED,
    INTERFACE_ADDRESS_ADDED,
    INTERFACE_ADDRESS_REMOVED,
} interface_event_t;

typedef void (*interface_observer_t)(interface_event_t event, const interface_t *about);

void interface_init(void);
void interface_set_observer(interface_observer_t observer);

int32_t interface_add(const char *name_pattern, uint32_t mtu, interface_send_t send,
                      void *context, char name_out[INTERFACE_NAME_BYTES]);
void interface_announce(uint32_t index);
void interface_remove(uint32_t index);

bool interface_get(uint32_t index, interface_t *out);
uint32_t interface_find(const char *name);
uint32_t interface_list(interface_t *out, uint32_t capacity);

int32_t interface_set_address(uint32_t index, uint32_t address, uint32_t mask, uint32_t peer);
int32_t interface_set_up(uint32_t index, bool up);
int32_t interface_set_mtu(uint32_t index, uint32_t mtu);
void interface_set_carrier(uint32_t index, bool carrier);

bool interface_owns(uint32_t address);
bool interface_is_broadcast(uint32_t address);

uint32_t interface_with_address(uint32_t address);

void interface_count_sent(uint32_t index, uint32_t length, bool sent);
bool interface_count_received(uint32_t index, uint32_t length);
bool interface_send(uint32_t index, const uint8_t *packet, uint32_t length);
