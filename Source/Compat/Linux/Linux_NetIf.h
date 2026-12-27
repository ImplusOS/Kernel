#pragma once

#include <stdbool.h>
#include <stdint.h>

#define LINUX_NETIF_MAX 16u

typedef struct {
    uint64_t received_packets;
    uint64_t received_bytes;
    uint64_t sent_packets;
    uint64_t sent_bytes;
    uint64_t dropped;
} linux_netif_counters_t;

typedef struct {
    uint32_t index;
    char name[16];
    uint16_t arphrd;
    uint32_t flags;
    uint32_t mtu;
    uint8_t mac[6];
    uint32_t master;
    const char *kind;
    uint32_t ipv4;
    uint32_t mask;
    uint32_t peer;
    uint8_t scope;
    uint8_t operstate;
    linux_netif_counters_t counters;
} linux_netif_t;

void linux_netif_init(void);

uint32_t linux_netif_list(linux_netif_t *out, uint32_t cap);

bool linux_netif_procfs(const char *name, char *buf, uint32_t cap, uint32_t *size_out);

bool linux_netif_ioctl(uint64_t request, uint64_t arg, int64_t *result);

int64_t linux_netlink_socket(uint64_t type, uint64_t protocol);
