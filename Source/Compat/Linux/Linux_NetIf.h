#pragma once

#include <stdbool.h>
#include <stdint.h>

/*
 * The network interfaces as Linux programs see them, and the two ways they
 * ask: the SIOCGIF* ioctls on any socket, and NETLINK_ROUTE.
 *
 * There are at most two interfaces: "lo" (index 1, 127.0.0.1/8) and, once
 * the NIC driver is up, "eth0" (index 2) with the NIC's MAC address and the
 * IPv4 address DHCP (or the static default) gave the stack.
 *
 * glibc's if_nameindex() and getifaddrs() have no fallback when the
 * NETLINK_ROUTE socket cannot be opened. Wine's nsiproxy.sys walks the
 * result of if_nameindex() without checking it for NULL. It faulted while
 * holding its interface-list lock, and every later interface query
 * deadlocked. One such query is WinHTTP's proxy autodetection, so
 * Steam's bootstrapper never sent its first request and reported itself
 * offline.
 */

#define LINUX_NETIF_MAX 2u

typedef struct {
    uint32_t index;
    char name[16];
    uint16_t arphrd;    /* ARPHRD_LOOPBACK (772) / ARPHRD_ETHER (1) */
    uint32_t flags;     /* IFF_* */
    uint32_t mtu;
    uint8_t mac[6];
    uint32_t ipv4;      /* host byte order; 0 = no address */
    uint32_t mask;      /* host byte order */
    uint8_t scope;      /* RT_SCOPE_* of the address */
    uint8_t operstate;  /* IF_OPER_* */
} linux_netif_t;

uint32_t linux_netif_list(linux_netif_t *out, uint32_t cap);

/* /proc/net/<name> (registered with ProcFS): true with the file's text in
 * buf when the file exists. Only "route" does. */
bool linux_netif_procfs(const char *name, char *buf, uint32_t cap, uint32_t *size_out);

/* SIOCGIF* on a socket. Returns true when `request` is one of them, with
 * the syscall result in *result (0 or a negative LINUX_E* value). */
bool linux_netif_ioctl(uint64_t request, uint64_t arg, int64_t *result);

/* socket(AF_NETLINK, ...): 0 for NETLINK_ROUTE, -EPROTONOSUPPORT otherwise. */
int64_t linux_netlink_socket(uint64_t type, uint64_t protocol);
