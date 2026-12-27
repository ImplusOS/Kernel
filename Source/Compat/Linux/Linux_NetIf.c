#include "Compat/Linux/Linux_NetIf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Core/Process/Capability.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Usercopy/Usercopy.h"
#include "IPC/UnixSocket.h"
#include "Network/Ethernet/Ethernet.h"
#include "Network/IPv4.h"
#include "Network/IPv6/IPv6.h"
#include "Network/Interface.h"
#include "Network/NetworkErrors.h"
#include "Network/Route.h"
#include "Network/TCP/TCP.h"
#include "Network/Tun.h"

#define LX_EPERM           (-1)
#define LX_EFAULT          (-14)
#define LX_ENODEV          (-19)
#define LX_EINVAL          (-22)
#define LX_ENOMEM          (-12)
#define LX_EPROTONOSUPPORT (-93)
#define LX_ESOCKTNOSUPPORT (-94)
#define LX_EOPNOTSUPP      (-95)
#define LX_EADDRNOTAVAIL   (-99)
#define LX_ENETUNREACH     (-101)

#define ARPHRD_ETHER    1u
#define ARPHRD_LOOPBACK 772u
#define ARPHRD_NONE     65534u

#define IFF_UP        0x1u
#define IFF_BROADCAST 0x2u
#define IFF_LOOPBACK  0x8u
#define IFF_POINTOPOINT 0x10u
#define IFF_RUNNING   0x40u
#define IFF_NOARP     0x80u
#define IFF_MULTICAST 0x1000u
#define IFF_LOWER_UP  0x10000u

#define IF_OPER_UNKNOWN 0u
#define IF_OPER_DOWN    2u
#define IF_OPER_UP      6u

#define RT_SCOPE_UNIVERSE 0u
#define RT_SCOPE_SITE     200u
#define RT_SCOPE_LINK     253u
#define RT_SCOPE_HOST     254u
#define HOST_MASK         0xFFFFFFFFu
#define RTF_UP            0x1u
#define RTF_GATEWAY       0x2u
#define RTF_HOST          0x4u
#define ETHERNET_MTU_MAX  1500u
#define NETIF_V6_MAX      (IPV6_ADDRESSES_MAX + 1u)

typedef struct {
    ipv6_address_info_t address;
    uint32_t index;
    uint8_t scope;
    uint8_t proc_scope;
    uint32_t flags;
} netif_v6_t;

static bool has_own_network(void)
{
    const namespace_set_t *set = process_namespaces();
    return set != NULL && set->net != 0u;
}

static uint32_t netif_v6_list(netif_v6_t *out)
{
    if (has_own_network()) {
        return 0u;
    }
    ipv6_address_info_t own[IPV6_ADDRESSES_MAX];
    const uint32_t count = ipv6_list_addresses(own, IPV6_ADDRESSES_MAX);
    memset(out, 0, sizeof(*out));
    (void)net_address_get(NET_LOOPBACK_V6, out[0].address.bytes);
    out[0].address.prefix = 128u;
    out[0].address.valid_seconds = UINT32_MAX;
    out[0].address.preferred_seconds = UINT32_MAX;
    out[0].index = 1u;
    out[0].scope = RT_SCOPE_HOST;
    out[0].proc_scope = 0x10u;
    out[0].flags = 0x80u;
    for (uint32_t i = 0; i < count; ++i) {
        const ipv6_address_info_t *a = &own[i];
        const bool site = a->bytes[0] == 0xFEu && (a->bytes[1] & 0xC0u) == 0xC0u;
        netif_v6_t *entry = &out[i + 1u];
        entry->address = *a;
        entry->index = a->interface;
        entry->scope = a->link_local != 0u ? RT_SCOPE_LINK
                                           : site ? RT_SCOPE_SITE : RT_SCOPE_UNIVERSE;
        entry->proc_scope = a->link_local != 0u ? 0x20u : site ? 0x40u : 0u;
        entry->flags = (a->tentative != 0u ? 0x40u : 0u) |
                       (a->deprecated != 0u ? 0x20u : 0u) |
                       (a->valid_seconds == UINT32_MAX ? 0x80u : 0u);
    }
    return count + 1u;
}

static uint32_t netif_proc_inet6(char *buf, uint32_t cap)
{
    netif_v6_t list[NETIF_V6_MAX];
    const uint32_t count = netif_v6_list(list);
    uint32_t len = 0u;
    for (uint32_t i = 0; i < count && len < cap; ++i) {
        char hex[2u * NET_ADDRESS_BYTES + 1u];
        interface_t about = { .name = "lo" };
        const char *name = list[i].index == INTERFACE_LOOPBACK ||
                                   interface_get(list[i].index, &about) ? about.name : "eth0";
        for (uint32_t k = 0; k < NET_ADDRESS_BYTES; ++k) {
            (void)snprintf(hex + 2u * k, 3u, "%02x", (unsigned)list[i].address.bytes[k]);
        }
        len += (uint32_t)snprintf(buf + len, cap - len, "%s %02x %02x %02x %02x %8s\n",
                                  hex, list[i].index, (unsigned)list[i].address.prefix,
                                  (unsigned)list[i].proc_scope, list[i].flags,
                                  name);
    }
    return len < cap ? len : cap;
}

static void describe(const interface_t *own, linux_netif_t *e)
{
    const bool ether = ethernet_has(own->index);
    const bool managed = own->index == ethernet_main();
    const bool running = own->up && own->carrier && (!managed || own->address != 0u);
    memset(e, 0, sizeof(*e));
    e->index = own->index;
    memcpy(e->name, own->name, sizeof(e->name));
    e->arphrd = ether ? ARPHRD_ETHER : ARPHRD_NONE;
    if (ether) {
        (void)ethernet_get_mac(own->index, e->mac);
        e->master = ethernet_master(own->index);
    }
    e->kind = ethernet_is_bridge(own->index) ? "bridge" : tun_has(own->index) ? "tun" : NULL;
    e->ipv4 = own->address;
    e->mask = own->mask;
    e->peer = own->peer;
    e->flags = IFF_MULTICAST | (ether ? IFF_BROADCAST : IFF_POINTOPOINT | IFF_NOARP) |
               (own->up ? IFF_UP : 0u) | (running ? IFF_RUNNING | IFF_LOWER_UP : 0u);
    e->mtu = own->mtu;
    e->scope = RT_SCOPE_UNIVERSE;
    e->operstate = !running ? IF_OPER_DOWN : ether ? IF_OPER_UP : IF_OPER_UNKNOWN;
    e->counters = (linux_netif_counters_t){
        .received_packets = own->received_packets, .received_bytes = own->received_bytes,
        .sent_packets = own->sent_packets, .sent_bytes = own->sent_bytes,
        .dropped = own->dropped,
    };
}

uint32_t linux_netif_list(linux_netif_t *out, uint32_t cap)
{
    uint32_t n = 0;
    if (n < cap) {
        linux_netif_t *lo = &out[n++];
        memset(lo, 0, sizeof(*lo));
        lo->index = 1u;
        memcpy(lo->name, "lo", 3);
        lo->arphrd = ARPHRD_LOOPBACK;
        lo->flags = IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_LOWER_UP;
        lo->mtu = 65536u;
        lo->ipv4 = 0x7F000001u;
        lo->mask = 0xFF000000u;
        lo->scope = RT_SCOPE_HOST;
        lo->operstate = IF_OPER_UNKNOWN;
    }
    if (has_own_network()) {
        return n;
    }
    interface_t own[INTERFACE_MAX];
    const uint32_t count = interface_list(own, INTERFACE_MAX);
    for (uint32_t i = 0; i < count && n < cap; ++i) {
        describe(&own[i], &out[n++]);
    }
    return n;
}

static uint32_t netif_proc_dns6(char *buf, uint32_t cap)
{
    uint8_t servers[3][NET_ADDRESS_BYTES];
    const uint32_t count = ipv6_dns_servers(servers, 3u);
    uint32_t len = 0u;
    for (uint32_t i = 0; i < count && len < cap; ++i) {
        for (uint32_t k = 0; k < NET_ADDRESS_BYTES && len < cap; k += 2u) {
            const unsigned group = ((unsigned)servers[i][k] << 8) | servers[i][k + 1u];
            len += (uint32_t)snprintf(buf + len, cap - len, "%x%c", group,
                                      k + 2u < NET_ADDRESS_BYTES ? ':' : '\n');
        }
    }
    return len < cap ? len : cap;
}

static uint32_t bswap32(uint32_t v)
{
    return (v >> 24) | ((v >> 8) & 0xFF00u) | ((v << 8) & 0xFF0000u) | (v << 24);
}

static const char *netif_name(const linux_netif_t *ifs, uint32_t count, uint32_t index)
{
    for (uint32_t i = 0; i < count; ++i) {
        if (ifs[i].index == index) {
            return ifs[i].name;
        }
    }
    return NULL;
}

static uint32_t own_routes(route_t **out)
{
    *out = has_own_network() ? NULL : (route_t *)malloc(ROUTES_MAX * sizeof(route_t));
    return *out != NULL ? route_list(*out, ROUTES_MAX) : 0u;
}

static uint32_t netif_proc_route(char *buf, uint32_t cap)
{
    linux_netif_t ifs[LINUX_NETIF_MAX];
    const uint32_t n = linux_netif_list(ifs, LINUX_NETIF_MAX);
    route_t *routes;
    const uint32_t count = own_routes(&routes);
    uint32_t len = (uint32_t)snprintf(buf, cap, "Iface\tDestination\tGateway \tFlags\tRefCnt\t"
                                                "Use\tMetric\tMask\t\tMTU\tWindow\tIRTT\n");
    for (uint32_t i = 0; i < count && len < cap; ++i) {
        const route_t *r = &routes[i];
        const char *name = netif_name(ifs, n, r->index);
        if (name == NULL) {
            continue;
        }
        const uint32_t flags = RTF_UP | (r->gateway != 0u ? RTF_GATEWAY : 0u) |
                               (r->mask == HOST_MASK ? RTF_HOST : 0u);
        len += (uint32_t)snprintf(buf + len, cap - len,
                                  "%s\t%08X\t%08X\t%04X\t0\t0\t%u\t%08X\t0\t0\t0\n", name,
                                  bswap32(r->target), bswap32(r->gateway), (unsigned)flags,
                                  (unsigned)r->metric, bswap32(r->mask));
    }
    free(routes);
    return len < cap ? len : cap;
}

static uint32_t netif_proc_dev(char *buf, uint32_t cap)
{
    linux_netif_t ifs[LINUX_NETIF_MAX];
    const uint32_t n = linux_netif_list(ifs, LINUX_NETIF_MAX);
    uint32_t len = (uint32_t)snprintf(
        buf, cap, "Inter-|   Receive                                                |  Transmit\n"
                  " face |bytes    packets errs drop fifo frame compressed multicast|bytes    "
                  "packets errs drop fifo colls carrier compressed\n");
    for (uint32_t i = 0; i < n && len < cap; ++i) {
        const linux_netif_counters_t *c = &ifs[i].counters;
        len += (uint32_t)snprintf(buf + len, cap - len,
                                  "%6s: %llu %llu 0 0 0 0 0 0 %llu %llu 0 %llu 0 0 0 0\n",
                                  ifs[i].name, (unsigned long long)c->received_bytes,
                                  (unsigned long long)c->received_packets,
                                  (unsigned long long)c->sent_bytes,
                                  (unsigned long long)c->sent_packets,
                                  (unsigned long long)c->dropped);
    }
    return len < cap ? len : cap;
}

bool linux_netif_procfs(const char *name, char *buf, uint32_t cap, uint32_t *size_out)
{
    if (strcmp(name, "dev") == 0) {
        *size_out = netif_proc_dev(buf, cap);
        return true;
    }
    if (strcmp(name, "route") == 0) {
        *size_out = netif_proc_route(buf, cap);
        return true;
    }
    if (strcmp(name, "tcp") == 0 || strcmp(name, "tcp6") == 0) {
        *size_out = tcp_format_proc_net(buf, cap, name[3] == '6');
        return true;
    }
    if (strcmp(name, "ipv6_dns") == 0) {
        *size_out = netif_proc_dns6(buf, cap);
        return true;
    }
    if (strcmp(name, "if_inet6") == 0) {
        *size_out = netif_proc_inet6(buf, cap);
        return true;
    }
    return false;
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t broadcast_of(const linux_netif_t *e)
{
    return (e->flags & IFF_BROADCAST) != 0u ? (e->ipv4 | ~e->mask) : 0u;
}

static uint8_t prefix_len(uint32_t mask)
{
    uint8_t n = 0;
    while (n < 32u && (mask & (0x80000000u >> n)) != 0u) {
        ++n;
    }
    return n;
}

#define SIOCGIFNAME    0x8910u
#define SIOCGIFCONF    0x8912u
#define SIOCGIFFLAGS   0x8913u
#define SIOCGIFADDR    0x8915u
#define SIOCGIFBRDADDR 0x8919u
#define SIOCGIFNETMASK 0x891Bu
#define SIOCGIFMTU     0x8921u
#define SIOCGIFHWADDR  0x8927u
#define SIOCGIFINDEX   0x8933u
#define SIOCGIFTXQLEN  0x8942u

#define SIOCADDRT      0x890Bu
#define SIOCDELRT      0x890Cu
#define SIOCSIFFLAGS   0x8914u
#define SIOCSIFADDR    0x8916u
#define SIOCGIFDSTADDR 0x8917u
#define SIOCSIFDSTADDR 0x8918u
#define SIOCSIFNETMASK 0x891Cu
#define SIOCSIFMTU     0x8922u
#define SIOCSIFHWADDR  0x8924u

#define RTENTRY_BYTES  120u

#define IFREQ_IO_SIZE 32u

static bool abi_i386(void)
{
    return process_get_current_abi_mode() == PROCESS_ABI_LINUX_I386;
}

static void put_sockaddr_in(uint8_t *u, uint32_t addr)
{
    memset(u, 0, 16);
    u[0] = 2;
    put_be32(u + 4, addr);
}

static int64_t netif_ifconf(const linux_netif_t *ifs, uint32_t n, uint64_t arg)
{

    const bool i386 = abi_i386();
    const uint32_t stride = i386 ? 32u : 40u;
    uint8_t conf[16];
    const uint32_t conf_size = i386 ? 8u : 16u;
    if (copy_from_user(conf, (const void *)(uintptr_t)arg, conf_size) != 0u) {
        return LX_EFAULT;
    }
    int32_t room;
    memcpy(&room, conf, sizeof(room));
    uint64_t buf = 0;
    if (i386) {
        uint32_t b32;
        memcpy(&b32, conf + 4, sizeof(b32));
        buf = b32;
    } else {
        memcpy(&buf, conf + 8, sizeof(buf));
    }
    int32_t used = 0;
    for (uint32_t i = 0; i < n; ++i) {
        if (ifs[i].ipv4 == 0u) {
            continue;
        }
        if (buf != 0u) {
            if (room < 0 || (uint32_t)(room - used) < stride) {
                break;
            }
            uint8_t req[40];
            memset(req, 0, sizeof(req));
            memcpy(req, ifs[i].name, sizeof(ifs[i].name));
            put_sockaddr_in(req + 16, ifs[i].ipv4);
            if (copy_to_user((void *)(uintptr_t)(buf + (uint64_t)used), req, stride) != 0u) {
                return LX_EFAULT;
            }
        }
        used += (int32_t)stride;
    }
    return copy_to_user((void *)(uintptr_t)arg, &used, sizeof(used)) == 0u ? 0 : LX_EFAULT;
}

static uint32_t get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static int32_t may_configure(void)
{
    return process_has_capability(CAPABILITY_NET_ADMIN) && !has_own_network() ? 0 : LX_EPERM;
}

static int32_t may_change_flags(void)
{
    return process_has_capability(CAPABILITY_NET_ADMIN) ? 0 : LX_EPERM;
}

static int32_t set_address(uint32_t index, uint32_t address, uint32_t mask, uint32_t peer)
{
    return index == ethernet_main() || ethernet_master(index) != INTERFACE_NONE
               ? LX_EOPNOTSUPP : interface_set_address(index, address, mask, peer);
}

static int32_t set_up(uint32_t index, bool up)
{
    if (index == INTERFACE_LOOPBACK || index == INTERFACE_ETHERNET || index == ethernet_main()) {
        return up ? 0 : LX_EOPNOTSUPP;
    }
    return interface_set_up(index, up);
}

static int32_t set_mtu(uint32_t index, uint32_t mtu)
{
    return index == INTERFACE_LOOPBACK || mtu > ETHERNET_MTU_MAX ? LX_EINVAL
                                                                 : interface_set_mtu(index, mtu);
}

static int32_t change_route(route_t *route, bool add, bool replace)
{
    route_t towards;
    if (!add) {
        return route_remove(route);
    }
    if (route->index == 0u) {
        if (route->gateway == 0u || !route_find(route->gateway, 0u, &towards)) {
            return route->gateway == 0u ? LX_ENODEV : LX_ENETUNREACH;
        }
        route->index = towards.index;
    }
    interface_t about;
    if (!interface_get(route->index, &about)) {
        return LX_ENODEV;
    }
    if (!about.up) {
        return -100;
    }
    if (route->gateway != 0u && ethernet_has(route->index) &&
        (!route_find(route->gateway, route->index, &towards) || towards.gateway != 0u)) {
        return LX_ENETUNREACH;
    }
    if (route->source != 0u && !interface_owns(route->source)) {
        return LX_EINVAL;
    }
    return route_add(route, replace);
}

static int32_t route_ioctl(uint64_t request, uint64_t arg)
{
    uint8_t entry[RTENTRY_BYTES];
    char name[INTERFACE_NAME_BYTES] = { 0 };
    uint64_t device;
    uint16_t flags;
    int16_t metric;
    if (abi_i386()) {
        return LX_EOPNOTSUPP;
    }
    if (copy_from_user(entry, (const void *)(uintptr_t)arg, sizeof(entry)) != 0u) {
        return LX_EFAULT;
    }
    memcpy(&flags, entry + 56, sizeof(flags));
    memcpy(&metric, entry + 80, sizeof(metric));
    memcpy(&device, entry + 88, sizeof(device));
    route_t route = {
        .target = get_be32(entry + 12),
        .mask = (flags & RTF_HOST) != 0u ? HOST_MASK : get_be32(entry + 44),
        .gateway = (flags & RTF_GATEWAY) != 0u ? get_be32(entry + 28) : 0u,
        .metric = metric > 0 ? (uint32_t)metric - 1u : 0u,
        .origin = ROUTE_USER,
    };
    if (device != 0u) {
        if (copy_from_user(name, (const void *)(uintptr_t)device, sizeof(name) - 1u) != 0u) {
            return LX_EFAULT;
        }
        route.index = interface_find(name);
        if (route.index == INTERFACE_NONE) {
            return LX_ENODEV;
        }
    }
    return change_route(&route, request == SIOCADDRT, false);
}

static int32_t set_from_ioctl(uint64_t request, const linux_netif_t *e, const uint8_t *value)
{
    uint32_t number;
    const uint32_t address = get_be32(value + 4);
    memcpy(&number, value, sizeof(number));
    switch (request) {
    case SIOCSIFFLAGS:
        return set_up(e->index, (number & IFF_UP) != 0u);
    case SIOCSIFMTU:
        return set_mtu(e->index, number);
    case SIOCSIFHWADDR:
        return ethernet_set_mac(e->index, value + 2);
    case SIOCSIFADDR:
        return set_address(e->index, address, HOST_MASK, 0u);
    case SIOCSIFNETMASK:
        return set_address(e->index, e->ipv4, address, e->peer);
    default:
        return set_address(e->index, e->ipv4, e->mask, address);
    }
}

bool linux_netif_ioctl(uint64_t request, uint64_t arg, int64_t *result)
{
    switch (request) {
    case SIOCGIFNAME: case SIOCGIFCONF: case SIOCGIFFLAGS: case SIOCGIFADDR:
    case SIOCGIFBRDADDR: case SIOCGIFNETMASK: case SIOCGIFMTU:
    case SIOCGIFHWADDR: case SIOCGIFINDEX: case SIOCGIFTXQLEN: case SIOCGIFDSTADDR:
        break;
    case SIOCSIFFLAGS: case SIOCSIFADDR: case SIOCSIFDSTADDR: case SIOCSIFNETMASK:
    case SIOCSIFMTU: case SIOCSIFHWADDR: case SIOCADDRT: case SIOCDELRT:
        *result = request == SIOCSIFFLAGS ? may_change_flags() : may_configure();
        if (*result == 0 && (request == SIOCADDRT || request == SIOCDELRT)) {
            *result = route_ioctl(request, arg);
            return true;
        }
        if (*result != 0) {
            return true;
        }
        break;
    default:
        return false;
    }
    linux_netif_t ifs[LINUX_NETIF_MAX];
    const uint32_t n = linux_netif_list(ifs, LINUX_NETIF_MAX);
    if (request == SIOCGIFCONF) {
        *result = netif_ifconf(ifs, n, arg);
        return true;
    }
    uint8_t ifr[IFREQ_IO_SIZE];
    if (copy_from_user(ifr, (const void *)(uintptr_t)arg, sizeof(ifr)) != 0u) {
        *result = LX_EFAULT;
        return true;
    }
    const linux_netif_t *e = NULL;
    uint8_t *u = ifr + 16;
    if (request == SIOCGIFNAME) {
        int32_t index;
        memcpy(&index, u, sizeof(index));
        for (uint32_t i = 0; i < n; ++i) {
            if ((int32_t)ifs[i].index == index) e = &ifs[i];
        }
        if (e == NULL) {
            *result = LX_ENODEV;
            return true;
        }
        memset(ifr, 0, 16);
        memcpy(ifr, e->name, sizeof(e->name));
    } else {
        char name[16];
        memcpy(name, ifr, sizeof(name));
        name[15] = '\0';
        for (uint32_t i = 0; i < n; ++i) {
            if (strcmp(ifs[i].name, name) == 0) e = &ifs[i];
        }
        if (e == NULL) {
            *result = LX_ENODEV;
            return true;
        }
        if (request == SIOCSIFFLAGS || request == SIOCSIFADDR || request == SIOCSIFDSTADDR ||
            request == SIOCSIFNETMASK || request == SIOCSIFMTU ||
            request == SIOCSIFHWADDR) {
            *result = set_from_ioctl(request, e, u);
            return true;
        }
        memset(u, 0, 16);
        int32_t v32;
        switch (request) {
        case SIOCGIFFLAGS: {
            const uint16_t f = (uint16_t)e->flags;
            memcpy(u, &f, sizeof(f));
            break;
        }
        case SIOCGIFINDEX:
            v32 = (int32_t)e->index;
            memcpy(u, &v32, sizeof(v32));
            break;
        case SIOCGIFMTU:
            v32 = (int32_t)e->mtu;
            memcpy(u, &v32, sizeof(v32));
            break;
        case SIOCGIFTXQLEN:
            v32 = 1000;
            memcpy(u, &v32, sizeof(v32));
            break;
        case SIOCGIFHWADDR: {
            const uint16_t family = e->arphrd;
            memcpy(u, &family, sizeof(family));
            memcpy(u + 2, e->mac, sizeof(e->mac));
            break;
        }
        default:
            if (e->ipv4 == 0u) {
                *result = LX_EADDRNOTAVAIL;
                return true;
            }
            put_sockaddr_in(u, request == SIOCGIFADDR ? e->ipv4
                             : request == SIOCGIFNETMASK ? e->mask
                             : request == SIOCGIFDSTADDR ? (e->peer != 0u ? e->peer : e->ipv4)
                             : broadcast_of(e));
            break;
        }
    }
    *result = copy_to_user((void *)(uintptr_t)arg, ifr, sizeof(ifr)) == 0u ? 0 : LX_EFAULT;
    return true;
}

#define NLMSG_HDRLEN  16u
#define NLMSG_ERROR   2u
#define NLMSG_DONE    3u
#define NLM_F_MULTI   0x2u
#define NLM_F_ACK     0x4u
#define NLM_F_DUMP    0x300u
#define NLM_F_CAPPED  0x100u
#define NLM_F_REPLACE 0x100u
#define NLM_F_EXCL    0x200u
#define NLM_F_CREATE  0x400u

#define RTM_NEWLINK 16u
#define RTM_DELLINK 17u
#define RTM_GETLINK 18u
#define RTM_SETLINK 19u
#define RTM_NEWADDR 20u
#define RTM_DELADDR 21u
#define RTM_GETADDR 22u
#define RTM_NEWROUTE 24u
#define RTM_DELROUTE 25u
#define RTM_GETROUTE 26u

#define IFLA_ADDRESS   1u
#define IFLA_BROADCAST 2u
#define IFLA_IFNAME    3u
#define IFLA_MTU       4u
#define IFLA_STATS     7u
#define IFLA_MASTER    10u
#define IFLA_TXQLEN    13u
#define IFLA_OPERSTATE 16u
#define IFLA_LINKMODE  17u
#define IFLA_LINKINFO  18u
#define IFLA_STATS64   23u
#define IFLA_INFO_KIND 1u
#define NLA_TYPE_MASK  0x3FFFu
#define STATS_FIELDS   24u
#define IFLA_ALT_IFNAME 53u
#define RTMGRP_LINK      0x1u
#define RTMGRP_IPV4_ADDR 0x10u

#define IFA_ADDRESS   1u
#define IFA_LOCAL     2u
#define IFA_LABEL     3u
#define IFA_BROADCAST 4u
#define IFA_FLAGS     8u
#define IFA_CACHEINFO 6u
#define IFA_F_PERMANENT 0x80u
#define IFA_F_NODAD     0x02u

#define RTA_DST      1u
#define RTA_OIF      4u
#define RTA_GATEWAY  5u
#define RTA_PRIORITY 6u
#define RTA_PREFSRC  7u
#define RTA_TABLE    15u
#define RT_TABLE_MAIN     254u
#define RT_PROTO_KERNEL   2u
#define RT_PROTO_STATIC   4u
#define RT_PROTO_ADVERT   9u
#define RT_PROTO_DHCP     16u
#define RTN_UNICAST       1u
#define RTN_LOCAL         2u
#define AF_INET_          2u
#define AF_INET6_         10u

#define NL_REPLY_MAX 4096u
#define NL_MESSAGE_MAX 768u
#define NL_REQUEST_MAX 4096u

typedef struct {
    uint8_t *buf;
    uint32_t len;
    bool overflow;
    int32_t fd;
    int64_t error;
} nlbuf_t;

static uint32_t nl_align(uint32_t n)
{
    return (n + 3u) & ~3u;
}

static uint8_t *nl_reserve(nlbuf_t *b, uint32_t n)
{
    const uint32_t need = nl_align(n);
    if (b->overflow || b->len + need > NL_REPLY_MAX) {
        b->overflow = true;
        return NULL;
    }
    uint8_t *p = b->buf + b->len;
    memset(p, 0, need);
    b->len += need;
    return p;
}

static void nl_flush(nlbuf_t *b)
{
    if (b->len != 0u && b->error >= 0) {
        b->error = unix_socket_netlink_deliver(b->fd, b->buf, b->len);
    }
    b->len = 0u;
}

static uint32_t nl_begin(nlbuf_t *b, uint16_t type, uint16_t flags,
                         uint32_t seq, uint32_t portid)
{
    if (b->len + NL_MESSAGE_MAX > NL_REPLY_MAX) {
        nl_flush(b);
    }
    const uint32_t at = b->len;
    uint8_t *h = nl_reserve(b, NLMSG_HDRLEN);
    if (h == NULL) {
        return UINT32_MAX;
    }
    memcpy(h + 4, &type, 2);
    memcpy(h + 6, &flags, 2);
    memcpy(h + 8, &seq, 4);
    memcpy(h + 12, &portid, 4);
    return at;
}

static void nl_end(nlbuf_t *b, uint32_t at)
{
    if (at == UINT32_MAX || b->overflow) {
        return;
    }
    const uint32_t len = b->len - at;
    memcpy(b->buf + at, &len, 4);
}

static void nl_attr(nlbuf_t *b, uint16_t type, const void *data, uint16_t len)
{
    uint8_t *p = nl_reserve(b, 4u + len);
    if (p == NULL) {
        return;
    }
    const uint16_t rta_len = (uint16_t)(4u + len);
    memcpy(p, &rta_len, 2);
    memcpy(p + 2, &type, 2);
    if (len != 0u) {
        memcpy(p + 4, data, len);
    }
}

static void nl_attr_u32(nlbuf_t *b, uint16_t type, uint32_t v)
{
    nl_attr(b, type, &v, 4);
}

static void nl_attr_u8(nlbuf_t *b, uint16_t type, uint8_t v)
{
    nl_attr(b, type, &v, 1);
}

static void nl_attr_be32(nlbuf_t *b, uint16_t type, uint32_t v)
{
    uint8_t be[4];
    put_be32(be, v);
    nl_attr(b, type, be, 4);
}

static void nl_link(nlbuf_t *b, const linux_netif_t *e, uint16_t type, uint16_t flags,
                    uint32_t seq, uint32_t portid)
{
    const uint32_t at = nl_begin(b, type, flags, seq, portid);
    uint8_t *ifi = nl_reserve(b, 16);
    if (ifi != NULL) {
        const uint16_t hardware = e->arphrd;
        const int32_t index = (int32_t)e->index;
        memcpy(ifi + 2, &hardware, 2);
        memcpy(ifi + 4, &index, 4);
        memcpy(ifi + 8, &e->flags, 4);
    }
    nl_attr(b, IFLA_IFNAME, e->name, (uint16_t)(strlen(e->name) + 1u));
    nl_attr_u32(b, IFLA_TXQLEN, 1000u);
    nl_attr_u8(b, IFLA_OPERSTATE, e->operstate);
    nl_attr_u8(b, IFLA_LINKMODE, 0u);
    nl_attr_u32(b, IFLA_MTU, e->mtu);
    static const uint8_t bcast_ether[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    static const uint8_t bcast_none[6] = { 0 };
    if (e->arphrd != ARPHRD_NONE) {
        nl_attr(b, IFLA_ADDRESS, e->mac, 6);
        nl_attr(b, IFLA_BROADCAST, e->arphrd == ARPHRD_ETHER ? bcast_ether : bcast_none, 6);
    }
    if (e->master != INTERFACE_NONE) {
        nl_attr_u32(b, IFLA_MASTER, e->master);
    }
    if (e->kind != NULL) {
        uint8_t nested[24] = { 0 };
        const uint16_t text = (uint16_t)(strlen(e->kind) + 1u);
        const uint16_t header[2] = { (uint16_t)(4u + text), IFLA_INFO_KIND };
        memcpy(nested, header, sizeof(header));
        memcpy(nested + 4, e->kind, text);
        nl_attr(b, IFLA_LINKINFO, nested, (uint16_t)nl_align(4u + text));
    }
    const uint64_t wide[STATS_FIELDS] = {
        e->counters.received_packets, e->counters.sent_packets,
        e->counters.received_bytes, e->counters.sent_bytes,
        0u, 0u, 0u, e->counters.dropped,
    };
    uint32_t stats[STATS_FIELDS];
    for (uint32_t i = 0; i < STATS_FIELDS; ++i) {
        stats[i] = (uint32_t)wide[i];
    }
    nl_attr(b, IFLA_STATS, stats, sizeof(stats));
    nl_attr(b, IFLA_STATS64, wide, sizeof(wide));
    nl_end(b, at);
}

static void nl_addr(nlbuf_t *b, const linux_netif_t *e, uint16_t type, uint16_t flags,
                    uint32_t seq, uint32_t portid)
{
    const uint32_t at = nl_begin(b, type, flags, seq, portid);
    uint8_t *ifa = nl_reserve(b, 8);
    if (ifa != NULL) {
        ifa[0] = 2;
        ifa[1] = prefix_len(e->mask);
        ifa[2] = (uint8_t)IFA_F_PERMANENT;
        ifa[3] = e->scope;
        memcpy(ifa + 4, &e->index, 4);
    }
    nl_attr_be32(b, IFA_ADDRESS, e->peer != 0u ? e->peer : e->ipv4);
    nl_attr_be32(b, IFA_LOCAL, e->ipv4);
    if ((e->flags & IFF_BROADCAST) != 0u) {
        nl_attr_be32(b, IFA_BROADCAST, broadcast_of(e));
    }
    nl_attr(b, IFA_LABEL, e->name, (uint16_t)(strlen(e->name) + 1u));
    nl_attr_u32(b, IFA_FLAGS, IFA_F_PERMANENT);
    nl_end(b, at);
}

static void nl_addr6(nlbuf_t *b, const netif_v6_t *e, uint32_t seq, uint32_t portid)
{
    const uint32_t at = nl_begin(b, RTM_NEWADDR, NLM_F_MULTI, seq, portid);
    uint8_t *ifa = nl_reserve(b, 8);
    if (ifa != NULL) {
        ifa[0] = (uint8_t)AF_INET6_;
        ifa[1] = e->address.prefix;
        ifa[2] = (uint8_t)e->flags;
        ifa[3] = e->scope;
        memcpy(ifa + 4, &e->index, 4);
    }
    nl_attr(b, IFA_ADDRESS, e->address.bytes, NET_ADDRESS_BYTES);
    const uint32_t cache[4] = { e->address.preferred_seconds, e->address.valid_seconds, 0u, 0u };
    nl_attr(b, IFA_CACHEINFO, cache, sizeof(cache));
    nl_attr_u32(b, IFA_FLAGS, e->flags);
    nl_end(b, at);
}

typedef struct {
    uint32_t target;
    uint8_t  prefix;
    uint32_t gateway;
    uint32_t source;
    uint32_t index;
    uint32_t metric;
    uint8_t  protocol;
    uint8_t  scope;
    uint8_t  type;
} nl_route_t;

static void nl_attr_address(nlbuf_t *b, uint16_t type, uint32_t address)
{
    if (!net_address_is_v6(address)) {
        nl_attr_be32(b, type, address);
        return;
    }
    uint8_t bytes[NET_ADDRESS_BYTES];
    (void)net_address_get(address, bytes);
    nl_attr(b, type, bytes, NET_ADDRESS_BYTES);
}

static void nl_route(nlbuf_t *b, const nl_route_t *r, uint8_t family, uint16_t flags,
                     uint32_t seq, uint32_t portid)
{
    const uint32_t at = nl_begin(b, RTM_NEWROUTE, flags, seq, portid);
    uint8_t *rtm = nl_reserve(b, 12);
    if (rtm != NULL) {
        rtm[0] = family;
        rtm[1] = r->prefix;
        rtm[4] = (uint8_t)RT_TABLE_MAIN;
        rtm[5] = r->protocol;
        rtm[6] = r->scope;
        rtm[7] = r->type;
    }
    nl_attr_u32(b, RTA_TABLE, RT_TABLE_MAIN);
    if (r->prefix != 0u) {
        nl_attr_address(b, RTA_DST, r->target);
    }
    if (r->gateway != 0u) {
        nl_attr_address(b, RTA_GATEWAY, r->gateway);
    }
    if (r->source != 0u) {
        nl_attr_address(b, RTA_PREFSRC, r->source);
    }
    if (r->metric != 0u) {
        nl_attr_u32(b, RTA_PRIORITY, r->metric);
    }
    nl_attr_u32(b, RTA_OIF, r->index);
    nl_end(b, at);
}

static void nl_routes_v4(nlbuf_t *b, uint32_t seq, uint32_t portid)
{
    static const uint8_t protocols[] = {
        [ROUTE_CONNECTED] = RT_PROTO_KERNEL,
        [ROUTE_CONFIGURED] = RT_PROTO_DHCP,
        [ROUTE_USER] = RT_PROTO_STATIC,
    };
    route_t *routes;
    const uint32_t count = own_routes(&routes);
    for (uint32_t i = 0; i < count; ++i) {
        const nl_route_t r = {
            .target = routes[i].target, .prefix = prefix_len(routes[i].mask),
            .gateway = routes[i].gateway, .source = routes[i].source, .index = routes[i].index,
            .metric = routes[i].metric, .protocol = protocols[routes[i].origin],
            .scope = routes[i].gateway != 0u ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK,
            .type = RTN_UNICAST,
        };
        nl_route(b, &r, AF_INET_, NLM_F_MULTI, seq, portid);
    }
    free(routes);
}

static nl_route_t describe_route_v6(const ipv6_route_t *route)
{
    static const uint8_t protocols[] = {
        [IPV6_ROUTE_ADDRESS] = RT_PROTO_KERNEL,
        [IPV6_ROUTE_ADVERTISED] = RT_PROTO_ADVERT,
        [IPV6_ROUTE_USER] = RT_PROTO_STATIC,
    };
    return (nl_route_t){
        .target = route->bits != 0u ? net_address_intern_on(route->target, route->interface) : 0u,
        .prefix = route->bits,
        .gateway = route->has_gateway ? net_address_intern_on(route->gateway, route->interface)
                                      : 0u,
        .index = route->interface, .metric = route->metric,
        .protocol = protocols[route->origin], .scope = RT_SCOPE_UNIVERSE, .type = RTN_UNICAST,
    };
}

static void nl_routes_v6(nlbuf_t *b, uint32_t seq, uint32_t portid)
{
    ipv6_route_t *routes = has_own_network() ? NULL
                                             : malloc(IPV6_ROUTES_LISTED * sizeof(*routes));
    const uint32_t count = routes != NULL ? ipv6_route_list(routes, IPV6_ROUTES_LISTED) : 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        const nl_route_t r = describe_route_v6(&routes[i]);
        nl_route(b, &r, AF_INET6_, NLM_F_MULTI, seq, portid);
    }
    free(routes);
}

static const uint8_t *nl_find(const uint8_t *m, uint32_t mlen, uint32_t header, uint16_t wanted,
                              uint32_t least)
{
    uint32_t at = NLMSG_HDRLEN + header;
    while (at + 4u <= mlen) {
        uint16_t length;
        uint16_t type;
        memcpy(&length, m + at, 2);
        memcpy(&type, m + at + 2, 2);
        if (length < 4u || length > mlen - at) {
            return NULL;
        }
        if ((type & NLA_TYPE_MASK) == wanted) {
            return length >= 4u + least ? m + at + 4 : NULL;
        }
        at += nl_align(length);
    }
    return NULL;
}

static uint32_t nl_find_u32(const uint8_t *m, uint32_t mlen, uint32_t header, uint16_t wanted)
{
    uint32_t value = 0u;
    const uint8_t *p = nl_find(m, mlen, header, wanted, sizeof(value));
    if (p != NULL) {
        memcpy(&value, p, sizeof(value));
    }
    return value;
}

static uint32_t nl_find_ipv4(const uint8_t *m, uint32_t mlen, uint32_t header, uint16_t wanted)
{
    const uint8_t *p = nl_find(m, mlen, header, wanted, 4u);
    return p != NULL ? get_be32(p) : 0u;
}

static bool nl_route_target(const uint8_t *m, uint32_t mlen, uint8_t family, uint32_t *out)
{
    const bool v6 = family == AF_INET6_;
    const uint8_t *p = nl_find(m, mlen, 12u, RTA_DST, v6 ? NET_ADDRESS_BYTES : 4u);
    *out = p == NULL ? 0u : v6 ? net_address_intern_on(p, nl_find_u32(m, mlen, 12u, RTA_OIF))
                              : get_be32(p);
    return *out != 0u && net_address_is_v6(*out) == v6;
}

static uint32_t mask_of(uint32_t prefix)
{
    return prefix == 0u ? 0u : HOST_MASK << (32u - prefix);
}

static bool nl_find_name(const uint8_t *m, uint32_t mlen, char name[INTERFACE_NAME_BYTES])
{
    uint16_t length;
    memset(name, 0, INTERFACE_NAME_BYTES);
    const uint8_t *given = nl_find(m, mlen, 16u, IFLA_IFNAME, 1u);
    if (given == NULL) {
        given = nl_find(m, mlen, 16u, IFLA_ALT_IFNAME, 1u);
    }
    if (given == NULL) {
        return false;
    }
    memcpy(&length, given - 4, sizeof(length));
    length = (uint16_t)(length - 4u);
    memcpy(name, given, length < INTERFACE_NAME_BYTES - 1u ? length : INTERFACE_NAME_BYTES - 1u);
    return true;
}

static uint32_t nl_find_named(const uint8_t *m, uint32_t mlen)
{
    char name[INTERFACE_NAME_BYTES];
    if (!nl_find_name(m, mlen, name)) {
        return INTERFACE_NONE;
    }
    return strcmp(name, "lo") == 0 ? INTERFACE_LOOPBACK : interface_find(name);
}

static int32_t nl_add_link(const uint8_t *m, uint32_t mlen)
{
    static const char kind[] = "bridge";
    char name[INTERFACE_NAME_BYTES];
    const uint8_t *info = nl_find(m, mlen, 16u, IFLA_LINKINFO, 4u + sizeof(kind) - 1u);
    uint16_t header[2];
    if (info == NULL) {
        return LX_EOPNOTSUPP;
    }
    memcpy(header, info, sizeof(header));
    if (header[1] != IFLA_INFO_KIND || header[0] < 4u + sizeof(kind) - 1u ||
        memcmp(info + 4, kind, sizeof(kind) - 1u) != 0) {
        return LX_EOPNOTSUPP;
    }
    const bool named = nl_find_name(m, mlen, name);
    return ethernet_bridge_add(named ? name : "br%d", name);
}

static int32_t nl_delete_link(const uint8_t *m, uint32_t mlen)
{
    uint32_t index;
    if (mlen < NLMSG_HDRLEN + 16u) {
        return LX_EINVAL;
    }
    memcpy(&index, m + NLMSG_HDRLEN + 4, sizeof(index));
    index = index != 0u ? index : nl_find_named(m, mlen);
    if (index == INTERFACE_NONE) {
        return LX_ENODEV;
    }
    if (!ethernet_is_bridge(index)) {
        return tun_delete(index);
    }
    ethernet_detach(index);
    return 0;
}

static int32_t nl_change_link(const uint8_t *m, uint32_t mlen, uint16_t type, uint16_t flags)
{
    uint32_t index;
    uint32_t wanted;
    uint32_t change;
    if (mlen < NLMSG_HDRLEN + 16u) {
        return LX_EINVAL;
    }
    memcpy(&index, m + NLMSG_HDRLEN + 4, sizeof(index));
    memcpy(&wanted, m + NLMSG_HDRLEN + 8, sizeof(wanted));
    memcpy(&change, m + NLMSG_HDRLEN + 12, sizeof(change));
    if (index == 0u) {
        index = nl_find_named(m, mlen);
        const bool create = type == RTM_NEWLINK && (flags & NLM_F_CREATE) != 0u;
        if (index != 0u && create && (flags & NLM_F_EXCL) != 0u) {
            return -NET_EEXIST;
        }
        if (index == 0u && create) {
            const int32_t made = nl_add_link(m, mlen);
            if (made < 0) {
                return made;
            }
            index = (uint32_t)made;
        }
    }
    interface_t about;
    if (index != INTERFACE_LOOPBACK && !interface_get(index, &about)) {
        return LX_ENODEV;
    }
    const uint32_t mtu = nl_find_u32(m, mlen, 16u, IFLA_MTU);
    const uint8_t *mac = nl_find(m, mlen, 16u, IFLA_ADDRESS, 6u);
    int32_t error = mtu != 0u ? set_mtu(index, mtu) : 0;
    if (error == 0 && mac != NULL) {
        error = ethernet_set_mac(index, mac);
    }
    if (error == 0 && nl_find(m, mlen, 16u, IFLA_MASTER, 4u) != NULL) {
        error = ethernet_set_master(index, nl_find_u32(m, mlen, 16u, IFLA_MASTER));
    }
    if (error == 0 && ((change & IFF_UP) != 0u || (change == 0u && (wanted & IFF_UP) != 0u))) {
        error = set_up(index, (wanted & IFF_UP) != 0u);
    }
    return error;
}

static int32_t nl_change_address_v6(const uint8_t *m, uint32_t mlen, bool add, uint16_t flags)
{
    uint32_t index;
    if (mlen < NLMSG_HDRLEN + 8u) {
        return LX_EINVAL;
    }
    const uint8_t prefix = m[NLMSG_HDRLEN + 1u];
    const uint32_t wanted = m[NLMSG_HDRLEN + 2u] | nl_find_u32(m, mlen, 8u, IFA_FLAGS);
    memcpy(&index, m + NLMSG_HDRLEN + 4, sizeof(index));
    const uint8_t *address = nl_find(m, mlen, 8u, IFA_LOCAL, NET_ADDRESS_BYTES);
    address = address != NULL ? address : nl_find(m, mlen, 8u, IFA_ADDRESS, NET_ADDRESS_BYTES);
    if (address == NULL) {
        return LX_EINVAL;
    }
    if (!add) {
        return ipv6_remove_address(index, address);
    }
    if (ethernet_master(index) != INTERFACE_NONE) {
        return LX_EOPNOTSUPP;
    }
    const int32_t error = ipv6_add_address(index, address, prefix, (wanted & IFA_F_NODAD) != 0u);
    return error == -NET_EEXIST && (flags & NLM_F_REPLACE) != 0u ? 0 : error;
}

static int32_t nl_change_address(const uint8_t *m, uint32_t mlen, bool add, uint16_t flags)
{
    interface_t about;
    uint32_t index;
    if (mlen > NLMSG_HDRLEN && m[NLMSG_HDRLEN] == AF_INET6_) {
        return nl_change_address_v6(m, mlen, add, flags);
    }
    if (mlen < NLMSG_HDRLEN + 8u || m[NLMSG_HDRLEN] != AF_INET_) {
        return LX_EOPNOTSUPP;
    }
    const uint32_t prefix = m[NLMSG_HDRLEN + 1u];
    memcpy(&index, m + NLMSG_HDRLEN + 4, sizeof(index));
    const uint32_t local = nl_find_ipv4(m, mlen, 8u, IFA_LOCAL);
    const uint32_t other = nl_find_ipv4(m, mlen, 8u, IFA_ADDRESS);
    const uint32_t address = local != 0u ? local : other;
    if (prefix > 32u || address == 0u) {
        return LX_EINVAL;
    }
    if (!interface_get(index, &about)) {
        return LX_ENODEV;
    }
    if (!add) {
        return about.address != address ? LX_EADDRNOTAVAIL : set_address(index, 0u, 0u, 0u);
    }
    if (about.address != 0u && (flags & NLM_F_REPLACE) == 0u) {
        return about.address == address ? -NET_EEXIST : LX_EOPNOTSUPP;
    }
    return set_address(index, address, mask_of(prefix), other != address ? other : 0u);
}

static int32_t change_route_v6(const uint8_t *m, uint32_t mlen, bool add, bool replace)
{
    ipv6_route_t route = {
        .bits = m[NLMSG_HDRLEN + 1u],
        .interface = nl_find_u32(m, mlen, 12u, RTA_OIF),
        .metric = nl_find_u32(m, mlen, 12u, RTA_PRIORITY),
        .origin = IPV6_ROUTE_USER,
    };
    const uint8_t *target = nl_find(m, mlen, 12u, RTA_DST, NET_ADDRESS_BYTES);
    const uint8_t *gateway = nl_find(m, mlen, 12u, RTA_GATEWAY, NET_ADDRESS_BYTES);
    if (target == NULL && route.bits != 0u) {
        return LX_EINVAL;
    }
    if (target != NULL) {
        memcpy(route.target, target, NET_ADDRESS_BYTES);
    }
    if (gateway != NULL) {
        route.has_gateway = true;
        memcpy(route.gateway, gateway, NET_ADDRESS_BYTES);
        net_address_set_scope(route.gateway, route.interface);
    }
    if (!add) {
        return ipv6_route_remove(&route);
    }
    route.metric = route.metric != 0u ? route.metric : IPV6_METRIC_DEFAULT;
    if (route.interface == INTERFACE_NONE && gateway != NULL) {
        ipv6_route_t towards;
        if (!ipv6_route_find(route.gateway, INTERFACE_NONE, &towards)) {
            return -NET_EHOSTUNREACH;
        }
        route.interface = towards.interface;
    }
    return ipv6_route_add(&route, replace);
}

static int32_t nl_change_route(const uint8_t *m, uint32_t mlen, bool add, uint16_t flags)
{
    if (mlen < NLMSG_HDRLEN + 12u ||
        (m[NLMSG_HDRLEN] != AF_INET_ && m[NLMSG_HDRLEN] != AF_INET6_)) {
        return LX_EOPNOTSUPP;
    }
    const bool v6 = m[NLMSG_HDRLEN] == AF_INET6_;
    const uint8_t *rtm = m + NLMSG_HDRLEN;
    const uint32_t table = nl_find_u32(m, mlen, 12u, RTA_TABLE);
    if (rtm[1] > (v6 ? 128u : 32u)) {
        return LX_EINVAL;
    }
    if ((table != 0u ? table : rtm[4]) % RT_TABLE_MAIN != 0u ||
        (add && rtm[7] != RTN_UNICAST) || rtm[2] != 0u) {
        return LX_EOPNOTSUPP;
    }
    if (v6) {
        return change_route_v6(m, mlen, add, (flags & NLM_F_REPLACE) != 0u);
    }
    route_t route = {
        .target = nl_find_ipv4(m, mlen, 12u, RTA_DST),
        .mask = mask_of(rtm[1]),
        .gateway = nl_find_ipv4(m, mlen, 12u, RTA_GATEWAY),
        .source = nl_find_ipv4(m, mlen, 12u, RTA_PREFSRC),
        .index = nl_find_u32(m, mlen, 12u, RTA_OIF),
        .metric = nl_find_u32(m, mlen, 12u, RTA_PRIORITY),
        .origin = ROUTE_USER,
    };
    return change_route(&route, add, (flags & NLM_F_REPLACE) != 0u);
}

static bool nl_only_switches_loopback(const uint8_t *m, uint32_t mlen, uint16_t type)
{
    uint32_t index = 0u;
    if ((type != RTM_NEWLINK && type != RTM_SETLINK) || mlen != NLMSG_HDRLEN + 16u) {
        return false;
    }
    memcpy(&index, m + NLMSG_HDRLEN + 4, sizeof(index));
    return index == INTERFACE_LOOPBACK;
}

static bool nl_change(const uint8_t *m, uint32_t mlen, uint16_t type, uint16_t flags,
                      int32_t *error)
{
    const bool known = type == RTM_NEWLINK || type == RTM_SETLINK || type == RTM_DELLINK ||
                       type == RTM_NEWADDR ||
                       type == RTM_DELADDR || type == RTM_NEWROUTE || type == RTM_DELROUTE;
    if (!known) {
        return false;
    }
    *error = nl_only_switches_loopback(m, mlen, type) ? may_change_flags() : may_configure();
    if (*error == 0) {
        *error = type == RTM_NEWLINK || type == RTM_SETLINK ? nl_change_link(m, mlen, type, flags)
                 : type == RTM_DELLINK ? nl_delete_link(m, mlen)
                 : type == RTM_NEWADDR || type == RTM_DELADDR
                     ? nl_change_address(m, mlen, type == RTM_NEWADDR, flags)
                     : nl_change_route(m, mlen, type == RTM_NEWROUTE, flags);
    }
    return true;
}

static int32_t nl_route_lookup(nlbuf_t *b, const uint8_t *m, uint32_t mlen, uint8_t family,
                               uint32_t seq, uint32_t portid)
{
    uint32_t target = 0u;
    if (mlen < NLMSG_HDRLEN + 12u || !nl_route_target(m, mlen, family, &target)) {
        return LX_EINVAL;
    }
    const uint32_t only = nl_find_u32(m, mlen, 12u, RTA_OIF);
    nl_route_t r = {
        .target = target, .prefix = family == AF_INET6_ ? 128u : 32u,
        .source = ipv4_source_on(target, only), .index = ethernet_main(), .type = RTN_UNICAST,
    };
    route_t route;
    uint8_t bytes[NET_ADDRESS_BYTES];
    if (ipv4_is_loopback(target)) {
        r.index = INTERFACE_LOOPBACK;
        r.type = RTN_LOCAL;
    } else if (family == AF_INET6_) {
        ipv6_route_t found;
        (void)net_address_get_scoped(target, bytes);
        if (net_address_scope(bytes) != 0u) {
            r.index = net_address_scope(bytes);
        } else if (ipv6_route_find(bytes, only, &found)) {
            r.index = found.interface;
            r.gateway = found.has_gateway ? net_address_intern_scoped(found.gateway) : 0u;
        } else {
            return LX_ENETUNREACH;
        }
    } else if (route_find(target, only, &route)) {
        r.gateway = route.gateway;
        r.index = route.index;
    } else {
        return LX_ENETUNREACH;
    }
    if (r.source == 0u) {
        return LX_ENETUNREACH;
    }
    nl_route(b, &r, family, 0u, seq, portid);
    return 0;
}

static void nl_done(nlbuf_t *b, uint32_t seq, uint32_t portid)
{
    const uint32_t at = nl_begin(b, NLMSG_DONE, NLM_F_MULTI, seq, portid);
    const int32_t zero = 0;
    uint8_t *p = nl_reserve(b, 4);
    if (p != NULL) {
        memcpy(p, &zero, 4);
    }
    nl_end(b, at);
}

static void nl_error(nlbuf_t *b, int32_t error, const uint8_t *req_hdr,
                     uint32_t seq, uint32_t portid)
{
    const uint32_t at = nl_begin(b, NLMSG_ERROR, NLM_F_CAPPED, seq, portid);
    uint8_t *p = nl_reserve(b, 4u + NLMSG_HDRLEN);
    if (p != NULL) {
        memcpy(p, &error, 4);
        memcpy(p + 4, req_hdr, NLMSG_HDRLEN);
    }
    nl_end(b, at);
}

static void nl_handle(nlbuf_t *b, const uint8_t *m, uint32_t mlen, uint32_t portid)
{
    uint16_t type, flags;
    uint32_t seq;
    memcpy(&type, m + 4, 2);
    memcpy(&flags, m + 6, 2);
    memcpy(&seq, m + 8, 4);
    if (type < RTM_NEWLINK) {
        return;
    }
    linux_netif_t ifs[LINUX_NETIF_MAX];
    const uint32_t n = linux_netif_list(ifs, LINUX_NETIF_MAX);
    const bool dump = (flags & NLM_F_DUMP) == NLM_F_DUMP;
    const uint8_t family = mlen > NLMSG_HDRLEN ? m[NLMSG_HDRLEN] : 0u;

    if (type == RTM_GETLINK && dump) {
        for (uint32_t i = 0; i < n; ++i) {
            nl_link(b, &ifs[i], RTM_NEWLINK, NLM_F_MULTI, seq, portid);
        }
        nl_done(b, seq, portid);
        return;
    }
    if (type == RTM_GETLINK) {
        int32_t index = 0;
        if (mlen >= NLMSG_HDRLEN + 8u) {
            memcpy(&index, m + NLMSG_HDRLEN + 4, 4);
        }
        if (index == 0) {
            index = (int32_t)nl_find_named(m, mlen);
        }
        for (uint32_t i = 0; i < n; ++i) {
            if ((int32_t)ifs[i].index == index) {
                nl_link(b, &ifs[i], RTM_NEWLINK, 0u, seq, portid);
                if ((flags & NLM_F_ACK) != 0u) {
                    nl_error(b, 0, m, seq, portid);
                }
                return;
            }
        }
        nl_error(b, LX_ENODEV, m, seq, portid);
        return;
    }
    if (type == RTM_GETADDR && dump) {

        if (family == 0u   || family == 2u  ) {
            for (uint32_t i = 0; i < n; ++i) {
                if (ifs[i].ipv4 != 0u) {
                    nl_addr(b, &ifs[i], RTM_NEWADDR, NLM_F_MULTI, seq, portid);
                }
            }
        }
        if (family == 0u || family == AF_INET6_) {
            netif_v6_t list[NETIF_V6_MAX];
            const uint32_t count = netif_v6_list(list);
            for (uint32_t i = 0; i < count; ++i) {
                nl_addr6(b, &list[i], seq, portid);
            }
        }
        nl_done(b, seq, portid);
        return;
    }
    if (type == RTM_GETROUTE && dump) {
        if (family == 0u || family == AF_INET_) {
            nl_routes_v4(b, seq, portid);
        }
        if (family == 0u || family == AF_INET6_) {
            nl_routes_v6(b, seq, portid);
        }
        nl_done(b, seq, portid);
        return;
    }
    if (type == RTM_GETROUTE && (family == AF_INET_ || family == AF_INET6_)) {
        const int32_t error = nl_route_lookup(b, m, mlen, family, seq, portid);
        if (error != 0) {
            nl_error(b, error, m, seq, portid);
        }
        return;
    }
    if (has_own_network() && (type == RTM_NEWLINK || type == RTM_NEWADDR) &&
        mlen >= NLMSG_HDRLEN + 8u) {
        int32_t index = 0;
        memcpy(&index, m + NLMSG_HDRLEN + 4, sizeof(index));
        nl_error(b, index == 1 ? 0 : LX_ENODEV, m, seq, portid);
        return;
    }
    int32_t changed = 0;
    if (nl_change(m, mlen, type, flags, &changed)) {
        if (changed != 0 || (flags & NLM_F_ACK) != 0u) {
            nl_error(b, changed, m, seq, portid);
        }
        return;
    }
    if ((type & 3u) == 2u && dump) {

        nl_done(b, seq, portid);
        return;
    }
    nl_error(b, LX_EOPNOTSUPP, m, seq, portid);
}

static int64_t netlink_route_request(int32_t fd, uint32_t portid,
                                     const uint8_t *data, uint64_t len)
{
    if (len < NLMSG_HDRLEN) {
        return LX_EINVAL;
    }
    const uint32_t take = len > NL_REQUEST_MAX ? NL_REQUEST_MAX : (uint32_t)len;
    uint8_t *req = (uint8_t *)malloc(take);
    nlbuf_t reply = { .buf = (uint8_t *)malloc(NL_REPLY_MAX), .fd = fd };
    if (req == NULL || reply.buf == NULL) {
        free(req);
        free(reply.buf);
        return LX_ENOMEM;
    }

    memcpy(req, data, take);
    uint32_t off = 0;
    while (off + NLMSG_HDRLEN <= take) {
        uint32_t mlen;
        memcpy(&mlen, req + off, 4);
        if (mlen < NLMSG_HDRLEN || mlen > take - off) {
            break;
        }
        nl_handle(&reply, req + off, mlen, portid);
        off += nl_align(mlen);
    }
    nl_flush(&reply);
    const int64_t rc = reply.error < 0 ? reply.error : (int64_t)len;
    free(req);
    free(reply.buf);
    return rc;
}

int64_t linux_netlink_socket(uint64_t type, uint64_t protocol)
{
    const uint64_t base = type & 0xFu;
    if (base != 3u   && base != 2u  ) {
        return LX_ESOCKTNOSUPPORT;
    }
    if (protocol != 0u  ) {
        return LX_EPROTONOSUPPORT;
    }
    const int32_t pid = process_get_current_pid();
    int64_t fd = unix_socket_create_netlink(pid > 0 ? (uint32_t)pid : 1u,
                                            netlink_route_request);
    if (fd < 0) {
        return fd == -23 ? fd : LX_ENOMEM;
    }
    if ((type & 0x800u) != 0u) {
        (void)unix_socket_set_nonblock((int32_t)fd, 1);
    }
    return fd;
}

static void announce(interface_event_t event, const interface_t *about)
{
    const bool address = event == INTERFACE_ADDRESS_ADDED || event == INTERFACE_ADDRESS_REMOVED;
    const uint32_t group = address ? RTMGRP_IPV4_ADDR : RTMGRP_LINK;
    if (!unix_socket_netlink_has_listener(group)) {
        return;
    }
    nlbuf_t news = { .buf = (uint8_t *)malloc(NL_REPLY_MAX) };
    if (news.buf == NULL) {
        return;
    }
    linux_netif_t shown;
    describe(about, &shown);
    if (address) {
        nl_addr(&news, &shown, event == INTERFACE_ADDRESS_ADDED ? RTM_NEWADDR : RTM_DELADDR, 0u,
                0u, 0u);
    } else {
        nl_link(&news, &shown, event == INTERFACE_REMOVED ? RTM_DELLINK : RTM_NEWLINK, 0u, 0u,
                0u);
    }
    unix_socket_netlink_broadcast(group, news.buf, news.len);
    free(news.buf);
}

void linux_netif_init(void)
{
    interface_set_observer(announce);
}
