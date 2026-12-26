#include "Compat/Linux/Linux_NetIf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Core/Process/ProcessManager.h"
#include "Core/Usercopy/Usercopy.h"
#include "IPC/UnixSocket.h"
#include "Network/Ethernet/Ethernet.h"
#include "Network/IPv4.h"
#include "Network/IPv6/IPv6.h"
#include "Network/TCP/TCP.h"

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

#define IFF_UP        0x1u
#define IFF_BROADCAST 0x2u
#define IFF_LOOPBACK  0x8u
#define IFF_RUNNING   0x40u
#define IFF_MULTICAST 0x1000u
#define IFF_LOWER_UP  0x10000u

#define IF_OPER_UNKNOWN 0u
#define IF_OPER_DOWN    2u
#define IF_OPER_UP      6u

#define RT_SCOPE_UNIVERSE 0u
#define RT_SCOPE_SITE     200u
#define RT_SCOPE_LINK     253u
#define RT_SCOPE_HOST     254u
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
        entry->index = 2u;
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
        for (uint32_t k = 0; k < NET_ADDRESS_BYTES; ++k) {
            (void)snprintf(hex + 2u * k, 3u, "%02x", (unsigned)list[i].address.bytes[k]);
        }
        len += (uint32_t)snprintf(buf + len, cap - len, "%s %02x %02x %02x %02x %8s\n",
                                  hex, list[i].index, (unsigned)list[i].address.prefix,
                                  (unsigned)list[i].proc_scope, list[i].flags,
                                  list[i].index == 1u ? "lo" : "eth0");
    }
    return len < cap ? len : cap;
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
    if (n < cap && ethernet_is_ready() && !has_own_network()) {
        linux_netif_t *e = &out[n++];
        memset(e, 0, sizeof(*e));
        e->index = 2u;
        memcpy(e->name, "eth0", 5);
        e->arphrd = ARPHRD_ETHER;
        ethernet_get_local_mac(e->mac);
        e->ipv4 = ipv4_local_address();
        e->mask = ipv4_subnet_mask();
        const bool up = e->ipv4 != 0u;
        e->flags = IFF_UP | IFF_BROADCAST | IFF_MULTICAST |
                   (up ? (IFF_RUNNING | IFF_LOWER_UP) : 0u);
        e->mtu = 1500u;
        e->scope = RT_SCOPE_UNIVERSE;
        e->operstate = up ? IF_OPER_UP : IF_OPER_DOWN;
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

static uint32_t netif_proc_route(char *buf, uint32_t cap)
{
    linux_netif_t ifs[LINUX_NETIF_MAX];
    const uint32_t n = linux_netif_list(ifs, LINUX_NETIF_MAX);
    const uint32_t gw = ipv4_gateway();
    uint32_t len = (uint32_t)snprintf(buf, cap, "Iface\tDestination\tGateway \tFlags\tRefCnt\t"
                                                "Use\tMetric\tMask\t\tMTU\tWindow\tIRTT\n");
    for (uint32_t i = 0; i < n && len < cap; ++i) {
        const linux_netif_t *e = &ifs[i];
        if (e->arphrd != ARPHRD_ETHER || e->ipv4 == 0u) continue;
        if (gw != 0u && len < cap) {
            len += (uint32_t)snprintf(buf + len, cap - len,
                                      "%s\t00000000\t%08X\t0003\t0\t0\t0\t00000000\t0\t0\t0\n",
                                      e->name, bswap32(gw));
        }
        if (len < cap) {
            len += (uint32_t)snprintf(buf + len, cap - len,
                                      "%s\t%08X\t00000000\t0001\t0\t0\t0\t%08X\t0\t0\t0\n",
                                      e->name, bswap32(e->ipv4 & e->mask), bswap32(e->mask));
        }
    }
    return len < cap ? len : cap;
}

bool linux_netif_procfs(const char *name, char *buf, uint32_t cap, uint32_t *size_out)
{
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

bool linux_netif_ioctl(uint64_t request, uint64_t arg, int64_t *result)
{
    switch (request) {
    case SIOCGIFNAME: case SIOCGIFCONF: case SIOCGIFFLAGS: case SIOCGIFADDR:
    case SIOCGIFBRDADDR: case SIOCGIFNETMASK: case SIOCGIFMTU:
    case SIOCGIFHWADDR: case SIOCGIFINDEX: case SIOCGIFTXQLEN:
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

#define RTM_NEWLINK 16u
#define RTM_GETLINK 18u
#define RTM_NEWADDR 20u
#define RTM_GETADDR 22u
#define RTM_NEWROUTE 24u
#define RTM_GETROUTE 26u

#define IFLA_ADDRESS   1u
#define IFLA_BROADCAST 2u
#define IFLA_IFNAME    3u
#define IFLA_MTU       4u
#define IFLA_STATS     7u
#define IFLA_TXQLEN    13u
#define IFLA_OPERSTATE 16u
#define IFLA_LINKMODE  17u

#define IFA_ADDRESS   1u
#define IFA_LOCAL     2u
#define IFA_LABEL     3u
#define IFA_BROADCAST 4u
#define IFA_FLAGS     8u
#define IFA_CACHEINFO 6u
#define IFA_F_PERMANENT 0x80u

#define RTA_DST      1u
#define RTA_OIF      4u
#define RTA_GATEWAY  5u
#define RTA_PRIORITY 6u
#define RTA_PREFSRC  7u
#define RTA_TABLE    15u
#define RT_TABLE_MAIN     254u
#define RT_PROTO_KERNEL   2u
#define RT_PROTO_ADVERT   9u
#define RT_PROTO_DHCP     16u
#define RTN_UNICAST       1u
#define RTN_LOCAL         2u
#define AF_INET_          2u
#define AF_INET6_         10u

#define NL_REPLY_MAX 4096u
#define NL_REQUEST_MAX 4096u

typedef struct {
    uint8_t *buf;
    uint32_t len;
    bool overflow;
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

static uint32_t nl_begin(nlbuf_t *b, uint16_t type, uint16_t flags,
                         uint32_t seq, uint32_t portid)
{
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

static void nl_link(nlbuf_t *b, const linux_netif_t *e, uint16_t flags,
                    uint32_t seq, uint32_t portid)
{
    const uint32_t at = nl_begin(b, RTM_NEWLINK, flags, seq, portid);
    uint8_t *ifi = nl_reserve(b, 16);
    if (ifi != NULL) {
        const uint16_t type = e->arphrd;
        const int32_t index = (int32_t)e->index;
        memcpy(ifi + 2, &type, 2);
        memcpy(ifi + 4, &index, 4);
        memcpy(ifi + 8, &e->flags, 4);
    }
    nl_attr(b, IFLA_IFNAME, e->name, (uint16_t)(strlen(e->name) + 1u));
    nl_attr_u32(b, IFLA_TXQLEN, 1000u);
    nl_attr_u8(b, IFLA_OPERSTATE, e->operstate);
    nl_attr_u8(b, IFLA_LINKMODE, 0u);
    nl_attr_u32(b, IFLA_MTU, e->mtu);
    nl_attr(b, IFLA_ADDRESS, e->mac, 6);
    static const uint8_t bcast_ether[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    static const uint8_t bcast_none[6] = { 0 };
    nl_attr(b, IFLA_BROADCAST, e->arphrd == ARPHRD_ETHER ? bcast_ether : bcast_none, 6);

    static const uint32_t stats[24] = { 0 };
    nl_attr(b, IFLA_STATS, stats, sizeof(stats));
    nl_end(b, at);
}

static void nl_addr(nlbuf_t *b, const linux_netif_t *e, uint32_t seq, uint32_t portid)
{
    const uint32_t at = nl_begin(b, RTM_NEWADDR, NLM_F_MULTI, seq, portid);
    uint8_t *ifa = nl_reserve(b, 8);
    if (ifa != NULL) {
        ifa[0] = 2;
        ifa[1] = prefix_len(e->mask);
        ifa[2] = (uint8_t)IFA_F_PERMANENT;
        ifa[3] = e->scope;
        memcpy(ifa + 4, &e->index, 4);
    }
    nl_attr_be32(b, IFA_ADDRESS, e->ipv4);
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
    nl_attr_u32(b, RTA_OIF, r->index);
    nl_end(b, at);
}

static uint32_t router_v6(void)
{
    uint8_t bytes[NET_ADDRESS_BYTES];
    return ipv6_default_router(bytes) ? net_address_intern(bytes) : 0u;
}

static void nl_routes_v4(nlbuf_t *b, uint32_t seq, uint32_t portid)
{
    const uint32_t local = ipv4_local_address();
    const uint32_t mask = ipv4_subnet_mask();
    const uint32_t gateway = ipv4_gateway();
    if (local == 0u) {
        return;
    }
    if (gateway != 0u) {
        const nl_route_t r = {
            .gateway = gateway, .index = 2u, .protocol = RT_PROTO_DHCP,
            .scope = RT_SCOPE_UNIVERSE, .type = RTN_UNICAST,
        };
        nl_route(b, &r, AF_INET_, NLM_F_MULTI, seq, portid);
    }
    const nl_route_t r = {
        .target = local & mask, .prefix = prefix_len(mask), .source = local, .index = 2u,
        .protocol = RT_PROTO_KERNEL, .scope = RT_SCOPE_LINK, .type = RTN_UNICAST,
    };
    nl_route(b, &r, AF_INET_, NLM_F_MULTI, seq, portid);
}

static void nl_routes_v6(nlbuf_t *b, uint32_t seq, uint32_t portid)
{
    netif_v6_t list[NETIF_V6_MAX];
    const uint32_t count = netif_v6_list(list);
    for (uint32_t i = 1u; i < count; ++i) {
        uint8_t bytes[NET_ADDRESS_BYTES];
        memcpy(bytes, list[i].address.bytes, sizeof(bytes));
        memset(bytes + 8, 0, 8u);
        const nl_route_t r = {
            .target = net_address_intern(bytes), .prefix = list[i].address.prefix,
            .index = 2u, .protocol = RT_PROTO_KERNEL, .scope = RT_SCOPE_UNIVERSE,
            .type = RTN_UNICAST,
        };
        nl_route(b, &r, AF_INET6_, NLM_F_MULTI, seq, portid);
    }
    const uint32_t gateway = router_v6();
    if (gateway != 0u) {
        const nl_route_t r = {
            .gateway = gateway, .index = 2u, .protocol = RT_PROTO_ADVERT,
            .scope = RT_SCOPE_UNIVERSE, .type = RTN_UNICAST,
        };
        nl_route(b, &r, AF_INET6_, NLM_F_MULTI, seq, portid);
    }
}

static bool nl_route_target(const uint8_t *m, uint32_t mlen, uint8_t family, uint32_t *out)
{
    const uint16_t want = family == AF_INET6_ ? NET_ADDRESS_BYTES : 4u;
    uint32_t at = NLMSG_HDRLEN + 12u;
    while (at + 4u <= mlen) {
        uint16_t length;
        uint16_t type;
        memcpy(&length, m + at, 2);
        memcpy(&type, m + at + 2, 2);
        if (length < 4u || length > mlen - at) {
            return false;
        }
        if (type == RTA_DST && length == 4u + want) {
            const uint8_t *p = m + at + 4;
            *out = family == AF_INET6_ ? net_address_intern(p)
                 : ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
            return *out != 0u && net_address_is_v6(*out) == (family == AF_INET6_);
        }
        at += nl_align(length);
    }
    return false;
}

static bool on_link(uint32_t target)
{
    uint8_t bytes[NET_ADDRESS_BYTES];
    if (net_address_is_v6(target)) {
        (void)net_address_get(target, bytes);
        return ipv6_is_on_link(bytes);
    }
    const uint32_t mask = ipv4_subnet_mask();
    return ((target ^ ipv4_local_address()) & mask) == 0u;
}

static int32_t nl_route_lookup(nlbuf_t *b, const uint8_t *m, uint32_t mlen, uint8_t family,
                               uint32_t seq, uint32_t portid)
{
    uint32_t target = 0u;
    if (mlen < NLMSG_HDRLEN + 12u || !nl_route_target(m, mlen, family, &target)) {
        return LX_EINVAL;
    }
    nl_route_t r = {
        .target = target, .prefix = family == AF_INET6_ ? 128u : 32u,
        .source = ipv4_source_for(target), .index = 2u, .type = RTN_UNICAST,
    };
    if (ipv4_is_loopback(target)) {
        r.index = 1u;
        r.type = RTN_LOCAL;
    } else if (!on_link(target)) {
        r.gateway = family == AF_INET6_ ? router_v6() : ipv4_gateway();
        if (r.gateway == 0u) {
            return LX_ENETUNREACH;
        }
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
            nl_link(b, &ifs[i], NLM_F_MULTI, seq, portid);
        }
        nl_done(b, seq, portid);
        return;
    }
    if (type == RTM_GETLINK) {
        int32_t index = 0;
        if (mlen >= NLMSG_HDRLEN + 8u) {
            memcpy(&index, m + NLMSG_HDRLEN + 4, 4);
        }
        for (uint32_t i = 0; i < n; ++i) {
            if ((int32_t)ifs[i].index == index) {
                nl_link(b, &ifs[i], 0u, seq, portid);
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
                    nl_addr(b, &ifs[i], seq, portid);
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
    nlbuf_t reply = { (uint8_t *)malloc(NL_REPLY_MAX), 0u, false };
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
    int64_t rc = (int64_t)len;
    if (reply.len != 0u) {
        const int64_t d = unix_socket_netlink_deliver(fd, reply.buf, reply.len);
        if (d < 0) {
            rc = d;
        }
    }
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
