#include "Compat/Linux/Linux_NetIf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Core/process/ProcessManager.h"
#include "Core/usercopy/Usercopy.h"
#include "IPC/UnixSocket.h"
#include "Network/ethernet/Ethernet.h"
#include "Network/ipv4.h"
#include "Network/tcp/TCP.h"

#define LX_EFAULT          (-14)
#define LX_ENODEV          (-19)
#define LX_EINVAL          (-22)
#define LX_ENOMEM          (-12)
#define LX_EPROTONOSUPPORT (-93)
#define LX_ESOCKTNOSUPPORT (-94)
#define LX_EOPNOTSUPP      (-95)
#define LX_EADDRNOTAVAIL   (-99)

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
#define RT_SCOPE_HOST     254u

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
        lo->operstate = IF_OPER_UNKNOWN; /* what Linux reports for lo */
    }
    if (n < cap && ethernet_is_ready()) {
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

/* ---------------------------------------------------------------------- */
/* /proc/net                                                                */
/* ---------------------------------------------------------------------- */

static uint32_t bswap32(uint32_t v)
{
    return (v >> 24) | ((v >> 8) & 0xFF00u) | ((v << 8) & 0xFF0000u) | (v << 24);
}

/* /proc/net/route: the IPv4 main routing table in Linux's text form
 * (fib_route_seq_show): a header line, then one line per route with the
 * addresses as the hex of their network-order bytes read little-endian.
 * eth0 has two routes, the default one through the gateway (RTF_UP |
 * RTF_GATEWAY) and its own subnet (RTF_UP); lo has none here, as on Linux,
 * where 127/8 is in the local table this file does not show. Wine's
 * nsiproxy.sys reads this file for GetIpForwardTable() and
 * GetBestRoute(). */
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
    if (strcmp(name, "tcp") == 0) {
        *size_out = tcp_format_proc_net(buf, cap);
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

/* ---------------------------------------------------------------------- */
/* SIOCGIF*                                                                 */
/* ---------------------------------------------------------------------- */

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

/* struct ifreq: ifr_name[16], then a 16-byte (or larger) union. The union's
 * first 16 bytes are all any of these read or write, on every ABI. */
#define IFREQ_IO_SIZE 32u

static bool abi_i386(void)
{
    return process_get_current_abi_mode() == PROCESS_ABI_LINUX_I386;
}

/* sockaddr_in in network byte order. */
static void put_sockaddr_in(uint8_t *u, uint32_t addr)
{
    memset(u, 0, 16);
    u[0] = 2; /* AF_INET, little-endian sa_family */
    put_be32(u + 4, addr);
}

static int64_t netif_ifconf(const linux_netif_t *ifs, uint32_t n, uint64_t arg)
{
    /* struct ifconf { int ifc_len; char *ifc_buf; }: the pointer is at 4 on
     * i386 and at 8 on the 64-bit ABIs; struct ifreq is 32 / 40 bytes. */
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
            continue; /* SIOCGIFCONF lists IPv4 addresses */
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
            const uint16_t f = (uint16_t)e->flags; /* ifr_flags is a short */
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
        default: /* SIOCGIFADDR, SIOCGIFNETMASK, SIOCGIFBRDADDR */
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

/* ---------------------------------------------------------------------- */
/* NETLINK_ROUTE                                                            */
/* ---------------------------------------------------------------------- */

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
#define IFA_F_PERMANENT 0x80u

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

/* Start a message; returns its offset (for nl_end), or UINT32_MAX. */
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
    uint8_t *ifi = nl_reserve(b, 16); /* struct ifinfomsg */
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
    /* struct rtnl_link_stats: no counters are kept, but glibc's getifaddrs()
     * points ifa_data at it and readers assume it is there. */
    static const uint32_t stats[24] = { 0 };
    nl_attr(b, IFLA_STATS, stats, sizeof(stats));
    nl_end(b, at);
}

static void nl_addr(nlbuf_t *b, const linux_netif_t *e, uint32_t seq, uint32_t portid)
{
    const uint32_t at = nl_begin(b, RTM_NEWADDR, NLM_F_MULTI, seq, portid);
    uint8_t *ifa = nl_reserve(b, 8); /* struct ifaddrmsg */
    if (ifa != NULL) {
        ifa[0] = 2; /* AF_INET */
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

/* NLMSG_ERROR: `error` (0 is an acknowledgement) and the request's header. */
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
        return; /* NLMSG_NOOP and friends */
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
        /* IPv4 only: the stack has no IPv6. */
        if (family == 0u /* AF_UNSPEC */ || family == 2u /* AF_INET */) {
            for (uint32_t i = 0; i < n; ++i) {
                if (ifs[i].ipv4 != 0u) {
                    nl_addr(b, &ifs[i], seq, portid);
                }
            }
        }
        nl_done(b, seq, portid);
        return;
    }
    if ((type & 3u) == 2u && dump) {
        /* Any other rtnetlink GET dump (routes, neighbours, rules,
         * qdiscs, ...): nothing to report. */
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
    /* `data` is the caller's buffer (user memory for send/sendto/write, a
     * kernel copy for sendmsg), read the way the AF_UNIX queues read it. */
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
    if (base != 3u /* SOCK_RAW */ && base != 2u /* SOCK_DGRAM */) {
        return LX_ESOCKTNOSUPPORT;
    }
    if (protocol != 0u /* NETLINK_ROUTE */) {
        return LX_EPROTONOSUPPORT;
    }
    const int32_t pid = process_get_current_pid();
    int64_t fd = unix_socket_create_netlink(pid > 0 ? (uint32_t)pid : 1u,
                                            netlink_route_request);
    if (fd < 0) {
        return fd == -23 ? fd : LX_ENOMEM;
    }
    if ((type & 0x800u) != 0u) { /* SOCK_NONBLOCK */
        (void)unix_socket_set_nonblock((int32_t)fd, 1);
    }
    return fd;
}
