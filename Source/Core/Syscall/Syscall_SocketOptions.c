#include "Syscall_Socket.h"
#include "Socket_Internal.h"

#include "Core/Ebpf/EbpfProgram.h"
#include "Core/Timer/Timer.h"
#include "Kernel/Status.h"
#include "Network/IPv4.h"
#include "Network/Interface.h"
#include "Network/IPv6/IPv6.h"
#include "Network/NetworkErrors.h"
#include "Network/NetworkUtils.h"
#include "Network/UDP/UDP.h"
#include "Core/Process/Capability.h"
#include "Core/Process/ProcessManager.h"

#include <stddef.h>
#include <string.h>

#define LEVEL_IP      0
#define LEVEL_SOCKET  1
#define LEVEL_TCP     6
#define LEVEL_UDP     17
#define LEVEL_IPV6    41
#define LEVEL_ICMPV6  58
#define LEVEL_RAW     255
#define LEVEL_PACKET  263

#define SO_DEBUG_         1
#define SO_REUSEADDR_     2
#define SO_TYPE_          3
#define SO_ERROR_         4
#define SO_DONTROUTE_     5
#define SO_BROADCAST_     6
#define SO_SNDBUF_        7
#define SO_RCVBUF_        8
#define SO_KEEPALIVE_     9
#define SO_OOBINLINE_     10
#define SO_PRIORITY_      12
#define SO_LINGER_        13
#define SO_REUSEPORT_     15
#define SO_RCVLOWAT_      18
#define SO_SNDLOWAT_      19
#define SO_RCVTIMEO_      20
#define SO_SNDTIMEO_      21
#define SO_BINDTODEVICE_  25
#define SO_DETACH_FILTER_ 27
#define SO_ACCEPTCONN_    30
#define SO_SNDBUFFORCE_   32
#define SO_RCVBUFFORCE_   33
#define SO_MARK_          36
#define SO_PROTOCOL_      38
#define SO_DOMAIN_        39
#define SO_BINDTOIFINDEX_ 62
#define SO_RCVTIMEO_NEW_  66
#define SO_SNDTIMEO_NEW_  67

#define IP_TOS_              1
#define IP_TTL_              2
#define IP_HDRINCL_          3
#define IP_PKTINFO_          8
#define IP_MTU_DISCOVER_     10
#define IP_RECVERR_          11
#define IP_RECVTTL_          12
#define IP_RECVTOS_          13
#define IP_MTU_              14
#define IP_MULTICAST_IF_     32
#define IP_MULTICAST_TTL_    33
#define IP_MULTICAST_LOOP_   34
#define IP_ADD_MEMBERSHIP_   35
#define IP_DROP_MEMBERSHIP_  36

#define ICMP_FILTER_          1
#define PACKET_ADD_MEMBERSHIP_  1
#define PACKET_DROP_MEMBERSHIP_ 2
#define PACKET_MR_PROMISC_    1

#define IPV6_CHECKSUM_        7
#define IPV6_UNICAST_HOPS_    16
#define IPV6_MULTICAST_IF_    17
#define IPV6_MULTICAST_HOPS_  18
#define IPV6_MULTICAST_LOOP_  19
#define IPV6_JOIN_GROUP_      20
#define IPV6_LEAVE_GROUP_     21
#define IPV6_MTU_DISCOVER_    23
#define IPV6_MTU_             24
#define IPV6_RECVERR_         25
#define IPV6_V6ONLY_          26
#define IPV6_RECVPKTINFO_     49
#define IPV6_RECVHOPLIMIT_    51
#define IPV6_DONTFRAG_        62
#define IPV6_RECVTCLASS_      66
#define IPV6_TCLASS_          67
#define IPV6_AUTOFLOWLABEL_   70
#define IPV6_ADDR_PREFERENCES_ 72

#define TCP_NODELAY_       1
#define TCP_MAXSEG_        2
#define TCP_CORK_          3
#define TCP_KEEPIDLE_      4
#define TCP_KEEPINTVL_     5
#define TCP_KEEPCNT_       6
#define TCP_SYNCNT_        7
#define TCP_INFO_          11
#define TCP_QUICKACK_      12
#define TCP_CONGESTION_    13
#define TCP_USER_TIMEOUT_  18
#define TCP_NOTSENT_LOWAT_ 25

#define SOCKET_BUFFER_DEFAULT 212992u
#define SOCKET_BUFFER_MAX 1048576u
#define SOCKET_BUFFER_MIN 2304u
#define TCP_KEEP_MAX_S 32767
#define TCP_KEEP_MAX_COUNT 127
#define TCP_MSS_MIN 88
#define TCP_CONGESTION_NAME "cubic"
#define TCP_CONGESTION_BYTES 16u
#define TCP_INFO_BYTES 104u

static uint32_t socket_buffer_bytes(int32_t asked)
{
    uint32_t bytes = asked < 0 ? 0u : (uint32_t)asked;
    if (bytes > SOCKET_BUFFER_MAX / 2u) {
        bytes = SOCKET_BUFFER_MAX / 2u;
    }
    bytes *= 2u;
    return bytes < SOCKET_BUFFER_MIN ? SOCKET_BUFFER_MIN : bytes;
}

static int32_t socket_read_int(const void *value, uint32_t length, int32_t *out)
{
    if (length < sizeof(*out)) {
        return -NET_EINVAL;
    }
    memcpy(out, value, sizeof(*out));
    return 0;
}

static int32_t socket_read_small(const void *value, uint32_t length, int32_t *out)
{
    if (length >= sizeof(*out)) {
        memcpy(out, value, sizeof(*out));
        return 0;
    }
    if (length == 0u) {
        return -NET_EINVAL;
    }
    *out = *(const uint8_t *)value;
    return 0;
}

static int32_t socket_read_timeout(const void *value, uint32_t length,
                                   uint32_t *ms_out)
{
    int64_t seconds;
    int64_t micros;
    if (length >= 16u) {
        int64_t raw[2];
        memcpy(raw, value, sizeof(raw));
        seconds = raw[0];
        micros = raw[1];
    } else if (length >= 8u) {
        int32_t raw[2];
        memcpy(raw, value, sizeof(raw));
        seconds = raw[0];
        micros = raw[1];
    } else {
        return -NET_EINVAL;
    }
    if (micros < 0 || micros >= 1000000) {
        return -33;
    }
    if (seconds < 0) {
        *ms_out = 1u;
        return 0;
    }
    if (seconds > 2000000) {
        *ms_out = 0u;
        return 0;
    }
    const uint64_t ms = (uint64_t)seconds * 1000u +
                        ((uint64_t)micros + 999u) / 1000u;
    *ms_out = (uint32_t)ms;
    return 0;
}

static void socket_apply_tcp(int32_t connection_id, const tcp_options_t *options)
{
    if (connection_id >= 0) {
        (void)tcp_set_options(connection_id, options);
    }
}

static int32_t socket_set_interface(kernel_socket_t *s, uint32_t index)
{
    interface_t about;
    if (s->tcp.interface != 0u && !process_has_capability(CAPABILITY_NET_RAW)) {
        return -NET_EPERM;
    }
    if (index > INTERFACE_LOOPBACK && !interface_get(index, &about)) {
        return -NET_ENODEV;
    }
    s->tcp.interface = (uint8_t)index;
    if (s->type == SOCKET_TYPE_DGRAM && s->bound_port != 0u) {
        udp_user_set_interface(socket_udp_key(s), s->bound_port, s->tcp.interface);
    }
    return 0;
}

static int32_t socket_set_interface_name(kernel_socket_t *s, const void *value, uint32_t length)
{
    char name[INTERFACE_NAME_BYTES] = { 0 };
    memcpy(name, value, length < sizeof(name) - 1u ? length : sizeof(name) - 1u);
    const uint32_t index = strcmp(name, "lo") == 0 ? INTERFACE_LOOPBACK : interface_find(name);
    return name[0] != '\0' && index == INTERFACE_NONE ? -NET_ENODEV
                                                      : socket_set_interface(s, index);
}

static int32_t socket_get_interface_name(const kernel_socket_t *s, void *value,
                                         uint32_t *length)
{
    interface_t about = { .name = "lo" };
    if (s->tcp.interface == 0u) {
        *length = 0u;
        return 0;
    }
    if (*length < sizeof(about.name)) {
        return -NET_EINVAL;
    }
    if (s->tcp.interface != INTERFACE_LOOPBACK && !interface_get(s->tcp.interface, &about)) {
        return -NET_ENODEV;
    }
    *length = (uint32_t)strlen(about.name) + 1u;
    memcpy(value, about.name, *length);
    return 0;
}

static int32_t socket_set_base(kernel_socket_t *s, int32_t option,
                               const void *value, uint32_t length)
{
    if (option == SO_LINGER_) {
        int32_t raw[2];
        if (length < sizeof(raw)) return -NET_EINVAL;
        memcpy(raw, value, sizeof(raw));
        s->linger_on = raw[0] != 0 ? 1u : 0u;
        s->linger_s = raw[1] < 0 ? 0u : (uint32_t)raw[1];
        return 0;
    }
    if (option == SO_RCVTIMEO_ || option == SO_RCVTIMEO_NEW_) {
        return socket_read_timeout(value, length, &s->receive_timeout_ms);
    }
    if (option == SO_SNDTIMEO_ || option == SO_SNDTIMEO_NEW_) {
        return socket_read_timeout(value, length, &s->send_timeout_ms);
    }
    if (option == SO_BINDTODEVICE_) {
        return socket_set_interface_name(s, value, length);
    }
    if (option == SO_DETACH_FILTER_ && s->type == SOCKET_TYPE_RAW) {
        return raw_set_program(socket_udp_key(s), NULL, 0u);
    }
    int32_t number = 0;
    const int32_t rc = socket_read_int(value, length, &number);
    if (rc != 0) {
        return rc;
    }
    const uint8_t on = number != 0 ? 1u : 0u;
    switch (option) {
    case SO_REUSEADDR_:
        s->reuse_address = on;
        return 0;
    case SO_REUSEPORT_:
        s->reuse_port = on;
        return 0;
    case SO_BROADCAST_:
        s->broadcast = on;
        return 0;
    case SO_OOBINLINE_:
        s->urgent_inline = on;
        return 0;
    case SO_KEEPALIVE_:
        s->tcp.keepalive = on;
        return 0;
    case SO_SNDBUF_: case SO_SNDBUFFORCE_:
        s->send_buffer = socket_buffer_bytes(number);
        s->tcp.send_buffer = s->send_buffer;
        return 0;
    case SO_RCVBUF_: case SO_RCVBUFFORCE_:
        s->receive_buffer = socket_buffer_bytes(number);
        s->tcp.receive_buffer = s->receive_buffer;
        if (s->type == SOCKET_TYPE_DGRAM && s->bound_port != 0u) {
            (void)udp_user_set_buffer(socket_udp_key(s), s->bound_port,
                                      s->receive_buffer);
        }
        if (s->type == SOCKET_TYPE_RAW) {
            raw_set_buffer(socket_udp_key(s), s->receive_buffer);
        }
        return 0;
    case SO_RCVLOWAT_:
        s->tcp.receive_low = number <= 0 ? 1u : (uint32_t)number;
        return 0;
    case SO_PRIORITY_:
        if (number < 0 || number > 7) return -1;
        s->priority = number;
        return 0;
    case SO_BINDTOIFINDEX_:
        return number < 0 ? -NET_EINVAL : socket_set_interface(s, (uint32_t)number);
    case SO_MARK_:
        s->mark = (uint32_t)number;
        return 0;
    case SO_TYPE_: case SO_ERROR_: case SO_ACCEPTCONN_:
    case SO_PROTOCOL_: case SO_DOMAIN_: case SO_SNDLOWAT_:
    default:
        return -NET_ENOPROTOOPT;
    }
}

static int32_t socket_read_group(int32_t level, const void *value,
                                 uint32_t length, uint32_t *group)
{
    if (level == LEVEL_IP) {
        uint32_t raw = 0u;
        if (length < 2u * sizeof(raw)) {
            return -NET_EINVAL;
        }
        memcpy(&raw, value, sizeof(raw));
        *group = net_ntohl(raw);
        return ipv4_is_multicast(*group) && !net_address_is_v6(*group) ? 0 : -NET_EINVAL;
    }
    const uint8_t *bytes = (const uint8_t *)value;
    if (length < NET_ADDRESS_BYTES + sizeof(uint32_t) || bytes[0] != 0xFFu) {
        return -NET_EINVAL;
    }
    uint32_t interface = 0u;
    interface_t about;
    memcpy(&interface, bytes + NET_ADDRESS_BYTES, sizeof(interface));
    if (interface > INTERFACE_LOOPBACK && !interface_get(interface, &about)) {
        return -NET_ENODEV;
    }
    *group = net_address_intern_on(bytes, interface);
    return *group != 0u ? 0 : -NET_ENOBUFS;
}

static int32_t socket_set_membership(int32_t fd, uint32_t group, int join)
{
    kernel_socket_t *s = socket_enter(fd);
    if (s == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    const int32_t key = socket_udp_key(s);
    const uint16_t port = s->bound_port;
    const int datagram = s->type == SOCKET_TYPE_DGRAM;
    const int raw = s->raw_kind == RAW_PING || s->raw_kind == RAW_IP;
    const uint32_t any = socket_any_address(s);
    socket_leave();
    if (raw) {
        return raw_set_membership(key, group, join != 0);
    }
    if (!datagram) {
        return -NET_ENOPROTOOPT;
    }
    if (port == 0u) {
        const int32_t rc = syscall_socket_bind_addr(fd, any, 0u);
        if (rc != 0) return rc;
        s = socket_enter(fd);
        if (s == NULL) return (int32_t)OS_STATUS_INVALID_ARG;
        const uint16_t bound = s->bound_port;
        socket_leave();
        return udp_user_membership(key, bound, group, join);
    }
    return udp_user_membership(key, port, group, join);
}

static int32_t socket_set_ip(kernel_socket_t *s, int32_t option,
                             const void *value, uint32_t length)
{
    if (option == IP_MULTICAST_IF_) {
        uint32_t raw = 0u;
        if (length < sizeof(raw)) return -NET_EINVAL;
        const uint32_t at = length >= 8u ? 4u : 0u;
        memcpy(&raw, (const uint8_t *)value + at, sizeof(raw));
        if (raw != 0u && !ipv4_is_own_address(net_ntohl(raw))) {
            return -NET_EADDRNOTAVAIL;
        }
        s->ip.multicast_interface = raw;
        return 0;
    }
    int32_t number = 0;
    const int32_t rc = socket_read_small(value, length, &number);
    if (rc != 0) {
        return rc;
    }
    const uint8_t on = number != 0 ? 1u : 0u;
    switch (option) {
    case IP_HDRINCL_:
        if (s->raw_kind != RAW_IP || s->family != SOCKET_FAMILY_INET) return -NET_ENOPROTOOPT;
        raw_set_header_included(socket_udp_key(s), on != 0u);
        return 0;
    case IP_TOS_:
        s->ip.type_of_service = (uint8_t)number;
        s->tcp.tos = (uint8_t)(number & 0xFC);
        return 0;
    case IP_TTL_:
        if (number != -1 && (number < 1 || number > 255)) return -NET_EINVAL;
        s->ip.time_to_live = number == -1 ? 0u : (uint8_t)number;
        s->tcp.ttl = s->ip.time_to_live;
        return 0;
    case IP_MULTICAST_TTL_:
        if (number < -1 || number > 255) return -NET_EINVAL;
        s->ip.multicast_ttl = (uint8_t)(number == -1 ? 1 : number);
        return 0;
    case IP_MULTICAST_LOOP_:
        s->ip.multicast_quiet = (uint8_t)(on == 0u);
        return 0;
    case IP_MTU_DISCOVER_:
        if (number < 0 || number > 5) return -NET_EINVAL;
        s->ip.mtu_discover = (uint8_t)number;
        return 0;
    case IP_PKTINFO_:
        s->ip.want_packet_info = on;
        return 0;
    case IP_RECVTTL_:
        s->ip.want_ttl = on;
        return 0;
    case IP_RECVTOS_:
        s->ip.want_tos = on;
        return 0;
    case IP_RECVERR_:
        s->ip.want_errors = on;
        return 0;
    default:
        return -NET_ENOPROTOOPT;
    }
}

static int32_t socket_set_only_v6(kernel_socket_t *s, uint8_t on)
{
    if (s->bound_port != 0u || s->connection_id >= 0) {
        return -NET_EINVAL;
    }
    s->only_v6 = on;
    s->bound_ip = socket_any_address(s);
    return 0;
}

static int32_t socket_set_ipv6(kernel_socket_t *s, int32_t option,
                               const void *value, uint32_t length)
{
    int32_t number = 0;
    interface_t about;
    const int32_t rc = socket_read_int(value, length, &number);
    if (s->family != SOCKET_FAMILY_INET6) {
        return -NET_ENOPROTOOPT;
    }
    if (rc != 0) {
        return rc;
    }
    switch (option) {
    case IPV6_CHECKSUM_:      return raw_set_checksum_offset(socket_udp_key(s), number);
    case IPV6_UNICAST_HOPS_:  return socket_set_ip(s, IP_TTL_, value, length);
    case IPV6_MULTICAST_HOPS_:
        return socket_set_ip(s, IP_MULTICAST_TTL_, value, length);
    case IPV6_MULTICAST_LOOP_:
        return socket_set_ip(s, IP_MULTICAST_LOOP_, value, length);
    case IPV6_MTU_DISCOVER_:  return socket_set_ip(s, IP_MTU_DISCOVER_, value, length);
    case IPV6_RECVERR_:       return socket_set_ip(s, IP_RECVERR_, value, length);
    case IPV6_RECVPKTINFO_:   return socket_set_ip(s, IP_PKTINFO_, value, length);
    case IPV6_RECVHOPLIMIT_:  return socket_set_ip(s, IP_RECVTTL_, value, length);
    case IPV6_RECVTCLASS_:    return socket_set_ip(s, IP_RECVTOS_, value, length);
    case IPV6_V6ONLY_:        return socket_set_only_v6(s, number != 0 ? 1u : 0u);
    case IPV6_TCLASS_:
        if (number < -1 || number > 255) return -NET_EINVAL;
        s->ip.type_of_service = (uint8_t)(number == -1 ? 0 : number);
        s->tcp.tos = (uint8_t)(s->ip.type_of_service & 0xFCu);
        return 0;
    case IPV6_DONTFRAG_:
        s->ip.mtu_discover = number != 0 ? 2u : 1u;
        return 0;
    case IPV6_MULTICAST_IF_:
        if (number < 0 || (number > (int32_t)INTERFACE_LOOPBACK &&
                           !interface_get((uint32_t)number, &about))) {
            return -NET_ENODEV;
        }
        s->ip.multicast_index = (uint32_t)number;
        return 0;
    case IPV6_AUTOFLOWLABEL_: case IPV6_ADDR_PREFERENCES_:
        return 0;
    default:
        return -NET_ENOPROTOOPT;
    }
}

static int32_t socket_set_tcp(kernel_socket_t *s, int32_t option,
                              const void *value, uint32_t length)
{
    if (s->type != SOCKET_TYPE_STREAM) {
        return -NET_ENOPROTOOPT;
    }
    if (option == TCP_CONGESTION_) {
        const uint32_t name = (uint32_t)sizeof(TCP_CONGESTION_NAME) - 1u;
        const char *text = (const char *)value;
        if (length < name || memcmp(text, TCP_CONGESTION_NAME, name) != 0 ||
            (length > name && text[name] != '\0')) {
            return -2;
        }
        return 0;
    }
    int32_t number = 0;
    const int32_t rc = socket_read_int(value, length, &number);
    if (rc != 0) {
        return rc;
    }
    switch (option) {
    case TCP_NODELAY_:
        s->tcp.nodelay = number != 0 ? 1u : 0u;
        return 0;
    case TCP_CORK_:
        s->tcp.cork = number != 0 ? 1u : 0u;
        return 0;
    case TCP_QUICKACK_:
        s->tcp.delays_acks = number == 0 ? 1u : 0u;
        return 0;
    case TCP_MAXSEG_:
        if (number != 0 && (number < TCP_MSS_MIN || number > 32767)) {
            return -NET_EINVAL;
        }
        s->tcp.mss = number > (int32_t)TCP_MAX_SEGMENT_DATA
                         ? (uint16_t)TCP_MAX_SEGMENT_DATA : (uint16_t)number;
        return 0;
    case TCP_KEEPIDLE_:
        if (number < 1 || number > TCP_KEEP_MAX_S) return -NET_EINVAL;
        s->tcp.keep_idle_s = (uint32_t)number;
        return 0;
    case TCP_KEEPINTVL_:
        if (number < 1 || number > TCP_KEEP_MAX_S) return -NET_EINVAL;
        s->tcp.keep_interval_s = (uint32_t)number;
        return 0;
    case TCP_KEEPCNT_:
        if (number < 1 || number > TCP_KEEP_MAX_COUNT) return -NET_EINVAL;
        s->tcp.keep_count = (uint32_t)number;
        return 0;
    case TCP_SYNCNT_:
        if (number < 1 || number > TCP_KEEP_MAX_COUNT) return -NET_EINVAL;
        s->tcp.syn_retries = (uint8_t)number;
        return 0;
    case TCP_USER_TIMEOUT_:
        if (number < 0) return -NET_EINVAL;
        s->tcp.user_timeout_ms = (uint32_t)number;
        return 0;
    case TCP_NOTSENT_LOWAT_:
        s->tcp.unsent_low = number < 0 ? 0u : (uint32_t)number;
        return 0;
    default:
        return -NET_ENOPROTOOPT;
    }
}

static int32_t socket_set_icmp_filter(const kernel_socket_t *s, uint8_t family,
                                      uint32_t words, const void *value, uint32_t length)
{
    uint32_t blocked[RAW_ICMP_FILTER_WORDS] = { 0 };
    if (s->raw_kind != RAW_IP || s->family != family) {
        return -NET_ENOPROTOOPT;
    }
    if (length < words * sizeof(blocked[0])) {
        return -NET_EINVAL;
    }
    memcpy(blocked, value, words * sizeof(blocked[0]));
    raw_set_icmp_filter(socket_udp_key(s), blocked);
    return 0;
}

static int32_t socket_set_raw(kernel_socket_t *s, int32_t option,
                              const void *value, uint32_t length)
{
    if (option == IPV6_CHECKSUM_) {
        return socket_set_ipv6(s, option, value, length);
    }
    return option == ICMP_FILTER_
               ? socket_set_icmp_filter(s, SOCKET_FAMILY_INET, 1u, value, length)
               : -NET_ENOPROTOOPT;
}

static int32_t socket_set_packet(const kernel_socket_t *s, int32_t option,
                                 const void *value, uint32_t length)
{
    uint16_t kind = 0u;
    if (s->family != SOCKET_FAMILY_PACKET ||
        (option != PACKET_ADD_MEMBERSHIP_ && option != PACKET_DROP_MEMBERSHIP_)) {
        return -NET_ENOPROTOOPT;
    }
    if (length < 16u) {
        return -NET_EINVAL;
    }
    memcpy(&kind, (const uint8_t *)value + sizeof(int32_t), sizeof(kind));
    return kind == PACKET_MR_PROMISC_ ? -NET_EOPNOTSUPP : 0;
}

int32_t syscall_socket_attach_filter(int32_t fd, const bpf_insn_t *program, uint32_t count)
{
    const kernel_socket_t *s = socket_enter(fd);
    if (s == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    const int32_t rc = s->type == SOCKET_TYPE_RAW
                           ? raw_set_program(socket_udp_key(s), program, count)
                           : -NET_ENOPROTOOPT;
    socket_leave();
    return rc;
}

int32_t syscall_socket_attach_program(int32_t fd, ebpf_program_t *program)
{
    const kernel_socket_t *s = socket_enter(fd);
    if (s == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    const bool is_raw = s->type == SOCKET_TYPE_RAW;
    const int32_t key = is_raw ? socket_udp_key(s) : 0;
    socket_leave();
    return is_raw ? raw_set_extended_program(key, program) : -NET_ENOPROTOOPT;
}

int32_t syscall_socket_setsockopt(int32_t fd, int32_t level, int32_t option,
                                  const void *value, uint32_t length)
{
    const int joining = (level == LEVEL_IP && option == IP_ADD_MEMBERSHIP_) ||
                        (level == LEVEL_IPV6 && option == IPV6_JOIN_GROUP_);
    if (joining || (level == LEVEL_IP && option == IP_DROP_MEMBERSHIP_) ||
        (level == LEVEL_IPV6 && option == IPV6_LEAVE_GROUP_)) {
        uint32_t group = 0u;
        const int32_t read = socket_read_group(level, value, length, &group);
        return read != 0 ? read : socket_set_membership(fd, group, joining);
    }
    kernel_socket_t *s = socket_enter(fd);
    if (s == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t rc;
    switch (level) {
    case LEVEL_SOCKET: rc = socket_set_base(s, option, value, length); break;
    case LEVEL_IP:     rc = socket_set_ip(s, option, value, length); break;
    case LEVEL_IPV6:   rc = socket_set_ipv6(s, option, value, length); break;
    case LEVEL_TCP:    rc = socket_set_tcp(s, option, value, length); break;
    case LEVEL_RAW:    rc = socket_set_raw(s, option, value, length); break;
    case LEVEL_PACKET: rc = socket_set_packet(s, option, value, length); break;
    case LEVEL_ICMPV6:
        rc = option != ICMP_FILTER_ ? -NET_ENOPROTOOPT
             : socket_set_icmp_filter(s, SOCKET_FAMILY_INET6, RAW_ICMP_FILTER_WORDS, value,
                                      length);
        break;
    default:           rc = -NET_ENOPROTOOPT; break;
    }
    const tcp_options_t options = s->tcp;
    const int32_t connection_id = s->connection_id;
    socket_leave();
    if (rc == 0) {
        socket_apply_tcp(connection_id, &options);
    }
    return rc;
}

static uint32_t socket_peer(const kernel_socket_t *s)
{
    tcp_connection_info_t info;
    return tcp_get_connection_info(s->connection_id, &info) == 0 ? info.remote_ip : 0u;
}

static int32_t socket_take_error(kernel_socket_t *s)
{
    int32_t error = s->last_error;
    s->last_error = 0;
    if (error == 0 && s->type == SOCKET_TYPE_DGRAM && s->bound_port != 0u) {
        error = udp_user_take_error(socket_udp_key(s), s->bound_port);
    }
    if (error == 0 && s->connection_id >= 0) {
        error = tcp_take_error(s->connection_id);
        if (error != 0) {
            s->last_error = 0;
        }
    }
    return error;
}

static int32_t socket_get_base(kernel_socket_t *s, int32_t option,
                               void *value, uint32_t *length)
{
    int32_t pair[2] = { 0, 0 };
    uint32_t bytes = sizeof(pair[0]);
    if (option == SO_BINDTODEVICE_) {
        return socket_get_interface_name(s, value, length);
    }
    switch (option) {
    case SO_BINDTOIFINDEX_: pair[0] = s->tcp.interface; break;
    case SO_REUSEADDR_:  pair[0] = s->reuse_address; break;
    case SO_REUSEPORT_:  pair[0] = s->reuse_port; break;
    case SO_BROADCAST_:  pair[0] = s->broadcast; break;
    case SO_KEEPALIVE_:  pair[0] = s->tcp.keepalive; break;
    case SO_TYPE_:
        pair[0] = s->raw_kind == RAW_PING || s->raw_kind == RAW_FRAME_COOKED
                      ? SOCKET_TYPE_DGRAM : s->type;
        break;
    case SO_DOMAIN_:     pair[0] = s->family; break;
    case SO_PROTOCOL_:
        pair[0] = s->type == SOCKET_TYPE_STREAM  ? LEVEL_TCP
                  : s->type == SOCKET_TYPE_DGRAM ? LEVEL_UDP
                  : s->family == SOCKET_FAMILY_PACKET ? net_htons(s->raw_protocol)
                                                      : s->raw_protocol;
        break;
    case SO_ACCEPTCONN_: pair[0] = s->listening; break;
    case SO_ERROR_:      pair[0] = socket_take_error(s); break;
    case SO_SNDBUF_:
        pair[0] = (int32_t)(s->send_buffer != 0u ? s->send_buffer
                                                 : SOCKET_BUFFER_DEFAULT);
        break;
    case SO_RCVBUF_:
        pair[0] = (int32_t)(s->receive_buffer != 0u ? s->receive_buffer
                                                    : SOCKET_BUFFER_DEFAULT);
        break;
    case SO_RCVLOWAT_:   pair[0] = (int32_t)s->tcp.receive_low; break;
    case SO_SNDLOWAT_:   pair[0] = 1; break;
    case SO_PRIORITY_:   pair[0] = s->priority; break;
    case SO_MARK_:       pair[0] = (int32_t)s->mark; break;
    case SO_DEBUG_: case SO_DONTROUTE_:
        break;
    case SO_OOBINLINE_:  pair[0] = s->urgent_inline; break;
    case SO_LINGER_:
        pair[0] = s->linger_on;
        pair[1] = (int32_t)s->linger_s;
        bytes = sizeof(pair);
        break;
    case SO_RCVTIMEO_: case SO_SNDTIMEO_:
    case SO_RCVTIMEO_NEW_: case SO_SNDTIMEO_NEW_: {
        const uint32_t ms = option == SO_RCVTIMEO_ || option == SO_RCVTIMEO_NEW_
                                ? s->receive_timeout_ms : s->send_timeout_ms;
        const int64_t wide[2] = { ms / 1000u, (ms % 1000u) * 1000u };
        if (*length >= sizeof(wide)) {
            memcpy(value, wide, sizeof(wide));
            *length = sizeof(wide);
            return 0;
        }
        pair[0] = (int32_t)wide[0];
        pair[1] = (int32_t)wide[1];
        bytes = sizeof(pair);
        break;
    }
    default:
        return -NET_ENOPROTOOPT;
    }
    if (*length > bytes) {
        *length = bytes;
    }
    memcpy(value, pair, *length);
    return 0;
}

static uint8_t tcp_linux_state(tcp_state_t state)
{
    switch (state) {
    case TCP_STATE_ESTABLISHED:  return 1u;
    case TCP_STATE_SYN_SENT:     return 2u;
    case TCP_STATE_SYN_RECEIVED: return 3u;
    case TCP_STATE_FIN_WAIT_1:   return 4u;
    case TCP_STATE_FIN_WAIT_2:   return 5u;
    case TCP_STATE_TIME_WAIT:    return 6u;
    case TCP_STATE_CLOSE_WAIT:   return 8u;
    case TCP_STATE_LAST_ACK:     return 9u;
    case TCP_STATE_LISTEN:       return 10u;
    case TCP_STATE_CLOSING:      return 11u;
    default:                     return 7u;
    }
}

static void socket_fill_tcp_info(const kernel_socket_t *s, uint8_t *out)
{
    tcp_metrics_t m;
    memset(out, 0, TCP_INFO_BYTES);
    out[0] = 7u;
    if (s->connection_id < 0 || tcp_get_metrics(s->connection_id, &m) != 0) {
        return;
    }
    out[0] = tcp_linux_state(m.state);
    out[2] = (uint8_t)m.backoff;
    out[4] = (uint8_t)m.backoff;
    out[5] = (uint8_t)((m.sack_ok != 0u ? 2u : 0u) |
                       (m.receive_scale != 0u ? 4u : 0u));
    out[6] = (uint8_t)(m.send_scale | (m.receive_scale << 4));
    uint32_t words[24];
    memset(words, 0, sizeof(words));
    words[0] = m.rto_ms * 1000u;
    words[1] = 1u;
    words[2] = m.send_mss;
    words[3] = TCP_MAX_SEGMENT_DATA;
    words[4] = m.unacked_segments;
    words[11] = m.idle_ms;
    words[13] = IPV4_MTU;
    words[14] = m.receive_window;
    words[15] = m.rtt_ms * 1000u;
    words[16] = m.rttvar_ms * 1000u;
    words[17] = m.ssthresh_segments;
    words[18] = m.cwnd_segments;
    words[19] = TCP_MAX_SEGMENT_DATA;
    words[22] = m.receive_window;
    words[23] = m.retransmitted;
    memcpy(out + 8u, words, sizeof(words));
}

static int32_t socket_get_tcp(const kernel_socket_t *s, int32_t option,
                              void *value, uint32_t *length)
{
    if (s->type != SOCKET_TYPE_STREAM) {
        return -NET_ENOPROTOOPT;
    }
    if (option == TCP_INFO_) {
        uint8_t info[TCP_INFO_BYTES];
        socket_fill_tcp_info(s, info);
        if (*length > sizeof(info)) *length = sizeof(info);
        memcpy(value, info, *length);
        return 0;
    }
    if (option == TCP_CONGESTION_) {
        char name[TCP_CONGESTION_BYTES] = TCP_CONGESTION_NAME;
        if (*length > sizeof(name)) *length = sizeof(name);
        memcpy(value, name, *length);
        return 0;
    }
    int32_t number = 0;
    switch (option) {
    case TCP_NODELAY_:       number = s->tcp.nodelay; break;
    case TCP_CORK_:          number = s->tcp.cork; break;
    case TCP_QUICKACK_:      number = s->tcp.delays_acks == 0u; break;
    case TCP_KEEPIDLE_:      number = (int32_t)s->tcp.keep_idle_s; break;
    case TCP_KEEPINTVL_:     number = (int32_t)s->tcp.keep_interval_s; break;
    case TCP_KEEPCNT_:       number = (int32_t)s->tcp.keep_count; break;
    case TCP_SYNCNT_:        number = s->tcp.syn_retries; break;
    case TCP_USER_TIMEOUT_:  number = (int32_t)s->tcp.user_timeout_ms; break;
    case TCP_NOTSENT_LOWAT_: number = (int32_t)s->tcp.unsent_low; break;
    case TCP_MAXSEG_: {
        tcp_metrics_t m;
        number = s->tcp.mss != 0u ? s->tcp.mss : (int32_t)TCP_MAX_SEGMENT_DATA;
        if (s->connection_id >= 0 &&
            tcp_get_metrics(s->connection_id, &m) == 0) {
            number = (int32_t)m.send_mss;
        }
        break;
    }
    default:
        return -NET_ENOPROTOOPT;
    }
    if (*length > sizeof(number)) *length = sizeof(number);
    memcpy(value, &number, *length);
    return 0;
}

static int32_t socket_get_ip(const kernel_socket_t *s, int32_t option,
                             void *value, uint32_t *length)
{
    int32_t number = 0;
    switch (option) {
    case IP_TOS_:            number = s->ip.type_of_service; break;
    case IP_TTL_:
        number = s->ip.time_to_live != 0u ? s->ip.time_to_live : 64;
        break;
    case IP_MULTICAST_TTL_:  number = s->ip.multicast_ttl; break;
    case IP_MULTICAST_LOOP_: number = s->ip.multicast_quiet != 0u ? 0 : 1; break;
    case IP_MULTICAST_IF_:
        memcpy(&number, &s->ip.multicast_interface, sizeof(number));
        break;
    case IP_MTU_DISCOVER_:   number = s->ip.mtu_discover; break;
    case IP_PKTINFO_:        number = s->ip.want_packet_info; break;
    case IP_RECVTTL_:        number = s->ip.want_ttl; break;
    case IP_RECVTOS_:        number = s->ip.want_tos; break;
    case IP_RECVERR_:        number = s->ip.want_errors; break;
    case IP_MTU_:
        if (s->udp_connected == 0u && s->connection_id < 0) {
            return -NET_ENOTCONN;
        }
        number = (int32_t)ipv4_mtu_to(s->connection_id < 0 ? s->udp_peer_ip : socket_peer(s),
                                      s->tcp.interface);
        break;
    default:
        return -NET_ENOPROTOOPT;
    }
    if (*length > sizeof(number)) *length = sizeof(number);
    memcpy(value, &number, *length);
    return 0;
}

static int32_t socket_get_ipv6(const kernel_socket_t *s, int32_t option,
                               void *value, uint32_t *length)
{
    if (s->family != SOCKET_FAMILY_INET6) {
        return -NET_ENOPROTOOPT;
    }
    int32_t number = 0;
    switch (option) {
    case IPV6_UNICAST_HOPS_:  return socket_get_ip(s, IP_TTL_, value, length);
    case IPV6_MULTICAST_HOPS_:
        return socket_get_ip(s, IP_MULTICAST_TTL_, value, length);
    case IPV6_MULTICAST_LOOP_:
        return socket_get_ip(s, IP_MULTICAST_LOOP_, value, length);
    case IPV6_MTU_DISCOVER_:  return socket_get_ip(s, IP_MTU_DISCOVER_, value, length);
    case IPV6_RECVERR_:       return socket_get_ip(s, IP_RECVERR_, value, length);
    case IPV6_RECVPKTINFO_:   return socket_get_ip(s, IP_PKTINFO_, value, length);
    case IPV6_RECVHOPLIMIT_:  return socket_get_ip(s, IP_RECVTTL_, value, length);
    case IPV6_RECVTCLASS_:    return socket_get_ip(s, IP_RECVTOS_, value, length);
    case IPV6_TCLASS_:        return socket_get_ip(s, IP_TOS_, value, length);
    case IPV6_V6ONLY_:        number = s->only_v6; break;
    case IPV6_DONTFRAG_:      number = s->ip.mtu_discover >= 2u ? 1 : 0; break;
    case IPV6_MULTICAST_IF_:  number = (int32_t)s->ip.multicast_index; break;
    case IPV6_AUTOFLOWLABEL_: case IPV6_ADDR_PREFERENCES_:
        break;
    case IPV6_MTU_:
        if (s->udp_connected == 0u && s->connection_id < 0) {
            return -NET_ENOTCONN;
        }
        number = (int32_t)ipv6_path_mtu(s->udp_peer_ip, s->tcp.interface);
        break;
    default:
        return -NET_ENOPROTOOPT;
    }
    if (*length > sizeof(number)) *length = sizeof(number);
    memcpy(value, &number, *length);
    return 0;
}

int32_t syscall_socket_getsockopt(int32_t fd, int32_t level, int32_t option,
                                  void *value, uint32_t *length)
{
    kernel_socket_t *s = socket_enter(fd);
    if (s == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t rc;
    switch (level) {
    case LEVEL_SOCKET: rc = socket_get_base(s, option, value, length); break;
    case LEVEL_IP:     rc = socket_get_ip(s, option, value, length); break;
    case LEVEL_IPV6:   rc = socket_get_ipv6(s, option, value, length); break;
    case LEVEL_TCP:    rc = socket_get_tcp(s, option, value, length); break;
    default:           rc = -NET_ENOPROTOOPT; break;
    }
    socket_leave();
    return rc;
}
