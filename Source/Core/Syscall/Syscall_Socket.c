#include "Syscall_Socket.h"
#include "Socket_Internal.h"

#include "Core/Ebpf/EbpfCgroup.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Syscall/Poll_Wait.h"
#include "Core/Sync/Spinlock.h"
#include "Network/Ethernet/Ethernet.h"
#include "Network/IPv4.h"
#include "Network/Interface.h"
#include "Network/NetworkUtils.h"
#include "Network/Network.h"
#include "Network/NetworkErrors.h"
#include "Network/TCP/TCP.h"
#include "Network/UDP/UDP.h"
#include "Core/Timer/Timer.h"
#include "Debug/Serial/Serial.h"
#include "Kernel/Config.h"
#include "Kernel/Status.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define SOCKET_POLL_IN   0x0001u
#define SOCKET_POLL_OUT  0x0004u
#define SOCKET_POLL_ERR  0x0008u
#define SOCKET_POLL_HUP  0x0010u
#define SOCKET_POLL_RDHUP 0x2000u

static kernel_socket_t g_sockets[SOCKET_TABLE_SIZE];
static spinlock_t g_socket_lock;
static int g_socket_initialized;
static uint32_t g_socket_high_water;

static void socket_ensure_initialized(void)
{
    if (g_socket_initialized) return;
    spinlock_init(&g_socket_lock);
    memset(g_sockets, 0, sizeof(g_sockets));
    g_socket_initialized = 1;
}

static int32_t socket_index(int32_t fd)
{
    if (fd >= SOCKET_FD_BASE && fd < SOCKET_FD_BASE + SOCKET_LOW_MAX) {
        return fd - SOCKET_FD_BASE;
    }
    if (fd >= SOCKET_HIGH_FD_BASE &&
        fd < SOCKET_HIGH_FD_BASE + (SOCKET_TABLE_SIZE - SOCKET_LOW_MAX)) {
        return SOCKET_LOW_MAX + (fd - SOCKET_HIGH_FD_BASE);
    }
    return -1;
}

static int32_t socket_slot_fd(int32_t index)
{
    return index < SOCKET_LOW_MAX ? SOCKET_FD_BASE + index
                                  : SOCKET_HIGH_FD_BASE + (index - SOCKET_LOW_MAX);
}

static int socket_holder_test(const kernel_socket_t *s, int32_t pid)
{
    if (pid < 0 || pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) return 0;
    return (s->holders[pid >> 3] & (uint8_t)(1u << (pid & 7))) != 0u;
}

static void socket_holder_set(kernel_socket_t *s, int32_t pid)
{
    if (pid < 0 || pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) return;
    s->holders[pid >> 3] |= (uint8_t)(1u << (pid & 7));
}

static void socket_holder_clear(kernel_socket_t *s, int32_t pid)
{
    if (pid < 0 || pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) return;
    s->holders[pid >> 3] &= (uint8_t)~(1u << (pid & 7));
}

static int socket_alive(const kernel_socket_t *s)
{
    if (s->inflight != 0u) return 1;
    for (uint32_t i = 0; i < SOCKET_HOLDER_BYTES; ++i) {
        if (s->holders[i] != 0u) return 1;
    }
    return 0;
}

uint32_t socket_any_address(const kernel_socket_t *s)
{
    if (s->family != SOCKET_FAMILY_INET6) {
        return 0u;
    }
    return s->only_v6 != 0u ? NET_ANY_V6 : NET_ANY_DUAL;
}

int32_t socket_udp_key(const kernel_socket_t *s)
{
    return -2 - (int32_t)(s - g_sockets);
}

typedef struct {
    int32_t connection_id;
    int32_t udp_key;
    uint16_t udp_port;
    uint8_t abort;
} socket_remains_t;

static void socket_retire_locked(kernel_socket_t *s, socket_remains_t *out)
{
    out->connection_id = s->connection_id;
    out->udp_key = socket_udp_key(s);
    if (s->type == SOCKET_TYPE_RAW) raw_close(socket_udp_key(s));
    out->udp_port = (s->type == SOCKET_TYPE_DGRAM) ? s->bound_port : 0u;
    out->abort = s->linger_on != 0u && s->linger_s == 0u ? 1u : 0u;
    memset(s, 0, sizeof(*s));
}

static void socket_remains_release(const socket_remains_t *r)
{

    if (r->connection_id >= 0) {
        if (r->abort != 0u) {
            (void)tcp_abort(r->connection_id);
        } else {
            (void)tcp_close(r->connection_id);
        }
        network_stack_deliver_loopback();
    }
    if (r->udp_port != 0u) (void)udp_user_unbind(r->udp_key, r->udp_port);
}

static int32_t socket_find_free_slot_locked(void)
{
    int linux_abi = PROCESS_ABI_IS_LINUX(process_get_current_abi_mode());
    if (linux_abi) {
        for (int32_t index = SOCKET_LOW_MAX; index < SOCKET_TABLE_SIZE; ++index) {
            if (g_sockets[index].used == 0u) return index;
        }
    }
    for (int32_t index = 0; index < SOCKET_LOW_MAX; ++index) {
        if (g_sockets[index].used == 0u) return index;
    }
    return -1;
}

static void socket_report_usage_locked(char *line, uint32_t cap, int failed)
{
    uint32_t used = 0u;
    for (int32_t i = 0; i < SOCKET_TABLE_SIZE; ++i) {
        used += g_sockets[i].used;
    }
    line[0] = '\0';
    if (failed) {
        static uint64_t last_full_ms;
        uint64_t now_ms = timer_monotonic_ns() / 1000000ull;
        if (last_full_ms == 0u || now_ms - last_full_ms >= 10000u) {
            last_full_ms = now_ms;
            (void)snprintf(line, cap,
                           "[inet] no free socket for pid %d at %llu ms (%u/%u in use)\n",
                           process_get_current_pid(), (unsigned long long)now_ms,
                           used, (unsigned)SOCKET_TABLE_SIZE);
        }
    } else if (used > g_socket_high_water) {
        g_socket_high_water = used;
        if ((used % 64u) == 0u) {
            (void)snprintf(line, cap,
                           "[inet] %u/%u sockets in use at %llu ms (new high)\n",
                           used, (unsigned)SOCKET_TABLE_SIZE,
                           (unsigned long long)(timer_monotonic_ns() / 1000000ull));
        }
    }
}

int32_t syscall_socket_next_open_fd(int32_t pid, int32_t after)
{
    socket_ensure_initialized();

    int32_t found = -1;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_socket_lock);
    for (int32_t i = 0; i < SOCKET_TABLE_SIZE; ++i) {
        if (socket_slot_fd(i) <= after) continue;
        if (g_sockets[i].used && socket_holder_test(&g_sockets[i], pid)) {
            found = socket_slot_fd(i);
            break;
        }
    }
    spinlock_unlock(&g_socket_lock);
    irq_restore(irq_flags);
    return found;
}

static kernel_socket_t *socket_held_locked(int32_t fd)
{
    int32_t index = socket_index(fd);
    int32_t pid = process_get_current_pid();
    if (index < 0 || pid < 0 || g_sockets[index].used == 0u ||
        !socket_holder_test(&g_sockets[index], pid))
        return NULL;
    return &g_sockets[index];
}

kernel_socket_t *socket_enter(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
    }
    return socket;
}

void socket_leave(void)
{
    spinlock_unlock(&g_socket_lock);
}

static uint32_t current_private_loopback(void)
{
    const namespace_set_t *set = process_namespaces();
    return set != NULL && set->net != 0u ? NET_PRIVATE_LOOPBACK | set->net : 0u;
}

static bool socket_may_reach(const kernel_socket_t *socket, uint32_t *ip)
{
    if (socket->private_loopback == 0u) {
        return !net_address_is_private_loopback(*ip);
    }
    if (!net_address_is_any(*ip) && !ipv4_is_loopback(*ip)) {
        return false;
    }
    *ip = socket->private_loopback;
    return true;
}

static uint32_t socket_shown_address(uint32_t ip)
{
    return net_address_is_private_loopback(ip) ? NET_LOOPBACK_V4 : ip;
}

static void socket_defaults_locked(kernel_socket_t *socket, uint8_t family,
                                   uint8_t type, uint32_t private_loopback)
{
    memset(socket, 0, sizeof(*socket));
    socket->used = 1u;
    socket->type = type;
    socket->family = family;
    socket->private_loopback = private_loopback;
    socket->bound_ip = private_loopback != 0u ? private_loopback : socket_any_address(socket);
    socket->connection_id = -1;
    socket->ip.multicast_ttl = 1u;
    socket->ip.mtu_discover = 1u;
    tcp_options_init(&socket->tcp);
}

static int32_t socket_udp_bind_locked(kernel_socket_t *socket, uint32_t ip,
                                      uint16_t port)
{
    const udp_bind_options_t options = {
        .local_ip = ip,
        .reuse_address = socket->reuse_address,
        .reuse_port = socket->reuse_port,
        .interface = socket->tcp.interface,
    };
    const int32_t key = socket_udp_key(socket);
    if (udp_user_bind_with(key, port, &options) != 0) {
        return -1;
    }
    socket->bound_port = port;
    socket->bound_ip = ip;
    if (socket->receive_buffer != 0u) {
        (void)udp_user_set_buffer(key, port, socket->receive_buffer);
    }
    if (socket->udp_connected != 0u) {
        (void)udp_user_connect(key, port, socket->udp_peer_ip,
                               socket->udp_peer_port);
    }
    return 0;
}

static int32_t socket_udp_auto_bind_locked(kernel_socket_t *socket)
{
    if (socket->bound_port != 0u) {
        return 0;
    }
    uint32_t start = (uint32_t)(timer_ticks() % 16384u);
    for (uint32_t attempt = 0; attempt < 4096u; ++attempt) {
        uint16_t candidate = (uint16_t)(49152u + ((start + attempt) % 16384u));
        if (socket_udp_bind_locked(socket, socket->bound_ip, candidate) == 0) {
            return 0;
        }
    }
    return -1;
}

static uint16_t socket_pick_tcp_port_locked(void)
{
    uint32_t start = (uint32_t)(timer_ticks() % 16384u);
    for (uint32_t attempt = 0; attempt < 16384u; ++attempt) {
        uint16_t candidate = (uint16_t)(32768u + ((start + attempt) % 16384u));
        if (tcp_local_port_in_use(NET_ANY_DUAL, candidate)) continue;
        int taken = 0;
        for (int32_t i = 0; i < SOCKET_TABLE_SIZE; ++i) {
            if (g_sockets[i].used != 0u &&
                g_sockets[i].type == SOCKET_TYPE_STREAM &&
                g_sockets[i].bound_port == candidate) {
                taken = 1;
                break;
            }
        }
        if (!taken) return candidate;
    }
    return 0u;
}

int32_t syscall_socket_create(int32_t type)
{
    return syscall_socket_create_family(SOCKET_FAMILY_INET, type);
}

static int32_t socket_create(int32_t family, int32_t type, raw_kind_t kind,
                             uint16_t protocol)
{
    int32_t pid = process_get_current_pid();
    if (pid < 0) return (int32_t)OS_STATUS_ACCESS_DENIED;

    const uint32_t private_loopback = current_private_loopback();
    if (type == SOCKET_TYPE_RAW && private_loopback != 0u) {
        return -NET_EPERM;
    }
    const ebpf_socket_view_t view = {
        .family = family, .type = type,
        .protocol = type == SOCKET_TYPE_STREAM ? 6 : type == SOCKET_TYPE_DGRAM ? 17 : protocol,
    };
    if (!ebpf_cgroup_allows_socket(EBPF_ATTACH_SOCKET_CREATE, &view)) {
        return -NET_EPERM;
    }
    socket_ensure_initialized();
    char report[128];
    spinlock_lock(&g_socket_lock);
    int32_t index = socket_find_free_slot_locked();
    if (index >= 0) {
        kernel_socket_t *socket = &g_sockets[index];
        socket_defaults_locked(socket, (uint8_t)family, (uint8_t)type, private_loopback);
        socket->raw_kind = (uint8_t)kind;
        socket->raw_protocol = protocol;
        if (type == SOCKET_TYPE_RAW &&
            raw_open(socket_udp_key(socket), kind, family == SOCKET_FAMILY_INET6,
                     protocol) != 0) {
            memset(socket, 0, sizeof(*socket));
            index = -1;
        } else {
            socket_holder_set(socket, pid);
        }
    }
    socket_report_usage_locked(report, sizeof(report), index < 0);
    spinlock_unlock(&g_socket_lock);
    if (report[0] != '\0') serial_write_string(report);
    return index >= 0 ? socket_slot_fd(index) : (int32_t)OS_STATUS_LIMIT_REACHED;
}

int32_t syscall_socket_create_family(int32_t family, int32_t type)
{
    if (type != SOCKET_TYPE_STREAM && type != SOCKET_TYPE_DGRAM) {
        return (int32_t)OS_STATUS_NOT_SUPPORTED;
    }
    return socket_create(family, type, (raw_kind_t)0, 0u);
}

int32_t syscall_socket_create_raw(int32_t family, raw_kind_t kind, uint16_t protocol)
{
    if (kind != RAW_PING && !process_may_administer()) {
        return -NET_EPERM;
    }
    return socket_create(family, SOCKET_TYPE_RAW, kind, protocol);
}

static int socket_takes_frames(const kernel_socket_t *socket)
{
    return socket->raw_kind == RAW_FRAME || socket->raw_kind == RAW_FRAME_COOKED;
}

static int32_t socket_raw_ident_locked(kernel_socket_t *socket, uint16_t ident)
{
    if (socket->raw_kind != RAW_PING || socket->bound_port != 0u) {
        return 0;
    }
    const int32_t rc = raw_bind_ident(socket_udp_key(socket), &ident);
    if (rc == 0) {
        socket->bound_port = ident;
    }
    return rc;
}

static int32_t socket_raw_connect_locked(kernel_socket_t *socket, uint32_t ip,
                                         uint16_t port)
{
    if (socket_takes_frames(socket)) {
        return -NET_EOPNOTSUPP;
    }
    const int32_t rc = socket_raw_ident_locked(socket, 0u);
    if (rc != 0) {
        return rc;
    }
    socket->udp_peer_ip = ip;
    socket->udp_peer_port = port;
    socket->udp_connected = 1u;
    raw_set_peer(socket_udp_key(socket), ip);
    return 0;
}

static int32_t socket_raw_bind_locked(kernel_socket_t *socket, uint32_t ip,
                                      uint16_t port)
{
    const int32_t key = socket_udp_key(socket);
    if (socket_takes_frames(socket)) {
        if (ip != 0u && !ethernet_has(ip)) {
            return -NET_ENODEV;
        }
        if (port != 0u) {
            socket->raw_protocol = port;
        }
        return raw_bind_link(key, ip, port);
    }
    if (!net_address_is_any(ip) && !ipv4_is_own_address(ip) &&
        (socket->raw_kind == RAW_PING ||
         (!ipv4_is_multicast(ip) && !ipv4_is_broadcast(ip)))) {
        return -NET_EADDRNOTAVAIL;
    }
    if (socket->raw_kind == RAW_PING && socket->bound_port != 0u) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    const int32_t rc = socket_raw_ident_locked(socket, port);
    if (rc != 0) {
        return rc;
    }
    socket->bound_ip = ip;
    return raw_bind_address(key, ip);
}

static int32_t socket_connect_progress(int32_t fd, int32_t connection_id)
{
    tcp_connection_info_t info;
    const int known = tcp_get_connection_info(connection_id, &info) == 0;
    if (known && (info.state == TCP_STATE_SYN_SENT ||
                  info.state == TCP_STATE_SYN_RECEIVED)) {
        return -NET_EALREADY;
    }
    const int alive = known && info.state != TCP_STATE_CLOSED;
    const int32_t error = tcp_take_error(connection_id);
    kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL || socket->connection_id != connection_id) {
        if (socket != NULL) socket_leave();
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    const int first = socket->connecting != 0u;
    socket->connecting = 0u;
    if (!alive && first) {
        socket->connection_id = -1;
    }
    const int32_t reported = socket->last_error;
    socket->last_error = 0;
    socket_leave();
    if (alive) {
        return first ? 0 : -NET_EISCONN;
    }
    if (!first) {
        return -NET_EISCONN;
    }
    (void)tcp_close(connection_id);
    if (error != 0) return -error;
    return reported != 0 ? -reported : -NET_ECONNREFUSED;
}

static int32_t socket_protocol(const kernel_socket_t *socket)
{
    return socket->type == SOCKET_TYPE_STREAM ? 6 : socket->type == SOCKET_TYPE_DGRAM ? 17
                                                                                      : socket->raw_protocol;
}

static int32_t socket_ask_programs(int32_t fd, uint32_t attach_v4, uint32_t *ip, uint16_t *port)
{
    if (!ebpf_cgroups_watch(attach_v4) && !ebpf_cgroups_watch(attach_v4 + 1u)) {
        return 0;
    }
    const kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    ebpf_socket_view_t view = {
        .family = socket->family, .type = socket->type, .protocol = socket_protocol(socket),
        .ip = *ip, .port = *port, .cookie = (uint32_t)fd,
    };
    const bool settled = socket->connection_id >= 0;
    socket_leave();
    if (settled || (view.family != SOCKET_FAMILY_INET && view.family != SOCKET_FAMILY_INET6)) {
        return 0;
    }
    const uint32_t attach = view.family == SOCKET_FAMILY_INET6 ? attach_v4 + 1u : attach_v4;
    if (!ebpf_cgroup_changes_address(attach, &view)) {
        return -NET_EPERM;
    }
    *ip = view.ip;
    *port = view.port;
    return 0;
}

int32_t syscall_socket_connect(int32_t fd, uint32_t ip, uint16_t port)
{
    const int32_t asked = socket_ask_programs(fd, EBPF_ATTACH_CONNECT4, &ip, &port);
    if (asked != 0) {
        return asked;
    }
    kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (net_address_is_any(ip)) {
        ip = ip == 0u ? NET_LOOPBACK_V4 : NET_LOOPBACK_V6;
    }
    if (!socket_may_reach(socket, &ip) ||
        (!ipv4_is_broadcast(ip) && ipv4_source_on(ip, socket->tcp.interface) == 0u)) {
        socket_leave();
        return -NET_ENETUNREACH;
    }
    if (socket->type == SOCKET_TYPE_RAW) {
        const int32_t rc = socket_raw_connect_locked(socket, ip, port);
        socket_leave();
        return rc;
    }
    if (socket->type == SOCKET_TYPE_DGRAM) {
        if (ipv4_is_broadcast(ip) && socket->broadcast == 0u) {
            socket_leave();
            return -NET_EACCES;
        }
        socket->udp_peer_ip = ip;
        socket->udp_peer_port = port;
        socket->udp_connected = 1u;
        if (socket->bound_port != 0u) {
            (void)udp_user_connect(socket_udp_key(socket), socket->bound_port,
                                   ip, port);
        } else if (socket_udp_auto_bind_locked(socket) < 0) {
            socket->udp_connected = 0u;
            socket_leave();
            return -NET_EADDRNOTAVAIL;
        }
        socket_leave();
        return 0;
    }
    if (socket->listening != 0u) {
        socket_leave();
        return -NET_EISCONN;
    }
    if (socket->connection_id >= 0) {
        const int32_t connection_id = socket->connection_id;
        socket_leave();
        return socket_connect_progress(fd, connection_id);
    }
    if (port == 0u) {
        socket_leave();
        return -NET_EADDRNOTAVAIL;
    }
    const uint16_t local_port = socket->bound_port;
    const uint32_t local_ip = socket->bound_ip;
    const tcp_options_t options = socket->tcp;
    socket_leave();

    const int32_t connection_id = tcp_connect_with(local_ip, ip, port, local_port,
                                                   &options);
    if (connection_id < 0) {
        return connection_id == -NET_EACCES ? -NET_EPERM : -NET_EADDRNOTAVAIL;
    }

    tcp_connection_info_t tcp_info;
    const int known = tcp_get_connection_info(connection_id, &tcp_info) == 0;
    socket = known ? socket_enter(fd) : NULL;
    if (socket == NULL || socket->connection_id >= 0) {
        if (socket != NULL) socket_leave();
        (void)tcp_close(connection_id);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    socket->connection_id = connection_id;
    socket->bound_port = tcp_info.local_port;
    socket->connecting = 1u;
    socket_leave();

    network_stack_deliver_loopback();
    if (syscall_socket_is_nonblocking(fd)) {
        return -NET_EINPROGRESS;
    }
    const int32_t rc = socket_connect_progress(fd, connection_id);
    return rc == -NET_EALREADY ? -NET_EINPROGRESS : rc;
}

int32_t syscall_socket_disconnect(int32_t fd)
{
    kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (socket->type == SOCKET_TYPE_STREAM) {
        const int32_t connection_id = socket->connection_id;
        socket->connection_id = -1;
        socket->connecting = 0u;
        socket->listening = 0u;
        socket->shutdown_read = 0u;
        socket->shutdown_write = 0u;
        socket_leave();
        if (connection_id >= 0) {
            (void)tcp_abort(connection_id);
        }
        return 0;
    }
    socket->udp_peer_ip = 0u;
    socket->udp_peer_port = 0u;
    socket->udp_connected = 0u;
    if (socket->type == SOCKET_TYPE_RAW) {
        raw_set_peer(socket_udp_key(socket), 0u);
    } else if (socket->bound_port != 0u) {
        (void)udp_user_connect(socket_udp_key(socket), socket->bound_port,
                               0u, 0u);
    }
    socket_leave();
    return 0;
}

int32_t syscall_socket_bind(int32_t fd, uint16_t port)
{
    return syscall_socket_bind_addr(fd, 0u, port);
}

static int socket_tcp_bind_conflict_locked(const kernel_socket_t *socket,
                                           uint32_t ip, uint16_t port)
{
    for (int32_t index = 0; index < SOCKET_TABLE_SIZE; ++index) {
        const kernel_socket_t *other = &g_sockets[index];
        if (other == socket || other->used == 0u ||
            other->type != SOCKET_TYPE_STREAM || other->bound_port != port ||
            !net_address_overlaps(other->bound_ip, ip)) {
            continue;
        }
        if (socket->reuse_port != 0u && other->reuse_port != 0u) {
            continue;
        }
        if (socket->reuse_address != 0u && other->reuse_address != 0u &&
            other->listening == 0u) {
            continue;
        }
        return 1;
    }
    if (socket->reuse_address != 0u || socket->reuse_port != 0u) {
        return socket->reuse_port == 0u && tcp_port_has_listener(ip, port);
    }
    return tcp_local_port_in_use(ip, port);
}

static int32_t socket_finish_bind(int32_t fd)
{
    if (!ebpf_cgroups_watch(EBPF_ATTACH_POST_BIND4) && !ebpf_cgroups_watch(EBPF_ATTACH_POST_BIND6)) {
        return 0;
    }
    kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    const ebpf_socket_view_t view = {
        .family = socket->family, .type = socket->type, .protocol = socket_protocol(socket),
        .ip = socket->bound_ip, .port = socket->bound_port, .cookie = (uint32_t)fd,
    };
    socket_leave();
    if (ebpf_cgroup_allows_socket(view.family == SOCKET_FAMILY_INET6 ? EBPF_ATTACH_POST_BIND6
                                                                     : EBPF_ATTACH_POST_BIND4, &view)) {
        return 0;
    }
    socket = socket_enter(fd);
    if (socket != NULL) {
        if (socket->type == SOCKET_TYPE_DGRAM && socket->bound_port != 0u) {
            (void)udp_user_unbind(socket_udp_key(socket), socket->bound_port);
        }
        socket->bound_port = 0u;
        socket->bound_ip = socket_any_address(socket);
        socket_leave();
    }
    return -NET_EPERM;
}

int32_t syscall_socket_bind_addr(int32_t fd, uint32_t ip, uint16_t port)
{
    const int32_t asked = socket_ask_programs(fd, EBPF_ATTACH_BIND4, &ip, &port);
    if (asked != 0) {
        return asked;
    }
    kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (socket->type == SOCKET_TYPE_RAW) {
        const int32_t bound = socket_raw_bind_locked(socket, ip, port);
        socket_leave();
        return bound;
    }
    const int datagram = socket->type == SOCKET_TYPE_DGRAM;
    int32_t rc = 0;
    if (!socket_may_reach(socket, &ip)) {
        rc = -NET_EADDRNOTAVAIL;
    } else if (socket->connection_id >= 0 || socket->bound_port != 0u) {
        rc = (int32_t)OS_STATUS_INVALID_ARG;
    } else if (!net_address_is_any(ip) && !ipv4_is_own_address(ip) &&
               !(datagram && (ipv4_is_multicast(ip) || ipv4_is_broadcast(ip)))) {
        rc = -NET_EADDRNOTAVAIL;
    } else if (datagram) {
        socket->bound_ip = ip;
        rc = port != 0u ? socket_udp_bind_locked(socket, ip, port)
                        : socket_udp_auto_bind_locked(socket);
        if (rc != 0) {
            socket->bound_ip = socket_any_address(socket);
            rc = -NET_EADDRINUSE;
        }
    } else {
        if (port == 0u) {
            port = socket_pick_tcp_port_locked();
        } else if (socket_tcp_bind_conflict_locked(socket, ip, port)) {
            port = 0u;
        }
        if (port == 0u) {
            rc = -NET_EADDRINUSE;
        } else {
            socket->bound_ip = ip;
            socket->bound_port = port;
        }
    }
    socket_leave();
    return rc == 0 ? socket_finish_bind(fd) : rc;
}

int32_t syscall_socket_listen(int32_t fd)
{
    return syscall_socket_listen_with_backlog(fd, 16);
}

int32_t syscall_socket_listen_with_backlog(int32_t fd, int32_t backlog)
{
    if (backlog <= 0) backlog = 1;
    if (backlog > (int32_t)TCP_MAX_CONNECTIONS) {
        backlog = (int32_t)TCP_MAX_CONNECTIONS;
    }
    kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (socket->type != SOCKET_TYPE_STREAM) {
        socket_leave();
        return -NET_EOPNOTSUPP;
    }
    if (socket->listening != 0u) {
        const int32_t listener = socket->connection_id;
        socket->backlog = (uint16_t)backlog;
        socket_leave();
        return tcp_set_listen_backlog(listener, (uint16_t)backlog) == 0
                   ? 0 : (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (socket->connection_id >= 0) {
        socket_leave();
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (socket->bound_port == 0u) {
        socket->bound_port = socket_pick_tcp_port_locked();
        if (socket->bound_port == 0u) {
            socket_leave();
            return -NET_EADDRINUSE;
        }
    }
    const uint16_t port = socket->bound_port;
    const uint32_t ip = socket->bound_ip;
    const int shared = socket->reuse_port != 0u;
    const tcp_options_t options = socket->tcp;
    socket_leave();

    const int32_t connection_id = tcp_listen_with(ip, port, (uint16_t)backlog,
                                                  shared, &options);
    if (connection_id < 0) return -NET_EADDRINUSE;

    socket = socket_enter(fd);
    if (socket == NULL || socket->connection_id >= 0) {
        if (socket != NULL) socket_leave();
        (void)tcp_close(connection_id);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    socket->connection_id = connection_id;
    socket->backlog = (uint16_t)backlog;
    socket->listening = 1u;
    socket_leave();
    return 0;
}

int32_t syscall_socket_accept(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *listener = socket_held_locked(fd);
    if (listener == NULL || listener->listening == 0u) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t listener_id = listener->connection_id;
    const kernel_socket_t inherited = *listener;

    int32_t caller_pid = process_get_current_pid();
    spinlock_unlock(&g_socket_lock);

    int32_t connection_id = tcp_accept(listener_id);
    if (connection_id < 0) return -11;

    spinlock_lock(&g_socket_lock);
    int32_t index = socket_find_free_slot_locked();
    if (index >= 0) {
        kernel_socket_t *accepted = &g_sockets[index];
        socket_defaults_locked(accepted, inherited.family, SOCKET_TYPE_STREAM,
                               inherited.private_loopback);
        accepted->only_v6 = inherited.only_v6;
        socket_holder_set(accepted, caller_pid);
        accepted->connection_id = connection_id;
        accepted->bound_ip = inherited.bound_ip;
        accepted->reuse_address = inherited.reuse_address;
        accepted->reuse_port = inherited.reuse_port;
        accepted->linger_on = inherited.linger_on;
        accepted->linger_s = inherited.linger_s;
        accepted->receive_timeout_ms = inherited.receive_timeout_ms;
        accepted->send_timeout_ms = inherited.send_timeout_ms;
        accepted->receive_buffer = inherited.receive_buffer;
        accepted->send_buffer = inherited.send_buffer;
        accepted->ip = inherited.ip;
        accepted->tcp = inherited.tcp;
        tcp_connection_info_t info;
        if (tcp_get_connection_info(connection_id, &info) == 0) {
            g_sockets[index].bound_port = info.local_port;
        }
        spinlock_unlock(&g_socket_lock);
        return socket_slot_fd(index);
    }
    spinlock_unlock(&g_socket_lock);
    (void)tcp_close(connection_id);
    return (int32_t)OS_STATUS_LIMIT_REACHED;
}

static int32_t socket_connection_id(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    int32_t connection_id = socket != NULL ? socket->connection_id : -1;
    spinlock_unlock(&g_socket_lock);
    return connection_id;
}

int32_t syscall_socket_send(int32_t fd, const void *data, uint16_t length)
{
    const int64_t sent = syscall_socket_send_message(fd, data, length, NULL, 0u);
    return sent == -NET_EAGAIN ? 0 : (int32_t)sent;
}

int32_t syscall_socket_recv(int32_t fd, void *data, uint16_t length)
{
    const int64_t got = syscall_socket_receive_message(fd, data, length,
                                                       NULL, 0u);
    return got == -NET_EAGAIN ? 0 : (int32_t)got;
}

static int32_t socket_tcp_failure(int32_t connection_id, int32_t otherwise)
{
    const int32_t error = tcp_take_error(connection_id);
    if (error > 0) {
        return -error;
    }
    tcp_connection_info_t info;
    if (tcp_get_connection_info(connection_id, &info) == 0 &&
        (info.state == TCP_STATE_SYN_SENT ||
         info.state == TCP_STATE_SYN_RECEIVED)) {
        return -NET_EAGAIN;
    }
    return otherwise;
}

static ipv4_send_options_t socket_send_options(const kernel_socket_t *socket,
                                               uint32_t ip,
                                               const socket_message_t *message)
{
    const int multicast = ipv4_is_multicast(ip);
    ipv4_send_options_t options = {
        .ttl = multicast ? socket->ip.multicast_ttl : socket->ip.time_to_live,
        .tos = socket->ip.type_of_service,
        .dont_fragment = socket->ip.mtu_discover >= 2u ? 1u : 0u,
        .multicast_silent = socket->ip.multicast_quiet,
        .host_only = (uint8_t)(multicast && socket->ip.multicast_ttl == 0u),
        .interface = socket->tcp.interface,
    };
    if (multicast && options.interface == 0u) {
        options.interface = net_address_is_v6(ip)
            ? (uint8_t)(net_address_interface(ip) != INTERFACE_NONE ? 0u
                                                                    : socket->ip.multicast_index)
            : (uint8_t)interface_with_address(net_ntohl(socket->ip.multicast_interface));
    }
    if (message != NULL) {
        if (message->has_ttl != 0u) options.ttl = message->ttl;
        if (message->has_tos != 0u) options.tos = message->tos;
    }
    return options;
}

static int64_t socket_send_raw(kernel_socket_t *socket, const void *data,
                               uint32_t length, const socket_message_t *message)
{
    const int frames = socket_takes_frames(socket);
    uint32_t ip = message != NULL ? message->remote_ip : 0u;
    if (ip == 0u && socket->udp_connected != 0u) {
        ip = socket->udp_peer_ip;
    }
    int32_t rc = 0;
    if (ip == 0u && !frames) {
        rc = -NET_EDESTADDRREQ;
    } else if (!frames && ipv4_is_broadcast(ip) && socket->broadcast == 0u) {
        rc = -NET_EACCES;
    } else {
        rc = socket_raw_ident_locked(socket, 0u);
    }
    if (net_address_is_any(ip) && ip != 0u) {
        ip = NET_LOOPBACK_V6;
    }
    const int32_t key = socket_udp_key(socket);
    const ipv4_send_options_t options = socket_send_options(socket, ip, message);
    socket_leave();
    if (rc == 0) {
        rc = raw_send(key, ip, message != NULL ? message->local_ip : 0u,
                      message != NULL ? &message->link : NULL, &options, data, length);
        network_stack_deliver_loopback();
    }
    return rc == 0 ? (int64_t)length : (int64_t)rc;
}

static int64_t socket_receive_raw(int32_t key, int closed, void *data, uint32_t length,
                                  int peek, socket_message_t *message)
{
    raw_message_t info;
    const int32_t got = raw_take(key, data, length, peek != 0, &info);
    if (got == -NET_EAGAIN && closed) {
        return 0;
    }
    if (got >= 0 && message != NULL) {
        message->remote_ip = info.source;
        message->local_ip = info.target;
        message->full_length = info.length;
        message->ttl = info.ttl;
        message->tos = info.tos;
        message->link = info.link;
    }
    return got;
}

static int64_t socket_send_datagram(kernel_socket_t *socket, const void *data,
                                    uint32_t length,
                                    const socket_message_t *message)
{
    uint32_t ip = message != NULL ? message->remote_ip : 0u;
    uint16_t port = message != NULL ? message->remote_port : 0u;
    if (port == 0u) {
        if (socket->udp_connected == 0u) {
            socket_leave();
            return -NET_EDESTADDRREQ;
        }
        ip = socket->udp_peer_ip;
        port = socket->udp_peer_port;
    }
    if (net_address_is_any(ip)) {
        ip = ip == 0u ? NET_LOOPBACK_V4 : NET_LOOPBACK_V6;
    }
    if (!socket_may_reach(socket, &ip)) {
        socket_leave();
        return -NET_ENETUNREACH;
    }
    if (ipv4_is_broadcast(ip) && socket->broadcast == 0u) {
        socket_leave();
        return -NET_EACCES;
    }
    if (socket_udp_auto_bind_locked(socket) < 0) {
        socket_leave();
        return -NET_EAGAIN;
    }
    const uint16_t local_port = socket->bound_port;
    const int32_t key = socket_udp_key(socket);
    uint64_t source = IPV4_SRC_LOCAL;
    if (!net_address_is_v6(ip) && !net_address_is_any(socket->bound_ip) &&
        interface_owns(socket->bound_ip)) {
        source = socket->bound_ip;
    }
    if (net_address_is_v6(ip)) {
        if (net_address_is_v6(socket->bound_ip) && !net_address_is_any(socket->bound_ip) &&
            !ipv4_is_multicast(socket->bound_ip)) {
            source = socket->bound_ip;
        }
        if (message != NULL && net_address_is_v6(message->local_ip) &&
            !net_address_is_any(message->local_ip)) {
            source = message->local_ip;
        }
    }
    const ipv4_send_options_t options = socket_send_options(socket, ip, message);
    socket_leave();
    const int32_t pending = udp_user_take_error(key, local_port);
    if (pending != 0) {
        return -pending;
    }
    const int32_t rc = udp_send_packet(source, ip, local_port, port,
                                       &options, data, length);
    network_stack_deliver_loopback();
    return rc == 0 ? (int64_t)length : (int64_t)rc;
}

int64_t syscall_socket_send_message(int32_t fd, const void *data,
                                    uint32_t length,
                                    const socket_message_t *message,
                                    uint32_t flags)
{
    socket_message_t changed;
    if (message != NULL && message->remote_port != 0u) {
        changed = *message;
        const int32_t asked = socket_ask_programs(fd, EBPF_ATTACH_SEND4, &changed.remote_ip,
                                                  &changed.remote_port);
        if (asked != 0) {
            return asked;
        }
        message = &changed;
    }
    kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (socket->type == SOCKET_TYPE_DGRAM) {
        return socket_send_datagram(socket, data, length, message);
    }
    if (socket->type == SOCKET_TYPE_RAW) {
        return socket_send_raw(socket, data, length, message);
    }
    const int32_t connection_id = socket->connection_id;
    const int closed = socket->shutdown_write != 0u;
    const int listening = socket->listening != 0u;
    socket_leave();
    if (closed || connection_id < 0 || listening) {
        return -NET_EPIPE;
    }
    const int32_t sent = tcp_send_bytes(connection_id, data, length,
                                        (flags & SOCKET_MSG_MORE) != 0u
                                            ? TCP_SEND_MORE : 0u);
    network_stack_deliver_loopback();
    if (sent < 0) {
        return socket_tcp_failure(connection_id, -NET_EPIPE);
    }
    return sent == 0 && length != 0u ? -NET_EAGAIN : (int64_t)sent;
}

int64_t syscall_socket_receive_message(int32_t fd, void *data,
                                       uint32_t length,
                                       socket_message_t *message,
                                       uint32_t flags)
{
    const int peek = (flags & SOCKET_MSG_PEEK) != 0u;
    kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    const int closed = socket->shutdown_read != 0u;
    if (socket->type == SOCKET_TYPE_RAW) {
        const int32_t key = socket_udp_key(socket);
        socket_leave();
        return socket_receive_raw(key, closed, data, length, peek, message);
    }
    if (socket->type == SOCKET_TYPE_DGRAM) {
        const int32_t key = socket_udp_key(socket);
        const uint16_t port = socket->bound_port;
        socket_leave();
        if (port == 0u) {
            return closed ? 0 : -NET_EAGAIN;
        }
        udp_datagram_t info;
        const int32_t got = udp_user_take(key, port, data, length, peek, &info);
        if (got == -NET_EAGAIN && closed) {
            return 0;
        }
        if (got >= 0 && message != NULL) {
            message->remote_ip = socket_shown_address(info.src_ip);
            message->remote_port = info.src_port;
            message->local_ip = socket_shown_address(info.dst_ip);
            message->full_length = info.length;
            message->ttl = info.ttl;
            message->tos = info.tos;
        }
        return got;
    }
    const int32_t connection_id = socket->connection_id;
    const int listening = socket->listening != 0u;
    socket_leave();
    if (connection_id < 0 || listening) {
        return -NET_ENOTCONN;
    }
    int eof = 0;
    const int32_t got = tcp_recv_status(connection_id, data, length, peek, &eof);
    network_stack_deliver_loopback();
    if (got < 0) {
        return socket_tcp_failure(connection_id, 0);
    }
    if (got == 0 && length != 0u && !eof && !closed) {
        return -NET_EAGAIN;
    }
    if (message != NULL) {
        message->full_length = (uint32_t)got;
    }
    return got;
}

int32_t syscall_socket_close(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }

    socket_holder_clear(socket, process_get_current_pid());
    socket_remains_t remains = { -1, 0, 0u, 0u };
    int dead = !socket_alive(socket);
    if (dead) socket_retire_locked(socket, &remains);
    spinlock_unlock(&g_socket_lock);
    if (dead) socket_remains_release(&remains);
    return 0;
}

static int socket_only_holder(const kernel_socket_t *socket, int32_t pid)
{
    if (socket->inflight != 0u) return 0;
    for (uint32_t i = 0; i < SOCKET_HOLDER_BYTES; ++i) {
        uint8_t others = socket->holders[i];
        if (pid >= 0 && (uint32_t)(pid >> 3) == i) {
            others &= (uint8_t)~(1u << (pid & 7));
        }
        if (others != 0u) return 0;
    }
    return 1;
}

int32_t syscall_socket_linger(int32_t fd, uint32_t *timeout_ms_out)
{
    kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) return 0;
    const int32_t connection_id = socket->connection_id;
    const uint32_t seconds = socket->linger_s;
    const int waits = socket->type == SOCKET_TYPE_STREAM &&
                      connection_id >= 0 && socket->listening == 0u &&
                      socket->linger_on != 0u && seconds != 0u &&
                      socket_only_holder(socket, process_get_current_pid());
    socket_leave();
    if (!waits) return 0;
    (void)tcp_shutdown_write(connection_id);
    network_stack_deliver_loopback();
    if (tcp_all_acknowledged(connection_id)) return 0;
    *timeout_ms_out = seconds < 1000000u ? seconds * 1000u : 1000000000u;
    return 1;
}

int64_t syscall_socket_unsent(int32_t fd)
{
    kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) return (int64_t)OS_STATUS_INVALID_ARG;
    const int32_t connection_id = socket->connection_id;
    socket_leave();
    tcp_metrics_t metrics;
    if (connection_id < 0 || tcp_get_metrics(connection_id, &metrics) != 0) {
        return 0;
    }
    return (int64_t)metrics.unacked_bytes;
}

uint32_t syscall_socket_timeout_ms(int32_t fd, int sending)
{
    const kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) return 0u;
    const uint32_t timeout = sending ? socket->send_timeout_ms
                                     : socket->receive_timeout_ms;
    socket_leave();
    return timeout;
}

void syscall_socket_ancillary(int32_t fd, socket_ancillary_t *out)
{
    memset(out, 0, sizeof(*out));
    const kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) return;
    out->packet_info = socket->ip.want_packet_info;
    out->ttl = socket->ip.want_ttl;
    out->tos = socket->ip.want_tos;
    socket_leave();
}

bool syscall_socket_share(int32_t fd, int32_t from, int32_t to)
{
    const int32_t index = socket_index(fd);
    if (index < 0) return false;
    socket_ensure_initialized();
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = &g_sockets[index];
    const bool shared = socket->used != 0u && socket_holder_test(socket, from);
    if (shared) socket_holder_set(socket, to);
    spinlock_unlock(&g_socket_lock);
    irq_restore(irq_flags);
    return shared;
}

void syscall_socket_fork_inherit(int32_t parent_pid, int32_t child_pid)
{
    if (parent_pid < 0 || child_pid < 0 ||
        child_pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        return;
    }
    socket_ensure_initialized();
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_socket_lock);
    for (int32_t i = 0; i < SOCKET_TABLE_SIZE; ++i) {
        if (g_sockets[i].used != 0u &&
            socket_holder_test(&g_sockets[i], parent_pid)) {
            socket_holder_set(&g_sockets[i], child_pid);
        }
    }
    spinlock_unlock(&g_socket_lock);
    irq_restore(irq_flags);
}

int32_t syscall_socket_pass_capture(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    int32_t rc = (int32_t)OS_STATUS_INVALID_ARG;
    if (socket != NULL && socket->inflight < 0xFFFFu) {
        ++socket->inflight;
        rc = 0;
    }
    spinlock_unlock(&g_socket_lock);
    return rc;
}

int32_t syscall_socket_pass_adopt(int32_t fd)
{
    int32_t index = socket_index(fd);
    int32_t pid = process_get_current_pid();
    if (index < 0 || pid < 0) return (int32_t)OS_STATUS_INVALID_ARG;
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = &g_sockets[index];
    int32_t rc = (int32_t)OS_STATUS_INVALID_ARG;
    if (socket->used != 0u && socket->inflight != 0u) {
        --socket->inflight;
        socket_holder_set(socket, pid);
        rc = fd;
    }
    spinlock_unlock(&g_socket_lock);
    return rc;
}

void syscall_socket_pass_release(int32_t fd)
{
    int32_t index = socket_index(fd);
    if (index < 0) return;
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = &g_sockets[index];
    socket_remains_t remains = { -1, 0, 0u, 0u };
    int dead = 0;
    if (socket->used != 0u && socket->inflight != 0u) {
        --socket->inflight;
        dead = !socket_alive(socket);
        if (dead) socket_retire_locked(socket, &remains);
    }
    spinlock_unlock(&g_socket_lock);
    if (dead) socket_remains_release(&remains);
}

int32_t syscall_socket_get_type(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    int32_t type = socket != NULL ? (int32_t)socket->type : -1;
    spinlock_unlock(&g_socket_lock);
    return type;
}

uint32_t syscall_socket_scope(int32_t fd, bool multicast)
{
    const kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) {
        return INTERFACE_NONE;
    }
    const uint32_t scope = socket->tcp.interface != 0u ? socket->tcp.interface
                           : multicast ? socket->ip.multicast_index : INTERFACE_NONE;
    socket_leave();
    return scope;
}

int32_t syscall_socket_get_family(int32_t fd, int *only_v6_out)
{
    kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) {
        return -1;
    }
    const int32_t family = socket->family;
    if (only_v6_out != NULL) {
        *only_v6_out = socket->only_v6;
    }
    socket_leave();
    return family;
}

int32_t syscall_socket_get_info(int32_t fd, syscall_socket_info_t *info_out)
{
    if (info_out == NULL) return (int32_t)OS_STATUS_INVALID_ARG;
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t connection_id = socket->connection_id;
    memset(info_out, 0, sizeof(*info_out));
    const uint32_t bound_ip = socket_takes_frames(socket)
                                  ? raw_bound_interface(socket_udp_key(socket)) : socket->bound_ip;
    info_out->local_ip = bound_ip;
    info_out->local_port = socket->bound_port;
    info_out->error = socket->last_error;
    const int udp_connected = socket->type != SOCKET_TYPE_STREAM &&
                              socket->udp_connected != 0u;
    if (udp_connected) {
        info_out->remote_ip = socket->udp_peer_ip;
        info_out->remote_port = socket->udp_peer_port;
    }
    spinlock_unlock(&g_socket_lock);

    if (udp_connected && net_address_is_any(bound_ip)) {
        info_out->local_ip = ipv4_source_on(info_out->remote_ip, socket->tcp.interface);
    }

    if (connection_id >= 0) {
        tcp_connection_info_t tcp_info;
        if (tcp_get_connection_info(connection_id, &tcp_info) == 0) {

            info_out->local_ip = tcp_info.local_ip != 0u ? tcp_info.local_ip
                                                         : bound_ip;
            info_out->remote_ip = tcp_info.remote_ip;
            info_out->local_port = tcp_info.local_port;
            info_out->remote_port = tcp_info.remote_port;
            info_out->state = (uint32_t)tcp_info.state;
        }
    }
    info_out->local_ip = socket_shown_address(info_out->local_ip);
    info_out->remote_ip = socket_shown_address(info_out->remote_ip);
    return 0;
}

int32_t syscall_socket_set_option(int32_t fd, int32_t level,
                                  int32_t option, int32_t value)
{
    return syscall_socket_setsockopt(fd, level, option, &value, sizeof(value));
}

int32_t syscall_socket_get_option(int32_t fd, int32_t level,
                                  int32_t option, int32_t *value_out)
{
    if (value_out == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    uint32_t length = sizeof(*value_out);
    *value_out = 0;
    return syscall_socket_getsockopt(fd, level, option, value_out, &length);
}

int32_t syscall_socket_shutdown(int32_t fd, int32_t how)
{
    if (how < 0 || how > 2) return (int32_t)OS_STATUS_INVALID_ARG;
    kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    const int connected = socket->type != SOCKET_TYPE_STREAM
                              ? socket->udp_connected != 0u
                              : socket->connection_id >= 0;
    if (!connected) {
        socket_leave();
        return -NET_ENOTCONN;
    }
    const int32_t connection_id = socket->connection_id;
    const int close_write = how != 0 && socket->shutdown_write == 0u &&
                            socket->type == SOCKET_TYPE_STREAM &&
                            socket->listening == 0u;
    if (how != 1) socket->shutdown_read = 1u;
    if (how != 0) socket->shutdown_write = 1u;
    socket_leave();
    if (close_write) {
        const int32_t rc = tcp_shutdown_write(connection_id);
        network_stack_deliver_loopback();
        if (rc < 0) return -NET_ENOTCONN;
    }
    poll_wait_notify();
    return 0;
}

int64_t syscall_socket_available(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (socket->type == SOCKET_TYPE_RAW) {
        const int32_t length = raw_next_length(socket_udp_key(socket));
        spinlock_unlock(&g_socket_lock);
        return length > 0 ? (int64_t)length : 0;
    }
    if (socket->type == SOCKET_TYPE_DGRAM) {
        int32_t udp_key = socket_udp_key(socket);
        uint16_t port = socket->bound_port;
        spinlock_unlock(&g_socket_lock);
        if (port == 0u) return 0;
        const int32_t length = udp_user_next_length(udp_key, port);
        return length > 0 ? (int64_t)length : 0;
    }
    spinlock_unlock(&g_socket_lock);
    int32_t connection_id = socket_connection_id(fd);
    if (connection_id < 0) return (int64_t)OS_STATUS_INVALID_ARG;
    tcp_connection_info_t info;
    if (tcp_get_connection_info(connection_id, &info) < 0) {
        return (int64_t)OS_STATUS_IO_ERROR;
    }
    return (int64_t)info.receive_available;
}

uint32_t syscall_socket_event_seq(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return 0u;
    }
    if (socket->type == SOCKET_TYPE_RAW) {
        const uint32_t arrivals = raw_arrivals(socket_udp_key(socket));
        spinlock_unlock(&g_socket_lock);
        return arrivals;
    }
    if (socket->type == SOCKET_TYPE_DGRAM) {
        int32_t udp_key = socket_udp_key(socket);
        uint16_t port = socket->bound_port;
        spinlock_unlock(&g_socket_lock);
        return port != 0u ? udp_user_rx_seq(udp_key, port) : 0u;
    }
    int32_t connection_id = socket->connection_id;
    spinlock_unlock(&g_socket_lock);
    return connection_id >= 0 ? tcp_event_seq(connection_id) : 0u;
}

uint32_t syscall_socket_poll(int32_t fd, uint32_t events)
{
    const kernel_socket_t *socket = socket_enter(fd);
    if (socket == NULL) {
        return SOCKET_POLL_ERR;
    }
    const int read_closed = socket->shutdown_read != 0u;
    const int write_closed = socket->shutdown_write != 0u;
    if (socket->type == SOCKET_TYPE_RAW) {
        const int waiting = raw_next_length(socket_udp_key(socket)) >= 0;
        socket_leave();
        uint32_t ready = SOCKET_POLL_OUT | (waiting ? SOCKET_POLL_IN : 0u);
        if (read_closed) {
            ready |= SOCKET_POLL_IN | SOCKET_POLL_RDHUP;
        }
        ready &= events;
        return read_closed && write_closed ? ready | SOCKET_POLL_HUP : ready;
    }
    if (socket->type == SOCKET_TYPE_DGRAM) {
        const int32_t key = socket_udp_key(socket);
        const uint16_t port = socket->bound_port;
        socket_leave();
        uint32_t ready = SOCKET_POLL_OUT;
        if (read_closed) {
            ready |= SOCKET_POLL_IN | SOCKET_POLL_RDHUP;
        } else if (port != 0u && udp_user_available(key, port) > 0) {
            ready |= SOCKET_POLL_IN;
        }
        ready &= events;
        if (port != 0u && udp_user_has_error(key, port)) {
            ready |= SOCKET_POLL_ERR | (events & SOCKET_POLL_IN);
        }
        return read_closed && write_closed ? ready | SOCKET_POLL_HUP : ready;
    }
    const int32_t connection_id = socket->connection_id;
    socket_leave();
    if (connection_id < 0) {
        return SOCKET_POLL_HUP | (events & SOCKET_POLL_OUT);
    }
    uint32_t ready = tcp_poll(connection_id, events);
    if (read_closed) {
        ready |= events & (SOCKET_POLL_IN | SOCKET_POLL_RDHUP);
    }
    if (write_closed) {
        ready |= events & SOCKET_POLL_OUT;
    }
    return ready;
}

int32_t syscall_socket_fd_in_range(int32_t fd)
{
    return socket_index(fd) >= 0 ? 1 : 0;
}

int32_t syscall_socket_set_nonblocking(int32_t fd, int32_t enabled)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    socket->nonblocking = enabled ? 1u : 0u;
    spinlock_unlock(&g_socket_lock);
    return 0;
}

int32_t syscall_socket_get_status_flags(int32_t fd)
{
    socket_ensure_initialized();
    spinlock_lock(&g_socket_lock);
    kernel_socket_t *socket = socket_held_locked(fd);
    if (socket == NULL) {
        spinlock_unlock(&g_socket_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t flags = socket->nonblocking ? 0x0800 : 0;
    spinlock_unlock(&g_socket_lock);
    return flags;
}

int32_t syscall_socket_is_nonblocking(int32_t fd)
{
    int32_t flags = syscall_socket_get_status_flags(fd);
    if (flags >= 0 && process_current_never_blocks()) {
        return 1;
    }
    return flags < 0 ? 0 : ((flags & 0x0800) != 0 ? 1 : 0);
}

void syscall_socket_close_all_for_pid(int32_t pid)
{
    if (pid < 0) return;
    socket_ensure_initialized();

    int32_t next = 0;
    for (;;) {
        socket_remains_t remains = { -1, 0, 0u, 0u };
        int dead = 0;
        spinlock_lock(&g_socket_lock);
        for (; next < SOCKET_TABLE_SIZE; ++next) {
            kernel_socket_t *socket = &g_sockets[next];
            if (socket->used == 0u || !socket_holder_test(socket, pid)) {
                continue;
            }
            socket_holder_clear(socket, pid);
            if (!socket_alive(socket)) {
                socket_retire_locked(socket, &remains);
                dead = 1;
                ++next;
                break;
            }
        }
        spinlock_unlock(&g_socket_lock);
        if (!dead) break;
        socket_remains_release(&remains);
    }

    udp_user_release_all(pid);
}
