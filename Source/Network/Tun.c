#include "Network/Tun.h"

#include "Core/Process/Capability.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Syscall/Poll_Wait.h"
#include "Core/Usercopy/Usercopy.h"
#include "Network/Ethernet/Ethernet.h"
#include "Network/IPv4.h"
#include "Network/IPv6/IPv6.h"
#include "Network/Interface.h"
#include "Network/Network.h"
#include "Network/NetworkErrors.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#define EVENT_IN  0x001u
#define EVENT_OUT 0x004u
#define EVENT_ERR 0x008u

#define ERROR_PERMISSION  (-1)
#define ERROR_INTERRUPTED (-4)
#define ERROR_IO          (-5)
#define ERROR_AGAIN       (-11)
#define ERROR_NO_BUFFERS  (-105)
#define ERROR_FAULT       (-14)
#define ERROR_INVALID     (-22)
#define ERROR_NOT_TTY     (-25)
#define ERROR_BAD_STATE   (-77)

#define TUN_SET_NOCSUM   0x400454C8u
#define TUN_SET_IFF      0x400454CAu
#define TUN_SET_PERSIST  0x400454CBu
#define TUN_SET_OWNER    0x400454CCu
#define TUN_GET_FEATURES 0x800454CFu
#define TUN_SET_OFFLOAD  0x400454D0u
#define TUN_GET_IFF      0x800454D2u

#define FLAG_TUN         0x0001u
#define FLAG_TAP         0x0002u
#define FLAG_TYPE        0x000Fu
#define FLAG_PLAIN       0x1000u
#define FLAG_PERSISTENT  0x0800u
#define FLAGS_KNOWN      (FLAG_TUN | FLAG_TAP | FLAG_PLAIN)

#define REQUEST_BYTES    18u
#define FLAGS_AT         16u
#define PREFIX_BYTES     4u
#define PROTOCOL_IPV4    0x0800u
#define QUEUE_MAX        500u
#define FRAME_EXTRA      (ETHERNET_HEADER_BYTES + 4u)
#define WAIT_SLICE_MS    1000u
#define DEVICE_MODE      0666
#define NO_OWNER         0xFFFFFFFFu

typedef struct packet {
    struct packet *next;
    uint32_t length;
    uint8_t bytes[];
} packet_t;

typedef struct tun {
    struct tun *next;
    spinlock_t lock;
    uint32_t index;
    uint32_t count;
    uint32_t owner;
    uint16_t flags;
    bool attached;
    bool persistent;
    packet_t *head;
    packet_t *tail;
} tun_t;

typedef struct {
    tun_t *tun;
} handle_t;

static spinlock_t g_list_lock;
static tun_t *g_tuns;
static poll_wait_chan_t g_readers;
static uint32_t g_has_news;

static uint64_t enter(tun_t *tun)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&tun->lock);
    return flags;
}

static void leave(tun_t *tun, uint64_t flags)
{
    spinlock_unlock(&tun->lock);
    irq_restore(flags);
}

static bool queue_packet(void *context, const uint8_t *bytes, uint32_t length)
{
    tun_t *tun = context;
    packet_t *packet = malloc(sizeof(*packet) + length);
    if (packet == NULL) {
        return false;
    }
    packet->next = NULL;
    packet->length = length;
    memcpy(packet->bytes, bytes, length);
    const uint64_t flags = enter(tun);
    const bool room = tun->attached && tun->count < QUEUE_MAX;
    if (room) {
        if (tun->tail != NULL) {
            tun->tail->next = packet;
        } else {
            tun->head = packet;
        }
        tun->tail = packet;
        ++tun->count;
    }
    leave(tun, flags);
    if (!room) {
        free(packet);
        return false;
    }
    __atomic_store_n(&g_has_news, 1u, __ATOMIC_RELEASE);
    return true;
}

static bool queue_frame(void *context, const uint8_t *frame, uint16_t length)
{
    return queue_packet(context, frame, length);
}

static uint64_t enter_list(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_list_lock);
    return flags;
}

static void leave_list(uint64_t flags)
{
    spinlock_unlock(&g_list_lock);
    irq_restore(flags);
}

static bool is_tap(const tun_t *tun)
{
    return (tun->flags & FLAG_TYPE) == FLAG_TAP;
}

static tun_t *tun_of(const vfs_file_t *file)
{
    const handle_t *handle = file->driver_data;
    return handle != NULL ? handle->tun : NULL;
}

void tun_wake_readers(void)
{
    if (__atomic_load_n(&g_has_news, __ATOMIC_ACQUIRE) != 0u &&
        __atomic_exchange_n(&g_has_news, 0u, __ATOMIC_ACQ_REL) != 0u) {
        poll_wait_notify_chan(&g_readers);
        poll_wait_notify();
    }
}

static bool device_find(const char *path, vfs_file_t *out)
{
    if (strcmp(path, TUN_DEVICE_PATH) != 0) {
        return false;
    }
    out->internal_id = (uint64_t)(uintptr_t)tun_get_vfs_driver();
    out->size = 0u;
    out->driver_data = NULL;
    return true;
}

static bool device_open(vfs_file_t *file, uint64_t flags)
{
    (void)flags;
    handle_t *handle = malloc(sizeof(*handle));
    if (handle != NULL) {
        handle->tun = NULL;
    }
    file->driver_data = handle;
    return handle != NULL;
}

static void drop_packets(tun_t *tun)
{
    const uint64_t flags = enter(tun);
    packet_t *packet = tun->head;
    tun->head = NULL;
    tun->tail = NULL;
    tun->count = 0u;
    leave(tun, flags);
    while (packet != NULL) {
        packet_t *next = packet->next;
        free(packet);
        packet = next;
    }
}

static void destroy(tun_t *tun)
{
    if (is_tap(tun)) {
        ethernet_detach(tun->index);
    } else {
        interface_remove(tun->index);
    }
    drop_packets(tun);
    free(tun);
}

static bool unlink_locked(tun_t *tun)
{
    tun_t **link = &g_tuns;
    while (*link != NULL && *link != tun) {
        link = &(*link)->next;
    }
    if (*link == NULL) {
        return false;
    }
    *link = tun->next;
    return true;
}

static tun_t *find_locked(uint32_t interface)
{
    tun_t *tun = g_tuns;
    while (tun != NULL && tun->index != interface) {
        tun = tun->next;
    }
    return tun;
}

bool tun_has(uint32_t interface)
{
    const uint64_t flags = enter_list();
    const bool found = find_locked(interface) != NULL;
    leave_list(flags);
    return found;
}

int32_t tun_delete(uint32_t interface)
{
    const uint64_t flags = enter_list();
    tun_t *tun = find_locked(interface);
    const int32_t result = tun == NULL ? -NET_EOPNOTSUPP : tun->attached ? -NET_EBUSY : 0;
    if (result == 0) {
        (void)unlink_locked(tun);
    }
    leave_list(flags);
    if (result == 0) {
        destroy(tun);
    }
    return result;
}

static bool device_close(vfs_file_t *file)
{
    tun_t *tun = tun_of(file);
    free(file->driver_data);
    file->driver_data = NULL;
    if (tun == NULL) {
        return true;
    }
    const uint32_t index = tun->index;
    const uint64_t flags = enter_list();
    const bool stays = tun->persistent;
    if (!stays) {
        (void)unlink_locked(tun);
    }
    leave_list(flags);
    if (!stays) {
        destroy(tun);
        return true;
    }
    drop_packets(tun);
    interface_set_carrier(index, false);
    __atomic_store_n(&tun->attached, false, __ATOMIC_RELEASE);
    return true;
}

static bool has_packet(tun_t *tun)
{
    return __atomic_load_n(&tun->count, __ATOMIC_ACQUIRE) != 0u;
}

static bool is_up(const tun_t *tun)
{
    interface_t about;
    return interface_get(tun->index, &about) && about.up;
}

static int64_t device_read(vfs_file_t *file, uint8_t *buffer, uint64_t size, uint32_t nonblock)
{
    tun_t *tun = tun_of(file);
    (void)nonblock;
    if (tun == NULL) {
        return ERROR_BAD_STATE;
    }
    const uint32_t front = (tun->flags & FLAG_PLAIN) != 0u ? 0u : PREFIX_BYTES;
    if (size < front) {
        return ERROR_INVALID;
    }
    const uint64_t flags = enter(tun);
    packet_t *packet = tun->head;
    if (packet != NULL) {
        tun->head = packet->next;
        tun->tail = tun->head != NULL ? tun->tail : NULL;
        --tun->count;
    }
    leave(tun, flags);
    if (packet == NULL) {
        return ERROR_AGAIN;
    }
    uint8_t prefix[PREFIX_BYTES] = { 0u, 0u, PROTOCOL_IPV4 >> 8, 0u };
    if (is_tap(tun)) {
        memcpy(prefix + 2, packet->bytes + 2u * ETHERNET_ADDR_LEN, 2u);
    } else if (packet->length != 0u && (packet->bytes[0] >> 4) == 6u) {
        prefix[2] = (uint8_t)(IPV6_ETHERNET_TYPE >> 8);
        prefix[3] = (uint8_t)(IPV6_ETHERNET_TYPE & 0xFFu);
    }
    memcpy(buffer, prefix, front);
    const uint64_t part = packet->length < size - front ? packet->length : size - front;
    memcpy(buffer + front, packet->bytes, (size_t)part);
    free(packet);
    return (int64_t)(part + front);
}

static int64_t device_write(vfs_file_t *file, const uint8_t *buffer, uint64_t size,
                            uint32_t nonblock)
{
    const tun_t *tun = tun_of(file);
    (void)nonblock;
    if (tun == NULL) {
        return ERROR_BAD_STATE;
    }
    if (!is_up(tun)) {
        return ERROR_IO;
    }
    const uint32_t front = (tun->flags & FLAG_PLAIN) != 0u ? 0u : PREFIX_BYTES;
    const uint32_t least = is_tap(tun) ? ETHERNET_HEADER_BYTES : 1u;
    if (size < front + least || size - front > IPV4_MTU + (is_tap(tun) ? FRAME_EXTRA : 0u)) {
        return ERROR_INVALID;
    }
    if (is_tap(tun)) {
        if (!ethernet_receive(tun->index, buffer + front, (uint16_t)(size - front))) {
            return ERROR_NO_BUFFERS;
        }
    } else if (!ipv4_receive_later(tun->index, buffer + front, (uint32_t)(size - front))) {
        return ERROR_NO_BUFFERS;
    }
    network_stack_deliver_loopback();
    return (int64_t)size;
}

static uint32_t device_poll(vfs_file_t *file, uint32_t events)
{
    tun_t *tun = tun_of(file);
    if (tun == NULL) {
        return EVENT_ERR;
    }
    return events & (EVENT_OUT | (has_packet(tun) ? EVENT_IN : 0u));
}

static int64_t device_wait(vfs_file_t *file)
{
    tun_t *tun = tun_of(file);
    while (tun != NULL) {
        const uint64_t seq = poll_wait_chan_seq(&g_readers);
        if (has_packet(tun)) {
            return 0;
        }
        if ((process_get_current_pending_signals() & ~process_signal_get_mask()) != 0u) {
            return ERROR_INTERRUPTED;
        }
        if (poll_wait_park_chan(&g_readers, seq, WAIT_SLICE_MS)) {
            (void)process_park_current();
        }
    }
    return 0;
}

static uint32_t current_user(void)
{
    uint32_t uid = NO_OWNER;
    uint32_t gid = 0u;
    (void)process_get_credentials(process_get_current_pid(), &uid, &gid);
    return uid;
}

static tun_t *create(const char *wanted, uint16_t flags, int32_t *error, char *name)
{
    tun_t *tun = malloc(sizeof(*tun));
    if (tun == NULL) {
        *error = ERROR_NO_BUFFERS;
        return NULL;
    }
    memset(tun, 0, sizeof(*tun));
    tun->flags = flags;
    tun->owner = NO_OWNER;
    tun->attached = true;
    const int32_t index =
        is_tap(tun) ? ethernet_attach(wanted[0] != '\0' ? wanted : "tap%d", queue_frame, tun, name)
                    : interface_add(wanted[0] != '\0' ? wanted : "tun%d", IPV4_MTU, queue_packet,
                                    tun, name);
    if (index < 0) {
        free(tun);
        *error = index;
        return NULL;
    }
    if (!is_tap(tun)) {
        interface_announce((uint32_t)index);
    }
    tun->index = (uint32_t)index;
    const uint64_t locked = enter_list();
    tun->next = g_tuns;
    g_tuns = tun;
    leave_list(locked);
    return tun;
}

static tun_t *take_over(uint32_t index, uint16_t flags, bool may_configure, int32_t *error)
{
    const uint32_t user = current_user();
    const uint64_t locked = enter_list();
    tun_t *tun = find_locked(index);
    *error = tun == NULL || (tun->flags & FLAG_TYPE) != (flags & FLAG_TYPE) ? ERROR_INVALID
             : !may_configure && tun->owner != user                          ? ERROR_PERMISSION
             : tun->attached                                                 ? -NET_EBUSY : 0;
    if (*error == 0) {
        tun->attached = true;
        tun->flags = flags;
    }
    leave_list(locked);
    if (*error == 0) {
        interface_set_carrier(index, true);
    }
    return *error == 0 ? tun : NULL;
}

static int64_t set_interface(handle_t *handle, uint64_t arg)
{
    uint8_t request[REQUEST_BYTES];
    char name[INTERFACE_NAME_BYTES];
    uint16_t wanted;
    int32_t error = 0;
    if (copy_from_user(request, (const void *)(uintptr_t)arg, sizeof(request)) != 0u) {
        return ERROR_FAULT;
    }
    memcpy(name, request, sizeof(name));
    memcpy(&wanted, request + FLAGS_AT, sizeof(wanted));
    name[sizeof(name) - 1u] = '\0';
    const uint16_t type = wanted & FLAG_TYPE;
    if (handle->tun != NULL || (type != FLAG_TUN && type != FLAG_TAP)) {
        return ERROR_INVALID;
    }
    const namespace_set_t *spaces = process_namespaces();
    const bool own_network = spaces != NULL && spaces->net != 0u;
    const bool may_configure = process_has_capability(CAPABILITY_NET_ADMIN);
    const uint32_t known = interface_find(name);
    const uint16_t flags = wanted & FLAGS_KNOWN;
    if (own_network || (!may_configure && known == INTERFACE_NONE)) {
        return ERROR_PERMISSION;
    }
    tun_t *tun = known != INTERFACE_NONE ? take_over(known, flags, may_configure, &error)
                                         : create(name, flags, &error, name);
    if (tun == NULL) {
        return error;
    }
    handle->tun = tun;
    memcpy(request, name, sizeof(name));
    return copy_to_user((void *)(uintptr_t)arg, request, sizeof(request)) == 0u ? 0 : ERROR_FAULT;
}

static int64_t get_interface(const tun_t *tun, uint64_t arg)
{
    uint8_t request[REQUEST_BYTES] = { 0 };
    interface_t about;
    if (!interface_get(tun->index, &about)) {
        return ERROR_BAD_STATE;
    }
    const uint16_t flags = tun->flags | (tun->persistent ? FLAG_PERSISTENT : 0u);
    memcpy(request, about.name, sizeof(about.name));
    memcpy(request + FLAGS_AT, &flags, sizeof(flags));
    return copy_to_user((void *)(uintptr_t)arg, request, sizeof(request)) == 0u ? 0 : ERROR_FAULT;
}

static int64_t device_ioctl(vfs_file_t *file, uint64_t request, uint64_t arg)
{
    static const uint32_t features = FLAGS_KNOWN;
    handle_t *handle = file->driver_data;
    if ((uint32_t)request == TUN_GET_FEATURES) {
        return copy_to_user((void *)(uintptr_t)arg, &features, sizeof(features)) == 0u
                   ? 0 : ERROR_FAULT;
    }
    if ((uint32_t)request == TUN_SET_IFF && handle != NULL) {
        return set_interface(handle, arg);
    }
    tun_t *tun = tun_of(file);
    if (tun == NULL) {
        return ERROR_BAD_STATE;
    }
    switch ((uint32_t)request) {
    case TUN_GET_IFF:
        return get_interface(tun, arg);
    case TUN_SET_NOCSUM:
        return 0;
    case TUN_SET_PERSIST:
        tun->persistent = arg != 0u;
        return 0;
    case TUN_SET_OWNER:
        if (!process_has_capability(CAPABILITY_NET_ADMIN)) {
            return ERROR_PERMISSION;
        }
        tun->owner = (uint32_t)arg;
        return 0;
    case TUN_SET_OFFLOAD:
        return arg == 0u ? 0 : ERROR_INVALID;
    default:
        return ERROR_NOT_TTY;
    }
}

static uint64_t device_size(vfs_file_t *file)
{
    (void)file;
    return 0u;
}

static int32_t device_mode(const char *path, vfs_file_t *file)
{
    return file != NULL || strcmp(path, TUN_DEVICE_PATH) == 0 ? DEVICE_MODE : -1;
}

static const vfs_driver_t g_tun_device = {
    .fs_type = "tun",
    .media_kind = VFS_MEDIA_KIND_PSEUDO,
    .find_file = device_find,
    .open_file = device_open,
    .close_file = device_close,
    .get_file_size = device_size,
    .get_mode = device_mode,
    .dev_read = device_read,
    .dev_write = device_write,
    .dev_poll = device_poll,
    .dev_ioctl = device_ioctl,
    .dev_wait = device_wait,
};

const vfs_driver_t *tun_get_vfs_driver(void)
{
    return &g_tun_device;
}
