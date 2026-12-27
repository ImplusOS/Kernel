#include "Network/Interface.h"

#include "Core/Sync/Spinlock.h"
#include "Network/IPv4.h"
#include "Network/IPv6/IPv6.h"
#include "Network/IPv6/NetAddress.h"
#include "Network/NetworkErrors.h"
#include "Network/Route.h"

#include <stdio.h>
#include <string.h>

#define FIRST_VIRTUAL 3u
#define MTU_LEAST     68u
#define NUMBERS_MAX   256u
#define HOST_MASK     0xFFFFFFFFu

typedef struct {
    interface_t about;
    interface_send_t send;
    void *context;
} entry_t;

static spinlock_t g_interface_lock;
static entry_t g_interfaces[INTERFACE_MAX];
static interface_observer_t g_observer;

static uint64_t enter(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_interface_lock);
    return flags;
}

static void leave(uint64_t flags)
{
    spinlock_unlock(&g_interface_lock);
    irq_restore(flags);
}

static entry_t *entry_locked(uint32_t index)
{
    entry_t *entry = index != 0u && index < INTERFACE_MAX ? &g_interfaces[index] : NULL;
    return entry != NULL && entry->about.index == index ? entry : NULL;
}

void interface_set_observer(interface_observer_t observer)
{
    __atomic_store_n(&g_observer, observer, __ATOMIC_RELEASE);
}

static void tell(interface_event_t event, const interface_t *about)
{
    const interface_observer_t observer = __atomic_load_n(&g_observer, __ATOMIC_ACQUIRE);
    if (observer != NULL) {
        observer(event, about);
    }
}

static uint32_t find_locked(const char *name)
{
    for (uint32_t i = 1; i < INTERFACE_MAX; ++i) {
        if (entry_locked(i) != NULL && strcmp(g_interfaces[i].about.name, name) == 0) {
            return i;
        }
    }
    return INTERFACE_NONE;
}

void interface_init(void)
{
    const uint64_t flags = enter();
    entry_t *entry = &g_interfaces[INTERFACE_ETHERNET];
    entry->about.index = INTERFACE_ETHERNET;
    (void)strcpy(entry->about.name, "eth0");
    entry->about.mtu = IPV4_MTU;
    entry->about.up = true;
    entry->about.carrier = true;
    leave(flags);
}

static bool name_is_plain(const char *name)
{
    if (name[0] == '\0' || strcmp(name, ".") == 0 || strcmp(name, "..") == 0 ||
        strcmp(name, "lo") == 0 || strlen(name) >= INTERFACE_NAME_BYTES) {
        return false;
    }
    for (const char *c = name; *c != '\0'; ++c) {
        if (*c <= ' ' || *c == '/' || *c == ':' || *c == '%' || (uint8_t)*c >= 0x7Fu) {
            return false;
        }
    }
    return true;
}

static int32_t choose_name_locked(const char *pattern, char *out)
{
    const size_t length = strlen(pattern);
    if (length < 2u || strcmp(pattern + length - 2u, "%d") != 0) {
        if (!name_is_plain(pattern)) {
            return -NET_EINVAL;
        }
        (void)strcpy(out, pattern);
        return find_locked(out) == INTERFACE_NONE ? 0 : -NET_EBUSY;
    }
    char stem[INTERFACE_NAME_BYTES] = { 0 };
    if (length - 2u >= sizeof(stem)) {
        return -NET_EINVAL;
    }
    memcpy(stem, pattern, length - 2u);
    for (uint32_t i = 0; i < NUMBERS_MAX; ++i) {
        (void)snprintf(out, INTERFACE_NAME_BYTES, "%s%u", stem, (unsigned)i);
        if (!name_is_plain(out)) {
            return -NET_EINVAL;
        }
        if (find_locked(out) == INTERFACE_NONE) {
            return 0;
        }
    }
    return -NET_ENOBUFS;
}

int32_t interface_add(const char *name_pattern, uint32_t mtu, interface_send_t send,
                      void *context, char name_out[INTERFACE_NAME_BYTES])
{
    int32_t result = -NET_ENOBUFS;
    const uint64_t flags = enter();
    for (uint32_t i = FIRST_VIRTUAL; i < INTERFACE_MAX; ++i) {
        entry_t *entry = &g_interfaces[i];
        if (entry->about.index != 0u) {
            continue;
        }
        memset(entry, 0, sizeof(*entry));
        result = choose_name_locked(name_pattern, entry->about.name);
        if (result == 0) {
            entry->about.index = i;
            entry->about.mtu = mtu;
            entry->about.carrier = true;
            entry->send = send;
            entry->context = context;
            memcpy(name_out, entry->about.name, INTERFACE_NAME_BYTES);
            result = (int32_t)i;
        }
        break;
    }
    leave(flags);
    return result;
}

void interface_announce(uint32_t index)
{
    interface_t about;
    if (interface_get(index, &about)) {
        tell(INTERFACE_CHANGED, &about);
    }
}

void interface_remove(uint32_t index)
{
    if (index < FIRST_VIRTUAL || index >= INTERFACE_MAX) {
        return;
    }
    const uint64_t flags = enter();
    const interface_t about = g_interfaces[index].about;
    memset(&g_interfaces[index], 0, sizeof(g_interfaces[index]));
    leave(flags);
    route_forget_interface(index);
    ipv6_follow(index);
    if (about.index != 0u) {
        tell(INTERFACE_REMOVED, &about);
    }
}

bool interface_get(uint32_t index, interface_t *out)
{
    const uint64_t flags = enter();
    const entry_t *entry = entry_locked(index);
    if (entry != NULL) {
        *out = entry->about;
    }
    leave(flags);
    return entry != NULL;
}

uint32_t interface_find(const char *name)
{
    const uint64_t flags = enter();
    const uint32_t index = find_locked(name);
    leave(flags);
    return index;
}

uint32_t interface_list(interface_t *out, uint32_t capacity)
{
    uint32_t count = 0;
    const uint64_t flags = enter();
    for (uint32_t i = 1; i < INTERFACE_MAX && count < capacity; ++i) {
        if (entry_locked(i) != NULL) {
            out[count++] = g_interfaces[i].about;
        }
    }
    leave(flags);
    return count;
}

static void connect_network(const interface_t *about)
{
    route_forget_origin(about->index, ROUTE_CONNECTED);
    if (!about->up || about->address == 0u || about->mask == 0u) {
        return;
    }
    const bool to_peer = about->peer != 0u && about->peer != about->address;
    if (!to_peer && about->mask == HOST_MASK) {
        return;
    }
    const route_t route = {
        .target = to_peer ? about->peer : about->address & about->mask,
        .mask = to_peer ? HOST_MASK : about->mask,
        .source = about->address,
        .index = about->index,
        .origin = ROUTE_CONNECTED,
    };
    (void)route_add(&route, true);
}

int32_t interface_set_address(uint32_t index, uint32_t address, uint32_t mask, uint32_t peer)
{
    interface_t about;
    interface_t before;
    if (address != 0u && (ipv4_is_multicast(address) || net_address_is_v6(address) ||
                          (address >> 24) == 127u || address == HOST_MASK)) {
        return -NET_EINVAL;
    }
    const uint64_t flags = enter();
    entry_t *entry = entry_locked(index);
    if (entry != NULL) {
        before = entry->about;
        entry->about.address = address;
        entry->about.mask = address != 0u ? mask : 0u;
        entry->about.peer = address != 0u ? peer : 0u;
        about = entry->about;
    }
    leave(flags);
    if (entry == NULL) {
        return -NET_ENODEV;
    }
    connect_network(&about);
    if (before.address != 0u && before.address != about.address) {
        tell(INTERFACE_ADDRESS_REMOVED, &before);
    }
    if (about.address != 0u &&
        (before.address != about.address || before.mask != about.mask || before.peer != about.peer)) {
        tell(INTERFACE_ADDRESS_ADDED, &about);
    }
    return 0;
}

int32_t interface_set_up(uint32_t index, bool up)
{
    interface_t about;
    bool changed = false;
    const uint64_t flags = enter();
    entry_t *entry = entry_locked(index);
    if (entry != NULL) {
        changed = entry->about.up != up;
        entry->about.up = up;
        about = entry->about;
    }
    leave(flags);
    if (entry == NULL) {
        return -NET_ENODEV;
    }
    if (changed && !up) {
        route_forget_interface(index);
    } else if (changed) {
        connect_network(&about);
    }
    if (changed) {
        ipv6_follow(index);
        tell(INTERFACE_CHANGED, &about);
    }
    return 0;
}

int32_t interface_set_mtu(uint32_t index, uint32_t mtu)
{
    int32_t result = -NET_ENODEV;
    if (mtu < MTU_LEAST || mtu > IPV4_MTU) {
        return -NET_EINVAL;
    }
    const uint64_t flags = enter();
    entry_t *entry = entry_locked(index);
    if (entry != NULL) {
        entry->about.mtu = mtu;
        result = 0;
    }
    leave(flags);
    return result;
}

void interface_set_carrier(uint32_t index, bool carrier)
{
    interface_t about;
    bool changed = false;
    const uint64_t flags = enter();
    entry_t *entry = entry_locked(index);
    if (entry != NULL && entry->about.carrier != carrier) {
        entry->about.carrier = carrier;
        about = entry->about;
        changed = true;
    }
    leave(flags);
    if (changed) {
        ipv6_follow(index);
        tell(INTERFACE_CHANGED, &about);
    }
}

uint32_t interface_with_address(uint32_t address)
{
    uint32_t found = INTERFACE_NONE;
    const uint64_t flags = enter();
    for (uint32_t i = 1; i < INTERFACE_MAX && address != 0u && found == INTERFACE_NONE; ++i) {
        found = entry_locked(i) != NULL && g_interfaces[i].about.address == address ? i : found;
    }
    leave(flags);
    return found;
}

bool interface_owns(uint32_t address)
{
    return interface_with_address(address) != INTERFACE_NONE;
}

bool interface_is_broadcast(uint32_t address)
{
    bool found = false;
    const uint64_t flags = enter();
    for (uint32_t i = 1; i < INTERFACE_MAX && !found; ++i) {
        const interface_t *about = &g_interfaces[i].about;
        found = entry_locked(i) != NULL && about->address != 0u && about->mask != 0u &&
                about->mask < 0xFFFFFFFEu && address == (about->address | ~about->mask);
    }
    leave(flags);
    return found;
}

static void count_sent_locked(interface_t *about, uint32_t length, bool sent)
{
    if (sent) {
        ++about->sent_packets;
        about->sent_bytes += length;
    } else {
        ++about->dropped;
    }
}

void interface_count_sent(uint32_t index, uint32_t length, bool sent)
{
    const uint64_t flags = enter();
    entry_t *entry = entry_locked(index);
    if (entry != NULL) {
        count_sent_locked(&entry->about, length, sent);
    }
    leave(flags);
}

bool interface_send(uint32_t index, const uint8_t *packet, uint32_t length)
{
    const uint64_t flags = enter();
    entry_t *entry = entry_locked(index);
    const bool sent = entry != NULL && entry->send != NULL && entry->about.up &&
                      entry->send(entry->context, packet, length);
    if (entry != NULL) {
        count_sent_locked(&entry->about, length, sent);
    }
    leave(flags);
    return sent;
}

bool interface_count_received(uint32_t index, uint32_t length)
{
    const uint64_t flags = enter();
    entry_t *entry = entry_locked(index);
    const bool up = entry != NULL && entry->about.up;
    if (up) {
        ++entry->about.received_packets;
        entry->about.received_bytes += length;
    }
    leave(flags);
    return up;
}
