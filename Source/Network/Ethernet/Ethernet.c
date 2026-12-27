#include "Ethernet.h"

#include <stddef.h>
#include <string.h>

#include "BridgeTable.h"
#include "Core/Random/Random.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Timer/Timer.h"
#include "Drivers/Module/DriverManager.h"
#include "Network/ARP/ARP.h"
#include "Network/NetworkErrors.h"
#include "Network/RawSocket.h"
#include "Network/Route.h"

#define ETHERNET_MAX_HANDLERS 8u
#define ETHERNET_MAX_FRAME_BYTES 1600u
#define ETHERNET_RX_QUEUE_SIZE 128u
#define ETHERNET_RX_BATCH 8u
#define ETHERNET_POLL_MAX_BATCHES 16u
#define ETHERNET_CARDS_MAX 8u

#define NOWHERE 0u
#define MAC_LOCAL 0x02u
#define MAC_GROUP 0x01u

typedef enum {
    PORT_NONE = 0,
    PORT_CARD,
    PORT_VIRTUAL,
    PORT_BRIDGE,
} port_kind_t;

typedef struct {
    port_kind_t kind;
    uint32_t card;
    uint32_t master;
    uint8_t mac[ETHERNET_ADDR_LEN];
    bool mac_is_chosen;
    ethernet_transmit_t transmit;
    void *context;
} port_t;

typedef struct {
    uint16_t ether_type;
    ethernet_type_handler_t handler;
} ethernet_handler_entry_t;

typedef struct {
    uint32_t interface;
    uint16_t len;
    uint8_t data[ETHERNET_MAX_FRAME_BYTES];
} ethernet_rx_frame_t;

static spinlock_t g_ethernet_lock = {0};
static int g_ethernet_ready = 0;
static port_t g_ports[INTERFACE_MAX];
static uint32_t g_card_interfaces[ETHERNET_CARDS_MAX];
static ethernet_handler_entry_t g_handlers[ETHERNET_MAX_HANDLERS];
static ethernet_rx_frame_t g_rx_queue[ETHERNET_RX_QUEUE_SIZE];
static uint32_t g_rx_head = 0;
static uint32_t g_rx_tail = 0;
static uint32_t g_rx_count = 0;

static uint32_t g_rx_delivered = 0;

static uint64_t enter(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_ethernet_lock);
    return flags;
}

static void leave(uint64_t flags)
{
    spinlock_unlock(&g_ethernet_lock);
    irq_restore(flags);
}

static uint64_t now_ms(void)
{
    return timer_monotonic_ns() / 1000000ull;
}

static port_t *port_at(uint32_t interface)
{
    port_t *port = interface < INTERFACE_MAX ? &g_ports[interface] : NULL;
    return port != NULL && port->kind != PORT_NONE ? port : NULL;
}

static bool is_up(uint32_t interface)
{
    interface_t about;
    return interface_get(interface, &about) && about.up;
}

static uint32_t members_locked(uint32_t bridge, uint32_t except)
{
    uint32_t members = 0u;
    for (uint32_t i = 1; i < INTERFACE_MAX; ++i) {
        if (i != except && g_ports[i].kind != PORT_NONE && g_ports[i].master == bridge) {
            members |= 1u << i;
        }
    }
    return members;
}

static uint32_t targets_locked(uint32_t bridge, uint32_t except, const uint8_t *target_mac)
{
    if ((target_mac[0] & MAC_GROUP) == 0u) {
        const uint32_t known = bridge_table_find(bridge, target_mac, now_ms());
        if (known != NOWHERE) {
            return known != except ? 1u << known : 0u;
        }
    }
    return members_locked(bridge, except);
}

static bool transmit_to(uint32_t targets, const uint8_t *frame, uint16_t length)
{
    uint32_t cards[ETHERNET_CARDS_MAX];
    uint32_t card_ports[ETHERNET_CARDS_MAX];
    uint32_t count = 0u;
    bool sent = false;
    const uint64_t flags = enter();
    for (uint32_t i = 1; i < INTERFACE_MAX; ++i) {
        const port_t *port = &g_ports[i];
        if ((targets & (1u << i)) == 0u || !is_up(i)) {
            continue;
        }
        if (port->kind == PORT_CARD && count < ETHERNET_CARDS_MAX) {
            cards[count] = port->card;
            card_ports[count++] = i;
        } else if (port->kind == PORT_VIRTUAL) {
            const bool taken = port->transmit(port->context, frame, length);
            interface_count_sent(i, length, taken);
            sent = sent || taken;
        }
    }
    leave(flags);
    for (uint32_t i = 0; i < count; ++i) {
        const bool taken = driver_manager_nic_send_frame(cards[i], frame, length);
        interface_count_sent(card_ports[i], length, taken);
        sent = sent || taken;
    }
    return sent;
}

static bool is_link_control(const uint8_t *mac)
{
    static const uint8_t reserved[5] = { 0x01u, 0x80u, 0xC2u, 0x00u, 0x00u };
    return memcmp(mac, reserved, sizeof(reserved)) == 0 && mac[5] < 0x10u;
}

static uint32_t pass_through_bridge(uint32_t from, const uint8_t *frame, uint16_t length)
{
    const uint8_t *target = frame;
    const uint8_t *source = frame + ETHERNET_ADDR_LEN;
    const uint64_t flags = enter();
    const port_t *port = port_at(from);
    const uint32_t bridge = port != NULL ? port->master : NOWHERE;
    if (bridge == NOWHERE) {
        leave(flags);
        return from;
    }
    if (!is_up(bridge) || is_link_control(target) || (source[0] & MAC_GROUP) != 0u) {
        leave(flags);
        return NOWHERE;
    }
    bridge_table_learn(bridge, source, from, now_ms());
    const bool own = memcmp(target, g_ports[bridge].mac, ETHERNET_ADDR_LEN) == 0 ||
                     memcmp(target, port->mac, ETHERNET_ADDR_LEN) == 0;
    const uint32_t targets = own ? 0u : targets_locked(bridge, from, target);
    leave(flags);
    if (targets != 0u) {
        (void)transmit_to(targets, frame, length);
    }
    return own || (target[0] & MAC_GROUP) != 0u ? bridge : NOWHERE;
}

static bool is_for_us(uint32_t interface, const uint8_t *target)
{
    uint8_t own[ETHERNET_ADDR_LEN];
    return (target[0] & MAC_GROUP) != 0u ||
           (ethernet_get_mac(interface, own) && memcmp(target, own, sizeof(own)) == 0);
}

static void dispatch(uint32_t interface, const uint8_t *frame, uint16_t length)
{
    if (!interface_count_received(interface, length)) {
        return;
    }
    raw_deliver_frame(interface, frame, length, false);
    const uint32_t receiver = pass_through_bridge(interface, frame, length);
    if (receiver == NOWHERE) {
        return;
    }
    if (receiver != interface) {
        (void)interface_count_received(receiver, length);
        raw_deliver_frame(receiver, frame, length, false);
    } else if (!is_for_us(interface, frame)) {
        return;
    }

    const uint16_t ether_type = (uint16_t)(((uint16_t)frame[12] << 8) | (uint16_t)frame[13]);
    ethernet_type_handler_t handler = NULL;
    const uint64_t flags = enter();
    for (uint32_t i = 0; i < ETHERNET_MAX_HANDLERS && handler == NULL; ++i) {
        if (g_handlers[i].handler != NULL && g_handlers[i].ether_type == ether_type) {
            handler = g_handlers[i].handler;
        }
    }
    leave(flags);

    if (handler != NULL) {
        handler(receiver, frame + ETHERNET_ADDR_LEN, frame, frame + ETHERNET_HEADER_BYTES,
                (uint16_t)(length - ETHERNET_HEADER_BYTES));
    }
}

bool ethernet_receive(uint32_t interface, const uint8_t *frame, uint16_t length)
{
    if (frame == NULL || length < ETHERNET_HEADER_BYTES || length > ETHERNET_MAX_FRAME_BYTES) {
        return false;
    }
    const uint64_t flags = enter();
    g_rx_delivered++;
    const bool room = g_rx_count < ETHERNET_RX_QUEUE_SIZE;
    if (room) {
        ethernet_rx_frame_t *slot = &g_rx_queue[g_rx_head];
        slot->interface = interface;
        slot->len = length;
        memcpy(slot->data, frame, length);
        g_rx_head = (g_rx_head + 1u) % ETHERNET_RX_QUEUE_SIZE;
        g_rx_count++;
    }
    leave(flags);
    return room;
}

static void receive_from_card(uint32_t card, const uint8_t *frame, uint16_t length)
{
    if (card < ETHERNET_CARDS_MAX && g_card_interfaces[card] != NOWHERE) {
        (void)ethernet_receive(g_card_interfaces[card], frame, length);
    }
}

bool ethernet_pending(void)
{
    return __atomic_load_n(&g_rx_count, __ATOMIC_ACQUIRE) != 0u;
}

void ethernet_drain(void)
{
    ethernet_rx_frame_t batch[ETHERNET_RX_BATCH];
    while (ethernet_pending()) {
        uint32_t count = 0u;
        const uint64_t flags = enter();
        while (g_rx_count > 0u && count < ETHERNET_RX_BATCH) {
            const ethernet_rx_frame_t *slot = &g_rx_queue[g_rx_tail];
            batch[count].interface = slot->interface;
            batch[count].len = slot->len;
            memcpy(batch[count].data, slot->data, slot->len);
            g_rx_tail = (g_rx_tail + 1u) % ETHERNET_RX_QUEUE_SIZE;
            g_rx_count--;
            count++;
        }
        leave(flags);

        for (uint32_t i = 0u; i < count; i++) {
            dispatch(batch[i].interface, batch[i].data, batch[i].len);
        }
    }
}

static void make_mac(uint8_t mac[ETHERNET_ADDR_LEN])
{
    kernel_random_bytes(mac, ETHERNET_ADDR_LEN);
    mac[0] = (uint8_t)((mac[0] & ~(MAC_GROUP | MAC_LOCAL)) | MAC_LOCAL);
}

static void take_card(uint32_t card, uint32_t interface)
{
    port_t *port = &g_ports[interface];
    port->kind = PORT_CARD;
    port->card = card;
    driver_manager_nic_get_mac(card, port->mac);
    const uint16_t mtu = driver_manager_nic_mtu(card);
    if (mtu != 0u && mtu < ETHERNET_PAYLOAD_MAX) {
        (void)interface_set_mtu(interface, mtu);
    }
    g_card_interfaces[card] = interface;
}

bool ethernet_init(void)
{
    if (g_ethernet_ready != 0) {
        return true;
    }
    if (!driver_manager_nic_init()) {
        return false;
    }
    interface_init();
    take_card(0u, INTERFACE_ETHERNET);
    const uint32_t count = driver_manager_nic_count();
    for (uint32_t card = 1u; card < count && card < ETHERNET_CARDS_MAX; ++card) {
        char name[INTERFACE_NAME_BYTES];
        const int32_t index = interface_add("eth%d", ETHERNET_PAYLOAD_MAX, NULL, NULL, name);
        if (index < 0) {
            break;
        }
        take_card(card, (uint32_t)index);
        (void)interface_set_up((uint32_t)index, true);
    }
    driver_manager_nic_set_rx_callback(receive_from_card);
    g_ethernet_ready = 1;
    return true;
}

bool ethernet_is_ready(void)
{
    return g_ethernet_ready != 0;
}

void ethernet_poll(void)
{
    for (uint32_t batch = 0u; batch < ETHERNET_POLL_MAX_BATCHES; ++batch) {
        const uint32_t before = __atomic_load_n(&g_rx_delivered, __ATOMIC_ACQUIRE);
        driver_manager_nic_poll();
        ethernet_drain();
        if (__atomic_load_n(&g_rx_delivered, __ATOMIC_ACQUIRE) == before) {
            break;
        }
    }
}

bool ethernet_has(uint32_t interface)
{
    return port_at(interface) != NULL;
}

uint32_t ethernet_master(uint32_t interface)
{
    const port_t *port = port_at(interface);
    return port != NULL ? port->master : NOWHERE;
}

uint32_t ethernet_card_interface(uint32_t card)
{
    const uint32_t own = card < ETHERNET_CARDS_MAX ? g_card_interfaces[card] : NOWHERE;
    const uint32_t master = ethernet_master(own);
    return master != NOWHERE ? master : own;
}

uint32_t ethernet_main(void)
{
    const uint32_t main = ethernet_card_interface(0u);
    return main != NOWHERE ? main : INTERFACE_ETHERNET;
}

bool ethernet_get_mac(uint32_t interface, uint8_t mac_out[ETHERNET_ADDR_LEN])
{
    const uint64_t flags = enter();
    const port_t *port = port_at(interface);
    if (port != NULL) {
        memcpy(mac_out, port->mac, ETHERNET_ADDR_LEN);
    }
    leave(flags);
    return port != NULL;
}

int32_t ethernet_set_mac(uint32_t interface, const uint8_t mac[ETHERNET_ADDR_LEN])
{
    static const uint8_t nobody[ETHERNET_ADDR_LEN] = { 0 };
    if ((mac[0] & MAC_GROUP) != 0u || memcmp(mac, nobody, sizeof(nobody)) == 0) {
        return -NET_EADDRNOTAVAIL;
    }
    int32_t result = -NET_ENODEV;
    const uint64_t flags = enter();
    port_t *port = port_at(interface);
    if (port != NULL) {
        result = port->kind == PORT_CARD ? -NET_EOPNOTSUPP : 0;
    }
    if (result == 0) {
        memcpy(port->mac, mac, ETHERNET_ADDR_LEN);
        port->mac_is_chosen = true;
    }
    leave(flags);
    return result;
}

static int32_t add_port(const char *name_pattern, const port_t *wanted,
                        char name_out[INTERFACE_NAME_BYTES])
{
    port_t port = *wanted;
    make_mac(port.mac);
    const int32_t index = interface_add(name_pattern, ETHERNET_PAYLOAD_MAX, NULL, NULL, name_out);
    if (index < 0) {
        return index;
    }
    const uint64_t flags = enter();
    g_ports[index] = port;
    leave(flags);
    interface_announce((uint32_t)index);
    return index;
}

int32_t ethernet_attach(const char *name_pattern, ethernet_transmit_t transmit, void *context,
                        char name_out[INTERFACE_NAME_BYTES])
{
    const port_t port = { .kind = PORT_VIRTUAL, .transmit = transmit, .context = context };
    return add_port(name_pattern, &port, name_out);
}

int32_t ethernet_bridge_add(const char *name_pattern, char name_out[INTERFACE_NAME_BYTES])
{
    const port_t port = { .kind = PORT_BRIDGE };
    return add_port(name_pattern, &port, name_out);
}

void ethernet_detach(uint32_t interface)
{
    uint32_t members = 0u;
    uint64_t flags = enter();
    const port_t *port = port_at(interface);
    const bool removable = port != NULL && port->kind != PORT_CARD;
    if (removable && port->kind == PORT_BRIDGE) {
        members = members_locked(interface, NOWHERE);
    }
    leave(flags);
    if (!removable) {
        return;
    }
    for (uint32_t i = 1; i < INTERFACE_MAX; ++i) {
        if ((members & (1u << i)) != 0u) {
            (void)ethernet_set_master(i, NOWHERE);
        }
    }
    (void)ethernet_set_master(interface, NOWHERE);
    flags = enter();
    memset(&g_ports[interface], 0, sizeof(g_ports[interface]));
    bridge_table_forget(interface);
    leave(flags);
    arp_forget(interface);
    interface_remove(interface);
}

bool ethernet_is_bridge(uint32_t interface)
{
    const port_t *port = port_at(interface);
    return port != NULL && port->kind == PORT_BRIDGE;
}

static void choose_bridge_mac_locked(uint32_t bridge)
{
    port_t *port = &g_ports[bridge];
    for (uint32_t i = 1; i < INTERFACE_MAX && !port->mac_is_chosen; ++i) {
        if (g_ports[i].kind == PORT_CARD && g_ports[i].master == bridge) {
            memcpy(port->mac, g_ports[i].mac, sizeof(port->mac));
            return;
        }
    }
}

int32_t ethernet_set_master(uint32_t interface, uint32_t bridge)
{
    const uint64_t flags = enter();
    port_t *port = port_at(interface);
    const port_t *above = port_at(bridge);
    int32_t result = 0;
    if (port == NULL || (bridge != NOWHERE && above == NULL)) {
        result = -NET_ENODEV;
    } else if (bridge != NOWHERE &&
               (above->kind != PORT_BRIDGE || port->kind == PORT_BRIDGE)) {
        result = -NET_EINVAL;
    } else if (bridge != NOWHERE && port->kind == PORT_CARD &&
               driver_manager_nic_is_wireless(port->card)) {
        result = -NET_EOPNOTSUPP;
    } else if (bridge != NOWHERE && port->master != NOWHERE && port->master != bridge) {
        result = -NET_EBUSY;
    }
    const bool changed = result == 0 && port->master != bridge;
    if (changed) {
        port->master = bridge;
        bridge_table_forget(interface);
        if (bridge != NOWHERE) {
            choose_bridge_mac_locked(bridge);
        }
    }
    leave(flags);
    if (changed) {
        arp_forget(interface);
        if (bridge != NOWHERE) {
            (void)interface_set_address(interface, 0u, 0u, 0u);
            route_forget_interface(interface);
        }
        interface_announce(interface);
    }
    return result;
}

bool ethernet_send_frame(uint32_t interface, const uint8_t *frame, uint16_t frame_len)
{
    if (frame_len < ETHERNET_HEADER_BYTES || frame_len > ETHERNET_MAX_FRAME_BYTES ||
        !is_up(interface)) {
        return false;
    }
    if (!ethernet_is_bridge(interface)) {
        return transmit_to(1u << interface, frame, frame_len);
    }
    const uint64_t flags = enter();
    const uint32_t targets = targets_locked(interface, NOWHERE, frame);
    leave(flags);
    const bool sent = targets == 0u || transmit_to(targets, frame, frame_len);
    interface_count_sent(interface, frame_len, sent);
    return sent;
}

bool ethernet_send(uint32_t interface,
                   uint16_t ether_type,
                   const uint8_t dst_mac[ETHERNET_ADDR_LEN],
                   const void *payload,
                   uint16_t payload_len)
{
    uint8_t frame[ETHERNET_HEADER_BYTES + ETHERNET_PAYLOAD_MAX];
    if (dst_mac == NULL || (payload == NULL && payload_len != 0u) ||
        payload_len > ETHERNET_PAYLOAD_MAX ||
        !ethernet_get_mac(interface, frame + ETHERNET_ADDR_LEN)) {
        return false;
    }
    memcpy(frame, dst_mac, ETHERNET_ADDR_LEN);
    frame[12] = (uint8_t)((ether_type >> 8) & 0xFFu);
    frame[13] = (uint8_t)(ether_type & 0xFFu);
    if (payload_len > 0u) {
        memcpy(frame + ETHERNET_HEADER_BYTES, payload, payload_len);
    }

    const uint16_t frame_len = (uint16_t)(ETHERNET_HEADER_BYTES + payload_len);
    raw_deliver_frame(interface, frame, frame_len, true);
    return ethernet_send_frame(interface, frame, frame_len);
}

bool ethernet_register_handler(uint16_t ether_type, ethernet_type_handler_t handler)
{
    if (handler == NULL) {
        return false;
    }
    bool stored = false;
    const uint64_t flags = enter();
    for (uint32_t i = 0; i < ETHERNET_MAX_HANDLERS && !stored; ++i) {
        stored = g_handlers[i].handler == handler && g_handlers[i].ether_type == ether_type;
    }
    for (uint32_t i = 0; i < ETHERNET_MAX_HANDLERS && !stored; ++i) {
        if (g_handlers[i].handler == NULL) {
            g_handlers[i] = (ethernet_handler_entry_t){ ether_type, handler };
            stored = true;
        }
    }
    leave(flags);
    return stored;
}
