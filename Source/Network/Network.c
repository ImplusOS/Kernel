#include "Network.h"
#include "NetworkUtils.h"

#include "Kernel/Config.h"
#include "Drivers/Module/DriverManager.h"
#include "Drivers/Module/NetworkBuiltinDrivers.h"
#include "Network/Ethernet/Ethernet.h"
#include "IPv4.h"
#include "Network/IPv6/IPv6.h"
#include "Network/TCP/TCP.h"
#include "Network/Route.h"
#include "Network/Tun.h"
#include "Core/Timer/Timer.h"

#include <string.h>

static int g_network_ready = 0;
static uint64_t g_ip_timer_ms = 0u;
static uint64_t g_tcp_timer_ms = 0u;

#define NETWORK_IP_TIMER_MS 1000u
#define NETWORK_TCP_TIMER_MS 20u

#define NETWORK_CARDS_MAX 8u

typedef struct {
    uint32_t interface;
    uint32_t generation;
    bool up;
} network_card_t;

static network_card_t g_cards[NETWORK_CARDS_MAX];

bool network_stack_init(void)
{
    if (g_network_ready != 0) {
        return true;
    }

    if (!network_builtin_drivers_init_all()) {
        return false;
    }

    g_network_ready = 1;
    return true;
}

bool network_stack_is_ready(void)
{
    return g_network_ready != 0;
}

static volatile uint32_t g_poll_busy = 0u;
static volatile uint32_t g_poll_again = 0u;

static volatile uint64_t g_poll_last_ns = 0u;

static void network_stack_receive(bool nic)
{
    if (g_network_ready == 0) {
        return;
    }

    for (;; nic = true) {
        if (__atomic_exchange_n(&g_poll_busy, 1u, __ATOMIC_ACQUIRE) != 0u) {
            __atomic_store_n(&g_poll_again, 1u, __ATOMIC_SEQ_CST);

            if (__atomic_load_n(&g_poll_busy, __ATOMIC_SEQ_CST) != 0u) {
                return;
            }
            continue;
        }
        __atomic_store_n(&g_poll_again, 0u, __ATOMIC_RELAXED);
        if (nic) {
            __atomic_store_n(&g_poll_last_ns, timer_monotonic_ns(), __ATOMIC_RELAXED);
        }
        tcp_rx_batch_begin();
        if (nic) {
            ethernet_poll();
        } else {
            ethernet_drain();
        }
        ipv4_loopback_deliver();
        tcp_rx_batch_end();
        __atomic_store_n(&g_poll_busy, 0u, __ATOMIC_SEQ_CST);
        tun_wake_readers();
        if (__atomic_load_n(&g_poll_again, __ATOMIC_SEQ_CST) == 0u) {
            return;
        }
    }
}

void network_stack_poll(void)
{
    network_stack_receive(true);
}

void network_stack_deliver_loopback(void)
{
    if (ipv4_loopback_pending() || ethernet_pending()) {
        network_stack_receive(false);
    }
    tun_wake_readers();
}

#define NETWORK_SYSCALL_POLL_NS 100000ULL

bool network_stack_poll_due(void)
{
    if (g_network_ready == 0) {
        return false;
    }
    if (ipv4_loopback_pending() || ethernet_pending()) {
        return true;
    }
    const uint64_t last = __atomic_load_n(&g_poll_last_ns, __ATOMIC_RELAXED);
    return timer_monotonic_ns() - last >= NETWORK_SYSCALL_POLL_NS;
}

void network_stack_schedule_poll(void)
{
    if (g_network_ready == 0) {
        return;
    }
    driver_manager_nic_schedule_poll();
}

bool network_stack_check_poll(void)
{
    if (g_network_ready == 0) {
        return false;
    }
    return driver_manager_nic_check_poll();
}

static void follow_card(uint32_t index)
{
    network_card_t *card = &g_cards[index];
    const uint32_t interface = ethernet_card_interface(index);
    const bool up = driver_manager_nic_is_ready(index);
    if (interface == INTERFACE_NONE) {
        return;
    }
    if (up && (!card->up || interface != card->interface)) {
        card->interface = interface;
        __atomic_add_fetch(&card->generation, 1u, __ATOMIC_RELEASE);
        if (index == 0u) {
            ipv6_link_up();
        }
    }
    if (up != card->up) {
        card->up = up;
        interface_set_carrier(interface, up);
    }
}

void network_stack_on_timer_tick(void)
{
    if (g_network_ready == 0) {
        return;
    }

    driver_manager_nic_schedule_poll();

    const uint64_t now_ms = timer_monotonic_ns() / 1000000ull;
    if (now_ms - g_ip_timer_ms >= NETWORK_IP_TIMER_MS) {
        g_ip_timer_ms = now_ms;
        ipv4_process_timer();
    }
    if (now_ms - g_tcp_timer_ms >= NETWORK_TCP_TIMER_MS) {
        g_tcp_timer_ms = now_ms;
        tcp_process_timer();
        tun_wake_readers();
    }

    for (uint32_t i = 0; i < NETWORK_CARDS_MAX; ++i) {
        follow_card(i);
    }
}

bool network_stack_get_link(uint32_t card, network_link_info_t *out)
{
    memset(out, 0, sizeof(*out));
    const uint32_t interface = g_network_ready != 0 ? ethernet_card_interface(card)
                                                    : INTERFACE_NONE;
    interface_t about;
    route_t route;
    if (card >= NETWORK_CARDS_MAX || !interface_get(interface, &about)) {
        return false;
    }
    out->generation = __atomic_load_n(&g_cards[card].generation, __ATOMIC_ACQUIRE);
    out->up = driver_manager_nic_is_ready(card) ? 1u : 0u;
    out->wireless = driver_manager_nic_is_wireless(card) ? 1u : 0u;
    (void)ethernet_get_mac(interface, out->mac);
    out->ipv4 = about.address;
    out->netmask = about.mask;
    out->gateway = route_find(IPV4_EVERYONE, interface, &route) ? route.gateway : 0u;
    out->interface = interface;
    memcpy(out->name, about.name, sizeof(out->name));
    return true;
}

bool network_stack_set_ipv4(uint32_t interface, uint32_t address, uint32_t netmask,
                            uint32_t gateway)
{
    if (g_network_ready == 0 || !ethernet_has(interface)) {
        return false;
    }
    ipv4_set_address(interface, address, netmask, gateway);
    return true;
}

uint32_t network_stack_local_ipv4(void)
{
    return ipv4_local_address();
}
