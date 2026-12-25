#include "network_main.h"
#include "network_utils.h"

#include "kernel/config.h"
#include "Drivers/Module/DriverManager.h"
#include "Drivers/Module/NetworkBuiltinDrivers.h"
#include "Network/ethernet/Ethernet.h"
#include "ipv4.h"
#include "Network/tcp/TCP.h"
#include "Core/timer/Timer.h"

#include <string.h>

static int g_network_ready = 0;
static uint32_t g_timer_ticks_for_aging = 0u;

 




static bool g_link_was_up = false;
static volatile uint32_t g_link_generation = 0u;

bool network_stack_init(void)
{
    if (g_network_ready != 0) {
        return true;
    }

     



    if (!network_builtin_drivers_init_all()) {
        return false;
    }

    g_timer_ticks_for_aging = 0u;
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
        }
        ipv4_loopback_deliver();
        tcp_rx_batch_end();
        __atomic_store_n(&g_poll_busy, 0u, __ATOMIC_SEQ_CST);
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
    if (ipv4_loopback_pending()) {
        network_stack_receive(false);
    }
}

 






#define NETWORK_SYSCALL_POLL_NS 100000ULL  

bool network_stack_poll_due(void)
{
    if (g_network_ready == 0) {
        return false;
    }
    if (ipv4_loopback_pending()) {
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

void network_stack_on_timer_tick(void)
{
    if (g_network_ready == 0) {
        return;
    }

    driver_manager_nic_schedule_poll();

    g_timer_ticks_for_aging++;
    if (g_timer_ticks_for_aging >= 60u) {
        g_timer_ticks_for_aging = 0u;
        ipv4_process_timer();
        tcp_process_timer();
    }

    bool link_up = driver_manager_nic_is_ready();
    if (link_up && !g_link_was_up) {
        __atomic_add_fetch(&g_link_generation, 1u, __ATOMIC_RELEASE);
    }
    g_link_was_up = link_up;
}

void network_stack_get_link(network_link_info_t *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (g_network_ready == 0) {
        return;
    }
    out->generation = __atomic_load_n(&g_link_generation, __ATOMIC_ACQUIRE);
    out->up = driver_manager_nic_is_ready() ? 1u : 0u;
    ethernet_get_local_mac(out->mac);
    out->ipv4 = ipv4_local_address();
    out->netmask = ipv4_subnet_mask();
    out->gateway = ipv4_gateway();
}

bool network_stack_set_ipv4(uint32_t address, uint32_t netmask,
                            uint32_t gateway)
{
    if (g_network_ready == 0) {
        return false;
    }
    ipv4_set_address(address, netmask, gateway);
    return true;
}

uint32_t network_stack_local_ipv4(void)
{
    return ipv4_local_address();
}
