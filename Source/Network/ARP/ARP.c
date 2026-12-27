#include "ARP.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "Network/Ethernet/Ethernet.h"
#include "Network/Interface.h"
#include "Network/NetworkErrors.h"
#include "Network/NetworkUtils.h"
#include "Network/TCP/TCP.h"
#include "Network/UDP/UDP.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Timer/Timer.h"
#include "Debug/Serial/Serial.h"

#define ARP_HTYPE_ETHERNET 1u
#define ARP_PTYPE_IPV4     0x0800u
#define ARP_HLEN_ETHERNET  6u
#define ARP_PLEN_IPV4      4u
#define ARP_OP_REQUEST     1u
#define ARP_OP_REPLY       2u

#define ARP_ENTRY_TTL_SECONDS 300u

#define ARP_ENTRY_STALE_GRACE_SECONDS 60u

#define ARP_SEARCHES_MAX 32u
#define ARP_SEARCH_PACKETS_MAX 48u
#define ARP_SEARCH_REQUESTS_MAX 3u
#define ARP_SEARCH_INTERVAL_MS 1000u
#define ARP_IPV4_HEADER_BYTES 20u

typedef struct __attribute__((packed)) {
    uint16_t htype;
    uint16_t ptype;
    uint8_t hlen;
    uint8_t plen;
    uint16_t oper;
    uint8_t sha[6];
    uint32_t spa;
    uint8_t tha[6];
    uint32_t tpa;
} arp_packet_t;

typedef struct {
    uint8_t valid;
    uint8_t mac[6];
    uint32_t interface;
    uint32_t ipv4_addr;
    uint64_t last_updated_tick;
    uint64_t last_probe_tick;
} arp_entry_t;

typedef struct arp_waiting {
    struct arp_waiting *next;
    uint16_t length;
    uint8_t  packet[];
} arp_waiting_t;

typedef struct {
    uint32_t       interface;
    uint32_t       address;
    uint32_t       requests;
    uint32_t       count;
    uint64_t       asked_ms;
    arp_waiting_t *first;
} arp_search_t;

static spinlock_t g_arp_lock = {0};
static arp_search_t g_searches[ARP_SEARCHES_MAX];
static arp_entry_t g_arp_table[ARP_TABLE_MAX_ENTRIES];

static uint64_t now_ms(void)
{
    return timer_monotonic_ns() / 1000000ull;
}

static uint32_t own_address(uint32_t interface)
{
    interface_t about;
    return interface_get(interface, &about) ? about.address : 0u;
}

static arp_waiting_t *take_search_locked(uint32_t interface, uint32_t address)
{
    for (uint32_t i = 0u; address != 0u && i < ARP_SEARCHES_MAX; ++i) {
        if (g_searches[i].address == address && g_searches[i].interface == interface) {
            arp_waiting_t *waiting = g_searches[i].first;
            g_searches[i] = (arp_search_t){ 0 };
            return waiting;
        }
    }
    return NULL;
}

static void send_waiting(uint32_t interface, arp_waiting_t *waiting, const uint8_t mac[6])
{
    while (waiting != NULL) {
        arp_waiting_t *next = waiting->next;
        (void)ethernet_send(interface, ETHERNET_TYPE_IPV4, mac, waiting->packet, waiting->length);
        free(waiting);
        waiting = next;
    }
}

static uint16_t packet_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void report_unreachable(arp_waiting_t *waiting)
{
    while (waiting != NULL) {
        arp_waiting_t *next = waiting->next;
        const uint8_t *header = waiting->packet;
        const uint8_t *ports = header + ARP_IPV4_HEADER_BYTES;
        if (waiting->length >= ARP_IPV4_HEADER_BYTES + 4u) {
            const uint32_t remote = ((uint32_t)packet_be16(header + 16) << 16) |
                                    packet_be16(header + 18);
            if (header[9] == TCP_PROTOCOL_NUMBER) {
                tcp_on_unreachable(remote, packet_be16(ports + 2), packet_be16(ports),
                                   NET_EHOSTUNREACH, 0u);
            } else if (header[9] == UDP_PROTOCOL_NUMBER) {
                udp_on_unreachable(remote, packet_be16(ports + 2), packet_be16(ports),
                                   NET_EHOSTUNREACH);
            }
        }
        free(waiting);
        waiting = next;
    }
}

static arp_search_t *search_for_locked(uint32_t interface, uint32_t address, bool *fresh)
{
    arp_search_t *empty = NULL;
    for (uint32_t i = 0u; i < ARP_SEARCHES_MAX; ++i) {
        if (g_searches[i].address == address && g_searches[i].interface == interface) {
            *fresh = false;
            return &g_searches[i];
        }
        if (g_searches[i].address == 0u && empty == NULL) {
            empty = &g_searches[i];
        }
    }
    *fresh = true;
    return empty;
}

bool arp_send_packet(uint32_t interface, uint32_t next_hop, const void *packet, uint16_t length)
{
    uint8_t mac[6];
    if (arp_lookup(interface, next_hop, mac)) {
        return ethernet_send(interface, ETHERNET_TYPE_IPV4, mac, packet, length);
    }
    arp_waiting_t *waiting = malloc(sizeof(*waiting) + length);
    if (waiting == NULL) {
        return false;
    }
    waiting->next = NULL;
    waiting->length = length;
    memcpy(waiting->packet, packet, length);

    bool fresh = false;
    arp_waiting_t *dropped = NULL;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_arp_lock);
    arp_search_t *search = search_for_locked(interface, next_hop, &fresh);
    if (search == NULL) {
        dropped = waiting;
    } else {
        if (fresh) {
            *search = (arp_search_t){
                .interface = interface, .address = next_hop, .requests = 1u, .asked_ms = now_ms(),
            };
        }
        arp_waiting_t **link = &search->first;
        while (*link != NULL) {
            link = &(*link)->next;
        }
        *link = waiting;
        if (++search->count > ARP_SEARCH_PACKETS_MAX) {
            dropped = search->first;
            search->first = dropped->next;
            --search->count;
        }
    }
    spinlock_unlock(&g_arp_lock);
    irq_restore(irq_flags);
    free(dropped);

    if (search != NULL && arp_lookup(interface, next_hop, mac)) {
        const uint64_t again = irq_save_disable();
        spinlock_lock(&g_arp_lock);
        waiting = take_search_locked(interface, next_hop);
        spinlock_unlock(&g_arp_lock);
        irq_restore(again);
        send_waiting(interface, waiting, mac);
    } else if (search != NULL && fresh) {
        (void)arp_send_request(interface, next_hop);
    }
    return search != NULL;
}

static void repeat_searches(void)
{
    uint32_t ask[ARP_SEARCHES_MAX];
    uint32_t ask_on[ARP_SEARCHES_MAX];
    uint32_t ask_count = 0u;
    arp_waiting_t *failed[ARP_SEARCHES_MAX];
    uint32_t failed_count = 0u;
    const uint64_t now = now_ms();
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_arp_lock);
    for (uint32_t i = 0u; i < ARP_SEARCHES_MAX; ++i) {
        arp_search_t *search = &g_searches[i];
        if (search->address == 0u || now - search->asked_ms < ARP_SEARCH_INTERVAL_MS) {
            continue;
        }
        if (search->requests >= ARP_SEARCH_REQUESTS_MAX) {
            failed[failed_count++] = take_search_locked(search->interface, search->address);
        } else {
            ++search->requests;
            search->asked_ms = now;
            ask_on[ask_count] = search->interface;
            ask[ask_count++] = search->address;
        }
    }
    spinlock_unlock(&g_arp_lock);
    irq_restore(irq_flags);
    for (uint32_t i = 0u; i < ask_count; ++i) {
        (void)arp_send_request(ask_on[i], ask[i]);
    }
    for (uint32_t i = 0u; i < failed_count; ++i) {
        report_unreachable(failed[i]);
    }
}

static void arp_table_update(uint32_t interface, uint32_t ipv4_addr, const uint8_t mac[6])
{
    if (mac == NULL || ipv4_addr == 0u) {
        return;
    }

    uint64_t now = timer_ticks();

    for (uint32_t i = 0; i < ARP_TABLE_MAX_ENTRIES; ++i) {
        if (g_arp_table[i].valid != 0u && g_arp_table[i].ipv4_addr == ipv4_addr &&
            g_arp_table[i].interface == interface) {
            memcpy(g_arp_table[i].mac, mac, sizeof(g_arp_table[i].mac));
            g_arp_table[i].last_updated_tick = now;
            return;
        }
    }

    uint32_t victim = 0u;
    uint64_t oldest = UINT64_MAX;

    for (uint32_t i = 0; i < ARP_TABLE_MAX_ENTRIES; ++i) {
        if (g_arp_table[i].valid == 0u) {
            victim = i;
            oldest = 0u;
            break;
        }
        if (g_arp_table[i].last_updated_tick < oldest) {
            oldest = g_arp_table[i].last_updated_tick;
            victim = i;
        }
    }

    g_arp_table[victim].valid = 1u;
    g_arp_table[victim].interface = interface;
    g_arp_table[victim].ipv4_addr = ipv4_addr;
    memcpy(g_arp_table[victim].mac, mac, sizeof(g_arp_table[victim].mac));
    g_arp_table[victim].last_updated_tick = now;
}

static void arp_on_ethernet(uint32_t interface,
                            const uint8_t src_mac[6],
                            const uint8_t dst_mac[6],
                            const uint8_t *payload,
                            uint16_t payload_len)
{
    (void)dst_mac;

    if (src_mac == NULL || payload == NULL || payload_len < (uint16_t)sizeof(arp_packet_t)) {
        return;
    }

    const arp_packet_t *packet = (const arp_packet_t *)payload;

    uint16_t htype = net_ntohs(packet->htype);
    uint16_t ptype = net_ntohs(packet->ptype);
    uint16_t oper = net_ntohs(packet->oper);

    if (htype != ARP_HTYPE_ETHERNET ||
        ptype != ARP_PTYPE_IPV4 ||
        packet->hlen != ARP_HLEN_ETHERNET ||
        packet->plen != ARP_PLEN_IPV4) {
        return;
    }

    uint32_t sender_ip = net_ntohl(packet->spa);
    uint32_t target_ip = net_ntohl(packet->tpa);

    const uint32_t local_ip = own_address(interface);

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_arp_lock);

    arp_table_update(interface, sender_ip, packet->sha);
    arp_waiting_t *waiting = take_search_locked(interface, sender_ip);

    spinlock_unlock(&g_arp_lock);
    irq_restore(irq_flags);

    send_waiting(interface, waiting, packet->sha);

    if (oper == ARP_OP_REQUEST && local_ip != 0u && target_ip == local_ip) {
        (void)arp_send_reply(interface, packet->sha, sender_ip);
    }
}

void arp_init(void)
{
    (void)ethernet_register_handler(ETHERNET_TYPE_ARP, arp_on_ethernet);
}

void arp_forget(uint32_t interface)
{
    arp_waiting_t *lost[ARP_SEARCHES_MAX];
    uint32_t count = 0u;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_arp_lock);
    for (uint32_t i = 0u; i < ARP_TABLE_MAX_ENTRIES; ++i) {
        if (g_arp_table[i].interface == interface) {
            memset(&g_arp_table[i], 0, sizeof(g_arp_table[i]));
        }
    }
    for (uint32_t i = 0u; i < ARP_SEARCHES_MAX; ++i) {
        if (g_searches[i].address != 0u && g_searches[i].interface == interface) {
            lost[count++] = take_search_locked(interface, g_searches[i].address);
        }
    }
    spinlock_unlock(&g_arp_lock);
    irq_restore(irq_flags);
    for (uint32_t i = 0u; i < count; ++i) {
        report_unreachable(lost[i]);
    }
}

bool arp_lookup(uint32_t interface, uint32_t ipv4_addr, uint8_t mac_out[6])
{
    if (mac_out == NULL || ipv4_addr == 0u) {
        return false;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_arp_lock);

    for (uint32_t i = 0; i < ARP_TABLE_MAX_ENTRIES; ++i) {
        if (g_arp_table[i].valid != 0u && g_arp_table[i].ipv4_addr == ipv4_addr &&
            g_arp_table[i].interface == interface) {
            memcpy(mac_out, g_arp_table[i].mac, 6u);
            spinlock_unlock(&g_arp_lock);
            irq_restore(irq_flags);
            return true;
        }
    }

    spinlock_unlock(&g_arp_lock);
    irq_restore(irq_flags);
    return false;
}

bool arp_send_request(uint32_t interface, uint32_t target_ipv4_addr)
{
    if (target_ipv4_addr == 0u) {
        return false;
    }

    uint8_t local_mac[6];
    const uint32_t local_ip = own_address(interface);
    if (local_ip == 0u || !ethernet_get_mac(interface, local_mac)) {
        return false;
    }

    arp_packet_t packet;
    memset(&packet, 0, sizeof(packet));

    packet.htype = net_htons(ARP_HTYPE_ETHERNET);
    packet.ptype = net_htons(ARP_PTYPE_IPV4);
    packet.hlen = ARP_HLEN_ETHERNET;
    packet.plen = ARP_PLEN_IPV4;
    packet.oper = net_htons(ARP_OP_REQUEST);
    memcpy(packet.sha, local_mac, sizeof(packet.sha));
    packet.spa = net_htonl(local_ip);
    memset(packet.tha, 0, sizeof(packet.tha));
    packet.tpa = net_htonl(target_ipv4_addr);

    static const uint8_t k_broadcast_mac[6] = {
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu
    };

    return ethernet_send(interface, ETHERNET_TYPE_ARP,
                         k_broadcast_mac,
                         &packet,
                         (uint16_t)sizeof(packet));
}

bool arp_send_reply(uint32_t interface, const uint8_t target_mac[6], uint32_t target_ipv4_addr)
{
    if (target_mac == NULL || target_ipv4_addr == 0u) {
        return false;
    }

    uint8_t local_mac[6];
    const uint32_t local_ip = own_address(interface);
    if (local_ip == 0u || !ethernet_get_mac(interface, local_mac)) {
        return false;
    }

    arp_packet_t packet;
    memset(&packet, 0, sizeof(packet));

    packet.htype = net_htons(ARP_HTYPE_ETHERNET);
    packet.ptype = net_htons(ARP_PTYPE_IPV4);
    packet.hlen = ARP_HLEN_ETHERNET;
    packet.plen = ARP_PLEN_IPV4;
    packet.oper = net_htons(ARP_OP_REPLY);
    memcpy(packet.sha, local_mac, sizeof(packet.sha));
    packet.spa = net_htonl(local_ip);
    memcpy(packet.tha, target_mac, sizeof(packet.tha));
    packet.tpa = net_htonl(target_ipv4_addr);

    return ethernet_send(interface, ETHERNET_TYPE_ARP,
                         target_mac,
                         &packet,
                         (uint16_t)sizeof(packet));
}

void arp_process_timer(void)
{
    repeat_searches();
    uint32_t hz = timer_hz();
    if (hz == 0u) {
        hz = 60u;
    }

    uint64_t ttl_ticks = (uint64_t)ARP_ENTRY_TTL_SECONDS * (uint64_t)hz;
    uint64_t grace_ticks = (uint64_t)ARP_ENTRY_STALE_GRACE_SECONDS * (uint64_t)hz;
    uint64_t now = timer_ticks();
    uint32_t probe[8];
    uint32_t probe_on[8];
    uint32_t probe_count = 0u;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_arp_lock);

    for (uint32_t i = 0; i < ARP_TABLE_MAX_ENTRIES; ++i) {
        arp_entry_t *e = &g_arp_table[i];
        if (e->valid == 0u) {
            continue;
        }
        uint64_t age = now - e->last_updated_tick;
        if (age > ttl_ticks + grace_ticks) {
            e->valid = 0u;
            e->ipv4_addr = 0u;
            memset(e->mac, 0, sizeof(e->mac));
            e->last_updated_tick = 0u;
            e->last_probe_tick = 0u;
        } else if (age > ttl_ticks &&
                   (now - e->last_probe_tick) >= (uint64_t)hz &&
                   probe_count < 8u) {

            e->last_probe_tick = now;
            probe_on[probe_count] = e->interface;
            probe[probe_count++] = e->ipv4_addr;
        }
    }

    spinlock_unlock(&g_arp_lock);
    irq_restore(irq_flags);

    for (uint32_t i = 0; i < probe_count; ++i) {
        (void)arp_send_request(probe_on[i], probe[i]);
    }
}
