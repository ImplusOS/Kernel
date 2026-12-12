#include "ipv4.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "Network/arp/ARP.h"
#include "Network/ethernet/Ethernet.h"
#include "network_utils.h"
#include "Core/sync/Spinlock.h"

#define IPV4_HEADER_BYTES_MIN 20u
#define IPV4_VERSION 4u
#define IPV4_DEFAULT_TTL 64u
#define IPV4_MAX_HANDLERS 16u
#define IPV4_LOOPBACK_ADDR 0x7F000001u      /* 127.0.0.1 */
/* Largest payload sent to ourselves, the same as on the Ethernet. */
#define IPV4_LOOP_MAX_PAYLOAD (1500u - IPV4_HEADER_BYTES_MIN)
/* Packets waiting for ipv4_loopback_deliver(). Far more than the windows of
 * the connections in use fill, as a kick follows every send; past it they are
 * dropped, as a NIC would drop them, and TCP sends them again. */
#define IPV4_LOOP_MAX_QUEUED 2048u

typedef struct {
    uint8_t protocol;
    ipv4_protocol_handler_t handler;
} ipv4_handler_entry_t;

static spinlock_t g_ipv4_lock = {0};
static uint32_t g_ipv4_local_addr = 0;
static uint32_t g_ipv4_subnet_mask = 0;
static uint32_t g_ipv4_gateway = 0;
static uint16_t g_ipv4_next_ident = 1u;
static ipv4_handler_entry_t g_ipv4_handlers[IPV4_MAX_HANDLERS];

typedef struct ipv4_loop_packet {
    struct ipv4_loop_packet *next;
    uint32_t src;
    uint32_t dst;
    uint16_t len;
    uint8_t  protocol;
    uint8_t  payload[];
} ipv4_loop_packet_t;

static spinlock_t g_loop_lock = {0};
static ipv4_loop_packet_t *g_loop_head;
static ipv4_loop_packet_t *g_loop_tail;
static volatile uint32_t g_loop_count;

static inline uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static inline void write_be16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)((value >> 8) & 0xFFu);
    p[1] = (uint8_t)(value & 0xFFu);
}

static inline void write_be32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)((value >> 24) & 0xFFu);
    p[1] = (uint8_t)((value >> 16) & 0xFFu);
    p[2] = (uint8_t)((value >> 8) & 0xFFu);
    p[3] = (uint8_t)(value & 0xFFu);
}

static int ipv4_is_local_destination(uint32_t dst_ipv4_addr)
{
    if (dst_ipv4_addr == 0xFFFFFFFFu) {
        return 1;
    }

    uint32_t local_addr = 0u;
    uint32_t mask = 0u;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);
    local_addr = g_ipv4_local_addr;
    mask = g_ipv4_subnet_mask;
    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);

    if (local_addr == 0u) {
        return 0;
    }

    if (dst_ipv4_addr == local_addr) {
        return 1;
    }

    uint32_t subnet_broadcast = (local_addr & mask) | (~mask);
    if (dst_ipv4_addr == subnet_broadcast) {
        return 1;
    }

    return 0;
}

static void ipv4_dispatch(uint32_t src_ip, uint32_t dst_ip, uint8_t protocol,
                          const uint8_t *l4_payload, uint16_t l4_len);

static void ipv4_on_ethernet(const uint8_t src_mac[6],
                             const uint8_t dst_mac[6],
                             const uint8_t *payload,
                             uint16_t payload_len)
{
    (void)src_mac;
    (void)dst_mac;

    if (payload == NULL || payload_len < IPV4_HEADER_BYTES_MIN) {
        return;
    }

    uint8_t version = (uint8_t)((payload[0] >> 4) & 0x0Fu);
    uint8_t ihl_words = (uint8_t)(payload[0] & 0x0Fu);
    uint16_t header_bytes = (uint16_t)ihl_words * 4u;

    if (version != IPV4_VERSION || ihl_words < 5u || header_bytes > payload_len) {
        return;
    }

    uint16_t total_len = read_be16(payload + 2u);
    if (total_len < header_bytes || total_len > payload_len) {
        return;
    }

    uint16_t frag_field = read_be16(payload + 6u);
    if ((frag_field & 0x1FFFu) != 0u || (frag_field & 0x2000u) != 0u) {
        return;
    }

    if (net_checksum16(payload, header_bytes) != 0u) {
        return;
    }

    uint32_t src_ip = read_be32(payload + 12u);
    uint32_t dst_ip = read_be32(payload + 16u);

    /* Loopback addresses never appear on a wire (RFC 1122 3.2.1.3): someone
     * on the network would be posing as a program on this machine. */
    if ((src_ip >> 24) == 127u || !ipv4_is_local_destination(dst_ip)) {
        return;
    }

    ipv4_dispatch(src_ip, dst_ip, payload[9], payload + header_bytes,
                  (uint16_t)(total_len - header_bytes));
}

/* To the handler registered for `protocol`, if there is one. */
static void ipv4_dispatch(uint32_t src_ip, uint32_t dst_ip, uint8_t protocol,
                          const uint8_t *l4_payload, uint16_t l4_len)
{
    ipv4_protocol_handler_t handler = NULL;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);

    for (uint32_t i = 0; i < IPV4_MAX_HANDLERS; ++i) {
        if (g_ipv4_handlers[i].handler != NULL && g_ipv4_handlers[i].protocol == protocol) {
            handler = g_ipv4_handlers[i].handler;
            break;
        }
    }

    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);

    if (handler != NULL) {
        handler(src_ip, dst_ip, l4_payload, l4_len);
    }
}

void ipv4_init(uint32_t local_ipv4_addr,
               uint32_t subnet_mask,
               uint32_t gateway_ipv4_addr)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);

    memset(g_ipv4_handlers, 0, sizeof(g_ipv4_handlers));
    g_ipv4_local_addr = local_ipv4_addr;
    g_ipv4_subnet_mask = subnet_mask;
    g_ipv4_gateway = gateway_ipv4_addr;
    g_ipv4_next_ident = 1u;

    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);

    (void)ethernet_register_handler(ETHERNET_TYPE_IPV4, ipv4_on_ethernet);
    arp_set_local_ipv4(local_ipv4_addr);
}

void ipv4_set_address(uint32_t local_ipv4_addr,
                      uint32_t subnet_mask,
                      uint32_t gateway_ipv4_addr)
{
    /* Changes only the address. ipv4_init() also clears the protocol table,
     * and DHCP used to call it on ACK: UDP, TCP and ICMP were unregistered
     * the moment the lease arrived, so every IPv4 packet received for the
     * rest of the session was dropped -- DNS answers and TCP handshakes
     * reached the NIC and went nowhere. */
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);
    g_ipv4_local_addr = local_ipv4_addr;
    g_ipv4_subnet_mask = subnet_mask;
    g_ipv4_gateway = gateway_ipv4_addr;
    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);

    arp_set_local_ipv4(local_ipv4_addr);
}

uint32_t ipv4_subnet_mask(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);
    uint32_t mask = g_ipv4_subnet_mask;
    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);
    return mask;
}

uint32_t ipv4_gateway(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);
    uint32_t gw = g_ipv4_gateway;
    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);
    return gw;
}

uint32_t ipv4_local_address(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);
    uint32_t local = g_ipv4_local_addr;
    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);
    return local;
}

bool ipv4_is_loopback(uint32_t dst_ipv4_addr)
{
    if ((dst_ipv4_addr >> 24) == 127u) {
        return true;
    }
    return dst_ipv4_addr != 0u && dst_ipv4_addr == ipv4_local_address();
}

uint32_t ipv4_source_for(uint32_t dst_ipv4_addr)
{
    return (dst_ipv4_addr >> 24) == 127u ? IPV4_LOOPBACK_ADDR
                                         : ipv4_local_address();
}

/* There was no loopback at all: a packet for 127.0.0.1 went to the gateway,
 * and two programs on this machine could not talk over TCP. The Steam client
 * is two such programs -- its interface, in steamwebhelper, reaches the
 * client through ws://127.0.0.1:<port>/. */
static bool ipv4_loopback_queue(uint32_t src_ip, uint32_t dst_ip,
                                uint8_t protocol, const void *payload,
                                uint16_t payload_len)
{
    if (payload_len > IPV4_LOOP_MAX_PAYLOAD ||
        __atomic_load_n(&g_loop_count, __ATOMIC_RELAXED) >= IPV4_LOOP_MAX_QUEUED) {
        return false;
    }
    /* malloc() takes only the heap's own, innermost lock: fine with the TCP
     * table locked or in the timer interrupt (a retransmission). */
    ipv4_loop_packet_t *p = malloc(sizeof(*p) + payload_len);
    if (p == NULL) {
        return false;
    }
    p->next = NULL;
    p->src = src_ip;
    p->dst = dst_ip;
    p->len = payload_len;
    p->protocol = protocol;
    if (payload_len != 0u) {
        memcpy(p->payload, payload, payload_len);
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_loop_lock);
    if (g_loop_tail != NULL) {
        g_loop_tail->next = p;
    } else {
        g_loop_head = p;
    }
    g_loop_tail = p;
    __atomic_add_fetch(&g_loop_count, 1u, __ATOMIC_RELEASE);
    spinlock_unlock(&g_loop_lock);
    irq_restore(irq_flags);
    return true;
}

bool ipv4_loopback_pending(void)
{
    return __atomic_load_n(&g_loop_count, __ATOMIC_ACQUIRE) != 0u;
}

void ipv4_loopback_deliver(void)
{
    /* Answers (ACKs) join the queue while it is worked off and are delivered
     * by the same loop. Bounded so that programs that keep sending cannot
     * hold one CPU here; what is left is for the next poll. */
    for (uint32_t n = 0; n < IPV4_LOOP_MAX_QUEUED; ++n) {
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&g_loop_lock);
        ipv4_loop_packet_t *p = g_loop_head;
        if (p != NULL) {
            g_loop_head = p->next;
            if (g_loop_head == NULL) {
                g_loop_tail = NULL;
            }
            __atomic_sub_fetch(&g_loop_count, 1u, __ATOMIC_RELEASE);
        }
        spinlock_unlock(&g_loop_lock);
        irq_restore(irq_flags);
        if (p == NULL) {
            return;
        }
        ipv4_dispatch(p->src, p->dst, p->protocol, p->payload, p->len);
        free(p);
    }
}

bool ipv4_register_protocol(uint8_t protocol, ipv4_protocol_handler_t handler)
{
    if (handler == NULL) {
        return false;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);

    for (uint32_t i = 0; i < IPV4_MAX_HANDLERS; ++i) {
        if (g_ipv4_handlers[i].handler == handler && g_ipv4_handlers[i].protocol == protocol) {
            spinlock_unlock(&g_ipv4_lock);
            irq_restore(irq_flags);
            return true;
        }
    }

    for (uint32_t i = 0; i < IPV4_MAX_HANDLERS; ++i) {
        if (g_ipv4_handlers[i].handler == NULL) {
            g_ipv4_handlers[i].protocol = protocol;
            g_ipv4_handlers[i].handler = handler;
            spinlock_unlock(&g_ipv4_lock);
            irq_restore(irq_flags);
            return true;
        }
    }

    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);
    return false;
}

bool ipv4_send(uint32_t dst_ipv4_addr,
               uint8_t protocol,
               const void *payload,
               uint16_t payload_len)
{
    return ipv4_send_from(IPV4_SRC_LOCAL, dst_ipv4_addr, protocol,
                          payload, payload_len);
}

bool ipv4_send_from(uint64_t src_ipv4_addr,
                    uint32_t dst_ipv4_addr,
                    uint8_t protocol,
                    const void *payload,
                    uint16_t payload_len)
{
    if ((payload == NULL && payload_len != 0u) || dst_ipv4_addr == 0u) {
        return false;
    }

    if (ipv4_is_loopback(dst_ipv4_addr)) {
        return ipv4_loopback_queue(src_ipv4_addr == IPV4_SRC_LOCAL
                                       ? ipv4_source_for(dst_ipv4_addr)
                                       : (uint32_t)src_ipv4_addr,
                                   dst_ipv4_addr, protocol, payload,
                                   payload_len);
    }

    uint8_t dst_mac[6];
    memset(dst_mac, 0, sizeof(dst_mac));

    uint32_t local_ip = 0u;
    uint32_t mask = 0u;
    uint32_t gateway = 0u;
    uint16_t ident = 0u;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_ipv4_lock);

    local_ip = g_ipv4_local_addr;
    mask = g_ipv4_subnet_mask;
    gateway = g_ipv4_gateway;
    ident = g_ipv4_next_ident++;

    spinlock_unlock(&g_ipv4_lock);
    irq_restore(irq_flags);

    /* A source given explicitly is only allowed to differ from the
     * configured address for a limited broadcast: DHCP, before it has a
     * lease, sends from 0.0.0.0 (RFC 2131 4.1). */
    uint32_t src_ip = local_ip;
    if (src_ipv4_addr != IPV4_SRC_LOCAL) {
        if (dst_ipv4_addr != 0xFFFFFFFFu &&
            (uint32_t)src_ipv4_addr != local_ip) {
            return false;
        }
        src_ip = (uint32_t)src_ipv4_addr;
    } else if (local_ip == 0u) {
        return false;
    }

    if (dst_ipv4_addr == 0xFFFFFFFFu) {
        memset(dst_mac, 0xFF, sizeof(dst_mac));
    } else {
        uint32_t next_hop = dst_ipv4_addr;
        if ((dst_ipv4_addr & mask) != (local_ip & mask) && gateway != 0u) {
            next_hop = gateway;
        }

        if (!arp_resolve(next_hop, dst_mac, 1000u)) {
            return false;
        }
    }

    uint32_t total_len32 = (uint32_t)IPV4_HEADER_BYTES_MIN + (uint32_t)payload_len;
    if (total_len32 > 1500u || total_len32 > 0xFFFFu) {
        return false;
    }
    uint16_t total_len = (uint16_t)total_len32;

    uint8_t packet[1520];
    memset(packet, 0, sizeof(packet));

    packet[0] = (uint8_t)((IPV4_VERSION << 4) | 5u);
    packet[1] = 0u;
    write_be16(packet + 2u, total_len);
    write_be16(packet + 4u, ident);
    write_be16(packet + 6u, 0x4000u);
    packet[8] = IPV4_DEFAULT_TTL;
    packet[9] = protocol;
    write_be16(packet + 10u, 0u);
    write_be32(packet + 12u, src_ip);
    write_be32(packet + 16u, dst_ipv4_addr);

    uint16_t header_checksum = net_checksum16(packet, IPV4_HEADER_BYTES_MIN);
    write_be16(packet + 10u, header_checksum);

    if (payload_len > 0u) {
        memcpy(packet + IPV4_HEADER_BYTES_MIN, payload, payload_len);
    }

    return ethernet_send(ETHERNET_TYPE_IPV4, dst_mac, packet, total_len);
}

void ipv4_process_timer(void)
{
    arp_process_timer();
}
