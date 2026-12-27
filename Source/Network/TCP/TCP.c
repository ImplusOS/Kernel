#include "TCP.h"
#include "Core/Syscall/Poll_Wait.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Network/IPv4.h"
#include "Network/Firewall.h"
#include "Network/IPv6/IPv6.h"
#include "Network/NetworkErrors.h"
#include "Network/NetworkUtils.h"
#include "Core/Random/Random.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Timer/Timer.h"
#include "Crypto/Crypto.h"
#include "Debug/Serial/Serial.h"

#define TCP_HEADER_BYTES_MIN 20u
#define TCP_MAX_PAYLOAD      1460u

typedef struct __attribute__((packed)) {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t  data_offset_reserved;
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent_ptr;
} tcp_header_t;

static spinlock_t g_tcp_lock = {0};
static tcp_connection_t g_tcp_connections[TCP_MAX_CONNECTIONS];

static uint32_t g_tcp_live;

static uint64_t tcp_now_ms(void)
{
    return timer_monotonic_ns() / 1000000ull;
}

void tcp_options_init(tcp_options_t *options)
{
    memset(options, 0, sizeof(*options));
    options->syn_retries = (uint8_t)TCP_SYN_RETRIES;
    options->keep_idle_s = TCP_KEEP_IDLE_S;
    options->keep_interval_s = TCP_KEEP_INTERVAL_S;
    options->keep_count = TCP_KEEP_COUNT;
    options->receive_low = 1u;
}

static volatile uint32_t g_rx_batch_active = 0u;
static volatile uint32_t g_rx_batch_notify = 0u;

static void tcp_wake_pollers(void)
{
    if (__atomic_load_n(&g_rx_batch_active, __ATOMIC_SEQ_CST) != 0u) {
        __atomic_store_n(&g_rx_batch_notify, 1u, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&g_rx_batch_active, __ATOMIC_SEQ_CST) != 0u) {
            return;
        }

        if (__atomic_exchange_n(&g_rx_batch_notify, 0u, __ATOMIC_SEQ_CST) == 0u) {
            return;
        }
    }
    poll_wait_notify();
}

void tcp_rx_batch_begin(void)
{
    __atomic_store_n(&g_rx_batch_active, 1u, __ATOMIC_SEQ_CST);
}

static void tcp_ack_batch_flush(void);

void tcp_rx_batch_end(void)
{
    tcp_ack_batch_flush();
    __atomic_store_n(&g_rx_batch_active, 0u, __ATOMIC_SEQ_CST);
    if (__atomic_exchange_n(&g_rx_batch_notify, 0u, __ATOMIC_SEQ_CST) != 0u) {
        poll_wait_notify();
    }
}

static uint8_t g_tcp_isn_key[32];
static uint8_t g_tcp_isn_key_ready;

static uint32_t g_tcp_high_water;

static uint16_t g_tcp_next_ephemeral_port = 49152u;

static inline uint16_t tcp_read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t tcp_read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

static inline void tcp_write_be16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)((value >> 8) & 0xFFu);
    p[1] = (uint8_t)(value & 0xFFu);
}

static inline void tcp_write_be32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)((value >> 24) & 0xFFu);
    p[1] = (uint8_t)((value >> 16) & 0xFFu);
    p[2] = (uint8_t)((value >> 8)  & 0xFFu);
    p[3] = (uint8_t)(value & 0xFFu);
}

static uint32_t tcp_generate_isn(uint32_t local_ip, uint16_t local_port,
                                 uint32_t remote_ip, uint16_t remote_port)
{
    if (g_tcp_isn_key_ready == 0u) {
        kernel_random_bytes(g_tcp_isn_key, sizeof(g_tcp_isn_key));
        g_tcp_isn_key_ready = 1u;
    }
    uint8_t material[12u + sizeof(g_tcp_isn_key)];
    tcp_write_be32(material + 0, local_ip);
    tcp_write_be32(material + 4, remote_ip);
    tcp_write_be16(material + 8, local_port);
    tcp_write_be16(material + 10, remote_port);
    memcpy(material + 12, g_tcp_isn_key, sizeof(g_tcp_isn_key));
    uint8_t digest[32];
    crypto_sha256(material, sizeof(material), digest);
    uint32_t clock = (uint32_t)(timer_monotonic_ns() / 4000u);
    return clock + tcp_read_be32(digest);
}

static uint16_t tcp_checksum(uint32_t src_ip, uint32_t dst_ip,
                             const uint8_t *tcp_segment, uint16_t tcp_len)
{
    const uint32_t pseudo = net_sum_pseudo(src_ip, dst_ip, TCP_PROTOCOL_NUMBER,
                                           tcp_len);
    return net_sum_finish(net_sum_bytes(pseudo, tcp_segment, tcp_len));
}

#define TCP_OPT_MSS_BYTES 4u
#define TCP_OPT_SYN_BYTES 12u
#define TCP_OPT_MAX_BYTES 36u
#define TCP_SACK_BLOCKS   4u

#define TCP_DEFAULT_PEER_MSS 536u

#define TCP_MIN_PEER_MSS     88u

static bool tcp_send_segment_opts(uint32_t src_ip, uint32_t dst_ip,
                                  uint16_t src_port, uint16_t dst_port,
                                  uint32_t seq, uint32_t ack,
                                  uint8_t flags, uint16_t window,
                                  const uint8_t *opts, uint8_t opts_len,
                                  const void *data, uint16_t data_len,
                                  const tcp_options_t *options)
{
    uint16_t header_len = (uint16_t)(TCP_HEADER_BYTES_MIN + opts_len);
    uint16_t total_len = (uint16_t)(header_len + data_len);
    uint8_t segment[TCP_HEADER_BYTES_MIN + TCP_OPT_MAX_BYTES + TCP_MAX_PAYLOAD];

    if ((opts_len & 3u) != 0u) return false;

    if (total_len > sizeof(segment)) return false;
    memset(segment, 0, header_len);

    tcp_write_be16(segment + 0, src_port);
    tcp_write_be16(segment + 2, dst_port);
    tcp_write_be32(segment + 4, seq);
    tcp_write_be32(segment + 8, ack);
    segment[12] = (uint8_t)((header_len / 4u) << 4);
    segment[13] = flags;
    tcp_write_be16(segment + 14, window);
    tcp_write_be16(segment + 16, 0u);
    tcp_write_be16(segment + 18, 0u);

    if (opts_len > 0u && opts != NULL) {
        memcpy(segment + TCP_HEADER_BYTES_MIN, opts, opts_len);
    }
    if (data_len > 0u && data != NULL) {
        memcpy(segment + header_len, data, data_len);
    }

    const uint8_t interface = options != NULL ? options->interface : 0u;
    if (src_ip == 0u) src_ip = ipv4_source_on(dst_ip, interface);
    uint16_t cksum = tcp_checksum(src_ip, dst_ip, segment, total_len);
    if (cksum == 0u) cksum = 0xFFFFu;
    tcp_write_be16(segment + 16, cksum);

    const ipv4_send_options_t how = {
        .ttl = options != NULL ? options->ttl : 0u,
        .tos = options != NULL ? options->tos : 0u,
        .dont_fragment = 1u,
        .interface = interface,
    };
    return ipv4_send_packet(src_ip, dst_ip, TCP_PROTOCOL_NUMBER, &how, segment,
                            total_len) == 0;
}

static bool tcp_send_segment(uint32_t src_ip, uint32_t dst_ip,
                             uint16_t src_port, uint16_t dst_port,
                             uint32_t seq, uint32_t ack,
                             uint8_t flags, uint16_t window,
                             const void *data, uint16_t data_len)
{
    return tcp_send_segment_opts(src_ip, dst_ip, src_port, dst_port, seq, ack,
                                 flags, window, NULL, 0u, data, data_len, NULL);
}

static uint32_t tcp_header_overhead(uint32_t remote_ip)
{
    return TCP_HEADER_BYTES_MIN + (net_address_is_v6(remote_ip) ? IPV6_HEADER_BYTES
                                                                : 20u);
}

static uint16_t tcp_largest_segment(uint32_t remote_ip, uint32_t interface)
{
    const uint32_t mtu = ipv4_mtu_to(remote_ip, interface);
    const uint32_t overhead = tcp_header_overhead(remote_ip);
    return mtu > overhead + TCP_MIN_PEER_MSS ? (uint16_t)(mtu - overhead)
                                             : (uint16_t)TCP_MIN_PEER_MSS;
}

static bool tcp_send_syn(const tcp_connection_t *c, uint32_t ack, uint8_t flags)
{
    const uint32_t mss = c->options.mss != 0u ? c->options.mss
                                              : tcp_largest_segment(c->remote_ip,
                                                                    c->options.interface);
    uint8_t opts[TCP_OPT_SYN_BYTES] = {
        2u, 4u, (uint8_t)(mss >> 8), (uint8_t)(mss & 0xFFu),
        1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
    };
    const int answer = (flags & TCP_FLAG_ACK) != 0u;
    if (!answer || c->rcv_wnd_shift != 0u) {
        opts[5] = 3u;
        opts[6] = 3u;
        opts[7] = (uint8_t)TCP_RECV_WND_SHIFT;
    }
    if (!answer || c->sack_ok != 0u) {
        opts[10] = 4u;
        opts[11] = 2u;
    }
    return tcp_send_segment_opts(c->local_ip, c->remote_ip,
                                 c->local_port, c->remote_port,
                                 c->iss, ack, flags,
                                 (uint16_t)c->rcv_wnd,
                                 opts, TCP_OPT_SYN_BYTES, NULL, 0u,
                                 &c->options);
}

typedef struct {
    uint16_t mss;
    uint8_t  has_wscale;
    uint8_t  wscale;
    uint8_t  sack_ok;
} tcp_syn_options_t;

static tcp_syn_options_t tcp_syn_options(const uint8_t *tcp, uint16_t hdr_bytes)
{
    tcp_syn_options_t out = { TCP_DEFAULT_PEER_MSS, 0u, 0u, 0u };
    uint16_t o = TCP_HEADER_BYTES_MIN;
    while (o < hdr_bytes) {
        uint8_t kind = tcp[o];
        if (kind == 0u) break;
        if (kind == 1u) { ++o; continue; }
        if ((uint16_t)(o + 1u) >= hdr_bytes) break;
        uint8_t len = tcp[o + 1u];
        if (len < 2u || (uint16_t)(o + len) > hdr_bytes) break;
        if (kind == 2u && len == 4u) {
            out.mss = (uint16_t)(((uint16_t)tcp[o + 2u] << 8) | tcp[o + 3u]);
        } else if (kind == 3u && len == 3u) {
            out.has_wscale = 1u;
            out.wscale = tcp[o + 2u] > 14u ? 14u : tcp[o + 2u];
        } else if (kind == 4u && len == 2u) {
            out.sack_ok = 1u;
        }
        o = (uint16_t)(o + len);
    }
    if (out.mss > TCP_MAX_SEGMENT_DATA) out.mss = TCP_MAX_SEGMENT_DATA;
    if (out.mss < TCP_MIN_PEER_MSS) out.mss = TCP_MIN_PEER_MSS;
    return out;
}

static void tcp_take_syn_options(tcp_connection_t *c, const uint8_t *tcp,
                                 uint16_t hdr_bytes)
{
    const tcp_syn_options_t o = tcp_syn_options(tcp, hdr_bytes);
    const uint16_t largest = tcp_largest_segment(c->remote_ip, c->options.interface);
    c->snd_mss = o.mss < largest ? o.mss : largest;
    if (c->options.mss != 0u && c->snd_mss > c->options.mss) {
        c->snd_mss = c->options.mss;
    }
    c->sack_ok = o.sack_ok;
    c->snd_wnd_shift = o.has_wscale != 0u ? o.wscale : 0u;
    c->rcv_wnd_shift = o.has_wscale != 0u ? (uint8_t)TCP_RECV_WND_SHIFT : 0u;
}

static bool tcp_send_conn(tcp_connection_t *c, uint32_t seq, uint8_t flags,
                          const void *data, uint16_t data_len)
{
    uint32_t field = c->rcv_wnd >> c->rcv_wnd_shift;
    if (field > 0xFFFFu) field = 0xFFFFu;
    c->rcv_adv_edge = c->rcv_nxt + (field << c->rcv_wnd_shift);
    c->ack_owed = 0u;

    uint8_t opts[TCP_OPT_MAX_BYTES];
    uint8_t opts_len = 0u;
    if (c->ooo_count != 0u && c->sack_ok != 0u && data_len == 0u) {
        const uint32_t first = c->ooo_latest < c->ooo_count ? c->ooo_latest : 0u;
        uint32_t blocks = 0u;
        opts[0] = 1u;
        opts[1] = 1u;
        opts[2] = 5u;
        opts_len = 4u;
        for (uint32_t i = 0; i < c->ooo_count && blocks < TCP_SACK_BLOCKS; ++i) {
            const uint32_t k = (first + i) % c->ooo_count;
            tcp_write_be32(opts + opts_len, c->ooo[k].start);
            tcp_write_be32(opts + opts_len + 4u, c->ooo[k].end);
            opts_len = (uint8_t)(opts_len + 8u);
            ++blocks;
        }
        opts[3] = (uint8_t)(opts_len - 2u);
    }
    return tcp_send_segment_opts(c->local_ip, c->remote_ip,
                                 c->local_port, c->remote_port,
                                 seq, c->rcv_nxt, flags, (uint16_t)field,
                                 opts, opts_len, data, data_len, &c->options);
}

static uint16_t tcp_conn_mss(const tcp_connection_t *c)
{
    const uint16_t largest = tcp_largest_segment(c->remote_ip, c->options.interface);
    return c->snd_mss != 0u && c->snd_mss < largest ? c->snd_mss : largest;
}

static void tcp_send_rst_reply(uint32_t local_ip, uint32_t remote_ip,
                               uint16_t local_port, uint16_t remote_port,
                               uint32_t seg_seq, uint32_t seg_ack,
                               uint8_t seg_flags, uint16_t seg_len)
{
    if ((seg_flags & TCP_FLAG_ACK) != 0u) {
        tcp_send_segment(local_ip, remote_ip, local_port, remote_port,
                         seg_ack, 0u, TCP_FLAG_RST, 0, NULL, 0);
        return;
    }
    uint32_t ack = seg_seq + seg_len;
    if ((seg_flags & TCP_FLAG_SYN) != 0u) ack++;
    if ((seg_flags & TCP_FLAG_FIN) != 0u) ack++;
    tcp_send_segment(local_ip, remote_ip, local_port, remote_port,
                     0u, ack, TCP_FLAG_RST | TCP_FLAG_ACK, 0, NULL, 0);
}

static void tcp_send_ack_locked(tcp_connection_t *c)
{
    (void)tcp_send_conn(c, c->snd_nxt, TCP_FLAG_ACK, NULL, 0);
}

#define TCP_ACK_BATCH 32u
static uint16_t g_ack_batch[TCP_ACK_BATCH];
static uint32_t g_ack_batch_count;

static void tcp_ack_later_locked(tcp_connection_t *c)
{
    if (c->ack_owed != 0u) {
        return;
    }
    if (__atomic_load_n(&g_rx_batch_active, __ATOMIC_SEQ_CST) == 0u ||
        g_ack_batch_count >= TCP_ACK_BATCH) {
        tcp_send_ack_locked(c);
        return;
    }
    c->ack_owed = 1u;
    g_ack_batch[g_ack_batch_count++] = (uint16_t)(c - g_tcp_connections);
}

static void tcp_ack_data_locked(tcp_connection_t *c, int in_order)
{
    if (in_order && c->ooo_count == 0u) {
        tcp_ack_later_locked(c);
    } else {
        tcp_send_ack_locked(c);
    }
}

static void tcp_ack_batch_flush(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);
    for (uint32_t i = 0; i < g_ack_batch_count; ++i) {
        tcp_connection_t *c = &g_tcp_connections[g_ack_batch[i]];
        if (c->in_use != 0u && c->ack_owed != 0u) {
            tcp_send_ack_locked(c);
        }
    }
    g_ack_batch_count = 0u;
    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
}

static int32_t tcp_find_connection(uint32_t local_ip, uint16_t local_port,
                                   uint32_t remote_ip, uint16_t remote_port)
{
    for (uint32_t i = 0; i < TCP_MAX_CONNECTIONS; ++i) {
        if (g_tcp_connections[i].in_use == 0u) continue;
        tcp_connection_t *c = &g_tcp_connections[i];
        if (c->state == TCP_STATE_CLOSED) continue;
        if (c->local_port == local_port && c->remote_port == remote_port &&
            c->remote_ip == remote_ip &&
            (c->local_ip == local_ip || c->local_ip == 0u)) {
            return (int32_t)i;
        }
    }
    return -1;
}

static bool tcp_shares_interface(uint32_t a, uint32_t b)
{
    return a == 0u || b == 0u || a == b;
}

static int32_t tcp_find_listener(uint32_t interface, uint32_t local_ip, uint16_t local_port,
                                 uint32_t remote_ip, uint16_t remote_port)
{
    const uint32_t mixed = ((remote_ip * 2654435761u) ^
                            ((uint32_t)remote_port * 40503u)) >> 8;
    int32_t best = -1;
    uint32_t equals = 0u;
    int best_exact = 0;
    for (uint32_t i = 0; i < TCP_MAX_CONNECTIONS; ++i) {
        const tcp_connection_t *c = &g_tcp_connections[i];
        if (c->in_use == 0u || c->state != TCP_STATE_LISTEN ||
            c->local_port != local_port ||
            (c->options.interface != 0u && c->options.interface != interface) ||
            !net_address_accepts(c->local_ip, local_ip)) {
            continue;
        }
        const int exact = !net_address_is_any(c->local_ip);
        if (best < 0 || (exact && !best_exact)) {
            best = (int32_t)i;
            best_exact = exact;
            equals = 1u;
        } else if (exact == best_exact && mixed % ++equals == 0u) {
            best = (int32_t)i;
        }
    }
    return best;
}

static int tcp_listener_conflicts_locked(uint32_t interface, uint32_t local_ip, uint16_t port,
                                         int shared)
{
    for (uint32_t i = 0; i < TCP_MAX_CONNECTIONS; ++i) {
        const tcp_connection_t *c = &g_tcp_connections[i];
        if (c->in_use != 0u && c->state == TCP_STATE_LISTEN &&
            c->local_port == port &&
            tcp_shares_interface(c->options.interface, interface) &&
            net_address_overlaps(c->local_ip, local_ip) &&
            !(shared && c->listen_shared != 0u)) {
            return 1;
        }
    }
    return 0;
}

int tcp_port_has_listener(uint32_t local_ip, uint16_t port)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);
    const int found = tcp_listener_conflicts_locked(0u, local_ip, port, 0);
    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    return found;
}

static int tcp_local_port_in_use_locked(uint32_t local_ip, uint16_t local_port)
{
    if (local_port == 0u) {
        return 1;
    }

    for (uint32_t i = 0; i < TCP_MAX_CONNECTIONS; ++i) {
        const tcp_connection_t *c = &g_tcp_connections[i];
        if (c->in_use != 0u &&
            c->state != TCP_STATE_CLOSED &&
            c->local_port == local_port &&
            net_address_overlaps(c->local_ip, local_ip)) {
            return 1;
        }
    }
    return 0;
}

static uint16_t tcp_allocate_ephemeral_port_locked(void)
{
    const uint32_t first = 49152u;
    const uint32_t count = 16384u;
    uint32_t start = (uint32_t)g_tcp_next_ephemeral_port - first;

    for (uint32_t attempt = 0u; attempt < count; ++attempt) {
        uint16_t candidate = (uint16_t)(first + ((start + attempt) % count));
        if (!tcp_local_port_in_use_locked(NET_ANY_DUAL, candidate)) {
            g_tcp_next_ephemeral_port = (uint16_t)(candidate == 65535u ?
                                                       first : candidate + 1u);
            return candidate;
        }
    }
    return 0u;
}

int tcp_local_port_in_use(uint32_t local_ip, uint16_t local_port)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);
    int in_use = tcp_local_port_in_use_locked(local_ip, local_port);
    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    return in_use;
}

typedef struct {
    uint8_t *send;
    uint8_t *recv;
} tcp_buffers_t;

static uint32_t tcp_buffer_size(uint32_t asked, uint32_t normal, uint32_t limit)
{
    if (asked == 0u) return normal;
    if (asked < TCP_BUF_MIN) return TCP_BUF_MIN;
    return asked > limit ? limit : asked;
}

static uint32_t tcp_send_size(const tcp_options_t *options)
{
    return tcp_buffer_size(options->send_buffer, TCP_SEND_BUF_SIZE,
                           TCP_SEND_BUF_MAX);
}

static uint32_t tcp_receive_size(const tcp_options_t *options)
{
    return tcp_buffer_size(options->receive_buffer, TCP_RECV_BUF_SIZE,
                           TCP_RECV_BUF_MAX);
}

static tcp_buffers_t tcp_buffers_alloc(const tcp_options_t *options)
{
    tcp_buffers_t b = { (uint8_t *)malloc(tcp_send_size(options)),
                        (uint8_t *)malloc(tcp_receive_size(options)) };
    if (b.send == NULL || b.recv == NULL) {
        free(b.send);
        free(b.recv);
        b.send = NULL;
        b.recv = NULL;
    }
    return b;
}

static void tcp_buffers_free(tcp_buffers_t b)
{
    free(b.send);
    free(b.recv);
}

static int32_t tcp_alloc_connection(tcp_buffers_t buffers,
                                    const tcp_options_t *options)
{
    if (buffers.send == NULL) return -1;
    for (uint32_t i = 0; i < TCP_MAX_CONNECTIONS; ++i) {
        if (g_tcp_connections[i].in_use == 0u) {
            tcp_connection_t *c = &g_tcp_connections[i];
            memset(c, 0, sizeof(tcp_connection_t));
            c->in_use = 1u;
            c->options = *options;
            c->recv_buf = buffers.recv;
            c->recv_cap = tcp_receive_size(options);
            c->send_buf = buffers.send;
            c->send_cap = tcp_send_size(options);
            c->rcv_wnd = c->recv_cap < TCP_DEFAULT_WINDOW ? c->recv_cap
                                                          : TCP_DEFAULT_WINDOW;
            c->rto_ms = TCP_RTO_INITIAL_MS;
            c->ssthresh = TCP_CWND_MAX;
            c->last_received_ms = tcp_now_ms();
            ++g_tcp_live;
            return (int32_t)i;
        }
    }
    return -1;
}

static void tcp_slot_free_locked(tcp_connection_t *c)
{
    tcp_buffers_t buffers = { c->send_buf, c->recv_buf };
    if (c->in_use != 0u && g_tcp_live != 0u) {
        --g_tcp_live;
    }
    c->state = TCP_STATE_CLOSED;
    c->in_use = 0u;
    c->recv_buf = NULL;
    c->send_buf = NULL;
    c->recv_count = 0u;
    c->send_count = 0u;
    c->ooo_count = 0u;
    c->ack_owed = 0u;
    tcp_buffers_free(buffers);
}

static uint32_t tcp_slots_in_use_locked(void)
{
    uint32_t used = 0u;
    for (uint32_t i = 0; i < TCP_MAX_CONNECTIONS; ++i) {
        used += g_tcp_connections[i].in_use;
    }
    return used;
}

static void tcp_release_locked(tcp_connection_t *c)
{
    const bool still_wanted = c->user_ref != 0u ||
                              (c->accept_pending != 0u && (c->state == TCP_STATE_ESTABLISHED ||
                                                           c->state == TCP_STATE_CLOSE_WAIT));
    c->state = TCP_STATE_CLOSED;
    if (!still_wanted) {
        tcp_slot_free_locked(c);
    }
}

static uint32_t recv_buf_free(const tcp_connection_t *c)
{
    return c->recv_cap - c->recv_count;
}

static void recv_buf_place(tcp_connection_t *c, uint32_t offset,
                           const uint8_t *data, uint32_t len)
{
    uint32_t at = (c->recv_head + offset) % c->recv_cap;
    uint32_t first = c->recv_cap - at;
    if (first > len) first = len;
    memcpy(c->recv_buf + at, data, first);
    memcpy(c->recv_buf, data + first, len - first);
}

static void recv_buf_copy_out(const tcp_connection_t *c, uint8_t *dst,
                              uint32_t len)
{
    uint32_t first = c->recv_cap - c->recv_tail;
    if (first > len) first = len;
    memcpy(dst, c->recv_buf + c->recv_tail, first);
    memcpy(dst + first, c->recv_buf, len - first);
}

#define TCP_GROW_NS 100000000ull

static void tcp_recv_resize_locked(tcp_connection_t *c, uint32_t capacity)
{
    if (capacity > TCP_RECV_BUF_MAX) {
        capacity = TCP_RECV_BUF_MAX;
    }
    if (capacity <= c->recv_cap) {
        return;
    }
    uint8_t *bigger = (uint8_t *)malloc(capacity);
    if (bigger == NULL) {
        return;
    }
    recv_buf_copy_out(c, bigger, c->recv_cap);
    free(c->recv_buf);
    c->recv_buf = bigger;
    c->recv_tail = 0u;
    c->recv_head = c->recv_count;
    c->recv_cap = capacity;
}

static void tcp_recv_grow_locked(tcp_connection_t *c, uint32_t taken)
{
    const uint64_t now = timer_monotonic_ns();
    c->grow_bytes += taken;
    if (c->grow_bytes < c->recv_cap / 2u) {
        if (now - c->grow_start_ns > TCP_GROW_NS) {
            c->grow_start_ns = now;
            c->grow_bytes = taken;
        }
        return;
    }
    const int fast = now - c->grow_start_ns <= TCP_GROW_NS;
    c->grow_start_ns = now;
    c->grow_bytes = 0u;
    if (!fast || c->rcv_wnd_shift == 0u || c->options.receive_buffer != 0u ||
        c->recv_cap >= TCP_RECV_BUF_MAX) {
        return;
    }
    tcp_recv_resize_locked(c, c->recv_cap * 2u);
}

static void tcp_send_resize_locked(tcp_connection_t *c, uint32_t capacity)
{
    if (capacity > TCP_SEND_BUF_MAX) {
        capacity = TCP_SEND_BUF_MAX;
    }
    if (capacity <= c->send_cap) {
        return;
    }
    uint8_t *bigger = (uint8_t *)malloc(capacity);
    if (bigger == NULL) {
        return;
    }
    uint32_t first = c->send_cap - c->send_head;
    if (first > c->send_count) first = c->send_count;
    memcpy(bigger, c->send_buf + c->send_head, first);
    memcpy(bigger + first, c->send_buf, c->send_count - first);
    free(c->send_buf);
    c->send_buf = bigger;
    c->send_head = 0u;
    c->send_cap = capacity;
}

static void tcp_send_store_locked(tcp_connection_t *c, const uint8_t *data,
                                  uint32_t len)
{
    const uint32_t tail = (c->send_head + c->send_count) % c->send_cap;
    uint32_t first = c->send_cap - tail;
    if (first > len) first = len;
    memcpy(c->send_buf + tail, data, first);
    memcpy(c->send_buf, data + first, len - first);
    c->send_count += len;
}

static uint32_t recv_buf_read(tcp_connection_t *c, uint8_t *buf, uint32_t len)
{
    if (len > c->recv_count) len = c->recv_count;
    if (len == 0u) return 0u;
    recv_buf_copy_out(c, buf, len);
    c->recv_tail = (c->recv_tail + len) % c->recv_cap;
    c->recv_count -= len;
    return len;
}

static int tcp_may_transmit(const tcp_connection_t *c)
{
    return c->in_use != 0u &&
           (c->state == TCP_STATE_ESTABLISHED ||
            c->state == TCP_STATE_CLOSE_WAIT ||
            c->state == TCP_STATE_FIN_WAIT_1 ||
            c->state == TCP_STATE_CLOSING ||
            c->state == TCP_STATE_LAST_ACK);
}

static bool tcp_send_range_locked(tcp_connection_t *c, uint32_t offset,
                                  uint32_t len, uint8_t flags)
{
    const uint32_t at = (c->send_head + offset) % c->send_cap;
    const uint32_t first = c->send_cap - at;
    if (len <= first) {
        return tcp_send_conn(c, c->snd_una + offset, flags,
                             c->send_buf + at, (uint16_t)len);
    }
    uint8_t joined[TCP_MAX_SEGMENT_DATA];
    memcpy(joined, c->send_buf + at, first);
    memcpy(joined + first, c->send_buf, len - first);
    return tcp_send_conn(c, c->snd_una + offset, flags, joined, (uint16_t)len);
}

static int tcp_partial_allowed(const tcp_connection_t *c, uint32_t flight,
                               uint64_t now)
{
    if (c->fin_queued != 0u) {
        return 1;
    }
    if (c->options.cork != 0u || c->more_coming != 0u) {
        return flight == 0u && now - c->queued_ms >= TCP_CORK_MS;
    }
    return c->options.nodelay != 0u || flight == 0u ||
           (int32_t)(c->small_end - c->snd_una) <= 0;
}

static void tcp_sent_locked(tcp_connection_t *c, uint32_t end, uint64_t now)
{
    if (c->snd_una == c->snd_nxt) {
        c->timer_start_ms = now;
    }
    if ((int32_t)(end - c->snd_max) > 0) {
        if (c->rtt_timing == 0u) {
            c->rtt_timing = 1u;
            c->rtt_seq = end;
            c->rtt_start_ms = now;
        }
        c->snd_max = end;
    }
    c->snd_nxt = end;
}

static void tcp_output_locked(tcp_connection_t *c)
{
    if (!tcp_may_transmit(c)) {
        return;
    }
    const uint64_t now = tcp_now_ms();
    const uint32_t mss = tcp_conn_mss(c);
    if (c->snd_una == c->snd_max && now - c->timer_start_ms > c->rto_ms &&
        c->cwnd > TCP_INITIAL_SEGMENTS * mss) {
        c->cwnd = TCP_INITIAL_SEGMENTS * mss;
        c->cubic_epoch_ms = 0u;
    }
    c->window_limited = 0u;

    for (;;) {
        const uint32_t flight = c->snd_nxt - c->snd_una;
        if (flight >= c->send_count) {
            break;
        }
        const uint32_t unsent = c->send_count - flight;
        const uint32_t window = c->cwnd < c->snd_wnd ? c->cwnd : c->snd_wnd;
        const uint32_t room = window > flight ? window - flight : 0u;
        uint32_t len = unsent < mss ? unsent : mss;
        if (len > room) {
            c->window_limited = c->cwnd <= c->snd_wnd ? 1u : 0u;
            if (flight != 0u || room == 0u) {
                break;
            }
            len = room;
        } else if (len == unsent && len < mss &&
                   !tcp_partial_allowed(c, flight, now)) {
            break;
        }
        const uint8_t flags = (uint8_t)(TCP_FLAG_ACK |
                                        (len == unsent ? TCP_FLAG_PSH : 0u));
        if (!tcp_send_range_locked(c, flight, len, flags)) {
            return;
        }
        const uint32_t end = c->snd_nxt + len;
        if (len < mss) {
            c->small_end = end;
        }
        tcp_sent_locked(c, end, now);
    }

    if (c->fin_queued != 0u && c->fin_acked == 0u &&
        c->snd_nxt - c->snd_una == c->send_count &&
        tcp_send_conn(c, c->snd_nxt, TCP_FLAG_FIN | TCP_FLAG_ACK, NULL, 0u)) {
        tcp_sent_locked(c, c->snd_nxt + 1u, now);
    }
}

static void tcp_retransmit_head_locked(tcp_connection_t *c)
{
    uint32_t len = c->send_count;
    if (len > tcp_conn_mss(c)) len = tcp_conn_mss(c);
    c->rtt_timing = 0u;
    ++c->retransmitted;
    if (len != 0u) {
        (void)tcp_send_range_locked(c, 0u, len, TCP_FLAG_ACK | TCP_FLAG_PSH);
        if ((int32_t)(c->snd_una + len - c->snd_nxt) > 0) {
            c->snd_nxt = c->snd_una + len;
        }
    } else if (c->fin_queued != 0u && c->fin_acked == 0u) {
        (void)tcp_send_conn(c, c->snd_una, TCP_FLAG_FIN | TCP_FLAG_ACK, NULL, 0u);
        c->snd_nxt = c->snd_una + 1u;
    }
}

static uint32_t tcp_cube_root(uint64_t value)
{
    uint64_t root = 0u;
    for (int32_t bit = 20; bit >= 0; --bit) {
        const uint64_t guess = root | (1ull << bit);
        if (guess * guess * guess <= value) {
            root = guess;
        }
    }
    return (uint32_t)root;
}

static void tcp_reduce_window_locked(tcp_connection_t *c)
{
    const uint32_t mss = tcp_conn_mss(c);
    const uint32_t flight = c->snd_max - c->snd_una;
    const uint32_t used = flight < c->cwnd ? flight : c->cwnd;
    c->cubic_max = c->cwnd < c->cubic_max ? c->cwnd / 20u * 17u : c->cwnd;
    c->cubic_epoch_ms = 0u;
    c->ssthresh = used / 10u * 7u;
    if (c->ssthresh < 2u * mss) {
        c->ssthresh = 2u * mss;
    }
}

static void tcp_cubic_grow_locked(tcp_connection_t *c, uint32_t acked,
                                  uint64_t now)
{
    const uint32_t mss = tcp_conn_mss(c);
    if (c->cubic_epoch_ms == 0u) {
        c->cubic_epoch_ms = now;
        c->cubic_friendly = c->cwnd;
        if (c->cwnd < c->cubic_max) {
            const uint64_t missing = (c->cubic_max - c->cwnd) / mss;
            c->cubic_k_ms = tcp_cube_root(missing * 2500000000ull);
            c->cubic_origin = c->cubic_max;
        } else {
            c->cubic_k_ms = 0u;
            c->cubic_origin = c->cwnd;
        }
    }
    const uint64_t t = now - c->cubic_epoch_ms + c->srtt8_ms / 8u;
    uint64_t away = t > c->cubic_k_ms ? t - c->cubic_k_ms : c->cubic_k_ms - t;
    if (away > 100000u) away = 100000u;
    const uint64_t delta = away * away * away / 1000u * mss / 2500000u;
    uint64_t target;
    if (t > c->cubic_k_ms) {
        target = (uint64_t)c->cubic_origin + delta;
    } else {
        target = c->cubic_origin > delta ? c->cubic_origin - delta : 0u;
    }
    const uint64_t most = (uint64_t)c->cwnd + c->cwnd / 2u;
    if (target > most) target = most;
    if (target > c->cwnd) {
        c->cwnd += (uint32_t)((target - c->cwnd) * acked / c->cwnd);
    }
    c->cubic_friendly += (uint32_t)((uint64_t)mss * acked * 53u /
                                    (100u * (uint64_t)c->cwnd));
    if (c->cubic_friendly > c->cwnd) {
        c->cwnd = c->cubic_friendly;
    }
}

static void tcp_rtt_sample_locked(tcp_connection_t *c, uint64_t now)
{
    uint32_t sample = (uint32_t)(now - c->rtt_start_ms);
    if (sample == 0u) sample = 1u;
    if (c->srtt8_ms == 0u) {
        c->srtt8_ms = sample * 8u;
        c->rttvar4_ms = sample * 2u;
    } else {
        const uint32_t smooth = c->srtt8_ms / 8u;
        const uint32_t error = sample > smooth ? sample - smooth : smooth - sample;
        c->rttvar4_ms = c->rttvar4_ms - c->rttvar4_ms / 4u + error;
        c->srtt8_ms = c->srtt8_ms - smooth + sample;
    }
    uint32_t rto = c->srtt8_ms / 8u + c->rttvar4_ms;
    if (rto < TCP_RTO_MIN_MS) rto = TCP_RTO_MIN_MS;
    if (rto > TCP_RTO_MAX_MS) rto = TCP_RTO_MAX_MS;
    c->rto_ms = rto;
}

static void tcp_ack_advance(tcp_connection_t *c, uint32_t ack_num)
{
    const uint64_t now = tcp_now_ms();
    const uint32_t acked = ack_num - c->snd_una;
    const uint32_t data = acked < c->send_count ? acked : c->send_count;
    c->send_head = (c->send_head + data) % c->send_cap;
    c->send_count -= data;
    if (acked > data && c->fin_queued != 0u) {
        c->fin_acked = 1u;
    }
    c->snd_una = ack_num;
    if ((int32_t)(c->snd_nxt - ack_num) < 0) {
        c->snd_nxt = ack_num;
    }
    c->backoff = 0u;
    c->dup_acks = 0u;
    c->waiting_since_ms = 0u;
    c->timer_start_ms = now;
    if (c->rtt_timing != 0u && (int32_t)(ack_num - c->rtt_seq) >= 0) {
        c->rtt_timing = 0u;
        tcp_rtt_sample_locked(c, now);
    }

    const uint32_t mss = tcp_conn_mss(c);
    if (c->recovering != 0u) {
        if ((int32_t)(ack_num - c->recover) >= 0) {
            c->recovering = 0u;
            c->cwnd = c->ssthresh;
        } else {
            c->cwnd = (c->cwnd > acked ? c->cwnd - acked : 0u) + mss;
            tcp_retransmit_head_locked(c);
        }
    } else if (c->window_limited != 0u && c->cwnd < TCP_CWND_MAX) {
        if (c->cwnd < c->ssthresh) {
            c->cwnd += acked < 2u * mss ? acked : 2u * mss;
        } else {
            tcp_cubic_grow_locked(c, acked, now);
        }
    }
}

static void tcp_on_ack_locked(tcp_connection_t *c, uint32_t ack_num,
                              uint32_t window, uint8_t flags,
                              uint16_t seg_data_len)
{
    if ((int32_t)(ack_num - c->snd_max) > 0) {
        tcp_send_ack_locked(c);
        return;
    }
    const int32_t ahead = (int32_t)(ack_num - c->snd_una);
    if (ahead < 0) {
        return;
    }
    const int same_window = window == c->snd_wnd;
    c->snd_wnd = window;
    if (ahead > 0) {
        tcp_ack_advance(c, ack_num);
        return;
    }
    if (seg_data_len != 0u || !same_window || c->snd_max == c->snd_una ||
        (flags & (TCP_FLAG_SYN | TCP_FLAG_FIN)) != 0u) {
        return;
    }
    const uint32_t mss = tcp_conn_mss(c);
    if (c->recovering != 0u) {
        if (c->cwnd < TCP_CWND_MAX) {
            c->cwnd += mss;
        }
        return;
    }
    if (c->dup_acks < TCP_DUPACK_THRESHOLD) {
        ++c->dup_acks;
    }
    if (c->dup_acks == TCP_DUPACK_THRESHOLD &&
        (int32_t)(c->snd_una - c->recover) > 0) {
        tcp_reduce_window_locked(c);
        c->recovering = 1u;
        c->recover = c->snd_max;
        c->cwnd = c->ssthresh + TCP_DUPACK_THRESHOLD * mss;
        c->timer_start_ms = tcp_now_ms();
        tcp_retransmit_head_locked(c);
    }
}

static void tcp_established_locked(tcp_connection_t *c, uint32_t ack_num,
                                   uint32_t window)
{
    const uint64_t now = tcp_now_ms();
    c->snd_una = ack_num;
    c->snd_nxt = ack_num;
    c->snd_max = ack_num;
    c->small_end = ack_num;
    c->recover = c->iss;
    c->snd_wnd = window;
    c->state = TCP_STATE_ESTABLISHED;
    c->cwnd = TCP_INITIAL_SEGMENTS * tcp_conn_mss(c);
    if (c->backoff == 0u) {
        c->rtt_start_ms = c->timer_start_ms;
        tcp_rtt_sample_locked(c, now);
    }
    c->backoff = 0u;
    c->waiting_since_ms = 0u;
    c->timer_start_ms = now;
}

static int tcp_ooo_note(tcp_connection_t *c, uint32_t start, uint32_t end)
{
    uint32_t i = 0u;
    while (i < c->ooo_count && (int32_t)(c->ooo[i].end - start) < 0) ++i;
    uint32_t j = i;
    while (j < c->ooo_count && (int32_t)(c->ooo[j].start - end) <= 0) {
        if ((int32_t)(c->ooo[j].start - start) < 0) start = c->ooo[j].start;
        if ((int32_t)(c->ooo[j].end - end) > 0) end = c->ooo[j].end;
        ++j;
    }
    if (i == j) {
        if (c->ooo_count >= TCP_OOO_RANGES) return 0;
        for (uint32_t k = c->ooo_count; k > i; --k) c->ooo[k] = c->ooo[k - 1u];
        ++c->ooo_count;
    } else {
        const uint32_t gone = j - i - 1u;
        for (uint32_t k = i + 1u; k + gone < c->ooo_count; ++k) {
            c->ooo[k] = c->ooo[k + gone];
        }
        c->ooo_count = (uint8_t)(c->ooo_count - gone);
    }
    c->ooo[i].start = start;
    c->ooo[i].end = end;
    c->ooo_latest = (uint8_t)i;
    return 1;
}

static void tcp_ooo_absorb(tcp_connection_t *c)
{
    uint32_t used = 0u;
    while (used < c->ooo_count &&
           (int32_t)(c->ooo[used].start - c->rcv_nxt) <= 0) {
        const int32_t more = (int32_t)(c->ooo[used].end - c->rcv_nxt);
        if (more > 0) {
            c->recv_head = (c->recv_head + (uint32_t)more) % c->recv_cap;
            c->recv_count += (uint32_t)more;
            c->rcv_nxt += (uint32_t)more;
        }
        ++used;
    }
    if (used != 0u) {
        for (uint32_t k = used; k < c->ooo_count; ++k) {
            c->ooo[k - used] = c->ooo[k];
        }
        c->ooo_count = (uint8_t)(c->ooo_count - used);
        c->ooo_latest = 0u;
    }
}

static int tcp_take_data_locked(tcp_connection_t *conn, uint32_t seq_num,
                                const uint8_t *data, uint16_t len)
{
    const uint32_t space = recv_buf_free(conn);
    const uint32_t seg_end = seq_num + len;
    int32_t skip = (int32_t)(conn->rcv_nxt - seq_num);

    if (skip < 0) {
        const uint32_t gap = (uint32_t)-skip;
        if (gap < space) {
            uint32_t take = len;
            if (take > space - gap) take = space - gap;
            if (tcp_ooo_note(conn, seq_num, seq_num + take)) {
                recv_buf_place(conn, gap, data, take);
            }
        }
        return 0;
    }
    if ((uint32_t)skip > (uint32_t)len) {
        return 0;
    }
    const uint32_t fresh = (uint32_t)len - (uint32_t)skip;
    const uint32_t take = fresh < space ? fresh : space;
    if (take > 0u) {
        recv_buf_place(conn, 0u, data + skip, take);
        conn->recv_head = (conn->recv_head + take) % conn->recv_cap;
        conn->recv_count += take;
        conn->rcv_nxt += take;
        tcp_ooo_absorb(conn);
    }
    return conn->rcv_nxt == seg_end;
}

static void tcp_reset_locked(tcp_connection_t *c)
{
    if (c->state != TCP_STATE_CLOSED && c->state != TCP_STATE_LISTEN &&
        c->state != TCP_STATE_SYN_SENT && c->state != TCP_STATE_TIME_WAIT) {
        (void)tcp_send_conn(c, c->snd_nxt, TCP_FLAG_RST | TCP_FLAG_ACK, NULL, 0u);
    }
}

static int tcp_segment_acceptable(const tcp_connection_t *c, uint32_t seq,
                                  uint32_t seg_len)
{
    int32_t off = (int32_t)(seq - c->rcv_nxt);
    uint32_t wnd = c->rcv_wnd;
    if (seg_len == 0u) {
        return wnd == 0u ? off == 0 : (off >= 0 && (uint32_t)off < wnd);
    }
    if (wnd == 0u) {
        return 0;
    }
    int32_t end = off + (int32_t)seg_len - 1;
    return (off >= 0 && (uint32_t)off < wnd) ||
           (end >= 0 && (uint32_t)end < wnd);
}

static int tcp_rst_acceptable(const tcp_connection_t *c, uint32_t seq,
                              uint32_t ack, uint8_t flags)
{
    if (c->state == TCP_STATE_SYN_SENT) {
        return (flags & TCP_FLAG_ACK) != 0u && ack == c->snd_nxt;
    }

    return (uint32_t)(seq - c->rcv_nxt) <= c->recv_cap;
}

static void tcp_on_ipv4(const ipv4_packet_info_t *info,
                        const uint8_t *payload, uint16_t payload_len)
{
    const uint32_t src_ip = info->src;
    const uint32_t dst_ip = info->dst;
    if (payload == NULL || payload_len < TCP_HEADER_BYTES_MIN) return;

    uint16_t src_port  = tcp_read_be16(payload + 0);
    uint16_t dst_port  = tcp_read_be16(payload + 2);
    uint32_t seq_num   = tcp_read_be32(payload + 4);
    uint32_t ack_num   = tcp_read_be32(payload + 8);
    uint8_t  data_off  = (uint8_t)((payload[12] >> 4) & 0x0Fu);
    uint8_t  flags     = payload[13];
    uint16_t window    = tcp_read_be16(payload + 14);
    uint16_t hdr_bytes = (uint16_t)(data_off * 4u);

    if (hdr_bytes < TCP_HEADER_BYTES_MIN || hdr_bytes > payload_len) return;

    if (!ipv4_is_own_address(dst_ip)) return;

    if (tcp_checksum(src_ip, dst_ip, payload, payload_len) != 0u) return;

    const uint8_t *seg_data = payload + hdr_bytes;
    uint16_t seg_data_len = (uint16_t)(payload_len - hdr_bytes);

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);

    int32_t conn_id = tcp_find_connection(dst_ip, dst_port, src_ip, src_port);

    if (conn_id < 0) {
        int32_t listen_id = tcp_find_listener(info->interface, dst_ip, dst_port,
                                              src_ip, src_port);

        if (listen_id >= 0 && (flags & TCP_FLAG_SYN) && !(flags & TCP_FLAG_ACK)) {
            uint16_t queued = 0u;
            for (uint32_t i = 0; i < TCP_MAX_CONNECTIONS; ++i) {
                const tcp_connection_t *candidate = &g_tcp_connections[i];

                if (candidate->in_use != 0u &&
                    candidate->parent_conn_id == listen_id &&
                    candidate->accept_pending != 0u) {
                    ++queued;
                }
            }
            uint16_t backlog = g_tcp_connections[listen_id].listen_backlog;
            if (backlog == 0u) backlog = 1u;
            if (queued >= backlog) {
                tcp_send_rst_reply(dst_ip, src_ip, dst_port, src_port,
                                   seq_num, ack_num, flags, seg_data_len);
                spinlock_unlock(&g_tcp_lock);
                irq_restore(irq_flags);
                return;
            }

            const tcp_options_t inherited = g_tcp_connections[listen_id].options;
            tcp_buffers_t buffers = tcp_buffers_alloc(&inherited);
            int32_t child_id = tcp_alloc_connection(buffers, &inherited);
            if (child_id < 0) {
                tcp_buffers_free(buffers);
            } else {
                tcp_connection_t *child = &g_tcp_connections[child_id];
                child->local_ip    = dst_ip;
                child->remote_ip   = src_ip;
                child->local_port  = dst_port;
                child->remote_port = src_port;
                child->state       = TCP_STATE_SYN_RECEIVED;
                child->irs         = seq_num;
                child->rcv_nxt     = seq_num + 1u;
                child->iss         = tcp_generate_isn(dst_ip, dst_port,
                                                      src_ip, src_port);
                child->snd_una     = child->iss;
                child->snd_nxt     = child->iss + 1u;
                child->snd_wnd     = window;
                child->parent_conn_id = listen_id;
                child->accept_pending = 1u;
                child->timer_start_ms = tcp_now_ms();
                tcp_take_syn_options(child, payload, hdr_bytes);

                tcp_send_syn(child, child->rcv_nxt, TCP_FLAG_SYN | TCP_FLAG_ACK);
            }
        } else if (!(flags & TCP_FLAG_RST)) {
            tcp_send_rst_reply(dst_ip, src_ip, dst_port, src_port,
                               seq_num, ack_num, flags, seg_data_len);
        }

        spinlock_unlock(&g_tcp_lock);
        irq_restore(irq_flags);
        return;
    }

    tcp_connection_t *conn = &g_tcp_connections[conn_id];
    const uint32_t peer_wnd = (flags & TCP_FLAG_SYN) != 0u ?
                              window : (uint32_t)window << conn->snd_wnd_shift;

    ++conn->event_seq;
    conn->last_received_ms = tcp_now_ms();
    conn->keep_probes = 0u;

    if (flags & TCP_FLAG_RST) {
        if (!tcp_rst_acceptable(conn, seq_num, ack_num, flags)) {
            spinlock_unlock(&g_tcp_lock);
            irq_restore(irq_flags);
            return;
        }
        conn->error = (uint8_t)(conn->state == TCP_STATE_SYN_SENT ? NET_ECONNREFUSED :
                                conn->state == TCP_STATE_CLOSE_WAIT ? NET_EPIPE : NET_ECONNRESET);
        tcp_release_locked(conn);
        spinlock_unlock(&g_tcp_lock);
        irq_restore(irq_flags);
        return;
    }

    uint32_t seg_seq_len = (uint32_t)seg_data_len +
                           ((flags & TCP_FLAG_SYN) ? 1u : 0u) +
                           ((flags & TCP_FLAG_FIN) ? 1u : 0u);
    int ack_unacceptable =
        seg_data_len == 0u &&
        conn->state != TCP_STATE_SYN_SENT &&
        conn->state != TCP_STATE_SYN_RECEIVED &&
        conn->state != TCP_STATE_TIME_WAIT &&
        !tcp_segment_acceptable(conn, seq_num, seg_seq_len);

    if (conn->state == TCP_STATE_SYN_RECEIVED && (flags & TCP_FLAG_ACK) != 0u &&
        ack_num == conn->snd_nxt) {
        tcp_established_locked(conn, ack_num, peer_wnd);
        if (conn->parent_conn_id >= 0 &&
            conn->parent_conn_id < (int32_t)TCP_MAX_CONNECTIONS) {
            ++g_tcp_connections[conn->parent_conn_id].event_seq;
        }
    }

    switch (conn->state) {
    case TCP_STATE_SYN_SENT:
        if ((flags & TCP_FLAG_ACK) && ack_num != conn->snd_nxt) {

            tcp_send_rst_reply(conn->local_ip, conn->remote_ip,
                               conn->local_port, conn->remote_port,
                               seq_num, ack_num, flags, seg_data_len);
            break;
        }
        if ((flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK)) {
            if (ack_num == conn->snd_nxt) {
                conn->irs     = seq_num;
                conn->rcv_nxt = seq_num + 1u;
                tcp_take_syn_options(conn, payload, hdr_bytes);
                tcp_established_locked(conn, ack_num, peer_wnd);

                tcp_send_conn(conn, conn->snd_nxt, TCP_FLAG_ACK, NULL, 0);
            }
        }
        break;

    case TCP_STATE_SYN_RECEIVED:
        if ((flags & TCP_FLAG_SYN) != 0u && seq_num == conn->irs) {
            tcp_send_syn(conn, conn->rcv_nxt, TCP_FLAG_SYN | TCP_FLAG_ACK);
        }
        break;

    case TCP_STATE_ESTABLISHED:
        if (flags & TCP_FLAG_ACK) {
            tcp_on_ack_locked(conn, ack_num, peer_wnd, flags, seg_data_len);
        }

        {

            int fin_in_sequence = 0;
            if (seg_data_len > 0u) {
                fin_in_sequence = tcp_take_data_locked(conn, seq_num,
                                                       seg_data, seg_data_len);
                conn->rcv_wnd = recv_buf_free(conn);
                if (!(fin_in_sequence && (flags & TCP_FLAG_FIN))) {
                    tcp_ack_data_locked(conn, fin_in_sequence);
                }
            } else {
                fin_in_sequence = (seq_num == conn->rcv_nxt);
            }

            if ((flags & TCP_FLAG_FIN) && fin_in_sequence) {
                conn->rcv_nxt += 1u;
                conn->state = TCP_STATE_CLOSE_WAIT;
                tcp_send_conn(conn, conn->snd_nxt, TCP_FLAG_ACK, NULL, 0);
            }
        }
        break;

    case TCP_STATE_FIN_WAIT_1:
    case TCP_STATE_FIN_WAIT_2: {

        if (flags & TCP_FLAG_ACK) {
            tcp_on_ack_locked(conn, ack_num, peer_wnd, flags, seg_data_len);
            if (conn->state == TCP_STATE_FIN_WAIT_1 && conn->fin_acked != 0u) {
                conn->state = TCP_STATE_FIN_WAIT_2;
            }
        }
        int fin_ok = (seq_num == conn->rcv_nxt);
        if (seg_data_len > 0u && conn->user_ref == 0u &&
            (int32_t)(seq_num + seg_data_len - conn->rcv_nxt) > 0 &&
            tcp_segment_acceptable(conn, seq_num, seg_data_len)) {
            tcp_reset_locked(conn);
            tcp_release_locked(conn);
            break;
        }
        if (seg_data_len > 0u) {
            fin_ok = tcp_take_data_locked(conn, seq_num, seg_data, seg_data_len);
            conn->rcv_wnd = recv_buf_free(conn);
            if (!(fin_ok && (flags & TCP_FLAG_FIN))) {
                tcp_send_ack_locked(conn);
            }
        }
        if ((flags & TCP_FLAG_FIN) && fin_ok) {
            conn->rcv_nxt += 1u;
            if (conn->state == TCP_STATE_FIN_WAIT_2) {
                conn->state = TCP_STATE_TIME_WAIT;
                conn->time_wait_start_ms = tcp_now_ms();
            } else {
                conn->state = TCP_STATE_CLOSING;
            }
            tcp_send_ack_locked(conn);
        }
        break;
    }

    case TCP_STATE_CLOSING:
        if (flags & TCP_FLAG_ACK) {
            tcp_on_ack_locked(conn, ack_num, peer_wnd, flags, seg_data_len);
        }
        if (conn->fin_acked != 0u) {
            conn->state = TCP_STATE_TIME_WAIT;
            conn->time_wait_start_ms = tcp_now_ms();
        }
        break;

    case TCP_STATE_LAST_ACK:
        if (flags & TCP_FLAG_ACK) {
            tcp_on_ack_locked(conn, ack_num, peer_wnd, flags, seg_data_len);
        }
        if (conn->fin_acked != 0u) {
            tcp_release_locked(conn);
            ack_unacceptable = 0;
        }
        break;

    case TCP_STATE_CLOSE_WAIT:
        if (flags & TCP_FLAG_ACK) {
            tcp_on_ack_locked(conn, ack_num, peer_wnd, flags, seg_data_len);
        }
        break;

    case TCP_STATE_TIME_WAIT:
        if (flags & TCP_FLAG_FIN) {
            tcp_send_conn(conn, conn->snd_nxt, TCP_FLAG_ACK, NULL, 0);
            conn->time_wait_start_ms = tcp_now_ms();
        }
        break;

    default:
        break;
    }

    if (ack_unacceptable && conn->in_use != 0u &&
        conn->state != TCP_STATE_CLOSED) {
        tcp_send_ack_locked(conn);
    }
    tcp_output_locked(conn);

    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);

    tcp_wake_pollers();
}

void tcp_init(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);
    memset(g_tcp_connections, 0, sizeof(g_tcp_connections));
    g_tcp_next_ephemeral_port = 49152u;
    g_tcp_high_water = 0u;
    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);

    kernel_random_bytes(g_tcp_isn_key, sizeof(g_tcp_isn_key));
    g_tcp_isn_key_ready = 1u;

    (void)ipv4_register_protocol(TCP_PROTOCOL_NUMBER, tcp_on_ipv4);
}

static void tcp_report_usage_locked(char *line, uint32_t cap, int full)
{
    uint32_t used = tcp_slots_in_use_locked();
    line[0] = '\0';
    if (full) {
        static uint64_t last_full_ms;
        uint64_t now_ms = timer_monotonic_ns() / 1000000ull;
        if (last_full_ms != 0u && now_ms - last_full_ms < 10000u) {
            return;
        }
        last_full_ms = now_ms;
        uint32_t st[11] = {0};
        uint32_t orphans = 0u;
        for (uint32_t i = 0; i < TCP_MAX_CONNECTIONS; ++i) {
            const tcp_connection_t *c = &g_tcp_connections[i];
            if (c->in_use == 0u) continue;
            if ((uint32_t)c->state < 11u) st[c->state]++;
            if (c->user_ref == 0u) orphans++;
        }
        (void)snprintf(line, cap,
                       "[tcp] connection table full (%u/%u) at %llu ms: listen=%u "
                       "syn=%u established=%u fin_wait=%u close_wait=%u "
                       "closing/last_ack=%u time_wait=%u closed=%u, %u without a socket\n",
                       used, (unsigned)TCP_MAX_CONNECTIONS,
                       (unsigned long long)now_ms, st[TCP_STATE_LISTEN],
                       st[TCP_STATE_SYN_SENT] + st[TCP_STATE_SYN_RECEIVED],
                       st[TCP_STATE_ESTABLISHED],
                       st[TCP_STATE_FIN_WAIT_1] + st[TCP_STATE_FIN_WAIT_2],
                       st[TCP_STATE_CLOSE_WAIT],
                       st[TCP_STATE_CLOSING] + st[TCP_STATE_LAST_ACK],
                       st[TCP_STATE_TIME_WAIT], st[TCP_STATE_CLOSED], orphans);
        return;
    }
    if (used > g_tcp_high_water) {
        g_tcp_high_water = used;
        if ((used % 64u) == 0u) {
            (void)snprintf(line, cap,
                           "[tcp] %u/%u connections in use at %llu ms (new high)\n",
                           used, (unsigned)TCP_MAX_CONNECTIONS,
                           (unsigned long long)(timer_monotonic_ns() / 1000000ull));
        }
    }
}

int32_t tcp_connect(uint32_t remote_ip, uint16_t remote_port, uint16_t local_port)
{
    return tcp_connect_with(0u, remote_ip, remote_port, local_port, NULL);
}

int32_t tcp_connect_with(uint32_t local_ip, uint32_t remote_ip, uint16_t remote_port,
                         uint16_t local_port, const tcp_options_t *options)
{
    if (remote_ip == 0u || remote_port == 0u ||
        ipv4_is_multicast(remote_ip) || ipv4_is_broadcast(remote_ip)) {
        return -1;
    }
    if (net_address_is_any(local_ip) ||
        net_address_is_v6(local_ip) != net_address_is_v6(remote_ip)) {
        local_ip = ipv4_source_on(remote_ip, options != NULL ? options->interface : 0u);
    }
    if (local_ip == 0u) {
        return -1;
    }
    if (!firewall_allows_outgoing(TCP_PROTOCOL_NUMBER, remote_ip, remote_port)) {
        return -NET_EACCES;
    }

    tcp_options_t defaults;
    if (options == NULL) {
        tcp_options_init(&defaults);
        options = &defaults;
    }
    tcp_buffers_t buffers = tcp_buffers_alloc(options);
    if (buffers.send == NULL) return -1;

    char report[256];
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);

    if (local_port == 0u) {
        local_port = tcp_allocate_ephemeral_port_locked();
    } else if (tcp_local_port_in_use_locked(local_ip, local_port)) {
        local_port = 0u;
    }
    int32_t conn_id = -1;
    if (local_port != 0u) {
        conn_id = tcp_alloc_connection(buffers, options);
    }
    tcp_report_usage_locked(report, sizeof(report),
                            local_port != 0u && conn_id < 0);
    if (conn_id < 0) {
        spinlock_unlock(&g_tcp_lock);
        irq_restore(irq_flags);
        tcp_buffers_free(buffers);
        if (report[0] != '\0') serial_write_string(report);
        return -1;
    }

    tcp_connection_t *conn = &g_tcp_connections[conn_id];
    conn->local_ip    = local_ip;
    conn->remote_ip   = remote_ip;
    conn->local_port  = local_port;
    conn->remote_port = remote_port;
    conn->iss         = tcp_generate_isn(conn->local_ip, local_port,
                                         remote_ip, remote_port);
    conn->snd_una     = conn->iss;
    conn->snd_nxt     = conn->iss + 1u;
    conn->snd_wnd     = TCP_DEFAULT_WINDOW;
    conn->state       = TCP_STATE_SYN_SENT;
    conn->timer_start_ms = tcp_now_ms();
    conn->parent_conn_id = -1;
    conn->user_ref    = 1u;

    tcp_send_syn(conn, 0u, TCP_FLAG_SYN);

    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    if (report[0] != '\0') serial_write_string(report);
    return conn_id;
}

int32_t tcp_listen(uint16_t port)
{
    return tcp_listen_with(0u, port, 1u, 0, NULL);
}

int32_t tcp_listen_with(uint32_t local_ip, uint16_t port, uint16_t backlog,
                        int shared, const tcp_options_t *options)
{
    if (port == 0u) return -1;

    tcp_options_t defaults;
    if (options == NULL) {
        tcp_options_init(&defaults);
        options = &defaults;
    }
    tcp_buffers_t buffers = tcp_buffers_alloc(options);
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);

    int32_t conn_id = -1;
    if (!tcp_listener_conflicts_locked(options->interface, local_ip, port, shared)) {
        conn_id = tcp_alloc_connection(buffers, options);
    }
    if (conn_id < 0) {
        spinlock_unlock(&g_tcp_lock);
        irq_restore(irq_flags);
        tcp_buffers_free(buffers);
        return -1;
    }

    tcp_connection_t *conn = &g_tcp_connections[conn_id];
    conn->local_ip    = local_ip;
    conn->local_port  = port;
    conn->state       = TCP_STATE_LISTEN;
    conn->parent_conn_id = -1;
    conn->user_ref    = 1u;
    conn->listen_backlog = backlog != 0u ? backlog : 1u;
    conn->listen_shared = shared ? 1u : 0u;

    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    return conn_id;
}

int tcp_set_listen_backlog(int32_t conn_id, uint16_t backlog)
{
    if (conn_id < 0 || conn_id >= (int32_t)TCP_MAX_CONNECTIONS ||
        backlog == 0u) {
        return -1;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);
    tcp_connection_t *connection = &g_tcp_connections[conn_id];
    if (connection->in_use == 0u ||
        connection->state != TCP_STATE_LISTEN) {
        spinlock_unlock(&g_tcp_lock);
        irq_restore(irq_flags);
        return -1;
    }
    connection->listen_backlog = backlog;
    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    return 0;
}

static bool tcp_can_be_accepted(const tcp_connection_t *c, int32_t listener)
{
    return c->in_use != 0u && c->accept_pending != 0u && c->parent_conn_id == listener &&
           (c->state == TCP_STATE_ESTABLISHED || c->state == TCP_STATE_CLOSE_WAIT ||
            c->state == TCP_STATE_CLOSED);
}

int32_t tcp_accept(int32_t listen_conn_id)
{
    if (listen_conn_id < 0 || listen_conn_id >= (int32_t)TCP_MAX_CONNECTIONS) return -1;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);

    tcp_connection_t *listener = &g_tcp_connections[listen_conn_id];
    if (listener->in_use == 0u || listener->state != TCP_STATE_LISTEN) {
        spinlock_unlock(&g_tcp_lock);
        irq_restore(irq_flags);
        return -1;
    }

    for (uint32_t i = 0; i < TCP_MAX_CONNECTIONS; ++i) {
        tcp_connection_t *c = &g_tcp_connections[i];
        if (tcp_can_be_accepted(c, listen_conn_id)) {
            c->accept_pending = 0u;
            c->user_ref = 1u;
            spinlock_unlock(&g_tcp_lock);
            irq_restore(irq_flags);
            return (int32_t)i;
        }
    }

    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    return -1;
}

int32_t tcp_send(int32_t conn_id, const void *data, uint16_t len)
{
    return tcp_send_bytes(conn_id, data, len, 0u);
}

int32_t tcp_send_bytes(int32_t conn_id, const void *data, uint32_t len,
                       uint32_t flags)
{
    if (conn_id < 0 || conn_id >= (int32_t)TCP_MAX_CONNECTIONS) return -1;
    if (data == NULL && len != 0u) return -1;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);

    tcp_connection_t *conn = &g_tcp_connections[conn_id];
    if (conn->in_use == 0u || conn->fin_queued != 0u ||
        (conn->state != TCP_STATE_ESTABLISHED &&
         conn->state != TCP_STATE_CLOSE_WAIT)) {
        spinlock_unlock(&g_tcp_lock);
        irq_restore(irq_flags);
        return -1;
    }

    const uint64_t now = tcp_now_ms();
    while (conn->options.send_buffer == 0u &&
           conn->send_cap - conn->send_count < len &&
           conn->send_cap < TCP_SEND_BUF_MAX &&
           conn->send_cap < 2u * conn->cwnd) {
        const uint32_t before = conn->send_cap;
        tcp_send_resize_locked(conn, conn->send_cap * 2u);
        if (conn->send_cap == before) break;
    }
    const uint32_t room = conn->send_cap - conn->send_count;
    const uint32_t taken = len < room ? len : room;
    if (taken != 0u) {
        if (conn->send_count == 0u) {
            conn->queued_ms = now;
            if (conn->snd_una == conn->snd_max) {
                conn->timer_start_ms = now;
            }
        }
        tcp_send_store_locked(conn, (const uint8_t *)data, taken);
    }
    conn->more_coming = (flags & TCP_SEND_MORE) != 0u ? 1u : 0u;
    tcp_output_locked(conn);

    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    return (int32_t)taken;
}

static tcp_connection_t *tcp_enter(int32_t conn_id, uint64_t *irq_flags)
{
    if (conn_id < 0 || conn_id >= (int32_t)TCP_MAX_CONNECTIONS) return NULL;
    *irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);
    if (g_tcp_connections[conn_id].in_use != 0u) {
        return &g_tcp_connections[conn_id];
    }
    spinlock_unlock(&g_tcp_lock);
    irq_restore(*irq_flags);
    return NULL;
}

static void tcp_leave(uint64_t irq_flags)
{
    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
}

int32_t tcp_set_options(int32_t conn_id, const tcp_options_t *options)
{
    uint64_t irq_flags = 0u;
    tcp_connection_t *conn = tcp_enter(conn_id, &irq_flags);
    if (conn == NULL) return -1;
    conn->options = *options;
    if (options->mss != 0u && conn->snd_mss > options->mss) {
        conn->snd_mss = options->mss;
    }
    if (options->send_buffer != 0u) {
        tcp_send_resize_locked(conn, options->send_buffer);
    }
    if (options->receive_buffer != 0u && conn->state != TCP_STATE_LISTEN) {
        tcp_recv_resize_locked(conn, options->receive_buffer);
        if (conn->state != TCP_STATE_SYN_SENT) {
            conn->rcv_wnd = recv_buf_free(conn);
        }
    }
    tcp_output_locked(conn);
    tcp_leave(irq_flags);
    return 0;
}

int32_t tcp_get_metrics(int32_t conn_id, tcp_metrics_t *out)
{
    uint64_t irq_flags = 0u;
    const tcp_connection_t *c = tcp_enter(conn_id, &irq_flags);
    if (c == NULL) return -1;
    const uint32_t mss = tcp_conn_mss(c);
    const uint32_t flight = c->snd_nxt - c->snd_una;
    memset(out, 0, sizeof(*out));
    out->state = c->state;
    out->backoff = c->backoff;
    out->rto_ms = c->rto_ms;
    out->rtt_ms = c->srtt8_ms / 8u;
    out->rttvar_ms = c->rttvar4_ms / 4u;
    out->send_mss = mss;
    out->cwnd_segments = c->cwnd / mss;
    out->ssthresh_segments = c->ssthresh / mss;
    out->unacked_segments = (flight + mss - 1u) / mss;
    out->retransmitted = c->retransmitted;
    out->idle_ms = (uint32_t)(tcp_now_ms() - c->last_received_ms);
    out->unacked_bytes = c->send_count;
    out->unsent_bytes = flight < c->send_count ? c->send_count - flight : 0u;
    out->send_capacity = c->send_cap;
    out->receive_capacity = c->recv_cap;
    out->receive_window = c->rcv_wnd;
    out->send_scale = c->snd_wnd_shift;
    out->receive_scale = c->rcv_wnd_shift;
    out->sack_ok = c->sack_ok;
    tcp_leave(irq_flags);
    return 0;
}

int tcp_all_acknowledged(int32_t conn_id)
{
    uint64_t irq_flags = 0u;
    const tcp_connection_t *c = tcp_enter(conn_id, &irq_flags);
    if (c == NULL) return 1;
    const int done = !tcp_may_transmit(c) ||
                     (c->send_count == 0u &&
                      (c->fin_queued == 0u || c->fin_acked != 0u));
    tcp_leave(irq_flags);
    return done;
}

int32_t tcp_abort(int32_t conn_id)
{
    uint64_t irq_flags = 0u;
    tcp_connection_t *c = tcp_enter(conn_id, &irq_flags);
    if (c == NULL) return -1;
    if (c->state == TCP_STATE_LISTEN) {
        tcp_leave(irq_flags);
        return tcp_close(conn_id);
    }
    tcp_reset_locked(c);
    tcp_slot_free_locked(c);
    tcp_leave(irq_flags);
    return 0;
}

bool tcp_uses_address(uint32_t address)
{
    bool found = false;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);
    for (uint32_t i = 0; i < TCP_MAX_CONNECTIONS && !found; ++i) {
        const tcp_connection_t *c = &g_tcp_connections[i];
        found = c->in_use != 0u && (c->remote_ip == address || c->local_ip == address);
    }
    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    return found;
}

void tcp_on_unreachable(uint32_t remote_ip, uint16_t remote_port,
                        uint16_t local_port, int32_t error, uint32_t mtu)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);
    for (uint32_t i = 0; i < TCP_MAX_CONNECTIONS; ++i) {
        tcp_connection_t *c = &g_tcp_connections[i];
        if (c->in_use == 0u || c->remote_ip != remote_ip ||
            c->remote_port != remote_port || c->local_port != local_port) {
            continue;
        }
        if (mtu != 0u) {
            const uint32_t overhead = tcp_header_overhead(remote_ip);
            const uint32_t mss = mtu > overhead + TCP_MIN_PEER_MSS
                                     ? mtu - overhead : TCP_MIN_PEER_MSS;
            if (tcp_may_transmit(c) && mss < tcp_conn_mss(c)) {
                c->snd_mss = (uint16_t)mss;
                c->snd_nxt = c->snd_una;
                c->recover = c->snd_max;
                c->rtt_timing = 0u;
                tcp_output_locked(c);
            }
        } else if (c->state == TCP_STATE_SYN_SENT) {
            c->error = (uint8_t)error;
            ++c->event_seq;
            tcp_release_locked(c);
        }
        break;
    }
    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    tcp_wake_pollers();
}

int32_t tcp_recv_status(int32_t conn_id, void *buf, uint32_t buf_len,
                        int peek, int *eof_out)
{
    if (eof_out != NULL) *eof_out = 0;
    if (conn_id < 0 || conn_id >= (int32_t)TCP_MAX_CONNECTIONS) return -1;
    if (buf == NULL && buf_len != 0u) return -1;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);

    tcp_connection_t *conn = &g_tcp_connections[conn_id];
    if (conn->in_use == 0u) {
        spinlock_unlock(&g_tcp_lock);
        irq_restore(irq_flags);
        return -1;
    }

    if (conn->state != TCP_STATE_ESTABLISHED &&
        conn->state != TCP_STATE_CLOSE_WAIT &&
        conn->state != TCP_STATE_FIN_WAIT_1 &&
        conn->state != TCP_STATE_FIN_WAIT_2 &&
        conn->recv_count == 0u) {
        int eof = conn->state == TCP_STATE_TIME_WAIT ||
                  conn->state == TCP_STATE_CLOSING ||
                  conn->state == TCP_STATE_LAST_ACK ||
                  (conn->state == TCP_STATE_CLOSED &&
                   (conn->error == 0u || conn->error == NET_EPIPE));
        spinlock_unlock(&g_tcp_lock);
        irq_restore(irq_flags);
        if (eof_out != NULL) *eof_out = eof;
        return eof ? 0 : -1;
    }
    if (conn->state == TCP_STATE_LISTEN ||
        conn->state == TCP_STATE_SYN_SENT ||
        conn->state == TCP_STATE_SYN_RECEIVED) {
        spinlock_unlock(&g_tcp_lock);
        irq_restore(irq_flags);
        return -1;
    }
    if (eof_out != NULL) {
        *eof_out = conn->recv_count == 0u && conn->state == TCP_STATE_CLOSE_WAIT;
    }

    if (peek) {
        uint32_t n = buf_len < conn->recv_count ? buf_len : conn->recv_count;
        recv_buf_copy_out(conn, (uint8_t *)buf, n);
        spinlock_unlock(&g_tcp_lock);
        irq_restore(irq_flags);
        return (int32_t)n;
    }

    uint32_t n = recv_buf_read(conn, (uint8_t *)buf, buf_len);
    if (n > 0u) {
        tcp_recv_grow_locked(conn, n);
    }
    conn->rcv_wnd = recv_buf_free(conn);

    const int32_t open = (int32_t)(conn->rcv_adv_edge - conn->rcv_nxt);
    if (n > 0u && (conn->state == TCP_STATE_ESTABLISHED ||
                   conn->state == TCP_STATE_FIN_WAIT_1 ||
                   conn->state == TCP_STATE_FIN_WAIT_2) &&
        (int32_t)conn->rcv_wnd - open >= (int32_t)(conn->recv_cap / 4u)) {
        tcp_send_ack_locked(conn);
    }

    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    return (int32_t)n;
}

int32_t tcp_recv(int32_t conn_id, void *buf, uint16_t buf_len)
{
    return tcp_recv_status(conn_id, buf, buf_len, 0, NULL);
}

int32_t tcp_peek(int32_t conn_id, void *buf, uint16_t buf_len)
{
    return tcp_recv_status(conn_id, buf, buf_len, 1, NULL);
}

static void tcp_drop_pending_locked(int32_t listener)
{
    for (uint32_t i = 0; i < TCP_MAX_CONNECTIONS; ++i) {
        tcp_connection_t *c = &g_tcp_connections[i];
        if (c->in_use != 0u && c->accept_pending != 0u &&
            c->parent_conn_id == listener) {
            tcp_reset_locked(c);
            tcp_slot_free_locked(c);
        }
    }
}

static int32_t tcp_finish_sending(int32_t conn_id, int release_ref)
{
    if (conn_id < 0 || conn_id >= (int32_t)TCP_MAX_CONNECTIONS) return -1;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);

    tcp_connection_t *conn = &g_tcp_connections[conn_id];
    if (conn->in_use == 0u) {
        spinlock_unlock(&g_tcp_lock);
        irq_restore(irq_flags);
        return -1;
    }

    if (release_ref) {
        conn->user_ref = 0u;
        if (conn->recv_count != 0u) {
            tcp_reset_locked(conn);
            tcp_slot_free_locked(conn);
            spinlock_unlock(&g_tcp_lock);
            irq_restore(irq_flags);
            return 0;
        }
    }
    switch (conn->state) {
    case TCP_STATE_LISTEN:
    case TCP_STATE_SYN_SENT:
    case TCP_STATE_CLOSED:
        if (!release_ref) {
            break;
        }
        if (conn->state == TCP_STATE_LISTEN) {
            tcp_drop_pending_locked(conn_id);
        }
        tcp_slot_free_locked(conn);
        break;

    case TCP_STATE_SYN_RECEIVED:
        tcp_reset_locked(conn);
        tcp_release_locked(conn);
        break;

    case TCP_STATE_ESTABLISHED:
    case TCP_STATE_CLOSE_WAIT:
        conn->fin_queued = 1u;
        conn->state = conn->state == TCP_STATE_ESTABLISHED
                          ? TCP_STATE_FIN_WAIT_1 : TCP_STATE_LAST_ACK;
        if (conn->snd_una == conn->snd_max) {
            conn->timer_start_ms = tcp_now_ms();
        }
        tcp_output_locked(conn);
        break;

    case TCP_STATE_FIN_WAIT_2:
        conn->timer_start_ms = tcp_now_ms();
        break;

    default:
        break;
    }

    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    return 0;
}

int32_t tcp_close(int32_t conn_id)
{
    return tcp_finish_sending(conn_id, 1);
}

int32_t tcp_shutdown_write(int32_t conn_id)
{
    return tcp_finish_sending(conn_id, 0);
}

tcp_state_t tcp_get_state(int32_t conn_id)
{
    if (conn_id < 0 || conn_id >= (int32_t)TCP_MAX_CONNECTIONS) return TCP_STATE_CLOSED;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);

    tcp_state_t s = TCP_STATE_CLOSED;
    if (g_tcp_connections[conn_id].in_use != 0u) {
        s = g_tcp_connections[conn_id].state;
    }

    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    return s;
}

int tcp_get_connection_info(int32_t conn_id, tcp_connection_info_t *info_out)
{
    if (conn_id < 0 || conn_id >= (int32_t)TCP_MAX_CONNECTIONS ||
        info_out == NULL) {
        return -1;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);
    const tcp_connection_t *connection = &g_tcp_connections[conn_id];
    if (connection->in_use == 0u) {
        spinlock_unlock(&g_tcp_lock);
        irq_restore(irq_flags);
        return -1;
    }
    info_out->local_ip = connection->local_ip;
    info_out->remote_ip = connection->remote_ip;
    info_out->local_port = connection->local_port;
    info_out->remote_port = connection->remote_port;
    info_out->state = connection->state;
    info_out->receive_available = connection->recv_count;
    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    return 0;
}

static uint32_t tcp_proc_swap32(uint32_t v)
{
    return (v >> 24) | ((v >> 8) & 0xFF00u) | ((v << 8) & 0xFF0000u) | (v << 24);
}

static uint32_t tcp_proc_state(tcp_state_t state)
{
    switch (state) {
    case TCP_STATE_ESTABLISHED:  return 0x01u;
    case TCP_STATE_SYN_SENT:     return 0x02u;
    case TCP_STATE_SYN_RECEIVED: return 0x03u;
    case TCP_STATE_FIN_WAIT_1:   return 0x04u;
    case TCP_STATE_FIN_WAIT_2:   return 0x05u;
    case TCP_STATE_TIME_WAIT:    return 0x06u;
    case TCP_STATE_CLOSE_WAIT:   return 0x08u;
    case TCP_STATE_LAST_ACK:     return 0x09u;
    case TCP_STATE_LISTEN:       return 0x0Au;
    case TCP_STATE_CLOSING:      return 0x0Bu;
    case TCP_STATE_CLOSED:
    default:                     return 0x07u;
    }
}

static uint32_t tcp_proc_address(char *out, uint32_t cap, uint32_t address, bool v6)
{
    if (!v6) {
        return (uint32_t)snprintf(out, cap, "%08X", tcp_proc_swap32(address));
    }
    uint8_t bytes[NET_ADDRESS_BYTES];
    uint32_t words[4];
    (void)net_address_get(address, bytes);
    memcpy(words, bytes, sizeof(words));
    return (uint32_t)snprintf(out, cap, "%08X%08X%08X%08X", words[0], words[1],
                              words[2], words[3]);
}

uint32_t tcp_format_proc_net(char *buf, uint32_t cap, bool v6)
{
    if (buf == NULL || cap == 0u) {
        return 0u;
    }
    uint32_t len = (uint32_t)snprintf(buf, cap,
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when "
        "retrnsmt   uid  timeout inode\n");
    uint32_t line = 0u;
    for (uint32_t i = 0; i < TCP_MAX_CONNECTIONS && len < cap; ++i) {
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&g_tcp_lock);
        const tcp_connection_t *c = &g_tcp_connections[i];
        const bool used = c->in_use != 0u;
        const uint32_t lip = c->local_ip, rip = c->remote_ip;
        const uint16_t lport = c->local_port, rport = c->remote_port;
        const tcp_state_t state = c->state;
        const uint32_t tx = c->send_count, rx = c->recv_count;
        const uint32_t retrans = c->backoff;
        spinlock_unlock(&g_tcp_lock);
        irq_restore(irq_flags);
        if (!used || v6 != (net_address_is_v6(lip) || net_address_is_v6(rip))) continue;
        char local[40];
        char remote[40];
        (void)tcp_proc_address(local, sizeof(local), lip, v6);
        (void)tcp_proc_address(remote, sizeof(remote), rip, v6);

        len += (uint32_t)snprintf(buf + len, cap - len,
            "%4u: %s:%04X %s:%04X %02X %08X:%08X 00:00000000 %08X "
            "%5u %8u %u\n",
            line, local, (unsigned)lport, remote,
            (unsigned)rport, tcp_proc_state(state), tx, rx, retrans,
            0u, 0u, 0u);
        ++line;
    }
    return len < cap ? len : cap;
}

int32_t tcp_connection_error(int32_t conn_id)
{
    if (conn_id < 0 || conn_id >= (int32_t)TCP_MAX_CONNECTIONS) return 0;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);
    const tcp_connection_t *c = &g_tcp_connections[conn_id];
    int32_t error = c->in_use != 0u ? (int32_t)c->error : 0;
    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    return error;
}

int32_t tcp_take_error(int32_t conn_id)
{
    uint64_t irq_flags = 0u;
    tcp_connection_t *c = tcp_enter(conn_id, &irq_flags);
    if (c == NULL) return 0;
    const int32_t error = (int32_t)c->error;
    c->error = 0u;
    tcp_leave(irq_flags);
    return error;
}

uint32_t tcp_event_seq(int32_t conn_id)
{
    if (conn_id < 0 || conn_id >= (int32_t)TCP_MAX_CONNECTIONS) return 0u;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);
    const tcp_connection_t *connection = &g_tcp_connections[conn_id];
    uint32_t seq = connection->in_use != 0u ? connection->event_seq : 0u;
    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    return seq;
}

static uint32_t tcp_receive_low(const tcp_connection_t *c)
{
    const uint32_t most = c->recv_cap / 2u;
    const uint32_t low = c->options.receive_low;
    if (low <= 1u) return 1u;
    return low < most ? low : most;
}

static int tcp_send_ready(const tcp_connection_t *c)
{
    if (c->options.unsent_low != 0u) {
        const uint32_t flight = c->snd_nxt - c->snd_una;
        if (c->send_count > flight &&
            c->send_count - flight >= c->options.unsent_low) {
            return 0;
        }
    }
    return c->send_cap - c->send_count >= c->send_count / 2u + 1u;
}

uint32_t tcp_poll(int32_t conn_id, uint32_t events)
{
    if (conn_id < 0 || conn_id >= (int32_t)TCP_MAX_CONNECTIONS) return 0x0008u;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);
    tcp_connection_t *connection = &g_tcp_connections[conn_id];
    uint32_t ready = 0u;
    if (connection->in_use == 0u || connection->state == TCP_STATE_CLOSED) {
        ready = 0x0010u;
        if (connection->in_use != 0u && connection->error != 0u) {
            ready |= 0x0008u;
        }
        if (connection->in_use != 0u && connection->recv_count != 0u) {
            ready |= 0x0001u & events;
        }
    } else if (connection->state == TCP_STATE_LISTEN) {

        if ((events & 0x0001u) != 0u) {
            for (uint32_t i = 0; i < TCP_MAX_CONNECTIONS; ++i) {
                const tcp_connection_t *c = &g_tcp_connections[i];
                if (tcp_can_be_accepted(c, conn_id)) {
                    ready |= 0x0001u;
                    break;
                }
            }
        }
    } else {

        if ((events & 0x0001u) != 0u &&
            (connection->recv_count >= tcp_receive_low(connection) ||
             connection->state == TCP_STATE_CLOSE_WAIT ||
             connection->state == TCP_STATE_CLOSING ||
             connection->state == TCP_STATE_LAST_ACK ||
             connection->state == TCP_STATE_TIME_WAIT))
            ready |= 0x0001u;

        if ((events & 0x0004u) != 0u &&
            (connection->state == TCP_STATE_ESTABLISHED ||
             connection->state == TCP_STATE_CLOSE_WAIT) &&
            tcp_send_ready(connection))
            ready |= 0x0004u;

        const int peer_done = connection->state == TCP_STATE_CLOSE_WAIT ||
                              connection->state == TCP_STATE_CLOSING ||
                              connection->state == TCP_STATE_LAST_ACK ||
                              connection->state == TCP_STATE_TIME_WAIT;
        if (peer_done) {
            ready |= 0x2000u & events;
            if (connection->state != TCP_STATE_CLOSE_WAIT) {
                ready |= 0x0010u;
            }
        }
    }
    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    return ready;
}

static void tcp_fail_locked(tcp_connection_t *c, int32_t error)
{
    c->error = (uint8_t)error;
    ++c->event_seq;
    tcp_release_locked(c);
}

static uint32_t tcp_wait_ms(const tcp_connection_t *c)
{
    const uint32_t shift = c->backoff < TCP_MAX_BACKOFF_SHIFT
                               ? c->backoff : TCP_MAX_BACKOFF_SHIFT;
    const uint32_t wait = c->rto_ms << shift;
    return wait < TCP_RTO_MAX_MS ? wait : TCP_RTO_MAX_MS;
}

static int tcp_timer_syn_locked(tcp_connection_t *c, uint64_t now)
{
    const uint32_t shift = c->backoff < TCP_MAX_BACKOFF_SHIFT
                               ? c->backoff : TCP_MAX_BACKOFF_SHIFT;
    if (now - c->timer_start_ms < ((uint64_t)TCP_SYN_TIMEOUT_MS << shift)) {
        return 0;
    }
    if (++c->backoff > c->options.syn_retries) {
        tcp_fail_locked(c, NET_ETIMEDOUT);
        return 1;
    }
    c->timer_start_ms = now;
    if (c->state == TCP_STATE_SYN_SENT) {
        (void)tcp_send_syn(c, 0u, TCP_FLAG_SYN);
    } else {
        (void)tcp_send_syn(c, c->rcv_nxt, TCP_FLAG_SYN | TCP_FLAG_ACK);
    }
    return 0;
}

static int tcp_gave_up_locked(tcp_connection_t *c, uint64_t now, int probing)
{
    if (c->waiting_since_ms == 0u) {
        c->waiting_since_ms = c->timer_start_ms;
    }
    uint64_t since = c->waiting_since_ms;
    if (probing && c->user_ref != 0u && c->last_received_ms > since) {
        since = c->last_received_ms;
    }
    uint32_t limit = c->user_ref != 0u ? TCP_GIVE_UP_MS : TCP_ORPHAN_GIVE_UP_MS;
    if (c->options.user_timeout_ms != 0u) {
        limit = c->options.user_timeout_ms;
    }
    if (now - since < limit) {
        return 0;
    }
    tcp_reset_locked(c);
    tcp_fail_locked(c, NET_ETIMEDOUT);
    return 1;
}

static int tcp_timer_data_locked(tcp_connection_t *c, uint64_t now)
{
    if (c->snd_max != c->snd_una) {
        if (now - c->timer_start_ms < tcp_wait_ms(c)) {
            return 0;
        }
        if (tcp_gave_up_locked(c, now, c->snd_wnd == 0u)) {
            return 1;
        }
        if (c->backoff == 0u) {
            tcp_reduce_window_locked(c);
        }
        ++c->backoff;
        c->cwnd = tcp_conn_mss(c);
        c->recovering = 0u;
        c->dup_acks = 0u;
        c->recover = c->snd_max;
        c->snd_nxt = c->snd_una;
        c->window_limited = 1u;
        c->timer_start_ms = now;
        tcp_retransmit_head_locked(c);
        return 0;
    }
    if (c->send_count == 0u) {
        tcp_output_locked(c);
        return 0;
    }
    tcp_output_locked(c);
    if (c->snd_max != c->snd_una || now - c->timer_start_ms < tcp_wait_ms(c)) {
        return 0;
    }
    if (tcp_gave_up_locked(c, now, 1)) {
        return 1;
    }
    ++c->backoff;
    c->timer_start_ms = now;
    if (c->snd_wnd == 0u) {
        (void)tcp_send_conn(c, c->snd_una - 1u, TCP_FLAG_ACK, NULL, 0u);
    }
    return 0;
}

static int tcp_timer_keepalive_locked(tcp_connection_t *c, uint64_t now)
{
    if (c->options.keepalive == 0u || c->snd_max != c->snd_una ||
        c->send_count != 0u) {
        return 0;
    }
    if (c->keep_probes == 0u) {
        if (now - c->last_received_ms < (uint64_t)c->options.keep_idle_s * 1000u) {
            return 0;
        }
    } else if (now - c->keep_sent_ms <
               (uint64_t)c->options.keep_interval_s * 1000u) {
        return 0;
    } else if (c->keep_probes >= c->options.keep_count) {
        tcp_reset_locked(c);
        tcp_fail_locked(c, NET_ETIMEDOUT);
        return 1;
    }
    ++c->keep_probes;
    c->keep_sent_ms = now;
    (void)tcp_send_conn(c, c->snd_una - 1u, TCP_FLAG_ACK, NULL, 0u);
    return 0;
}

void tcp_process_timer(void)
{
    int failed = 0;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_tcp_lock);
    const uint64_t now = tcp_now_ms();
    uint32_t left = g_tcp_live;

    for (uint32_t i = 0; i < TCP_MAX_CONNECTIONS && left != 0u; ++i) {
        tcp_connection_t *c = &g_tcp_connections[i];
        if (c->in_use == 0u) continue;
        --left;

        switch (c->state) {
        case TCP_STATE_TIME_WAIT:
            if (now - c->time_wait_start_ms >= TCP_TIME_WAIT_MS) {
                tcp_release_locked(c);
            }
            break;
        case TCP_STATE_SYN_SENT:
        case TCP_STATE_SYN_RECEIVED:
            failed |= tcp_timer_syn_locked(c, now);
            break;
        case TCP_STATE_FIN_WAIT_2:
            if (c->user_ref == 0u) {
                if (now - c->timer_start_ms >= TCP_FIN_WAIT2_MS) {
                    tcp_release_locked(c);
                }
            } else {
                failed |= tcp_timer_keepalive_locked(c, now);
            }
            break;
        case TCP_STATE_ESTABLISHED:
        case TCP_STATE_CLOSE_WAIT:
        case TCP_STATE_FIN_WAIT_1:
        case TCP_STATE_CLOSING:
        case TCP_STATE_LAST_ACK:
            if (tcp_timer_data_locked(c, now)) {
                failed = 1;
            } else {
                failed |= tcp_timer_keepalive_locked(c, now);
            }
            break;
        default:
            break;
        }
    }

    spinlock_unlock(&g_tcp_lock);
    irq_restore(irq_flags);
    if (failed) {
        tcp_wake_pollers();
    }
}
