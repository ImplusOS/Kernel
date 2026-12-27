#pragma once

#include <stdbool.h>
#include <stdint.h>

#define TCP_PROTOCOL_NUMBER  6u

#define TCP_MAX_CONNECTIONS  1024u

#define TCP_RECV_BUF_SIZE     65536u
#define TCP_RECV_BUF_MAX      1048576u
#define TCP_RECV_WND_SHIFT    5u
#define TCP_OOO_RANGES        8u
#define TCP_SEND_BUF_SIZE     65536u
#define TCP_SEND_BUF_MAX      1048576u
#define TCP_BUF_MIN           4096u
#define TCP_MAX_SEGMENT_DATA 1460u
#define TCP_DEFAULT_WINDOW   65535u

#define TCP_SYN_TIMEOUT_MS    1000u
#define TCP_SYN_RETRIES       6u
#define TCP_RTO_MIN_MS        200u
#define TCP_RTO_INITIAL_MS    1000u
#define TCP_RTO_MAX_MS        60000u
#define TCP_MAX_BACKOFF_SHIFT 6u
#define TCP_GIVE_UP_MS        180000u
#define TCP_ORPHAN_GIVE_UP_MS 60000u
#define TCP_CORK_MS           200u
#define TCP_TIME_WAIT_MS      2000u
#define TCP_FIN_WAIT2_MS      60000u

#define TCP_DUPACK_THRESHOLD  3u
#define TCP_INITIAL_SEGMENTS  10u
#define TCP_CWND_MAX          4194304u

#define TCP_KEEP_IDLE_S       7200u
#define TCP_KEEP_INTERVAL_S   75u
#define TCP_KEEP_COUNT        9u

typedef enum {
    TCP_STATE_CLOSED = 0,
    TCP_STATE_LISTEN,
    TCP_STATE_SYN_SENT,
    TCP_STATE_SYN_RECEIVED,
    TCP_STATE_ESTABLISHED,
    TCP_STATE_FIN_WAIT_1,
    TCP_STATE_FIN_WAIT_2,
    TCP_STATE_CLOSE_WAIT,
    TCP_STATE_CLOSING,
    TCP_STATE_LAST_ACK,
    TCP_STATE_TIME_WAIT,
} tcp_state_t;

#define TCP_FLAG_FIN  0x01u
#define TCP_FLAG_SYN  0x02u
#define TCP_FLAG_RST  0x04u
#define TCP_FLAG_PSH  0x08u
#define TCP_FLAG_ACK  0x10u
#define TCP_FLAG_URG  0x20u

typedef struct {
    uint8_t  nodelay;
    uint8_t  cork;
    uint8_t  delays_acks;
    uint8_t  keepalive;
    uint8_t  ttl;
    uint8_t  tos;
    uint8_t  syn_retries;
    uint8_t  interface;
    uint16_t mss;
    uint32_t keep_idle_s;
    uint32_t keep_interval_s;
    uint32_t keep_count;
    uint32_t user_timeout_ms;
    uint32_t receive_low;
    uint32_t unsent_low;
    uint32_t send_buffer;
    uint32_t receive_buffer;
} tcp_options_t;

typedef struct {
    uint32_t local_ip;
    uint32_t remote_ip;
    uint16_t local_port;
    uint16_t remote_port;
    tcp_state_t state;

    tcp_options_t options;

    uint32_t snd_una;
    uint32_t snd_nxt;
    uint32_t snd_max;
    uint32_t snd_wnd;
    uint32_t rcv_nxt;
    uint32_t rcv_wnd;
    uint32_t iss;
    uint32_t irs;

    uint8_t *recv_buf;
    uint32_t recv_cap;
    uint32_t recv_head;
    uint32_t recv_tail;
    uint32_t recv_count;
    struct {
        uint32_t start;
        uint32_t end;
    } ooo[TCP_OOO_RANGES];
    uint8_t  ooo_count;
    uint8_t  ooo_latest;

    uint8_t  sack_ok;
    uint8_t  snd_wnd_shift;
    uint8_t  rcv_wnd_shift;
    uint8_t  ack_owed;

    uint32_t rcv_adv_edge;

    uint64_t grow_start_ns;
    uint32_t grow_bytes;

    uint8_t *send_buf;
    uint32_t send_cap;
    uint32_t send_head;
    uint32_t send_count;

    uint8_t  fin_queued;
    uint8_t  fin_acked;
    uint8_t  more_coming;
    uint8_t  window_limited;
    uint32_t small_end;

    uint32_t cwnd;
    uint32_t ssthresh;
    uint32_t recover;
    uint32_t cubic_max;
    uint32_t cubic_origin;
    uint32_t cubic_friendly;
    uint32_t cubic_k_ms;
    uint64_t cubic_epoch_ms;

    uint8_t  rtt_timing;
    uint32_t rtt_seq;
    uint64_t rtt_start_ms;
    uint32_t srtt8_ms;
    uint32_t rttvar4_ms;
    uint32_t rto_ms;

    uint64_t timer_start_ms;
    uint64_t last_received_ms;
    uint64_t waiting_since_ms;
    uint64_t keep_sent_ms;
    uint64_t queued_ms;
    uint32_t keep_probes;
    uint32_t backoff;
    uint32_t retransmitted;

    uint64_t time_wait_start_ms;

    uint8_t  in_use;
    uint8_t  accept_pending;

    uint8_t  user_ref;

    uint8_t  error;

    uint16_t snd_mss;

    uint8_t  dup_acks;

    uint8_t  recovering;
    int32_t  parent_conn_id;
    uint16_t listen_backlog;
    uint8_t  listen_shared;

    uint32_t event_seq;
} tcp_connection_t;

typedef struct {
    uint32_t local_ip;
    uint32_t remote_ip;
    uint16_t local_port;
    uint16_t remote_port;
    tcp_state_t state;
    uint32_t receive_available;
} tcp_connection_info_t;

typedef struct {
    tcp_state_t state;
    uint32_t backoff;
    uint32_t rto_ms;
    uint32_t rtt_ms;
    uint32_t rttvar_ms;
    uint32_t send_mss;
    uint32_t cwnd_segments;
    uint32_t ssthresh_segments;
    uint32_t unacked_segments;
    uint32_t retransmitted;
    uint32_t idle_ms;
    uint32_t unsent_bytes;
    uint32_t unacked_bytes;
    uint32_t send_capacity;
    uint32_t receive_capacity;
    uint32_t receive_window;
    uint8_t  send_scale;
    uint8_t  receive_scale;
    uint8_t  sack_ok;
} tcp_metrics_t;

void tcp_init(void);

void tcp_options_init(tcp_options_t *options);

int32_t tcp_connect(uint32_t remote_ip, uint16_t remote_port, uint16_t local_port);
int32_t tcp_connect_with(uint32_t local_ip, uint32_t remote_ip, uint16_t remote_port,
                         uint16_t local_port, const tcp_options_t *options);

int32_t tcp_set_options(int32_t conn_id, const tcp_options_t *options);
int32_t tcp_get_metrics(int32_t conn_id, tcp_metrics_t *out);

#define TCP_SEND_MORE 0x1u
int32_t tcp_send_bytes(int32_t conn_id, const void *data, uint32_t len,
                       uint32_t flags);

int32_t tcp_abort(int32_t conn_id);
int tcp_all_acknowledged(int32_t conn_id);

void tcp_on_unreachable(uint32_t remote_ip, uint16_t remote_port,
                        uint16_t local_port, int32_t error, uint32_t mtu);

int32_t tcp_connection_error(int32_t conn_id);
int32_t tcp_take_error(int32_t conn_id);
int tcp_local_port_in_use(uint32_t local_ip, uint16_t local_port);
bool tcp_uses_address(uint32_t address);

int32_t tcp_listen(uint16_t port);
int32_t tcp_listen_with(uint32_t local_ip, uint16_t port, uint16_t backlog,
                        int shared, const tcp_options_t *options);
int tcp_port_has_listener(uint32_t local_ip, uint16_t port);
int tcp_set_listen_backlog(int32_t conn_id, uint16_t backlog);

int32_t tcp_accept(int32_t listen_conn_id);

int32_t tcp_send(int32_t conn_id, const void *data, uint16_t len);

int32_t tcp_recv(int32_t conn_id, void *buf, uint16_t buf_len);

int32_t tcp_peek(int32_t conn_id, void *buf, uint16_t buf_len);

int32_t tcp_recv_status(int32_t conn_id, void *buf, uint32_t buf_len,
                        int peek, int *eof_out);

int32_t tcp_close(int32_t conn_id);

int32_t tcp_shutdown_write(int32_t conn_id);

tcp_state_t tcp_get_state(int32_t conn_id);
int tcp_get_connection_info(int32_t conn_id, tcp_connection_info_t *info_out);

uint32_t tcp_format_proc_net(char *buf, uint32_t cap, bool v6);
uint32_t tcp_poll(int32_t conn_id, uint32_t events);

uint32_t tcp_event_seq(int32_t conn_id);

void tcp_process_timer(void);

void tcp_rx_batch_begin(void);
void tcp_rx_batch_end(void);
