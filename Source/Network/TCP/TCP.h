#pragma once

#include <stdbool.h>
#include <stdint.h>

#define TCP_PROTOCOL_NUMBER  6u

#define TCP_MAX_CONNECTIONS  1024u

#define TCP_RECV_BUF_SIZE     65536u
#define TCP_RECV_BUF_MAX      1048576u
#define TCP_RECV_WND_SHIFT    5u
#define TCP_OOO_RANGES        8u
#define TCP_SEND_BUF_SIZE    16384u
#define TCP_MAX_SEGMENT_DATA 1460u
#define TCP_DEFAULT_WINDOW   65535u
#define TCP_RETRANSMIT_MS    1000u

#define TCP_SYN_RETRIES      6u
#define TCP_MAX_RETRANSMITS  8u
#define TCP_MAX_BACKOFF_SHIFT 6u
#define TCP_TIME_WAIT_MS     2000u

#define TCP_FIN_WAIT2_MS     60000u

#define TCP_DUPACK_THRESHOLD 3u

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
    uint32_t local_ip;
    uint32_t remote_ip;
    uint16_t local_port;
    uint16_t remote_port;
    tcp_state_t state;

    uint32_t snd_una;
    uint32_t snd_nxt;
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
    uint16_t send_head;
    uint16_t send_tail;
    uint16_t send_count;

    uint64_t last_send_tick;
    uint32_t retransmit_count;

    uint64_t time_wait_start;

    uint8_t  in_use;
    uint8_t  accept_pending;

    uint8_t  user_ref;

    uint8_t  error;

    uint16_t snd_mss;

    uint8_t  dup_acks;

    uint8_t  recovering;
    int32_t  parent_conn_id;
    uint16_t listen_backlog;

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

typedef void (*tcp_accept_callback_t)(int32_t conn_id);

void tcp_init(void);

int32_t tcp_connect(uint32_t remote_ip, uint16_t remote_port, uint16_t local_port);

int32_t tcp_connection_error(int32_t conn_id);
int tcp_local_port_in_use(uint16_t local_port);

int32_t tcp_listen(uint16_t port);
int tcp_set_listen_backlog(int32_t conn_id, uint16_t backlog);

int32_t tcp_accept(int32_t listen_conn_id);

int32_t tcp_send(int32_t conn_id, const void *data, uint16_t len);

int32_t tcp_recv(int32_t conn_id, void *buf, uint16_t buf_len);

int32_t tcp_peek(int32_t conn_id, void *buf, uint16_t buf_len);

int32_t tcp_recv_status(int32_t conn_id, void *buf, uint16_t buf_len,
                        int peek, int *eof_out);

int32_t tcp_close(int32_t conn_id);

int32_t tcp_shutdown_write(int32_t conn_id);

tcp_state_t tcp_get_state(int32_t conn_id);
int tcp_get_connection_info(int32_t conn_id, tcp_connection_info_t *info_out);

uint32_t tcp_format_proc_net(char *buf, uint32_t cap);
uint32_t tcp_poll(int32_t conn_id, uint32_t events);

uint32_t tcp_event_seq(int32_t conn_id);

void tcp_process_timer(void);

void tcp_rx_batch_begin(void);
void tcp_rx_batch_end(void);
