#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Core/Hardening/ClassicBpf.h"
#include "Network/IPv4.h"

struct ebpf_program;

#define RAW_PROTOCOL_HEADER 255u
#define RAW_LINK_ALL        3u
#define RAW_FRAME_MAX       1514u
#define RAW_ICMP_FILTER_WORDS 8u

typedef enum { RAW_PING = 1, RAW_IP, RAW_FRAME, RAW_FRAME_COOKED } raw_kind_t;

typedef enum {
    RAW_TO_HOST = 0, RAW_TO_ALL, RAW_TO_GROUP, RAW_TO_OTHER, RAW_OUTGOING
} raw_direction_t;

typedef struct {
    uint16_t type;
    uint8_t  direction;
    uint32_t interface;
    uint8_t  address[6];
} raw_link_t;

typedef struct {
    uint32_t   source;
    uint32_t   target;
    uint32_t   length;
    uint8_t    ttl;
    uint8_t    tos;
    raw_link_t link;
} raw_message_t;

int32_t raw_open(int32_t key, raw_kind_t kind, bool v6, uint16_t protocol);
void raw_close(int32_t key);

int32_t raw_bind_address(int32_t key, uint32_t address);
int32_t raw_bind_ident(int32_t key, uint16_t *ident);
int32_t raw_bind_link(int32_t key, uint32_t interface, uint16_t type);
uint32_t raw_bound_interface(int32_t key);
void raw_set_peer(int32_t key, uint32_t peer);
void raw_set_buffer(int32_t key, uint32_t bytes);
void raw_set_header_included(int32_t key, bool included);
int32_t raw_set_checksum_offset(int32_t key, int32_t offset);
void raw_set_icmp_filter(int32_t key, const uint32_t blocked[RAW_ICMP_FILTER_WORDS]);
int32_t raw_set_extended_program(int32_t key, struct ebpf_program *program);
int32_t raw_set_program(int32_t key, const bpf_insn_t *program, uint32_t count);
int32_t raw_set_membership(int32_t key, uint32_t group, bool join);

int32_t raw_send(int32_t key, uint32_t target, uint32_t source, const raw_link_t *link,
                 const ipv4_send_options_t *options, const void *data, uint32_t length);
int32_t raw_take(int32_t key, void *out, uint32_t capacity, bool peek, raw_message_t *message);
int32_t raw_next_length(int32_t key);
uint32_t raw_arrivals(int32_t key);
bool raw_uses_address(uint32_t address);

void raw_deliver(const ipv4_packet_info_t *info, const uint8_t *payload, uint16_t length);
void raw_deliver_frame(uint32_t interface, const uint8_t *frame, uint32_t length, bool outgoing);
