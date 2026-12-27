#pragma once

#include "Compat/Linux/Linux_Bpf.h"
#include "Core/Ebpf/EbpfCgroup.h"

#define BPF_DATA_MAX 65535u

typedef struct {
    uint32_t map_type, key_size, value_size, max_entries, map_flags, inner_map_fd, numa_node;
    char     name[EBPF_NAME_BYTES];
    uint32_t interface, types_fd, key_type, value_type, kernel_type;
    uint64_t extra;
    int32_t  value_types_fd, token_fd;
} bpf_map_create_t;

typedef struct {
    uint32_t map_fd, unused;
    uint64_t key, value, flags;
} bpf_element_t;

typedef struct {
    uint64_t start, next, keys, values;
    uint32_t count, map_fd;
    uint64_t element_flags, flags;
} bpf_batch_t;

typedef struct {
    uint32_t type, count;
    uint64_t code, license;
    uint32_t log_level, log_size;
    uint64_t log;
    uint32_t kernel_version, flags;
    char     name[EBPF_NAME_BYTES];
    uint32_t interface, attach_type, types_fd, function_record;
    uint64_t functions;
    uint32_t function_count, line_record;
    uint64_t lines;
    uint32_t line_count, attach_type_id, attach_program_fd, relocation_count;
    uint64_t descriptors, relocations;
    uint32_t relocation_record, log_needed;
    int32_t  token_fd;
    uint32_t descriptor_count;
} bpf_load_t;

typedef struct {
    uint64_t path;
    uint32_t fd, flags;
    int32_t  directory;
    uint32_t unused;
} bpf_pin_t;

typedef struct {
    uint32_t target_fd, program_fd, type, flags, replaced_fd, relative_fd;
    uint64_t revision;
} bpf_attach_t;

typedef struct {
    uint32_t program_fd, result, bytes_in, bytes_out;
    uint64_t data_in, data_out;
    uint32_t repeat, duration, context_in_bytes, context_out_bytes;
    uint64_t context_in, context_out;
    uint32_t flags, cpu, batch, unused;
} bpf_test_t;

typedef struct {
    uint32_t id, next, flags, unused;
} bpf_id_t;

typedef struct {
    uint32_t fd, bytes;
    uint64_t info;
} bpf_info_t;

typedef struct {
    uint32_t target_fd, type, query_flags, attach_flags;
    uint64_t programs;
    uint32_t count, unused;
    uint64_t program_flags, links, link_flags, revision;
} bpf_query_t;

typedef struct {
    uint64_t types, log;
    uint32_t bytes, log_bytes, log_level, log_needed, flags;
    int32_t  token_fd;
} bpf_types_t;

typedef struct {
    uint32_t program_fd, target_fd, type, flags;
    uint32_t type_id, unused;
    uint64_t cookie;
} bpf_link_t;

typedef union {
    uint8_t          bytes[176];
    bpf_map_create_t create;
    bpf_element_t    element;
    bpf_batch_t      batch;
    bpf_load_t       load;
    bpf_pin_t        pin;
    bpf_attach_t     attach;
    bpf_test_t       test;
    bpf_id_t         id;
    bpf_info_t       info;
    bpf_query_t      query;
    bpf_types_t      types;
    bpf_link_t       link;
} bpf_attributes_t;

_Static_assert(offsetof(bpf_map_create_t, extra) == 64u, "map_extra");
_Static_assert(offsetof(bpf_load_t, descriptors) == 120u, "fd_array");
_Static_assert(offsetof(bpf_load_t, token_fd) == 144u, "prog_token_fd");
_Static_assert(offsetof(bpf_test_t, context_in) == 48u, "ctx_in");
_Static_assert(offsetof(bpf_query_t, count) == 24u, "prog_cnt");

typedef struct {
    ebpf_object_t object;
    uint8_t      *data;
    uint32_t      bytes;
} bpf_type_data_t;

typedef struct {
    ebpf_object_t   object;
    ebpf_program_t *program;
    uint32_t        attach_type;
    uint32_t        group;
    uint32_t        serial;
    uint64_t        event;
} bpf_link_object_t;

uint64_t linux_perf_event_of(int32_t fd);

int64_t linux_bpf_install(ebpf_object_t *object, bool read_only);
ebpf_object_t *linux_bpf_object_of(int32_t fd, bool *read_only);
void *linux_bpf_object_as(int32_t fd, ebpf_kind_t kind);
bool linux_bpf_may(uint32_t capability);

int64_t linux_bpf_element(uint32_t command, const bpf_element_t *how);
int64_t linux_bpf_batch(uint32_t command, bpf_batch_t *how);
int64_t linux_bpf_load(bpf_load_t *how);
int64_t linux_bpf_test(bpf_test_t *how);
int64_t linux_bpf_info(bpf_info_t *how);
int64_t linux_bpf_attach(uint32_t command, const bpf_attach_t *how);
int64_t linux_bpf_query(bpf_query_t *how);
int64_t linux_bpf_link(const bpf_link_t *how);
int64_t linux_bpf_link_change(uint32_t command, const bpf_attributes_t *how);
