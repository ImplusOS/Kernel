#include "Compat/Linux/Linux_BpfInternal.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Perf/PerfEvents.h"
#include "Core/Process/CgroupInternal.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Syscall/Syscall_File.h"
#include "Core/Timer/Timer.h"
#include "Core/Usercopy/Usercopy.h"
#include "Core/VFS/CgroupFS.h"
#include "Compat/Linux/Linux_FdTable.h"

#define CAPABILITY_NETWORK 12u
#define CAPABILITY_BPF     39u
#define LICENSE_BYTES      128u
#define LOAD_FLAGS_KNOWN   0x0Fu
#define LOG_BYTES_MAX      (1u << 20)
#define ETHERNET_BYTES     14u
#define PACKET_VIEW_BYTES  192u
#define REPEAT_MAX         1000000u
#define WIDE_LOAD          0x18u
#define LINK_CGROUP        3u
#define LINK_PERF_EVENT    7u
#define LINK_IS_EVENT      6u
#define QUERY_EFFECTIVE    1u
#define QUERY_TYPES        0x003E0805E07CFF4Full

enum { PROGRAM_ATTACH = 8, PROGRAM_DETACH = 9, LINK_UPDATE = 29, LINK_DETACH = 34 };

typedef struct {
    uint32_t type, id;
    uint8_t  tag[EBPF_TAG_BYTES];
    uint32_t native_bytes, code_bytes;
    uint64_t native, code, load_time;
    uint32_t owner, map_count;
    uint64_t maps;
    char     name[EBPF_NAME_BYTES];
    uint32_t interface, is_gpl;
    uint64_t namespace_device, namespace_node;
    uint32_t symbols, lengths;
    uint64_t symbol_list, length_list;
    uint32_t types, function_record;
    uint64_t functions;
    uint32_t function_count, line_count;
    uint64_t lines, native_lines;
    uint32_t native_line_count, line_record, native_line_record, tag_count;
    uint64_t tags, run_time, run_count, missed;
    uint32_t checked, attach_object, attach_type, unused;
} program_info_t;

typedef struct {
    uint32_t type, id, key_size, value_size, entries, flags;
    char     name[EBPF_NAME_BYTES];
    uint32_t interface, kernel_type;
    uint64_t namespace_device, namespace_node;
    uint32_t types, key_type, value_type, unused;
    uint64_t extra;
} map_info_t;

typedef struct {
    uint64_t data;
    uint32_t bytes, id;
    uint64_t name;
    uint32_t name_bytes, is_kernel;
} types_info_t;

typedef struct {
    uint32_t type, id, program, unused;
    uint64_t target;
    uint32_t attach_type, unused_end;
} link_info_t;

_Static_assert(offsetof(program_info_t, tags) == 184u && sizeof(program_info_t) == 232u, "bpf_prog_info");
_Static_assert(sizeof(map_info_t) == 88u, "bpf_map_info");

static bool fetch(void *to, uint64_t from, uint64_t bytes)
{
    return copy_from_user(to, (const void *)(uintptr_t)from, bytes) == 0u;
}

static bool give(uint64_t to, const void *from, uint64_t bytes)
{
    return bytes == 0u || copy_to_user((void *)(uintptr_t)to, from, bytes) == 0u;
}

static bool license_is_gpl(const char *license)
{
    static const char *const known[] = {
        "GPL", "GPL v2", "GPL and additional rights", "Dual BSD/GPL", "Dual MIT/GPL", "Dual MPL/GPL",
    };
    for (uint32_t i = 0u; i < sizeof(known) / sizeof(known[0]); ++i) {
        if (strcmp(license, known[i]) == 0) return true;
    }
    return false;
}

static ebpf_map_t *find_map(const void *context, int32_t number, bool is_index)
{
    const bpf_load_t *how = context;
    if (is_index) {
        if (how->descriptors == 0u || number < 0 ||
            !fetch(&number, how->descriptors + (uint64_t)number * sizeof(number), sizeof(number))) {
            return NULL;
        }
    }
    return linux_bpf_object_as(number, EBPF_OBJECT_MAP);
}

static int32_t check_load(const bpf_load_t *how)
{
    const uint32_t attach = how->attach_type;
    if ((how->flags & ~LOAD_FLAGS_KNOWN) != 0u || how->interface != 0u || how->attach_type_id != 0u ||
        how->attach_program_fd != 0u || (how->log_level != 0u && how->log == 0u) ||
        (how->log == 0u) != (how->log_size == 0u) || how->log_level > 7u) {
        return EBPF_ERROR_INVALID;
    }
    if (!linux_bpf_may(CAPABILITY_BPF)) return EBPF_ERROR_PERMISSION;
    if (how->count == 0u || how->count > EBPF_PROGRAM_MAX) return EBPF_ERROR_TOO_BIG;
    if (how->type == EBPF_PROGRAM_CGROUP_ADDRESS) {
        return ebpf_cgroup_attach_fits(how->type, attach) ? 0 : EBPF_ERROR_INVALID;
    }
    if (how->type == EBPF_PROGRAM_CGROUP_SOCKET) {
        return attach == 0u || ebpf_cgroup_attach_fits(how->type, attach) ? 0 : EBPF_ERROR_INVALID;
    }
    return ebpf_context_size(how->type) == 0u ? EBPF_ERROR_INVALID : 0;
}

int64_t linux_bpf_load(bpf_load_t *how)
{
    char license[LICENSE_BYTES] = { 0 };
    int32_t rc = check_load(how);
    if (rc != 0) return rc;
    const int copied = copy_user_cstring_s(license, sizeof(license), (const char *)(uintptr_t)how->license);
    if (copied < 0) return EBPF_ERROR_FAULT;
    const uint64_t bytes = (uint64_t)how->count * sizeof(ebpf_instruction_t);
    ebpf_instruction_t *code = malloc(bytes);
    if (code == NULL) return EBPF_ERROR_NO_MEMORY;
    if (!fetch(code, how->code, bytes)) {
        free(code);
        return EBPF_ERROR_FAULT;
    }
    ebpf_program_request_t request = {
        .type = how->type, .attach_type = how->attach_type, .count = how->count,
        .is_gpl = license_is_gpl(license), .owner = process_access_uid(process_get_current_pid()),
    };
    if (how->type == EBPF_PROGRAM_CGROUP_SOCKET && how->attach_type == 0u) {
        request.attach_type = EBPF_ATTACH_SOCKET_CREATE;
    }
    memcpy(request.name, how->name, sizeof(request.name) - 1u);
    ebpf_log_t log = { .room = how->log_size < LOG_BYTES_MAX ? how->log_size : LOG_BYTES_MAX };
    if (how->log_level != 0u) {
        log.text = malloc(log.room);
        if (log.text == NULL) {
            free(code);
            return EBPF_ERROR_NO_MEMORY;
        }
        log.text[0] = '\0';
    }
    ebpf_program_t *program = NULL;
    rc = ebpf_program_load(&request, code, find_map, how, &log, &program);
    if (log.text != NULL) {
        how->log_needed = log.used + 1u;
        const bool given = give(how->log, log.text, log.used + 1u);
        free(log.text);
        if (rc == 0 && (!given || log.truncated)) {
            ebpf_object_drop(&program->object, true);
            return given ? EBPF_ERROR_NO_SPACE : EBPF_ERROR_FAULT;
        }
    }
    return rc != 0 ? rc : linux_bpf_install(&program->object, false);
}

static bool context_is_allowed(const uint32_t given[PACKET_VIEW_BYTES / sizeof(uint32_t)])
{
    enum { MARK = 2, PRIORITY = 8, FIRST_BLOCK = 12, LAST_BLOCK = 16 };
    for (uint32_t i = 0u; i < PACKET_VIEW_BYTES / sizeof(uint32_t); ++i) {
        if (given[i] != 0u && i != MARK && i != PRIORITY && (i < FIRST_BLOCK || i > LAST_BLOCK)) return false;
    }
    return true;
}

static int64_t run_test(const ebpf_program_t *program, bpf_test_t *how, uint8_t *packet)
{
    enum { LENGTH = 0, PROTOCOL = 4, INTERFACE = 10, DATA = 19, DATA_END = 20 };
    uint32_t context[PACKET_VIEW_BYTES / sizeof(uint32_t)] __attribute__((aligned(8))) = { 0u };
    const uint32_t given = how->context_in_bytes < sizeof(context) ? how->context_in_bytes
                                                                   : (uint32_t)sizeof(context);
    if (!fetch(packet, how->data_in, how->bytes_in) ||
        (given != 0u && !fetch(context, how->context_in, given))) {
        return EBPF_ERROR_FAULT;
    }
    if (!context_is_allowed(context)) return EBPF_ERROR_INVALID;
    const uint32_t length = how->bytes_in - ETHERNET_BYTES;
    uint16_t protocol;
    memcpy(&protocol, packet + ETHERNET_BYTES - sizeof(protocol), sizeof(protocol));
    context[LENGTH] = length;
    context[PROTOCOL] = protocol;
    context[INTERFACE] = 1u;
    context[DATA] = (uint32_t)EBPF_ADDRESS_PACKET;
    context[DATA_END] = (uint32_t)EBPF_ADDRESS_PACKET + length;
    const ebpf_input_t input = {
        .context = (uint8_t *)context, .context_size = sizeof(context),
        .packet = packet + ETHERNET_BYTES, .packet_size = length,
    };
    const uint32_t repeat = how->repeat == 0u ? 1u : how->repeat;
    ebpf_result_t result = { 0 };
    const uint64_t start = timer_monotonic_ns();
    for (uint32_t i = 0u; i < repeat && !result.failed; ++i) result = ebpf_program_run(program, &input);
    how->duration = (uint32_t)((timer_monotonic_ns() - start) / repeat);
    how->result = (uint32_t)result.value;
    memset(packet, 0, ETHERNET_BYTES);
    const uint32_t room = how->bytes_out;
    const uint32_t copied = room != 0u && room < how->bytes_in ? room : how->bytes_in;
    how->bytes_out = how->bytes_in;
    if (how->data_out != 0u && !give(how->data_out, packet, copied)) return EBPF_ERROR_FAULT;
    const uint32_t shown = how->context_out_bytes < sizeof(context) ? how->context_out_bytes
                                                                    : (uint32_t)sizeof(context);
    context[LENGTH] = 0u;
    context[PROTOCOL] = 0u;
    context[DATA] = 0u;
    context[DATA_END] = 0u;
    if (how->context_out != 0u) {
        if (!give(how->context_out, context, shown)) return EBPF_ERROR_FAULT;
        how->context_out_bytes = sizeof(context);
    }
    return how->data_out != 0u && copied < how->bytes_in ? EBPF_ERROR_NO_SPACE : 0;
}

int64_t linux_bpf_test(bpf_test_t *how)
{
    if ((how->context_in_bytes != 0u) != (how->context_in != 0u) ||
        (how->context_out_bytes != 0u) != (how->context_out != 0u) || how->flags != 0u ||
        how->cpu != 0u || how->batch != 0u || how->repeat > REPEAT_MAX) {
        return EBPF_ERROR_INVALID;
    }
    ebpf_program_t *program = linux_bpf_program_of((int32_t)how->program_fd);
    if (program == NULL) return EBPF_ERROR_BAD_FILE;
    int64_t rc = 0;
    if (program->shape.type != EBPF_PROGRAM_SOCKET_FILTER) {
        rc = EBPF_ERROR_UNSUPPORTED;
    } else if (how->bytes_in < ETHERNET_BYTES || how->bytes_in > BPF_DATA_MAX) {
        rc = EBPF_ERROR_INVALID;
    }
    uint8_t *packet = rc == 0 ? malloc(how->bytes_in) : NULL;
    if (rc == 0) rc = packet == NULL ? EBPF_ERROR_NO_MEMORY : run_test(program, how, packet);
    free(packet);
    ebpf_object_drop(&program->object, false);
    return rc;
}

static ebpf_instruction_t *shown_code(const ebpf_program_t *program)
{
    const uint64_t bytes = (uint64_t)program->shape.count * sizeof(ebpf_instruction_t);
    ebpf_instruction_t *code = malloc(bytes);
    if (code == NULL) return NULL;
    memcpy(code, program->code, bytes);
    for (uint32_t i = 0u; i + 1u < program->shape.count; ++i) {
        if (code[i].code != WIDE_LOAD) continue;
        const uint64_t value = (uint32_t)code[i].value | (uint64_t)(uint32_t)code[i + 1u].value << 32;
        const uint64_t tag = value >> EBPF_ADDRESS_TAG;
        const uint64_t slot = (value >> EBPF_ADDRESS_SLOT) & UINT16_MAX;
        if ((program->resolved[i / 8u] >> (i % 8u) & 1u) != 0u) {
            const bool is_function = tag == EBPF_TAG_FUNCTION;
            code[i].source = is_function ? 4u : tag == EBPF_TAG_VALUE ? 2u : 1u;
            code[i].value = is_function ? (int32_t)((int64_t)(uint32_t)value - (int64_t)i - 1)
                                        : (int32_t)program->maps[slot]->object.id;
            code[i + 1u].value = tag == EBPF_TAG_VALUE ? (int32_t)(uint32_t)value : 0;
        }
        ++i;
    }
    return code;
}

static int32_t program_info(const ebpf_program_t *program, program_info_t *info)
{
    const program_info_t asked = *info;
    const uint32_t code_bytes = program->shape.count * (uint32_t)sizeof(ebpf_instruction_t);
    memset(info, 0, sizeof(*info));
    info->type = program->shape.type;
    info->id = program->object.id;
    memcpy(info->tag, program->tag, sizeof(info->tag));
    info->load_time = program->load_time_ns;
    info->owner = program->shape.owner;
    info->is_gpl = program->shape.is_gpl ? 1u : 0u;
    info->checked = program->shape.count;
    memcpy(info->name, program->shape.name, sizeof(info->name));
    info->maps = asked.maps;
    info->map_count = program->map_count;
    for (uint32_t i = 0u; i < asked.map_count && i < program->map_count; ++i) {
        if (!give(asked.maps + i * sizeof(uint32_t), &program->maps[i]->object.id, sizeof(uint32_t))) {
            return EBPF_ERROR_FAULT;
        }
    }
    info->code = asked.code;
    info->code_bytes = code_bytes;
    if (asked.code_bytes == 0u) return 0;
    ebpf_instruction_t *code = shown_code(program);
    if (code == NULL) return EBPF_ERROR_NO_MEMORY;
    const bool given = give(asked.code, code, asked.code_bytes < code_bytes ? asked.code_bytes : code_bytes);
    free(code);
    return given ? 0 : EBPF_ERROR_FAULT;
}

static void map_info(const ebpf_map_t *map, map_info_t *info)
{
    memset(info, 0, sizeof(*info));
    info->type = map->shape.type;
    info->id = map->object.id;
    info->key_size = map->shape.key_size;
    info->value_size = map->shape.value_size;
    info->entries = map->shape.entries;
    info->flags = map->shape.flags;
    memcpy(info->name, map->shape.name, sizeof(info->name));
    info->types = map->types != NULL ? map->types->id : 0u;
    info->key_type = map->key_type;
    info->value_type = map->value_type;
}

static int32_t types_info(const bpf_type_data_t *types, types_info_t *info)
{
    const uint32_t copied = info->bytes < types->bytes ? info->bytes : types->bytes;
    if (!give(info->data, types->data, copied)) return EBPF_ERROR_FAULT;
    info->bytes = types->bytes;
    info->id = types->object.id;
    info->name_bytes = 0u;
    info->is_kernel = 0u;
    return 0;
}

static void link_info(const bpf_link_object_t *link, link_info_t *info)
{
    memset(info, 0, sizeof(*info));
    info->id = link->object.id;
    info->program = link->program->object.id;
    if (link->attach_type == EBPF_ATTACH_PERF_EVENT) {
        info->type = LINK_PERF_EVENT;
        info->target = LINK_IS_EVENT;
        return;
    }
    info->type = LINK_CGROUP;
    info->attach_type = link->attach_type;
    const bool live = cgroup_is_live(link->group) && cgroup_at(link->group)->serial == link->serial;
    info->target = live ? cgroupfs_identity(link->group) : 0u;
}

int64_t linux_bpf_info(bpf_info_t *how)
{
    union {
        program_info_t program;
        map_info_t     map;
        types_info_t   types;
        link_info_t    link;
    } info;
    ebpf_object_t *object = linux_bpf_object_of((int32_t)how->fd, NULL);
    if (object == NULL) return EBPF_ERROR_BAD_FILE;
    static const uint32_t sizes[EBPF_OBJECT_KINDS] = {
        [EBPF_OBJECT_MAP] = sizeof(map_info_t), [EBPF_OBJECT_PROGRAM] = sizeof(program_info_t),
        [EBPF_OBJECT_TYPES] = sizeof(types_info_t), [EBPF_OBJECT_LINK] = sizeof(link_info_t),
    };
    const uint32_t size = sizes[object->kind];
    const uint32_t shared = how->bytes < size ? how->bytes : size;
    int32_t rc = 0;
    memset(&info, 0, sizeof(info));
    if (!fetch(&info, how->info, shared)) rc = EBPF_ERROR_FAULT;
    for (uint32_t i = shared; rc == 0 && i < how->bytes; ++i) {
        uint8_t extra = 0u;
        if (!fetch(&extra, how->info + i, 1u)) rc = EBPF_ERROR_FAULT;
        else if (extra != 0u) rc = EBPF_ERROR_TOO_BIG;
    }
    if (rc == 0) {
        switch (object->kind) {
        case EBPF_OBJECT_PROGRAM: rc = program_info((ebpf_program_t *)object, &info.program); break;
        case EBPF_OBJECT_MAP:     map_info((ebpf_map_t *)object, &info.map); break;
        case EBPF_OBJECT_TYPES:   rc = types_info((bpf_type_data_t *)object, &info.types); break;
        default:                  link_info((bpf_link_object_t *)object, &info.link); break;
        }
    }
    if (rc == 0 && !give(how->info, &info, shared)) rc = EBPF_ERROR_FAULT;
    if (rc == 0) how->bytes = shared;
    ebpf_object_drop(object, false);
    return rc;
}

static uint32_t group_of(uint32_t fd)
{
    char path[256];
    return syscall_file_get_dir_path(lxfd_get((int32_t)fd), path, sizeof(path)) == 0 ? cgroupfs_group_of(path)
                                                                                    : CGROUP_MAX;
}

static bool attach_is_known(uint32_t type)
{
    return type < EBPF_CGROUP_ATTACHES && (ebpf_cgroup_attach_fits(EBPF_PROGRAM_CGROUP_DEVICE, type) ||
                                           ebpf_cgroup_attach_fits(EBPF_PROGRAM_CGROUP_SOCKET, type) ||
                                           ebpf_cgroup_attach_fits(EBPF_PROGRAM_CGROUP_ADDRESS, type));
}

static bool program_fits(const ebpf_program_t *program, uint32_t attach)
{
    if (!ebpf_cgroup_attach_fits(program->shape.type, attach)) return false;
    return program->shape.type == EBPF_PROGRAM_CGROUP_DEVICE || program->shape.attach_type == attach;
}

int64_t linux_bpf_attach(uint32_t command, const bpf_attach_t *how)
{
    const uint32_t known = EBPF_ATTACH_MAY_OVERRIDE | EBPF_ATTACH_MANY | EBPF_ATTACH_REPLACE;
    if (!linux_bpf_may(CAPABILITY_NETWORK)) return EBPF_ERROR_PERMISSION;
    if (!attach_is_known(how->type) || (how->flags & ~known) != 0u) return EBPF_ERROR_INVALID;
    const uint32_t group = group_of(how->target_fd);
    if (group >= CGROUP_MAX) return EBPF_ERROR_BAD_FILE;
    ebpf_program_t *program = linux_bpf_program_of((int32_t)how->program_fd);
    int32_t rc;
    if (command == PROGRAM_DETACH) {
        rc = ebpf_cgroup_detach(group, how->type, program, NULL);
    } else if (program == NULL) {
        rc = EBPF_ERROR_BAD_FILE;
    } else if (!program_fits(program, how->type)) {
        rc = EBPF_ERROR_INVALID;
    } else {
        ebpf_program_t *replaced = NULL;
        if ((how->flags & EBPF_ATTACH_REPLACE) != 0u) replaced = linux_bpf_program_of((int32_t)how->replaced_fd);
        rc = (how->flags & EBPF_ATTACH_REPLACE) != 0u && replaced == NULL
                 ? EBPF_ERROR_BAD_FILE
                 : ebpf_cgroup_attach(group, how->type, program, how->flags, replaced, NULL);
        if (replaced != NULL) ebpf_object_drop(&replaced->object, false);
    }
    if (program != NULL) ebpf_object_drop(&program->object, false);
    return rc;
}

int64_t linux_bpf_query(bpf_query_t *how)
{
    uint32_t ids[EBPF_ATTACHED_MAX];
    if (!linux_bpf_may(CAPABILITY_NETWORK)) return EBPF_ERROR_PERMISSION;
    if (how->type >= 64u || (QUERY_TYPES >> how->type & 1u) == 0u || (how->query_flags & ~QUERY_EFFECTIVE) != 0u) {
        return EBPF_ERROR_INVALID;
    }
    const uint32_t group = group_of(how->target_fd);
    if (group >= CGROUP_MAX) return EBPF_ERROR_BAD_FILE;
    if (!attach_is_known(how->type)) {
        how->count = 0u;
        how->attach_flags = 0u;
        return 0;
    }
    const uint32_t room = how->count;
    const uint32_t count = (uint32_t)ebpf_cgroup_query(group, how->type, how->query_flags != 0u,
                                                       &how->attach_flags, ids);
    how->count = count;
    if (room == 0u || how->programs == 0u || count == 0u) return 0;
    if (!give(how->programs, ids, (room < count ? room : count) * sizeof(ids[0]))) return EBPF_ERROR_FAULT;
    return room < count ? EBPF_ERROR_NO_SPACE : 0;
}

static void undo_link(bpf_link_object_t *link)
{
    if (link->attach_type == EBPF_ATTACH_PERF_EVENT) {
        if (link->event != 0u) (void)perf_event_set_program(link->event, NULL);
        link->event = 0u;
    } else {
        (void)ebpf_cgroup_detach(link->group, link->attach_type, NULL, link);
    }
}

static void link_destroy(ebpf_object_t *object)
{
    bpf_link_object_t *link = (bpf_link_object_t *)object;
    undo_link(link);
    ebpf_object_drop(&link->program->object, false);
    free(link);
}

static int32_t make_link(const bpf_link_t *how, bpf_link_object_t *link)
{
    if (how->type == EBPF_ATTACH_PERF_EVENT) {
        if (link->program->shape.type != EBPF_PROGRAM_PERF_EVENT || how->flags != 0u) return EBPF_ERROR_INVALID;
        link->event = linux_perf_event_of((int32_t)how->target_fd);
        return link->event == 0u ? EBPF_ERROR_BAD_FILE : perf_event_set_program(link->event, link->program);
    }
    if (!attach_is_known(how->type) || !program_fits(link->program, how->type) || how->flags != 0u) {
        return EBPF_ERROR_INVALID;
    }
    if (!linux_bpf_may(CAPABILITY_NETWORK)) return EBPF_ERROR_PERMISSION;
    link->group = group_of(how->target_fd);
    if (link->group >= CGROUP_MAX) return EBPF_ERROR_BAD_FILE;
    link->serial = cgroup_at(link->group)->serial;
    return ebpf_cgroup_attach(link->group, how->type, link->program, EBPF_ATTACH_MANY, NULL, link);
}

int64_t linux_bpf_link(const bpf_link_t *how)
{
    bpf_link_object_t *link = malloc(sizeof(*link));
    if (link == NULL) return EBPF_ERROR_NO_MEMORY;
    memset(link, 0, sizeof(*link));
    link->program = linux_bpf_program_of((int32_t)how->program_fd);
    link->attach_type = how->type;
    link->object.destroy = link_destroy;
    const int32_t rc = link->program == NULL ? EBPF_ERROR_BAD_FILE : make_link(how, link);
    if (rc != 0) {
        if (link->program != NULL) ebpf_object_drop(&link->program->object, false);
        free(link);
        return rc;
    }
    ebpf_object_add(&link->object, EBPF_OBJECT_LINK);
    return linux_bpf_install(&link->object, false);
}

int64_t linux_bpf_link_change(uint32_t command, const bpf_attributes_t *how)
{
    bpf_link_object_t *link = linux_bpf_object_as((int32_t)how->id.id, EBPF_OBJECT_LINK);
    if (link == NULL) return EBPF_ERROR_BAD_FILE;
    int32_t rc = EBPF_ERROR_NOT_NOW;
    if (command == LINK_DETACH && link->attach_type != EBPF_ATTACH_PERF_EVENT) {
        undo_link(link);
        rc = 0;
    }
    ebpf_object_drop(&link->object, false);
    return rc;
}
