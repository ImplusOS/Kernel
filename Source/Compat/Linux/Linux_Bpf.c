#include "Compat/Linux/Linux_BpfInternal.h"

#include <stdlib.h>
#include <string.h>

#include "Compat/Linux/Linux_Fanotify.h"
#include "Compat/Linux/Linux_FdTable.h"
#include "Compat/Linux/Syscall_LinuxCompat.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Syscall/Syscall_File.h"
#include "Core/Usercopy/Usercopy.h"
#include "Core/VFS/BpfFS.h"
#include "Core/VFS/VFS.h"
#include "MMU/Paging.h"

#define ERROR_TOO_MANY    (-24)
#define CAPABILITY_BPF    39u
#define CAPABILITY_ADMIN  21u
#define TYPES_BYTES_MAX   (16u * 1024u * 1024u)
#define TYPES_MAGIC       0xEB9Fu
#define TYPES_HEADER      24u
#define READ_ONLY_MARK    1u
#define PROTECT_WRITE     2u
#define MAP_SHARED_FLAG   1u
#define FILE_ID_BASE      0xEA000000ull
#define FILE_ID_MASK      0xFFFFFFull
#define PIN_WITH_FOLDER   (1u << 14)
#define POLL_IN           0x01u
#define POLL_READ_NORMAL  0x40u

enum {
    MAP_CREATE, MAP_LOOKUP, MAP_UPDATE, MAP_DELETE, MAP_NEXT_KEY, PROGRAM_LOAD, OBJECT_PIN,
    OBJECT_GET, PROGRAM_ATTACH, PROGRAM_DETACH, PROGRAM_TEST, PROGRAM_NEXT_ID, MAP_NEXT_ID,
    PROGRAM_BY_ID, MAP_BY_ID, OBJECT_INFO, PROGRAM_QUERY, TRACEPOINT_OPEN, TYPES_LOAD, TYPES_BY_ID,
    TASK_QUERY, MAP_TAKE, MAP_FREEZE, TYPES_NEXT_ID, BATCH_LOOKUP, BATCH_TAKE, BATCH_UPDATE,
    BATCH_DELETE, LINK_CREATE, LINK_UPDATE, LINK_BY_ID, LINK_NEXT_ID, STATISTICS, ITERATOR,
    LINK_DETACH, PROGRAM_BIND_MAP, COMMANDS,
};

static bool object_file_close(vfs_file_t *file);
static uint32_t object_file_poll(vfs_file_t *file, uint32_t events);
static int64_t object_file_mmap(vfs_file_t *file, uint64_t offset, uint64_t length, uint64_t prot,
                                uint64_t flags);

static const vfs_driver_t g_object_files[EBPF_OBJECT_KINDS] = {
    [EBPF_OBJECT_MAP] = { .fs_type = "bpf-map", .close_file = object_file_close,
                          .dev_poll = object_file_poll, .dev_mmap = object_file_mmap },
    [EBPF_OBJECT_PROGRAM] = { .fs_type = "bpf-prog", .close_file = object_file_close },
    [EBPF_OBJECT_TYPES] = { .fs_type = "btf", .close_file = object_file_close },
    [EBPF_OBJECT_LINK] = { .fs_type = "bpf_link", .close_file = object_file_close },
};

static ebpf_object_t *hold_object_of(const vfs_file_t *file)
{
    const uint64_t mark = (uint64_t)(uintptr_t)file->driver_data;
    return ebpf_object_take((ebpf_kind_t)(file->fs_driver - g_object_files), (uint32_t)(mark >> 1), false);
}

static bool is_read_only(const vfs_file_t *file)
{
    return ((uintptr_t)file->driver_data & READ_ONLY_MARK) != 0u;
}

static bool object_file_close(vfs_file_t *file)
{
    ebpf_object_t *object = hold_object_of(file);
    ebpf_object_drop(object, true);
    ebpf_object_drop(object, false);
    ebpf_objects_collect();
    return true;
}

static uint32_t object_file_poll(vfs_file_t *file, uint32_t events)
{
    ebpf_map_t *map = (ebpf_map_t *)hold_object_of(file);
    const bool ready = map->shape.type == EBPF_MAP_RING && ebpf_ring_is_readable(map);
    ebpf_object_drop(&map->object, false);
    return ready ? events & (POLL_IN | POLL_READ_NORMAL) : 0u;
}

static int64_t object_file_mmap(vfs_file_t *file, uint64_t offset, uint64_t length, uint64_t prot,
                                uint64_t flags)
{
    const bool writable = (prot & PROTECT_WRITE) != 0u;
    if ((flags & MAP_SHARED_FLAG) == 0u) return EBPF_ERROR_INVALID;
    if (writable && is_read_only(file)) return EBPF_ERROR_PERMISSION;
    ebpf_map_t *map = (ebpf_map_t *)hold_object_of(file);
    const int64_t rc = ebpf_map_mmap(map, offset, length, writable);
    ebpf_object_drop(&map->object, false);
    return rc;
}

int64_t linux_bpf_install(ebpf_object_t *object, bool read_only)
{
    vfs_file_t file;
    memset(&file, 0, sizeof(file));
    file.driver_data = (void *)(((uintptr_t)object->id << 1) | (read_only ? READ_ONLY_MARK : 0u));
    file.fs_driver = &g_object_files[object->kind];
    file.internal_id = FILE_ID_BASE | (((uint64_t)object->id << 2 | object->kind) & FILE_ID_MASK);
    const int32_t number = syscall_file_install_dev(&file);
    if (number < 0) {
        ebpf_object_drop(object, true);
        return ERROR_TOO_MANY;
    }
    const int32_t fd = lxfd_install(number, 1, 0);
    if (fd < 0) linux_close_number(number);
    return fd;
}

ebpf_object_t *linux_bpf_object_of(int32_t fd, bool *read_only)
{
    vfs_file_t file;
    const int32_t number = lxfd_get(fd);
    if (number < 0 || syscall_file_get_file_info(number, &file, NULL) < 0 ||
        file.fs_driver < g_object_files || file.fs_driver >= g_object_files + EBPF_OBJECT_KINDS) {
        return NULL;
    }
    ebpf_object_t *object = hold_object_of(&file);
    if (read_only != NULL) *read_only = is_read_only(&file);
    return object;
}

void *linux_bpf_object_as(int32_t fd, ebpf_kind_t kind)
{
    ebpf_object_t *object = linux_bpf_object_of(fd, NULL);
    if (object != NULL && object->kind != kind) {
        ebpf_object_drop(object, false);
        return NULL;
    }
    return object;
}

ebpf_program_t *linux_bpf_program_of(int32_t fd)
{
    return linux_bpf_object_as(fd, EBPF_OBJECT_PROGRAM);
}

bool linux_bpf_may(uint32_t capability)
{
    return !process_in_userns() &&
           (process_has_capability(capability) || process_has_capability(CAPABILITY_ADMIN));
}

static bool name_is_valid(const char name[EBPF_NAME_BYTES])
{
    for (uint32_t i = 0u; i < EBPF_NAME_BYTES; ++i) {
        const char c = name[i];
        if (c == '\0') return true;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '.')) {
            return false;
        }
    }
    return false;
}

static int64_t create_map(const bpf_map_create_t *how)
{
    const uint32_t per_side = EBPF_MAP_USER_READ_ONLY | EBPF_MAP_USER_WRITE_ONLY;
    if (!linux_bpf_may(CAPABILITY_BPF)) return EBPF_ERROR_PERMISSION;
    if (!name_is_valid(how->name) || how->inner_map_fd != 0u || how->interface != 0u ||
        how->kernel_type != 0u || how->extra != 0u || (how->map_flags & per_side) == per_side) {
        return EBPF_ERROR_INVALID;
    }
    ebpf_map_request_t request = {
        .type = how->map_type, .key_size = how->key_size, .value_size = how->value_size,
        .entries = how->max_entries, .flags = how->map_flags,
    };
    memcpy(request.name, how->name, sizeof(request.name));
    bpf_type_data_t *types = NULL;
    if (how->types_fd != 0u) {
        types = linux_bpf_object_as((int32_t)how->types_fd, EBPF_OBJECT_TYPES);
        if (types == NULL) return EBPF_ERROR_INVALID;
    }
    ebpf_map_t *map = NULL;
    const int32_t rc = ebpf_map_create(&request, process_access_uid(process_get_current_pid()), &map);
    if (rc != 0) {
        if (types != NULL) ebpf_object_drop(&types->object, false);
        return rc;
    }
    map->types = types != NULL ? &types->object : NULL;
    map->key_type = types != NULL ? how->key_type : 0u;
    map->value_type = types != NULL ? how->value_type : 0u;
    return linux_bpf_install(&map->object, (how->map_flags & EBPF_MAP_USER_READ_ONLY) != 0u);
}

static int64_t freeze(const bpf_element_t *how)
{
    ebpf_map_t *map = linux_bpf_object_as((int32_t)how->map_fd, EBPF_OBJECT_MAP);
    if (map == NULL) return EBPF_ERROR_BAD_FILE;
    int32_t rc = 0;
    if (map->writable_mappings != 0u || map->frozen) {
        rc = EBPF_ERROR_BUSY;
    } else {
        map->frozen = true;
    }
    ebpf_object_drop(&map->object, false);
    return rc;
}

static void types_destroy(ebpf_object_t *object)
{
    free(((bpf_type_data_t *)object)->data);
    free(object);
}

static bool types_are_valid(const uint8_t *data, uint32_t bytes)
{
    uint16_t magic;
    uint32_t parts[5];
    if (bytes < TYPES_HEADER) return false;
    memcpy(&magic, data, sizeof(magic));
    memcpy(parts, data + sizeof(uint32_t), sizeof(parts));
    const uint32_t room = bytes - TYPES_HEADER;
    return magic == TYPES_MAGIC && data[2] == 1u && data[3] == 0u && parts[0] == TYPES_HEADER &&
           parts[1] <= room && parts[2] <= room - parts[1] && parts[3] <= room &&
           parts[4] <= room - parts[3] && parts[4] != 0u &&
           data[TYPES_HEADER + parts[3]] == 0u && data[TYPES_HEADER + parts[3] + parts[4] - 1u] == 0u;
}

static int64_t load_types(const bpf_types_t *how)
{
    if (!linux_bpf_may(CAPABILITY_BPF)) return EBPF_ERROR_PERMISSION;
    if (how->bytes > TYPES_BYTES_MAX) return EBPF_ERROR_TOO_BIG;
    if (how->bytes < TYPES_HEADER) return EBPF_ERROR_INVALID;
    bpf_type_data_t *types = malloc(sizeof(*types));
    uint8_t *data = malloc(how->bytes);
    int32_t rc = types == NULL || data == NULL ? EBPF_ERROR_NO_MEMORY : 0;
    if (rc == 0 && copy_from_user(data, (const void *)(uintptr_t)how->types, how->bytes) != 0u) {
        rc = EBPF_ERROR_FAULT;
    }
    if (rc == 0 && !types_are_valid(data, how->bytes)) rc = EBPF_ERROR_INVALID;
    if (rc != 0) {
        free(types);
        free(data);
        return rc;
    }
    memset(types, 0, sizeof(*types));
    types->data = data;
    types->bytes = how->bytes;
    types->object.destroy = types_destroy;
    ebpf_object_add(&types->object, EBPF_OBJECT_TYPES);
    return linux_bpf_install(&types->object, false);
}

static int64_t pin(uint32_t command, const bpf_pin_t *how)
{
    linux_place_t place;
    enum { HERE = -100 };
    const bool with_folder = (how->flags & PIN_WITH_FOLDER) != 0u;
    const uint32_t access = how->flags & ~PIN_WITH_FOLDER;
    if ((command == OBJECT_PIN ? access != 0u || how->fd > INT32_MAX
                               : how->fd != 0u ||
                                     (access & ~(EBPF_MAP_USER_READ_ONLY | EBPF_MAP_USER_WRITE_ONLY)) != 0u) ||
        (!with_folder && how->directory != 0)) {
        return EBPF_ERROR_INVALID;
    }
    ebpf_object_t *object = command == OBJECT_PIN ? linux_bpf_object_of((int32_t)how->fd, NULL) : NULL;
    if (command == OBJECT_PIN && object == NULL) return EBPF_ERROR_BAD_FILE;
    const int32_t directory = with_folder ? how->directory : HERE;
    int64_t rc = linux_locate((uint64_t)(int64_t)directory, how->path, true, &place);
    if (command == OBJECT_PIN) {
        if (rc == 0 || rc == EBPF_ERROR_NOT_FOUND) {
            rc = rc == 0 ? EBPF_ERROR_EXISTS : bpf_fs_pin(place.path, object);
        }
        ebpf_object_drop(object, false);
        return rc;
    }
    if (rc == 0) rc = bpf_fs_open(place.path, &object);
    return rc != 0 ? rc : linux_bpf_install(object, (access & EBPF_MAP_USER_READ_ONLY) != 0u);
}

static int64_t next_id(uint32_t command, bpf_id_t *how)
{
    if (!linux_bpf_may(CAPABILITY_ADMIN)) return EBPF_ERROR_PERMISSION;
    if (how->id >= INT32_MAX) return EBPF_ERROR_INVALID;
    how->next = ebpf_object_following(command == PROGRAM_NEXT_ID ? EBPF_OBJECT_PROGRAM
                                      : command == MAP_NEXT_ID ? EBPF_OBJECT_MAP
                                      : command == TYPES_NEXT_ID ? EBPF_OBJECT_TYPES : EBPF_OBJECT_LINK,
                                      how->id);
    return how->next != 0u ? 0 : EBPF_ERROR_NOT_FOUND;
}

static int64_t open_id(uint32_t command, const bpf_id_t *how)
{
    if (!linux_bpf_may(CAPABILITY_ADMIN)) return EBPF_ERROR_PERMISSION;
    ebpf_object_t *object = ebpf_object_take(command == PROGRAM_BY_ID ? EBPF_OBJECT_PROGRAM
                                             : command == MAP_BY_ID ? EBPF_OBJECT_MAP
                                             : command == TYPES_BY_ID ? EBPF_OBJECT_TYPES : EBPF_OBJECT_LINK,
                                             how->id, true);
    if (object == NULL) return EBPF_ERROR_NOT_FOUND;
    return linux_bpf_install(object, command == MAP_BY_ID && (how->flags & EBPF_MAP_USER_READ_ONLY) != 0u);
}

static int64_t run_command(uint32_t command, bpf_attributes_t *how)
{
    switch (command) {
    case MAP_CREATE:      return create_map(&how->create);
    case MAP_LOOKUP:
    case MAP_UPDATE:
    case MAP_DELETE:
    case MAP_NEXT_KEY:
    case MAP_TAKE:        return linux_bpf_element(command, &how->element);
    case MAP_FREEZE:      return freeze(&how->element);
    case BATCH_LOOKUP:
    case BATCH_TAKE:
    case BATCH_UPDATE:
    case BATCH_DELETE:    return linux_bpf_batch(command, &how->batch);
    case PROGRAM_LOAD:    return linux_bpf_load(&how->load);
    case PROGRAM_TEST:    return linux_bpf_test(&how->test);
    case OBJECT_PIN:
    case OBJECT_GET:      return pin(command, &how->pin);
    case OBJECT_INFO:     return linux_bpf_info(&how->info);
    case PROGRAM_ATTACH:
    case PROGRAM_DETACH:  return linux_bpf_attach(command, &how->attach);
    case PROGRAM_QUERY:   return linux_bpf_query(&how->query);
    case TYPES_LOAD:      return load_types(&how->types);
    case PROGRAM_NEXT_ID:
    case MAP_NEXT_ID:
    case TYPES_NEXT_ID:
    case LINK_NEXT_ID:    return next_id(command, &how->id);
    case PROGRAM_BY_ID:
    case MAP_BY_ID:
    case TYPES_BY_ID:
    case LINK_BY_ID:      return open_id(command, &how->id);
    case LINK_CREATE:     return linux_bpf_link(&how->link);
    case LINK_UPDATE:
    case LINK_DETACH:     return linux_bpf_link_change(command, how);
    default:              return EBPF_ERROR_INVALID;
    }
}

static int32_t read_attributes(uint64_t from, uint64_t size, bpf_attributes_t *out)
{
    memset(out, 0, sizeof(*out));
    if (size > PAGE_SIZE) return EBPF_ERROR_TOO_BIG;
    const uint64_t known = size < sizeof(*out) ? size : sizeof(*out);
    if (copy_from_user(out, (const void *)(uintptr_t)from, known) != 0u) return EBPF_ERROR_FAULT;
    for (uint64_t i = known; i < size; ++i) {
        uint8_t extra = 0u;
        if (copy_from_user(&extra, (const void *)(uintptr_t)(from + i), 1u) != 0u) return EBPF_ERROR_FAULT;
        if (extra != 0u) return EBPF_ERROR_TOO_BIG;
    }
    return 0;
}

int64_t linux_bpf(uint64_t command, uint64_t attributes, uint64_t size)
{
    bpf_attributes_t how;
    bpf_attributes_t before;
    const uint32_t bytes = (uint32_t)size;
    int64_t rc = read_attributes(attributes, bytes, &how);
    if (rc != 0) return rc;
    before = how;
    ebpf_objects_collect();
    ebpf_cgroups_collect();
    rc = run_command((uint32_t)command, &how);
    const uint32_t known = bytes < sizeof(how) ? bytes : (uint32_t)sizeof(how);
    for (uint32_t at = 0u; at + sizeof(uint32_t) <= known; at += sizeof(uint32_t)) {
        if (memcmp(how.bytes + at, before.bytes + at, sizeof(uint32_t)) != 0 &&
            copy_to_user((void *)(uintptr_t)(attributes + at), how.bytes + at, sizeof(uint32_t)) != 0u) {
            return EBPF_ERROR_FAULT;
        }
    }
    return rc;
}
