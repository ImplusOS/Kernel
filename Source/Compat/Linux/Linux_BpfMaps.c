#include "Compat/Linux/Linux_BpfInternal.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Usercopy/Usercopy.h"

enum {
    MAP_LOOKUP = 1, MAP_UPDATE = 2, MAP_DELETE = 3, MAP_NEXT_KEY = 4, MAP_TAKE = 21,
    BATCH_LOOKUP = 24, BATCH_TAKE = 25, BATCH_UPDATE = 26, BATCH_DELETE = 27,
};

typedef struct {
    ebpf_map_t *map;
    uint8_t    *key;
    uint8_t    *value;
    uint32_t    value_bytes;
} room_t;

static bool fetch(void *to, uint64_t from, uint64_t bytes)
{
    return copy_from_user(to, (const void *)(uintptr_t)from, bytes) == 0u;
}

static bool give(uint64_t to, const void *from, uint64_t bytes)
{
    return copy_to_user((void *)(uintptr_t)to, from, bytes) == 0u;
}

static void leave(room_t *room)
{
    free(room->key);
    free(room->value);
    ebpf_object_drop(&room->map->object, false);
}

static int64_t enter(uint32_t fd, bool changes, room_t *room)
{
    bool read_only = false;
    ebpf_object_t *object = linux_bpf_object_of((int32_t)fd, &read_only);
    if (object == NULL || object->kind != EBPF_OBJECT_MAP) {
        ebpf_object_drop(object, false);
        return EBPF_ERROR_BAD_FILE;
    }
    ebpf_map_t *map = (ebpf_map_t *)object;
    const bool refused = (changes && (read_only || map->frozen)) ||
                         (!changes && (map->shape.flags & EBPF_MAP_USER_WRITE_ONLY) != 0u);
    *room = (room_t){ .map = map, .value_bytes = ebpf_map_outer_value_size(map) };
    room->key = malloc((uint64_t)map->shape.key_size + 1u);
    room->value = malloc((uint64_t)room->value_bytes + 1u);
    const int32_t rc = refused ? EBPF_ERROR_PERMISSION
                       : room->key == NULL || room->value == NULL ? EBPF_ERROR_NO_MEMORY : 0;
    if (rc != 0) leave(room);
    return rc;
}

static int64_t store_reference(room_t *room, uint64_t flags)
{
    uint32_t index;
    int32_t fd;
    memcpy(&index, room->key, sizeof(index));
    memcpy(&fd, room->value, sizeof(fd));
    if (room->map->shape.type == EBPF_MAP_PERF_EVENTS) {
        const uint64_t event = linux_perf_event_of(fd);
        return event == 0u ? EBPF_ERROR_BAD_FILE : ebpf_map_store_reference(room->map, index, event, flags);
    }
    ebpf_program_t *program = linux_bpf_program_of(fd);
    if (program == NULL) return EBPF_ERROR_BAD_FILE;
    int32_t rc = EBPF_ERROR_INVALID;
    if (room->map->program_type == 0u || room->map->program_type == program->shape.type) {
        rc = ebpf_map_store_reference(room->map, index, (uint64_t)(uintptr_t)program, flags);
    }
    if (rc != 0) {
        ebpf_object_drop(&program->object, false);
    } else {
        room->map->program_type = program->shape.type;
    }
    return rc;
}

static bool holds_references(const ebpf_map_t *map)
{
    return map->shape.type == EBPF_MAP_PROGRAMS || map->shape.type == EBPF_MAP_PERF_EVENTS;
}

static int64_t look_up(room_t *room, bool take)
{
    ebpf_map_t *map = room->map;
    if (map->shape.type == EBPF_MAP_RING || map->shape.type == EBPF_MAP_PERF_EVENTS ||
        (take && !ebpf_map_is_hash(map) && map->shape.key_size != 0u)) {
        return EBPF_ERROR_UNSUPPORTED;
    }
    if (map->shape.type != EBPF_MAP_PROGRAMS) return ebpf_map_copy_value(map, room->key, room->value, take);
    uint32_t index;
    memcpy(&index, room->key, sizeof(index));
    ebpf_program_t *program = (ebpf_program_t *)(uintptr_t)ebpf_map_reference(map, index);
    if (program == NULL) return EBPF_ERROR_NOT_FOUND;
    memcpy(room->value, &program->object.id, sizeof(uint32_t));
    ebpf_object_drop(&program->object, false);
    return 0;
}

static int64_t update(room_t *room, uint64_t flags)
{
    ebpf_map_t *map = room->map;
    if (map->shape.type == EBPF_MAP_RING) return EBPF_ERROR_UNSUPPORTED;
    if (map->shape.type == EBPF_MAP_STACKS) return EBPF_ERROR_INVALID;
    if (holds_references(map)) return store_reference(room, flags);
    return map->shape.key_size == 0u ? ebpf_map_push(map, room->value, flags)
                                     : ebpf_map_update(map, room->key, room->value, flags, 0u, true);
}

int64_t linux_bpf_element(uint32_t command, const bpf_element_t *how)
{
    room_t room;
    const bool changes = command == MAP_UPDATE || command == MAP_DELETE || command == MAP_TAKE;
    int64_t rc = enter(how->map_fd, changes, &room);
    if (rc != 0) return rc;
    const uint32_t key_size = room.map->shape.key_size;
    const bool from_start = command == MAP_NEXT_KEY && how->key == 0u;
    if (command != MAP_UPDATE && how->flags != 0u) {
        rc = EBPF_ERROR_INVALID;
    } else if (key_size == 0u ? how->key != 0u : !from_start && !fetch(room.key, how->key, key_size)) {
        rc = key_size == 0u ? EBPF_ERROR_INVALID : EBPF_ERROR_FAULT;
    } else if (command == MAP_UPDATE && !fetch(room.value, how->value, room.value_bytes)) {
        rc = EBPF_ERROR_FAULT;
    }
    if (rc != 0) {
        leave(&room);
        return rc;
    }
    switch (command) {
    case MAP_UPDATE:
        rc = update(&room, how->flags);
        break;
    case MAP_DELETE:
        rc = ebpf_map_delete(room.map, room.key);
        break;
    case MAP_NEXT_KEY:
        rc = ebpf_map_next_key(room.map, from_start ? NULL : room.key, room.key);
        if (rc == 0 && !give(how->value, room.key, key_size)) rc = EBPF_ERROR_FAULT;
        break;
    default:
        rc = look_up(&room, command == MAP_TAKE);
        if (rc == 0 && !give(how->value, room.value, room.value_bytes)) rc = EBPF_ERROR_FAULT;
        break;
    }
    leave(&room);
    return rc;
}

static int64_t batch_change(uint32_t command, bpf_batch_t *how, room_t *room, uint32_t *done)
{
    const uint32_t key_size = room->map->shape.key_size;
    for (*done = 0u; *done < how->count; ++*done) {
        if (!fetch(room->key, how->keys + (uint64_t)*done * key_size, key_size)) return EBPF_ERROR_FAULT;
        int64_t rc;
        if (command == BATCH_DELETE) {
            rc = ebpf_map_delete(room->map, room->key);
        } else if (!fetch(room->value, how->values + (uint64_t)*done * room->value_bytes, room->value_bytes)) {
            rc = EBPF_ERROR_FAULT;
        } else {
            rc = update(room, how->element_flags);
        }
        if (rc != 0) return rc;
    }
    return 0;
}

static int64_t batch_read(uint32_t command, bpf_batch_t *how, room_t *room, uint32_t *done)
{
    ebpf_map_t *map = room->map;
    const uint32_t key_size = map->shape.key_size;
    uint32_t at = 0u;
    if (how->start != 0u && !fetch(&at, how->start, sizeof(at))) return EBPF_ERROR_FAULT;
    for (; at < map->shape.entries && *done < how->count; ++at) {
        const uint8_t *key = (const uint8_t *)&at;
        if (ebpf_map_entry(map, at, 0u, &key) == NULL) continue;
        memcpy(room->key, key, key_size);
        if (ebpf_map_copy_value(map, room->key, room->value, command == BATCH_TAKE) != 0) continue;
        if (!give(how->keys + (uint64_t)*done * key_size, room->key, key_size) ||
            !give(how->values + (uint64_t)*done * room->value_bytes, room->value, room->value_bytes)) {
            return EBPF_ERROR_FAULT;
        }
        ++*done;
    }
    if (!give(how->next, &at, sizeof(at))) return EBPF_ERROR_FAULT;
    return at >= map->shape.entries ? EBPF_ERROR_NOT_FOUND : 0;
}

int64_t linux_bpf_batch(uint32_t command, bpf_batch_t *how)
{
    room_t room;
    int64_t rc = enter(how->map_fd, command != BATCH_LOOKUP, &room);
    if (rc != 0) return rc;
    const uint32_t type = room.map->shape.type;
    const bool is_array = type == EBPF_MAP_ARRAY || type == EBPF_MAP_PERCPU_ARRAY;
    const bool supported = ebpf_map_is_hash(room.map) ||
                           (is_array && (command == BATCH_LOOKUP || command == BATCH_UPDATE));
    uint32_t done = 0u;
    if (!supported) {
        rc = EBPF_ERROR_UNSUPPORTED;
    } else if (how->flags != 0u || (how->element_flags != 0u && command != BATCH_UPDATE)) {
        rc = EBPF_ERROR_INVALID;
    } else if (how->count != 0u) {
        rc = command == BATCH_LOOKUP || command == BATCH_TAKE ? batch_read(command, how, &room, &done)
                                                              : batch_change(command, how, &room, &done);
        how->count = done;
    }
    leave(&room);
    return rc;
}
