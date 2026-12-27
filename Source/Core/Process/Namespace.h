#pragma once

#include <stdbool.h>
#include <stdint.h>

#define NAMESPACE_NAME_MAX 65u
#define NAMESPACE_FIRST_ID 0xEFFFFFFCu

typedef struct uts_namespace uts_namespace_t;

typedef struct {
    uint32_t inside;
    uint32_t outside;
    uint32_t count;
    bool may_be_set;
} id_map_t;

#define NAMESPACE_ID_UNKNOWN 65534u

uint32_t id_map_show(const id_map_t *map, uint32_t outside);
uint32_t id_map_real(const id_map_t *map, uint32_t inside);

typedef struct {
    uts_namespace_t *uts;
    uint32_t uts_id;
    uint32_t ipc;
    uint32_t net;
    uint32_t user;
    uint32_t pid;
    uint32_t mount;
    uint32_t cgroup;
    uint32_t cgroup_root;
    uint32_t children_pid;
    int32_t  children_init;
    bool     children_get_pid;
} namespace_set_t;

typedef enum { UTS_HOST_NAME = 0, UTS_DOMAIN_NAME } uts_name_t;

uint32_t namespace_new_id(void);
void namespace_set_share(namespace_set_t *to, const namespace_set_t *from);
void namespace_set_drop(namespace_set_t *set);
bool namespace_split_uts(namespace_set_t *set);
void namespace_join_uts(namespace_set_t *set, const namespace_set_t *from);

void namespace_uts_read(const namespace_set_t *set, uts_name_t which,
                        char out[NAMESPACE_NAME_MAX]);
void namespace_uts_write(namespace_set_t *set, uts_name_t which, const char *name);
