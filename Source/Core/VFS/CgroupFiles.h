#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Core/Process/CgroupInternal.h"

#define CGROUP_TEXT_MAX 8192u

typedef struct {
    char *text;
    uint32_t used;
    uint32_t cap;
} cgroup_text_t;

typedef void (*cgroup_show_t)(uint32_t group, uint32_t which, cgroup_text_t *out);
typedef int32_t (*cgroup_store_t)(uint32_t group, uint32_t which, const char *text);

typedef struct {
    const char *name;
    uint8_t controller;
    uint8_t places;
    uint16_t mode;
    uint32_t which;
    cgroup_show_t show;
    cgroup_store_t store;
} cgroup_file_t;

uint32_t cgroup_file_count(void);
const cgroup_file_t *cgroup_file_at(uint32_t kind);
bool cgroup_opener_may(uint32_t kind, uint32_t group, uint32_t uid, const char *text);
bool cgroup_file_is_in(uint32_t kind, uint32_t group);
