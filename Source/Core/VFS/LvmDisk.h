#pragma once

#include "Core/VFS/LvmText.h"
#include "Core/VFS/VolumeMembers.h"

#define LVM_SECTOR      512u
#define LVM_AREAS_MAX   2u
#define LVM_DATA_START  2048u
#define LVM_AREA_START  4096u
#define ID_CHARACTERS   32u

typedef struct {
    uint64_t offset;
    uint64_t bytes;
} lvm_area_t;

typedef struct {
    const volume_member_t *member;
    char id[ID_CHARACTERS];
    bool valid;
    bool done;
    uint32_t areas;
    lvm_area_t area[LVM_AREAS_MAX];
    char *text;
    size_t text_bytes;
    lvm_span_t group_name;
    lvm_span_t group;
    uint64_t sequence;
} physical_t;

typedef struct {
    const physical_t *physicals;
    uint32_t count;
    const physical_t *owner;
    uint64_t extent;
    bool writable;
} group_t;

void lvm_plain_id(const lvm_span_t *text, char out[ID_CHARACTERS]);
void lvm_report(const lvm_span_t *name, const char *what);
void lvm_read_physical(physical_t *pv);
const physical_t *lvm_find_physical(const group_t *group, const lvm_span_t *name,
                                    lvm_span_t *about);
bool lvm_write_text(const physical_t *pv, const char *text, size_t bytes);
bool lvm_write_label(const volume_member_t *member, const char id[ID_CHARACTERS]);
