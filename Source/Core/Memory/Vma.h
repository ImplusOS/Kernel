#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Core/Memory/Numa.h"
#include "Core/Memory/VmaFile.h"

#define VMA_READ   1u
#define VMA_WRITE  2u
#define VMA_EXEC   4u
#define VMA_PROT   7u
#define VMA_SHARED 8u
#define VMA_LOCKED 16u

typedef struct {
    uint64_t start;
    uint64_t end;
    uint32_t flags;
    numa_policy_t policy;
    uint64_t offset;
    vma_file_t *file;
} vma_t;

#define VMA_PATH_MAX 256u

typedef struct {
    uint64_t start;
    uint64_t end;
    uint32_t flags;
    uint32_t device;
    uint64_t offset;
    uint64_t inode;
    char     path[VMA_PATH_MAX];
} vma_view_t;

int  vma_set(int32_t pid, uint64_t start, uint64_t length, uint32_t flags);
int  vma_set_file(int32_t pid, uint64_t start, uint64_t length, uint32_t flags,
                  vma_file_t *file, uint64_t offset);
int  vma_add_image(int32_t pid, uint64_t start, uint64_t end, uint32_t flags,
                   vma_file_t *file, uint64_t offset);
bool vma_describe(int32_t pid, uint64_t from, vma_view_t *out);
void vma_clear(int32_t pid, uint64_t start, uint64_t length);
int  vma_protect(int32_t pid, uint64_t start, uint64_t length, uint32_t prot);
int  vma_mark(int32_t pid, uint64_t start, uint64_t length, uint32_t set, uint32_t drop);

int  vma_set_policy(int32_t pid, uint64_t start, uint64_t length, numa_policy_t policy);
bool vma_policy_at(int32_t pid, uint64_t address, numa_policy_t *policy, uint64_t *index);

bool vma_find(int32_t pid, uint64_t address, vma_t *out);
bool vma_next(int32_t pid, uint64_t from, vma_t *out);
bool vma_covers(int32_t pid, uint64_t start, uint64_t length);
uint32_t vma_count(int32_t pid);
uint64_t vma_changes(int32_t pid);

uint64_t vma_page_flags(uint32_t flags);
bool vma_refuses(int32_t pid, uint64_t address, uint64_t error_code);
int  vma_fault_in(int32_t pid, uint64_t space, uint64_t address);

int  vma_clone(int32_t parent, int32_t child);
void vma_release(int32_t pid);
