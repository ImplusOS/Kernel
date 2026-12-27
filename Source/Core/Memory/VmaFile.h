#pragma once

#include <stdint.h>

typedef struct vma_file {
    uint32_t         refs;
    uint32_t         device;
    uint64_t         inode;
    struct vma_file *next;
    char             path[];
} vma_file_t;

vma_file_t *vma_file_create(const char *path, uint32_t device, uint64_t inode);
void vma_file_hold(vma_file_t *file);
void vma_file_drop(vma_file_t *file);
void vma_file_collect(void);
