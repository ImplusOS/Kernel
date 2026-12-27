#include "Core/Memory/VmaFile.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static vma_file_t *g_unused;

vma_file_t *vma_file_create(const char *path, uint32_t device, uint64_t inode)
{
    const size_t size = strlen(path) + 1u;
    vma_file_t *file = malloc(sizeof(*file) + size);
    if (file == NULL) {
        return NULL;
    }
    *file = (vma_file_t){ .refs = 1u, .device = device, .inode = inode };
    memcpy(file->path, path, size);
    return file;
}

void vma_file_hold(vma_file_t *file)
{
    if (file != NULL) {
        (void)__atomic_add_fetch(&file->refs, 1u, __ATOMIC_RELAXED);
    }
}

void vma_file_drop(vma_file_t *file)
{
    if (file == NULL || __atomic_sub_fetch(&file->refs, 1u, __ATOMIC_ACQ_REL) != 0u) {
        return;
    }
    file->next = __atomic_load_n(&g_unused, __ATOMIC_RELAXED);
    while (!__atomic_compare_exchange_n(&g_unused, &file->next, file, 1, __ATOMIC_RELEASE,
                                        __ATOMIC_RELAXED)) {
    }
}

void vma_file_collect(void)
{
    vma_file_t *file = __atomic_load_n(&g_unused, __ATOMIC_RELAXED) != NULL
                           ? __atomic_exchange_n(&g_unused, NULL, __ATOMIC_ACQUIRE) : NULL;
    while (file != NULL) {
        vma_file_t *next = file->next;
        free(file);
        file = next;
    }
}
