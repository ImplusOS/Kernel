#pragma once
#include <stdint.h>
#include <stdbool.h>

#include "kernel/interfaces/fs_module_ops.h"

 






#define EXFAT_SECTOR_BUFFER_SIZE   4096u
#define EXFAT_PATH_MAX             512u
#define EXFAT_NAME_MAX             260u
#define EXFAT_DIR_HANDLE_MAX       256u

typedef struct {
    uint32_t first_cluster;
    uint64_t size;
    bool     no_fat_chain;       
    bool     is_directory;
    uint32_t dir_cluster;        
    uint32_t dir_entry_offset;   
    uint8_t  secondary_count;
    char     name[EXFAT_NAME_MAX];
} exFAT_FILE;

typedef struct {
    char     name[EXFAT_NAME_MAX];
    uint64_t size;
    uint32_t first_cluster;
    uint8_t  is_directory;
} exFAT_DIRENT;

bool     exfat_init(void);

bool     exfat_find_file(const char *path, exFAT_FILE *out);
uint64_t exfat_get_file_size(exFAT_FILE *file);

bool     exfat_read_file(exFAT_FILE *file, uint8_t *buf);
bool     exfat_read_at(exFAT_FILE *file, uint32_t offset, uint8_t *buf, uint32_t size);

int32_t  exfat_opendir(const char *path);
int32_t  exfat_readdir(int32_t handle, exFAT_DIRENT *out);
int32_t  exfat_closedir(int32_t handle);

void     exfat_list_root_files(void);

 


