#pragma once

 




















#include <stdint.h>

typedef enum {
    FILE_LOCK_POSIX = 0,     
    FILE_LOCK_OFD   = 1,     
    FILE_LOCK_FLOCK = 2,     
} file_lock_kind_t;

#define FILE_LOCK_END UINT64_MAX

typedef struct {
    const void *mount;       
    uint64_t    id;
    file_lock_kind_t kind;
    int32_t     owner;
    int32_t     pid;         
    int         exclusive;
    uint64_t    start;       
    uint64_t    end;         
} file_lock_t;

#define FILE_LOCK_BUSY   (-11)   
#define FILE_LOCK_NO_MEM (-12)   

 

int file_lock_acquire(const file_lock_t *lock);

 
int file_lock_release(const file_lock_t *lock);

 
int file_lock_find_conflict(const file_lock_t *lock, file_lock_t *found);

 
void file_lock_forget_file(const void *mount, uint64_t id, int32_t pid);

 
void file_lock_forget_description(int32_t description);
void file_lock_forget_process(int32_t pid);

 
int file_lock_any(void);
