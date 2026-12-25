#pragma once

#include <stdint.h>

 
























#define PTY_ERR_AGAIN   (-11)   
#define PTY_ERR_BADF     (-9)   
#define PTY_ERR_IO       (-5)   
#define PTY_ERR_INTR     (-4)   
#define PTY_ERR_FAULT   (-14)   
#define PTY_ERR_INVAL   (-22)   
#define PTY_ERR_NOTTY   (-25)   
#define PTY_ERR_NOSPC   (-28)   
#define PTY_ERR_NOMEM   (-12)   

void pty_init(void);

 

int32_t pty_allocate(void);
void    pty_master_release(int32_t index);

 
int32_t pty_slave_acquire(int32_t index);
void    pty_slave_release(int32_t index);

 

int32_t pty_index_from_path(const char *path);
int     pty_slave_is_openable(int32_t index);

 

int64_t  pty_read(int32_t index, int is_master, uint8_t *user_buffer,
                  uint64_t length, uint32_t nonblock);
int64_t  pty_write(int32_t index, int is_master, const uint8_t *kernel_buffer,
                   uint64_t length, uint32_t nonblock);
uint32_t pty_poll(int32_t index, int is_master, uint32_t events);
int64_t  pty_ioctl(int32_t index, int is_master, uint64_t request, uint64_t arg);

 

int32_t pty_ctty_index_for_current(void);
void    pty_ctty_bind_current(int32_t index);
void    pty_forget_process(int32_t pid);

 
int pty_is_valid_index(int32_t index);
