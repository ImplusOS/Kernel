#pragma once
#include <stdint.h>

 




















void    drm_kms_init(void);

 
 
int64_t drm_kms_ioctl(int32_t slot, uint64_t request, uint64_t arg);

 

int64_t drm_kms_read(uint8_t *user_buf, uint64_t len, uint32_t nonblock);

 
uint32_t drm_kms_poll(uint32_t events);

 


int64_t drm_kms_mmap(int32_t slot, uint64_t offset, uint64_t length,
                     uint64_t prot, uint64_t flags);

void    drm_kms_close(void);

 






#define DRM_WOULD_BLOCK (-513)

 

void drm_timer_tick(void);

 

uint64_t drm_hires_next_due_ns(void);
void     drm_hires_service(uint64_t now_ns);

 
 


int64_t drm_render_ioctl(int32_t slot, uint64_t request, uint64_t arg);

 
int64_t drm_render_read(uint8_t *user_buf, uint64_t len, uint32_t nonblock);

 
uint32_t drm_render_poll(uint32_t events);

 
int64_t drm_render_mmap(int32_t slot, uint64_t offset, uint64_t length,
                        uint64_t prot, uint64_t flags);

 



int32_t drm_render_open(void);

 

void    drm_render_close(int32_t slot);

 














int64_t  drm_prime_ioctl(int32_t slot, uint64_t request, uint64_t arg);
int64_t  drm_prime_mmap(int32_t slot, uint64_t offset, uint64_t length,
                        uint64_t prot, uint64_t flags);
void     drm_prime_close(int32_t slot);
uint32_t drm_prime_size(int32_t slot);
 
uint32_t drm_prime_poll(int32_t slot, uint32_t events);

 





int32_t  drm_sync_file_create(uint64_t fence);
int64_t  drm_sync_file_ioctl(int32_t slot, uint64_t request, uint64_t arg);
uint32_t drm_sync_file_poll(int32_t slot, uint32_t events);
void     drm_sync_file_close(int32_t slot);

 






void     drm_set_fd_hooks(int32_t (*resolve)(int32_t fd),
                          int32_t (*install)(int32_t global_fd));

 















int drm_kms_set_mirror(uint64_t pixels, uint32_t width, uint32_t height);

 

int drm_kms_mirror_take_dirty(void);

 

void drm_kms_notify_process_exit(int32_t pid);
