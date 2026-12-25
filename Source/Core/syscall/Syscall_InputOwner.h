#pragma once

#include <stdint.h>
#include <stdbool.h>

 











 




bool syscall_input_owner_claim(int32_t pid);

 


void syscall_input_owner_release(int32_t pid);

 
int32_t syscall_input_owner_get(void);

 
bool syscall_input_owner_is(int32_t pid);
