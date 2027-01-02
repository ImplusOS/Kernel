#ifndef IMPLUSOS_PANIC_H
#define IMPLUSOS_PANIC_H

#include <stdbool.h>

void kernel_panic(const char* module_name, const char* message)
    __attribute__((noreturn));
bool kernel_panic_stops_this_cpu(void);

#endif
