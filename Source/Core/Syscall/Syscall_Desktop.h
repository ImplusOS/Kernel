#pragma once

#include <stdbool.h>
#include <stdint.h>

#define DESKTOP_NONE (-1)

bool desktop_register(int32_t pid);
void desktop_forget(int32_t pid);
int32_t desktop_of(int32_t pid);

void desktop_show(int32_t pid);
int32_t desktop_shown(void);

bool desktop_may_read_input(int32_t pid);
bool desktop_may_use_screen(int32_t pid);
bool desktop_may_talk(int32_t from, int32_t to);
