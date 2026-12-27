#pragma once

void crash_log_open(const char *path);
void crash_log_close(void);
void crash_log_save(const char *subject, const char *detail);
