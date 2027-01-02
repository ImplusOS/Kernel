#pragma once

void klog(const char *tag, const char *format, ...) __attribute__((format(printf, 2, 3)));
