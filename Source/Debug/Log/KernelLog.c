#include "KernelLog.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "Core/Timer/Timer.h"
#include "Debug/Serial/Serial.h"
#include "Kernel/Config.h"

#define LINE_BYTES    320u
#define NS_PER_US     1000ull
#define US_PER_SECOND 1000000ull

static void hide_control_characters(char *text)
{
    for (; *text != '\0'; ++text) {
        if ((uint8_t)*text < 0x20u || (uint8_t)*text == 0x7Fu) {
            *text = '?';
        }
    }
}

void klog(const char *tag, const char *format, ...)
{
    if (!OS_CONFIG_VERBOSE_LOG) {
        return;
    }
    char line[LINE_BYTES];
    const uint64_t now = timer_monotonic_ns() / NS_PER_US;
    (void)snprintf(line, sizeof(line), "[%5llu.%06llu] %s: ",
                   (unsigned long long)(now / US_PER_SECOND),
                   (unsigned long long)(now % US_PER_SECOND), tag);
    const size_t start = strlen(line);
    va_list arguments;
    va_start(arguments, format);
    (void)vsnprintf(line + start, sizeof(line) - start - 1u, format, arguments);
    va_end(arguments);
    size_t length = strlen(line);
    while (length > start && line[length - 1u] == '\n') {
        line[--length] = '\0';
    }
    hide_control_characters(line);
    line[length] = '\n';
    line[length + 1u] = '\0';
    serial_write_log(line);
}
