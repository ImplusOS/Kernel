#include <stddef.h>
#include <stdint.h>

void *memcpy(void *to, const void *from, size_t bytes);
void *memset(void *at, int value, size_t bytes);

void *memcpy(void *to, const void *from, size_t bytes)
{
    volatile uint8_t *out = to;
    const uint8_t *in = from;
    for (size_t i = 0u; i < bytes; ++i) {
        out[i] = in[i];
    }
    return to;
}

void *memset(void *at, int value, size_t bytes)
{
    volatile uint8_t *out = at;
    for (size_t i = 0u; i < bytes; ++i) {
        out[i] = (uint8_t)value;
    }
    return at;
}
