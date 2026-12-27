#include "Core/VFS/NumberSet.h"

#include <stdio.h>

uint32_t number_set_text(uint64_t mask, char *out, uint32_t cap)
{
    uint32_t used = 0u;
    out[0] = '\0';
    for (uint32_t at = 0u; at < 64u && used + 8u < cap; ++at) {
        if ((mask & (1ull << at)) == 0u) {
            continue;
        }
        const uint32_t first = at;
        while (at + 1u < 64u && (mask & (1ull << (at + 1u))) != 0u) ++at;
        const char *gap = used != 0u ? "," : "";
        used += (uint32_t)(first == at ? snprintf(out + used, cap - used, "%s%u", gap, first)
                                       : snprintf(out + used, cap - used, "%s%u-%u", gap, first, at));
    }
    return used;
}
