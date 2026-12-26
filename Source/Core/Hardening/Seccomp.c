#include "Seccomp.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

struct seccomp_filter {
    uint32_t references;
    uint32_t count;
    uint32_t total;
    seccomp_filter_t *previous;
    seccomp_insn_t program[];
};

bool seccomp_program_is_valid(const seccomp_insn_t *program, uint32_t count)
{
    return bpf_program_is_valid(program, count, sizeof(seccomp_data_t));
}

seccomp_filter_t *seccomp_filter_create(const seccomp_insn_t *program, uint32_t count,
                                        seccomp_filter_t *previous)
{
    seccomp_filter_t *filter =
        (seccomp_filter_t *)malloc(sizeof(*filter) + (size_t)count * sizeof(*program));
    if (filter == NULL) return NULL;
    filter->references = 1u;
    filter->count = count;
    filter->total = count + 4u + (previous != NULL ? previous->total : 0u);
    filter->previous = previous;
    memcpy(filter->program, program, (size_t)count * sizeof(*program));
    seccomp_filter_hold(previous);
    return filter;
}

void seccomp_filter_hold(seccomp_filter_t *filter)
{
    if (filter != NULL) (void)__atomic_add_fetch(&filter->references, 1u, __ATOMIC_RELAXED);
}

void seccomp_filter_drop(seccomp_filter_t *filter)
{
    while (filter != NULL &&
           __atomic_sub_fetch(&filter->references, 1u, __ATOMIC_ACQ_REL) == 0u) {
        seccomp_filter_t *previous = filter->previous;
        free(filter);
        filter = previous;
    }
}

bool seccomp_filter_extends(const seccomp_filter_t *filter, const seccomp_filter_t *ancestor)
{
    if (ancestor == NULL) return true;
    while (filter != NULL && filter != ancestor) filter = filter->previous;
    return filter != NULL;
}

uint32_t seccomp_filter_total(const seccomp_filter_t *filter)
{
    return filter != NULL ? filter->total : 0u;
}

static bool load_word(const void *data, uint32_t offset, uint32_t bytes, uint32_t *out)
{
    memcpy(out, (const uint8_t *)data + offset, bytes);
    return true;
}

uint32_t seccomp_filter_run(const seccomp_filter_t *filter, const seccomp_data_t *data)
{
    const bpf_input_t input = {data, sizeof(*data), load_word};
    uint32_t strictest = SECCOMP_RET_ALLOW;
    for (; filter != NULL; filter = filter->previous) {
        const uint32_t verdict = bpf_run(filter->program, filter->count, &input);
        if ((int32_t)(verdict & SECCOMP_RET_ACTION) <
            (int32_t)(strictest & SECCOMP_RET_ACTION)) {
            strictest = verdict;
        }
    }
    return strictest;
}
