#pragma once

#include <stdbool.h>
#include <stdint.h>

#define CAPABILITY_LAST   40u
#define CAPABILITY_ALL    ((UINT64_C(1) << (CAPABILITY_LAST + 1u)) - 1u)
#define CAPABILITY_SETGID 6u
#define CAPABILITY_SETUID 7u
#define CAPABILITY_NET_ADMIN 12u
#define CAPABILITY_NET_RAW 13u
#define CAPABILITY_SYS_PTRACE 19u
#define CAPABILITY_SYS_ADMIN 21u
#define CAPABILITY_SYS_RESOURCE 24u

typedef struct {
    uint64_t effective;
    uint64_t permitted;
    uint64_t inheritable;
    uint64_t bounding;
    uint64_t ambient;
    bool keep_on_setuid;
} capability_set_t;

void capability_set_fill(capability_set_t *set);
void capability_set_exec(capability_set_t *set, uint32_t real_uid, uint32_t uid);
void capability_set_ids_changed(capability_set_t *set, bool had_root, uint32_t old_uid,
                                bool has_root, uint32_t uid);

static inline bool capability_set_has(const capability_set_t *set, uint32_t capability)
{
    return (set->effective & (UINT64_C(1) << capability)) != 0u;
}
