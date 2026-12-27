#include "Core/Process/Capability.h"

void capability_set_fill(capability_set_t *set)
{
    set->effective = CAPABILITY_ALL;
    set->permitted = CAPABILITY_ALL;
    set->inheritable = 0u;
    set->bounding = CAPABILITY_ALL;
    set->ambient = 0u;
    set->keep_on_setuid = false;
}

void capability_set_exec(capability_set_t *set, uint32_t real_uid, uint32_t uid)
{
    const bool holds_root = real_uid == 0u || uid == 0u;
    set->permitted = holds_root ? set->bounding | set->inheritable : set->ambient;
    set->effective = !holds_root || uid == 0u ? set->permitted : set->ambient;
    set->keep_on_setuid = false;
}

void capability_set_ids_changed(capability_set_t *set, bool had_root, uint32_t old_uid,
                                bool has_root, uint32_t uid)
{
    if (had_root && !has_root && !set->keep_on_setuid) {
        set->permitted = 0u;
        set->ambient = 0u;
    }
    if (old_uid == 0u && uid != 0u) {
        set->effective = 0u;
    } else if (old_uid != 0u && uid == 0u) {
        set->effective = set->permitted;
    }
    set->effective &= set->permitted;
}
