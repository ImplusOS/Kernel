#include "Core/VFS/Fuse/FuseNodes.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Timer/Timer.h"

#define NODES_KEPT        2048u
#define SHORTEST_VALID_NS 20000000ull
#define LONGEST_VALID_S   3600u
#define NAME_LENGTH_MAX   255u
#define MODE_TYPE         0170000u
#define SECOND_NS         1000000000ull

#define ERROR_NOT_FOUND (-2)
#define ERROR_NO_MEMORY (-12)
#define ERROR_TOO_LONG  (-36)

static uint64_t lock_nodes(fuse_connection_t *c)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&c->lock);
    return flags;
}

static void unlock_nodes(fuse_connection_t *c, uint64_t flags)
{
    spinlock_unlock(&c->lock);
    irq_restore(flags);
}

static uint64_t valid_until(uint64_t seconds, uint32_t nanoseconds)
{
    const uint64_t capped = seconds < LONGEST_VALID_S ? seconds : LONGEST_VALID_S;
    const uint64_t span = capped * SECOND_NS + nanoseconds;
    return timer_monotonic_ns() + (span > SHORTEST_VALID_NS ? span : SHORTEST_VALID_NS);
}

static fuse_node_t **bucket(fuse_connection_t *c, uint64_t parent, const char *name,
                            uint32_t length)
{
    uint64_t hash = parent * 0x9E3779B97F4A7C15ull;
    for (uint32_t i = 0u; i < length; ++i) {
        hash = (hash ^ (uint8_t)name[i]) * 0x100000001B3ull;
    }
    return &c->nodes[(hash >> 32) % FUSE_NODE_BUCKETS];
}

static bool is_named(const fuse_node_t *node, uint64_t parent, const char *name, uint32_t length)
{
    return node->parent == parent && strncmp(node->name, name, length) == 0 &&
           node->name[length] == '\0';
}

static void unlink_node(fuse_node_t **head, fuse_node_t *node)
{
    for (fuse_node_t **at = head; *at != NULL; at = &(*at)->next) {
        if (*at == node) {
            *at = node->next;
            node->next = NULL;
            return;
        }
    }
}

static fuse_node_t *find_locked(fuse_connection_t *c, uint64_t parent, const char *name,
                                uint32_t length)
{
    fuse_node_t *node = *bucket(c, parent, name, length);
    while (node != NULL && !is_named(node, parent, name, length)) {
        node = node->next;
    }
    return node;
}

static void unhash_locked(fuse_connection_t *c, fuse_node_t *node, fuse_node_t **dead)
{
    unlink_node(bucket(c, node->parent, node->name, (uint32_t)strlen(node->name)), node);
    node->hashed = false;
    --c->node_count;
    fuse_node_t **list = node->references == 0u ? dead : &c->loose;
    node->next = *list;
    *list = node;
}

static void forget_all(fuse_connection_t *c, fuse_node_t *dead)
{
    while (dead != NULL) {
        fuse_node_t *next = dead->next;
        const fuse_forget_in_t forget = { .nlookup = dead->lookups };
        fuse_post(c, FUSE_FORGET, dead->id, &forget, sizeof(forget));
        free(dead);
        dead = next;
    }
}

static void trim_locked(fuse_connection_t *c, fuse_node_t **dead)
{
    if (c->node_count <= NODES_KEPT) {
        return;
    }
    const uint64_t now = timer_monotonic_ns();
    for (uint32_t i = 0u; i < FUSE_NODE_BUCKETS; ++i) {
        fuse_node_t *next;
        for (fuse_node_t *node = c->nodes[i]; node != NULL; node = next) {
            next = node->next;
            if (node->references == 0u && node->entry_until_ns < now &&
                now - node->used_ns > SECOND_NS) {
                unhash_locked(c, node, dead);
            }
        }
    }
}

fuse_node_t *fuse_node_learn(fuse_connection_t *c, uint64_t parent, const char *name,
                             uint32_t length, const fuse_entry_out_t *entry)
{
    fuse_node_t *fresh = (fuse_node_t *)malloc(sizeof(*fresh) + length + 1u);
    if (fresh == NULL) {
        return NULL;
    }
    memset(fresh, 0, sizeof(*fresh));
    memcpy(fresh->name, name, length);
    fresh->name[length] = '\0';
    fresh->id = entry->nodeid;
    fresh->parent = parent;

    fuse_node_t *dead = NULL;
    const uint64_t flags = lock_nodes(c);
    fuse_node_t *node = find_locked(c, parent, name, length);
    if (node != NULL && node->id != entry->nodeid) {
        unhash_locked(c, node, &dead);
        node = NULL;
    }
    if (node == NULL) {
        trim_locked(c, &dead);
        node = fresh;
        fresh = NULL;
        fuse_node_t **head = bucket(c, parent, name, length);
        node->next = *head;
        node->hashed = true;
        *head = node;
        ++c->node_count;
    }
    ++node->references;
    ++node->lookups;
    node->attr = entry->attr;
    node->used_ns = timer_monotonic_ns();
    node->entry_until_ns = valid_until(entry->entry_valid, entry->entry_valid_nsec);
    node->attr_until_ns = valid_until(entry->attr_valid, entry->attr_valid_nsec);
    unlock_nodes(c, flags);
    free(fresh);
    forget_all(c, dead);
    return node;
}

void fuse_node_put(fuse_connection_t *c, fuse_node_t *node)
{
    if (node == NULL || node == &c->root) {
        return;
    }
    const uint64_t flags = lock_nodes(c);
    const bool dead = --node->references == 0u && !node->hashed;
    if (dead) {
        unlink_node(&c->loose, node);
    }
    unlock_nodes(c, flags);
    if (dead) {
        forget_all(c, node);
    }
}

fuse_node_t *fuse_node_lookup(fuse_connection_t *c, uint64_t parent, const char *name,
                              uint32_t length, int32_t *error)
{
    if (length > NAME_LENGTH_MAX) {
        *error = ERROR_TOO_LONG;
        return NULL;
    }
    const uint64_t flags = lock_nodes(c);
    fuse_node_t *node = find_locked(c, parent, name, length);
    if (node != NULL && node->entry_until_ns > timer_monotonic_ns()) {
        ++node->references;
        node->used_ns = timer_monotonic_ns();
    } else {
        node = NULL;
    }
    unlock_nodes(c, flags);
    if (node != NULL) {
        return node;
    }
    fuse_entry_out_t entry;
    fuse_call_t call = {
        .opcode = FUSE_LOOKUP, .node = parent, .parts = { { name, length }, { "", 1u } },
        .reply = &entry, .reply_size = sizeof(entry),
    };
    *error = fuse_call(c, &call);
    if (*error != 0) {
        return NULL;
    }
    if (entry.nodeid == 0u) {
        *error = ERROR_NOT_FOUND;
        return NULL;
    }
    node = fuse_node_learn(c, parent, name, length, &entry);
    *error = node != NULL ? 0 : ERROR_NO_MEMORY;
    return node;
}

fuse_node_t *fuse_node_walk(fuse_connection_t *c, const char *path, int32_t *error)
{
    fuse_node_t *node = &c->root;
    *error = 0;
    while (node != NULL) {
        while (*path == '/') {
            ++path;
        }
        if (*path == '\0') {
            break;
        }
        const char *end = path;
        while (*end != '\0' && *end != '/') {
            ++end;
        }
        fuse_node_t *next = fuse_node_lookup(c, node->id, path, (uint32_t)(end - path), error);
        fuse_node_put(c, node);
        node = next;
        path = end;
    }
    return node;
}

void fuse_node_set_attr(fuse_connection_t *c, fuse_node_t *node, const fuse_attr_out_t *attr)
{
    const uint64_t flags = lock_nodes(c);
    node->attr = attr->attr;
    node->attr_until_ns = valid_until(attr->attr_valid, attr->attr_valid_nsec);
    unlock_nodes(c, flags);
}

void fuse_node_stale(fuse_connection_t *c, fuse_node_t *node)
{
    const uint64_t flags = lock_nodes(c);
    node->attr_until_ns = 0u;
    unlock_nodes(c, flags);
}

void fuse_node_grow(fuse_connection_t *c, fuse_node_t *node, uint64_t size)
{
    const uint64_t flags = lock_nodes(c);
    if (node->attr.size < size) {
        node->attr.size = size;
    }
    unlock_nodes(c, flags);
}

bool fuse_node_attr(fuse_connection_t *c, fuse_node_t *node, fuse_attr_t *out)
{
    const uint64_t flags = lock_nodes(c);
    const bool valid = node->attr_until_ns > timer_monotonic_ns();
    *out = node->attr;
    unlock_nodes(c, flags);
    if (valid) {
        return true;
    }
    const fuse_getattr_in_t in = { 0 };
    fuse_attr_out_t reply;
    fuse_call_t call = {
        .opcode = FUSE_GETATTR, .node = node->id, .reply = &reply, .reply_size = sizeof(reply),
    };
    if (c->minor >= FUSE_MINOR_FH) {
        call.parts[0] = (fuse_part_t){ &in, sizeof(in) };
    }
    if (fuse_call(c, &call) != 0) {
        return false;
    }
    fuse_node_set_attr(c, node, &reply);
    *out = reply.attr;
    return true;
}

bool fuse_attr_is(const fuse_attr_t *attr, uint32_t type)
{
    return (attr->mode & MODE_TYPE) == type;
}

void fuse_nodes_expire(fuse_connection_t *c, uint64_t id, const char *name, uint32_t length)
{
    fuse_node_t *dead = NULL;
    const uint64_t flags = lock_nodes(c);
    if (name != NULL) {
        fuse_node_t *node = find_locked(c, id, name, length);
        if (node != NULL) {
            unhash_locked(c, node, &dead);
        }
    } else {
        for (uint32_t i = 0u; i < FUSE_NODE_BUCKETS; ++i) {
            for (fuse_node_t *node = c->nodes[i]; node != NULL; node = node->next) {
                node->attr_until_ns = node->id == id ? 0u : node->attr_until_ns;
            }
        }
        for (fuse_node_t *node = c->loose; node != NULL; node = node->next) {
            node->attr_until_ns = node->id == id ? 0u : node->attr_until_ns;
        }
        c->root.attr_until_ns = id == FUSE_ROOT_ID ? 0u : c->root.attr_until_ns;
    }
    unlock_nodes(c, flags);
    forget_all(c, dead);
}

static void free_list(fuse_node_t *node)
{
    while (node != NULL) {
        fuse_node_t *next = node->next;
        free(node);
        node = next;
    }
}

void fuse_nodes_free(fuse_connection_t *c)
{
    for (uint32_t i = 0u; i < FUSE_NODE_BUCKETS; ++i) {
        free_list(c->nodes[i]);
    }
    free_list(c->loose);
}
