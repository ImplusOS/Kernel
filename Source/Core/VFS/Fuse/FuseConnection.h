#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Core/Sync/Spinlock.h"
#include "Core/Syscall/Poll_Wait.h"
#include "Core/VFS/Fuse/FuseProtocol.h"

#define FUSE_NODE_BUCKETS 256u

typedef struct fuse_request fuse_request_t;
typedef struct fuse_node    fuse_node_t;

struct fuse_node {
    fuse_node_t *next;
    uint64_t     id;
    uint64_t     parent;
    uint64_t     lookups;
    uint64_t     entry_until_ns;
    uint64_t     attr_until_ns;
    uint64_t     used_ns;
    uint32_t     references;
    bool         hashed;
    fuse_attr_t  attr;
    char         name[];
};

typedef struct {
    spinlock_t       lock;
    uint32_t         index;
    uint32_t         serial;
    uint32_t         references;
    bool             connected;
    bool             mounted;
    bool             ready;
    bool             allow_other;
    uint32_t         user_id;
    uint32_t         owner;
    uint32_t         minor;
    uint32_t         max_read;
    uint32_t         max_write;
    uint32_t         open_files;
    uint64_t         next_unique;
    fuse_request_t  *queue_head;
    fuse_request_t  *queue_tail;
    fuse_request_t  *sent;
    poll_wait_chan_t readers;
    poll_wait_chan_t starters;
    uint32_t         node_count;
    fuse_node_t     *nodes[FUSE_NODE_BUCKETS];
    fuse_node_t     *loose;
    fuse_node_t      root;
} fuse_connection_t;

typedef struct {
    const void *data;
    uint32_t    size;
} fuse_part_t;

typedef struct {
    uint32_t    opcode;
    uint64_t    node;
    fuse_part_t parts[3];
    void       *reply;
    uint32_t    reply_size;
    uint32_t    got;
} fuse_call_t;

fuse_connection_t *fuse_connection_open(void);
fuse_connection_t *fuse_connection_at(uint32_t index);
void fuse_connection_hold(fuse_connection_t *c);
void fuse_connection_drop(fuse_connection_t *c);
void fuse_connection_abort(fuse_connection_t *c);
bool fuse_connection_start(fuse_connection_t *c);

int32_t fuse_call(fuse_connection_t *c, fuse_call_t *call);
void fuse_post(fuse_connection_t *c, uint32_t opcode, uint64_t node, const void *data,
               uint32_t size);

int64_t fuse_take_request(fuse_connection_t *c, uint8_t *buffer, uint64_t size);
int64_t fuse_give_reply(fuse_connection_t *c, const uint8_t *buffer, uint64_t size);
bool fuse_has_request(const fuse_connection_t *c);
int64_t fuse_wait_request(fuse_connection_t *c);

void fuse_nodes_expire(fuse_connection_t *c, uint64_t id, const char *name, uint32_t length);
void fuse_nodes_free(fuse_connection_t *c);
