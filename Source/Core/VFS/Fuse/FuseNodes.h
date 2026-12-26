#pragma once

#include "Core/VFS/Fuse/FuseConnection.h"

fuse_node_t *fuse_node_walk(fuse_connection_t *c, const char *path, int32_t *error);
fuse_node_t *fuse_node_lookup(fuse_connection_t *c, uint64_t parent, const char *name,
                              uint32_t length, int32_t *error);
fuse_node_t *fuse_node_learn(fuse_connection_t *c, uint64_t parent, const char *name,
                             uint32_t length, const fuse_entry_out_t *entry);
void fuse_node_put(fuse_connection_t *c, fuse_node_t *node);
void fuse_node_stale(fuse_connection_t *c, fuse_node_t *node);
bool fuse_node_attr(fuse_connection_t *c, fuse_node_t *node, fuse_attr_t *out);
void fuse_node_set_attr(fuse_connection_t *c, fuse_node_t *node, const fuse_attr_out_t *attr);
void fuse_node_grow(fuse_connection_t *c, fuse_node_t *node, uint64_t size);
bool fuse_attr_is(const fuse_attr_t *attr, uint32_t type);
