#pragma once

#include <stdbool.h>
#include <stdint.h>

#define ROUTES_MAX 256u

typedef enum {
    ROUTE_CONNECTED,
    ROUTE_CONFIGURED,
    ROUTE_USER,
} route_origin_t;

typedef struct {
    uint32_t target;
    uint32_t mask;
    uint32_t gateway;
    uint32_t source;
    uint32_t index;
    uint32_t metric;
    route_origin_t origin;
} route_t;

int32_t route_add(const route_t *route, bool replace);
int32_t route_remove(const route_t *route);
void route_forget_interface(uint32_t index);
void route_forget_origin(uint32_t index, route_origin_t origin);

bool route_find(uint32_t destination, uint32_t only_index, route_t *out);
uint32_t route_list(route_t *out, uint32_t capacity);
