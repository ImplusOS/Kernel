#include "BridgeTable.h"

#include <string.h>

#define SETS   256u
#define WAYS   4u
#define AGE_MS 300000u

typedef struct {
    uint8_t mac[6];
    uint8_t bridge;
    uint8_t port;
    uint64_t seen_ms;
} seat_t;

static seat_t g_seats[SETS][WAYS];

static seat_t *set_for(uint32_t bridge, const uint8_t mac[6])
{
    uint32_t hash = 2166136261u ^ bridge;
    for (uint32_t i = 0; i < 6u; ++i) {
        hash = (hash ^ mac[i]) * 16777619u;
    }
    return g_seats[(hash ^ (hash >> 16)) % SETS];
}

static bool holds(const seat_t *seat, uint32_t bridge, const uint8_t mac[6])
{
    return seat->bridge == bridge && memcmp(seat->mac, mac, sizeof(seat->mac)) == 0;
}

void bridge_table_learn(uint32_t bridge, const uint8_t mac[6], uint32_t port, uint64_t now_ms)
{
    seat_t *set = set_for(bridge, mac);
    seat_t *chosen = &set[0];
    for (uint32_t i = 0; i < WAYS; ++i) {
        if (holds(&set[i], bridge, mac)) {
            chosen = &set[i];
            break;
        }
        if (set[i].seen_ms < chosen->seen_ms) {
            chosen = &set[i];
        }
    }
    memcpy(chosen->mac, mac, sizeof(chosen->mac));
    chosen->bridge = (uint8_t)bridge;
    chosen->port = (uint8_t)port;
    chosen->seen_ms = now_ms;
}

uint32_t bridge_table_find(uint32_t bridge, const uint8_t mac[6], uint64_t now_ms)
{
    const seat_t *set = set_for(bridge, mac);
    for (uint32_t i = 0; i < WAYS; ++i) {
        if (holds(&set[i], bridge, mac)) {
            return now_ms - set[i].seen_ms < AGE_MS ? set[i].port : 0u;
        }
    }
    return 0u;
}

void bridge_table_forget(uint32_t interface)
{
    for (uint32_t s = 0; s < SETS; ++s) {
        for (uint32_t i = 0; i < WAYS; ++i) {
            if (g_seats[s][i].bridge == interface || g_seats[s][i].port == interface) {
                memset(&g_seats[s][i], 0, sizeof(g_seats[s][i]));
            }
        }
    }
}
