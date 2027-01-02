#include "PointerQueue.h"

#define DELTA_MAX 32767
#define WHEEL_MAX 127

static uint64_t lock_queue(pointer_queue_t *queue)
{
    const uint64_t state = queue->api->hal.cpu_save_interrupts();
    while (__atomic_exchange_n(&queue->locked, 1u, __ATOMIC_ACQUIRE) != 0u) {
        queue->api->hal.cpu_pause();
    }
    return state;
}

static void unlock_queue(pointer_queue_t *queue, uint64_t state)
{
    __atomic_store_n(&queue->locked, 0u, __ATOMIC_RELEASE);
    queue->api->hal.cpu_restore_interrupts(state);
}

static int32_t limited(int32_t value, int32_t limit)
{
    return value > limit ? limit : (value < -limit ? -limit : value);
}

void pointer_queue_reset(pointer_queue_t *queue, const driver_binary_t *api)
{
    queue->api = api;
    queue->first = 0u;
    queue->count = 0u;
    __atomic_store_n(&queue->locked, 0u, __ATOMIC_RELEASE);
}

void pointer_queue_push(pointer_queue_t *queue, const driver_mouse_event_t *event)
{
    const uint64_t state = lock_queue(queue);
    if (queue->count == POINTER_QUEUE_SIZE) {
        queue->first = (queue->first + 1u) % POINTER_QUEUE_SIZE;
        --queue->count;
    }
    queue->events[(queue->first + queue->count) % POINTER_QUEUE_SIZE] = *event;
    ++queue->count;
    unlock_queue(queue, state);
}

bool pointer_queue_pop(pointer_queue_t *queue, driver_mouse_event_t *out)
{
    if (queue->api == NULL) {
        return false;
    }
    const uint64_t state = lock_queue(queue);
    const bool found = queue->count != 0u;
    if (found) {
        *out = queue->events[queue->first];
        queue->first = (queue->first + 1u) % POINTER_QUEUE_SIZE;
        --queue->count;
    }
    unlock_queue(queue, state);
    return found;
}

void pointer_queue_move(pointer_queue_t *queue, int32_t dx, int32_t dy, int32_t wheel,
                        uint8_t buttons, uint8_t flags)
{
    const driver_mouse_event_t event = {
        .x = (uint16_t)(int16_t)limited(dx, DELTA_MAX),
        .y = (uint16_t)(int16_t)limited(dy, DELTA_MAX),
        .buttons = buttons,
        .wheel = (int8_t)limited(wheel, WHEEL_MAX),
        .flags = flags,
    };
    pointer_queue_push(queue, &event);
}
