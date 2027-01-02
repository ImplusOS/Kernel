#include "InterruptManager.h"

#include "Core/Sync/Spinlock.h"
#include "Debug/Log/KernelLog.h"
#include "Interfaces/InterruptOps.h"

#include <stddef.h>

#define DRIVER_VECTOR_FIRST 64u
#define DRIVER_VECTOR_LAST  127u
#define DRIVER_VECTOR_COUNT (DRIVER_VECTOR_LAST - DRIVER_VECTOR_FIRST + 1u)

typedef struct {
    driver_irq_handler_t handler;
    void *context;
    uint32_t message_line;
    uint8_t allocated;
} interrupt_slot_t;

static interrupt_slot_t g_slots[DRIVER_VECTOR_COUNT];
static spinlock_t g_lock = {0};

#define LINES_MAX 24u

typedef struct {
    uint32_t line;
    uint32_t vector;
    uint32_t number;
    volatile uint32_t connected;
    driver_irq_handler_t handler;
    void *context;
} interrupt_line_t;

static interrupt_line_t g_lines[LINES_MAX];

static interrupt_slot_t *interrupt_slot(uint32_t vector)
{
    if (vector < DRIVER_VECTOR_FIRST || vector > DRIVER_VECTOR_LAST) {
        return NULL;
    }
    return &g_slots[vector - DRIVER_VECTOR_FIRST];
}

int32_t interrupt_manager_allocate_vector(void)
{
    spinlock_lock(&g_lock);
    for (uint32_t i = 0u; i < DRIVER_VECTOR_COUNT; ++i) {
        if (g_slots[i].allocated == 0u) {
            g_slots[i].allocated = 1u;
            spinlock_unlock(&g_lock);
            return (int32_t)(DRIVER_VECTOR_FIRST + i);
        }
    }
    spinlock_unlock(&g_lock);
    return -1;
}

void interrupt_manager_free_vector(uint32_t vector)
{
    interrupt_slot_t *slot = interrupt_slot(vector);
    if (slot == NULL) {
        return;
    }
    const uint32_t line = __atomic_exchange_n(&slot->message_line, 0u, __ATOMIC_ACQ_REL);
    if (line != 0u) {
        interrupt_manager_disconnect_line(line);
    }
    spinlock_lock(&g_lock);
    slot->allocated = 0u;
    slot->handler = NULL;
    slot->context = NULL;
    spinlock_unlock(&g_lock);
}

int32_t interrupt_manager_register(uint32_t vector,
                                   driver_irq_handler_t handler,
                                   void *context)
{
    interrupt_slot_t *slot = interrupt_slot(vector);
    if (slot == NULL || handler == NULL) {
        return -1;
    }
    spinlock_lock(&g_lock);
    if (slot->allocated == 0u || slot->handler != NULL) {
        spinlock_unlock(&g_lock);
        return -1;
    }
    slot->handler = handler;
    slot->context = context;
    spinlock_unlock(&g_lock);
    return 0;
}

void interrupt_manager_unregister(uint32_t vector)
{
    interrupt_slot_t *slot = interrupt_slot(vector);
    if (slot == NULL) {
        return;
    }
    spinlock_lock(&g_lock);
    slot->handler = NULL;
    slot->context = NULL;
    spinlock_unlock(&g_lock);
}

static bool run_line(uint32_t number)
{
    for (uint32_t i = 0u; i < LINES_MAX; ++i) {
        if (__atomic_load_n(&g_lines[i].connected, __ATOMIC_ACQUIRE) != 0u &&
            g_lines[i].number == number) {
            g_lines[i].handler(g_lines[i].context);
            return true;
        }
    }
    return false;
}

bool interrupt_manager_connect_line(uint32_t line, bool level, bool active_low,
                                    driver_irq_handler_t handler, void *context)
{
    const interrupt_ops_t *ops = interrupt_ops_get();
    if (ops == NULL || ops->connect_line == NULL || handler == NULL) {
        return false;
    }
    interrupt_line_t *slot = NULL;
    for (uint32_t i = 0u; i < LINES_MAX; ++i) {
        if (g_lines[i].connected == 0u) {
            slot = slot == NULL ? &g_lines[i] : slot;
        } else if (g_lines[i].line == line) {
            return false;
        }
    }
    const int32_t vector = slot != NULL ? interrupt_manager_allocate_vector() : -1;
    if (vector < 0) {
        return false;
    }
    *slot = (interrupt_line_t){ .line = line, .vector = (uint32_t)vector, .handler = handler,
                                .context = context };
    const int32_t number = ops->connect_line(line, (uint32_t)vector, level ? 1 : 0,
                                             active_low ? 1 : 0);
    if (number < 0) {
        interrupt_manager_free_vector((uint32_t)vector);
        return false;
    }
    slot->number = (uint32_t)number;
    __atomic_store_n(&slot->connected, 1u, __ATOMIC_RELEASE);
    ops->unmask_irq(line);
    klog("irq", "line %u (%s, active %s) is connected to vector %d", line,
         level ? "level" : "edge", active_low ? "low" : "high", vector);
    return true;
}

void interrupt_manager_mask_line(uint32_t line)
{
    interrupt_ops_get()->mask_irq(line);
}

void interrupt_manager_unmask_line(uint32_t line)
{
    interrupt_ops_get()->unmask_irq(line);
}

void interrupt_manager_disconnect_line(uint32_t line)
{
    for (uint32_t i = 0u; i < LINES_MAX; ++i) {
        if (g_lines[i].connected != 0u && g_lines[i].line == line) {
            interrupt_manager_mask_line(line);
            __atomic_store_n(&g_lines[i].connected, 0u, __ATOMIC_RELEASE);
            interrupt_manager_free_vector(g_lines[i].vector);
        }
    }
}

void interrupt_manager_dispatch(uint32_t vector)
{
    if (run_line(vector)) {
        return;
    }
    interrupt_slot_t *slot = interrupt_slot(vector);
    if (slot == NULL) {
        return;
    }
    driver_irq_handler_t handler =
        __atomic_load_n(&slot->handler, __ATOMIC_ACQUIRE);
    void *context = __atomic_load_n(&slot->context, __ATOMIC_ACQUIRE);
    if (handler != NULL) {
        handler(context);
    }
}

static void run_message(void *context)
{
    const interrupt_slot_t *slot = (const interrupt_slot_t *)context;
    driver_irq_handler_t handler = __atomic_load_n(&slot->handler, __ATOMIC_ACQUIRE);
    if (handler != NULL) {
        handler(__atomic_load_n(&slot->context, __ATOMIC_ACQUIRE));
    }
}

bool interrupt_manager_message(uint32_t vector, uint64_t *address, uint32_t *data)
{
    const interrupt_ops_t *ops = interrupt_ops_get();
    interrupt_slot_t *slot = interrupt_slot(vector);
    interrupt_message_t message = { 0 };
    if (ops == NULL || ops->message == NULL || slot == NULL) {
        return false;
    }
    bool connected = false;
    for (uint32_t i = 0u; !connected && ops->message(vector, i, &message) == 0; ++i) {
        connected = message.line == 0u ||
                    interrupt_manager_connect_line(message.line, false, false, run_message, slot);
    }
    if (!connected) {
        return false;
    }
    slot->message_line = message.line;
    *address = message.address;
    *data = message.data;
    return true;
}
