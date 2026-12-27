#pragma once

#include "DriverBinary.h"

#include <stdint.h>

int32_t interrupt_manager_allocate_vector(void);
void interrupt_manager_free_vector(uint32_t vector);
int32_t interrupt_manager_register(uint32_t vector,
                                   driver_irq_handler_t handler,
                                   void *context);
void interrupt_manager_unregister(uint32_t vector);
void interrupt_manager_dispatch(uint32_t vector);

bool interrupt_manager_connect_line(uint32_t line, bool level, bool active_low,
                                    driver_irq_handler_t handler, void *context);
void interrupt_manager_disconnect_line(uint32_t line);
bool interrupt_manager_message(uint32_t vector, uint64_t *address, uint32_t *data);
void interrupt_manager_mask_line(uint32_t line);
void interrupt_manager_unmask_line(uint32_t line);
