#pragma once

#include <stdint.h>

#define VECTOR_TLB_SHOOTDOWN 0xFE
#define VECTOR_RESCHED       0xFD

void     smp_init(void);
uint32_t smp_get_cpu_count(void);
uint32_t smp_get_possible_cpu_count(void);
uint32_t smp_get_current_cpu_id(void);
uint32_t smp_get_hardware_id(uint32_t cpu);

void     smp_tlb_shootdown_cr3(uint64_t cr3, uint64_t vaddr, uint64_t pages);

void     smp_tlb_shootdown(uint64_t vaddr, uint64_t pages);
void     smp_tlb_shootdown_all(void);
void     smp_tlb_shootdown_handler(void);
void     smp_send_resched_ipi(uint32_t cpu);

void     smp_send_vector_ipi(uint32_t cpu, uint8_t vector);

void     smp_note_cr3(uint64_t cr3);

void     smp_tlb_poll(void);
int32_t  smp_get_current_pid(void);
void     smp_set_current_pid(int32_t pid);
