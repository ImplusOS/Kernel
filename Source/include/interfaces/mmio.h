#pragma once

#include <stdint.h>

 















static inline uint8_t mmio_read8(const volatile void *addr)
{
#if defined(__aarch64__)
    uint32_t v;
    __asm__ volatile("ldrb %w0, [%1]" : "=r"(v) : "r"(addr) : "memory");
    return (uint8_t)v;
#else
    return *(const volatile uint8_t *)addr;
#endif
}

static inline uint16_t mmio_read16(const volatile void *addr)
{
#if defined(__aarch64__)
    uint32_t v;
    __asm__ volatile("ldrh %w0, [%1]" : "=r"(v) : "r"(addr) : "memory");
    return (uint16_t)v;
#else
    return *(const volatile uint16_t *)addr;
#endif
}

static inline uint32_t mmio_read32(const volatile void *addr)
{
#if defined(__aarch64__)
    uint32_t v;
    __asm__ volatile("ldr %w0, [%1]" : "=r"(v) : "r"(addr) : "memory");
    return v;
#else
    return *(const volatile uint32_t *)addr;
#endif
}

static inline uint64_t mmio_read64(const volatile void *addr)
{
#if defined(__aarch64__)
    uint64_t v;
    __asm__ volatile("ldr %0, [%1]" : "=r"(v) : "r"(addr) : "memory");
    return v;
#else
    return *(const volatile uint64_t *)addr;
#endif
}

static inline void mmio_write8(volatile void *addr, uint8_t value)
{
#if defined(__aarch64__)
    __asm__ volatile("strb %w0, [%1]" :: "r"((uint32_t)value), "r"(addr) : "memory");
#else
    *(volatile uint8_t *)addr = value;
#endif
}

static inline void mmio_write16(volatile void *addr, uint16_t value)
{
#if defined(__aarch64__)
    __asm__ volatile("strh %w0, [%1]" :: "r"((uint32_t)value), "r"(addr) : "memory");
#else
    *(volatile uint16_t *)addr = value;
#endif
}

static inline void mmio_write32(volatile void *addr, uint32_t value)
{
#if defined(__aarch64__)
    __asm__ volatile("str %w0, [%1]" :: "r"(value), "r"(addr) : "memory");
#else
    *(volatile uint32_t *)addr = value;
#endif
}

static inline void mmio_write64(volatile void *addr, uint64_t value)
{
#if defined(__aarch64__)
    __asm__ volatile("str %0, [%1]" :: "r"(value), "r"(addr) : "memory");
#else
    *(volatile uint64_t *)addr = value;
#endif
}
