#include "Usercopy.h"

#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "Debug/Serial/Serial.h"
#include "Kernel/Config.h"
#include "MMU/Paging.h"
#include "MemoryManagement/KernelImage.h"
#include "SMP/SMP.h"
#include <stddef.h>
#include <stdio.h>
#include <string.h>

int usercopy_raw(void *dst, const void *src, uint64_t bytes);
extern const char usercopy_raw_start[], usercopy_raw_fault[];

__attribute__((used)) uint8_t g_user_guard_on;

void user_guard_enable(void)
{
    g_user_guard_on = OS_CONFIG_USER_GUARD != 0;
}

bool user_guard_is_on(void)
{
    return g_user_guard_on != 0u;
}

#define REPORTED_MAX 64u

bool user_guard_forgives(uint64_t pc, uint64_t caller, uint64_t address)
{
    static uint64_t reported[REPORTED_MAX];
    if (OS_CONFIG_USER_GUARD != 1) return false;
    for (uint32_t i = 0u; i < REPORTED_MAX; ++i) {
        uint64_t seen = __atomic_load_n(&reported[i], __ATOMIC_RELAXED);
        if (seen == (pc ^ caller)) return true;
        if (seen != 0u || !__atomic_compare_exchange_n(&reported[i], &seen, pc ^ caller, false,
                                                       __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
            continue;
        }
        char line[160];
        snprintf(line, sizeof(line), "[guard] direct user access link=0x%llx caller=0x%llx address=0x%llx\n",
                 (unsigned long long)(pc - kernel_image_slide()),
                 (unsigned long long)(caller - kernel_image_slide()), (unsigned long long)address);
        serial_write_string(line);
        break;
    }
    return true;
}

#if defined(__x86_64__)
__asm__(
    ".pushsection .text\n"
    ".globl usercopy_raw, usercopy_raw_start, usercopy_raw_fault\n"
    ".type usercopy_raw, @function\n"
    "usercopy_raw:\n"
    "usercopy_raw_start:\n"
    "    cmpb $0, g_user_guard_on(%rip)\n"
    "    je 1f\n"
    "    stac\n"
    "1:  movq %rdx, %rcx\n"
    "    shrq $3, %rcx\n"
    "    rep movsq\n"
    "    movl %edx, %ecx\n"
    "    andl $7, %ecx\n"
    "    rep movsb\n"
    "    xorl %eax, %eax\n"
    "2:  cmpb $0, g_user_guard_on(%rip)\n"
    "    je 3f\n"
    "    clac\n"
    "3:  ret\n"
    "usercopy_raw_fault:\n"
    "    movl $-1, %eax\n"
    "    jmp 2b\n"
    ".popsection\n");
#elif defined(__aarch64__)
__asm__(
    ".pushsection .text\n"
    ".globl usercopy_raw, usercopy_raw_start, usercopy_raw_fault\n"
    ".type usercopy_raw, %function\n"
    "usercopy_raw:\n"
    "usercopy_raw_start:\n"
    "    adrp x7, g_user_guard_on\n"
    "    ldrb w7, [x7, :lo12:g_user_guard_on]\n"
    "    cbz w7, 6f\n"
    "    .inst 0xd500409f\n"
    "6:  mov w9, w7\n"
    "    orr x3, x0, x1\n"
    "    tst x3, #7\n"
    "    b.ne 3f\n"
    "1:  subs x2, x2, #32\n"
    "    b.lo 2f\n"
    "    ldp x4, x5, [x1]\n"
    "    ldp x6, x7, [x1, #16]\n"
    "    add x1, x1, #32\n"
    "    stp x4, x5, [x0]\n"
    "    stp x6, x7, [x0, #16]\n"
    "    add x0, x0, #32\n"
    "    b 1b\n"
    "2:  add x2, x2, #32\n"
    "    cmp x2, #8\n"
    "    b.lo 3f\n"
    "    ldr x4, [x1], #8\n"
    "    str x4, [x0], #8\n"
    "    sub x2, x2, #40\n"
    "    b 2b\n"
    "3:  cbz x2, 5f\n"
    "4:  ldrb w4, [x1], #1\n"
    "    strb w4, [x0], #1\n"
    "    subs x2, x2, #1\n"
    "    b.ne 4b\n"
    "5:  mov w0, #0\n"
    "    cbz w9, 7f\n"
    "    .inst 0xd500419f\n"
    "7:  ret\n"
    "usercopy_raw_fault:\n"
    "    mov w0, #-1\n"
    "    cbz w9, 7b\n"
    "    .inst 0xd500419f\n"
    "    ret\n"
    ".popsection\n");
#endif

uint64_t usercopy_fixup(uint64_t pc)
{
    return pc >= (uint64_t)(uintptr_t)usercopy_raw_start &&
           pc < (uint64_t)(uintptr_t)usercopy_raw_fault
               ? (uint64_t)(uintptr_t)usercopy_raw_fault : 0u;
}

static uint8_t g_peeking[OS_CONFIG_SMP_MAX_CPUS];

bool user_copy_must_not_wait(void)
{
    return g_peeking[smp_get_current_cpu_id()] != 0u;
}

bool user_space_peek(void *dst, uint64_t user_address, uint64_t bytes)
{
    if (bytes == 0u || !paging_addr_is_user(user_address) ||
        !paging_addr_is_user(user_address + bytes - 1u)) {
        return bytes == 0u;
    }
    const uint64_t flags = irq_save_disable();
    const uint32_t cpu = smp_get_current_cpu_id();
    g_peeking[cpu] = 1u;
    __asm__ volatile("" ::: "memory");
    const bool copied = usercopy_raw(dst, (const void *)(uintptr_t)user_address, bytes) == 0;
    __asm__ volatile("" ::: "memory");
    g_peeking[cpu] = 0u;
    irq_restore(flags);
    return copied;
}

bool user_space_read(void *dst, uint64_t user_address, uint64_t bytes)
{
    return bytes == 0u ||
           usercopy_raw(dst, (const void *)(uintptr_t)user_address, bytes) == 0;
}

bool user_space_write(uint64_t user_address, const void *src, uint64_t bytes)
{
    return bytes == 0u || usercopy_raw((void *)(uintptr_t)user_address, src, bytes) == 0;
}

uint64_t copy_from_user(void *kernel_dst, const void *user_src, uint64_t bytes)
{
    if (bytes == 0) {
        return 0;
    }
    if (kernel_dst == 0 || user_src == 0 ||
        !process_user_buffer_is_valid(user_src, bytes) ||
        usercopy_raw(kernel_dst, user_src, bytes) != 0) {
        return bytes;
    }
    return 0;
}

uint64_t copy_to_user(void *user_dst, const void *kernel_src, uint64_t bytes)
{
    if (bytes == 0) {
        return 0;
    }
    if (user_dst == 0 || kernel_src == 0 ||
        !process_user_buffer_is_writable(user_dst, bytes) ||
        usercopy_raw(user_dst, kernel_src, bytes) != 0) {
        return bytes;
    }
    return 0;
}

uint64_t copy_from_user_trusted(void *kernel_dst, const void *user_src, uint64_t bytes)
{
    return copy_from_user(kernel_dst, user_src, bytes);
}

uint64_t copy_to_user_trusted(void *user_dst, const void *kernel_src, uint64_t bytes)
{
    return copy_to_user(user_dst, kernel_src, bytes);
}

int copy_user_cstring_s(char *dst, uint64_t dst_size, const char *user_src)
{
    if (dst == 0 || user_src == 0 || dst_size < 2u) {
        return -1;
    }

    uint64_t copied = 0;
    while (copied + 1u < dst_size) {
        uint64_t addr = (uint64_t)(uintptr_t)(user_src + copied);
        uint64_t page_end = (addr & ~(uint64_t)0xFFFu) + 0x1000u;
        uint64_t chunk = page_end - addr;
        uint64_t remaining = dst_size - 1u - copied;
        if (chunk > remaining) {
            chunk = remaining;
        }

        if (copy_from_user(dst + copied, user_src + copied, chunk) != 0u) {
            uint64_t fallback_limit = copied + chunk;
            if (fallback_limit > dst_size - 1u) {
                fallback_limit = dst_size - 1u;
            }
            for (uint64_t i = copied; i < fallback_limit; ++i) {
                char ch = '\0';
                if (copy_from_user(&ch, user_src + i, 1u) != 0u) {
                    dst[0] = '\0';
                    return -1;
                }
                dst[i] = ch;
                if (ch == '\0') {
                    return 0;
                }
            }
            dst[0] = '\0';
            return -1;
        }

        for (uint64_t i = copied; i < copied + chunk; ++i) {
            if (dst[i] == '\0') {
                return 0;
            }
        }
        copied += chunk;
    }

    dst[0] = '\0';
    return -1;
}
