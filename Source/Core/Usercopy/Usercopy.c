#include "Usercopy.h"

#include "Core/Process/ProcessManager.h"
#include <stddef.h>
#include <string.h>

/* The one place the kernel copies through a pointer a program gave it. The
   checks below can be out of date by the time of the access (another thread may
   unmap the range), so a fault in here that cannot be serviced comes out as a
   failed copy: usercopy_fixup() sends it to usercopy_raw_fault. */
int usercopy_raw(void *dst, const void *src, uint64_t bytes);
extern const char usercopy_raw_start[], usercopy_raw_fault[];

#if defined(__x86_64__)
__asm__(
    ".pushsection .text\n"
    ".globl usercopy_raw, usercopy_raw_start, usercopy_raw_fault\n"
    ".type usercopy_raw, @function\n"
    "usercopy_raw:\n"
    "usercopy_raw_start:\n"
    "    movq %rdx, %rcx\n"
    "    shrq $3, %rcx\n"
    "    rep movsq\n"
    "    movl %edx, %ecx\n"
    "    andl $7, %ecx\n"
    "    rep movsb\n"
    "    xorl %eax, %eax\n"
    "    ret\n"
    "usercopy_raw_fault:\n"
    "    movl $-1, %eax\n"
    "    ret\n"
    ".popsection\n");
#elif defined(__aarch64__)
__asm__(
    ".pushsection .text\n"
    ".globl usercopy_raw, usercopy_raw_start, usercopy_raw_fault\n"
    ".type usercopy_raw, %function\n"
    "usercopy_raw:\n"
    "usercopy_raw_start:\n"
    /* Wide accesses only when both sides are aligned: Device memory. */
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
    "    ret\n"
    "usercopy_raw_fault:\n"
    "    mov w0, #-1\n"
    "    ret\n"
    ".popsection\n");
#endif

uint64_t usercopy_fixup(uint64_t pc)
{
    return pc >= (uint64_t)(uintptr_t)usercopy_raw_start &&
           pc < (uint64_t)(uintptr_t)usercopy_raw_fault
               ? (uint64_t)(uintptr_t)usercopy_raw_fault : 0u;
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

/* For callers that have checked the range already. It is checked again: a
   caller that forgot would hand programs a write to any kernel address. */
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
