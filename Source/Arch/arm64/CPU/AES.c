#include "Interfaces/AES_Blocks.h"

#define ISAR0_AES_SHIFT 4u
#define PARALLEL        4u

bool arch_aes_available(void)
{
    uint64_t features;
    __asm__ volatile("mrs %0, id_aa64isar0_el1" : "=r"(features));
    return ((features >> ISAR0_AES_SHIFT) & 0xFu) != 0u;
}

#define ON_FOUR(step, mix)                                             \
    step " v0.16b, v4.16b\n" mix " v0.16b, v0.16b\n"                   \
    step " v1.16b, v4.16b\n" mix " v1.16b, v1.16b\n"                   \
    step " v2.16b, v4.16b\n" mix " v2.16b, v2.16b\n"                   \
    step " v3.16b, v4.16b\n" mix " v3.16b, v3.16b\n"

#define LAST_FOUR(step)                                                \
    step " v0.16b, v4.16b\n eor v0.16b, v0.16b, v5.16b\n"              \
    step " v1.16b, v4.16b\n eor v1.16b, v1.16b, v5.16b\n"              \
    step " v2.16b, v4.16b\n eor v2.16b, v2.16b, v5.16b\n"              \
    step " v3.16b, v4.16b\n eor v3.16b, v3.16b, v5.16b\n"

#define DEFINE_BLOCKS(name, step, mix)                                                    \
    void name(const uint8_t *round_keys, uint32_t rounds, uint8_t *data, uint32_t blocks) \
    {                                                                                     \
        uint8_t saved[96] __attribute__((aligned(16)));                                   \
        uint64_t four = blocks / PARALLEL;                                                \
        uint64_t one = blocks % PARALLEL;                                                 \
        const uint8_t *key;                                                               \
        uint64_t left;                                                                    \
        const uint64_t between = rounds - 1u;                                             \
        __asm__ volatile(                                                                 \
            ".arch_extension aes\n"                                                       \
            "stp q0, q1, [%[saved]]\n"                                                    \
            "stp q2, q3, [%[saved], #32]\n"                                               \
            "stp q4, q5, [%[saved], #64]\n"                                               \
            "cbz %[four], 3f\n"                                                           \
            "1:\n"                                                                        \
            "ld1 {v0.16b, v1.16b, v2.16b, v3.16b}, [%[data]]\n"                           \
            "mov %[key], %[keys]\n"                                                       \
            "mov %[left], %[between]\n"                                                   \
            "2:\n"                                                                        \
            "ld1 {v4.16b}, [%[key]], #16\n"                                               \
            ON_FOUR(step, mix)                                                            \
            "subs %[left], %[left], #1\n"                                                 \
            "b.ne 2b\n"                                                                   \
            "ld1 {v4.16b, v5.16b}, [%[key]]\n"                                            \
            LAST_FOUR(step)                                                               \
            "st1 {v0.16b, v1.16b, v2.16b, v3.16b}, [%[data]], #64\n"                      \
            "subs %[four], %[four], #1\n"                                                 \
            "b.ne 1b\n"                                                                   \
            "3:\n"                                                                        \
            "cbz %[one], 6f\n"                                                            \
            "4:\n"                                                                        \
            "ld1 {v0.16b}, [%[data]]\n"                                                   \
            "mov %[key], %[keys]\n"                                                       \
            "mov %[left], %[between]\n"                                                   \
            "5:\n"                                                                        \
            "ld1 {v4.16b}, [%[key]], #16\n"                                               \
            step " v0.16b, v4.16b\n" mix " v0.16b, v0.16b\n"                              \
            "subs %[left], %[left], #1\n"                                                 \
            "b.ne 5b\n"                                                                   \
            "ld1 {v4.16b, v5.16b}, [%[key]]\n"                                            \
            step " v0.16b, v4.16b\n eor v0.16b, v0.16b, v5.16b\n"                         \
            "st1 {v0.16b}, [%[data]], #16\n"                                              \
            "subs %[one], %[one], #1\n"                                                   \
            "b.ne 4b\n"                                                                   \
            "6:\n"                                                                        \
            "ldp q0, q1, [%[saved]]\n"                                                    \
            "ldp q2, q3, [%[saved], #32]\n"                                               \
            "ldp q4, q5, [%[saved], #64]\n"                                               \
            : [data] "+r"(data), [four] "+r"(four), [one] "+r"(one), [key] "=&r"(key),    \
              [left] "=&r"(left)                                                          \
            : [keys] "r"(round_keys), [between] "r"(between), [saved] "r"(saved)          \
            : "memory", "cc");                                                            \
    }

DEFINE_BLOCKS(arch_aes_encrypt, "aese", "aesmc")
DEFINE_BLOCKS(arch_aes_decrypt, "aesd", "aesimc")
