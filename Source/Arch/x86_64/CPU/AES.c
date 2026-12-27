#include "Interfaces/AES_Blocks.h"

#define CPUID_1_ECX_AES (1u << 25)
#define PARALLEL        4u

bool arch_aes_available(void)
{
    uint32_t a = 1u;
    uint32_t b;
    uint32_t c = 0u;
    uint32_t d;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    return (c & CPUID_1_ECX_AES) != 0u;
}

#define SAVE_REGISTERS                 \
    "movups %%xmm0, 0(%[saved])\n"     \
    "movups %%xmm1, 16(%[saved])\n"    \
    "movups %%xmm2, 32(%[saved])\n"    \
    "movups %%xmm3, 48(%[saved])\n"    \
    "movups %%xmm4, 64(%[saved])\n"

#define RESTORE_REGISTERS              \
    "movups 0(%[saved]), %%xmm0\n"     \
    "movups 16(%[saved]), %%xmm1\n"    \
    "movups 32(%[saved]), %%xmm2\n"    \
    "movups 48(%[saved]), %%xmm3\n"    \
    "movups 64(%[saved]), %%xmm4\n"

#define ON_FOUR(step)                  \
    step " %%xmm4, %%xmm0\n"           \
    step " %%xmm4, %%xmm1\n"           \
    step " %%xmm4, %%xmm2\n"           \
    step " %%xmm4, %%xmm3\n"

#define DEFINE_BLOCKS(name, middle, last)                                              \
    void name(const uint8_t *round_keys, uint32_t rounds, uint8_t *data, uint32_t blocks) \
    {                                                                                  \
        uint8_t saved[80];                                                             \
        uint64_t four = blocks / PARALLEL;                                             \
        uint64_t one = blocks % PARALLEL;                                              \
        const uint8_t *key;                                                            \
        uint64_t left;                                                                 \
        const uint64_t between = rounds - 1u;                                          \
        __asm__ volatile(                                                              \
            SAVE_REGISTERS                                                             \
            "test %[four], %[four]\n"                                                  \
            "jz 3f\n"                                                                  \
            "1:\n"                                                                     \
            "movups 0(%[data]), %%xmm0\n"                                              \
            "movups 16(%[data]), %%xmm1\n"                                             \
            "movups 32(%[data]), %%xmm2\n"                                             \
            "movups 48(%[data]), %%xmm3\n"                                             \
            "mov %[keys], %[key]\n"                                                    \
            "mov %[between], %[left]\n"                                                \
            "movups (%[key]), %%xmm4\n"                                                \
            ON_FOUR("pxor")                                                            \
            "2:\n"                                                                     \
            "add $16, %[key]\n"                                                        \
            "movups (%[key]), %%xmm4\n"                                                \
            ON_FOUR(middle)                                                            \
            "dec %[left]\n"                                                            \
            "jnz 2b\n"                                                                 \
            "movups 16(%[key]), %%xmm4\n"                                              \
            ON_FOUR(last)                                                              \
            "movups %%xmm0, 0(%[data])\n"                                              \
            "movups %%xmm1, 16(%[data])\n"                                             \
            "movups %%xmm2, 32(%[data])\n"                                             \
            "movups %%xmm3, 48(%[data])\n"                                             \
            "add $64, %[data]\n"                                                       \
            "dec %[four]\n"                                                            \
            "jnz 1b\n"                                                                 \
            "3:\n"                                                                     \
            "test %[one], %[one]\n"                                                    \
            "jz 6f\n"                                                                  \
            "4:\n"                                                                     \
            "movups (%[data]), %%xmm0\n"                                               \
            "mov %[keys], %[key]\n"                                                    \
            "mov %[between], %[left]\n"                                                \
            "movups (%[key]), %%xmm4\n"                                                \
            "pxor %%xmm4, %%xmm0\n"                                                    \
            "5:\n"                                                                     \
            "add $16, %[key]\n"                                                        \
            "movups (%[key]), %%xmm4\n"                                                \
            middle " %%xmm4, %%xmm0\n"                                                 \
            "dec %[left]\n"                                                            \
            "jnz 5b\n"                                                                 \
            "movups 16(%[key]), %%xmm4\n"                                              \
            last " %%xmm4, %%xmm0\n"                                                   \
            "movups %%xmm0, (%[data])\n"                                               \
            "add $16, %[data]\n"                                                       \
            "dec %[one]\n"                                                             \
            "jnz 4b\n"                                                                 \
            "6:\n"                                                                     \
            RESTORE_REGISTERS                                                          \
            : [data] "+r"(data), [four] "+r"(four), [one] "+r"(one), [key] "=&r"(key), \
              [left] "=&r"(left)                                                       \
            : [keys] "r"(round_keys), [between] "r"(between), [saved] "r"(saved)       \
            : "memory", "cc");                                                         \
    }

DEFINE_BLOCKS(arch_aes_encrypt, "aesenc", "aesenclast")
DEFINE_BLOCKS(arch_aes_decrypt, "aesdec", "aesdeclast")
