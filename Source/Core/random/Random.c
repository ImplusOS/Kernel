#include "Core/random/Random.h"

#include <string.h>

#include "Core/sync/Spinlock.h"
#include "Core/timer/Timer.h"
#include "Crypto/Crypto.h"
#include "interfaces/hal_cpu.h"

/* The old getrandom(), /dev/urandom and AT_RANDOM each hashed public process
 * state (ticks, PID and addresses) independently.  Apart from making the
 * streams repeatable, that made Chromium's TLS and browser state predictable.
 * Keep one ChaCha20 CSPRNG instance behind a lock and seed it with the CPU RNG
 * when the platform exposes RDRAND. */
static spinlock_t g_random_lock;
static uint8_t g_random_ready;
static uint64_t g_random_generation;

static void random_mix_fallback(uint8_t material[64])
{
    /* This is only a liveness fallback for virtual/older CPUs without a
     * hardware RNG.  It is mixed through SHA-256 before seeding so it never
     * creates the former directly-observable output stream. */
    uint64_t values[8] = {
        timer_monotonic_ns(),
        timer_ticks(),
        (uint64_t)(uintptr_t)&material,
        (uint64_t)(uintptr_t)&g_random_lock,
        hal_cpu_read_cr(3),
        __atomic_add_fetch(&g_random_generation, 1u, __ATOMIC_RELAXED),
        0x496d706c75734f53ULL,
        0x72616e646f6d5365ULL,
    };
    memcpy(material, values, sizeof(values));
}

static void random_seed_locked(void)
{
    uint8_t material[64];
    uint32_t hardware_words = 0u;

    for (uint32_t i = 0u; i < sizeof(material) / sizeof(uint64_t); ++i) {
        uint64_t value = 0u;
        if (!hal_cpu_random_u64(&value)) {
            break;
        }
        memcpy(material + i * sizeof(value), &value, sizeof(value));
        ++hardware_words;
    }
    if (hardware_words != sizeof(material) / sizeof(uint64_t)) {
        /* Retain any successful RDRAND words and fill the remainder with
         * machine-local variation.  A successful word still contributes
         * unpredictability after the hash below. */
        uint8_t fallback[64];
        random_mix_fallback(fallback);
        for (uint32_t i = hardware_words * sizeof(uint64_t);
             i < sizeof(material); ++i) {
            material[i] = fallback[i];
        }
        memset(fallback, 0, sizeof(fallback));
    }

    uint8_t seed[32];
    uint8_t nonce_material[32];
    crypto_sha256(material, sizeof(material), seed);
    material[0] ^= 0x5au;
    crypto_sha256(material, sizeof(material), nonce_material);
    crypto_csprng_seed(seed, nonce_material);

    memset(material, 0, sizeof(material));
    memset(seed, 0, sizeof(seed));
    memset(nonce_material, 0, sizeof(nonce_material));
    g_random_ready = 1u;
}

void kernel_random_init(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_random_lock);
    if (g_random_ready == 0u) {
        random_seed_locked();
    }
    spinlock_unlock(&g_random_lock);
    irq_restore(irq_flags);
}

void kernel_random_bytes(uint8_t *out, size_t len)
{
    if (out == NULL || len == 0u) {
        return;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_random_lock);
    if (g_random_ready == 0u) {
        random_seed_locked();
    }
    crypto_csprng_generate(out, len);
    spinlock_unlock(&g_random_lock);
    irq_restore(irq_flags);
}
