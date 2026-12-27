#include "Core/Crypto/AES_XTS.h"

#include <string.h>

#include "Interfaces/AES_Blocks.h"

#define BATCH            32u
#define FIELD_POLYNOME   0x1Bu
#define TWEAK_POLYNOME   0x87u

static uint8_t g_substitute[256];
static uint8_t g_restore[256];
static uint32_t g_tables_ready;

static uint8_t twice(uint8_t value)
{
    return (uint8_t)((uint32_t)value << 1 ^ (((uint32_t)value >> 7) * FIELD_POLYNOME));
}

static void make_tables(void)
{
    if (__atomic_load_n(&g_tables_ready, __ATOMIC_ACQUIRE) != 0u) {
        return;
    }
    uint8_t p = 1u;
    uint8_t q = 1u;
    do {
        p = (uint8_t)(p ^ twice(p));
        q = (uint8_t)(q ^ (uint32_t)q << 1);
        q = (uint8_t)(q ^ (uint32_t)q << 2);
        q = (uint8_t)(q ^ (uint32_t)q << 4);
        q = (uint8_t)(q ^ ((q & 0x80u) != 0u ? 0x09u : 0u));
        const uint32_t twin = (uint32_t)q << 8 | q;
        const uint8_t s = (uint8_t)(q ^ (twin >> 7) ^ (twin >> 6) ^ (twin >> 5) ^ (twin >> 4) ^
                                    0x63u);
        g_substitute[p] = s;
        g_restore[s] = p;
    } while (p != 1u);
    g_substitute[0] = 0x63u;
    g_restore[0x63] = 0u;
    __atomic_store_n(&g_tables_ready, 1u, __ATOMIC_RELEASE);
}

static void mix_column(uint8_t column[4])
{
    const uint8_t all = column[0] ^ column[1] ^ column[2] ^ column[3];
    const uint8_t first = column[0];
    for (uint32_t i = 0u; i < 4u; ++i) {
        const uint8_t next = i == 3u ? first : column[i + 1u];
        column[i] = (uint8_t)(column[i] ^ twice(column[i] ^ next) ^ all);
    }
}

static void unmix_column(uint8_t column[4])
{
    const uint8_t even = twice(twice(column[0] ^ column[2]));
    const uint8_t odd = twice(twice(column[1] ^ column[3]));
    column[0] ^= even;
    column[2] ^= even;
    column[1] ^= odd;
    column[3] ^= odd;
    mix_column(column);
}

static void soft_block(const uint8_t *keys, uint32_t rounds, uint8_t *block, bool encrypt)
{
    const uint8_t *table = encrypt ? g_substitute : g_restore;
    const uint32_t step = encrypt ? 5u : 13u;
    uint8_t state[AES_BLOCK_BYTES];
    for (uint32_t i = 0u; i < AES_BLOCK_BYTES; ++i) {
        block[i] ^= keys[i];
    }
    for (uint32_t round = 1u; round <= rounds; ++round) {
        for (uint32_t i = 0u; i < AES_BLOCK_BYTES; ++i) {
            const uint32_t row = i % 4u;
            state[i] = table[block[(i + row * (step - 1u)) % AES_BLOCK_BYTES]];
        }
        for (uint32_t i = 0u; round != rounds && i < AES_BLOCK_BYTES; i += 4u) {
            if (encrypt) {
                mix_column(state + i);
            } else {
                unmix_column(state + i);
            }
        }
        for (uint32_t i = 0u; i < AES_BLOCK_BYTES; ++i) {
            block[i] = state[i] ^ keys[round * AES_BLOCK_BYTES + i];
        }
    }
}

static void run_blocks(const uint8_t *keys, const aes_xts_key_t *key, uint8_t *data,
                       uint32_t blocks, bool encrypt)
{
    if (key->hardware) {
        if (encrypt) {
            arch_aes_encrypt(keys, key->rounds, data, blocks);
        } else {
            arch_aes_decrypt(keys, key->rounds, data, blocks);
        }
        return;
    }
    for (uint32_t i = 0u; i < blocks; ++i) {
        soft_block(keys, key->rounds, data + (size_t)i * AES_BLOCK_BYTES, encrypt);
    }
}

static void expand(uint8_t *out, const uint8_t *key, uint32_t words, uint32_t rounds)
{
    uint8_t constant = 1u;
    memcpy(out, key, (size_t)words * 4u);
    for (uint32_t i = words; i < 4u * (rounds + 1u); ++i) {
        uint8_t last[4];
        memcpy(last, out + 4u * (i - 1u), sizeof(last));
        if (i % words == 0u) {
            const uint8_t first = last[0];
            last[0] = (uint8_t)(g_substitute[last[1]] ^ constant);
            last[1] = g_substitute[last[2]];
            last[2] = g_substitute[last[3]];
            last[3] = g_substitute[first];
            constant = twice(constant);
        } else if (words == 8u && i % words == 4u) {
            for (uint32_t k = 0u; k < 4u; ++k) {
                last[k] = g_substitute[last[k]];
            }
        }
        for (uint32_t k = 0u; k < 4u; ++k) {
            out[4u * i + k] = out[4u * (i - words) + k] ^ last[k];
        }
    }
}

bool aes_xts_prepare(aes_xts_key_t *out, const uint8_t *key, uint32_t key_bytes)
{
    if (key_bytes != 32u && key_bytes != AES_XTS_KEY_MAX) {
        return false;
    }
    const uint32_t half = key_bytes / 2u;
    make_tables();
    memset(out, 0, sizeof(*out));
    out->rounds = half == 32u ? 14u : 10u;
    out->hardware = arch_aes_available();
    expand(out->encrypt, key, half / 4u, out->rounds);
    expand(out->tweak, key + half, half / 4u, out->rounds);
    for (uint32_t round = 0u; round <= out->rounds; ++round) {
        uint8_t *to = out->decrypt + (size_t)round * AES_BLOCK_BYTES;
        memcpy(to, out->encrypt + (size_t)(out->rounds - round) * AES_BLOCK_BYTES,
               AES_BLOCK_BYTES);
        for (uint32_t i = 0u; round != 0u && round != out->rounds && i < AES_BLOCK_BYTES;
             i += 4u) {
            unmix_column(to + i);
        }
    }
    return true;
}

static void mask(uint8_t *data, const uint64_t (*tweaks)[2], uint32_t blocks)
{
    for (uint32_t i = 0u; i < blocks; ++i) {
        uint64_t half[2];
        memcpy(half, data + (size_t)i * AES_BLOCK_BYTES, sizeof(half));
        half[0] ^= tweaks[i][0];
        half[1] ^= tweaks[i][1];
        memcpy(data + (size_t)i * AES_BLOCK_BYTES, half, sizeof(half));
    }
}

static void run_unit(const aes_xts_key_t *key, uint64_t number, uint8_t *unit, uint32_t bytes,
                     bool encrypt)
{
    uint64_t tweaks[BATCH][2];
    uint64_t next[2] = { number, 0u };
    run_blocks(key->tweak, key, (uint8_t *)next, 1u, true);
    for (uint32_t left = bytes / AES_BLOCK_BYTES; left != 0u;) {
        const uint32_t blocks = left < BATCH ? left : BATCH;
        for (uint32_t i = 0u; i < blocks; ++i) {
            tweaks[i][0] = next[0];
            tweaks[i][1] = next[1];
            const uint64_t carry = next[1] >> 63;
            next[1] = next[1] << 1 | next[0] >> 63;
            next[0] = next[0] << 1 ^ carry * TWEAK_POLYNOME;
        }
        mask(unit, tweaks, blocks);
        run_blocks(encrypt ? key->encrypt : key->decrypt, key, unit, blocks, encrypt);
        mask(unit, tweaks, blocks);
        unit += (size_t)blocks * AES_BLOCK_BYTES;
        left -= blocks;
    }
}

void aes_xts_encrypt(const aes_xts_key_t *key, uint64_t number, uint8_t *unit, uint32_t bytes)
{
    run_unit(key, number, unit, bytes, true);
}

void aes_xts_decrypt(const aes_xts_key_t *key, uint64_t number, uint8_t *unit, uint32_t bytes)
{
    run_unit(key, number, unit, bytes, false);
}
