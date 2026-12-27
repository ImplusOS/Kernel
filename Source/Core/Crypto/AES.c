#include "Core/Crypto/AES.h"

#include <string.h>

#include "Interfaces/AES_Blocks.h"

#define FIELD_POLYNOME 0x1Bu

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

bool aes_prepare(aes_key_t *out, const uint8_t *key, uint32_t key_bytes)
{
    if (key_bytes != 16u && key_bytes != 32u) {
        return false;
    }
    make_tables();
    out->rounds = key_bytes == 32u ? 14u : 10u;
    out->hardware = arch_aes_available();
    expand(out->encrypt, key, key_bytes / 4u, out->rounds);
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

void aes_encrypt_blocks(const aes_key_t *key, uint8_t *data, uint32_t blocks)
{
    if (key->hardware) {
        arch_aes_encrypt(key->encrypt, key->rounds, data, blocks);
        return;
    }
    for (uint32_t i = 0u; i < blocks; ++i) {
        soft_block(key->encrypt, key->rounds, data + (size_t)i * AES_BLOCK_BYTES, true);
    }
}

void aes_decrypt_blocks(const aes_key_t *key, uint8_t *data, uint32_t blocks)
{
    if (key->hardware) {
        arch_aes_decrypt(key->decrypt, key->rounds, data, blocks);
        return;
    }
    for (uint32_t i = 0u; i < blocks; ++i) {
        soft_block(key->decrypt, key->rounds, data + (size_t)i * AES_BLOCK_BYTES, false);
    }
}
