#include "Core/Crypto/DiskCipher.h"

#include <string.h>

#include "Interfaces/AES_Blocks.h"

#define BATCH              32u
#define TWEAK_POLYNOME     0x87u
#define SECTOR_KEY_BYTES   (2u * AES_BLOCK_BYTES)
#define SECOND_HALF_MARK   0x80u
#define ROTATE_STEPS       4u

typedef uint32_t __attribute__((may_alias, aligned(1))) word_t;

typedef struct {
    uint32_t cycles;
    uint32_t near;
    uint32_t far;
    uint8_t rotate[ROTATE_STEPS];
} diffuser_t;

bool disk_cipher_prepare(disk_cipher_key_t *out, uint32_t kind, const uint8_t *key,
                         uint32_t key_bytes)
{
    const bool pair = kind != DISK_CIPHER_CBC;
    const uint32_t part = pair ? key_bytes / 2u : key_bytes;
    if (kind > DISK_CIPHER_CBC_DIFFUSER || key_bytes > DISK_CIPHER_KEY_MAX ||
        (pair && key_bytes % 2u != 0u)) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->kind = (disk_cipher_kind_t)kind;
    return aes_prepare(&out->data, key, part) &&
           aes_prepare(&out->tweak, pair ? key + part : key, part);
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

static void run_xts(const disk_cipher_key_t *key, uint64_t number, uint8_t *unit, uint32_t bytes,
                    bool encrypt)
{
    uint64_t tweaks[BATCH][2];
    uint64_t next[2] = { number, 0u };
    aes_encrypt_blocks(&key->tweak, (uint8_t *)next, 1u);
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
        if (encrypt) {
            aes_encrypt_blocks(&key->data, unit, blocks);
        } else {
            aes_decrypt_blocks(&key->data, unit, blocks);
        }
        mask(unit, tweaks, blocks);
        unit += (size_t)blocks * AES_BLOCK_BYTES;
        left -= blocks;
    }
}

static void encrypt_chain(const aes_key_t *key, uint64_t place, uint8_t *unit, uint32_t bytes)
{
    uint64_t last[1][2] = { { place, 0u } };
    aes_encrypt_blocks(key, (uint8_t *)last, 1u);
    for (uint32_t at = 0u; at < bytes; at += AES_BLOCK_BYTES) {
        mask(unit + at, last, 1u);
        aes_encrypt_blocks(key, unit + at, 1u);
        memcpy(last, unit + at, sizeof(last));
    }
}

static void decrypt_chain(const aes_key_t *key, uint64_t place, uint8_t *unit, uint32_t bytes)
{
    uint64_t before[BATCH + 1u][2] = { { place, 0u } };
    aes_encrypt_blocks(key, (uint8_t *)before, 1u);
    for (uint32_t left = bytes / AES_BLOCK_BYTES; left != 0u;) {
        const uint32_t blocks = left < BATCH ? left : BATCH;
        memcpy(before[1], unit, (size_t)blocks * AES_BLOCK_BYTES);
        aes_decrypt_blocks(key, unit, blocks);
        mask(unit, before, blocks);
        memcpy(before[0], before[blocks], sizeof(before[0]));
        unit += (size_t)blocks * AES_BLOCK_BYTES;
        left -= blocks;
    }
}

static uint32_t turn(uint32_t value, uint32_t bits)
{
    return bits == 0u ? value : value << bits | value >> (32u - bits);
}

static void diffuse(const diffuser_t *d, word_t *words, uint32_t count, bool encrypt)
{
    for (uint32_t step = 0u; step < d->cycles * count; ++step) {
        const uint32_t at = encrypt ? count - 1u - step % count : step % count;
        const uint32_t added = words[(at + d->near) % count] ^
                               turn(words[(at + d->far) % count], d->rotate[at % ROTATE_STEPS]);
        words[at] = encrypt ? words[at] - added : words[at] + added;
    }
}

static void add_sector_key(const aes_key_t *key, uint64_t place, uint8_t *unit, uint32_t bytes)
{
    uint8_t sector_key[SECTOR_KEY_BYTES] = { 0u };
    memcpy(sector_key, &place, sizeof(place));
    memcpy(sector_key + AES_BLOCK_BYTES, &place, sizeof(place));
    sector_key[SECTOR_KEY_BYTES - 1u] = SECOND_HALF_MARK;
    aes_encrypt_blocks(key, sector_key, 2u);
    for (uint32_t i = 0u; i < bytes; ++i) {
        unit[i] ^= sector_key[i % SECTOR_KEY_BYTES];
    }
}

static void run_diffusers(const disk_cipher_key_t *key, uint64_t place, uint8_t *unit,
                          uint32_t bytes, bool encrypt)
{
    const uint32_t count = bytes / sizeof(word_t);
    const diffuser_t a = { 5u, count - 2u, count - 5u, { 9u, 0u, 13u, 0u } };
    const diffuser_t b = { 3u, 2u, 5u, { 0u, 10u, 0u, 25u } };
    word_t *words = (word_t *)unit;
    if (encrypt) {
        add_sector_key(&key->tweak, place, unit, bytes);
        diffuse(&a, words, count, true);
        diffuse(&b, words, count, true);
    } else {
        diffuse(&b, words, count, false);
        diffuse(&a, words, count, false);
        add_sector_key(&key->tweak, place, unit, bytes);
    }
}

void disk_cipher_run(const disk_cipher_key_t *key, uint64_t number, uint8_t *unit,
                     uint32_t bytes, bool encrypt)
{
    if (key->kind == DISK_CIPHER_XTS) {
        run_xts(key, number, unit, bytes, encrypt);
        return;
    }
    const uint64_t place = number * bytes;
    const bool diffuser = key->kind == DISK_CIPHER_CBC_DIFFUSER;
    if (encrypt) {
        if (diffuser) {
            run_diffusers(key, place, unit, bytes, true);
        }
        encrypt_chain(&key->data, place, unit, bytes);
        return;
    }
    decrypt_chain(&key->data, place, unit, bytes);
    if (diffuser) {
        run_diffusers(key, place, unit, bytes, false);
    }
}
