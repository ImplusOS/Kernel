#include "AIC8800_Crypto.h"
#include "AIC8800.h"

#include <stddef.h>

static uint32_t aic_rol32(uint32_t x, uint32_t n)
{
    return (x << n) | (x >> (32u - n));
}

static void aic_sha1_block(uint32_t h[5], const uint8_t block[64])
{
    uint32_t w[80];
    for (uint32_t i = 0u; i < 16u; ++i) {
        w[i] = ((uint32_t)block[i * 4u] << 24) |
               ((uint32_t)block[i * 4u + 1u] << 16) |
               ((uint32_t)block[i * 4u + 2u] << 8) |
               ((uint32_t)block[i * 4u + 3u]);
    }
    for (uint32_t i = 16u; i < 80u; ++i) {
        w[i] = aic_rol32(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
    }

    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (uint32_t i = 0u; i < 80u; ++i) {
        uint32_t f, k;
        if (i < 20u) {
            f = (b & c) | (~b & d);
            k = 0x5A827999u;
        } else if (i < 40u) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60u) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        uint32_t tmp = aic_rol32(a, 5u) + f + e + k + w[i];
        e = d;
        d = c;
        c = aic_rol32(b, 30u);
        b = a;
        a = tmp;
    }

    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

void aic_sha1_init(aic_sha1_ctx_t *ctx)
{
    ctx->h[0] = 0x67452301u;
    ctx->h[1] = 0xEFCDAB89u;
    ctx->h[2] = 0x98BADCFEu;
    ctx->h[3] = 0x10325476u;
    ctx->h[4] = 0xC3D2E1F0u;
    ctx->total_len = 0u;
    ctx->block_len = 0u;
}

void aic_sha1_update(aic_sha1_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    ctx->total_len += len;

    while (len > 0u) {
        uint32_t space = 64u - ctx->block_len;
        uint32_t take = (len < space) ? len : space;
        for (uint32_t i = 0u; i < take; ++i) {
            ctx->block[ctx->block_len + i] = data[i];
        }
        ctx->block_len += take;
        data += take;
        len -= take;

        if (ctx->block_len == 64u) {
            aic_sha1_block(ctx->h, ctx->block);
            ctx->block_len = 0u;
        }
    }
}

void aic_sha1_final(aic_sha1_ctx_t *ctx, uint8_t out[20])
{
    uint64_t bit_len = ctx->total_len * 8u;

    uint8_t pad = 0x80u;
    aic_sha1_update(ctx, &pad, 1u);
    uint8_t zero = 0u;
    while (ctx->block_len != 56u) {
        aic_sha1_update(ctx, &zero, 1u);
    }
    uint8_t lenbuf[8];
    for (uint32_t i = 0u; i < 8u; ++i) {
        lenbuf[i] = (uint8_t)(bit_len >> (56u - i * 8u));
    }
    aic_sha1_update(ctx, lenbuf, 8u);

    for (uint32_t i = 0u; i < 20u; ++i) {
        out[i] = (uint8_t)(ctx->h[i / 4u] >> (24u - (i % 4u) * 8u));
    }
}

void aic_hmac_sha1(const uint8_t *key, uint32_t key_len,
                   const uint8_t *data, uint32_t data_len,
                   uint8_t out[20])
{
    uint8_t k[64];
    uint8_t ipad[64];
    uint8_t opad[64];

    for (uint32_t i = 0u; i < 64u; ++i) {
        k[i] = 0u;
    }
    if (key_len > 64u) {
        aic_sha1_ctx_t kctx;
        aic_sha1_init(&kctx);
        aic_sha1_update(&kctx, key, key_len);
        aic_sha1_final(&kctx, k);
    } else {
        for (uint32_t i = 0u; i < key_len; ++i) {
            k[i] = key[i];
        }
    }
    for (uint32_t i = 0u; i < 64u; ++i) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36u);
        opad[i] = (uint8_t)(k[i] ^ 0x5Cu);
    }

    uint8_t inner[20];
    aic_sha1_ctx_t ctx;
    aic_sha1_init(&ctx);
    aic_sha1_update(&ctx, ipad, 64u);
    aic_sha1_update(&ctx, data, data_len);
    aic_sha1_final(&ctx, inner);

    aic_sha1_init(&ctx);
    aic_sha1_update(&ctx, opad, 64u);
    aic_sha1_update(&ctx, inner, 20u);
    aic_sha1_final(&ctx, out);
}

void aic_pbkdf2_sha1(const uint8_t *pass, uint32_t pass_len,
                     const uint8_t *salt, uint32_t salt_len,
                     uint32_t iterations,
                     uint8_t *out, uint32_t out_len)
{
    uint32_t done = 0u;
    uint32_t block_index = 1u;

    while (done < out_len) {

        uint8_t u[20];
        uint8_t t[20];

        {

            uint8_t msg[40];
            uint32_t msg_len;
            if (salt_len > 36u) {
                return;
            }
            msg_len = salt_len + 4u;
            for (uint32_t i = 0u; i < salt_len; ++i) {
                msg[i] = salt[i];
            }
            msg[salt_len + 0u] = (uint8_t)(block_index >> 24);
            msg[salt_len + 1u] = (uint8_t)(block_index >> 16);
            msg[salt_len + 2u] = (uint8_t)(block_index >> 8);
            msg[salt_len + 3u] = (uint8_t)(block_index);
            aic_hmac_sha1(pass, pass_len, msg, msg_len, u);
        }
        for (uint32_t i = 0u; i < 20u; ++i) {
            t[i] = u[i];
        }

        for (uint32_t iter = 1u; iter < iterations; ++iter) {
            aic_hmac_sha1(pass, pass_len, u, 20u, u);
            for (uint32_t i = 0u; i < 20u; ++i) {
                t[i] ^= u[i];
            }
        }

        uint32_t take = out_len - done;
        if (take > 20u) {
            take = 20u;
        }
        for (uint32_t i = 0u; i < take; ++i) {
            out[done + i] = t[i];
        }
        done += take;
        block_index++;
    }
}

static const uint8_t aic_aes_sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

static const uint8_t aic_aes_inv_sbox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
};

static const uint8_t aic_aes_rcon[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static uint8_t aic_gmul(uint8_t a, uint8_t b)
{
    uint8_t p = 0u;
    for (uint32_t i = 0u; i < 8u; ++i) {
        if ((b & 1u) != 0u) {
            p ^= a;
        }
        uint8_t hi = (uint8_t)(a & 0x80u);
        a = (uint8_t)(a << 1);
        if (hi != 0u) {
            a ^= 0x1bu;
        }
        b = (uint8_t)(b >> 1);
    }
    return p;
}

void aic_aes128_init(aic_aes128_ctx_t *ctx, const uint8_t key[16])
{
    for (uint32_t i = 0u; i < 16u; ++i) {
        ctx->round_keys[i] = key[i];
    }
    for (uint32_t i = 16u; i < 176u; i += 4u) {
        uint8_t t[4];
        for (uint32_t j = 0u; j < 4u; ++j) {
            t[j] = ctx->round_keys[i - 4u + j];
        }
        if ((i % 16u) == 0u) {

            uint8_t tmp = t[0];
            t[0] = (uint8_t)(aic_aes_sbox[t[1]] ^ aic_aes_rcon[i / 16u]);
            t[1] = aic_aes_sbox[t[2]];
            t[2] = aic_aes_sbox[t[3]];
            t[3] = aic_aes_sbox[tmp];
        }
        for (uint32_t j = 0u; j < 4u; ++j) {
            ctx->round_keys[i + j] =
                (uint8_t)(ctx->round_keys[i - 16u + j] ^ t[j]);
        }
    }
}

static void aic_aes_add_round_key(uint8_t state[16], const uint8_t *rk)
{
    for (uint32_t i = 0u; i < 16u; ++i) {
        state[i] ^= rk[i];
    }
}

static void aic_aes_sub_bytes(uint8_t state[16])
{
    for (uint32_t i = 0u; i < 16u; ++i) {
        state[i] = aic_aes_sbox[state[i]];
    }
}

static void aic_aes_inv_sub_bytes(uint8_t state[16])
{
    for (uint32_t i = 0u; i < 16u; ++i) {
        state[i] = aic_aes_inv_sbox[state[i]];
    }
}

static void aic_aes_shift_rows(uint8_t s[16])
{
    uint8_t t;

    t = s[1];
    s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;

    t = s[2]; s[2] = s[10]; s[10] = t;
    t = s[6]; s[6] = s[14]; s[14] = t;

    t = s[15];
    s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
}

static void aic_aes_inv_shift_rows(uint8_t s[16])
{
    uint8_t t;

    t = s[13];
    s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;

    t = s[2]; s[2] = s[10]; s[10] = t;
    t = s[6]; s[6] = s[14]; s[14] = t;

    t = s[3];
    s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
}

static void aic_aes_mix_columns(uint8_t s[16])
{
    for (uint32_t c = 0u; c < 4u; ++c) {
        uint8_t *col = &s[c * 4u];
        uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
        col[0] = (uint8_t)(aic_gmul(a0, 2u) ^ aic_gmul(a1, 3u) ^ a2 ^ a3);
        col[1] = (uint8_t)(a0 ^ aic_gmul(a1, 2u) ^ aic_gmul(a2, 3u) ^ a3);
        col[2] = (uint8_t)(a0 ^ a1 ^ aic_gmul(a2, 2u) ^ aic_gmul(a3, 3u));
        col[3] = (uint8_t)(aic_gmul(a0, 3u) ^ a1 ^ a2 ^ aic_gmul(a3, 2u));
    }
}

static void aic_aes_inv_mix_columns(uint8_t s[16])
{
    for (uint32_t c = 0u; c < 4u; ++c) {
        uint8_t *col = &s[c * 4u];
        uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
        col[0] = (uint8_t)(aic_gmul(a0, 14u) ^ aic_gmul(a1, 11u) ^
                           aic_gmul(a2, 13u) ^ aic_gmul(a3, 9u));
        col[1] = (uint8_t)(aic_gmul(a0, 9u) ^ aic_gmul(a1, 14u) ^
                           aic_gmul(a2, 11u) ^ aic_gmul(a3, 13u));
        col[2] = (uint8_t)(aic_gmul(a0, 13u) ^ aic_gmul(a1, 9u) ^
                           aic_gmul(a2, 14u) ^ aic_gmul(a3, 11u));
        col[3] = (uint8_t)(aic_gmul(a0, 11u) ^ aic_gmul(a1, 13u) ^
                           aic_gmul(a2, 9u) ^ aic_gmul(a3, 14u));
    }
}

void aic_aes128_encrypt(const aic_aes128_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    uint8_t state[16];
    for (uint32_t i = 0u; i < 16u; ++i) {
        state[i] = in[i];
    }

    aic_aes_add_round_key(state, &ctx->round_keys[0]);
    for (uint32_t round = 1u; round < 10u; ++round) {
        aic_aes_sub_bytes(state);
        aic_aes_shift_rows(state);
        aic_aes_mix_columns(state);
        aic_aes_add_round_key(state, &ctx->round_keys[round * 16u]);
    }
    aic_aes_sub_bytes(state);
    aic_aes_shift_rows(state);
    aic_aes_add_round_key(state, &ctx->round_keys[160u]);

    for (uint32_t i = 0u; i < 16u; ++i) {
        out[i] = state[i];
    }
}

void aic_aes128_decrypt(const aic_aes128_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    uint8_t state[16];
    for (uint32_t i = 0u; i < 16u; ++i) {
        state[i] = in[i];
    }

    aic_aes_add_round_key(state, &ctx->round_keys[160u]);
    for (uint32_t round = 9u; round > 0u; --round) {
        aic_aes_inv_shift_rows(state);
        aic_aes_inv_sub_bytes(state);
        aic_aes_add_round_key(state, &ctx->round_keys[round * 16u]);
        aic_aes_inv_mix_columns(state);
    }
    aic_aes_inv_shift_rows(state);
    aic_aes_inv_sub_bytes(state);
    aic_aes_add_round_key(state, &ctx->round_keys[0]);

    for (uint32_t i = 0u; i < 16u; ++i) {
        out[i] = state[i];
    }
}

bool aic_aes128_kw_unwrap(const uint8_t kek[16],
                          const uint8_t *wrapped, uint32_t wrapped_len,
                          uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    static const uint8_t iv[8] = { 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6 };
    uint8_t a[8];
    uint8_t r[AIC_AES_KW_MAX_BLOCKS * 8u];
    uint32_t n;

    if (wrapped_len < 24u || (wrapped_len % 8u) != 0u) {
        return false;
    }
    n = (wrapped_len / 8u) - 1u;
    if (n > AIC_AES_KW_MAX_BLOCKS) {
        return false;
    }
    if ((n * 8u) > out_cap) {
        return false;
    }

    aic_aes128_ctx_t ctx;
    aic_aes128_init(&ctx, kek);

    for (uint32_t i = 0u; i < 8u; ++i) {
        a[i] = wrapped[i];
    }
    for (uint32_t i = 0u; i < n * 8u; ++i) {
        r[i] = wrapped[8u + i];
    }

    for (uint32_t j = 6u; j > 0u; --j) {
        for (uint32_t i = n; i > 0u; --i) {

            uint32_t t = (j - 1u) * n + i;
            uint8_t block_in[16];
            uint8_t block_out[16];

            for (uint32_t k = 0u; k < 8u; ++k) {
                block_in[k] = a[k];
            }

            block_in[4] ^= (uint8_t)(t >> 24);
            block_in[5] ^= (uint8_t)(t >> 16);
            block_in[6] ^= (uint8_t)(t >> 8);
            block_in[7] ^= (uint8_t)(t);
            for (uint32_t k = 0u; k < 8u; ++k) {
                block_in[8u + k] = r[(i - 1u) * 8u + k];
            }

            aic_aes128_decrypt(&ctx, block_in, block_out);

            for (uint32_t k = 0u; k < 8u; ++k) {
                a[k] = block_out[k];
                r[(i - 1u) * 8u + k] = block_out[8u + k];
            }
        }
    }

    for (uint32_t i = 0u; i < 8u; ++i) {
        if (a[i] != iv[i]) {
            return false;
        }
    }

    for (uint32_t i = 0u; i < n * 8u; ++i) {
        out[i] = r[i];
    }
    *out_len = n * 8u;
    return true;
}

static void cmac_double(uint8_t block[16])
{
    const uint8_t carry = (uint8_t)(0u - (uint32_t)(block[0] >> 7));
    for (uint32_t i = 0u; i < 15u; ++i) {
        block[i] = (uint8_t)((uint32_t)(block[i] << 1) | (uint32_t)(block[i + 1u] >> 7));
    }
    block[15] = (uint8_t)((uint32_t)(block[15] << 1) ^ (carry & 0x87u));
}

void aic_aes128_cmac(const uint8_t key[16], const uint8_t *data, uint32_t len, uint8_t out[16])
{
    aic_aes128_ctx_t ctx;
    uint8_t last[16] = {0u}, state[16] = {0u}, mixed[16];
    const uint32_t whole = (len == 0u) ? 0u : (len - 1u) / 16u;
    const uint32_t rest = len - whole * 16u;

    aic_aes128_init(&ctx, key);
    aic_aes128_encrypt(&ctx, last, mixed);
    cmac_double(mixed);
    if (rest != 16u) cmac_double(mixed);
    for (uint32_t i = 0u; i < 16u; ++i) {
        const uint32_t byte = (i < rest) ? data[whole * 16u + i] : (i == rest) ? 0x80u : 0u;
        last[i] = (uint8_t)(mixed[i] ^ byte);
    }
    for (uint32_t block = 0u; block <= whole; ++block) {
        const uint8_t *from = (block == whole) ? last : data + block * 16u;
        for (uint32_t i = 0u; i < 16u; ++i) mixed[i] = (uint8_t)(state[i] ^ from[i]);
        aic_aes128_encrypt(&ctx, mixed, state);
    }
    for (uint32_t i = 0u; i < 16u; ++i) out[i] = state[i];
    aic_wipe(&ctx, sizeof(ctx));
    aic_wipe(last, sizeof(last));
}

static uint32_t sha256_turn(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32u - n));
}

static void sha256_block(uint32_t h[8], const uint8_t block[64])
{
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
        0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
        0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
        0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
        0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
        0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
    };
    uint32_t w[64], s[8];
    for (uint32_t i = 0u; i < 16u; ++i) {
        w[i] = ((uint32_t)block[i * 4u] << 24) | ((uint32_t)block[i * 4u + 1u] << 16) |
               ((uint32_t)block[i * 4u + 2u] << 8) | (uint32_t)block[i * 4u + 3u];
    }
    for (uint32_t i = 16u; i < 64u; ++i) {
        const uint32_t a = w[i - 15u], b = w[i - 2u];
        w[i] = w[i - 16u] + w[i - 7u] +
               (sha256_turn(a, 7u) ^ sha256_turn(a, 18u) ^ (a >> 3)) +
               (sha256_turn(b, 17u) ^ sha256_turn(b, 19u) ^ (b >> 10));
    }
    for (uint32_t i = 0u; i < 8u; ++i) s[i] = h[i];
    for (uint32_t i = 0u; i < 64u; ++i) {
        const uint32_t first = s[7] + k[i] + w[i] + ((s[4] & s[5]) ^ (~s[4] & s[6])) +
            (sha256_turn(s[4], 6u) ^ sha256_turn(s[4], 11u) ^ sha256_turn(s[4], 25u));
        const uint32_t second = ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2])) +
            (sha256_turn(s[0], 2u) ^ sha256_turn(s[0], 13u) ^ sha256_turn(s[0], 22u));
        for (uint32_t j = 7u; j > 0u; --j) s[j] = s[j - 1u];
        s[4] += first;
        s[0] = first + second;
    }
    for (uint32_t i = 0u; i < 8u; ++i) h[i] += s[i];
}

static void sha256_begin(aic_sha256_t *hash)
{
    static const uint32_t start[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    for (uint32_t i = 0u; i < 8u; ++i) hash->h[i] = start[i];
    hash->total = 0u;
    hash->used = 0u;
}

static void sha256_add(aic_sha256_t *hash, const uint8_t *data, uint32_t len)
{
    hash->total += len;
    for (uint32_t i = 0u; i < len; ++i) {
        hash->block[hash->used++] = data[i];
        if (hash->used == sizeof(hash->block)) {
            sha256_block(hash->h, hash->block);
            hash->used = 0u;
        }
    }
}

static void sha256_end(aic_sha256_t *hash, uint8_t out[AIC_SHA256_SIZE])
{
    static const uint8_t padding[64] = {0x80u};
    const uint64_t bits = hash->total * 8u;
    uint8_t length[8];
    for (uint32_t i = 0u; i < 8u; ++i) length[i] = (uint8_t)(bits >> (56u - i * 8u));
    sha256_add(hash, padding, 1u + (119u - hash->used) % 64u);
    sha256_add(hash, length, sizeof(length));
    for (uint32_t i = 0u; i < AIC_SHA256_SIZE; ++i) {
        out[i] = (uint8_t)(hash->h[i / 4u] >> (24u - (i % 4u) * 8u));
    }
}

void aic_hmac_sha256_begin(aic_hmac_sha256_t *hmac, const uint8_t *key, uint32_t key_len)
{
    uint8_t block[64] = {0u};
    if (key_len > sizeof(block)) {
        sha256_begin(&hmac->inner);
        sha256_add(&hmac->inner, key, key_len);
        sha256_end(&hmac->inner, block);
    } else {
        for (uint32_t i = 0u; i < key_len; ++i) block[i] = key[i];
    }
    for (uint32_t i = 0u; i < sizeof(block); ++i) block[i] ^= 0x36u;
    sha256_begin(&hmac->inner);
    sha256_add(&hmac->inner, block, sizeof(block));
    for (uint32_t i = 0u; i < sizeof(block); ++i) block[i] ^= 0x36u ^ 0x5cu;
    sha256_begin(&hmac->outer);
    sha256_add(&hmac->outer, block, sizeof(block));
    aic_wipe(block, sizeof(block));
}

void aic_hmac_sha256_add(aic_hmac_sha256_t *hmac, const void *data, uint32_t len)
{
    sha256_add(&hmac->inner, data, len);
}

void aic_hmac_sha256_end(aic_hmac_sha256_t *hmac, uint8_t out[AIC_SHA256_SIZE])
{
    uint8_t inner[AIC_SHA256_SIZE];
    sha256_end(&hmac->inner, inner);
    sha256_add(&hmac->outer, inner, sizeof(inner));
    sha256_end(&hmac->outer, out);
    aic_wipe(hmac, sizeof(*hmac));
}

void aic_kdf_sha256(const uint8_t *key, uint32_t key_len, const char *label,
                    const uint8_t *context, uint32_t context_len, uint8_t *out, uint32_t out_len)
{
    const uint32_t bits = out_len * 8u;
    uint32_t label_len = 0u;
    while (label[label_len] != '\0') ++label_len;
    for (uint32_t done = 0u, round = 1u; done < out_len; ++round) {
        const uint8_t before[2] = {(uint8_t)round, (uint8_t)(round >> 8)};
        const uint8_t after[2] = {(uint8_t)bits, (uint8_t)(bits >> 8)};
        uint8_t block[AIC_SHA256_SIZE];
        aic_hmac_sha256_t hmac;
        aic_hmac_sha256_begin(&hmac, key, key_len);
        aic_hmac_sha256_add(&hmac, before, sizeof(before));
        aic_hmac_sha256_add(&hmac, label, label_len);
        aic_hmac_sha256_add(&hmac, context, context_len);
        aic_hmac_sha256_add(&hmac, after, sizeof(after));
        aic_hmac_sha256_end(&hmac, block);
        for (uint32_t i = 0u; i < sizeof(block) && done < out_len; ++i) out[done++] = block[i];
        aic_wipe(block, sizeof(block));
    }
}

void aic_wipe(void *secret, uint32_t len)
{
    volatile uint8_t *p = secret;
    for (uint32_t i = 0u; i < len; ++i) p[i] = 0u;
}

bool aic_same_secret(const uint8_t *a, const uint8_t *b, uint32_t len)
{
    uint32_t difference = 0u;
    for (uint32_t i = 0u; i < len; ++i) difference |= (uint32_t)(a[i] ^ b[i]);
    return difference == 0u;
}

void aic_random_bytes(uint8_t *out, uint32_t len)
{
    g_aic_api->platform.random_bytes(out, (size_t)len);
}
