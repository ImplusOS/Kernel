#include "AIC8800_Sae.h"

#include "AIC8800.h"
#include "AIC8800_Crypto.h"
#include "AIC8800_P256.h"

#define GROUP_P256             19u
#define HUNTING_ROUNDS         40u
#define CONFIRM_KEY            32u
#define RETRY_MS               400u
#define TRIES_MAX              6u
#define TOKEN_MAX              253u

#define HEADER_LEN             24u
#define FRAME_AUTHENTICATION   0xB0u
#define FRAME_PROTECTED        0x40u
#define ALGORITHM_SAE          3u
#define STEP_COMMIT            1u
#define STEP_CONFIRM           2u

#define STATUS_SUCCESS         0u
#define STATUS_TOKEN_REQUIRED  76u
#define STATUS_HASH_TO_ELEMENT 126u

#define ELEMENT_EXTENSION      255u
#define EXTENSION_REJECTED     92u
#define EXTENSION_TOKEN        93u

#define FIXED_LEN              6u
#define COMMIT_LEN             (2u + AIC_P256_NUMBER + AIC_P256_POINT)
#define FRAME_MAX              (HEADER_LEN + FIXED_LEN + COMMIT_LEN + 3u + TOKEN_MAX)

typedef struct {
    aic_sae_state_t state;
    bool     hash_to_element;
    uint8_t  bssid[6];
    uint8_t  own_mac[6];

    uint8_t  password_element[AIC_P256_POINT];
    uint8_t  secret[AIC_P256_NUMBER];
    uint8_t  scalar[AIC_P256_NUMBER];
    uint8_t  element[AIC_P256_POINT];
    uint8_t  peer_scalar[AIC_P256_NUMBER];
    uint8_t  peer_element[AIC_P256_POINT];
    uint8_t  keys[CONFIRM_KEY + AIC_SAE_KEY];

    uint8_t  token[TOKEN_MAX];
    uint32_t token_len;
    uint16_t confirms;
    uint32_t tries;
    uint64_t sent_at;
} sae_t;

static sae_t g_sae;

static uint32_t text_len(const char *text)
{
    uint32_t len = 0u;
    while (text[len] != '\0') ++len;
    return len;
}

static void order_addresses(uint8_t out[12])
{
    const uint8_t *high = g_sae.own_mac, *low = g_sae.bssid;
    for (uint32_t i = 0u; i < 6u; ++i) {
        if (high[i] == low[i]) continue;
        if (high[i] < low[i]) {
            high = g_sae.bssid;
            low = g_sae.own_mac;
        }
        break;
    }
    aic_memcpy(out, high, 6u);
    aic_memcpy(out + 6u, low, 6u);
}

static void hunt_and_peck(const aic_sae_network_t *network)
{
    static const uint8_t prime[AIC_P256_NUMBER] = {
        0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
        0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu,
        0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu,
    };
    uint8_t addresses[12], seed[AIC_SHA256_SIZE], x[AIC_P256_NUMBER];
    uint8_t found_x[AIC_P256_NUMBER] = {0u};
    uint8_t found_odd = 0u, found = 0u;
    order_addresses(addresses);
    for (uint32_t round = 1u; round <= HUNTING_ROUNDS; ++round) {
        const uint8_t counter = (uint8_t)round;
        aic_hmac_sha256_t hmac;
        aic_hmac_sha256_begin(&hmac, addresses, sizeof(addresses));
        aic_hmac_sha256_add(&hmac, network->password, text_len(network->password));
        aic_hmac_sha256_add(&hmac, &counter, 1u);
        aic_hmac_sha256_end(&hmac, seed);
        aic_kdf_sha256(seed, sizeof(seed), "SAE Hunting and Pecking", prime, sizeof(prime),
                       x, sizeof(x));
        const uint8_t good = (uint8_t)aic_p256_x_is_on_curve(x);
        const uint8_t take = (uint8_t)(good & (uint8_t)~found);
        for (uint32_t i = 0u; i < sizeof(x); ++i) {
            found_x[i] = (uint8_t)((x[i] & take) | (found_x[i] & (uint8_t)~take));
        }
        found_odd = (uint8_t)((seed[AIC_SHA256_SIZE - 1u] & take) | (found_odd & (uint8_t)~take));
        found |= good;
    }
    aic_p256_point_from_x(found_x, found_odd & 1u, g_sae.password_element);
    aic_wipe(seed, sizeof(seed));
    aic_wipe(x, sizeof(x));
    aic_wipe(found_x, sizeof(found_x));
}

static void hash_part(const uint8_t seed[AIC_SHA256_SIZE], const char *label,
                      uint8_t out[AIC_P256_POINT])
{
    uint8_t wide[2u * AIC_SHA256_SIZE];
    for (uint8_t round = 1u; round <= 2u; ++round) {
        aic_hmac_sha256_t hmac;
        aic_hmac_sha256_begin(&hmac, seed, AIC_SHA256_SIZE);
        if (round == 2u) aic_hmac_sha256_add(&hmac, wide, AIC_SHA256_SIZE);
        aic_hmac_sha256_add(&hmac, label, text_len(label));
        aic_hmac_sha256_add(&hmac, &round, 1u);
        aic_hmac_sha256_end(&hmac, wide + (round - 1u) * AIC_SHA256_SIZE);
    }
    aic_p256_point_from_hash(wide, out);
    aic_wipe(wide, sizeof(wide));
}

static bool hash_to_element(const aic_sae_network_t *network)
{
    static const uint8_t no_key[AIC_SHA256_SIZE] = {0u};
    uint8_t addresses[12], seed[AIC_SHA256_SIZE], factor[AIC_P256_NUMBER];
    uint8_t first[AIC_P256_POINT], second[AIC_P256_POINT];
    aic_hmac_sha256_t hmac;
    aic_hmac_sha256_begin(&hmac, network->ssid, network->ssid_len);
    aic_hmac_sha256_add(&hmac, network->password, text_len(network->password));
    aic_hmac_sha256_end(&hmac, seed);
    hash_part(seed, "SAE Hash to Element u1 P1", first);
    hash_part(seed, "SAE Hash to Element u2 P2", second);
    bool good = aic_p256_add(first, second, first);

    order_addresses(addresses);
    aic_hmac_sha256_begin(&hmac, no_key, sizeof(no_key));
    aic_hmac_sha256_add(&hmac, addresses, sizeof(addresses));
    aic_hmac_sha256_end(&hmac, factor);
    aic_p256_scalar_from_hash(factor, factor);
    good = good && aic_p256_multiply(factor, first, g_sae.password_element);
    aic_wipe(seed, sizeof(seed));
    aic_wipe(first, sizeof(first));
    aic_wipe(second, sizeof(second));
    return good;
}

static void random_scalar(uint8_t out[AIC_P256_NUMBER])
{
    do {
        aic_random_bytes(out, AIC_P256_NUMBER);
    } while (!aic_p256_scalar_is_usable(out));
}

static bool make_commit(void)
{
    uint8_t mask[AIC_P256_NUMBER];
    do {
        random_scalar(g_sae.secret);
        random_scalar(mask);
        aic_p256_scalar_add(g_sae.secret, mask, g_sae.scalar);
    } while (!aic_p256_scalar_is_usable(g_sae.scalar));
    const bool good = aic_p256_multiply(mask, g_sae.password_element, g_sae.element);
    aic_p256_negate(g_sae.element);
    aic_wipe(mask, sizeof(mask));
    return good;
}

static bool send_step(uint16_t step, uint16_t status, const uint8_t *body, uint32_t body_len)
{
    uint8_t frame[FRAME_MAX] = {0u};
    if (HEADER_LEN + FIXED_LEN + body_len > sizeof(frame)) return false;
    frame[0] = FRAME_AUTHENTICATION;
    aic_memcpy(frame + 4u, g_sae.bssid, 6u);
    aic_memcpy(frame + 10u, g_sae.own_mac, 6u);
    aic_memcpy(frame + 16u, g_sae.bssid, 6u);
    aic_wr16(frame + HEADER_LEN, ALGORITHM_SAE);
    aic_wr16(frame + HEADER_LEN + 2u, step);
    aic_wr16(frame + HEADER_LEN + 4u, status);
    aic_memcpy(frame + HEADER_LEN + FIXED_LEN, body, body_len);
    g_sae.sent_at = aic_now_ticks();
    ++g_sae.tries;
    return aic_tx_mgmt(frame, (uint16_t)(HEADER_LEN + FIXED_LEN + body_len));
}

static void send_commit(void)
{
    uint8_t body[COMMIT_LEN + 3u + TOKEN_MAX];
    uint32_t len = 2u;
    aic_wr16(body, GROUP_P256);
    if (!g_sae.hash_to_element) {
        aic_memcpy(body + len, g_sae.token, g_sae.token_len);
        len += g_sae.token_len;
    }
    aic_memcpy(body + len, g_sae.scalar, AIC_P256_NUMBER);
    len += AIC_P256_NUMBER;
    aic_memcpy(body + len, g_sae.element, AIC_P256_POINT);
    len += AIC_P256_POINT;
    if (g_sae.hash_to_element && g_sae.token_len != 0u) {
        body[len++] = ELEMENT_EXTENSION;
        body[len++] = (uint8_t)(g_sae.token_len + 1u);
        body[len++] = EXTENSION_TOKEN;
        aic_memcpy(body + len, g_sae.token, g_sae.token_len);
        len += g_sae.token_len;
    }
    (void)send_step(STEP_COMMIT, g_sae.hash_to_element ? STATUS_HASH_TO_ELEMENT : STATUS_SUCCESS,
                    body, len);
}

static void make_confirm(const uint8_t counter[2], const uint8_t *scalar, const uint8_t *element,
                         const uint8_t *other_scalar, const uint8_t *other_element,
                         uint8_t out[AIC_SHA256_SIZE])
{
    aic_hmac_sha256_t hmac;
    aic_hmac_sha256_begin(&hmac, g_sae.keys, CONFIRM_KEY);
    aic_hmac_sha256_add(&hmac, counter, 2u);
    aic_hmac_sha256_add(&hmac, scalar, AIC_P256_NUMBER);
    aic_hmac_sha256_add(&hmac, element, AIC_P256_POINT);
    aic_hmac_sha256_add(&hmac, other_scalar, AIC_P256_NUMBER);
    aic_hmac_sha256_add(&hmac, other_element, AIC_P256_POINT);
    aic_hmac_sha256_end(&hmac, out);
}

static void send_confirm(void)
{
    uint8_t body[2u + AIC_SHA256_SIZE];
    ++g_sae.confirms;
    aic_wr16(body, g_sae.confirms);
    make_confirm(body, g_sae.scalar, g_sae.element, g_sae.peer_scalar, g_sae.peer_element,
                 body + 2u);
    (void)send_step(STEP_CONFIRM, STATUS_SUCCESS, body, sizeof(body));
}

static bool derive_keys(void)
{
    static const uint8_t no_key[AIC_SHA256_SIZE] = {0u};
    uint8_t shared[AIC_P256_POINT], seed[AIC_SHA256_SIZE], context[AIC_P256_NUMBER];
    aic_hmac_sha256_t hmac;
    const bool good =
        aic_p256_multiply(g_sae.peer_scalar, g_sae.password_element, shared) &&
        aic_p256_add(shared, g_sae.peer_element, shared) &&
        aic_p256_multiply(g_sae.secret, shared, shared);
    if (good) {
        aic_hmac_sha256_begin(&hmac, no_key, sizeof(no_key));
        aic_hmac_sha256_add(&hmac, shared, AIC_P256_NUMBER);
        aic_hmac_sha256_end(&hmac, seed);
        aic_p256_scalar_add(g_sae.scalar, g_sae.peer_scalar, context);
        aic_kdf_sha256(seed, sizeof(seed), "SAE KCK and PMK", context, sizeof(context),
                       g_sae.keys, sizeof(g_sae.keys));
    }
    aic_wipe(shared, sizeof(shared));
    aic_wipe(seed, sizeof(seed));
    return good;
}

static void take_token(const uint8_t *body, uint32_t len)
{
    if (len <= 2u || aic_rd16(body) != GROUP_P256) return;
    body += 2u;
    len -= 2u;
    if (g_sae.hash_to_element) {
        if (len < 4u || body[0] != ELEMENT_EXTENSION || body[2] != EXTENSION_TOKEN ||
            body[1] < 2u || body[1] > len - 2u) return;
        len = body[1] - 1u;
        body += 3u;
    }
    if (len > TOKEN_MAX - 1u || g_sae.tries >= TRIES_MAX) return;
    aic_memcpy(g_sae.token, body, len);
    g_sae.token_len = len;
    send_commit();
}

static bool names_rejected_groups(const uint8_t *elements, uint32_t len)
{
    for (uint32_t at = 0u; at + 3u <= len && at + 2u + elements[at + 1u] <= len;
         at += 2u + elements[at + 1u]) {
        if (elements[at] == ELEMENT_EXTENSION && elements[at + 2u] == EXTENSION_REJECTED) {
            return true;
        }
    }
    return false;
}

static void take_commit(uint16_t status, const uint8_t *body, uint32_t len)
{
    const uint16_t expected = g_sae.hash_to_element ? STATUS_HASH_TO_ELEMENT : STATUS_SUCCESS;
    if (status == STATUS_TOKEN_REQUIRED) {
        take_token(body, len);
        return;
    }
    if (status != expected || len < COMMIT_LEN || aic_rd16(body) != GROUP_P256) {
        g_sae.state = AIC_SAE_FAILED;
        return;
    }
    aic_memcpy(g_sae.peer_scalar, body + 2u, AIC_P256_NUMBER);
    aic_memcpy(g_sae.peer_element, body + 2u + AIC_P256_NUMBER, AIC_P256_POINT);
    const bool reflected = aic_memequal(g_sae.peer_scalar, g_sae.scalar, AIC_P256_NUMBER) ||
                           aic_memequal(g_sae.peer_element, g_sae.element, AIC_P256_POINT);
    if (reflected || !aic_p256_scalar_is_usable(g_sae.peer_scalar) ||
        !aic_p256_point_is_valid(g_sae.peer_element) ||
        (g_sae.hash_to_element && names_rejected_groups(body + COMMIT_LEN, len - COMMIT_LEN)) ||
        !derive_keys()) {
        g_sae.state = AIC_SAE_FAILED;
        return;
    }
    g_sae.state = AIC_SAE_CONFIRMED;
    g_sae.tries = 0u;
    send_confirm();
}

static void take_confirm(uint16_t status, const uint8_t *body, uint32_t len)
{
    uint8_t expected[AIC_SHA256_SIZE];
    if (status != STATUS_SUCCESS || len < 2u + AIC_SHA256_SIZE) {
        g_sae.state = AIC_SAE_FAILED;
        return;
    }
    make_confirm(body, g_sae.peer_scalar, g_sae.peer_element, g_sae.scalar, g_sae.element,
                 expected);
    g_sae.state = aic_same_secret(expected, body + 2u, AIC_SHA256_SIZE) ? AIC_SAE_ACCEPTED
                                                                        : AIC_SAE_FAILED;
    aic_wipe(expected, sizeof(expected));
    aic_wipe(g_sae.secret, sizeof(g_sae.secret));
}

bool aic_sae_prepare(const aic_sae_network_t *network)
{
    aic_sae_stop();
    aic_memcpy(g_sae.bssid, network->bssid, 6u);
    aic_memcpy(g_sae.own_mac, network->own_mac, 6u);
    g_sae.hash_to_element = network->hash_to_element;
    bool good = true;
    if (network->hash_to_element) {
        good = hash_to_element(network);
    } else {
        hunt_and_peck(network);
    }
    good = good && make_commit();
    g_sae.state = good ? AIC_SAE_PREPARED : AIC_SAE_FAILED;
    return good;
}

void aic_sae_begin(void)
{
    if (g_sae.state != AIC_SAE_PREPARED) return;
    g_sae.state = AIC_SAE_COMMITTED;
    g_sae.tries = 0u;
    send_commit();
}

void aic_sae_recv(const uint8_t *frame, uint32_t len)
{
    if ((g_sae.state != AIC_SAE_COMMITTED && g_sae.state != AIC_SAE_CONFIRMED) ||
        len < HEADER_LEN + FIXED_LEN || frame[0] != FRAME_AUTHENTICATION ||
        (frame[1] & FRAME_PROTECTED) != 0u || !aic_memequal(frame + 4u, g_sae.own_mac, 6u) ||
        !aic_memequal(frame + 10u, g_sae.bssid, 6u) ||
        aic_rd16(frame + HEADER_LEN) != ALGORITHM_SAE) {
        return;
    }
    const uint16_t step = aic_rd16(frame + HEADER_LEN + 2u);
    const uint16_t status = aic_rd16(frame + HEADER_LEN + 4u);
    const uint8_t *body = frame + HEADER_LEN + FIXED_LEN;
    len -= HEADER_LEN + FIXED_LEN;
    if (step == STEP_COMMIT && g_sae.state == AIC_SAE_COMMITTED) {
        take_commit(status, body, len);
    } else if (step == STEP_CONFIRM && g_sae.state == AIC_SAE_CONFIRMED) {
        take_confirm(status, body, len);
    }
}

void aic_sae_tick(void)
{
    if ((g_sae.state != AIC_SAE_COMMITTED && g_sae.state != AIC_SAE_CONFIRMED) ||
        aic_ms_since(g_sae.sent_at, 0u) < RETRY_MS) {
        return;
    }
    if (g_sae.tries >= TRIES_MAX) {
        g_sae.state = AIC_SAE_FAILED;
    } else if (g_sae.state == AIC_SAE_COMMITTED) {
        send_commit();
    } else {
        send_confirm();
    }
}

void aic_sae_stop(void)
{
    aic_wipe(&g_sae, sizeof(g_sae));
}

aic_sae_state_t aic_sae_state(void)
{
    return g_sae.state;
}

const uint8_t *aic_sae_master_key(void)
{
    return g_sae.keys + CONFIRM_KEY;
}
