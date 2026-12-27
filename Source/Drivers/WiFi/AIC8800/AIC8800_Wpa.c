#include "AIC8800_Wpa.h"
#include "AIC8800.h"
#include "AIC8800_Crypto.h"

#define WPA_EAPOL_VERSION              2u
#define EAPOL_TYPE_EAPOL_START         1u
#define EAPOL_TYPE_EAPOL_KEY           3u
#define EAPOL_KEY_TYPE_RSN             2u
#define EAPOL_ETHERTYPE                0x888eu

#define WPA_KEY_INFO_TYPE_MASK         0x0007u
#define WPA_KEY_INFO_TYPE_HMAC_SHA1_AES 0x0002u
#define WPA_KEY_INFO_TYPE_CMAC_AES     0x0003u
#define WPA_KEY_INFO_KEY_TYPE          0x0008u
#define WPA_KEY_INFO_INSTALL           0x0040u
#define WPA_KEY_INFO_ACK               0x0080u
#define WPA_KEY_INFO_MIC               0x0100u
#define WPA_KEY_INFO_SECURE            0x0200u
#define WPA_KEY_INFO_ENCR_KEY_DATA     0x1000u

#define KEY_INFO_OFF                   1u
#define KEY_LENGTH_OFF                 3u
#define REPLAY_OFF                     5u
#define NONCE_OFF                      13u
#define MIC_OFF                        77u
#define KEY_DATA_LEN_OFF               93u
#define KEY_DATA_OFF                   95u
#define EAPOL_HDR_LEN                  4u
#define ETH_HDR_LEN                    14u

#define WPA_NONCE_LEN                  32u
#define WPA_REPLAY_LEN                 8u
#define WPA_MIC_LEN                    16u

#define AIC_WPA_MAX_FRAME              384u
#define AIC_WPA_GTK_MAX                32u

#define AIC_MAC_CIPHER_TKIP            1u
#define AIC_MAC_CIPHER_CCMP            2u
#define AIC_MAC_CIPHER_BIP_CMAC_128    5u

#define AIC_RSN_CAP_MFPR               0x0040u
#define AIC_RSN_CAP_MFPC               0x0080u
#define AIC_RSN_GROUP_MGMT_CMAC_128    6u

#define AIC_IE_RSN_ID                  0x30u
#define AIC_IE_RSNX_ID                 0xF4u
#define AIC_RSNX_HASH_TO_ELEMENT       0x20u
#define AIC_IE_VENDOR_ID               0xDDu

#define WPA_KDE_GTK                    1u
#define WPA_KDE_IGTK                   9u
#define WPA_IGTK_LEN                   16u
#define WPA_IGTK_PN_LEN                6u

#define AIC_OWN_ELEMENTS_MAX           32u
#define WPA_PTK_LEN                    48u

#define AIC_WPA_HANDSHAKE_TIMEOUT_MS   15000u

#define AIC_WPA_INSTALL_MAX_ATTEMPTS   5u

typedef struct {
    aic_wpa_state_t state;
    bool     armed;
    bool     pmk_valid;
    bool     ptk_valid;

    uint8_t  pmk[32];
    uint8_t  ptk[64];
    uint8_t  snonce[WPA_NONCE_LEN];
    uint8_t  anonce[WPA_NONCE_LEN];
    uint8_t  replay[WPA_REPLAY_LEN];
    uint8_t  bssid[6];
    uint8_t  own_mac[6];

    bool     replay_valid;

    uint64_t start_ticks;
    bool     eapol_start_sent;

    bool     install_ptk;
    bool     install_gtk;
    bool     keys_installed;
    uint8_t  install_attempts;
    uint8_t  gtk[AIC_WPA_GTK_MAX];
    uint32_t gtk_len;
    uint8_t  gtk_idx;
    bool     install_igtk;
    uint8_t  igtk[WPA_IGTK_LEN];
    uint8_t  igtk_idx;
} aic_wpa_t;

static aic_wpa_t g_wpa;

static aic_wpa_choice_t g_choice = {
    .group = AIC_RSN_GROUP_CCMP, .keys = AIC_KEYS_PSK,
};

static uint8_t g_elements[AIC_OWN_ELEMENTS_MAX];

static void wpa_memcpy(void *dst, const void *src, uint32_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (uint32_t i = 0u; i < n; ++i) {
        d[i] = s[i];
    }
}

static void wpa_memset(void *dst, uint8_t v, uint32_t n)
{
    uint8_t *d = (uint8_t *)dst;
    for (uint32_t i = 0u; i < n; ++i) {
        d[i] = v;
    }
}

static bool wpa_equal(const void *a, const void *b, uint32_t n)
{
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (uint32_t i = 0u; i < n; ++i) {
        if (pa[i] != pb[i]) {
            return false;
        }
    }
    return true;
}

static uint16_t wpa_get_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void wpa_put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static uint32_t wpa_strlen(const char *s)
{
    uint32_t n = 0u;
    while (s[n] != '\0') {
        ++n;
    }
    return n;
}

static void wpa_prf(const uint8_t *key, uint32_t key_len, const char *label,
                    const uint8_t *data, uint32_t data_len,
                    uint8_t *out, uint32_t out_len)
{
    uint8_t msg[128];
    uint32_t label_len = wpa_strlen(label) + 1u;
    uint32_t msg_len;
    uint32_t done = 0u;
    uint8_t counter = 0u;

    if (label_len + data_len + 1u > sizeof(msg)) {
        return;
    }
    for (uint32_t i = 0u; i < label_len; ++i) {
        msg[i] = (uint8_t)label[i];
    }
    wpa_memcpy(msg + label_len, data, data_len);
    msg_len = label_len + data_len;

    while (done < out_len) {
        uint8_t h[20];
        uint32_t take;

        msg[msg_len] = counter;
        ++counter;
        aic_hmac_sha1(key, key_len, msg, msg_len + 1u, h);

        take = out_len - done;
        if (take > 20u) {
            take = 20u;
        }
        wpa_memcpy(out + done, h, take);
        done += take;
    }
}

static bool wpa_derive_ptk(void)
{
    uint8_t data[2u * 6u + 2u * WPA_NONCE_LEN];
    const uint8_t *aa = g_wpa.bssid;
    const uint8_t *spa = g_wpa.own_mac;

    if (!g_wpa.pmk_valid) {
        return false;
    }

    {
        uint32_t i = 0u;
        bool aa_first = true;
        while (i < 6u && aa[i] == spa[i]) {
            ++i;
        }
        if (i < 6u) {
            aa_first = (aa[i] < spa[i]);
        }
        if (aa_first) {
            wpa_memcpy(data, aa, 6u);
            wpa_memcpy(data + 6u, spa, 6u);
        } else {
            wpa_memcpy(data, spa, 6u);
            wpa_memcpy(data + 6u, aa, 6u);
        }
    }

    {
        uint32_t i = 0u;
        bool anonce_first = true;
        while (i < WPA_NONCE_LEN && g_wpa.anonce[i] == g_wpa.snonce[i]) {
            ++i;
        }
        if (i < WPA_NONCE_LEN) {
            anonce_first = (g_wpa.anonce[i] < g_wpa.snonce[i]);
        }
        if (anonce_first) {
            wpa_memcpy(data + 12u, g_wpa.anonce, WPA_NONCE_LEN);
            wpa_memcpy(data + 12u + WPA_NONCE_LEN, g_wpa.snonce, WPA_NONCE_LEN);
        } else {
            wpa_memcpy(data + 12u, g_wpa.snonce, WPA_NONCE_LEN);
            wpa_memcpy(data + 12u + WPA_NONCE_LEN, g_wpa.anonce, WPA_NONCE_LEN);
        }
    }

    if (g_choice.keys == AIC_KEYS_PSK) {
        wpa_prf(g_wpa.pmk, 32u, "Pairwise key expansion",
                data, sizeof(data), g_wpa.ptk, WPA_PTK_LEN);
    } else {
        aic_kdf_sha256(g_wpa.pmk, 32u, "Pairwise key expansion",
                       data, sizeof(data), g_wpa.ptk, WPA_PTK_LEN);
    }
    g_wpa.ptk_valid = true;
    return true;
}

static uint16_t wpa_descriptor_version(void)
{
    if (g_choice.keys == AIC_KEYS_SAE) {
        return 0u;
    }
    return (g_choice.keys == AIC_KEYS_PSK) ? WPA_KEY_INFO_TYPE_HMAC_SHA1_AES
                                           : WPA_KEY_INFO_TYPE_CMAC_AES;
}

static void wpa_make_mic(const uint8_t *eapol, uint32_t len, uint8_t mic[WPA_MIC_LEN])
{
    if (g_choice.keys == AIC_KEYS_PSK) {
        uint8_t whole[20];
        aic_hmac_sha1(g_wpa.ptk, 16u, eapol, len, whole);
        wpa_memcpy(mic, whole, WPA_MIC_LEN);
    } else {
        aic_aes128_cmac(g_wpa.ptk, eapol, len, mic);
    }
}

static bool wpa_send_eapol_key(const uint8_t *body, uint16_t body_len, bool with_mic)
{
    uint8_t frame[AIC_WPA_MAX_FRAME];

    if ((uint32_t)(ETH_HDR_LEN + EAPOL_HDR_LEN) + body_len > sizeof(frame)) {
        return false;
    }

    wpa_memcpy(frame, g_wpa.bssid, 6u);
    wpa_memcpy(frame + 6u, g_wpa.own_mac, 6u);
    frame[12] = 0x88u;
    frame[13] = 0x8Eu;

    frame[ETH_HDR_LEN + 0u] = WPA_EAPOL_VERSION;
    frame[ETH_HDR_LEN + 1u] = EAPOL_TYPE_EAPOL_KEY;
    wpa_put_be16(frame + ETH_HDR_LEN + 2u, body_len);

    wpa_memcpy(frame + ETH_HDR_LEN + EAPOL_HDR_LEN, body, body_len);

    if (with_mic) {
        uint8_t mic[WPA_MIC_LEN];

        wpa_memset(frame + ETH_HDR_LEN + EAPOL_HDR_LEN + MIC_OFF, 0u, WPA_MIC_LEN);
        wpa_make_mic(frame + ETH_HDR_LEN, EAPOL_HDR_LEN + body_len, mic);
        wpa_memcpy(frame + ETH_HDR_LEN + EAPOL_HDR_LEN + MIC_OFF, mic, WPA_MIC_LEN);
    }

    return aic_tx_eth(frame, (uint16_t)(ETH_HDR_LEN + EAPOL_HDR_LEN + body_len));
}

static bool wpa_send_eapol_start(void)
{
    uint8_t frame[ETH_HDR_LEN + EAPOL_HDR_LEN];

    wpa_memcpy(frame, g_wpa.bssid, 6u);
    wpa_memcpy(frame + 6u, g_wpa.own_mac, 6u);
    frame[12] = 0x88u;
    frame[13] = 0x8Eu;
    frame[ETH_HDR_LEN + 0u] = WPA_EAPOL_VERSION;
    frame[ETH_HDR_LEN + 1u] = EAPOL_TYPE_EAPOL_START;
    wpa_put_be16(frame + ETH_HDR_LEN + 2u, 0u);

    return aic_tx_eth(frame, (uint16_t)sizeof(frame));
}

static bool wpa_replay_newer(const uint8_t *candidate, const uint8_t *last)
{
    for (uint32_t i = 0u; i < WPA_REPLAY_LEN; ++i) {
        if (candidate[i] != last[i]) {
            return candidate[i] > last[i];
        }
    }
    return false;
}

static void wpa_handle_m1(const uint8_t *key, uint16_t body_len)
{
    uint16_t key_info;
    uint8_t body[KEY_DATA_OFF + AIC_OWN_ELEMENTS_MAX];
    uint16_t ki;
    uint32_t ie_len = 0u;
    const uint8_t *elements;

    if (g_wpa.state != AIC_WPA_WAIT_M1 && g_wpa.state != AIC_WPA_WAIT_M3 &&
        g_wpa.state != AIC_WPA_DONE) {
        return;
    }
    if (body_len < KEY_DATA_OFF) {
        return;
    }
    key_info = wpa_get_be16(key + KEY_INFO_OFF);
    if (g_wpa.state == AIC_WPA_DONE) {

        if (g_wpa.replay_valid &&
            !wpa_replay_newer(key + REPLAY_OFF, g_wpa.replay)) {
            return;
        }
        aic_random_bytes(g_wpa.snonce, WPA_NONCE_LEN);
        g_wpa.start_ticks = aic_now_ticks();
    }

    if ((key_info & WPA_KEY_INFO_KEY_TYPE) == 0u ||
        (key_info & WPA_KEY_INFO_ACK) == 0u ||
        (key_info & WPA_KEY_INFO_MIC) != 0u ||
        (key_info & WPA_KEY_INFO_INSTALL) != 0u) {
        return;
    }

    wpa_memcpy(g_wpa.anonce, key + NONCE_OFF, WPA_NONCE_LEN);
    wpa_memcpy(g_wpa.replay, key + REPLAY_OFF, WPA_REPLAY_LEN);

    if (!wpa_derive_ptk()) {
        g_wpa.state = AIC_WPA_FAILED;
        return;
    }

    wpa_memset(body, 0u, sizeof(body));
    body[0] = EAPOL_KEY_TYPE_RSN;
    ki = (uint16_t)(wpa_descriptor_version() |
                    WPA_KEY_INFO_KEY_TYPE | WPA_KEY_INFO_MIC);
    wpa_put_be16(body + KEY_INFO_OFF, ki);
    wpa_put_be16(body + KEY_LENGTH_OFF, 0u);
    wpa_memcpy(body + REPLAY_OFF, g_wpa.replay, WPA_REPLAY_LEN);
    wpa_memcpy(body + NONCE_OFF, g_wpa.snonce, WPA_NONCE_LEN);

    elements = aic_wpa_elements(&ie_len);
    wpa_put_be16(body + KEY_DATA_LEN_OFF, (uint16_t)ie_len);
    wpa_memcpy(body + KEY_DATA_OFF, elements, ie_len);

    if (!wpa_send_eapol_key(body, (uint16_t)(KEY_DATA_OFF + ie_len), true)) {
        g_wpa.state = AIC_WPA_FAILED;
        return;
    }

    g_wpa.state = AIC_WPA_WAIT_M3;
}

static const uint8_t *wpa_find_kde(const uint8_t *ies, uint32_t len, uint8_t type,
                                   uint32_t *len_out)
{
    uint32_t pos = 0u;

    while (pos + 2u <= len) {
        const uint8_t *element = ies + pos;
        const uint32_t elen = element[1];

        if (element[0] == 0u && elen == 0u) {
            break;
        }
        if (pos + 2u + elen > len) {
            break;
        }
        if (element[0] == AIC_IE_VENDOR_ID && elen >= 4u && element[2] == 0x00u &&
            element[3] == 0x0Fu && element[4] == 0xACu && element[5] == type) {
            *len_out = elen - 4u;
            return element + 6u;
        }
        pos += 2u + elen;
    }
    return NULL;
}

static bool wpa_parse_gtk_kde(const uint8_t *ies, uint32_t len,
                              uint8_t *gtk_out, uint32_t *gtk_len_out,
                              uint8_t *key_idx_out)
{
    uint32_t kde_len = 0u;
    const uint8_t *kde = wpa_find_kde(ies, len, WPA_KDE_GTK, &kde_len);

    if (kde == NULL || kde_len <= 2u || kde_len - 2u > AIC_WPA_GTK_MAX) {
        return false;
    }
    *key_idx_out = (uint8_t)(kde[0] & 0x03u);
    *gtk_len_out = kde_len - 2u;
    wpa_memcpy(gtk_out, kde + 2u, kde_len - 2u);
    return true;
}

static bool wpa_stage_igtk(const uint8_t *ies, uint32_t len)
{
    uint32_t kde_len = 0u;
    const uint8_t *kde = wpa_find_kde(ies, len, WPA_KDE_IGTK, &kde_len);

    if (kde == NULL || kde_len != 2u + WPA_IGTK_PN_LEN + WPA_IGTK_LEN ||
        (kde[0] != 4u && kde[0] != 5u) || kde[1] != 0u) {
        return false;
    }
    g_wpa.igtk_idx = kde[0];
    wpa_memcpy(g_wpa.igtk, kde + 2u + WPA_IGTK_PN_LEN, WPA_IGTK_LEN);
    g_wpa.install_igtk = true;
    return true;
}

static bool wpa_same_elements(const uint8_t *ies, uint32_t len)
{
    uint32_t pos = 0u;
    uint32_t seen = 0u;

    while (pos + 2u <= len && pos + 2u + ies[pos + 1u] <= len) {
        const uint32_t whole = 2u + (uint32_t)ies[pos + 1u];
        if (ies[pos] == AIC_IE_RSN_ID || ies[pos] == AIC_IE_RSNX_ID) {
            if (seen + whole > g_choice.elements_len ||
                !wpa_equal(g_choice.elements + seen, ies + pos, whole)) {
                return false;
            }
            seen += whole;
        }
        pos += whole;
    }
    return seen == g_choice.elements_len;
}

static bool wpa_key_data_has_gtk_kde(const uint8_t *ies, uint32_t len)
{
    uint32_t kde_len = 0u;
    return wpa_find_kde(ies, len, WPA_KDE_GTK, &kde_len) != NULL;
}

static void wpa_stage_gtk(const uint8_t *gtk, uint32_t gtk_len, uint8_t idx)
{
    if (g_choice.group == AIC_RSN_GROUP_TKIP && gtk_len == 32u) {
        wpa_memcpy(g_wpa.gtk, gtk, 16u);
        wpa_memcpy(g_wpa.gtk + 16u, gtk + 24u, 8u);
        wpa_memcpy(g_wpa.gtk + 24u, gtk + 16u, 8u);
    } else {
        wpa_memcpy(g_wpa.gtk, gtk, gtk_len);
    }
    g_wpa.gtk_len = gtk_len;
    g_wpa.gtk_idx = idx;
    g_wpa.install_gtk = true;
}

static bool wpa_verify_mic(uint8_t *key, uint8_t *eapol, uint16_t eapol_len)
{
    uint8_t saved_mic[WPA_MIC_LEN];
    uint8_t calc_mic[WPA_MIC_LEN];

    wpa_memcpy(saved_mic, key + MIC_OFF, WPA_MIC_LEN);
    wpa_memset(key + MIC_OFF, 0u, WPA_MIC_LEN);
    wpa_make_mic(eapol, eapol_len, calc_mic);
    wpa_memcpy(key + MIC_OFF, saved_mic, WPA_MIC_LEN);
    return aic_same_secret(calc_mic, saved_mic, WPA_MIC_LEN);
}

static void wpa_handle_m3(uint8_t *key, uint16_t body_len,
                          uint8_t *eapol, uint16_t eapol_len)
{
    uint16_t key_info;
    uint16_t key_length;
    uint16_t kd_len;
    uint8_t body[KEY_DATA_OFF];

    if (g_wpa.state != AIC_WPA_WAIT_M3) {
        return;
    }
    if (body_len < KEY_DATA_OFF || !g_wpa.ptk_valid) {
        return;
    }
    key_info = wpa_get_be16(key + KEY_INFO_OFF);

    if ((key_info & WPA_KEY_INFO_KEY_TYPE) == 0u ||
        (key_info & WPA_KEY_INFO_MIC) == 0u ||
        (key_info & WPA_KEY_INFO_ACK) == 0u) {
        return;
    }
    if (!wpa_equal(key + NONCE_OFF, g_wpa.anonce, WPA_NONCE_LEN)) {
        return;
    }
    key_length = wpa_get_be16(key + KEY_LENGTH_OFF);
    if (key_length != 16u) {
        g_wpa.state = AIC_WPA_FAILED;
        return;
    }

    kd_len = wpa_get_be16(key + KEY_DATA_LEN_OFF);
    if ((uint32_t)KEY_DATA_OFF + kd_len > body_len) {
        return;
    }

    if (!wpa_verify_mic(key, eapol, eapol_len)) {

        g_wpa.state = AIC_WPA_FAILED;
        return;
    }
    wpa_memcpy(g_wpa.replay, key + REPLAY_OFF, WPA_REPLAY_LEN);
    g_wpa.replay_valid = true;

    if ((key_info & WPA_KEY_INFO_ENCR_KEY_DATA) != 0u) {
        uint8_t unwrapped[AIC_AES_KW_MAX_BLOCKS * 8u];
        uint32_t unwrapped_len = 0u;
        uint8_t gtk[AIC_WPA_GTK_MAX];
        uint32_t gtk_len = 0u;
        uint8_t idx = 0u;

        if (kd_len < 16u ||
            !aic_aes128_kw_unwrap(g_wpa.ptk + 16u, key + KEY_DATA_OFF, kd_len,
                                  unwrapped, sizeof(unwrapped), &unwrapped_len)) {
            g_wpa.state = AIC_WPA_FAILED;
            return;
        }
        const bool honest = wpa_same_elements(unwrapped, unwrapped_len) &&
                            (!g_choice.protects_management ||
                             wpa_stage_igtk(unwrapped, unwrapped_len));
        if (honest && wpa_parse_gtk_kde(unwrapped, unwrapped_len, gtk, &gtk_len, &idx)) {
            wpa_stage_gtk(gtk, gtk_len, idx);
        }
        aic_wipe(unwrapped, sizeof(unwrapped));
        if (!honest) {
            g_wpa.state = AIC_WPA_FAILED;
            return;
        }
    } else if (g_choice.protects_management ||
               !wpa_same_elements(key + KEY_DATA_OFF, kd_len) ||
               wpa_key_data_has_gtk_kde(key + KEY_DATA_OFF, kd_len)) {

        g_wpa.state = AIC_WPA_FAILED;
        return;
    }

    wpa_memset(body, 0u, sizeof(body));
    body[0] = EAPOL_KEY_TYPE_RSN;
    {
        uint16_t ki4 = (uint16_t)(key_info & WPA_KEY_INFO_SECURE);
        ki4 = (uint16_t)(ki4 | wpa_descriptor_version() |
                         WPA_KEY_INFO_KEY_TYPE | WPA_KEY_INFO_MIC);
        wpa_put_be16(body + KEY_INFO_OFF, ki4);
    }
    wpa_put_be16(body + KEY_LENGTH_OFF, 0u);
    wpa_memcpy(body + REPLAY_OFF, key + REPLAY_OFF, WPA_REPLAY_LEN);
    wpa_put_be16(body + KEY_DATA_LEN_OFF, 0u);

    if (!wpa_send_eapol_key(body, KEY_DATA_OFF, true)) {
        g_wpa.state = AIC_WPA_FAILED;
        return;
    }

    g_wpa.install_ptk = true;
    g_wpa.state = AIC_WPA_DONE;
}

static void wpa_handle_group_m1(uint8_t *key, uint16_t body_len,
                                uint8_t *eapol, uint16_t eapol_len)
{
    uint16_t key_info;
    uint16_t kd_len;
    uint8_t unwrapped[AIC_AES_KW_MAX_BLOCKS * 8u];
    uint32_t unwrapped_len = 0u;
    uint8_t gtk[AIC_WPA_GTK_MAX];
    uint32_t gtk_len = 0u;
    uint8_t idx = 0u;
    uint8_t body[KEY_DATA_OFF];

    if (g_wpa.state != AIC_WPA_DONE || !g_wpa.ptk_valid ||
        body_len < KEY_DATA_OFF) {
        return;
    }
    key_info = wpa_get_be16(key + KEY_INFO_OFF);
    if ((key_info & WPA_KEY_INFO_MIC) == 0u ||
        (key_info & WPA_KEY_INFO_ACK) == 0u ||
        (key_info & WPA_KEY_INFO_ENCR_KEY_DATA) == 0u) {
        return;
    }
    if (g_wpa.replay_valid &&
        !wpa_replay_newer(key + REPLAY_OFF, g_wpa.replay)) {
        return;
    }
    kd_len = wpa_get_be16(key + KEY_DATA_LEN_OFF);
    if ((uint32_t)KEY_DATA_OFF + kd_len > body_len || kd_len < 16u) {
        return;
    }
    if (!wpa_verify_mic(key, eapol, eapol_len)) {
        return;
    }
    if (!aic_aes128_kw_unwrap(g_wpa.ptk + 16u, key + KEY_DATA_OFF, kd_len,
                              unwrapped, sizeof(unwrapped), &unwrapped_len) ||
        !wpa_parse_gtk_kde(unwrapped, unwrapped_len, gtk, &gtk_len, &idx)) {
        wpa_memset(unwrapped, 0u, sizeof(unwrapped));
        return;
    }
    if (g_choice.protects_management) {
        (void)wpa_stage_igtk(unwrapped, unwrapped_len);
    }
    aic_wipe(unwrapped, sizeof(unwrapped));
    wpa_memcpy(g_wpa.replay, key + REPLAY_OFF, WPA_REPLAY_LEN);
    g_wpa.replay_valid = true;

    wpa_memset(body, 0u, sizeof(body));
    body[0] = EAPOL_KEY_TYPE_RSN;
    wpa_put_be16(body + KEY_INFO_OFF,
                 (uint16_t)(wpa_descriptor_version() |
                            WPA_KEY_INFO_MIC | WPA_KEY_INFO_SECURE));
    wpa_memcpy(body + REPLAY_OFF, key + REPLAY_OFF, WPA_REPLAY_LEN);
    if (!wpa_send_eapol_key(body, KEY_DATA_OFF, true)) {
        return;
    }
    wpa_stage_gtk(gtk, gtk_len, idx);
    g_wpa.install_attempts = 0u;
}

static uint32_t put_suite(uint8_t *at, uint8_t type)
{
    at[0] = 0x00u;
    at[1] = 0x0Fu;
    at[2] = 0xACu;
    at[3] = type;
    return 4u;
}

const uint8_t *aic_wpa_elements(uint32_t *out_len)
{
    uint8_t *e = g_elements;
    uint32_t len = 2u;

    e[0] = AIC_IE_RSN_ID;
    aic_wr16(e + len, 1u);
    len += 2u;
    len += put_suite(e + len, g_choice.group);
    aic_wr16(e + len, 1u);
    len += 2u;
    len += put_suite(e + len, AIC_RSN_GROUP_CCMP);
    aic_wr16(e + len, 1u);
    len += 2u;
    len += put_suite(e + len, g_choice.keys);
    aic_wr16(e + len, g_choice.protects_management ? AIC_RSN_CAP_MFPC | AIC_RSN_CAP_MFPR : 0u);
    len += 2u;
    if (g_choice.protects_management) {
        aic_wr16(e + len, 0u);
        len += 2u;
        len += put_suite(e + len, AIC_RSN_GROUP_MGMT_CMAC_128);
    }
    e[1] = (uint8_t)(len - 2u);
    if (g_choice.hash_to_element) {
        e[len++] = AIC_IE_RSNX_ID;
        e[len++] = 1u;
        e[len++] = AIC_RSNX_HASH_TO_ELEMENT;
    }
    *out_len = len;
    return e;
}

void aic_wpa_set_choice(const aic_wpa_choice_t *choice)
{
    g_choice = *choice;
}

static bool rsn_suite_is(const uint8_t *s, uint8_t type)
{
    return s[0] == 0x00u && s[1] == 0x0Fu && s[2] == 0xACu && s[3] == type;
}

static bool rsn_read_suites(const uint8_t *ie, uint32_t end, uint32_t *pos, uint32_t *found)
{
    const uint32_t count = aic_rd16(ie + *pos);

    *pos += 2u;
    *found = 0u;
    if (count > (end - *pos) / 4u) {
        return false;
    }
    for (uint32_t i = 0u; i < count; ++i, *pos += 4u) {
        for (uint8_t type = 1u; type < 32u; ++type) {
            if (rsn_suite_is(ie + *pos, type)) {
                *found |= 1u << type;
            }
        }
    }
    return true;
}

static uint8_t rsn_choose_keys(uint32_t offered, uint32_t capabilities, bool cmac)
{
    const bool can_protect = (capabilities & AIC_RSN_CAP_MFPC) != 0u && cmac;

    if (can_protect && (offered & (1u << AIC_KEYS_SAE)) != 0u) {
        return AIC_KEYS_SAE;
    }
    if ((offered & (1u << AIC_KEYS_PSK)) != 0u && (capabilities & AIC_RSN_CAP_MFPR) == 0u) {
        return AIC_KEYS_PSK;
    }
    if (can_protect && (offered & (1u << AIC_KEYS_PSK_SHA256)) != 0u) {
        return AIC_KEYS_PSK_SHA256;
    }
    return (can_protect && (offered & (1u << AIC_KEYS_PSK)) != 0u) ? AIC_KEYS_PSK : 0u;
}

bool aic_wpa_choose(const uint8_t *ie, uint32_t rsn_len, const uint8_t *rsnx_ie,
                    uint32_t rsnx_len, aic_wpa_choice_t *out)
{
    uint32_t pairwise = 1u << AIC_RSN_GROUP_CCMP;
    uint32_t keys = 1u << AIC_KEYS_PSK;
    uint32_t capabilities = 0u;
    uint32_t pos = 8u;
    bool cmac = true;

    wpa_memset(out, 0u, sizeof(*out));
    if (ie == NULL || rsn_len < 2u || ie[0] != AIC_IE_RSN_ID) {
        return false;
    }
    const uint32_t end = 2u + (uint32_t)ie[1];
    if (end > rsn_len || end < 8u || aic_rd16(ie + 2u) != 1u) {
        return false;
    }
    if (rsn_suite_is(ie + 4u, AIC_RSN_GROUP_CCMP)) {
        out->group = AIC_RSN_GROUP_CCMP;
    } else if (rsn_suite_is(ie + 4u, AIC_RSN_GROUP_TKIP)) {
        out->group = AIC_RSN_GROUP_TKIP;
    } else {
        return false;
    }
    if (pos + 2u <= end && !rsn_read_suites(ie, end, &pos, &pairwise)) {
        return false;
    }
    if (pos + 2u <= end && !rsn_read_suites(ie, end, &pos, &keys)) {
        return false;
    }
    if (pos + 2u <= end) {
        capabilities = aic_rd16(ie + pos);
        pos += 2u;
    }
    if (pos + 2u <= end) {
        const uint32_t known = aic_rd16(ie + pos);
        pos += 2u;
        if (known > (end - pos) / 16u) {
            return false;
        }
        pos += known * 16u;
    }
    if (pos + 4u <= end) {
        cmac = rsn_suite_is(ie + pos, AIC_RSN_GROUP_MGMT_CMAC_128);
    }

    out->keys = rsn_choose_keys(keys, capabilities, cmac);
    if ((pairwise & (1u << AIC_RSN_GROUP_CCMP)) == 0u || out->keys == 0u) {
        return false;
    }
    out->protects_management = out->keys != AIC_KEYS_PSK ||
                               (capabilities & AIC_RSN_CAP_MFPR) != 0u;
    if (rsnx_ie == NULL || rsnx_len < 2u || 2u + (uint32_t)rsnx_ie[1] > rsnx_len) {
        rsnx_len = 0u;
    } else {
        rsnx_len = 2u + (uint32_t)rsnx_ie[1];
        out->hash_to_element = out->keys == AIC_KEYS_SAE && rsnx_len > 2u &&
                               (rsnx_ie[2] & AIC_RSNX_HASH_TO_ELEMENT) != 0u;
    }
    if (end + rsnx_len > sizeof(out->elements)) {
        return false;
    }
    wpa_memcpy(out->elements, ie, end);
    wpa_memcpy(out->elements + end, rsnx_ie, rsnx_len);
    out->elements_len = (uint8_t)(end + rsnx_len);
    return true;
}

bool aic_wpa_start(const char *psk, const uint8_t *master_key,
                   const uint8_t *ssid, uint32_t ssid_len,
                   const uint8_t *bssid, const uint8_t *own_mac)
{
    uint32_t psk_len;

    wpa_memset(&g_wpa, 0u, sizeof(g_wpa));

    if (psk == NULL) {
        return false;
    }
    psk_len = wpa_strlen(psk);
    if (psk_len < 8u || psk_len > 63u) {
        return false;
    }
    if (ssid_len > 32u) {
        ssid_len = 32u;
    }

    wpa_memcpy(g_wpa.bssid, bssid, 6u);
    wpa_memcpy(g_wpa.own_mac, own_mac, 6u);
    if (g_choice.keys == AIC_KEYS_SAE) {
        if (master_key == NULL) {
            return false;
        }
        wpa_memcpy(g_wpa.pmk, master_key, 32u);
    } else {
        aic_pbkdf2_sha1((const uint8_t *)psk, psk_len, ssid, ssid_len,
                        4096u, g_wpa.pmk, 32u);
    }
    g_wpa.pmk_valid = true;

    aic_random_bytes(g_wpa.snonce, WPA_NONCE_LEN);

    g_wpa.armed = true;
    g_wpa.state = AIC_WPA_WAIT_M1;
    g_wpa.start_ticks = aic_now_ticks();
    g_wpa.eapol_start_sent = false;

    return true;
}

void aic_wpa_stop(void)
{
    aic_wipe(&g_wpa, sizeof(g_wpa));
    g_wpa.state = AIC_WPA_IDLE;
}

aic_wpa_state_t aic_wpa_state(void)
{
    return g_wpa.state;
}

bool aic_wpa_keys_installed(void)
{
    return g_wpa.keys_installed;
}

bool aic_wpa_recv(const uint8_t *eth_frame, uint16_t frame_len)
{
    const uint8_t *eapol;
    uint16_t eapol_len;
    const uint8_t *key;
    uint16_t body_len;
    uint8_t eapol_type;

    if (!g_wpa.armed || frame_len < (ETH_HDR_LEN + EAPOL_HDR_LEN)) {
        return false;
    }
    if (eth_frame[12] != 0x88u || eth_frame[13] != 0x8Eu) {
        return false;
    }

    eapol = eth_frame + ETH_HDR_LEN;
    eapol_len = (uint16_t)(frame_len - ETH_HDR_LEN);
    if (eapol[0] != WPA_EAPOL_VERSION) {
        return false;
    }
    eapol_type = eapol[1];
    if (eapol_type == EAPOL_TYPE_EAPOL_START || eapol_type == 0x00u) {

        return true;
    }
    if (eapol_type != EAPOL_TYPE_EAPOL_KEY) {
        return true;
    }

    body_len = wpa_get_be16(eapol + 2u);
    if ((uint32_t)EAPOL_HDR_LEN + body_len > eapol_len) {
        return true;
    }
    key = eapol + EAPOL_HDR_LEN;
    if (body_len < KEY_DATA_OFF || key[0] != EAPOL_KEY_TYPE_RSN) {
        return true;
    }

    {
        uint16_t ki = wpa_get_be16(key + KEY_INFO_OFF);
        if ((ki & WPA_KEY_INFO_TYPE_MASK) != wpa_descriptor_version()) {
            return true;
        }
        if ((ki & WPA_KEY_INFO_KEY_TYPE) == 0u) {
            wpa_handle_group_m1((uint8_t *)key, body_len, (uint8_t *)eapol,
                                eapol_len);
        } else if ((ki & WPA_KEY_INFO_MIC) == 0u) {
            wpa_handle_m1(key, body_len);
        } else {
            wpa_handle_m3((uint8_t *)key, body_len, (uint8_t *)eapol, eapol_len);
        }
    }
    return true;
}

void aic_wpa_tick(void)
{
    if (!g_wpa.armed) {
        return;
    }

    if ((g_wpa.state == AIC_WPA_WAIT_M1 || g_wpa.state == AIC_WPA_WAIT_M3) &&
        aic_ms_since(g_wpa.start_ticks, 0u) >= AIC_WPA_HANDSHAKE_TIMEOUT_MS) {
        g_wpa.state = AIC_WPA_FAILED;
        return;
    }

    switch (g_wpa.state) {
    case AIC_WPA_WAIT_M1:

        if (!g_wpa.eapol_start_sent &&
            aic_ms_since(g_wpa.start_ticks, 100000u) >= AIC_EAPOL_START_MS) {
            (void)wpa_send_eapol_start();
            g_wpa.eapol_start_sent = true;
        }
        break;

    case AIC_WPA_DONE:

        if (g_wpa.install_attempts >= AIC_WPA_INSTALL_MAX_ATTEMPTS) {
            g_wpa.state = AIC_WPA_FAILED;
            break;
        }
        if (g_wpa.install_ptk) {

            if (aic_mm_key_add(0u, g_aic.ap_idx != 0xFFu ? g_aic.ap_idx : 0u,
                               g_wpa.ptk + 32u, 16u, AIC_MAC_CIPHER_CCMP,
                               true)) {
                g_wpa.install_ptk = false;
            } else {
                ++g_wpa.install_attempts;
            }
        }
        if (!g_wpa.install_ptk && g_wpa.install_gtk) {

            if (aic_mm_key_add(g_wpa.gtk_idx, 0xFFu, g_wpa.gtk,
                               (uint8_t)g_wpa.gtk_len,
                               (g_choice.group == AIC_RSN_GROUP_TKIP)
                                   ? AIC_MAC_CIPHER_TKIP
                                   : AIC_MAC_CIPHER_CCMP,
                               false)) {
                g_wpa.install_gtk = false;
                wpa_memset(g_wpa.gtk, 0u, sizeof(g_wpa.gtk));
                g_wpa.gtk_len = 0u;
            } else {
                ++g_wpa.install_attempts;
            }
        }
        if (!g_wpa.install_ptk && g_wpa.install_igtk) {
            if (aic_mm_key_add(g_wpa.igtk_idx, 0xFFu, g_wpa.igtk, WPA_IGTK_LEN,
                               AIC_MAC_CIPHER_BIP_CMAC_128, false)) {
                g_wpa.install_igtk = false;
                aic_wipe(g_wpa.igtk, sizeof(g_wpa.igtk));
            } else {
                ++g_wpa.install_attempts;
            }
        }
        if (!g_wpa.install_ptk && !g_wpa.install_gtk && !g_wpa.install_igtk) {
            g_wpa.keys_installed = true;
        }
        break;

    case AIC_WPA_FAILED:
    case AIC_WPA_IDLE:
    default:
        break;
    }
}
