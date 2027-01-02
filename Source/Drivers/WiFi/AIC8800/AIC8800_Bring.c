#include "AIC8800.h"
#include "AIC8800_Sae.h"

#define AIC_TXPWR_LVL_V3_ENABLE     1u

#define AIC_RF_CAL_CFG_24G          0x00000F8Fu
#define AIC_RF_CAL_CFG_5G           0x00000F0Fu
#define AIC_RF_CAL_PARAM_ALPHA      0x0C34C008u
#define AIC_RF_CAL_BT_ENABLE        0u
#define AIC_RF_CAL_BT_PARAM         0x00264203u
#define AIC_RF_CAL_XTAL_CAP         0u
#define AIC_RF_CAL_XTAL_CAP_FINE    0u

#define AIC_STACK_SET_VENDOR_INFO   0x20u

#define AIC_MM_START_UAPSD_TIMEOUT  300u
#define AIC_MM_START_LP_CLK_ACC     20u

#define AIC_HT_CAP_LDPC             0x0001u
#define AIC_HT_CAP_SUP_WIDTH_20_40  0x0002u
#define AIC_HT_CAP_SGI_20           0x0020u
#define AIC_HT_CAP_SGI_40           0x0040u
#define AIC_HT_CAP_RX_STBC_1        0x0100u
#define AIC_HT_AMPDU_FACTOR_64K     3u
#define AIC_HT_AMPDU_DENSITY_16US   7u
#define AIC_HT_RX_HIGHEST_1SS_40SGI 150u
#define AIC_HT_MCS_TX_DEFINED       0x01u
#define AIC_ME_TX_LIFETIME_MS       1000u
#define AIC_PHY_CHNL_BW_40          1u

#define AIC_CHAN_TX_POWER_DBM       20

#define AIC_MM_STA_TYPE             0u
#define AIC_REASON_DEAUTH_LEAVING   3u
#define AIC_UAPSD_QUEUES_VO         1u

#define AIC_PORT_MAX_ATTEMPTS       5u

static const uint16_t g_freq_24[AIC_DOMAIN_CHAN_24G_MAX] = {
    2412u, 2417u, 2422u, 2427u, 2432u, 2437u, 2442u,
    2447u, 2452u, 2457u, 2462u, 2467u, 2472u, 2484u,
};
static const uint16_t g_freq_5[AIC_DOMAIN_CHAN_5G_MAX] = {
    5180u, 5200u, 5220u, 5240u, 5260u, 5280u, 5300u, 5320u,
    5500u, 5520u, 5540u, 5560u, 5580u, 5600u, 5620u, 5640u,
    5660u, 5680u, 5700u, 5720u, 5745u, 5765u, 5785u, 5805u,
    5825u, 5845u, 5865u, 5885u,
};

#define AIC_CONNECT_CFM_TIMEOUT_MS  1000u

#define AIC_IE_SSID                 0u
#define AIC_IE_VENDOR               221u
#define AIC_IE_RSN                  48u
#define AIC_IE_RSNX                 244u

#define AIC_MGMT_HDR_LEN            24u
#define AIC_BEACON_FIXED_LEN        12u
#define AIC_BSSID_OFS               16u
#define AIC_CAPINFO_OFS             34u
#define AIC_CAPINFO_PRIVACY         0x0010u
#define AIC_IE_OFS                  (AIC_MGMT_HDR_LEN + AIC_BEACON_FIXED_LEN)

static const uint8_t *ie_find(const uint8_t *ies, uint32_t len, uint8_t id,
                              uint32_t *out_len)
{
    uint32_t pos = 0u;

    while (pos + 2u <= len) {
        uint8_t ie_id = ies[pos];
        uint8_t ie_len = ies[pos + 1u];

        if (pos + 2u + (uint32_t)ie_len > len) {
            break;
        }
        if (ie_id == id) {
            if (out_len != NULL) {
                *out_len = ie_len;
            }
            return ies + pos;
        }
        pos += 2u + (uint32_t)ie_len;
    }
    return NULL;
}

static bool ie_has_wpa1(const uint8_t *ies, uint32_t len)
{
    uint32_t pos = 0u;

    while (pos + 2u <= len) {
        uint8_t ie_id = ies[pos];
        uint8_t ie_len = ies[pos + 1u];

        if (pos + 2u + (uint32_t)ie_len > len) {
            break;
        }
        if (ie_id == AIC_IE_VENDOR && ie_len >= 4u &&
            ies[pos + 2u] == 0x00u && ies[pos + 3u] == 0x50u &&
            ies[pos + 4u] == 0xF2u && ies[pos + 5u] == 0x01u) {
            return true;
        }
        pos += 2u + (uint32_t)ie_len;
    }
    return false;
}

static void chan_fill(aic_mac_chan_def_t *chan, uint16_t freq)
{
    chan->freq = freq;
    chan->band = (freq >= 5000u) ? 1u : 0u;
    chan->flags = 0u;
    chan->tx_power = (int8_t)AIC_CHAN_TX_POWER_DBM;
}

static bool bring_stack_start(void)
{
    aic_mm_set_stack_start_req_t req;
    aic_mm_set_stack_start_cfm_t cfm;

    aic_memset(&req, 0u, sizeof(req));
    req.is_stack_start = 1u;
    req.efuse_valid = 0u;
    req.set_vendor_info = AIC_STACK_SET_VENDOR_INFO;
    req.fwtrace_redir = 0u;
    aic_memset(&cfm, 0u, sizeof(cfm));
    if (!aic_cmd(AIC_MM_SET_STACK_START_REQ, AIC_MM_SET_STACK_START_CFM,
                 (uint16_t)AIC_TASK_MM, &req, (uint16_t)sizeof(req),
                 &cfm, (uint16_t)sizeof(cfm), AIC_CMD_TIMEOUT_MS)) {
        return false;
    }
    g_aic.band_5g = (cfm.is_5g_support != 0u);
    return true;
}

static bool bring_rf_init(void)
{
    aic_mm_set_txpwr_lvl_req_t txpwr;
    aic_mm_set_rf_calib_req_t calib;
    uint8_t cfm[16];

    static const aic_txpwr_lvl_conf_v3_t txpwr_defaults = {
        .enable = AIC_TXPWR_LVL_V3_ENABLE,
        .pwrlvl_11b_11ag_2g4 = { 20, 20, 20, 20, 20, 20, 20, 20,
                                 18, 18, 16, 16 },
        .pwrlvl_11n_11ac_2g4 = { 20, 20, 20, 20, 18, 18, 16, 16, 16, 16 },
        .pwrlvl_11ax_2g4 = { 20, 20, 20, 20, 18, 18, 16, 16, 16, 16, 15, 15 },
        .pwrlvl_11a_5g = { -128, -128, -128, -128, 20, 20, 20, 20,
                           18, 18, 16, 16 },
        .pwrlvl_11n_11ac_5g = { 20, 20, 20, 20, 18, 18, 16, 16, 16, 15 },
        .pwrlvl_11ax_5g = { 20, 20, 20, 20, 18, 18, 16, 16, 16, 15, 14, 14 },
    };

    aic_memset(&txpwr, 0u, sizeof(txpwr));
    aic_memcpy(txpwr.raw, &txpwr_defaults, sizeof(txpwr_defaults));
    aic_memset(cfm, 0u, sizeof(cfm));
    if (!aic_cmd(AIC_MM_SET_TXPWR_IDX_LVL_REQ, AIC_MM_SET_TXPWR_IDX_LVL_CFM,
                 (uint16_t)AIC_TASK_MM, &txpwr, (uint16_t)sizeof(txpwr),
                 cfm, (uint16_t)sizeof(cfm), AIC_CMD_TIMEOUT_MS)) {
        return false;
    }

    aic_memset(&calib, 0u, sizeof(calib));
    calib.cal_cfg_24g = AIC_RF_CAL_CFG_24G;
    calib.cal_cfg_5g = AIC_RF_CAL_CFG_5G;
    calib.param_alpha = AIC_RF_CAL_PARAM_ALPHA;
    calib.bt_calib_en = AIC_RF_CAL_BT_ENABLE;
    calib.bt_calib_param = AIC_RF_CAL_BT_PARAM;
    calib.xtal_cap = AIC_RF_CAL_XTAL_CAP;
    calib.xtal_cap_fine = AIC_RF_CAL_XTAL_CAP_FINE;
    aic_memset(cfm, 0u, sizeof(cfm));
    return aic_cmd(AIC_MM_SET_RF_CALIB_REQ, AIC_MM_SET_RF_CALIB_CFM,
                   (uint16_t)AIC_TASK_MM, &calib, (uint16_t)sizeof(calib),
                   cfm, (uint16_t)sizeof(cfm), AIC_CMD_TIMEOUT_MS);
}

static bool bring_read_mac(void)
{
    aic_mm_get_mac_addr_req_t req;
    aic_mm_get_mac_addr_cfm_t cfm;

    req.get = 1u;
    aic_memset(&cfm, 0u, sizeof(cfm));
    if (!aic_cmd(AIC_MM_GET_MAC_ADDR_REQ, AIC_MM_GET_MAC_ADDR_CFM,
                 (uint16_t)AIC_TASK_MM, &req, (uint16_t)sizeof(req),
                 &cfm, (uint16_t)sizeof(cfm), AIC_CMD_TIMEOUT_MS)) {
        return false;
    }
    return true;
}

static bool bring_mm_reset(void)
{
    uint8_t cfm[8];

    aic_memset(cfm, 0u, sizeof(cfm));
    return aic_cmd(AIC_MM_RESET_REQ, AIC_MM_RESET_CFM, (uint16_t)AIC_TASK_MM,
                   NULL, 0u, cfm, (uint16_t)sizeof(cfm),
                   AIC_CMD_TIMEOUT_MS);
}

static bool bring_mm_version(void)
{
    uint8_t cfm[32];

    aic_memset(cfm, 0u, sizeof(cfm));
    if (!aic_cmd(AIC_MM_VERSION_REQ, AIC_MM_VERSION_CFM,
                 (uint16_t)AIC_TASK_MM, NULL, 0u, cfm, (uint16_t)sizeof(cfm),
                 AIC_CMD_TIMEOUT_MS)) {
        return false;
    }

    return true;
}

static bool bring_me_config(void)
{
    aic_me_config_req_t req;
    uint8_t cfm[4];
    uint16_t ht_cap = (uint16_t)(AIC_HT_CAP_LDPC | AIC_HT_CAP_SUP_WIDTH_20_40 |
                                 AIC_HT_CAP_SGI_20 | AIC_HT_CAP_SGI_40 |
                                 AIC_HT_CAP_RX_STBC_1);

    aic_memset(&req, 0u, sizeof(req));
    req.ht_cap.ht_capa_info = ht_cap;
    req.ht_cap.a_mpdu_param = (uint8_t)(AIC_HT_AMPDU_FACTOR_64K |
                                        (AIC_HT_AMPDU_DENSITY_16US << 2));

    req.ht_cap.mcs_rate[0] = 0xFFu;
    req.ht_cap.mcs_rate[4] = 0x01u;
    aic_wr16(&req.ht_cap.mcs_rate[10], AIC_HT_RX_HIGHEST_1SS_40SGI);
    req.ht_cap.mcs_rate[12] = AIC_HT_MCS_TX_DEFINED;
    req.ht_supp = 1u;
    req.vht_supp = 0u;
    req.he_supp = 0u;
    req.he_ul_on = 0u;

    req.ps_on = 0u;
    req.dpsm = 0u;
    req.ant_div_on = 0u;
    req.tx_lft = AIC_ME_TX_LIFETIME_MS;
    req.phy_bw_max = AIC_PHY_CHNL_BW_40;

    aic_memset(cfm, 0u, sizeof(cfm));
    return aic_cmd(AIC_ME_CONFIG_REQ, AIC_ME_CONFIG_CFM, (uint16_t)AIC_TASK_ME,
                   &req, (uint16_t)sizeof(req), cfm, (uint16_t)sizeof(cfm),
                   AIC_CMD_TIMEOUT_MS);
}

static bool bring_me_chan_config(void)
{
    aic_me_chan_config_req_t req;
    uint8_t cfm[4];

    aic_memset(&req, 0u, sizeof(req));
    for (uint32_t i = 0u; i < AIC_DOMAIN_CHAN_24G_MAX; ++i) {
        chan_fill(&req.chan2G4[i], g_freq_24[i]);
    }
    req.chan2G4_cnt = (uint8_t)AIC_DOMAIN_CHAN_24G_MAX;
    if (g_aic.band_5g) {
        for (uint32_t i = 0u; i < AIC_DOMAIN_CHAN_5G_MAX; ++i) {
            chan_fill(&req.chan5G[i], g_freq_5[i]);
        }
        req.chan5G_cnt = (uint8_t)AIC_DOMAIN_CHAN_5G_MAX;
    }

    aic_memset(cfm, 0u, sizeof(cfm));
    return aic_cmd(AIC_ME_CHAN_CONFIG_REQ, AIC_ME_CHAN_CONFIG_CFM,
                   (uint16_t)AIC_TASK_ME, &req, (uint16_t)sizeof(req),
                   cfm, (uint16_t)sizeof(cfm), AIC_CMD_TIMEOUT_MS);
}

static bool bring_mm_start(void)
{
    aic_mm_start_req_t req;
    uint8_t cfm[8];

    aic_memset(&req, 0u, sizeof(req));
    req.uapsd_timeout = AIC_MM_START_UAPSD_TIMEOUT;
    req.lp_clk_accuracy = AIC_MM_START_LP_CLK_ACC;
    aic_memset(cfm, 0u, sizeof(cfm));
    return aic_cmd(AIC_MM_START_REQ, AIC_MM_START_CFM, (uint16_t)AIC_TASK_MM,
                   &req, (uint16_t)sizeof(req), cfm, (uint16_t)sizeof(cfm),
                   AIC_CMD_TIMEOUT_MS);
}

static void bring_mm_coex(void)
{
    aic_mm_set_coex_req_t req;
    uint8_t cfm[4];

    aic_memset(&req, 0u, sizeof(req));
    req.bt_on = 1u;
    req.disable_coexnull = 0u;
    req.enable_nullcts = 1u;
    req.enable_periodic_timer = 0u;
    req.coex_timeslot_set = 0u;
    aic_memset(cfm, 0u, sizeof(cfm));
    (void)aic_cmd(AIC_MM_SET_COEX_REQ, AIC_MM_SET_COEX_CFM,
                  (uint16_t)AIC_TASK_MM, &req, (uint16_t)sizeof(req),
                  cfm, (uint16_t)sizeof(cfm), AIC_CMD_TIMEOUT_MS);
}

static bool bring_mm_add_if(void)
{
    aic_mm_add_if_req_t req;
    aic_mm_add_if_cfm_t cfm;

    aic_memset(&req, 0u, sizeof(req));
    req.type = AIC_MM_STA_TYPE;
    aic_memcpy(&req.addr, g_aic.mac, 6u);
    req.p2p = 0u;

    aic_memset(&cfm, 0u, sizeof(cfm));
    if (!aic_cmd(AIC_MM_ADD_IF_REQ, AIC_MM_ADD_IF_CFM, (uint16_t)AIC_TASK_MM,
                 &req, (uint16_t)sizeof(req), &cfm, (uint16_t)sizeof(cfm),
                 AIC_CMD_TIMEOUT_MS)) {
        return false;
    }
    if (cfm.status != 0u) {
        return false;
    }
    g_aic.vif_idx = cfm.inst_nbr;
    return true;
}

static void bring_fail(const char *what)
{
    g_aic.bring_last_error = what;

    ++g_aic.bring_attempts;
    driver_log(g_aic_api, "aic8800", "start step failed: %s, attempt %u of %u", what,
               (uint32_t)g_aic.bring_attempts, (uint32_t)AIC_MAX_ATTEMPTS);
    if (g_aic.bring_attempts >= AIC_MAX_ATTEMPTS) {
        g_aic.bring_phase = AIC_BRING_FAILED;
    } else {
        g_aic.bring_phase = AIC_BRING_IDLE;
    }
}

void aic_bring_reset(void)
{
    g_aic.bring_phase = AIC_BRING_IDLE;
    g_aic.bring_attempts = 0u;
    g_aic.bring_last_attempt = 0u;
    g_aic.reboot_ticks = 0u;
    g_aic.ready = false;
    g_aic.band_5g = false;
    g_aic.vif_idx = 0u;
    g_aic.ap_idx = AIC_STA_IDX_INVALID;
}

void aic_bring_step(void)
{
    if (!g_aic.attached || g_aic_api == NULL) {
        return;
    }
    if (g_aic.ready || g_aic.bring_phase == AIC_BRING_FAILED) {
        return;
    }

    if (g_aic.bring_phase == AIC_BRING_IDLE) {
        if (g_aic.bring_attempts != 0u &&
            aic_ms_since(g_aic.bring_last_attempt, AIC_RETRY_INTERVAL_MS) <
                AIC_RETRY_INTERVAL_MS) {
            return;
        }
        g_aic.bring_last_attempt = aic_now_ticks();

        if (g_aic.bring_attempts == 0u && !aic_fw_loaded_this_boot()) {

            if (aic_fw_send_reboot()) {
                g_aic.reboot_ticks = aic_now_ticks();
                g_aic.bring_phase = AIC_BRING_REBOOT_WAIT;
                return;
            }
        }
        g_aic.bring_phase = AIC_BRING_STACK_START;
    }

    switch (g_aic.bring_phase) {
    case AIC_BRING_REBOOT_WAIT:

        if (aic_ms_since(g_aic.reboot_ticks, AIC_REBOOT_WAIT_MS) >=
            AIC_REBOOT_WAIT_MS) {
            g_aic.bring_phase = AIC_BRING_STACK_START;
        }
        break;

    case AIC_BRING_STACK_START:
        if (!bring_stack_start()) {
            bring_fail("stack start");
            return;
        }
        g_aic.bring_phase = AIC_BRING_RF;
        break;

    case AIC_BRING_RF:
        if (!bring_rf_init()) {
            bring_fail("rf calibration");
            return;
        }
        g_aic.bring_phase = AIC_BRING_MAC_ADDR;
        break;

    case AIC_BRING_MAC_ADDR:
        if (!bring_read_mac()) {
            bring_fail("mac address read");
            return;
        }
        g_aic.bring_phase = AIC_BRING_RESET;
        break;

    case AIC_BRING_RESET:
        if (!bring_mm_reset()) {
            bring_fail("mm reset");
            return;
        }
        g_aic.bring_phase = AIC_BRING_VERSION;
        break;

    case AIC_BRING_VERSION:
        if (!bring_mm_version()) {
            bring_fail("version read");
            return;
        }
        g_aic.bring_phase = AIC_BRING_ME_CONFIG;
        break;

    case AIC_BRING_ME_CONFIG:
        if (!bring_me_config()) {
            bring_fail("me config");
            return;
        }
        g_aic.bring_phase = AIC_BRING_CHAN_CONFIG;
        break;

    case AIC_BRING_CHAN_CONFIG:
        if (!bring_me_chan_config()) {
            bring_fail("channel config");
            return;
        }
        g_aic.bring_phase = AIC_BRING_START;
        break;

    case AIC_BRING_START:
        if (!bring_mm_start()) {
            bring_fail("mm start");
            return;
        }
        g_aic.bring_phase = AIC_BRING_COEX;
        break;

    case AIC_BRING_COEX:
        bring_mm_coex();
        g_aic.bring_phase = AIC_BRING_ADD_IF;
        break;

    case AIC_BRING_ADD_IF:
        if (!bring_mm_add_if()) {
            bring_fail("add interface");
            return;
        }
        g_aic.bring_phase = AIC_BRING_DONE;
        g_aic.ready = true;
        driver_log(g_aic_api, "aic8800", "ready to look for networks");
        g_aic.conn = AIC_CONN_NONE;
        break;

    default:
        break;
    }
}

bool aic_scan_start(void)
{
    aic_scanu_start_req_t req;
    uint32_t n = 0u;

    if (!g_aic.ready) {
        return false;
    }
    if (g_aic.conn == AIC_CONN_CONNECTING || g_aic.conn == AIC_CONN_4WAY) {
        return false;
    }

    aic_memset(&req, 0u, sizeof(req));
    for (uint32_t i = 0u; i < AIC_DOMAIN_CHAN_24G_MAX; ++i) {
        chan_fill(&req.chan[n++], g_freq_24[i]);
    }
    if (g_aic.band_5g) {
        for (uint32_t i = 0u; i < AIC_DOMAIN_CHAN_5G_MAX; ++i) {
            chan_fill(&req.chan[n++], g_freq_5[i]);
        }
    }
    req.chan_cnt = (uint8_t)n;

    req.ssid_cnt = 1u;
    req.ssid[0].length = 0u;

    aic_memset(&req.bssid, 0xFFu, sizeof(req.bssid));
    req.vif_idx = g_aic.vif_idx;
    req.no_cck = 0u;
    req.add_ies = 0u;
    req.add_ie_len = 0u;

    aic_memset(g_aic.scan_results, 0u, sizeof(g_aic.scan_results));
    aic_memset(g_aic.scan_freq, 0u, sizeof(g_aic.scan_freq));
    aic_memset(g_aic.scan_choice, 0u, sizeof(g_aic.scan_choice));
    aic_memset(g_aic.scan_rsn_ok, 0u, sizeof(g_aic.scan_rsn_ok));
    g_aic.scan_result_count = 0u;
    g_aic.scanning = true;
    g_aic.scan_deadline = aic_now_ticks();

    (void)aic_cmd(AIC_SCANU_START_REQ, AIC_SCANU_START_CFM_ADDTIONAL,
                  (uint16_t)AIC_TASK_SCANU, &req, (uint16_t)sizeof(req),
                  NULL, 0u, AIC_CMD_TIMEOUT_MS);
    return true;
}

void aic_handle_scan_done(void)
{
    if (g_aic.scanning) {
        g_aic.scanning = false;
    }
}

uint32_t aic_scan_results_copy(driver_wifi_scan_result_t *out, uint32_t max_count)
{
    uint32_t count = g_aic.scan_result_count;

    if (out == NULL || max_count == 0u) {
        return count;
    }

    uint8_t order[AIC_MAX_SCAN_RESULTS];
    for (uint32_t i = 0u; i < count; ++i) {
        uint32_t j = i;
        while (j > 0u && g_aic.scan_results[order[j - 1u]].rssi_dbm <
                             g_aic.scan_results[i].rssi_dbm) {
            order[j] = order[j - 1u];
            --j;
        }
        order[j] = (uint8_t)i;
    }
    if (count > max_count) {
        count = max_count;
    }
    for (uint32_t i = 0u; i < count; ++i) {
        aic_memcpy(&out[i], &g_aic.scan_results[order[i]],
                   (uint32_t)sizeof(driver_wifi_scan_result_t));
    }
    return count;
}

void aic_handle_scan_result(const uint8_t *payload, uint16_t len)
{
    const uint8_t *frame;
    const uint8_t *bssid;
    const uint8_t *ies;
    const uint8_t *ssid_ie;
    const uint8_t *rsn_ie;
    const uint8_t *rsnx_ie;
    uint32_t ies_len;
    uint32_t ssid_len = 0u;
    uint32_t rsn_len = 0u;
    uint32_t rsnx_len = 0u;
    uint32_t frame_len;
    uint16_t center_freq;
    uint16_t capinfo;
    uint32_t security = (uint32_t)DRIVER_WIFI_SECURITY_OPEN;
    aic_wpa_choice_t choice = {0};
    bool rsn_ok = false;
    int8_t rssi;

    if (payload == NULL ||
        len < AIC_SCANU_RESULT_FRAME_OFS + AIC_IE_OFS) {
        return;
    }

    frame_len = aic_rd16(payload);
    center_freq = aic_rd16(payload + 4u);
    rssi = (int8_t)payload[9u];

    frame = payload + AIC_SCANU_RESULT_FRAME_OFS;
    if (frame_len > (uint32_t)len - AIC_SCANU_RESULT_FRAME_OFS) {
        frame_len = (uint32_t)len - AIC_SCANU_RESULT_FRAME_OFS;
    }
    if (frame_len < AIC_IE_OFS) {
        return;
    }

    if (frame[0] != 0x80u && frame[0] != 0x50u) {
        return;
    }

    bssid = frame + AIC_BSSID_OFS;
    capinfo = aic_rd16(frame + AIC_CAPINFO_OFS);
    ies = frame + AIC_IE_OFS;
    ies_len = frame_len - AIC_IE_OFS;

    ssid_ie = ie_find(ies, ies_len, AIC_IE_SSID, &ssid_len);
    if (ssid_ie == NULL || ssid_len == 0u || ssid_ie[2] == 0u) {
        return;
    }
    if (ssid_len > DRIVER_WIFI_SSID_MAX) {
        ssid_len = DRIVER_WIFI_SSID_MAX;
    }
    rsn_ie = ie_find(ies, ies_len, AIC_IE_RSN, &rsn_len);
    if (rsn_ie != NULL) {
        security = (uint32_t)DRIVER_WIFI_SECURITY_WPA_PSK;
        rsnx_ie = ie_find(ies, ies_len, AIC_IE_RSNX, &rsnx_len);
        rsn_ok = aic_wpa_choose(rsn_ie, rsn_len + 2u, rsnx_ie, rsnx_len + 2u, &choice);
    } else if (ie_has_wpa1(ies, ies_len) ||
               (capinfo & AIC_CAPINFO_PRIVACY) != 0u) {

        security = (uint32_t)DRIVER_WIFI_SECURITY_WPA_PSK;
    }

    for (uint32_t i = 0u; i < g_aic.scan_result_count; ++i) {
        if (aic_memequal(g_aic.scan_results[i].bssid, bssid, 6u)) {
            if (rssi > g_aic.scan_results[i].rssi_dbm) {
                g_aic.scan_results[i].rssi_dbm = rssi;
            }
            return;
        }
    }
    uint32_t slot;
    if (g_aic.scan_result_count < AIC_MAX_SCAN_RESULTS) {
        slot = g_aic.scan_result_count++;
    } else {

        slot = 0u;
        for (uint32_t i = 1u; i < AIC_MAX_SCAN_RESULTS; ++i) {
            if (g_aic.scan_results[i].rssi_dbm <
                g_aic.scan_results[slot].rssi_dbm) {
                slot = i;
            }
        }
        if (rssi <= g_aic.scan_results[slot].rssi_dbm) {
            return;
        }
    }

    driver_wifi_scan_result_t *out = &g_aic.scan_results[slot];
    aic_memset(out, 0u, sizeof(*out));
    aic_memcpy(out->ssid, ssid_ie + 2u, ssid_len);
    aic_memcpy(out->bssid, bssid, 6u);
    out->rssi_dbm = rssi;
    out->security = security;
    g_aic.scan_freq[slot] = center_freq;
    g_aic.scan_choice[slot] = choice;
    g_aic.scan_rsn_ok[slot] = rsn_ok ? 1u : 0u;
}

static int32_t scan_find_ssid(const char *ssid, uint32_t ssid_len,
                              bool want_secure)
{
    int32_t best = -1;

    for (uint32_t i = 0u; i < g_aic.scan_result_count; ++i) {
        const char *cand = g_aic.scan_results[i].ssid;
        bool secure = g_aic.scan_results[i].security !=
                      (uint32_t)DRIVER_WIFI_SECURITY_OPEN;
        if (aic_strnlen(cand, DRIVER_WIFI_SSID_MAX + 1u) != ssid_len ||
            !aic_memequal(cand, ssid, ssid_len) || secure != want_secure) {
            continue;
        }
        if (best < 0 || g_aic.scan_results[i].rssi_dbm >
                            g_aic.scan_results[best].rssi_dbm) {
            best = (int32_t)i;
        }
    }
    return best;
}

bool aic_connect(const char *ssid, const char *psk)
{
    aic_sm_connect_req_t req;
    uint8_t cfm[4];
    uint32_t ssid_len;
    uint32_t psk_len = 0u;
    int32_t index;

    if (!g_aic.ready || ssid == NULL) {
        return false;
    }
    if (psk != NULL && psk[0] == '\0') {
        psk = NULL;
    }
    ssid_len = aic_strnlen(ssid, DRIVER_WIFI_SSID_MAX + 1u);
    if (ssid_len == 0u || ssid_len > DRIVER_WIFI_SSID_MAX) {
        return false;
    }
    if (psk != NULL) {
        psk_len = aic_strnlen(psk, (uint32_t)sizeof(g_aic.psk));
        if (psk_len < 8u || psk_len > 63u) {
            return false;
        }
    }

    index = scan_find_ssid(ssid, ssid_len, psk != NULL);
    if (index < 0) {
        return false;
    }
    if (psk != NULL && g_aic.scan_rsn_ok[index] == 0u) {
        return false;
    }

    if (g_aic.conn != AIC_CONN_NONE && g_aic.conn != AIC_CONN_FAILED) {
        aic_disconnect();
    }
    aic_wpa_stop();
    aic_sae_stop();
    g_aic.scanning = false;

    aic_memset(&req, 0u, sizeof(req));
    req.ssid.length = (uint8_t)ssid_len;
    aic_memcpy(req.ssid.array, ssid, ssid_len);
    aic_memcpy(&req.bssid, g_aic.scan_results[index].bssid, 6u);
    chan_fill(&req.chan, g_aic.scan_freq[index]);
    req.listen_interval = 0u;
    req.dont_wait_bcmc = 0u;
    req.auth_type = AIC_AUTH_OPEN;
    req.uapsd_queues = AIC_UAPSD_QUEUES_VO;
    req.vif_idx = g_aic.vif_idx;
    req.flags = 0u;

    if (psk != NULL) {
        uint32_t ie_len = 0u;
        const uint8_t *ie;

        aic_wpa_set_choice(&g_aic.scan_choice[index]);
        ie = aic_wpa_elements(&ie_len);
        aic_memcpy(req.ie_buf, ie, ie_len);
        req.ie_len = (uint16_t)ie_len;

        req.flags = AIC_SM_CONTROL_PORT_HOST | AIC_SM_WPA_WPA2_IN_USE;
        if (g_aic.scan_choice[index].protects_management) {
            req.flags |= AIC_SM_MFP_IN_USE;
        }
        req.ctrl_port_ethertype = 0x8E88u;
    }

    aic_memcpy(g_aic.ssid, ssid, ssid_len);
    g_aic.ssid[ssid_len] = '\0';
    if (psk != NULL) {
        aic_memcpy(g_aic.psk, psk, psk_len);
        g_aic.psk[psk_len] = '\0';
    } else {
        g_aic.psk[0] = '\0';
    }
    aic_memcpy(g_aic.bssid, g_aic.scan_results[index].bssid, 6u);
    g_aic.center_freq = g_aic.scan_freq[index];
    g_aic.ap_idx = AIC_STA_IDX_INVALID;
    g_aic.wpa_enabled = (psk != NULL);
    g_aic.sae_enabled = (psk != NULL) && g_aic.scan_choice[index].keys == AIC_KEYS_SAE;
    g_aic.connect_open = (psk == NULL);
    g_aic.port_opened = false;
    g_aic.port_attempts = 0u;
    g_aic.sae_answered = false;
    g_aic.conn = AIC_CONN_CONNECTING;
    g_aic.connect_deadline = aic_now_ticks();

    if (g_aic.sae_enabled) {
        const aic_sae_network_t network = {
            .password = g_aic.psk, .ssid = (const uint8_t *)g_aic.ssid, .ssid_len = ssid_len,
            .bssid = g_aic.bssid, .own_mac = g_aic.mac,
            .hash_to_element = g_aic.scan_choice[index].hash_to_element,
        };
        req.auth_type = AIC_AUTH_SAE;
        if (!aic_sae_prepare(&network)) {
            g_aic.conn = AIC_CONN_FAILED;
            return false;
        }
    }

    aic_memset(cfm, 0u, sizeof(cfm));
    if (!aic_cmd(AIC_SM_CONNECT_REQ, AIC_SM_CONNECT_CFM,
                 (uint16_t)AIC_TASK_SM, &req, (uint16_t)sizeof(req),
                 cfm, (uint16_t)sizeof(cfm), AIC_CONNECT_CFM_TIMEOUT_MS) ||
        cfm[0] != AIC_SM_STATUS_SUCCESS) {
        g_aic.conn = AIC_CONN_FAILED;
        return false;
    }

    return true;
}

void aic_mm_disconnect(void)
{
    aic_sm_disconnect_req_t req;
    uint8_t cfm[4];

    if (!g_aic.ready) {
        return;
    }
    aic_memset(&req, 0u, sizeof(req));
    aic_memset(cfm, 0u, sizeof(cfm));
    req.reason_code = AIC_REASON_DEAUTH_LEAVING;
    req.vif_idx = g_aic.vif_idx;
    (void)aic_cmd(AIC_SM_DISCONNECT_REQ, AIC_SM_DISCONNECT_CFM,
                  (uint16_t)AIC_TASK_SM, &req, (uint16_t)sizeof(req),
                  cfm, (uint16_t)sizeof(cfm), AIC_CMD_TIMEOUT_MS);
}

void aic_disconnect(void)
{
    if (!g_aic.ready) {
        return;
    }

    aic_conn_state_t was = g_aic.conn;
    g_aic.conn = AIC_CONN_NONE;
    if (was != AIC_CONN_NONE && was != AIC_CONN_FAILED) {
        aic_mm_disconnect();
    }
    aic_wpa_stop();
    aic_sae_stop();
    g_aic.ssid[0] = '\0';
    aic_memset(g_aic.psk, 0u, sizeof(g_aic.psk));
    g_aic.ap_idx = AIC_STA_IDX_INVALID;
    g_aic.wpa_enabled = false;
    g_aic.sae_enabled = false;
    g_aic.connect_open = false;
    g_aic.port_opened = false;
}

bool aic_mm_key_add(uint8_t key_idx, uint8_t sta_idx, const uint8_t *key,
                    uint8_t key_len, uint8_t cipher_suite, bool pairwise)
{
    aic_mm_key_add_req_t req;
    aic_mm_key_add_cfm_t cfm;

    if (!g_aic.ready || key == NULL || key_len == 0u ||
        key_len > AIC_MAC_SEC_KEY_LEN) {
        return false;
    }

    aic_memset(&req, 0u, sizeof(req));

    req.key_idx = (sta_idx == AIC_STA_IDX_INVALID) ? key_idx : 0u;
    req.sta_idx = sta_idx;
    req.key.length = key_len;
    aic_memcpy(&req.key.array[0], key, key_len);
    req.cipher_suite = cipher_suite;
    req.inst_nbr = g_aic.vif_idx;
    req.spp = 0u;
    req.pairwise = pairwise ? 1u : 0u;

    aic_memset(&cfm, 0u, sizeof(cfm));
    if (!aic_cmd(AIC_MM_KEY_ADD_REQ, AIC_MM_KEY_ADD_CFM, (uint16_t)AIC_TASK_MM,
                 &req, (uint16_t)sizeof(req), &cfm, (uint16_t)sizeof(cfm),
                 AIC_CMD_TIMEOUT_MS)) {
        aic_memset(&req, 0u, sizeof(req));
        return false;
    }
    aic_memset(&req, 0u, sizeof(req));
    if (cfm.status != 0u) {
        return false;
    }
    return true;
}

static bool aic_open_control_port(void)
{
    aic_me_set_control_port_req_t req;
    uint8_t cfm[4];

    aic_memset(&req, 0u, sizeof(req));
    req.sta_idx = g_aic.ap_idx;
    req.control_port_open = 1u;
    aic_memset(cfm, 0u, sizeof(cfm));
    return aic_cmd(AIC_ME_SET_CONTROL_PORT_REQ, AIC_ME_SET_CONTROL_PORT_CFM,
                   (uint16_t)AIC_TASK_ME, &req, (uint16_t)sizeof(req),
                   cfm, (uint16_t)sizeof(cfm), AIC_CMD_TIMEOUT_MS);
}

void aic_handle_external_auth(void)
{
    if (g_aic.conn == AIC_CONN_CONNECTING && g_aic.sae_enabled) {
        aic_sae_begin();
    }
}

static void aic_sae_step(void)
{
    aic_sm_external_auth_rsp_t rsp;
    uint8_t cfm[4];

    aic_sae_tick();
    const aic_sae_state_t state = aic_sae_state();
    if (g_aic.sae_answered || (state != AIC_SAE_ACCEPTED && state != AIC_SAE_FAILED)) {
        return;
    }
    g_aic.sae_answered = true;
    aic_memset(&rsp, 0u, sizeof(rsp));
    rsp.vif_idx = g_aic.vif_idx;
    rsp.status = (state == AIC_SAE_ACCEPTED) ? (uint16_t)AIC_SM_STATUS_SUCCESS
                                              : (uint16_t)AIC_SM_STATUS_FAILURE;
    const bool told = aic_cmd(AIC_SM_EXTERNAL_AUTH_RSP, AIC_SM_EXTERNAL_AUTH_RSP_CFM,
                              (uint16_t)AIC_TASK_SM, &rsp, (uint16_t)sizeof(rsp),
                              cfm, (uint16_t)sizeof(cfm), AIC_CMD_TIMEOUT_MS);
    if (!told || state == AIC_SAE_FAILED) {
        aic_sae_stop();
        g_aic.conn = AIC_CONN_FAILED;
        aic_mm_disconnect();
    }
}

void aic_handle_connect_ind(const uint8_t *payload, uint16_t len)
{
    uint16_t status;

    if (payload == NULL || len < 12u) {
        return;
    }
    if (g_aic.conn != AIC_CONN_CONNECTING) {
        return;
    }

    status = aic_rd16(payload);
    if (status != AIC_SM_STATUS_SUCCESS) {
        g_aic.conn = AIC_CONN_FAILED;
        return;
    }

    if (g_aic.sae_enabled && (aic_sae_state() != AIC_SAE_ACCEPTED ||
                              !aic_memequal(g_aic.bssid, payload + 2u, 6u))) {
        g_aic.conn = AIC_CONN_FAILED;
        return;
    }
    aic_memcpy(g_aic.bssid, payload + 2u, 6u);
    g_aic.ap_idx = payload[10u];

    if (g_aic.wpa_enabled) {

        const bool started =
            aic_wpa_start(g_aic.psk, g_aic.sae_enabled ? aic_sae_master_key() : NULL,
                          (const uint8_t *)g_aic.ssid,
                          aic_strnlen(g_aic.ssid, DRIVER_WIFI_SSID_MAX + 1u),
                          g_aic.bssid, g_aic.mac);
        aic_sae_stop();
        if (!started) {
            g_aic.conn = AIC_CONN_FAILED;
            return;
        }
        g_aic.conn = AIC_CONN_4WAY;
    } else {
        g_aic.conn = AIC_CONN_ASSOCIATED;
    }
}

void aic_handle_disconnect_ind(const uint8_t *payload, uint16_t len)
{
    if (payload == NULL || len < 3u) {
        return;
    }
    if (g_aic.conn == AIC_CONN_NONE) {
        return;
    }

    aic_wpa_stop();
    aic_sae_stop();
    g_aic.port_opened = false;
    g_aic.conn = AIC_CONN_FAILED;
}

void aic_conn_tick(void)
{
    if (!g_aic.ready) {
        return;
    }

    if (g_aic.scanning &&
        aic_ms_since(g_aic.scan_deadline, AIC_SCAN_WINDOW_MS) >=
            AIC_SCAN_WINDOW_MS * 3u) {
        g_aic.scanning = false;
    }

    switch (g_aic.conn) {
    case AIC_CONN_CONNECTING:
        if (aic_ms_since(g_aic.connect_deadline, AIC_CONNECT_TIMEOUT_MS) >=
            AIC_CONNECT_TIMEOUT_MS) {
            aic_sae_stop();
            g_aic.conn = AIC_CONN_FAILED;
            aic_mm_disconnect();
        } else if (g_aic.sae_enabled) {
            aic_sae_step();
        }
        break;

    case AIC_CONN_4WAY:
        if (aic_wpa_state() == AIC_WPA_FAILED) {
            g_aic.conn = AIC_CONN_FAILED;
            aic_mm_disconnect();
        } else if (aic_wpa_keys_installed()) {

            if (aic_open_control_port()) {
                g_aic.port_opened = true;
                g_aic.conn = AIC_CONN_ASSOCIATED;
            } else if (++g_aic.port_attempts >= AIC_PORT_MAX_ATTEMPTS) {
                g_aic.conn = AIC_CONN_FAILED;
                aic_mm_disconnect();
            }
        }
        break;

    case AIC_CONN_ASSOCIATED:
        if (g_aic.wpa_enabled && aic_wpa_state() == AIC_WPA_FAILED) {

            g_aic.conn = AIC_CONN_FAILED;
            aic_mm_disconnect();
        }
        break;

    default:
        break;
    }
}
