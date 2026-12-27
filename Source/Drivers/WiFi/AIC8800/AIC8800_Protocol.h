#pragma once

#include <stdbool.h>
#include <stdint.h>

#define AIC_USB_HDR_LEN             4u

#define AIC_USB_TYPE_DATA           0x01u
#define AIC_USB_TYPE_CFG            0x10u
#define AIC_USB_TYPE_CFG_CMD        0x11u
#define AIC_USB_TYPE_CFG_CMD_RSP    0x11u
#define AIC_USB_TYPE_CFG_DATA_CFM   0x12u
#define AIC_USB_TYPE_CFG_PRINT      0x13u

#define AIC_IPC_E2A_MSG_PATTERN     0xADDEDE2Au
#define AIC_IPC_E2A_MSG_HDR_LEN     12u
#define AIC_RX_HWHRD_LEN            60u
#define AIC_TX_HOSTDESC_LEN         28u

#define AIC_RXHDR_DECR_OFS          36u
#define AIC_RXHDR_DECR_SHIFT        2u
#define AIC_RXHDR_DECR_MASK         0x7u
#define AIC_RXHDR_FLAGS_OFS         48u
#define AIC_RXHDR_FLAG_AMSDU        0x01u
#define AIC_RXHDR_FLAG_80211_MPDU   0x02u
#define AIC_RXHDR_FLAG_4ADDR        0x04u
#define AIC_RXHDR_FLAG_UPLOAD       0x40u
#define AIC_RXHDR_VIF_OFS           49u
#define AIC_RXHDR_STA_OFS           50u

#define AIC_RX_DECR_UNENC           0u
#define AIC_RX_DECR_WEP             1u
#define AIC_RX_DECR_TKIP            2u
#define AIC_RX_DECR_CCMP128         3u
#define AIC_RX_DECR_CCMP256         4u
#define AIC_RX_DECR_GCMP128         5u
#define AIC_RX_DECR_GCMP256         6u
#define AIC_RX_DECR_WAPI            7u

#define AIC_TASK_MM                 0u
#define AIC_TASK_DBG                1u
#define AIC_TASK_SCAN               2u
#define AIC_TASK_TDLS               3u
#define AIC_TASK_SCANU              4u
#define AIC_TASK_ME                 5u
#define AIC_TASK_SM                 6u

#define AIC_FIRST_MSG(task)         ((uint16_t)((task) << 10))
#define AIC_DRV_TASK_ID             100u

#define AIC_DBG_MEM_READ_REQ            (AIC_FIRST_MSG(AIC_TASK_DBG) + 0u)
#define AIC_DBG_MEM_READ_CFM            (AIC_FIRST_MSG(AIC_TASK_DBG) + 1u)
#define AIC_DBG_MEM_WRITE_REQ           (AIC_FIRST_MSG(AIC_TASK_DBG) + 2u)
#define AIC_DBG_MEM_WRITE_CFM           (AIC_FIRST_MSG(AIC_TASK_DBG) + 3u)
#define AIC_DBG_MEM_BLOCK_WRITE_REQ     (AIC_FIRST_MSG(AIC_TASK_DBG) + 11u)
#define AIC_DBG_MEM_BLOCK_WRITE_CFM     (AIC_FIRST_MSG(AIC_TASK_DBG) + 12u)
#define AIC_DBG_START_APP_REQ           (AIC_FIRST_MSG(AIC_TASK_DBG) + 13u)
#define AIC_DBG_START_APP_CFM           (AIC_FIRST_MSG(AIC_TASK_DBG) + 14u)

#define AIC_HOST_START_APP_AUTO         1u
#define AIC_HOST_START_APP_CUSTOM       2u
#define AIC_HOST_START_APP_REBOOT       3u

#define AIC_FW_BLOCK_SIZE               1024u

#define AIC_MM_RESET_REQ                (AIC_FIRST_MSG(AIC_TASK_MM) + 0u)
#define AIC_MM_RESET_CFM                (AIC_FIRST_MSG(AIC_TASK_MM) + 1u)
#define AIC_MM_START_REQ                (AIC_FIRST_MSG(AIC_TASK_MM) + 2u)
#define AIC_MM_START_CFM                (AIC_FIRST_MSG(AIC_TASK_MM) + 3u)
#define AIC_MM_VERSION_REQ              (AIC_FIRST_MSG(AIC_TASK_MM) + 4u)
#define AIC_MM_VERSION_CFM              (AIC_FIRST_MSG(AIC_TASK_MM) + 5u)
#define AIC_MM_ADD_IF_REQ               (AIC_FIRST_MSG(AIC_TASK_MM) + 6u)
#define AIC_MM_ADD_IF_CFM               (AIC_FIRST_MSG(AIC_TASK_MM) + 7u)
#define AIC_MM_SET_FILTER_REQ           (AIC_FIRST_MSG(AIC_TASK_MM) + 14u)
#define AIC_MM_SET_FILTER_CFM           (AIC_FIRST_MSG(AIC_TASK_MM) + 15u)
#define AIC_MM_KEY_ADD_REQ              (AIC_FIRST_MSG(AIC_TASK_MM) + 36u)
#define AIC_MM_KEY_ADD_CFM              (AIC_FIRST_MSG(AIC_TASK_MM) + 37u)
#define AIC_MM_SET_PS_MODE_REQ          (AIC_FIRST_MSG(AIC_TASK_MM) + 49u)
#define AIC_MM_SET_PS_MODE_CFM          (AIC_FIRST_MSG(AIC_TASK_MM) + 50u)
#define AIC_MM_SET_COEX_REQ             (AIC_FIRST_MSG(AIC_TASK_MM) + 101u)
#define AIC_MM_SET_COEX_CFM             (AIC_FIRST_MSG(AIC_TASK_MM) + 102u)
#define AIC_MM_SET_RF_CALIB_REQ         (AIC_FIRST_MSG(AIC_TASK_MM) + 105u)
#define AIC_MM_SET_RF_CALIB_CFM         (AIC_FIRST_MSG(AIC_TASK_MM) + 106u)
#define AIC_MM_GET_MAC_ADDR_REQ         (AIC_FIRST_MSG(AIC_TASK_MM) + 115u)
#define AIC_MM_GET_MAC_ADDR_CFM         (AIC_FIRST_MSG(AIC_TASK_MM) + 116u)
#define AIC_MM_SET_TXPWR_IDX_LVL_REQ    (AIC_FIRST_MSG(AIC_TASK_MM) + 119u)
#define AIC_MM_SET_TXPWR_IDX_LVL_CFM    (AIC_FIRST_MSG(AIC_TASK_MM) + 120u)
#define AIC_MM_SET_STACK_START_REQ      (AIC_FIRST_MSG(AIC_TASK_MM) + 123u)
#define AIC_MM_SET_STACK_START_CFM      (AIC_FIRST_MSG(AIC_TASK_MM) + 124u)

#define AIC_ME_CONFIG_REQ               (AIC_FIRST_MSG(AIC_TASK_ME) + 0u)
#define AIC_ME_CONFIG_CFM               (AIC_FIRST_MSG(AIC_TASK_ME) + 1u)
#define AIC_ME_CHAN_CONFIG_REQ          (AIC_FIRST_MSG(AIC_TASK_ME) + 2u)
#define AIC_ME_CHAN_CONFIG_CFM          (AIC_FIRST_MSG(AIC_TASK_ME) + 3u)
#define AIC_ME_SET_CONTROL_PORT_REQ     (AIC_FIRST_MSG(AIC_TASK_ME) + 4u)
#define AIC_ME_SET_CONTROL_PORT_CFM     (AIC_FIRST_MSG(AIC_TASK_ME) + 5u)

#define AIC_SCANU_START_REQ             (AIC_FIRST_MSG(AIC_TASK_SCANU) + 0u)
#define AIC_SCANU_START_CFM             (AIC_FIRST_MSG(AIC_TASK_SCANU) + 1u)
#define AIC_SCANU_JOIN_REQ              (AIC_FIRST_MSG(AIC_TASK_SCANU) + 2u)
#define AIC_SCANU_JOIN_CFM              (AIC_FIRST_MSG(AIC_TASK_SCANU) + 3u)
#define AIC_SCANU_RESULT_IND            (AIC_FIRST_MSG(AIC_TASK_SCANU) + 4u)
#define AIC_SCANU_FAST_REQ              (AIC_FIRST_MSG(AIC_TASK_SCANU) + 5u)
#define AIC_SCANU_FAST_CFM              (AIC_FIRST_MSG(AIC_TASK_SCANU) + 6u)
#define AIC_SCANU_VENDOR_IE_REQ         (AIC_FIRST_MSG(AIC_TASK_SCANU) + 7u)
#define AIC_SCANU_VENDOR_IE_CFM         (AIC_FIRST_MSG(AIC_TASK_SCANU) + 8u)
#define AIC_SCANU_START_CFM_ADDTIONAL   (AIC_FIRST_MSG(AIC_TASK_SCANU) + 9u)
#define AIC_SCANU_CANCEL_REQ            (AIC_FIRST_MSG(AIC_TASK_SCANU) + 10u)
#define AIC_SCANU_CANCEL_CFM            (AIC_FIRST_MSG(AIC_TASK_SCANU) + 11u)

#define AIC_SM_CONNECT_REQ              (AIC_FIRST_MSG(AIC_TASK_SM) + 0u)
#define AIC_SM_CONNECT_CFM              (AIC_FIRST_MSG(AIC_TASK_SM) + 1u)
#define AIC_SM_CONNECT_IND              (AIC_FIRST_MSG(AIC_TASK_SM) + 2u)
#define AIC_SM_DISCONNECT_REQ           (AIC_FIRST_MSG(AIC_TASK_SM) + 3u)
#define AIC_SM_DISCONNECT_CFM           (AIC_FIRST_MSG(AIC_TASK_SM) + 4u)
#define AIC_SM_DISCONNECT_IND           (AIC_FIRST_MSG(AIC_TASK_SM) + 5u)
#define AIC_SM_EXTERNAL_AUTH_IND        (AIC_FIRST_MSG(AIC_TASK_SM) + 6u)
#define AIC_SM_EXTERNAL_AUTH_RSP        (AIC_FIRST_MSG(AIC_TASK_SM) + 7u)
#define AIC_SM_EXTERNAL_AUTH_RSP_CFM    (AIC_FIRST_MSG(AIC_TASK_SM) + 12u)

#define AIC_MAC_ADDR_LEN                6u
#define AIC_MAC_SSID_LEN                32u
#define AIC_MAC_SEC_KEY_LEN             32u
#define AIC_SCAN_SSID_MAX               3u
#define AIC_SCAN_CHANNEL_MAX            42u
#define AIC_DOMAIN_CHAN_24G_MAX         14u
#define AIC_DOMAIN_CHAN_5G_MAX          28u
#define AIC_SM_ASSOC_IE_LEN             800u
#define AIC_PHY_CFG_BUF_SIZE            16u
#define AIC_AC_MAX                      4u

typedef struct {
    uint16_t array[3];
} aic_mac_addr_t;

typedef struct {
    uint8_t length;
    uint8_t array[AIC_MAC_SSID_LEN];
} aic_mac_ssid_t;

typedef struct {
    uint16_t freq;
    uint8_t  band;
    uint8_t  flags;
    int8_t   tx_power;
} aic_mac_chan_def_t;

typedef struct {
    uint8_t  length;
    uint32_t array[AIC_MAC_SEC_KEY_LEN / 4u];
} aic_mac_sec_key_t;

typedef struct {
    uint32_t memaddr;
} aic_dbg_mem_read_req_t;

typedef struct {
    uint32_t memaddr;
    uint32_t memdata;
} aic_dbg_mem_read_cfm_t;

typedef struct {
    uint32_t memaddr;
    uint32_t memdata;
} aic_dbg_mem_write_req_t;

typedef struct {
    uint32_t memaddr;
    uint32_t memdata;
} aic_dbg_mem_write_cfm_t;

typedef struct {
    uint32_t memaddr;
    uint32_t memsize;
    uint32_t memdata[AIC_FW_BLOCK_SIZE / 4u];
} aic_dbg_mem_block_write_req_t;

typedef struct {
    uint32_t memaddr;
    uint32_t memsize;
} aic_dbg_mem_block_write_cfm_t;

typedef struct {
    uint32_t bootaddr;
    uint32_t boottype;
} aic_dbg_start_app_req_t;

typedef struct {
    uint32_t get;
} aic_mm_get_mac_addr_req_t;

typedef struct {
    uint8_t mac_addr[AIC_MAC_ADDR_LEN];
} aic_mm_get_mac_addr_cfm_t;

typedef struct {
    uint8_t is_stack_start;
    uint8_t efuse_valid;
    uint8_t set_vendor_info;
    uint8_t fwtrace_redir;
} aic_mm_set_stack_start_req_t;

typedef struct {
    uint8_t is_5g_support;
    uint8_t vendor_info;
} aic_mm_set_stack_start_cfm_t;

typedef struct {
    uint8_t  bt_on;
    uint8_t  disable_coexnull;
    uint8_t  enable_nullcts;
    uint8_t  enable_periodic_timer;
    uint8_t  coex_timeslot_set;
    uint32_t coex_timeslot[2];
} aic_mm_set_coex_req_t;

typedef struct {
    uint32_t phy_cfg[AIC_PHY_CFG_BUF_SIZE];
    uint32_t uapsd_timeout;
    uint16_t lp_clk_accuracy;
} aic_mm_start_req_t;

typedef struct {
    uint8_t type;
    aic_mac_addr_t addr;
    uint8_t p2p;
} aic_mm_add_if_req_t;

typedef struct {
    uint8_t status;
    uint8_t inst_nbr;
} aic_mm_add_if_cfm_t;

typedef struct {
    uint32_t cal_cfg_24g;
    uint32_t cal_cfg_5g;
    uint32_t param_alpha;
    uint32_t bt_calib_en;
    uint32_t bt_calib_param;
    uint8_t  xtal_cap;
    uint8_t  xtal_cap_fine;
} aic_mm_set_rf_calib_req_t;

typedef struct {
    uint32_t rxgain_24g_addr;
    uint32_t rxgain_5g_addr;
    uint32_t txgain_24g_addr;
    uint32_t txgain_5g_addr;
} aic_mm_set_rf_calib_cfm_t;

typedef struct {
    uint8_t  enable;
    int8_t   pwrlvl_11b_11ag_2g4[12];
    int8_t   pwrlvl_11n_11ac_2g4[10];
    int8_t   pwrlvl_11ax_2g4[12];
    int8_t   pwrlvl_11a_5g[12];
    int8_t   pwrlvl_11n_11ac_5g[10];
    int8_t   pwrlvl_11ax_5g[12];
} aic_txpwr_lvl_conf_v3_t;

#define AIC_TXPWR_LVL_REQ_LEN 95u
typedef struct {
    uint8_t raw[AIC_TXPWR_LVL_REQ_LEN];
} aic_mm_set_txpwr_lvl_req_t;

typedef struct {
    uint8_t key_idx;
    uint8_t sta_idx;
    aic_mac_sec_key_t key;
    uint8_t cipher_suite;
    uint8_t inst_nbr;
    uint8_t spp;
    uint8_t pairwise;
} aic_mm_key_add_req_t;

typedef struct {
    uint8_t status;
    uint8_t hw_key_idx;
} aic_mm_key_add_cfm_t;

typedef struct {
    uint16_t ht_capa_info;
    uint8_t  a_mpdu_param;
    uint8_t  mcs_rate[16];
    uint16_t ht_extended_capa;
    uint32_t tx_beamforming_capa;
    uint8_t  asel_capa;
} aic_mac_htcapability_t;

typedef struct {
    uint32_t vht_capa_info;
    uint16_t rx_mcs_map;
    uint16_t rx_highest;
    uint16_t tx_mcs_map;
    uint16_t tx_highest;
} aic_mac_vhtcapability_t;

typedef struct {
    aic_mac_htcapability_t  ht_cap;
    aic_mac_vhtcapability_t vht_cap;
    uint8_t  he_cap[56];
    uint16_t tx_lft;
    uint8_t  phy_bw_max;
    uint8_t  ht_supp;
    uint8_t  vht_supp;
    uint8_t  he_supp;
    uint8_t  he_ul_on;
    uint8_t  ps_on;
    uint8_t  ant_div_on;
    uint8_t  dpsm;
} aic_me_config_req_t;

#define AIC_CHAN_NO_IR              0x01u
#define AIC_CHAN_DISABLED           0x02u
#define AIC_CHAN_RADAR              0x04u

typedef struct {
    aic_mac_chan_def_t chan2G4[AIC_DOMAIN_CHAN_24G_MAX];
    aic_mac_chan_def_t chan5G[AIC_DOMAIN_CHAN_5G_MAX];
    uint8_t chan2G4_cnt;
    uint8_t chan5G_cnt;
} aic_me_chan_config_req_t;

typedef struct {
    uint8_t sta_idx;
    uint8_t control_port_open;
} aic_me_set_control_port_req_t;

typedef struct {
    aic_mac_chan_def_t chan[AIC_SCAN_CHANNEL_MAX];
    aic_mac_ssid_t     ssid[AIC_SCAN_SSID_MAX];
    aic_mac_addr_t     bssid;
    uint32_t add_ies;
    uint16_t add_ie_len;
    uint8_t  vif_idx;
    uint8_t  chan_cnt;
    uint8_t  ssid_cnt;
    uint8_t  no_cck;
    uint32_t duration;
} aic_scanu_start_req_t;

typedef struct {
    uint8_t vif_idx;
    uint8_t status;
    uint8_t result_cnt;
} aic_scanu_start_cfm_t;

typedef struct {
    uint16_t length;
    uint16_t framectrl;
    uint16_t center_freq;
    uint8_t  band;
    uint8_t  sta_idx;
    uint8_t  inst_nbr;
    int8_t   rssi;
    uint8_t  pad[2];
} aic_scanu_result_ind_t;
#define AIC_SCANU_RESULT_FRAME_OFS  12u

#define AIC_SM_CONTROL_PORT_HOST    (1u << 0)
#define AIC_SM_CONTROL_PORT_NO_ENC  (1u << 1)
#define AIC_SM_DISABLE_HT           (1u << 2)
#define AIC_SM_WPA_WPA2_IN_USE      (1u << 3)
#define AIC_SM_MFP_IN_USE           (1u << 4)
#define AIC_SM_REASSOCIATION        (1u << 5)

#define AIC_SM_STATUS_SUCCESS       0u
#define AIC_SM_STATUS_FAILURE       1u

#define AIC_STA_IDX_INVALID         0xFFu

#define AIC_AUTH_OPEN               0u
#define AIC_AUTH_SAE                3u

#define AIC_TX_FLAG_MANAGEMENT      (1u << 3)

typedef struct {
    aic_mac_ssid_t     ssid;
    aic_mac_addr_t     bssid;
    aic_mac_chan_def_t chan;
    uint32_t flags;
    uint16_t ctrl_port_ethertype;
    uint16_t ie_len;
    uint16_t listen_interval;
    uint8_t  dont_wait_bcmc;
    uint8_t  auth_type;
    uint8_t  uapsd_queues;
    uint8_t  vif_idx;
    uint32_t ie_buf[64];
} aic_sm_connect_req_t;

typedef struct {
    uint8_t status;
} aic_sm_connect_cfm_t;

typedef struct {
    uint16_t status_code;
    aic_mac_addr_t bssid;
    uint8_t roamed;
    uint8_t vif_idx;
    uint8_t ap_idx;
    uint8_t ch_idx;
} aic_sm_connect_ind_t;

typedef struct {
    uint16_t reason_code;
    uint8_t  vif_idx;
} aic_sm_disconnect_req_t;

typedef struct {
    uint8_t  vif_idx;
    uint16_t status;
} aic_sm_external_auth_rsp_t;

typedef struct __attribute__((packed)) {
    uint16_t packet_len;
    uint16_t flags_ext;
    uint32_t status_desc_addr;
    uint8_t  eth_dest[AIC_MAC_ADDR_LEN];
    uint8_t  eth_src[AIC_MAC_ADDR_LEN];
    uint16_t ethertype;
    uint8_t  ac;
    uint8_t  tid;
    uint8_t  vif_idx;
    uint8_t  staid;
    uint16_t flags;
} aic_hostdesc_t;

_Static_assert(sizeof(aic_mac_addr_t) == 6, "mac_addr must be 6 bytes");
_Static_assert(sizeof(aic_mac_ssid_t) == 33, "mac_ssid must be 33 bytes");
_Static_assert(sizeof(aic_mac_chan_def_t) == 6, "mac_chan_def must be 6 bytes");
_Static_assert(sizeof(aic_mac_sec_key_t) == 36, "mac_sec_key must be 36 bytes");
_Static_assert(sizeof(aic_mm_start_req_t) == 72, "mm_start_req must be 72 bytes");
_Static_assert(sizeof(aic_mm_add_if_req_t) == 10, "mm_add_if_req must be 10 bytes");
_Static_assert(sizeof(aic_mm_set_rf_calib_req_t) == 24, "mm_set_rf_calib_req must be 24 bytes");
_Static_assert(sizeof(aic_mm_set_txpwr_lvl_req_t) == AIC_TXPWR_LVL_REQ_LEN, "mm_set_txpwr_lvl_req");
_Static_assert(sizeof(aic_mm_key_add_req_t) == 44, "mm_key_add_req must be 44 bytes");
_Static_assert(sizeof(aic_scanu_start_req_t) == 376, "scanu_start_req must be 376 bytes");
_Static_assert(sizeof(aic_sm_connect_req_t) == 320, "sm_connect_req must be 320 bytes");
_Static_assert(sizeof(aic_sm_external_auth_rsp_t) == 4, "sm_external_auth_rsp must be 4 bytes");
_Static_assert(sizeof(aic_hostdesc_t) == 28, "hostdesc must be 28 bytes");
_Static_assert(sizeof(aic_mm_set_stack_start_req_t) == 4, "mm_set_stack_start_req must be 4 bytes");
_Static_assert(sizeof(aic_mm_set_coex_req_t) == 16, "mm_set_coex_req must be 16 bytes");
_Static_assert(sizeof(aic_mac_htcapability_t) == 32, "mac_htcapability must be 32 bytes");
_Static_assert(sizeof(aic_mac_vhtcapability_t) == 12, "mac_vhtcapability must be 12 bytes");
_Static_assert(sizeof(aic_me_config_req_t) == 112, "me_config_req must be 112 bytes");
_Static_assert(sizeof(aic_me_chan_config_req_t) == 254, "me_chan_config_req must be 254 bytes");
_Static_assert(sizeof(aic_me_set_control_port_req_t) == 2, "me_set_control_port_req must be 2 bytes");
_Static_assert(sizeof(aic_scanu_result_ind_t) == AIC_SCANU_RESULT_FRAME_OFS, "scanu_result_ind header");
