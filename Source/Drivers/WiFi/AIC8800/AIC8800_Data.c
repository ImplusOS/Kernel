#include "AIC8800.h"
#include "AIC8800_Sae.h"

#define AIC_ETH_P_EAPOL     0x888Eu

#define AIC_HOSTDESC_AC_BE  1u
#define AIC_HOSTDESC_AC_VO  3u
#define AIC_HOSTDESC_NO_TID 0xFFu

#define AIC_TX_ZLP_UNIT     512u

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint8_t g_tx[4u + AIC_TX_HOSTDESC_LEN + AIC_MAX_MTU + 4u];

static aic_hostdesc_t *tx_begin(void)
{
    aic_memset(g_tx, 0u, 4u + AIC_TX_HOSTDESC_LEN);
    return (aic_hostdesc_t *)(void *)(g_tx + 4u);
}

static bool tx_send(const uint8_t *payload, uint32_t payload_len)
{
    uint32_t total = 4u + AIC_TX_HOSTDESC_LEN + payload_len;

    aic_memcpy(g_tx + 4u + AIC_TX_HOSTDESC_LEN, payload, payload_len);
    g_tx[0] = (uint8_t)(total & 0xFFu);
    g_tx[1] = (uint8_t)((total >> 8) & 0x0Fu);
    g_tx[2] = AIC_USB_TYPE_DATA;
    g_tx[3] = 0u;

    if ((total % AIC_TX_ZLP_UNIT) == 0u) {
        g_tx[total] = 0x00u;
        ++total;
    }
    return aic_usb_bulk(g_aic.ep_out_data, g_aic.ep_out_data_mps,
                        AIC_USB_PID_OUT, g_tx, total);
}

bool aic_tx_eth(const uint8_t *frame, uint16_t frame_len)
{
    aic_hostdesc_t *desc;
    uint32_t payload_len;

    if (!g_aic.attached || g_aic.ready == false || frame == NULL) {
        return false;
    }
    if (frame_len < 14u) {
        return false;
    }
    payload_len = (uint32_t)frame_len - 14u;
    if (payload_len > AIC_MAX_MTU) {
        return false;
    }

    desc = tx_begin();
    desc->packet_len = (uint16_t)payload_len;
    desc->flags_ext = 0u;
    desc->status_desc_addr = 0u;
    aic_memcpy(desc->eth_dest, frame, 6u);
    aic_memcpy(desc->eth_src, frame + 6u, 6u);

    aic_memcpy(&desc->ethertype, frame + 12u, 2u);
    desc->ac = AIC_HOSTDESC_AC_BE;
    desc->tid = 0u;
    desc->vif_idx = g_aic.vif_idx;
    desc->staid = g_aic.ap_idx;
    desc->flags = 0u;
    return tx_send(frame + 14u, payload_len);
}

bool aic_tx_mgmt(const uint8_t *frame, uint16_t frame_len)
{
    if (!g_aic.attached || !g_aic.ready || frame_len > AIC_MAX_MTU) {
        return false;
    }
    aic_hostdesc_t *desc = tx_begin();
    desc->packet_len = frame_len;
    desc->ac = AIC_HOSTDESC_AC_VO;
    desc->tid = AIC_HOSTDESC_NO_TID;
    desc->vif_idx = g_aic.vif_idx;
    desc->staid = AIC_STA_IDX_INVALID;
    desc->flags = AIC_TX_FLAG_MANAGEMENT;
    return tx_send(frame, frame_len);
}

static void rx_deliver_eth(const uint8_t *dst, const uint8_t *src,
                           const uint8_t ethertype[2],
                           const uint8_t *payload, uint32_t payload_len)
{
    static uint8_t eth[AIC_MAX_MTU + 14u];
    uint16_t type = be16(ethertype);

    if (payload_len > AIC_MAX_MTU) {
        return;
    }
    aic_memcpy(eth, dst, 6u);
    aic_memcpy(eth + 6u, src, 6u);
    eth[12] = ethertype[0];
    eth[13] = ethertype[1];
    if (payload_len != 0u) {
        aic_memcpy(eth + 14u, payload, payload_len);
    }

    if (type == AIC_ETH_P_EAPOL) {
        (void)aic_wpa_recv(eth, (uint16_t)(14u + payload_len));
        return;
    }
    if (g_aic.conn != AIC_CONN_ASSOCIATED) {
        return;
    }
    if (g_aic.rx_callback != NULL) {
        g_aic.rx_callback(g_aic.first_card, eth, (uint16_t)(14u + payload_len));
    }
}

static void rx_deliver_llc(const uint8_t *dst, const uint8_t *src,
                           const uint8_t *llc, uint32_t msdu_len)
{
    if (msdu_len < 8u) {
        return;
    }

    if (llc[0] != 0xAAu || llc[1] != 0xAAu || llc[2] != 0x03u) {
        return;
    }
    rx_deliver_eth(dst, src, llc + 6u, llc + 8u, msdu_len - 8u);
}

static uint32_t rx_sec_hdr_len(uint8_t decr_status)
{
    switch (decr_status) {
    case AIC_RX_DECR_CCMP128:
    case AIC_RX_DECR_CCMP256:
    case AIC_RX_DECR_GCMP128:
    case AIC_RX_DECR_GCMP256:
    case AIC_RX_DECR_TKIP:
        return 8u;
    case AIC_RX_DECR_WEP:
        return 4u;
    case AIC_RX_DECR_WAPI:
        return 18u;
    default:
        return 0u;
    }
}

void aic_rx_data_packet(const uint8_t *usb_packet, uint32_t usb_len)
{
    const uint8_t *mpdu;
    uint32_t mpdu_len;
    uint16_t fc;
    uint8_t flags;
    uint8_t decr;
    uint8_t to_ds;
    uint8_t from_ds;
    uint8_t subtype;
    uint32_t hdr_len;
    const uint8_t *addr1;
    const uint8_t *addr2;
    const uint8_t *addr3;
    const uint8_t *addr4 = NULL;
    const uint8_t *dst;
    const uint8_t *src;
    const uint8_t *body;
    uint32_t body_len;
    bool amsdu = false;

    if (usb_packet == NULL || usb_len <= AIC_RX_HWHRD_LEN || !g_aic.ready) {
        return;
    }
    flags = usb_packet[AIC_RXHDR_FLAGS_OFS];
    if ((flags & AIC_RXHDR_FLAG_UPLOAD) == 0u) {
        return;
    }
    if ((flags & AIC_RXHDR_FLAG_80211_MPDU) != 0u) {
        aic_sae_recv(usb_packet + AIC_RX_HWHRD_LEN, usb_len - AIC_RX_HWHRD_LEN);
        return;
    }
    decr = (uint8_t)((usb_packet[AIC_RXHDR_DECR_OFS] >> AIC_RXHDR_DECR_SHIFT) &
                     AIC_RXHDR_DECR_MASK);

    mpdu = usb_packet + AIC_RX_HWHRD_LEN;
    mpdu_len = usb_len - AIC_RX_HWHRD_LEN;
    if (mpdu_len < 24u) {
        return;
    }

    fc = (uint16_t)((uint16_t)mpdu[0] | ((uint16_t)mpdu[1] << 8));
    if (((fc >> 2) & 0x3u) != 0x2u) {
        return;
    }
    subtype = (uint8_t)((fc >> 4) & 0xFu);
    if ((subtype & 0x4u) != 0u) {
        return;
    }
    to_ds = (uint8_t)((fc >> 8) & 0x1u);
    from_ds = (uint8_t)((fc >> 9) & 0x1u);
    if (((fc >> 10) & 0x1u) != 0u || (mpdu[22] & 0x0Fu) != 0u) {

        return;
    }

    addr1 = mpdu + 4u;
    addr2 = mpdu + 10u;
    addr3 = mpdu + 16u;
    hdr_len = 24u;
    if (to_ds != 0u && from_ds != 0u) {
        addr4 = mpdu + 24u;
        hdr_len += 6u;
    }
    if ((subtype & 0x8u) != 0u) {
        if (mpdu_len < hdr_len + 2u) {
            return;
        }
        if ((mpdu[hdr_len] & 0x80u) != 0u) {
            amsdu = true;
        }
        hdr_len += 2u;
        if ((fc & 0x8000u) != 0u) {
            hdr_len += 4u;
        }
    }
    hdr_len += rx_sec_hdr_len(decr);
    if (mpdu_len < hdr_len + 8u) {
        return;
    }

    if (to_ds == 0u && from_ds != 0u) {
        dst = addr1;
        src = addr3;
    } else if (to_ds != 0u && from_ds == 0u) {
        dst = addr3;
        src = addr2;
    } else if (addr4 != NULL) {
        dst = addr3;
        src = addr4;
    } else {
        dst = addr1;
        src = addr2;
    }

    body = mpdu + hdr_len;
    body_len = mpdu_len - hdr_len;

    if (amsdu) {

        if (body[0] == 0xAAu && body[1] == 0xAAu && body[6] > 0x06u) {
            amsdu = false;
        }
    }
    if (!amsdu) {
        rx_deliver_llc(dst, src, body, body_len);
        return;
    }

    while (body_len >= 14u) {
        const uint8_t *sub_da = body;
        const uint8_t *sub_sa = body + 6u;
        uint32_t sub_len = be16(body + 12u);
        uint32_t padded = (14u + sub_len + 3u) & ~3u;

        if (sub_len < 8u || sub_len > (body_len - 14u)) {
            break;
        }
        rx_deliver_llc(sub_da, sub_sa, body + 14u, sub_len);
        if (padded >= body_len) {
            break;
        }
        body += padded;
        body_len -= padded;
    }
}
