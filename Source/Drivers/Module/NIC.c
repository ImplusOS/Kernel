#include "NIC.h"

#include "Drivers/Module/DriverManager.h"
#include "Drivers/Module/DeviceRegistry.h"
#include "Debug/Log/KernelLog.h"

static volatile uint32_t g_poll_pending = 0;

typedef struct {
    const driver_nic_t *driver;
    uint32_t card;
} nic_card_t;

static nic_card_t g_cards[NIC_CARDS_MAX];
static uint32_t g_card_count = 0;

static const nic_card_t *nic_card(uint32_t card)
{
    return card < g_card_count ? &g_cards[card] : NULL;
}

static const driver_nic_t *nic_wifi_driver(void)
{
    for (uint32_t i = 0; i < g_card_count; ++i) {
        if (nic_is_wireless(i)) {
            return g_cards[i].driver;
        }
    }

    for (uint32_t i = 0;; ++i) {
        const device_t *dev = device_registry_find_by_index(DEVICE_TYPE_NIC, i);
        if (dev == NULL) {
            return NULL;
        }
        const driver_nic_t *driver = (const driver_nic_t *)dev->ops;
        if (driver != NULL && driver->wifi_get_status != NULL) {
            return driver;
        }
    }
}

static void nic_take_cards(const driver_nic_t *driver)
{
    const uint32_t count = driver->card_count != NULL ? driver->card_count() : 1u;
    for (uint32_t i = 0; i < count && g_card_count < NIC_CARDS_MAX; ++i) {
        g_cards[g_card_count++] = (nic_card_t){ .driver = driver, .card = i };
    }
}

static void nic_report_card(uint32_t card)
{
    uint8_t mac[6] = { 0 };
    nic_get_mac(card, mac);
    klog("net", "card %u: %s, address %02x:%02x:%02x:%02x:%02x:%02x, largest packet %u, %s", card,
         nic_is_wireless(card) ? "wireless" : "wired", mac[0], mac[1], mac[2], mac[3], mac[4],
         mac[5], nic_mtu(card), nic_is_ready(card) ? "ready" : "not connected");
}

bool nic_init(void)
{
    if (g_card_count != 0u) {
        return true;
    }

    for (uint32_t pass = 0u; pass < 2u; ++pass) {
        for (uint32_t i = 0;; ++i) {
            const device_t *dev = device_registry_find_by_index(DEVICE_TYPE_NIC, i);
            if (dev == NULL) {
                break;
            }
            const driver_nic_t *driver = (const driver_nic_t *)dev->ops;
            if (driver == NULL || driver->init == NULL) {
                continue;
            }
            const bool wireless = driver->wifi_get_status != NULL;
            if ((pass == 0u) == wireless && driver->init()) {
                nic_take_cards(driver);
            }
        }
    }

    for (uint32_t i = 0; i < g_card_count; ++i) {
        nic_report_card(i);
    }
    return g_card_count != 0u;
}

uint32_t nic_count(void)
{
    return g_card_count;
}

bool nic_is_wireless(uint32_t card)
{
    const nic_card_t *c = nic_card(card);
    return c != NULL && c->driver->wifi_get_status != NULL;
}

bool nic_is_ready(uint32_t card)
{
    const nic_card_t *c = nic_card(card);
    return c != NULL && c->driver->is_ready != NULL && c->driver->is_ready(c->card);
}

uint16_t nic_mtu(uint32_t card)
{
    const nic_card_t *c = nic_card(card);
    return c != NULL && c->driver->mtu != NULL ? c->driver->mtu(c->card) : 0u;
}

void nic_get_mac(uint32_t card, uint8_t mac_out[6])
{
    const nic_card_t *c = nic_card(card);
    if (c != NULL && c->driver->get_mac != NULL) {
        c->driver->get_mac(c->card, mac_out);
    }
}

bool nic_send_frame(uint32_t card, const uint8_t *frame, uint16_t frame_len)
{
    const nic_card_t *c = nic_card(card);
    return c != NULL && c->driver->send_frame != NULL &&
           c->driver->send_frame(c->card, frame, frame_len);
}

void nic_poll(void)
{
    for (uint32_t i = 0; i < g_card_count; ++i) {
        if (g_cards[i].card == 0u && g_cards[i].driver->poll != NULL) {
            g_cards[i].driver->poll();
        }
    }

    const driver_nic_t *wifi = nic_wifi_driver();
    for (uint32_t i = 0; i < g_card_count; ++i) {
        if (g_cards[i].driver == wifi) {
            return;
        }
    }
    if (wifi != NULL && wifi->poll != NULL) {
        wifi->poll();
    }
}

void nic_set_rx_callback(driver_nic_rx_callback_t cb)
{
    for (uint32_t i = 0; i < g_card_count; ++i) {
        if (g_cards[i].card == 0u && g_cards[i].driver->set_rx_callback != NULL) {
            g_cards[i].driver->set_rx_callback(cb, i);
        }
    }
}

void nic_schedule_poll(void)
{
    __atomic_store_n(&g_poll_pending, 1u, __ATOMIC_RELEASE);
}

bool nic_check_poll(void)
{
    if (__atomic_exchange_n(&g_poll_pending, 0u, __ATOMIC_ACQ_REL) != 0u) {
        return true;
    }
    return false;
}

bool nic_wifi_scan_start(void)
{
    const driver_nic_t *driver = nic_wifi_driver();
    if (driver == NULL || driver->wifi_scan_start == NULL) {
        return false;
    }
    return driver->wifi_scan_start();
}

uint32_t nic_wifi_get_scan_results(driver_wifi_scan_result_t *out, uint32_t max_count)
{
    const driver_nic_t *driver = nic_wifi_driver();
    if (driver == NULL || driver->wifi_get_scan_results == NULL) {
        return 0u;
    }
    return driver->wifi_get_scan_results(out, max_count);
}

bool nic_wifi_connect(const char *ssid, const char *psk)
{
    const driver_nic_t *driver = nic_wifi_driver();
    if (driver == NULL || driver->wifi_connect == NULL) {
        return false;
    }
    return driver->wifi_connect(ssid, psk);
}

void nic_wifi_disconnect(void)
{
    const driver_nic_t *driver = nic_wifi_driver();
    if (driver == NULL || driver->wifi_disconnect == NULL) {
        return;
    }
    driver->wifi_disconnect();
}

void nic_wifi_get_status(driver_wifi_status_t *out_status)
{
    if (out_status == NULL) {
        return;
    }
    const driver_nic_t *driver = nic_wifi_driver();
    if (driver == NULL || driver->wifi_get_status == NULL) {
        out_status->state = DRIVER_WIFI_STATE_NO_ADAPTER;
        out_status->ssid[0] = '\0';
        out_status->mac[0] = out_status->mac[1] = out_status->mac[2] = 0u;
        out_status->mac[3] = out_status->mac[4] = out_status->mac[5] = 0u;
        out_status->detail[0] = '\0';
        return;
    }
    driver->wifi_get_status(out_status);
}
