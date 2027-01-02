#include "UHCI.h"
#include "Drivers/Module/DriverBinary.h"
#include "../Bounce.h"
#include "../USB.h"
#include <stddef.h>

#define UHCI_LINK_END      1u
#define UHCI_LINK_DEPTH    4u
#define UHCI_BULK_FIRST_TD 8u
#define UHCI_CONTROL_FIRST_TD 32u
#define UHCI_TDS           512u
#define UHCI_PACKETS_MAX   (UHCI_TDS - UHCI_CONTROL_FIRST_TD - 2u)
#define UHCI_TD_FAILED     (UHCI_TD_CTRL_STALLED | UHCI_TD_CTRL_BABBLE | UHCI_TD_CTRL_CRCTIMEO)
#define UHCI_ADDRESS_MAX   0xFFFFFFFFull
#define UHCI_PCI_LEGACY    0xC0u
#define UHCI_LEGACY_OFF    0x8F00u
#define UHCI_PORT_ENABLED  (1u << 2)
#define UHCI_PORT_CHANGES  ((1u << 1) | (1u << 3))
#define UHCI_PORT_SLOW     (1u << 8)
#define UHCI_PART_PACKETS  16u

extern const driver_binary_t *g_api;

static uint16_t g_io_base = 0;
static bool     g_ready   = false;
static uint32_t *g_frame_list = NULL;
static uint64_t  g_frame_phys = 0;
static uhci_qh_t *g_qh_ctrl = NULL;
static uhci_qh_t *g_qh_bulk = NULL;
static uhci_qh_t *g_qh_interrupt = NULL;
static uint64_t   g_qh_phys = 0;
static uhci_td_t *g_td_pool = NULL;

#define UHCI_REG_USBCMD    0x00
#define UHCI_REG_USBSTS    0x02
#define UHCI_REG_USBINTR   0x04
#define UHCI_REG_FRNUM     0x06
#define UHCI_REG_FRBASEADD 0x08
#define UHCI_REG_SOFMOD    0x0C
#define UHCI_REG_PORTSC1   0x10

static inline void io_outb(uint16_t port, uint8_t v) { g_api->outb(port, v); }
static uint16_t io_inw(uint16_t port) {
    return g_api->hal.io_in16(port);
}
static void io_outw(uint16_t port, uint16_t v) {
    g_api->hal.io_out16(port, v);
}

static void uhci_delay_ms(uint32_t ms) { if (g_api) g_api->timer_msleep(ms); }

bool uhci_is_ready(void) { return g_ready; }

static uint32_t phys32(void *p) { return (uint32_t)g_api->virt_to_phys(p); }

bool uhci_port_valid(uint32_t port) {
    if (!g_ready) return false;
    if (port >= uhci_get_num_ports()) return false;
    return true;
}

static void uhci_global_reset(void) {
    uint16_t cmd = io_inw(g_io_base + UHCI_REG_USBCMD);
    cmd |= (1u << 1);
    io_outw(g_io_base + UHCI_REG_USBCMD, cmd);
    for (int i = 0; i < 1000; i++) {
        if ((io_inw(g_io_base + UHCI_REG_USBCMD) & (1u << 1)) == 0) break;
        uhci_delay_ms(1);
    }
}

static void uhci_stop(void) {
    uint16_t cmd = io_inw(g_io_base + UHCI_REG_USBCMD);
    cmd &= (uint16_t)~(1u << 0);
    io_outw(g_io_base + UHCI_REG_USBCMD, cmd);
}

static bool uhci_td_active(uhci_td_t *td) { return (td->ctrl_status & UHCI_TD_CTRL_ACTIVE) != 0; }

static bool uhci_wait_td(uhci_td_t *td, uint32_t timeout_ms) {
    while (uhci_td_active(td) && timeout_ms--) {
        uhci_delay_ms(1);
    }
    return !uhci_td_active(td);
}

static void start_failed(const char *reason)
{
    driver_log(g_api, "uhci", "not started: %s", reason);
}

void uhci_init(void) {
    g_ready = false;
    uint8_t uhci_bus = 0, uhci_dev = 0, uhci_fn = 0;
    if (!driver_pci_find_class(g_api, 0x0Cu, 0x03u, 0x00u,
                               &uhci_bus, &uhci_dev, &uhci_fn)) {
        return;
    }

    uint32_t cmd = g_api->pci_read_config(uhci_bus, uhci_dev, uhci_fn, 0x04);
    cmd |= (1u << 0) | (1u << 2);
    g_api->pci_write_config(uhci_bus, uhci_dev, uhci_fn, 0x04, cmd);

    uint32_t bar4 = g_api->pci_read_config(uhci_bus, uhci_dev, uhci_fn, 0x20);
    if ((bar4 & 0x1) == 0) {
        start_failed("the controller has no ports");
        return;
    }
    g_io_base = (uint16_t)(bar4 & ~0x1Fu);
    if (g_io_base == 0) {
        start_failed("the port address is not usable");
        return;
    }

    uhci_stop();
    uhci_global_reset();

    const uint32_t legacy = g_api->pci_read_config(uhci_bus, uhci_dev, uhci_fn, UHCI_PCI_LEGACY);
    g_api->pci_write_config(uhci_bus, uhci_dev, uhci_fn, UHCI_PCI_LEGACY,
                            (legacy & 0xFFFF0000u) | UHCI_LEGACY_OFF);

    g_frame_list = (uint32_t *)g_api->mem.dma_alloc_ex(4096, 4096, UHCI_ADDRESS_MAX,
                                                       &g_frame_phys);
    if (!g_frame_list) {
        start_failed("no memory for the frame list");
        return;
    }
    for (int i = 0; i < UHCI_NUM_FRAMES; i++) g_frame_list[i] = 0x00000001;

    uint64_t td_phys = 0;
    g_qh_ctrl = (uhci_qh_t *)g_api->mem.dma_alloc_ex(4096, 4096, UHCI_ADDRESS_MAX, &g_qh_phys);
    g_td_pool = (uhci_td_t *)g_api->mem.dma_alloc_ex(UHCI_TDS * sizeof(uhci_td_t), 4096,
                                                     UHCI_ADDRESS_MAX, &td_phys);
    if (!g_qh_ctrl || !g_td_pool) {
        start_failed("no memory for the queues");
        return;
    }
    g_qh_bulk = g_qh_ctrl + 1;
    g_qh_interrupt = g_qh_bulk + 1;

    uint64_t qh_ctrl_phys = g_qh_phys;
    uint64_t qh_bulk_phys = qh_ctrl_phys + sizeof(uhci_qh_t);

    g_qh_ctrl->head_link = (uint32_t)qh_bulk_phys | 0x00000002;
    g_qh_ctrl->elem_link = 0x00000001;

    g_qh_bulk->head_link = UHCI_LINK_END;
    g_qh_bulk->elem_link = UHCI_LINK_END;

    g_qh_interrupt->head_link = (uint32_t)qh_ctrl_phys | 0x00000002;
    g_qh_interrupt->elem_link = UHCI_LINK_END;

    for (int i = 0; i < UHCI_NUM_FRAMES; i++) {
        g_frame_list[i] = phys32(g_qh_interrupt) | 0x00000002;
    }

    io_outw(g_io_base + UHCI_REG_FRNUM, 0);
    g_api->outl(g_io_base + UHCI_REG_FRBASEADD, (uint32_t)g_frame_phys);
    io_outb(g_io_base + UHCI_REG_SOFMOD, 0x40);
    io_outw(g_io_base + UHCI_REG_USBINTR, 0);

    uint16_t usbcmd = (1u << 7) | (1u << 6) | (1u << 0);
    io_outw(g_io_base + UHCI_REG_USBCMD, usbcmd);

    g_ready = true;
    driver_log(g_api, "uhci", "controller at PCI %02x:%02x.%u, ports from 0x%x", uhci_bus, uhci_dev,
               uhci_fn, g_io_base);
}

uint32_t uhci_get_num_ports(void) {
    return g_ready ? 2u : 0u;
}

bool uhci_reset_port(uint32_t port) {
    if (!g_ready || !uhci_port_valid(port)) return false;
    uint16_t portsc = (uint16_t)(g_io_base + UHCI_REG_PORTSC1 + (port * 2));
    uint16_t v = 0;

    for (int i = 0; i < 50; i++) {
        v = io_inw(portsc);
        if (v & 1u) break;
        uhci_delay_ms(1);
    }

    if ((v & 1u) == 0) return false;

    io_outw(portsc, v | (1u << 9));
    uhci_delay_ms(50);
    v = io_inw(portsc);
    v &= (uint16_t)~(1u << 9);
    io_outw(portsc, v);

    for (int i = 0; i < 100; i++) {
        if ((io_inw(portsc) & (1u << 9)) == 0) break;
        uhci_delay_ms(1);
    }

    for (int i = 0; i < 100; i++) {
        io_outw(portsc, (uint16_t)(io_inw(portsc) | (1u << 1) | (1u << 2) | (1u << 3)));
        uhci_delay_ms(1);
        v = io_inw(portsc);
        if (v & (1u << 2)) return true;
        uhci_delay_ms(1);
    }
    return false;
}

bool uhci_port_connected(uint32_t port) {
    if (!g_ready || !uhci_port_valid(port)) return false;
    uint16_t portsc = (uint16_t)(g_io_base + UHCI_REG_PORTSC1 + (port * 2));
    return (io_inw(portsc) & 1u) != 0;
}

bool uhci_port_slow(uint32_t port) {
    return uhci_port_valid(port) &&
           (io_inw((uint16_t)(g_io_base + UHCI_REG_PORTSC1 + (port * 2))) & UHCI_PORT_SLOW) != 0;
}

void uhci_disable_port(uint32_t port) {
    if (!uhci_port_valid(port)) return;
    const uint16_t portsc = (uint16_t)(g_io_base + UHCI_REG_PORTSC1 + (port * 2));
    io_outw(portsc, (uint16_t)(io_inw(portsc) & ~(UHCI_PORT_ENABLED | UHCI_PORT_CHANGES)));
}

static uhci_td_t *alloc_td(uint32_t index) { return g_td_pool + index; }

static void td_fill(uhci_td_t *td, uint32_t link, uint32_t ctrl, uint32_t token, uint32_t buf_phys) {
    td->link = link;
    td->ctrl_status = ctrl;
    td->token = token;
    td->buffer[0] = buf_phys;
    for (int i = 1; i < 5; i++) td->buffer[i] = 0;
}

static uint32_t td_control(uint8_t addr) {
    return UHCI_TD_CTRL_ACTIVE | UHCI_TD_CTRL_SPD | (3u << 27) |
           (usb_device_is_slow(addr) ? UHCI_TD_CTRL_LS : 0u);
}

static uint32_t td_token(uint32_t pid, uint8_t addr, uint8_t endpoint, uint32_t toggle,
                         uint32_t bytes) {
    return pid | ((uint32_t)addr << 8) | ((uint32_t)endpoint << 15) | (toggle << 19) |
           (((bytes - 1u) & 0x7FFu) << 21);
}

static bool uhci_control_xfer(uint8_t addr, uint8_t endpoint, uint16_t mps,
                              struct usb_device_request *req, void *data,
                              uint32_t timeout_ms) {
    if (timeout_ms == 0u) {
        timeout_ms = 5000u;
    }
    const bool dir_in = (req->bmRequestType & 0x80) != 0;
    const uint32_t length = req->wLength;
    const uint32_t packets = mps == 0u ? UINT32_MAX : (length + mps - 1u) / mps;
    if (packets > UHCI_PACKETS_MAX) return false;

    const uint32_t control = td_control(addr);
    const uint32_t data_phys = length ? phys32(data) : 0u;
    const uint32_t last = UHCI_CONTROL_FIRST_TD + packets + 1u;
    td_fill(alloc_td(UHCI_CONTROL_FIRST_TD), phys32(alloc_td(UHCI_CONTROL_FIRST_TD + 1u)) |
            UHCI_LINK_DEPTH, control, td_token(UHCI_PID_SETUP, addr, endpoint, 0u, 8u),
            phys32(req));
    for (uint32_t i = 0u; i < packets; i++) {
        const uint32_t at = i * mps;
        const uint32_t left = length - at;
        td_fill(alloc_td(UHCI_CONTROL_FIRST_TD + 1u + i),
                phys32(alloc_td(UHCI_CONTROL_FIRST_TD + 2u + i)) | UHCI_LINK_DEPTH, control,
                td_token(dir_in ? UHCI_PID_IN : UHCI_PID_OUT, addr, endpoint, (i + 1u) & 1u,
                         left < mps ? left : mps), data_phys + at);
    }
    td_fill(alloc_td(last), UHCI_LINK_END, control,
            td_token(dir_in && length ? UHCI_PID_OUT : UHCI_PID_IN, addr, endpoint, 1u, 0u), 0);
    __asm__ volatile("" ::: "memory");
    g_qh_ctrl->elem_link = phys32(alloc_td(UHCI_CONTROL_FIRST_TD));

    bool ok = true;
    uint32_t i = UHCI_CONTROL_FIRST_TD;
    while (ok && i <= last) {
        const uhci_td_t *td = alloc_td(i);
        ok = uhci_wait_td(alloc_td(i), timeout_ms) && (td->ctrl_status & UHCI_TD_FAILED) == 0u;
        const uint32_t got = (td->ctrl_status + 1u) & 0x7FFu;
        const uint32_t wanted = ((td->token >> 21) + 1u) & 0x7FFu;
        if (ok && i != last && got < wanted) {
            g_qh_ctrl->elem_link = phys32(alloc_td(last));
            i = last;
        } else {
            i++;
        }
    }
    if (!ok && addr == 0u) {
        driver_log(g_api, "uhci", "no answer at address 0, setup 0x%x, end 0x%x, status 0x%x%s",
                   alloc_td(UHCI_CONTROL_FIRST_TD)->ctrl_status, alloc_td(last)->ctrl_status,
                   io_inw(g_io_base + UHCI_REG_USBSTS), usb_device_is_slow(addr) ? ", slow" : "");
    }
    g_qh_ctrl->elem_link = UHCI_LINK_END;
    return ok;
}

static bool uhci_bulk_part(usb_bulk_part_t *part) {
    const uint32_t data_phys = phys32(part->data);
    const uint32_t count = part->length == 0u ? 1u : (part->length - 1u) / part->packet + 1u;

    for (uint32_t i = 0u; i < count; i++) {
        const uint32_t at = i * part->packet;
        const uint32_t left = part->length - at;
        const uint32_t bytes = left < part->packet ? left : part->packet;
        const uint32_t toggle = (part->toggle ? 1u : 0u) ^ (i & 1u);
        const uint32_t token = (part->in ? UHCI_PID_IN : UHCI_PID_OUT) |
                               ((uint32_t)part->address << 8) |
                               ((uint32_t)part->endpoint << 15) |
                               (toggle << 19) |
                               (((bytes - 1u) & 0x7FFu) << 21);
        const uint32_t link = i + 1u == count ? UHCI_LINK_END :
                              phys32(alloc_td(UHCI_BULK_FIRST_TD + i + 1u)) | UHCI_LINK_DEPTH;
        td_fill(alloc_td(UHCI_BULK_FIRST_TD + i), link,
                td_control(part->address), token, data_phys + at);
    }
    __asm__ volatile("" ::: "memory");
    g_qh_bulk->elem_link = phys32(alloc_td(UHCI_BULK_FIRST_TD));

    bool ok = true;
    part->moved = 0u;
    for (uint32_t i = 0u; ok && i < count; i++) {
        uhci_td_t *td = alloc_td(UHCI_BULK_FIRST_TD + i);
        const uint32_t left = part->length - i * part->packet;
        const uint32_t wanted = left < part->packet ? left : part->packet;
        ok = uhci_wait_td(td, 5000) &&
             (td->ctrl_status & (UHCI_TD_CTRL_STALLED | UHCI_TD_CTRL_BABBLE |
                                 UHCI_TD_CTRL_CRCTIMEO)) == 0u;
        const uint32_t got = (td->ctrl_status + 1u) & 0x7FFu;
        part->moved += ok ? got : 0u;
        if (got < wanted) {
            break;
        }
    }
    g_qh_bulk->elem_link = UHCI_LINK_END;
    return ok;
}

bool uhci_submit_control(uint8_t addr, uint8_t endpoint, uint16_t max_packet_size,
                         struct usb_device_request *req, void *data) {
    return uhci_submit_control_timeout(addr, endpoint, max_packet_size, req, data,
                                       0u);
}

bool uhci_submit_control_timeout(uint8_t addr, uint8_t endpoint,
                                 uint16_t max_packet_size,
                                 struct usb_device_request *req, void *data,
                                 uint32_t timeout_ms) {
    (void)endpoint; (void)max_packet_size;
    if (!g_ready) return false;
    return usb_bounce_control(uhci_control_xfer, addr, 0, max_packet_size, req, data, timeout_ms);
}

bool uhci_submit_bulk(uint8_t addr, uint8_t endpoint, uint16_t max_packet_size,
                      uint8_t pid, void *data, uint32_t length) {
    (void)max_packet_size;
    if (!g_ready) return false;
    return usb_bounce_bulk(uhci_bulk_part, UHCI_PART_PACKETS * (uint32_t)max_packet_size, addr,
                           endpoint, max_packet_size, pid, data, length);
}

static bool uhci_interrupt_xfer(uint8_t addr, uint8_t endpoint, uint16_t max_packet_size,
                              void *data, uint16_t length) {
    (void)max_packet_size;
    uhci_td_t *td = alloc_td(5);
    uint32_t token = UHCI_PID_IN |
                     ((uint32_t)addr << 8) |
                     ((uint32_t)endpoint << 15) |
                     (1u << 19) |
                     ((uint32_t)(length - 1) << 21);
    uint64_t buf_phys = g_api->virt_to_phys(data);
    td_fill(td, 0x00000001, td_control(addr), token, (uint32_t)buf_phys);

    g_qh_interrupt->elem_link = phys32(td);

    bool ok = uhci_wait_td(td, 2);
    if (!ok) {
        td->ctrl_status &= ~UHCI_TD_CTRL_ACTIVE;
    } else if (td->ctrl_status & (UHCI_TD_CTRL_STALLED | UHCI_TD_CTRL_BABBLE | UHCI_TD_CTRL_CRCTIMEO)) {
        ok = false;
    }
    g_qh_interrupt->elem_link = UHCI_LINK_END;
    return ok;
}

bool uhci_submit_interrupt_in(uint8_t addr, uint8_t endpoint, uint16_t max_packet_size,
                              void *data, uint16_t length) {
    if (!g_ready || length == 0 || !data) return false;
    return usb_bounce_interrupt(uhci_interrupt_xfer, addr, endpoint, max_packet_size, data,
                                length);
}
