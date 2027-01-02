#include "OHCI.h"
#include "Drivers/Module/DriverBinary.h"
#include "../Bounce.h"
#include "../USB.h"
#include <stddef.h>

#define OHCI_PART_BYTES   2048u
#define OHCI_POINTER_MASK 0xFFFFFFF0u
#define OHCI_ADDRESS_MAX  0xFFFFFFFFull
#define OHCI_ED_SLOW      (1u << 13)
#define OHCI_OWNED_BY_FIRMWARE (1u << 8)
#define OHCI_ASK_OWNER    (1u << 3)
#define OHCI_STATE        (3u << 6)
#define OHCI_STATE_RUN    (2u << 6)
#define OHCI_LISTS        ((1u << 4) | (1u << 5))
#define OHCI_INTERVAL_TOGGLE (1u << 31)
#define OHCI_RESET_NS     1000000ull
#define OHCI_PORT_CONNECTED   (1u << 0)
#define OHCI_PORT_ENABLED     (1u << 1)
#define OHCI_PORT_RESET       (1u << 4)
#define OHCI_PORT_POWER       (1u << 8)
#define OHCI_PORT_SLOW        (1u << 9)
#define OHCI_PORT_RESET_DONE  (1u << 20)
#define OHCI_PORT_CHANGES     (0x1Fu << 16)
#define OHCI_PORT_RESETS      3u

extern const driver_binary_t *g_api;

static volatile uint32_t *g_regs = NULL;
static ohci_hcca_t *g_hcca = NULL;
static uint64_t     g_hcca_phys = 0;
static ohci_ed_t   *g_ed_ctrl = NULL;
static ohci_ed_t   *g_ed_bulk = NULL;
static ohci_ed_t   *g_ed_interrupt = NULL;
static ohci_td_t   *g_td_pool = NULL;
static uint64_t     g_ed_phys = 0;
static bool         g_ready = false;

#define OHCI_REG_REVISION     0x00
#define OHCI_REG_CONTROL      0x04
#define OHCI_REG_CMD_STATUS   0x08
#define OHCI_REG_INT_ENABLE   0x10
#define OHCI_REG_INT_DISABLE  0x14
#define OHCI_REG_HCCA         0x18
#define OHCI_REG_CTRL_HEAD    0x20
#define OHCI_REG_BULK_HEAD    0x28
#define OHCI_REG_FM_INTERVAL  0x34
#define OHCI_REG_PERIOD_START 0x40
#define OHCI_REG_RH_DESC      0x48
#define OHCI_REG_RH_STATUS    0x4C
#define OHCI_REG_RH_PORT1     0x50

static inline uint32_t mmio_read(uint32_t off)  { return g_regs[off/4]; }
static inline void     mmio_write(uint32_t off, uint32_t v) { g_regs[off/4] = v; }

static void ohci_delay_ms(uint32_t ms) { if (g_api) g_api->timer_msleep(ms); }

bool ohci_is_ready(void) { return g_ready; }

static void ohci_take_from_firmware(void) {
    if ((mmio_read(OHCI_REG_CONTROL) & OHCI_OWNED_BY_FIRMWARE) != 0u) {
        mmio_write(OHCI_REG_CMD_STATUS, OHCI_ASK_OWNER);
        for (int i = 0; i < 1000; i++) {
            if ((mmio_read(OHCI_REG_CONTROL) & OHCI_OWNED_BY_FIRMWARE) == 0u) break;
            ohci_delay_ms(1);
        }
    }
    mmio_write(OHCI_REG_INT_DISABLE, 0xFFFFFFFFu);
    mmio_write(OHCI_REG_CONTROL, 0u);
    (void)mmio_read(OHCI_REG_CONTROL);
    ohci_delay_ms(50);
}

static void ohci_reset(void) {
    const uint64_t start = g_api->timer.monotonic_ns();
    mmio_write(OHCI_REG_CMD_STATUS, 1u << 0);
    while ((mmio_read(OHCI_REG_CMD_STATUS) & 1u) != 0u &&
           g_api->timer.monotonic_ns() - start < OHCI_RESET_NS) {
        g_api->hal.cpu_pause();
    }
}

static void start_failed(const char *reason)
{
    driver_log(g_api, "ohci", "not started: %s", reason);
}

void ohci_init(void) {
    g_ready = false;
    g_regs = NULL;

    uint8_t bus = 0, dev = 0, fn = 0;
    if (!driver_pci_find_class(g_api, 0x0Cu, 0x03u, 0x10u,
                               &bus, &dev, &fn)) {
        return;
    }

    uint32_t cmd = g_api->pci_read_config(bus,dev,fn,0x04);
    cmd |= (1u<<1) | (1u<<2);
    g_api->pci_write_config(bus,dev,fn,0x04,cmd);

    uint32_t bar = g_api->pci_read_config(bus,dev,fn,0x10);
    uint64_t phys = (uint64_t)(bar & ~0xFu);
    if (phys == 0 || phys >= 0x10000000000ULL) {
        start_failed("the register address is not usable");
        return;
    }
    g_regs = (uint32_t *)g_api->map_mmio_virt(phys);
    if (!g_regs) {
        start_failed("the registers cannot be mapped");
        return;
    }

    g_hcca = (ohci_hcca_t *)g_api->mem.dma_alloc_ex(4096, 4096, OHCI_ADDRESS_MAX, &g_hcca_phys);
    g_ed_ctrl = (ohci_ed_t *)g_api->mem.dma_alloc_ex(4096, 4096, OHCI_ADDRESS_MAX, &g_ed_phys);
    if (!g_hcca || !g_ed_ctrl) {
        start_failed("no memory for the queues");
        return;
    }
    g_ed_bulk = g_ed_ctrl + 1;
    g_ed_interrupt = g_ed_bulk + 1;
    g_td_pool = (ohci_td_t *)(g_ed_interrupt + 1);

    g_api->memset(g_hcca, 0, sizeof(ohci_hcca_t));
    g_api->memset(g_ed_ctrl, 0, 4096);
    g_ed_bulk->next = (uint32_t)(g_ed_phys + 2u * sizeof(ohci_ed_t));

    ohci_take_from_firmware();
    const uint64_t irq_state = g_api->hal.cpu_save_interrupts();
    ohci_reset();

    mmio_write(OHCI_REG_HCCA, (uint32_t)g_hcca_phys);
    mmio_write(OHCI_REG_CTRL_HEAD, (uint32_t)g_ed_phys);
    mmio_write(OHCI_REG_BULK_HEAD, (uint32_t)(g_ed_phys + sizeof(ohci_ed_t)));

    uint32_t fi = 0x2EDF;
    uint32_t fsmps = ((fi - 210) * 6) / 7;
    mmio_write(OHCI_REG_FM_INTERVAL, fi | (fsmps << 16) |
               (~mmio_read(OHCI_REG_FM_INTERVAL) & OHCI_INTERVAL_TOGGLE));
    mmio_write(OHCI_REG_PERIOD_START, (fi * 9) / 10);

    mmio_write(OHCI_REG_CONTROL, OHCI_STATE_RUN | OHCI_LISTS);
    g_api->hal.cpu_restore_interrupts(irq_state);

    uint32_t rhda = mmio_read(OHCI_REG_RH_DESC);
    uint32_t ports = rhda & 0xFFu;
    if (rhda & (1u<<8)) {
        for (uint32_t p = 0; p < ports; p++) {
            uint32_t reg = OHCI_REG_RH_PORT1 + 4*p;
            mmio_write(reg, (1u<<8));
        }
    } else {
        mmio_write(OHCI_REG_RH_STATUS, (1u<<16));
    }

    mmio_write(OHCI_REG_CMD_STATUS, (1u<<1)|(1u<<2));

    g_ready = true;
    driver_log(g_api, "ohci", "controller at PCI %02x:%02x.%u, registers 0x%llx, %u ports", bus, dev, fn,
               (unsigned long long)phys, ports);
}

uint32_t ohci_get_num_ports(void) {
    if (!g_ready) return 0;
    return mmio_read(OHCI_REG_RH_DESC) & 0xFFu;
}

bool ohci_reset_port(uint32_t port) {
    if (!g_ready) return false;
    if (port >= ohci_get_num_ports()) return false;
    const uint32_t reg = OHCI_REG_RH_PORT1 + 4*port;

    for (int i = 0; i < 500 && (mmio_read(reg) & OHCI_PORT_CONNECTED) == 0u; i++) {
        ohci_delay_ms(1);
    }
    if ((mmio_read(reg) & OHCI_PORT_CONNECTED) == 0u) {
        return false;
    }
    if ((mmio_read(reg) & OHCI_PORT_POWER) == 0u) {
        mmio_write(reg, OHCI_PORT_POWER);
        ohci_delay_ms(20);
    }

    for (uint32_t n = 0u; n < OHCI_PORT_RESETS; n++) {
        mmio_write(reg, OHCI_PORT_RESET);
        for (int i = 0; i < 100 && (mmio_read(reg) & OHCI_PORT_RESET_DONE) == 0u; i++) {
            ohci_delay_ms(1);
        }
        mmio_write(reg, OHCI_PORT_RESET_DONE);
    }
    const bool ok = (mmio_read(reg) & OHCI_PORT_ENABLED) != 0u;
    mmio_write(reg, OHCI_PORT_CHANGES);
    return ok;
}

bool ohci_port_slow(uint32_t port) {
    return ohci_port_valid(port) &&
           (mmio_read(OHCI_REG_RH_PORT1 + 4*port) & OHCI_PORT_SLOW) != 0u;
}

void ohci_disable_port(uint32_t port) {
    if (ohci_port_valid(port)) {
        mmio_write(OHCI_REG_RH_PORT1 + 4*port, OHCI_PORT_CONNECTED);
    }
}

bool ohci_port_connected(uint32_t port) {
    if (!g_ready) return false;
    if (port >= ohci_get_num_ports()) return false;
    uint32_t v = mmio_read(OHCI_REG_RH_PORT1 + 4*port);
    return (v & 1u) != 0;
}

bool ohci_port_valid(uint32_t port) {
    if (!g_ready) return false;
    return port < ohci_get_num_ports();
}

static ohci_td_t* alloc_td(int idx) { return g_td_pool + idx; }

static bool wait_td_done(const ohci_ed_t *ed, ohci_td_t *td, uint32_t timeout_ms) {
    while (((td->control) & OHCI_TD_CC_MASK) == OHCI_TD_CC_MASK &&
           (ed->headp & OHCI_ED_HALT) == 0u && timeout_ms--) {
        ohci_delay_ms(1);
    }
    return ((td->control & OHCI_TD_CC_MASK) == OHCI_TD_CC_NOERR);
}

static void ed_fill(ohci_ed_t *ed, uint8_t addr, uint8_t ep, uint16_t mps, uint32_t head, uint32_t tail) {
    uint32_t ctrl = (uint32_t)addr | ((uint32_t)ep << 7) | ((uint32_t)mps << 16);
    if (usb_device_is_slow(addr)) ctrl |= OHCI_ED_SLOW;
    ed->control = ctrl | OHCI_ED_SKIP;
    __asm__ volatile("" ::: "memory");
    ed->tailp = tail;
    ed->headp = head;
    g_api->hal.cpu_memory_barrier();
    ed->control = ctrl;
    g_api->hal.cpu_memory_barrier();
}

static bool ohci_control_xfer(uint8_t addr, uint8_t ep, uint16_t mps,
                             struct usb_device_request *req, void *data,
                             uint32_t timeout_ms) {
    if (timeout_ms == 0u) {
        timeout_ms = 5000u;
    }
    bool dir_in = (req->bmRequestType & 0x80)!=0;
    uint16_t wlen = req->wLength;

    ohci_td_t *td_setup  = alloc_td(0);
    ohci_td_t *td_data   = alloc_td(1);
    ohci_td_t *td_status = alloc_td(2);
    ohci_td_t *td_dummy  = alloc_td(3);

    uint32_t phys_setup  = (uint32_t)g_api->virt_to_phys(td_setup);
    uint32_t phys_data   = (uint32_t)g_api->virt_to_phys(td_data);
    uint32_t phys_status = (uint32_t)g_api->virt_to_phys(td_status);
    uint32_t phys_dummy  = (uint32_t)g_api->virt_to_phys(td_dummy);

    uint32_t req_phys = (uint32_t)g_api->virt_to_phys(req);
    uint32_t buf_phys = (uint32_t)(wlen ? g_api->virt_to_phys(data) : 0);

    td_setup->control   = OHCI_TD_CC_MASK | OHCI_TD_DP_SETUP | OHCI_TD_TOGGLE_0 | (7u<<21);
    td_setup->curr_buf  = req_phys;
    td_setup->next_td   = wlen ? phys_data : phys_status;
    td_setup->buf_end   = req_phys + 7;

    if (wlen) {
        td_data->control  = OHCI_TD_CC_MASK | (dir_in ? OHCI_TD_DP_IN | OHCI_TD_ROUND : OHCI_TD_DP_OUT) | OHCI_TD_TOGGLE_1 | (7u<<21);
        td_data->curr_buf = buf_phys;
        td_data->next_td  = phys_status;
        td_data->buf_end  = buf_phys + wlen - 1;
    }

    td_status->control  = OHCI_TD_CC_MASK | (dir_in ? OHCI_TD_DP_OUT : OHCI_TD_DP_IN) | OHCI_TD_TOGGLE_1 | (7u<<21);
    td_status->curr_buf = 0;
    td_status->next_td  = phys_dummy;
    td_status->buf_end  = 0;

    td_dummy->control = OHCI_TD_CC_MASK | OHCI_TD_DP_IN | OHCI_TD_TOGGLE_1 | (7u<<21);
    td_dummy->curr_buf = 0;
    td_dummy->next_td  = 0;
    td_dummy->buf_end  = 0;

    ed_fill(g_ed_ctrl, addr, ep, mps, phys_setup, phys_dummy);

    mmio_write(OHCI_REG_CTRL_HEAD, (uint32_t)g_ed_phys);
    mmio_write(OHCI_REG_CMD_STATUS, (1u<<1));

    bool ok = wait_td_done(g_ed_ctrl, td_status, timeout_ms);
    if (!ok && addr == 0u) {
        driver_log(g_api, "ohci", "no answer at address 0, setup 0x%x, end 0x%x, queue 0x%x, "
                   "control 0x%x%s", td_setup->control, td_status->control, g_ed_ctrl->headp,
                   mmio_read(OHCI_REG_CONTROL), usb_device_is_slow(addr) ? ", slow" : "");
    }
    g_ed_ctrl->headp = 0;
    g_ed_ctrl->tailp = 0;
    return ok;
}

static bool ohci_bulk_part(usb_bulk_part_t *part) {
    ohci_td_t *td = alloc_td(4);
    ohci_td_t *td_dummy = alloc_td(5);
    const uint32_t phys_td = (uint32_t)g_api->virt_to_phys(td);
    const uint32_t phys_dummy = (uint32_t)g_api->virt_to_phys(td_dummy);
    const uint32_t data_phys = (uint32_t)g_api->virt_to_phys(part->data);

    td->curr_buf = part->length != 0u ? data_phys : 0u;
    td->next_td  = phys_dummy;
    td->buf_end  = part->length != 0u ? data_phys + part->length - 1u : 0u;
    td->control  = OHCI_TD_CC_MASK | (part->in ? OHCI_TD_DP_IN | OHCI_TD_ROUND : OHCI_TD_DP_OUT) |
                   (part->toggle ? OHCI_TD_TOGGLE_1 : OHCI_TD_TOGGLE_0) | (7u<<21);

    td_dummy->control  = 0;
    td_dummy->curr_buf = 0;
    td_dummy->next_td  = 0;
    td_dummy->buf_end  = 0;

    ed_fill(g_ed_bulk, part->address, part->endpoint, part->packet, phys_td, phys_dummy);
    mmio_write(OHCI_REG_BULK_HEAD, (uint32_t)(g_ed_phys + sizeof(ohci_ed_t)));
    mmio_write(OHCI_REG_CMD_STATUS, (1u<<2));

    for (uint32_t waited = 0u; (g_ed_bulk->headp & OHCI_POINTER_MASK) == phys_td; waited++) {
        if (waited == 5000u) {
            break;
        }
        ohci_delay_ms(1);
    }
    const bool ok = (g_ed_bulk->headp & OHCI_POINTER_MASK) != phys_td &&
                    (td->control & OHCI_TD_CC_MASK) == OHCI_TD_CC_NOERR;
    const uint32_t stopped_at = td->curr_buf;
    part->moved = stopped_at == 0u ? part->length : stopped_at - data_phys;
    g_ed_bulk->headp = 0;
    g_ed_bulk->tailp = 0;
    return ok;
}

bool ohci_submit_control(uint8_t addr, uint8_t endpoint, uint16_t max_packet_size,
                         struct usb_device_request *req, void *data) {
    return ohci_submit_control_timeout(addr, endpoint, max_packet_size, req, data,
                                       0u);
}

bool ohci_submit_control_timeout(uint8_t addr, uint8_t endpoint,
                                 uint16_t max_packet_size,
                                 struct usb_device_request *req, void *data,
                                 uint32_t timeout_ms) {
    if (!g_ready) return false;
    uint16_t mps = (addr == 0) ? 8 : max_packet_size;
    return usb_bounce_control(ohci_control_xfer, addr, endpoint, mps, req, data, timeout_ms);
}

bool ohci_submit_bulk(uint8_t addr, uint8_t endpoint, uint16_t max_packet_size,
                      uint8_t pid, void *data, uint32_t length) {
    if (!g_ready) return false;
    return usb_bounce_bulk(ohci_bulk_part, OHCI_PART_BYTES, addr, endpoint, max_packet_size, pid,
                           data, length);
}

static bool ohci_interrupt_xfer(uint8_t addr, uint8_t endpoint, uint16_t max_packet_size,
                              void *data, uint16_t length) {
    ohci_td_t *td       = alloc_td(6);
    ohci_td_t *td_dummy = alloc_td(7);
    uint32_t phys_td    = (uint32_t)g_api->virt_to_phys(td);
    uint32_t phys_dummy = (uint32_t)g_api->virt_to_phys(td_dummy);
    uint32_t buf_phys   = (uint32_t)g_api->virt_to_phys(data);

    td->control  = OHCI_TD_CC_MASK | OHCI_TD_DP_IN | OHCI_TD_TOGGLE_1 | (7u<<21);
    td->curr_buf = length ? buf_phys : 0;
    td->next_td  = phys_dummy;
    td->buf_end  = length ? (buf_phys + length - 1) : 0;

    td_dummy->control  = OHCI_TD_CC_MASK | OHCI_TD_DP_IN | OHCI_TD_TOGGLE_1 | (7u<<21);
    td_dummy->curr_buf = 0;
    td_dummy->next_td  = 0;
    td_dummy->buf_end  = 0;

    ed_fill(g_ed_interrupt, addr, endpoint, max_packet_size, phys_td, phys_dummy);
    mmio_write(OHCI_REG_BULK_HEAD, (uint32_t)(g_ed_phys + sizeof(ohci_ed_t)));
    mmio_write(OHCI_REG_CMD_STATUS, (1u<<2));

    bool ok = wait_td_done(g_ed_interrupt, td, 2);
    if (!ok) {
        td->control = OHCI_TD_CC_MASK;
    }
    g_ed_interrupt->headp = 0;
    g_ed_interrupt->tailp = 0;
    return ok;
}

bool ohci_submit_interrupt_in(uint8_t addr, uint8_t endpoint, uint16_t max_packet_size,
                              void *data, uint16_t length) {
    if (!g_ready || length == 0 || !data) return false;
    return usb_bounce_interrupt(ohci_interrupt_xfer, addr, endpoint, max_packet_size, data,
                                length);
}
