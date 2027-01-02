#include "EHCI.h"
#include "Drivers/Module/DriverBinary.h"
#include "../Bounce.h"
#include "../USB.h"

#define CONTROLLERS_MAX        4u
#define PART_BYTES             16384u
#define PAGE_BYTES             4096u
#define ADDRESS_MAX            0xFFFFFFFFull
#define REGISTERS_MAX          0x10000000000ull
#define FRAMES                 1024u
#define PARTS                  4u
#define INTERRUPT_SLOTS        4u
#define REPORT_BYTES           64u

#define PCI_COMMAND            0x04u
#define PCI_COMMAND_MEMORY     (1u << 1)
#define PCI_COMMAND_MASTER     (1u << 2)
#define PCI_BAR0               0x10u
#define PCI_BAR1               0x14u

#define PARAMS_PORTS           0xFu
#define PARAMS_POWER_CONTROL   (1u << 4)
#define PARAMS_COMPANIONS      (0xFu << 12)
#define CAPABILITY_64_BIT      (1u << 0)

#define LEGACY_CAPABILITY      1u
#define LEGACY_FIRMWARE_OWNS   (1u << 16)
#define LEGACY_SYSTEM_OWNS     (1u << 24)
#define LEGACY_CONTROL         4u
#define LEGACY_EVENTS          0xE0000000u
#define CAPABILITIES_MAX       48u

#define COMMAND_RUN            (1u << 0)
#define COMMAND_RESET          (1u << 1)
#define COMMAND_ASYNC          (1u << 5)
#define COMMAND_DOORBELL       (1u << 6)
#define COMMAND_THRESHOLD      (0xFFu << 16)
#define COMMAND_THRESHOLD_1MS  (8u << 16)
#define STATUS_DOORBELL        (1u << 5)
#define STATUS_HALTED          (1u << 12)
#define STATUS_ASYNC           (1u << 15)

#define PORT_CONNECTED         (1u << 0)
#define PORT_CONNECT_CHANGE    (1u << 1)
#define PORT_ENABLED           (1u << 2)
#define PORT_ENABLE_CHANGE     (1u << 3)
#define PORT_CURRENT_CHANGE    (1u << 5)
#define PORT_CHANGES           (PORT_CONNECT_CHANGE | PORT_ENABLE_CHANGE | PORT_CURRENT_CHANGE)
#define PORT_RESET             (1u << 8)
#define PORT_POWER             (1u << 12)
#define PORT_OWNER             (1u << 13)

#define LINK_END               1u
#define LINK_QUEUE             2u
#define QUEUE_TOGGLE_IN_TD     (1u << 14)
#define QUEUE_HEAD             (1u << 15)
#define QUEUE_HIGH_SPEED       (2u << 12)
#define QUEUE_ONE_PACKET       (1u << 30)
#define TOKEN_ACTIVE           (1u << 7)
#define TOKEN_HALTED           (1u << 6)
#define TOKEN_OUT              (0u << 8)
#define TOKEN_IN               (1u << 8)
#define TOKEN_SETUP            (2u << 8)
#define TOKEN_TRIES            (3u << 10)
#define TOKEN_TOGGLE           (1u << 31)

#define REGISTER_WAIT_MS       1000u
#define CONTROL_TIMEOUT_MS     5000u
#define BULK_TIMEOUT_MS        5000u
#define BUSY_WAIT_NS           2000000ull
#define UNLINK_WAIT_NS         20000000ull
#define ATTACH_STABLE_MS       100u
#define ATTACH_WAIT_MS         500u
#define ATTACH_STEP_MS         10u
#define RESET_MS               50u
#define RESET_END_MS           50u
#define ENABLE_MS              10u
#define RESET_TRIES            2u
#define FAILURES_SHOWN_MAX     12u

extern const driver_binary_t *g_api;
extern uint8_t g_enum_parent_hub_addr;

enum {
    QUEUE_CONTROL,
    QUEUE_BULK_IN,
    QUEUE_BULK_OUT,
    QUEUE_INTERRUPT,
    QUEUES = QUEUE_INTERRUPT + INTERRUPT_SLOTS
};

typedef struct {
    ehci_qh_t  head;
    ehci_qh_t  queues[QUEUES];
    ehci_qtd_t parts[QUEUES][PARTS];
    uint8_t    reports[INTERRUPT_SLOTS][REPORT_BYTES];
} schedule_t;

_Static_assert(sizeof(schedule_t) <= PAGE_BYTES, "EHCI schedule fits in one page");

typedef struct {
    uint32_t endpoint;
    bool     waiting;
    bool     toggle;
} interrupt_slot_t;

typedef struct {
    uint8_t           bus;
    uint8_t           device;
    uint8_t           function;
    bool              companions;
    uint32_t          ports;
    uint32_t          first[QUEUES];
    uint32_t          failures;
    interrupt_slot_t  interrupts[INTERRUPT_SLOTS];
    volatile uint32_t lock;
    ehci_cap_regs_t  *capabilities;
    ehci_op_regs_t   *registers;
    schedule_t       *schedule;
} controller_t;

typedef struct {
    uint32_t token;
    uint32_t length;
    void    *data;
} part_t;

static controller_t g_controllers[CONTROLLERS_MAX];
static uint32_t g_controller_count;
static uint8_t g_address_controller[256];
static uint8_t g_reset_controller;

void ehci_delay_ms(uint32_t ms)
{
    if (g_api != NULL) {
        g_api->timer_msleep(ms);
    }
}

static uint32_t device_address(void *memory)
{
    return (uint32_t)g_api->virt_to_phys(memory);
}

static bool wait_register(const volatile uint32_t *value, uint32_t mask, uint32_t expected,
                          uint32_t timeout_ms)
{
    for (uint32_t waited = 0u; (*value & mask) != expected; ++waited) {
        if (waited == timeout_ms) {
            return false;
        }
        ehci_delay_ms(1u);
    }
    return true;
}

static void take_from_firmware(const controller_t *controller)
{
    uint8_t offset = (uint8_t)(controller->capabilities->hccparams >> 8);

    for (uint32_t i = 0u; offset != 0u && i < CAPABILITIES_MAX; ++i) {
        uint32_t capability = g_api->pci_read_config(controller->bus, controller->device,
                                                     controller->function, offset);
        if ((capability & 0xFFu) == LEGACY_CAPABILITY) {
            const uint32_t owned = capability | LEGACY_SYSTEM_OWNS;
            g_api->pci_write_config(controller->bus, controller->device, controller->function,
                                    offset, owned);
            for (uint32_t waited = 0u; waited < REGISTER_WAIT_MS; ++waited) {
                capability = g_api->pci_read_config(controller->bus, controller->device,
                                                    controller->function, offset);
                if ((capability & LEGACY_FIRMWARE_OWNS) == 0u) {
                    break;
                }
                ehci_delay_ms(1u);
            }
            if ((capability & LEGACY_FIRMWARE_OWNS) != 0u) {
                g_api->pci_write_config(controller->bus, controller->device,
                                        controller->function, offset,
                                        owned & ~LEGACY_FIRMWARE_OWNS);
            }
            g_api->pci_write_config(controller->bus, controller->device, controller->function,
                                    (uint8_t)(offset + LEGACY_CONTROL), LEGACY_EVENTS);
            return;
        }
        offset = (uint8_t)(capability >> 8);
    }
}

static bool start_failed(const controller_t *controller, const char *reason)
{
    driver_log(g_api, "ehci", "controller at PCI %02x:%02x.%u not started: %s", controller->bus,
               controller->device, controller->function, reason);
    return false;
}

static bool start_schedule(controller_t *controller)
{
    ehci_op_regs_t *registers = controller->registers;
    uint64_t frames_address = 0u;
    uint64_t schedule_address = 0u;
    uint32_t *frames = (uint32_t *)g_api->mem.dma_alloc_ex(PAGE_BYTES, PAGE_BYTES, ADDRESS_MAX,
                                                           &frames_address);
    schedule_t *schedule = (schedule_t *)g_api->mem.dma_alloc_ex(PAGE_BYTES, PAGE_BYTES,
                                                                 ADDRESS_MAX, &schedule_address);
    if (frames == NULL || schedule == NULL) {
        return start_failed(controller, "no memory for the queues");
    }
    for (uint32_t i = 0u; i < FRAMES; ++i) {
        frames[i] = LINK_END;
    }
    schedule->head.horiz_link = (uint32_t)schedule_address | LINK_QUEUE;
    schedule->head.ep_chars = QUEUE_HEAD | QUEUE_HIGH_SPEED;
    schedule->head.next_qtd = LINK_END;
    schedule->head.alt_next_qtd = LINK_END;
    schedule->head.token = TOKEN_HALTED;
    controller->schedule = schedule;

    if ((controller->capabilities->hccparams & CAPABILITY_64_BIT) != 0u) {
        registers->ctrldssegment = 0u;
    }
    registers->periodiclistbase = (uint32_t)frames_address;
    registers->asynclistaddr = (uint32_t)schedule_address;
    registers->usbcmd = (registers->usbcmd & ~COMMAND_THRESHOLD) | COMMAND_THRESHOLD_1MS |
                        COMMAND_RUN;
    if (!wait_register(&registers->usbsts, STATUS_HALTED, 0u, REGISTER_WAIT_MS)) {
        return start_failed(controller, "the controller does not run");
    }
    registers->usbcmd |= COMMAND_ASYNC;
    if (!wait_register(&registers->usbsts, STATUS_ASYNC, STATUS_ASYNC, REGISTER_WAIT_MS)) {
        return start_failed(controller, "the controller does not read its queues");
    }
    return true;
}

static bool controller_start(controller_t *controller)
{
    const uint8_t bus = controller->bus;
    const uint8_t device = controller->device;
    const uint8_t function = controller->function;

    g_api->pci_write_config(bus, device, function, PCI_COMMAND,
                            g_api->pci_read_config(bus, device, function, PCI_COMMAND) |
                            PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER);

    const uint32_t bar = g_api->pci_read_config(bus, device, function, PCI_BAR0);
    uint64_t address = bar & ~0xFu;
    if ((bar & 0x7u) == 0x4u) {
        address |= (uint64_t)g_api->pci_read_config(bus, device, function, PCI_BAR1) << 32;
    }
    if (address == 0u || address >= REGISTERS_MAX) {
        return start_failed(controller, "the register address is not usable");
    }
    controller->capabilities = (ehci_cap_regs_t *)g_api->map_mmio_virt(address);
    if (controller->capabilities == NULL) {
        return start_failed(controller, "the registers cannot be mapped");
    }
    ehci_op_regs_t *registers = (ehci_op_regs_t *)((uint8_t *)controller->capabilities +
                                                   controller->capabilities->caplength);
    const uint32_t params = controller->capabilities->hcsparams;
    controller->registers = registers;
    controller->ports = params & PARAMS_PORTS;
    controller->companions = (params & PARAMS_COMPANIONS) != 0u;

    take_from_firmware(controller);

    registers->usbcmd &= ~COMMAND_RUN;
    if (!wait_register(&registers->usbsts, STATUS_HALTED, STATUS_HALTED, REGISTER_WAIT_MS)) {
        return start_failed(controller, "the controller does not stop");
    }
    registers->usbcmd |= COMMAND_RESET;
    if (!wait_register(&registers->usbcmd, COMMAND_RESET, 0u, REGISTER_WAIT_MS)) {
        return start_failed(controller, "the controller does not reset");
    }
    if (!start_schedule(controller)) {
        return false;
    }

    registers->configflag = 1u;
    if ((params & PARAMS_POWER_CONTROL) != 0u) {
        for (uint32_t i = 0u; i < controller->ports; ++i) {
            registers->portsc[i] = (registers->portsc[i] & ~PORT_CHANGES) | PORT_POWER;
        }
    }
    driver_log(g_api, "ehci", "controller at PCI %02x:%02x.%u, registers 0x%llx, %u ports, %s",
               bus, device, function, (unsigned long long)address, controller->ports,
               controller->companions ? "slower devices go to companion controllers"
                                      : "no companion controllers");
    return true;
}

void ehci_init(void)
{
    g_controller_count = 0u;
    g_reset_controller = 0u;
    g_api->memset(g_address_controller, 0, sizeof(g_address_controller));

    const uint32_t count = g_api->pci.get_device_count();
    for (uint32_t i = 0u; i < count && g_controller_count < CONTROLLERS_MAX; ++i) {
        driver_pci_device_t found;
        if (!g_api->pci.get_device(i, &found) || found.class_code != 0x0Cu ||
            found.subclass != 0x03u || found.prog_if != 0x20u) {
            continue;
        }
        controller_t *controller = &g_controllers[g_controller_count];
        g_api->memset(controller, 0, sizeof(*controller));
        controller->bus = found.bus;
        controller->device = found.device;
        controller->function = found.function;
        if (controller_start(controller)) {
            ++g_controller_count;
        }
    }
}

static volatile uint32_t *port_register(uint32_t port, uint32_t *out_controller)
{
    for (uint32_t i = 0u; i < g_controller_count; ++i) {
        if (port < g_controllers[i].ports) {
            if (out_controller != NULL) {
                *out_controller = i;
            }
            return &g_controllers[i].registers->portsc[port];
        }
        port -= g_controllers[i].ports;
    }
    return NULL;
}

uint32_t ehci_get_num_ports(void)
{
    uint32_t ports = 0u;
    for (uint32_t i = 0u; i < g_controller_count; ++i) {
        ports += g_controllers[i].ports;
    }
    return ports;
}

bool ehci_port_valid(uint32_t port)
{
    const volatile uint32_t *status = port_register(port, NULL);
    return status != NULL && *status != 0u && *status != 0xFFFFFFFFu;
}

bool ehci_port_connected(uint32_t port)
{
    const volatile uint32_t *status = port_register(port, NULL);
    return status != NULL && (*status & (PORT_OWNER | PORT_CONNECTED)) == PORT_CONNECTED;
}

bool ehci_port_handed_over(uint32_t port)
{
    const volatile uint32_t *status = port_register(port, NULL);
    return status != NULL && (*status & PORT_OWNER) != 0u;
}

static void port_write(volatile uint32_t *port, uint32_t clear, uint32_t set)
{
    *port = (*port & ~(PORT_CHANGES | clear)) | set;
}

static bool wait_attached(volatile uint32_t *port)
{
    uint32_t stable = 0u;
    for (uint32_t waited = 0u; stable < ATTACH_STABLE_MS; waited += ATTACH_STEP_MS) {
        if (waited >= ATTACH_WAIT_MS) {
            return false;
        }
        port_write(port, 0u, PORT_CONNECT_CHANGE);
        ehci_delay_ms(ATTACH_STEP_MS);
        const bool steady = (*port & (PORT_CONNECTED | PORT_CONNECT_CHANGE)) == PORT_CONNECTED;
        stable = steady ? stable + ATTACH_STEP_MS : 0u;
    }
    return true;
}

static bool reset_once(volatile uint32_t *port)
{
    port_write(port, PORT_ENABLED, PORT_RESET);
    ehci_delay_ms(RESET_MS);
    port_write(port, PORT_ENABLED | PORT_RESET, 0u);
    return wait_register(port, PORT_RESET, 0u, RESET_END_MS) &&
           wait_register(port, PORT_ENABLED, PORT_ENABLED, ENABLE_MS);
}

bool ehci_reset_port(uint32_t port)
{
    uint32_t index = 0u;
    volatile uint32_t *status = port_register(port, &index);
    if (status == NULL || !wait_attached(status)) {
        return false;
    }
    const controller_t *controller = &g_controllers[index];

    for (uint32_t i = 0u; i < RESET_TRIES; ++i) {
        if (reset_once(status)) {
            port_write(status, 0u, PORT_CHANGES);
            g_reset_controller = (uint8_t)index;
            return true;
        }
    }

    driver_log(g_api, "ehci", "port %u: no high-speed device answers, port status 0x%x, controller "
               "status 0x%x", port + 1u, *status, controller->registers->usbsts);
    if (controller->companions &&
        (controller->registers->usbsts & STATUS_HALTED) == 0u) {
        port_write(status, 0u, PORT_OWNER);
    }
    return false;
}

void ehci_disable_port(uint32_t port)
{
    volatile uint32_t *status = port_register(port, NULL);
    if (status != NULL && (*status & PORT_OWNER) == 0u) {
        port_write(status, PORT_ENABLED, 0u);
    }
}

static controller_t *controller_of(uint8_t address)
{
    uint8_t index = g_address_controller[address];
    if (address == 0u) {
        index = g_enum_parent_hub_addr != 0u ? g_address_controller[g_enum_parent_hub_addr]
                                             : g_reset_controller;
    }
    return index < g_controller_count ? &g_controllers[index] : NULL;
}

bool ehci_device_location(uint8_t addr, uint8_t *bus, uint8_t *device, uint8_t *function)
{
    const controller_t *controller = controller_of(addr);
    if (controller == NULL) {
        return false;
    }
    *bus = controller->bus;
    *device = controller->device;
    *function = controller->function;
    return true;
}

static uint32_t queue_endpoint(uint8_t address, uint8_t endpoint, uint16_t packet)
{
    return ((uint32_t)packet << 16) | QUEUE_TOGGLE_IN_TD | QUEUE_HIGH_SPEED |
           ((uint32_t)endpoint << 8) | address;
}

static uint64_t controller_lock(controller_t *controller)
{
    const uint64_t state = g_api->hal.cpu_save_interrupts();
    while (__sync_lock_test_and_set(&controller->lock, 1u) != 0u) {
        g_api->hal.cpu_pause();
    }
    return state;
}

static void controller_unlock(controller_t *controller, uint64_t state)
{
    __sync_lock_release(&controller->lock);
    g_api->hal.cpu_restore_interrupts(state);
}

static void wait_unlinked(const controller_t *controller)
{
    ehci_op_regs_t *registers = controller->registers;
    const uint64_t start = g_api->timer.monotonic_ns();
    registers->usbsts = STATUS_DOORBELL;
    registers->usbcmd |= COMMAND_DOORBELL;
    while ((registers->usbsts & STATUS_DOORBELL) == 0u &&
           g_api->timer.monotonic_ns() - start < UNLINK_WAIT_NS) {
        g_api->hal.cpu_pause();
    }
    registers->usbsts = STATUS_DOORBELL;
}

static void queue_reset(controller_t *controller, uint32_t index, uint32_t endpoint)
{
    schedule_t *schedule = controller->schedule;
    ehci_qh_t *queue = &schedule->queues[index];
    const uint32_t link = device_address(queue) | LINK_QUEUE;
    const uint64_t state = controller_lock(controller);

    ehci_qh_t *before = &schedule->head;
    for (uint32_t i = 0u; i < QUEUES && before->horiz_link != link; ++i) {
        if (i != index && schedule->queues[i].horiz_link == link) {
            before = &schedule->queues[i];
        }
    }
    if (before->horiz_link == link) {
        before->horiz_link = queue->horiz_link;
        g_api->hal.cpu_memory_barrier();
        wait_unlinked(controller);
    }

    ehci_qtd_t *first = &schedule->parts[index][0];
    controller->first[index] = 0u;
    first->next_qtd = LINK_END;
    first->alt_next_qtd = LINK_END;
    first->token = 0u;
    queue->ep_chars = endpoint;
    queue->ep_caps = QUEUE_ONE_PACKET;
    queue->current_qtd = 0u;
    queue->next_qtd = device_address(first);
    queue->alt_next_qtd = LINK_END;
    queue->token = 0u;
    queue->horiz_link = schedule->head.horiz_link;
    g_api->hal.cpu_memory_barrier();
    schedule->head.horiz_link = link;
    g_api->hal.cpu_memory_barrier();
    controller_unlock(controller, state);
}

static void part_fill(ehci_qtd_t *part, const ehci_qtd_t *next, const part_t *wanted)
{
    const uint32_t address = wanted->data != NULL ? device_address(wanted->data) : 0u;
    part->next_qtd = device_address((void *)(uintptr_t)next);
    part->alt_next_qtd = LINK_END;
    part->buffer[0] = address;
    for (uint32_t i = 1u; i < 5u; ++i) {
        part->buffer[i] = address != 0u ? (address & ~(PAGE_BYTES - 1u)) + PAGE_BYTES * i : 0u;
    }
    g_api->hal.cpu_memory_barrier();
    part->token = (wanted->length << 16) | TOKEN_TRIES | TOKEN_ACTIVE | wanted->token;
}

static const ehci_qtd_t *queue_begin(controller_t *controller, uint32_t index, uint32_t endpoint,
                                     const part_t *wanted, uint32_t count)
{
    ehci_qtd_t *parts = controller->schedule->parts[index];
    if (controller->schedule->queues[index].ep_chars != endpoint) {
        queue_reset(controller, index, endpoint);
    }

    const uint32_t first = controller->first[index];
    ehci_qtd_t *end = &parts[(first + count) % PARTS];
    end->token = 0u;
    end->next_qtd = LINK_END;
    end->alt_next_qtd = LINK_END;
    for (uint32_t i = count; i-- > 0u;) {
        part_fill(&parts[(first + i) % PARTS], &parts[(first + i + 1u) % PARTS], &wanted[i]);
    }
    g_api->hal.cpu_memory_barrier();
    controller->first[index] = (first + count) % PARTS;
    return &parts[(first + count - 1u) % PARTS];
}

static bool queue_busy(const ehci_qh_t *queue, const ehci_qtd_t *last)
{
    return (last->token & TOKEN_ACTIVE) != 0u && (queue->token & TOKEN_HALTED) == 0u;
}

static bool part_good(const ehci_qtd_t *last)
{
    return (last->token & (TOKEN_ACTIVE | TOKEN_HALTED)) == 0u;
}

static void report_failure(controller_t *controller, uint32_t index, uint32_t endpoint,
                           const ehci_qtd_t *first, const ehci_qtd_t *last)
{
    static const char *const names[] = { "control", "bulk in", "bulk out" };
    const ehci_op_regs_t *registers = controller->registers;
    if (controller->failures == FAILURES_SHOWN_MAX) {
        return;
    }
    ++controller->failures;
    driver_log(g_api, "ehci", "%02x:%02x.%u: %s failed, device %u endpoint %u packet %u, first 0x%x, "
               "last 0x%x, queue 0x%x, command 0x%x, status 0x%x", controller->bus,
               controller->device, controller->function, names[index], endpoint & 0x7Fu,
               (endpoint >> 8) & 0xFu, (endpoint >> 16) & 0x7FFu, first->token, last->token,
               controller->schedule->queues[index].token, registers->usbcmd, registers->usbsts);
}

static bool queue_run(controller_t *controller, uint32_t index, uint32_t endpoint,
                      const part_t *wanted, uint32_t count, uint32_t timeout_ms,
                      uint32_t *out_left)
{
    const ehci_qh_t *queue = &controller->schedule->queues[index];
    const ehci_qtd_t *last = queue_begin(controller, index, endpoint, wanted, count);
    const uint32_t first = (controller->first[index] + PARTS - count) % PARTS;
    const uint64_t start = g_api->timer.monotonic_ns();
    uint64_t waited = 0u;
    while (queue_busy(queue, last) && waited < (uint64_t)timeout_ms * 1000000u) {
        if (waited < BUSY_WAIT_NS) {
            g_api->hal.cpu_pause();
        } else {
            ehci_delay_ms(1u);
        }
        waited = g_api->timer.monotonic_ns() - start;
    }
    if (!part_good(last)) {
        report_failure(controller, index, endpoint, &controller->schedule->parts[index][first], last);
        queue_reset(controller, index, endpoint);
        return false;
    }
    if (out_left != NULL) {
        *out_left = (last->token >> 16) & 0x7FFFu;
    }
    return true;
}

static void forget_interrupts(controller_t *controller, uint8_t address)
{
    for (uint32_t i = 0u; i < INTERRUPT_SLOTS; ++i) {
        interrupt_slot_t *slot = &controller->interrupts[i];
        if (slot->endpoint != 0u && (slot->endpoint & 0x7Fu) == address) {
            queue_reset(controller, QUEUE_INTERRUPT + i, slot->endpoint);
            *slot = (interrupt_slot_t){ 0 };
        }
    }
}

static bool control_transfer(uint8_t addr, uint8_t endpoint, uint16_t max_packet_size,
                             struct usb_device_request *req, void *data, uint32_t timeout_ms)
{
    controller_t *controller = controller_of(addr);
    if (controller == NULL) {
        return false;
    }
    const bool in = (req->bmRequestType & USB_REQ_DIR_IN) != 0u;
    part_t parts[3];
    uint32_t count = 0u;
    parts[count++] = (part_t){ TOKEN_SETUP, sizeof(*req), req };
    if (req->wLength != 0u && data != NULL) {
        parts[count++] = (part_t){ (in ? TOKEN_IN : TOKEN_OUT) | TOKEN_TOGGLE, req->wLength, data };
    }
    parts[count++] = (part_t){ (in ? TOKEN_OUT : TOKEN_IN) | TOKEN_TOGGLE, 0u, NULL };

    const bool good = queue_run(controller, QUEUE_CONTROL,
                                queue_endpoint(addr, endpoint, max_packet_size), parts, count,
                                timeout_ms != 0u ? timeout_ms : CONTROL_TIMEOUT_MS, NULL);
    if (good && req->bmRequestType == 0u && req->bRequest == USB_REQ_SET_ADDRESS) {
        g_address_controller[req->wValue & 0xFFu] = (uint8_t)(controller - g_controllers);
        forget_interrupts(controller, (uint8_t)req->wValue);
    }
    return good;
}

bool ehci_submit_control_timeout(uint8_t addr, uint8_t endpoint, uint16_t max_packet_size,
                                 struct usb_device_request *req, void *data, uint32_t timeout_ms)
{
    return usb_bounce_control(control_transfer, addr, endpoint, max_packet_size, req, data,
                              timeout_ms);
}

bool ehci_submit_control(uint8_t addr, uint8_t endpoint, uint16_t max_packet_size,
                         struct usb_device_request *req, void *data)
{
    return ehci_submit_control_timeout(addr, endpoint, max_packet_size, req, data, 0u);
}

static bool bulk_transfer(usb_bulk_part_t *part)
{
    controller_t *controller = controller_of(part->address);
    if (controller == NULL) {
        return false;
    }
    const part_t wanted = {
        (part->in ? TOKEN_IN : TOKEN_OUT) | (part->toggle ? TOKEN_TOGGLE : 0u),
        part->length, part->data
    };
    uint32_t left = 0u;
    if (!queue_run(controller, part->in ? QUEUE_BULK_IN : QUEUE_BULK_OUT,
                   queue_endpoint(part->address, part->endpoint, part->packet), &wanted, 1u,
                   BULK_TIMEOUT_MS, &left)) {
        return false;
    }
    part->moved = part->length - left;
    return true;
}

bool ehci_submit_bulk(uint8_t addr, uint8_t endpoint, uint16_t max_packet_size, uint8_t pid,
                      void *data, uint32_t length)
{
    return usb_bounce_bulk(bulk_transfer, PART_BYTES, addr, endpoint, max_packet_size, pid, data,
                           length);
}

static uint32_t interrupt_slot(controller_t *controller, uint32_t endpoint)
{
    uint32_t free_slot = INTERRUPT_SLOTS;
    for (uint32_t i = 0u; i < INTERRUPT_SLOTS; ++i) {
        const interrupt_slot_t *slot = &controller->interrupts[i];
        if (slot->endpoint == endpoint) {
            return i;
        }
        const uint32_t token = controller->schedule->queues[QUEUE_INTERRUPT + i].token;
        if (slot->endpoint == 0u || (token & TOKEN_HALTED) != 0u) {
            free_slot = i;
        }
    }
    if (free_slot != INTERRUPT_SLOTS) {
        controller->interrupts[free_slot] = (interrupt_slot_t){ .endpoint = endpoint };
    }
    return free_slot;
}

bool ehci_submit_interrupt_in(uint8_t addr, uint8_t endpoint, uint16_t max_packet_size,
                              void *data, uint16_t length)
{
    controller_t *controller = controller_of(addr);
    if (controller == NULL || data == NULL || length == 0u || length > REPORT_BYTES) {
        return false;
    }
    const uint32_t wanted_endpoint = queue_endpoint(addr, endpoint, max_packet_size);
    const uint32_t index = interrupt_slot(controller, wanted_endpoint);
    if (index == INTERRUPT_SLOTS) {
        return false;
    }
    interrupt_slot_t *slot = &controller->interrupts[index];
    const uint32_t queue = QUEUE_INTERRUPT + index;
    uint8_t *report = controller->schedule->reports[index];
    bool good = false;

    if (slot->waiting) {
        const ehci_qtd_t *last =
            &controller->schedule->parts[queue][(controller->first[queue] + PARTS - 1u) % PARTS];
        if (queue_busy(&controller->schedule->queues[queue], last)) {
            return false;
        }
        good = part_good(last);
        if (good) {
            g_api->memcpy(data, report, length);
            slot->toggle = !slot->toggle;
        } else {
            queue_reset(controller, queue, wanted_endpoint);
        }
    }

    g_api->memset(report, 0, REPORT_BYTES);
    const part_t wanted = { TOKEN_IN | (slot->toggle ? TOKEN_TOGGLE : 0u), length, report };
    (void)queue_begin(controller, queue, wanted_endpoint, &wanted, 1u);
    slot->waiting = true;
    return good;
}
