#include "Firmware.h"

#include <uacpi/kernel_api.h>

#include "Interfaces/MMIO.h"

#define NS_PER_MS 1000000ull
#define NS_PER_US 1000ull

typedef struct {
    uacpi_u32 units;
} semaphore_t;

typedef struct work_item {
    struct work_item *next;
    uacpi_work_handler handler;
    uacpi_handle context;
} work_item_t;

typedef struct {
    uacpi_interrupt_handler handler;
    uacpi_handle context;
    uint32_t line;
} line_t;

static volatile uint32_t g_work_lock;
static work_item_t *g_work_first;
static work_item_t *g_work_last;

void *memcpy(void *to, const void *from, size_t size)
{
    uint8_t *out = to;
    const uint8_t *in = from;
    for (size_t i = 0u; i < size; ++i) {
        ((volatile uint8_t *)out)[i] = in[i];
    }
    return to;
}

void *memmove(void *to, const void *from, size_t size)
{
    if ((uintptr_t)to <= (uintptr_t)from) {
        return memcpy(to, from, size);
    }
    for (size_t i = size; i > 0u; --i) {
        ((volatile uint8_t *)to)[i - 1u] = ((const uint8_t *)from)[i - 1u];
    }
    return to;
}

void *memset(void *to, int value, size_t size)
{
    for (size_t i = 0u; i < size; ++i) {
        ((volatile uint8_t *)to)[i] = (uint8_t)value;
    }
    return to;
}

int memcmp(const void *left, const void *right, size_t size)
{
    const uint8_t *a = left;
    const uint8_t *b = right;
    for (size_t i = 0u; i < size; ++i) {
        if (a[i] != b[i]) {
            return a[i] < b[i] ? -1 : 1;
        }
    }
    return 0;
}

void firmware_log(const char *text)
{
    g_api->dbg.write_string("[acpi] ");
    g_api->dbg.write_string(text);
    g_api->dbg.write_string("\n");
}

void firmware_log_number(const char *text, uint64_t number)
{
    g_api->dbg.write_string("[acpi] ");
    g_api->dbg.write_string(text);
    g_api->dbg.write_uint32((uint32_t)number);
    g_api->dbg.write_string("\n");
}

uacpi_status uacpi_kernel_get_rsdp(uacpi_phys_addr *out)
{
    *out = g_api->platform.acpi_root();
    return *out != 0u ? UACPI_STATUS_OK : UACPI_STATUS_NOT_FOUND;
}

void *uacpi_kernel_map(uacpi_phys_addr address, uacpi_size size)
{
    uint8_t *mapped = g_api->hw.map_mmio_range(address, size);
    return mapped != NULL ? mapped : UACPI_MAP_FAILED;
}

void uacpi_kernel_unmap(void *address, uacpi_size size)
{
    (void)address;
    (void)size;
}

void uacpi_kernel_log(uacpi_log_level level, const uacpi_char *text)
{
    (void)level;
    g_api->dbg.write_string("[acpi] ");
    g_api->dbg.write_string(text);
}

uint8_t uacpi_kernel_mmio_read8(void *address) { return mmio_read8(address); }
uint16_t uacpi_kernel_mmio_read16(void *address) { return mmio_read16(address); }
uint32_t uacpi_kernel_mmio_read32(void *address) { return mmio_read32(address); }
uacpi_u64 uacpi_kernel_mmio_read64(void *address) { return mmio_read64(address); }
void uacpi_kernel_mmio_write8(void *address, uint8_t value) { mmio_write8(address, value); }
void uacpi_kernel_mmio_write16(void *address, uint16_t value) { mmio_write16(address, value); }
void uacpi_kernel_mmio_write32(void *address, uint32_t value) { mmio_write32(address, value); }
void uacpi_kernel_mmio_write64(void *address, uacpi_u64 value) { mmio_write64(address, value); }

uacpi_status uacpi_kernel_pci_device_open(uacpi_pci_address address, uacpi_handle *out)
{
    if (address.segment != 0u) {
        return UACPI_STATUS_UNIMPLEMENTED;
    }
    *out = (uacpi_handle)(uintptr_t)(0x1000000u | (uint32_t)address.bus << 16 |
                                     (uint32_t)address.device << 8 | address.function);
    return UACPI_STATUS_OK;
}

void uacpi_kernel_pci_device_close(uacpi_handle device)
{
    (void)device;
}

static uint32_t pci_read(uacpi_handle device, uacpi_size offset)
{
    const uint32_t at = (uint32_t)(uintptr_t)device;
    return g_api->pci.read_config((uint8_t)(at >> 16), (uint8_t)(at >> 8), (uint8_t)at,
                                  (uint16_t)(offset & ~3u));
}

static void pci_write(uacpi_handle device, uacpi_size offset, uint32_t value, uint32_t mask)
{
    const uint32_t at = (uint32_t)(uintptr_t)device;
    const uint32_t shift = (uint32_t)(offset & 3u) * 8u;
    const uint32_t before = mask != UINT32_MAX ? pci_read(device, offset) : 0u;
    g_api->pci.write_config((uint8_t)(at >> 16), (uint8_t)(at >> 8), (uint8_t)at,
                            (uint16_t)(offset & ~3u),
                            (before & ~(mask << shift)) | (value & mask) << shift);
}

uacpi_status uacpi_kernel_pci_read8(uacpi_handle device, uacpi_size offset, uacpi_u8 *out)
{
    *out = (uint8_t)(pci_read(device, offset) >> (offset & 3u) * 8u);
    return UACPI_STATUS_OK;
}

uacpi_status uacpi_kernel_pci_read16(uacpi_handle device, uacpi_size offset, uacpi_u16 *out)
{
    *out = (uint16_t)(pci_read(device, offset) >> (offset & 2u) * 8u);
    return UACPI_STATUS_OK;
}

uacpi_status uacpi_kernel_pci_read32(uacpi_handle device, uacpi_size offset, uacpi_u32 *out)
{
    *out = pci_read(device, offset);
    return UACPI_STATUS_OK;
}

uacpi_status uacpi_kernel_pci_write8(uacpi_handle device, uacpi_size offset, uacpi_u8 value)
{
    pci_write(device, offset, value, 0xFFu);
    return UACPI_STATUS_OK;
}

uacpi_status uacpi_kernel_pci_write16(uacpi_handle device, uacpi_size offset, uacpi_u16 value)
{
    pci_write(device, offset & ~(uacpi_size)1u, value, 0xFFFFu);
    return UACPI_STATUS_OK;
}

uacpi_status uacpi_kernel_pci_write32(uacpi_handle device, uacpi_size offset, uacpi_u32 value)
{
    pci_write(device, offset & ~(uacpi_size)3u, value, UINT32_MAX);
    return UACPI_STATUS_OK;
}

uacpi_status uacpi_kernel_io_map(uacpi_io_addr base, uacpi_size size, uacpi_handle *out)
{
#if defined(__x86_64__)
    if (base > 0xFFFFu || size > 0x10000u - base) {
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
    *out = (uacpi_handle)(uintptr_t)(base | 0x10000u);
    return UACPI_STATUS_OK;
#else
    (void)base;
    (void)size;
    (void)out;
    return UACPI_STATUS_UNIMPLEMENTED;
#endif
}

void uacpi_kernel_io_unmap(uacpi_handle handle)
{
    (void)handle;
}

static uint16_t io_port(uacpi_handle handle, uacpi_size offset)
{
    return (uint16_t)((uintptr_t)handle + offset);
}

uacpi_status uacpi_kernel_io_read8(uacpi_handle handle, uacpi_size offset, uacpi_u8 *out)
{
    *out = g_api->hal.io_in8(io_port(handle, offset));
    return UACPI_STATUS_OK;
}

uacpi_status uacpi_kernel_io_read16(uacpi_handle handle, uacpi_size offset, uacpi_u16 *out)
{
    *out = g_api->hal.io_in16(io_port(handle, offset));
    return UACPI_STATUS_OK;
}

uacpi_status uacpi_kernel_io_read32(uacpi_handle handle, uacpi_size offset, uacpi_u32 *out)
{
    *out = g_api->hal.io_in32(io_port(handle, offset));
    return UACPI_STATUS_OK;
}

uacpi_status uacpi_kernel_io_write8(uacpi_handle handle, uacpi_size offset, uacpi_u8 value)
{
    g_api->hal.io_out8(io_port(handle, offset), value);
    return UACPI_STATUS_OK;
}

uacpi_status uacpi_kernel_io_write16(uacpi_handle handle, uacpi_size offset, uacpi_u16 value)
{
    g_api->hal.io_out16(io_port(handle, offset), value);
    return UACPI_STATUS_OK;
}

uacpi_status uacpi_kernel_io_write32(uacpi_handle handle, uacpi_size offset, uacpi_u32 value)
{
    g_api->hal.io_out32(io_port(handle, offset), value);
    return UACPI_STATUS_OK;
}

void *uacpi_kernel_alloc(uacpi_size size)
{
    return g_api->mem.malloc(size);
}

void uacpi_kernel_free(void *memory)
{
    if (memory != NULL) {
        g_api->mem.free(memory);
    }
}

uacpi_u64 uacpi_kernel_get_nanoseconds_since_boot(void)
{
    return g_api->timer.monotonic_ns();
}

void uacpi_kernel_stall(uacpi_u8 microseconds)
{
    const uint64_t end = g_api->timer.monotonic_ns() + microseconds * NS_PER_US;
    while (g_api->timer.monotonic_ns() < end) {
        g_api->hal.cpu_pause();
    }
}

void uacpi_kernel_sleep(uacpi_u64 milliseconds)
{
    const uint64_t end = g_api->timer.monotonic_ns() + milliseconds * NS_PER_MS;
    for (uint64_t now = g_api->timer.monotonic_ns(); now < end;
         now = g_api->timer.monotonic_ns()) {
        g_api->platform.sleep_in_place((uint32_t)((end - now + NS_PER_MS - 1u) / NS_PER_MS));
    }
}

uacpi_handle uacpi_kernel_create_semaphore(uacpi_u32 units)
{
    semaphore_t *semaphore = g_api->mem.malloc(sizeof(*semaphore));
    if (semaphore != NULL) {
        semaphore->units = units;
    }
    return semaphore;
}

void uacpi_kernel_free_semaphore(uacpi_handle handle)
{
    g_api->mem.free(handle);
}

static bool semaphore_take(semaphore_t *semaphore)
{
    uint32_t units = __atomic_load_n(&semaphore->units, __ATOMIC_RELAXED);
    while (units != 0u) {
        if (__atomic_compare_exchange_n(&semaphore->units, &units, units - 1u, false,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return true;
        }
    }
    return false;
}

uacpi_status uacpi_kernel_wait_for_semaphore(uacpi_handle handle, uacpi_u16 timeout)
{
    const uint64_t end = g_api->timer.monotonic_ns() + timeout * NS_PER_MS;
    while (!semaphore_take(handle)) {
        if (timeout != 0xFFFFu && g_api->timer.monotonic_ns() >= end) {
            return UACPI_STATUS_TIMEOUT;
        }
        g_api->platform.sleep_in_place(1u);
    }
    return UACPI_STATUS_OK;
}

void uacpi_kernel_signal_semaphore(uacpi_handle handle)
{
    __atomic_add_fetch(&((semaphore_t *)handle)->units, 1u, __ATOMIC_RELEASE);
}

uacpi_thread_id uacpi_kernel_get_thread_id(void)
{
    return (uacpi_thread_id)(uintptr_t)(uint32_t)(g_api->platform.current_task() + 1);
}

uacpi_interrupt_state uacpi_kernel_disable_interrupts(void)
{
    return (uacpi_interrupt_state)g_api->hal.cpu_save_interrupts();
}

void uacpi_kernel_restore_interrupts(uacpi_interrupt_state state)
{
    g_api->hal.cpu_restore_interrupts(state);
}

uacpi_status uacpi_kernel_handle_firmware_request(uacpi_firmware_request *request)
{
    if (request->type == UACPI_FIRMWARE_REQUEST_TYPE_FATAL) {
        firmware_log("the firmware reports a fatal error");
    }
    return UACPI_STATUS_OK;
}

static void line_fired(void *context)
{
    const line_t *line = context;
    (void)line->handler(line->context);
}

uacpi_status uacpi_kernel_install_interrupt_handler(uacpi_u32 irq, uacpi_interrupt_handler handler,
                                                    uacpi_handle context, uacpi_handle *out)
{
    line_t *line = g_api->mem.malloc(sizeof(*line));
    if (line == NULL) {
        return UACPI_STATUS_OUT_OF_MEMORY;
    }
    bool level = true;
    bool active_low = true;
    *line = (line_t){ .handler = handler, .context = context, .line = irq };
    (void)g_api->platform.legacy_line(irq, &line->line, &level, &active_low);
    if (!g_api->platform.connect_line(line->line, level, active_low, line_fired, line)) {
        g_api->mem.free(line);
        return UACPI_STATUS_INTERNAL_ERROR;
    }
    *out = line;
    return UACPI_STATUS_OK;
}

uacpi_status uacpi_kernel_uninstall_interrupt_handler(uacpi_interrupt_handler handler,
                                                      uacpi_handle handle)
{
    (void)handler;
    line_t *line = handle;
    g_api->platform.disconnect_line(line->line);
    return UACPI_STATUS_OK;
}

uacpi_handle uacpi_kernel_create_spinlock(void)
{
    uint32_t *lock = g_api->mem.malloc(sizeof(*lock));
    if (lock != NULL) {
        *lock = 0u;
    }
    return lock;
}

void uacpi_kernel_free_spinlock(uacpi_handle handle)
{
    g_api->mem.free(handle);
}

uacpi_cpu_flags uacpi_kernel_lock_spinlock(uacpi_handle handle)
{
    volatile uint32_t *lock = handle;
    const uint64_t state = g_api->hal.cpu_save_interrupts();
    while (__atomic_exchange_n(lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        g_api->hal.cpu_pause();
    }
    return (uacpi_cpu_flags)state;
}

void uacpi_kernel_unlock_spinlock(uacpi_handle handle, uacpi_cpu_flags state)
{
    __atomic_store_n((volatile uint32_t *)handle, 0u, __ATOMIC_RELEASE);
    g_api->hal.cpu_restore_interrupts(state);
}

uacpi_handle uacpi_kernel_create_work_item(void)
{
    work_item_t *item = g_api->mem.malloc(sizeof(*item));
    if (item != NULL) {
        *item = (work_item_t){ 0 };
    }
    return item;
}

void uacpi_kernel_free_work_item(uacpi_handle item)
{
    uacpi_kernel_free(item);
}

void uacpi_kernel_schedule_work(uacpi_work_type type, uacpi_handle handle,
                                uacpi_work_handler handler, uacpi_handle context)
{
    (void)type;
    work_item_t *item = handle;
    *item = (work_item_t){ .handler = handler, .context = context };
    const uacpi_cpu_flags state = uacpi_kernel_lock_spinlock((uacpi_handle)(uintptr_t)&g_work_lock);
    if (g_work_last != NULL) {
        g_work_last->next = item;
    } else {
        g_work_first = item;
    }
    g_work_last = item;
    uacpi_kernel_unlock_spinlock((uacpi_handle)(uintptr_t)&g_work_lock, state);
    g_api->platform.power_work_ready();
}

bool host_work_waits(void)
{
    return __atomic_load_n(&g_work_first, __ATOMIC_ACQUIRE) != NULL;
}

void host_run_work(void)
{
    for (;;) {
        const uacpi_cpu_flags state =
            uacpi_kernel_lock_spinlock((uacpi_handle)(uintptr_t)&g_work_lock);
        const work_item_t *item = g_work_first;
        const work_item_t work = item != NULL ? *item : (work_item_t){ 0 };
        g_work_first = work.next;
        if (work.next == NULL) {
            g_work_last = NULL;
        }
        uacpi_kernel_unlock_spinlock((uacpi_handle)(uintptr_t)&g_work_lock, state);
        if (item == NULL) {
            return;
        }
        work.handler(work.context);
    }
}

uacpi_status uacpi_kernel_wait_for_work_completion(void)
{
    host_run_work();
    return UACPI_STATUS_OK;
}

bool firmware_number(uacpi_namespace_node *node, const char *name, uint64_t *out)
{
    uacpi_u64 value = 0u;
    if (uacpi_eval_simple_integer(node, name, &value) != UACPI_STATUS_OK) {
        return false;
    }
    *out = value;
    return true;
}

void firmware_copy_name(uacpi_namespace_node *node, char *out, uint32_t capacity)
{
    const uacpi_object_name name = uacpi_namespace_node_name(node);
    uint32_t length = 0u;
    while (length < 4u && length + 1u < capacity && name.text[length] != '\0') {
        out[length] = name.text[length];
        ++length;
    }
    while (length > 0u && out[length - 1u] == '_') {
        --length;
    }
    out[length] = '\0';
}
