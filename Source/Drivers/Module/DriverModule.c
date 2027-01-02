#include "DriverModule.h"
#include "InterruptManager.h"
#include "Kernel/Config.h"
#include "Core/Hardening/BootTrust.h"
#include "Core/Hardening/Iommu.h"
#include "Core/Sync/Spinlock.h"

#include "Drivers/Module/PCI.h"
#include "Core/ELF/ELF_Loader.h"
#include "Core/Power/PowerManager.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessScheduler.h"
#include "Core/Random/Random.h"
#include "Platform/ACPI/ACPI.h"
#include "Core/VFS/VFS.h"
#include "BusRegistry.h"
#include "IPC/PnP_Notifications.h"
#include "Platform/IO/IO.h"
#include "MemoryManagement/DMA_Memory.h"
#include "MemoryManagement/Memory.h"
#include "MMU/Paging.h"
#include "Debug/Serial/Serial.h"
#include "Debug/Log/KernelLog.h"
#include "Core/Timer/Timer.h"
#include "Core/Syscall/Syscall_Clock.h"
#include "Network/Network.h"
#include "Interfaces/HAL_CPU.h"
#include "Interfaces/HAL_IO.h"
#include "Interfaces/MMIO.h"
#include "SMP/SMP.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void timer_msleep(uint32_t ms)
{
    timer_apic_sleep_ms(ms);
}

static void driver_module_pnp_notify(const pnp_event_t *event)
{
    pnp_notifications_publish(event);
}

typedef struct {
    volatile uint32_t signaled;
} driver_event_impl_t;

#define MMIO_FIRST_PAGE_BYTES 4096u

static void *driver_map_mmio_range(uint64_t phys_addr, size_t size)
{
    if (size == 0u) {
        return NULL;
    }
    const uint64_t chunk_size = hal_arch_get_mmio_mapping_granule();
    if (chunk_size == 0u || (chunk_size & (chunk_size - 1u)) != 0u) {
        return NULL;
    }
    uint64_t first_base = phys_addr & ~(chunk_size - 1u);
    uint64_t last_addr = phys_addr + (uint64_t)size - 1u;
    if (last_addr < phys_addr) {
        return NULL;
    }
    uint8_t *first = NULL;
    for (uint64_t base = first_base;; base += chunk_size) {
        const uint64_t not_null = base == 0u ? MMIO_FIRST_PAGE_BYTES : 0u;
        uint8_t *mapped = (uint8_t *)map_mmio_virt(base + not_null);
        if (mapped == NULL) {
            return NULL;
        }
        mapped -= not_null;
        if (base == first_base) {
            first = mapped;
        } else if (mapped != first + (base - first_base)) {
            return NULL;
        }
        if (base + chunk_size - 1u >= last_addr) {
            break;
        }
    }
    return first + (phys_addr - first_base);
}

static void *driver_map_mmio_wc_range(uint64_t phys_addr, size_t size)
{
    if (size == 0u) {
        return NULL;
    }
    const uint64_t chunk_size = hal_arch_get_mmio_mapping_granule();
    if (chunk_size == 0u || (chunk_size & (chunk_size - 1u)) != 0u) {
        return NULL;
    }
    uint64_t first_base = phys_addr & ~(chunk_size - 1u);
    uint64_t last_addr = phys_addr + (uint64_t)size - 1u;
    if (last_addr < phys_addr) {
        return NULL;
    }
    uint8_t *first = NULL;
    for (uint64_t base = first_base;; base += chunk_size) {
        uint8_t *mapped = (uint8_t *)map_mmio_wc_virt(base);
        if (mapped == NULL) {
            return NULL;
        }
        if (first == NULL) {
            first = mapped;
        } else if (mapped != first + (base - first_base)) {
            return NULL;
        }
        if (base + chunk_size - 1u >= last_addr) {
            break;
        }
    }
    return first + (phys_addr - first_base);
}

static void *driver_private_pages(size_t pages, uint64_t *address)
{
    void *memory = pmm_alloc_pages(pages);
    if (memory != NULL) {
        memset(memory, 0, pages * PAGE_SIZE);
        *address = virt_to_phys(memory);
    }
    return memory;
}

static uint32_t driver_pci_get_device_count(void)
{
    return pci_get_device_count();
}

static bool driver_pci_get_device(uint32_t index,
                                  driver_pci_device_t *out_device)
{
    const pci_device_t *device = pci_get_device(index);
    if (device == NULL || out_device == NULL) {
        return false;
    }
    out_device->bus = device->bus;
    out_device->device = device->device;
    out_device->function = device->func;
    out_device->class_code = device->class_code;
    out_device->subclass = device->subclass;
    out_device->prog_if = device->prog_if;
    out_device->revision = device->revision;
    out_device->vendor_id = device->vendor_id;
    out_device->device_id = device->device_id;
    out_device->interrupt_line = device->interrupt_line;
    out_device->interrupt_pin = device->interrupt_pin;
    return true;
}

static uint32_t driver_pci_read_config(uint8_t bus, uint8_t device,
                                       uint8_t function, uint16_t offset)
{
    if (offset > 0xFCu) {
        return 0xFFFFFFFFu;
    }
    return pci_read_config(bus, device, function, (uint8_t)offset);
}

static void driver_pci_write_config(uint8_t bus, uint8_t device,
                                    uint8_t function, uint16_t offset,
                                    uint32_t value)
{
    if (offset <= 0xFCu) {
        pci_write_config(bus, device, function, (uint8_t)offset, value);
    }
}

static bool driver_pci_get_bar(uint8_t bus, uint8_t device, uint8_t function,
                               uint8_t bar_index, driver_pci_bar_t *out_bar)
{
    pci_bar_info_t bar;
    if (out_bar == NULL ||
        !pci_get_bar_info(bus, device, function, bar_index, &bar)) {
        return false;
    }
    out_bar->address = bar.address;
    out_bar->size = bar.size;
    out_bar->is_io = bar.is_io ? 1u : 0u;
    out_bar->is_64bit = bar.is_64bit ? 1u : 0u;
    out_bar->prefetchable = bar.prefetchable ? 1u : 0u;
    out_bar->reserved = 0u;
    return true;
}

static bool driver_pci_enable_bus_master(uint8_t bus, uint8_t device,
                                         uint8_t function)
{
    uint32_t command = pci_read_config(bus, device, function, 0x04u);
    if (command == 0xFFFFFFFFu) {
        return false;
    }
    command |= (1u << 2u) | (1u << 1u);
    pci_write_config(bus, device, function, 0x04u, command);
    return true;
}

static void frames_waiting(void)
{
    network_stack_schedule_poll();
    process_scheduler_kick_idle_cpu();
}

static int32_t driver_pci_enable_msix(uint8_t bus, uint8_t device,
                                      uint8_t function,
                                      uint32_t requested_vectors,
                                      uint32_t *out_vectors)
{
    if (requested_vectors == 0u || out_vectors == NULL) {
        return -1;
    }
    int32_t cap = pci_find_capability(bus, device, function, 0x11u);
    if (cap < 0) {
        return -1;
    }
    uint32_t header = pci_read_config(bus, device, function,
                                      (uint8_t)cap);
    uint32_t available = ((header >> 16u) & 0x7FFu) + 1u;
    uint32_t count = requested_vectors < available ?
                     requested_vectors : available;
    uint32_t table = pci_read_config(bus, device, function,
                                     (uint8_t)(cap + 4));
    uint8_t bir = (uint8_t)(table & 0x7u);
    uint32_t table_offset = table & ~0x7u;
    pci_bar_info_t bar;
    if (!pci_get_bar_info(bus, device, function, bir, &bar) ||
        bar.is_io || table_offset >= bar.size ||
        (uint64_t)count * 16u > bar.size - table_offset) {
        return -1;
    }
    volatile uint32_t *entries =
        (volatile uint32_t *)driver_map_mmio_range(
            bar.address + table_offset, (size_t)count * 16u);
    if (entries == NULL) {
        return -1;
    }

    header |= (1u << 30u);
    pci_write_config(bus, device, function, (uint8_t)cap, header);
    uint32_t allocated = 0u;
    for (; allocated < count; ++allocated) {
        int32_t vector = interrupt_manager_allocate_vector();
        if (vector < 0) {
            break;
        }
        uint64_t address = 0u;
        uint32_t data = 0u;
        if (!interrupt_manager_message((uint32_t)vector, &address, &data)) {
            interrupt_manager_free_vector((uint32_t)vector);
            break;
        }
        out_vectors[allocated] = (uint32_t)vector;
        volatile uint32_t *entry = &entries[allocated * 4u];
        mmio_write32(&entry[3], 1u);
        mmio_write32(&entry[0], (uint32_t)address);
        mmio_write32(&entry[1], (uint32_t)(address >> 32));
        mmio_write32(&entry[2], data);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        mmio_write32(&entry[3], 0u);
    }
    if (allocated == 0u) {
        header &= ~(1u << 30u);
        pci_write_config(bus, device, function, (uint8_t)cap, header);
        return -1;
    }
    header &= ~(1u << 30u);
    header |= (1u << 31u);
    pci_write_config(bus, device, function, (uint8_t)cap, header);
    klog("irq", "PCI %02x:%02x.%u uses %u of %u message interrupts, first vector %u", bus, device,
         function, allocated, available, out_vectors[0]);
    return (int32_t)allocated;
}

static void driver_pci_disable_msix(uint8_t bus, uint8_t device,
                                    uint8_t function,
                                    const uint32_t *vectors,
                                    uint32_t vector_count)
{
    int32_t cap = pci_find_capability(bus, device, function, 0x11u);
    if (cap >= 0) {
        uint32_t header = pci_read_config(bus, device, function,
                                          (uint8_t)cap);
        header &= ~(1u << 31u);
        header |= (1u << 30u);
        pci_write_config(bus, device, function, (uint8_t)cap, header);
    }
    if (vectors != NULL) {
        for (uint32_t i = 0u; i < vector_count; ++i) {
            interrupt_manager_free_vector(vectors[i]);
        }
    }
}

static void *driver_event_create(void)
{
    driver_event_impl_t *event = malloc(sizeof(*event));
    if (event != NULL) {
        event->signaled = 0u;
    }
    return event;
}

static void driver_event_destroy(void *opaque)
{
    free(opaque);
}

static void driver_event_reset(void *opaque)
{
    driver_event_impl_t *event = (driver_event_impl_t *)opaque;
    if (event != NULL) {
        __atomic_store_n(&event->signaled, 0u, __ATOMIC_RELEASE);
    }
}

static void driver_event_signal(void *opaque)
{
    driver_event_impl_t *event = (driver_event_impl_t *)opaque;
    if (event != NULL) {
        __atomic_store_n(&event->signaled, 1u, __ATOMIC_RELEASE);
    }
}

static bool driver_event_wait(void *opaque, uint32_t timeout_ms)
{
    driver_event_impl_t *event = (driver_event_impl_t *)opaque;
    if (event == NULL) {
        return false;
    }
    uint64_t start = timer_monotonic_ns();
    uint64_t timeout_ns = (uint64_t)timeout_ms * 1000000ULL;
    for (;;) {
        if (__atomic_exchange_n(&event->signaled, 0u,
                                __ATOMIC_ACQ_REL) != 0u) {
            return true;
        }
        if (timeout_ms == 0u) {
            return false;
        }
        if (timeout_ms != UINT32_MAX &&
            timer_monotonic_ns() - start >= timeout_ns) {
            return false;
        }
        hal_cpu_pause();
    }
}

typedef struct {
    uint8_t present;
    uint8_t loaded;
    uint8_t activating;
    uint8_t failure_logged;
    char name[LOADED_FILE_NAME_MAX];
    const void *file_data;
    uint64_t file_size;
    uint64_t entry;
    void *vtable;
    const driver_module_descriptor_t *descriptor;
    void *load_base;
    uint32_t load_page_count;
    device_type_t kind;
} module_state_t;

#if OS_CONFIG_DRIVER_MODULE_MAX_COUNT < MAX_LOADED_FILES
#error "OS_CONFIG_DRIVER_MODULE_MAX_COUNT must be >= MAX_LOADED_FILES (boot-preloaded modules must fit)"
#endif

static module_state_t g_modules[OS_CONFIG_DRIVER_MODULE_MAX_COUNT];
static uint32_t g_module_count = 0;
static uint8_t g_critical_init_done = 0u;
static uint8_t g_deferred_init_done = 0u;

static spinlock_t g_modules_lock;

#define WORKERS_MAX 8u

typedef struct {
    void (*entry)(void *argument);
    void *argument;
    const char *name;
} worker_request_t;

static worker_request_t g_workers[WORKERS_MAX];
static uint32_t g_worker_count;
static bool g_workers_started;

static bool driver_ask_for_worker(void (*entry)(void *argument), void *argument, const char *name)
{
    if (g_workers_started || g_worker_count == WORKERS_MAX) {
        return false;
    }
    g_workers[g_worker_count++] = (worker_request_t){ entry, argument, name };
    return true;
}

void driver_module_start_workers(void)
{
    g_workers_started = true;
    for (uint32_t i = 0u; i < g_worker_count; ++i) {
        const worker_request_t *worker = &g_workers[i];
        if (process_start_worker(worker->entry, worker->argument, worker->name) < 0) {
            klog("driver", "the worker %s cannot be started", worker->name);
        }
    }
}

static bool driver_disk_info(uint32_t index, uint32_t *sector_size,
                             uint64_t *total_bytes, uint32_t *flags)
{
    io_disk_info_t info;
    if (!disk_get_info(index, &info)) {
        return false;
    }
    if (sector_size != NULL) {
        *sector_size = info.sector_size != 0u ? info.sector_size : 512u;
    }
    if (total_bytes != NULL) {
        *total_bytes = info.total_bytes;
    }
    if (flags != NULL) {
        *flags = ((info.flags & IO_DISK_FLAG_BOOT) ? DRIVER_DISK_FLAG_BOOT : 0u) |
                 ((info.flags & IO_DISK_FLAG_WRITABLE) ? DRIVER_DISK_FLAG_WRITABLE : 0u);
    }
    return true;
}

static const driver_binary_t g_driver_api = {
    .version_major = DRIVER_API_VERSION_MAJOR,
    .version_minor = DRIVER_API_VERSION_MINOR,
    .timer = {
        .msleep = timer_msleep,
        .hz = timer_hz,
        .ticks = timer_ticks,
        .monotonic_ns = timer_monotonic_ns,
        .realtime_ns = clock_realtime_ns,
    },
    .mem = {
        .malloc = malloc,
        .free = free,
        .dma_alloc = dma_alloc,
        .dma_free = dma_free,
        .virt_to_phys = virt_to_phys,
        .memset = memset,
        .memcpy = memcpy,
        .dma_alloc_ex = dma_alloc_ex,
    },
    .io = {
        .inb = inb,
        .outb = outb,
        .inl = inl,
        .outl = outl,
    },
    .hw = {
        .disk_read = disk_read,
        .disk_write = disk_write,
        .disk_get_partition_lba = disk_get_partition_lba,
        .pci_read_config = pci_read_config,
        .pci_write_config = pci_write_config,
        .map_mmio_virt = map_mmio_virt,
        .map_mmio_range = driver_map_mmio_range,
        .map_mmio_wc_range = driver_map_mmio_wc_range,
    },
    .dbg = {
        .write_char = serial_write_char,
        .write_string = serial_write_string,
        .write_uint32 = serial_write_uint32,
    },
    .hal = {
        .cpu_halt = hal_cpu_halt,
        .cpu_pause = hal_cpu_pause,

        .cpu_enable_interrupts = hal_cpu_enable_interrupts,
        .cpu_disable_interrupts = hal_cpu_disable_interrupts,
        .cpu_save_interrupts = hal_cpu_save_interrupts,
        .cpu_restore_interrupts = hal_cpu_restore_interrupts,

        .cpu_memory_barrier = hal_cpu_memory_barrier,

        .arch_switch_stack = hal_arch_switch_stack,

        .cpu_save_fpu = hal_cpu_save_fpu,
        .cpu_restore_fpu = hal_cpu_restore_fpu,

        .io_out8 = hal_io_out8,
        .io_in8 = hal_io_in8,
        .io_out16 = hal_io_out16,
        .io_in16 = hal_io_in16,
        .io_out32 = hal_io_out32,
        .io_in32 = hal_io_in32,
        .io_outsw = hal_io_outsw,
    },
    .pci = {
        .get_device_count = driver_pci_get_device_count,
        .get_device = driver_pci_get_device,
        .read_config = driver_pci_read_config,
        .write_config = driver_pci_write_config,
        .get_bar = driver_pci_get_bar,
        .find_capability = pci_find_capability,
        .enable_bus_master = driver_pci_enable_bus_master,
        .enable_msix = driver_pci_enable_msix,
        .disable_msix = driver_pci_disable_msix,
        .register_irq = interrupt_manager_register,
        .unregister_irq = interrupt_manager_unregister,
    },
    .event = {
        .create = driver_event_create,
        .destroy = driver_event_destroy,
        .reset = driver_event_reset,
        .signal = driver_event_signal,
        .wait = driver_event_wait,
    },
    .system = {
        .cpu_count = smp_get_cpu_count,
        .current_cpu = smp_get_current_cpu_id,
    },
    .fs = {
        .find_file = vfs_find_file,
        .read_at = vfs_read_at,
        .get_file_size = vfs_get_file_size,
        .close_file = vfs_close_file,
    },
    .bus = {
        .report_device = bus_registry_report_device,
        .report_device_removed = bus_registry_report_device_removed,
        .register_device = driver_manager_attach,
        .unregister_device = driver_manager_detach,
    },
    .timer_msleep = timer_msleep,
    .timer_hz = timer_hz,
    .timer_ticks = timer_ticks,
    .malloc = malloc,
    .free = free,
    .dma_alloc = dma_alloc,
    .dma_free = dma_free,
    .virt_to_phys = virt_to_phys,
    .memset = memset,
    .memcpy = memcpy,
    .inb = inb,
    .outb = outb,
    .inl = inl,
    .outl = outl,
    .disk_read = disk_read,
    .disk_write = disk_write,
    .disk_get_partition_lba = disk_get_partition_lba,
    .pci_read_config = pci_read_config,
    .pci_write_config = pci_write_config,
    .map_mmio_virt = map_mmio_virt,
    .serial_write_char = serial_write_char,
    .serial_write_string = serial_write_string,
    .serial_write_uint32 = serial_write_uint32,
    .pnp_notify = driver_module_pnp_notify,
    .disk = {
        .count = disk_get_count,
        .info = driver_disk_info,
        .read = disk_read_on,
        .write = disk_write_on,
    },
    .platform = {
        .acpi_root = acpi_root,
        .legacy_line = acpi_legacy_line,
        .connect_line = interrupt_manager_connect_line,
        .disconnect_line = interrupt_manager_disconnect_line,
        .mask_line = interrupt_manager_mask_line,
        .unmask_line = interrupt_manager_unmask_line,
        .sleep_in_place = power_sleep_in_place,
        .current_task = process_get_current_tid,
        .power_work_ready = power_work_ready,
        .power_event = power_event,
        .acpi_table = acpi_table,
        .acpi_memory = power_device_memory,
        .private_pages = driver_private_pages,
        .device_pages = device_pages_alloc,
        .device_pages_free = device_pages_free,
        .frames_waiting = frames_waiting,
        .random_bytes = kernel_random_bytes,
    },
    .log = klog,
    .service = {
        .start_worker = driver_ask_for_worker,
        .i2c_hid_device = power_i2c_hid_device,
    },
};

static const char *driver_kind_name(device_type_t kind)
{
    static const char *const names[] = {
        [DEVICE_TYPE_UNKNOWN] = "unknown",
        [DEVICE_TYPE_PCI] = "PCI bus",
        [DEVICE_TYPE_DISPLAY] = "display",
        [DEVICE_TYPE_INPUT] = "input",
        [DEVICE_TYPE_USB] = "USB bus",
        [DEVICE_TYPE_NIC] = "network card",
        [DEVICE_TYPE_BLOCK] = "disk",
        [DEVICE_TYPE_AUDIO] = "sound",
        [DEVICE_TYPE_FILESYSTEM] = "file system",
        [DEVICE_TYPE_SERIAL] = "serial port",
        [DEVICE_TYPE_PLATFORM] = "platform",
        [DEVICE_TYPE_NET_PROTOCOL] = "network protocol",
        [DEVICE_TYPE_RTC] = "clock",
        [DEVICE_TYPE_POWER] = "power",
        [DEVICE_TYPE_TPM] = "TPM",
        [DEVICE_TYPE_IOMMU] = "IOMMU",
    };
    return (uint32_t)kind < sizeof(names) / sizeof(names[0]) ? names[kind] : names[0];
}

static void driver_module_report_failure(module_state_t *state, const char *reason)
{
    if (state->failure_logged == 0u) {
        state->failure_logged = 1u;
        klog("driver", "%s: not started, %s", state->name, reason);
    }
}

static module_state_t *driver_module_find_state(const char *name)
{
    if (name == NULL || name[0] == '\0') {
        return NULL;
    }

    for (uint32_t i = 0; i < g_module_count; ++i) {
        if (g_modules[i].present != 0u && strcasecmp(g_modules[i].name, name) == 0) {
            return &g_modules[i];
        }
    }

    return NULL;
}

bool driver_module_manager_register_from_memory(const char *name, const void *data, uint32_t size)
{
    if (name == NULL || name[0] == '\0' || data == NULL || size == 0u) {
        return false;
    }

    void *kernel_buf = malloc((size_t)size);
    if (kernel_buf == NULL) {
        return false;
    }
    memcpy(kernel_buf, data, (size_t)size);

    spinlock_lock(&g_modules_lock);

    if (driver_module_find_state(name) != NULL) {

        spinlock_unlock(&g_modules_lock);
        free(kernel_buf);
        return true;
    }
    if (g_module_count >= OS_CONFIG_DRIVER_MODULE_MAX_COUNT) {
        spinlock_unlock(&g_modules_lock);
        free(kernel_buf);
        return false;
    }

    module_state_t *state = &g_modules[g_module_count];
    memset(state, 0, sizeof(*state));
    state->present = 1u;
    state->file_data = kernel_buf;
    state->file_size = size;
    state->kind = DEVICE_TYPE_UNKNOWN;
    strncpy(state->name, name, LOADED_FILE_NAME_MAX - 1u);
    state->name[LOADED_FILE_NAME_MAX - 1u] = '\0';
    ++g_module_count;

    spinlock_unlock(&g_modules_lock);
    klog("driver", "%s: %u KiB in memory", name, size / 1024u);
    return true;
}

void driver_module_manager_init(const BOOT_INFO *boot_info)
{
    driver_manager_init();
    spinlock_init(&g_modules_lock);

    spinlock_lock(&g_modules_lock);
    g_module_count = 0;
    g_critical_init_done = 0u;
    g_deferred_init_done = 0u;

    for (uint32_t i = 0; i < OS_CONFIG_DRIVER_MODULE_MAX_COUNT; ++i) {
        g_modules[i].present = 0u;
        g_modules[i].loaded = 0u;
        g_modules[i].activating = 0u;
        g_modules[i].file_data = NULL;
        g_modules[i].file_size = 0u;
        g_modules[i].entry = 0u;
        g_modules[i].vtable = NULL;
        g_modules[i].descriptor = NULL;
        g_modules[i].load_base = NULL;
        g_modules[i].load_page_count = 0u;
        g_modules[i].kind = DEVICE_TYPE_UNKNOWN;
        g_modules[i].name[0] = '\0';
    }
    spinlock_unlock(&g_modules_lock);

    if (boot_info == NULL) {
        return;
    }

    klog("driver", "driver interface %u.%u, room for %u modules", DRIVER_API_VERSION_MAJOR,
         DRIVER_API_VERSION_MINOR, OS_CONFIG_DRIVER_MODULE_MAX_COUNT);
    uint64_t nfiles = (uint64_t)boot_info->LoadedFileCount;
    if (nfiles > (uint64_t)MAX_LOADED_FILES) {
        nfiles = (uint64_t)MAX_LOADED_FILES;
    }

    for (uint64_t i = 0; i < nfiles; ++i) {
        const LOADED_FILE *file = &boot_info->LoadedFiles[i];
        if (file->PhysAddr == 0u || file->Size == 0u || file->Name[0] == '\0') {
            continue;
        }

        const void *src_ptr = (const void *)(uintptr_t)file->PhysAddr;
        if (file->PhysAddr >= (1ULL << 32)) {
            src_ptr = map_mmio_virt(file->PhysAddr);
            if (src_ptr == NULL) {
                continue;
            }
        }

        (void)driver_module_manager_register_from_memory(file->Name, src_ptr, (uint32_t)file->Size);
    }
}

const driver_binary_t *driver_module_manager_kernel_api(void)
{
    return &g_driver_api;
}

bool driver_module_manager_load_by_name(const char *name,
                                        uint64_t max_file_size,
                                        uint64_t max_image_size,
                                        uint64_t *entry_out)
{
    if (entry_out == NULL || name == NULL || name[0] == '\0' ||
        max_file_size == 0u || max_image_size == 0u) {
        return false;
    }

    module_state_t *state = driver_module_find_state(name);
    if (state == NULL || state->file_data == NULL || state->file_size == 0u) {
        return false;
    }

    if (state->loaded != 0u) {
        *entry_out = state->entry;
        return true;
    }

    elf_module_load_policy_t policy = {
        .max_file_size = max_file_size,
        .max_image_size = max_image_size,
        .max_relocation_count = 4096u,
    };
    elf_loaded_module_t module_image;

    if (!elf_loader_load_module_image_from_memory(state->file_data,
                                                  state->file_size,
                                                  &policy,
                                                  &module_image)) {
        return false;
    }

    state->loaded = 1u;
    state->entry = module_image.entry;
    state->load_base = module_image.load_base;
    state->load_page_count = module_image.page_count;
    *entry_out = module_image.entry;
    return true;
}

void *driver_module_manager_get_driver(const char *name)
{
    return (void *)driver_manager_get_by_module_name(name);
}

#define DRIVER_MODULE_MAX_FILE_SIZE  (2ULL * 1024ULL * 1024ULL)
#define DRIVER_MODULE_MAX_IMAGE_SIZE (4ULL * 1024ULL * 1024ULL)

static uint32_t get_driver_priority(const module_state_t *state)
{
    if (state != NULL &&
        state->descriptor != NULL &&
        state->descriptor->magic == DRIVER_DESCRIPTOR_MAGIC) {
        return state->descriptor->load_priority;
    }
    return 50u;
}

static void driver_module_sort(void)
{
    for (uint32_t i = 1; i < g_module_count; ++i) {
        module_state_t key = g_modules[i];
        uint32_t j = i;

        while (j > 0u &&
               get_driver_priority(&g_modules[j - 1u]) > get_driver_priority(&key)) {
            g_modules[j] = g_modules[j - 1u];
            --j;
        }

        g_modules[j] = key;
    }
}

static bool driver_module_prepare(module_state_t *state)
{
    if (state == NULL || state->present == 0u) {
        return false;
    }
    if (state->descriptor != NULL) {
        return true;
    }

    uint64_t entry = 0;
    if (!driver_module_manager_load_by_name(state->name,
                                            DRIVER_MODULE_MAX_FILE_SIZE,
                                            DRIVER_MODULE_MAX_IMAGE_SIZE,
                                            &entry)) {
        const char *reason = elf_loader_last_error();
        driver_module_report_failure(state, reason != NULL ? reason : "the file cannot be loaded");
        return false;
    }

    driver_module_init_fn_t init_fn = (driver_module_init_fn_t)(uintptr_t)entry;
    const driver_module_descriptor_t *descriptor = init_fn(&g_driver_api);

    if (descriptor == NULL ||
        descriptor->magic != DRIVER_DESCRIPTOR_MAGIC ||
        descriptor->version < DRIVER_DESCRIPTOR_VERSION ||
        descriptor->driver_api == NULL ||
        descriptor->kind == DEVICE_TYPE_UNKNOWN) {
        driver_module_report_failure(state, "it found no device or needs another kernel");
        return false;
    }

    state->descriptor = descriptor;
    state->vtable = (void *)descriptor->driver_api;
    state->kind = descriptor->kind;
    klog("driver", "%s: %s driver, %u pages, start order %u", state->name,
         driver_kind_name(state->kind), state->load_page_count, descriptor->load_priority);
    return true;
}

static bool driver_module_activate(module_state_t *state)
{
    if (!driver_module_prepare(state)) {
        return false;
    }
    if (driver_manager_get_by_module_name(state->name) != NULL) {
        return true;
    }
    if (state->activating != 0u) {
        return false;
    }

    const driver_module_descriptor_t *descriptor = state->descriptor;
    state->activating = 1u;
    for (uint32_t i = 0u;
         i < DRIVER_MAX_DEPS && descriptor->deps[i] != NULL; ++i) {
        module_state_t *dependency = driver_module_find_state(descriptor->deps[i]);
        if (dependency == NULL ||
            (driver_manager_get_by_module_name(dependency->name) == NULL &&
             !driver_module_activate(dependency))) {
            klog("driver", "%s: needs %s, which did not start", state->name, descriptor->deps[i]);
            state->activating = 0u;
            return false;
        }
    }
    bool attached = driver_manager_attach(state->name, state->kind,
                                          descriptor->driver_api);
    state->activating = 0u;
    klog("driver", "%s: %s", state->name, attached ? "registered" : "no room in the device list");
    return attached;
}

bool driver_module_init_all(void)
{
    bool critical_ok = driver_module_init_critical();
    bool deferred_ok = driver_module_init_deferred();
    return critical_ok && deferred_ok;
}

static bool driver_module_kind_is_critical(device_type_t kind)
{
    return kind == DEVICE_TYPE_PCI ||
           kind == DEVICE_TYPE_USB ||
           kind == DEVICE_TYPE_BLOCK ||
           kind == DEVICE_TYPE_FILESYSTEM ||
           kind == DEVICE_TYPE_DISPLAY ||
           kind == DEVICE_TYPE_INPUT ||
           kind == DEVICE_TYPE_SERIAL ||
           kind == DEVICE_TYPE_IOMMU ||
           kind == DEVICE_TYPE_RTC;
}

static bool driver_module_prepare_all(void)
{
    if (g_module_count == 0u) {
        return true;
    }

    bool all_ok = true;
    for (uint32_t i = 0u; i < g_module_count; ++i) {
        if (g_modules[i].present) {
            if (!driver_module_prepare(&g_modules[i])) {
                all_ok = false;
            }
        }
    }

    driver_module_sort();
    return all_ok;
}

bool driver_module_init_critical(void)
{
    if (g_critical_init_done != 0u) {
        return true;
    }

    bool all_ok = driver_module_prepare_all();

    for (uint32_t i = 0; i < g_module_count; ++i) {
        if (!g_modules[i].present) {
            continue;
        }
        if (!driver_module_kind_is_critical(g_modules[i].kind)) {
            continue;
        }
        if (!driver_module_activate(&g_modules[i])) {
            all_ok = false;
        } else if (g_modules[i].kind == DEVICE_TYPE_IOMMU) {
            iommu_start();
        }
    }

    g_critical_init_done = 1u;
    return all_ok;
}

bool driver_module_init_deferred(void)
{
    if (g_deferred_init_done != 0u) {
        return true;
    }

    bool all_ok = driver_module_prepare_all();

    for (uint32_t i = 0; i < g_module_count; ++i) {
        if (!g_modules[i].present) {
            continue;
        }
        if (driver_module_kind_is_critical(g_modules[i].kind)) {
            continue;
        }
        if (!driver_module_activate(&g_modules[i])) {
            all_ok = false;
        }
    }

    g_deferred_init_done = 1u;
    return all_ok;
}

uint32_t driver_module_manager_count(void)
{
    return g_module_count;
}

const driver_module_descriptor_t *driver_module_manager_descriptor_at(uint32_t index)
{
    if (index >= g_module_count || g_modules[index].present == 0u) {
        return NULL;
    }
    return g_modules[index].descriptor;
}

const char *driver_module_manager_name_at(uint32_t index)
{
    return index < g_module_count ? g_modules[index].name : "";
}

bool driver_module_manager_load_from_vfs(const char *path)
{
    if (path == NULL || path[0] == '\0') {
        return false;
    }

    vfs_file_t file;
    memset(&file, 0, sizeof(file));
    if (!vfs_find_file(path, &file)) {
        return false;
    }

    const uint64_t file_size = vfs_get_file_size(&file);
    if (file_size == 0u || file_size > DRIVER_MODULE_MAX_FILE_SIZE) {
        vfs_close_file(&file);
        return false;
    }
    const uint32_t size = (uint32_t)file_size;

    uint8_t *buf = (uint8_t *)malloc((size_t)size);
    if (buf == NULL) {
        vfs_close_file(&file);
        return false;
    }

    bool read_ok = vfs_read_at(&file, 0u, buf, size);
    vfs_close_file(&file);
    if (!read_ok || !boot_trust_admit(path, buf, size)) {
        free(buf);
        return false;
    }

    const char *base_name = path;
    for (const char *p = path; *p != '\0'; ++p) {
        if (*p == '/' || *p == '\\') {
            base_name = p + 1;
        }
    }

    bool registered = driver_module_manager_register_from_memory(base_name, buf, size);
    free(buf);
    if (!registered) {
        return false;
    }

    module_state_t *state = driver_module_find_state(base_name);
    if (state == NULL || !driver_module_prepare(state)) {
        return false;
    }
    return driver_module_activate(state);
}
