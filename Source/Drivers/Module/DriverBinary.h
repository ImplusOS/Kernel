#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#include "Kernel/Interfaces/Device.h"
#include "Kernel/PnP.h"
#include "Kernel/Interfaces/VFS_File.h"

#define DRIVER_API_VERSION_MAJOR 4u
#define DRIVER_API_VERSION_MINOR 8u

#define DRIVER_DESCRIPTOR_MAGIC 0x44525641u
#define DRIVER_DESCRIPTOR_VERSION 2u
#define DRIVER_MAX_DEPS 4u

typedef struct __attribute__((packed)) {
    uint16_t keycode;
    uint8_t pressed;
    uint8_t ascii;
    uint8_t modifiers;
    uint8_t reserved[3];
} driver_keyboard_event_t;

typedef struct __attribute__((packed)) {
    uint16_t x;
    uint16_t y;
    uint8_t buttons;
    int8_t wheel;
    uint8_t flags;
    uint8_t reserved;
} driver_mouse_event_t;

#define DRIVER_MOUSE_FLAG_ABSOLUTE 0x01u
#define DRIVER_MOUSE_FLAG_TOUCHPAD 0x02u
#define DRIVER_MOUSE_ABS_MAX       32767u

typedef struct {
    void (*msleep)(uint32_t ms);
    uint32_t (*hz)(void);
    uint64_t (*ticks)(void);
    uint64_t (*monotonic_ns)(void);

    int64_t (*realtime_ns)(void);
} driver_api_timer_t;

typedef struct {
    void *(*malloc)(uint64_t size);
    void (*free)(void *ptr);
    void *(*dma_alloc)(size_t size, uint64_t *phys_out);
    void (*dma_free)(void *ptr, size_t size);
    uint64_t (*virt_to_phys)(void *virt);
    void *(*memset)(void *s, int c, size_t n);
    void *(*memcpy)(void *dst, const void *src, size_t n);
    void *(*dma_alloc_ex)(size_t size,
                          size_t alignment,
                          uint64_t max_address,
                          uint64_t *phys_out);
} driver_api_mem_t;

typedef struct {
    uint8_t (*inb)(uint16_t port);
    void (*outb)(uint16_t port, uint8_t value);
    uint32_t (*inl)(uint16_t port);
    void (*outl)(uint16_t port, uint32_t value);
} driver_api_io_t;

typedef struct {
    bool (*disk_read)(uint64_t lba, uint8_t *buffer, uint32_t sector_count);
    bool (*disk_write)(uint64_t lba, const uint8_t *buffer, uint32_t sector_count);
    uint64_t (*disk_get_partition_lba)(void);
    uint32_t (*pci_read_config)(uint8_t bus, uint8_t device, uint8_t func, uint8_t offset);
    void (*pci_write_config)(uint8_t bus, uint8_t device, uint8_t func, uint8_t offset, uint32_t value);
    void *(*map_mmio_virt)(uint64_t phys_addr);
    void *(*map_mmio_range)(uint64_t phys_addr, size_t size);

    void *(*map_mmio_wc_range)(uint64_t phys_addr, size_t size);
} driver_api_hw_t;

typedef struct {
    bool (*find_file)(const char *path, vfs_file_t *out_file);
    bool (*read_at)(vfs_file_t *file, uint64_t offset, uint8_t *buffer, uint32_t size);
    uint64_t (*get_file_size)(vfs_file_t *file);
    bool (*close_file)(vfs_file_t *file);
} driver_api_fs_t;

typedef struct {
    device_type_t bus_type;
    uint16_t vendor_id;
    uint16_t device_id;
    uint8_t  class_code;
    uint8_t  subclass;
    uint8_t  protocol;
    const void *bus_context;
} bus_device_t;

typedef struct {
    uint8_t bus;
    uint8_t device;
    uint8_t function;
    uint8_t class_code;
    uint8_t subclass;
    uint8_t prog_if;
    uint8_t revision;
    uint16_t vendor_id;
    uint16_t device_id;
    uint8_t interrupt_line;
    uint8_t interrupt_pin;
} driver_pci_device_t;

typedef struct {
    uint64_t address;
    uint64_t size;
    uint8_t is_io;
    uint8_t is_64bit;
    uint8_t prefetchable;
    uint8_t reserved;
} driver_pci_bar_t;

typedef void (*driver_irq_handler_t)(void *context);

typedef struct {
    uint32_t (*get_device_count)(void);
    bool (*get_device)(uint32_t index, driver_pci_device_t *out_device);
    uint32_t (*read_config)(uint8_t bus,
                            uint8_t device,
                            uint8_t function,
                            uint16_t offset);
    void (*write_config)(uint8_t bus,
                         uint8_t device,
                         uint8_t function,
                         uint16_t offset,
                         uint32_t value);
    bool (*get_bar)(uint8_t bus,
                    uint8_t device,
                    uint8_t function,
                    uint8_t bar_index,
                    driver_pci_bar_t *out_bar);
    int32_t (*find_capability)(uint8_t bus,
                               uint8_t device,
                               uint8_t function,
                               uint8_t capability_id);
    bool (*enable_bus_master)(uint8_t bus,
                              uint8_t device,
                              uint8_t function);
    int32_t (*enable_msix)(uint8_t bus,
                           uint8_t device,
                           uint8_t function,
                           uint32_t requested_vectors,
                           uint32_t *out_vectors);
    void (*disable_msix)(uint8_t bus,
                         uint8_t device,
                         uint8_t function,
                         const uint32_t *vectors,
                         uint32_t vector_count);
    int32_t (*register_irq)(uint32_t vector,
                            driver_irq_handler_t handler,
                            void *context);
    void (*unregister_irq)(uint32_t vector);
} driver_api_pci_t;

typedef struct {
    void *(*create)(void);
    void (*destroy)(void *event);
    void (*reset)(void *event);
    void (*signal)(void *event);
    bool (*wait)(void *event, uint32_t timeout_ms);
} driver_api_event_t;

typedef struct {
    uint32_t (*cpu_count)(void);
    uint32_t (*current_cpu)(void);
} driver_api_system_t;

typedef struct {
    bool (*report_device)(const bus_device_t *dev);
    void (*report_device_removed)(const bus_device_t *dev);
    bool (*register_device)(const char *name, device_type_t kind, const void *driver_api);
    bool (*unregister_device)(const char *name);
} driver_api_bus_t;

typedef struct {
    void (*write_char)(char c);
    void (*write_string)(const char *str);
    void (*write_uint32)(uint32_t val);
} driver_api_debug_t;

typedef struct {
    void (*cpu_halt)(void);
    void (*cpu_pause)(void);
    void (*cpu_enable_interrupts)(void);
    void (*cpu_disable_interrupts)(void);
    uint64_t (*cpu_save_interrupts)(void);
    void (*cpu_restore_interrupts)(uint64_t state);
    void (*mmu_invalidate_tlb)(uintptr_t addr);
    uint64_t (*cpu_read_cr)(int reg);
    void (*cpu_write_cr)(int reg, uint64_t value);
    void (*cpu_memory_barrier)(void);
    void (*io_delay)(void);
    uint64_t (*cpu_read_msr)(uint32_t msr);
    void (*cpu_write_msr)(uint32_t msr, uint64_t value);
    void (*cpu_get_id)(uint32_t leaf, uint32_t subleaf, uint32_t *eax, uint32_t *ebx, uint32_t *ecx, uint32_t *edx);
    void (*cpu_get_gdt_ptr)(void *ptr);
    void (*cpu_invalidate_caches)(void);
    void (*arch_switch_stack)(uintptr_t sp);
    uint64_t (*cpu_get_current_el)(void);
    void (*cpu_set_vbar)(void *vbar);
    uint64_t (*cpu_read_fs_base)(void);
    void (*cpu_write_fs_base)(uint64_t val);
    void (*cpu_save_fpu)(uint8_t *state);
    void (*cpu_restore_fpu)(uint8_t *state);

    void (*io_out8)(uint16_t port, uint8_t value);
    uint8_t (*io_in8)(uint16_t port);
    void (*io_out16)(uint16_t port, uint16_t value);
    uint16_t (*io_in16)(uint16_t port);
    void (*io_out32)(uint16_t port, uint32_t value);
    uint32_t (*io_in32)(uint16_t port);
    void (*io_outsw)(uint16_t port, const void *addr, uint32_t count);
} driver_api_hal_t;

#define DRIVER_DISK_FLAG_BOOT     0x1u
#define DRIVER_DISK_FLAG_WRITABLE 0x2u

typedef struct {
    uint32_t (*count)(void);
    bool (*info)(uint32_t index, uint32_t *sector_size, uint64_t *total_bytes,
                 uint32_t *flags);
    bool (*read)(uint32_t index, uint64_t lba, uint8_t *buffer, uint32_t sector_count);
    bool (*write)(uint32_t index, uint64_t lba, const uint8_t *buffer,
                  uint32_t sector_count);
} driver_api_disk_t;

typedef enum {
    DRIVER_POWER_EVENT_BUTTON = 1,
    DRIVER_POWER_EVENT_SLEEP,
    DRIVER_POWER_EVENT_LID,
    DRIVER_POWER_EVENT_SUPPLY,
    DRIVER_POWER_EVENT_THERMAL,
} driver_power_event_t;

typedef struct {
    uint64_t (*acpi_root)(void);
    bool (*legacy_line)(uint32_t number, uint32_t *line, bool *level, bool *active_low);
    bool (*connect_line)(uint32_t line, bool level, bool active_low,
                         driver_irq_handler_t handler, void *context);
    void (*disconnect_line)(uint32_t line);
    void (*mask_line)(uint32_t line);
    void (*unmask_line)(uint32_t line);
    void (*sleep_in_place)(uint32_t ms);
    int32_t (*current_task)(void);
    void (*power_work_ready)(void);
    void (*power_event)(driver_power_event_t event);
    const void *(*acpi_table)(const char signature[4], uint32_t *length);
    bool (*acpi_memory)(const char *device_id, uint64_t *base, uint64_t *size);
    void *(*private_pages)(size_t pages, uint64_t *address);
    void *(*device_pages)(size_t bytes);
    void (*device_pages_free)(void *memory, size_t bytes);
    void (*frames_waiting)(void);
    void (*random_bytes)(uint8_t *out, size_t length);
} driver_api_platform_t;

typedef struct {
    bool known;
    uint16_t high;
    uint16_t low;
    uint16_t hold;
} driver_i2c_timing_t;

typedef struct {
    char name[8];
    uint16_t address;
    uint16_t description;
    uint32_t speed_hz;
    bool controller_on_pci;
    uint8_t pci_bus;
    uint8_t pci_device;
    uint8_t pci_function;
    char controller_id[12];
    uint64_t controller_base;
    uint64_t controller_size;
    driver_i2c_timing_t standard;
    driver_i2c_timing_t fast;
} driver_i2c_hid_t;

typedef struct {
    bool (*start_worker)(void (*entry)(void *argument), void *argument, const char *name);
    bool (*i2c_hid_device)(uint32_t index, driver_i2c_hid_t *out);
} driver_api_service_t;

typedef void (*driver_api_log_t)(const char *tag, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

typedef struct {
    uint16_t version_major;
    uint16_t version_minor;
    uint32_t reserved;

    driver_api_timer_t timer;
    driver_api_mem_t mem;
    driver_api_io_t io;
    driver_api_hw_t hw;
    driver_api_debug_t dbg;
    driver_api_hal_t hal;
    driver_api_pci_t pci;
    driver_api_event_t event;
    driver_api_system_t system;
    driver_api_fs_t fs;
    driver_api_bus_t bus;

    void (*timer_msleep)(uint32_t ms);
    uint32_t (*timer_hz)(void);
    uint64_t (*timer_ticks)(void);
    void *(*malloc)(uint64_t size);
    void (*free)(void *ptr);
    void *(*dma_alloc)(size_t size, uint64_t *phys_out);
    void (*dma_free)(void *ptr, size_t size);
    uint64_t (*virt_to_phys)(void *virt);
    void *(*memset)(void *s, int c, size_t n);
    void *(*memcpy)(void *dst, const void *src, size_t n);
    uint8_t (*inb)(uint16_t port);
    void (*outb)(uint16_t port, uint8_t value);
    uint32_t (*inl)(uint16_t port);
    void (*outl)(uint16_t port, uint32_t value);
    bool (*disk_read)(uint64_t lba, uint8_t *buffer, uint32_t sector_count);
    bool (*disk_write)(uint64_t lba, const uint8_t *buffer, uint32_t sector_count);
    uint64_t (*disk_get_partition_lba)(void);
    uint32_t (*pci_read_config)(uint8_t bus, uint8_t device, uint8_t func, uint8_t offset);
    void (*pci_write_config)(uint8_t bus, uint8_t device, uint8_t func, uint8_t offset, uint32_t value);
    void *(*map_mmio_virt)(uint64_t phys_addr);
    void (*serial_write_char)(char c);
    void (*serial_write_string)(const char *str);
    void (*serial_write_uint32)(uint32_t val);
    void (*pnp_notify)(const pnp_event_t *event);

    driver_api_disk_t disk;
    driver_api_platform_t platform;
    driver_api_log_t log;
    driver_api_service_t service;
} driver_binary_t;

#define DRIVER_API_MINOR_WITH_LOG 7u
#define DRIVER_API_MINOR_WITH_SERVICE 8u

#define driver_log(api, ...)                                                   \
    do {                                                                       \
        if ((api) != NULL && (api)->version_minor >= DRIVER_API_MINOR_WITH_LOG) { \
            (api)->log(__VA_ARGS__);                                           \
        }                                                                      \
    } while (0)

static inline bool driver_pci_find_class(const driver_binary_t *api,
                                         uint8_t class_code,
                                         uint8_t subclass,
                                         uint8_t prog_if,
                                         uint8_t *out_bus,
                                         uint8_t *out_dev,
                                         uint8_t *out_func)
{
    if (api == NULL || api->pci.get_device_count == NULL ||
        api->pci.get_device == NULL || out_bus == NULL || out_dev == NULL ||
        out_func == NULL) {
        return false;
    }

    uint32_t count = api->pci.get_device_count();
    for (uint32_t i = 0u; i < count; ++i) {
        driver_pci_device_t dev;
        if (!api->pci.get_device(i, &dev)) {
            continue;
        }
        if (dev.class_code == class_code && dev.subclass == subclass &&
            dev.prog_if == prog_if) {
            *out_bus = dev.bus;
            *out_dev = dev.device;
            *out_func = dev.function;
            return true;
        }
    }
    return false;
}

typedef struct {
    void (*init)(void);
    void (*poll)(void);
    int32_t (*read_keyboard)(driver_keyboard_event_t *out_event);
    int32_t (*read_mouse)(driver_mouse_event_t *out_event);
    void (*drain_keyboard)(driver_keyboard_event_t *tmp,
                           void (*forward)(driver_keyboard_event_t *));
    void (*drain_mouse)(driver_mouse_event_t *tmp,
                        void (*forward)(driver_mouse_event_t *));
    bool (*poll_hotplug)(void);
} driver_input_t;

typedef enum {
    DRIVER_POWER_STATE_UNKNOWN = 0,
    DRIVER_POWER_STATE_DISCHARGING,
    DRIVER_POWER_STATE_CHARGING,
    DRIVER_POWER_STATE_IDLE,
    DRIVER_POWER_STATE_FULL,
} driver_power_state_t;

typedef struct {
    char name[8];
    bool mains;
    bool present;
    bool online;
    bool counts_charge;
    driver_power_state_t state;
    uint32_t design;
    uint32_t full;
    uint32_t remaining;
    uint32_t warning;
    uint32_t rate;
    uint32_t design_voltage;
    uint32_t voltage;
    uint32_t cycles;
    char model[32];
    char serial[32];
    char technology[16];
    char maker[32];
} driver_power_supply_t;

typedef struct {
    char name[8];
    bool has_temperature;
    bool has_passive;
    bool has_hot;
    bool has_critical;
    int32_t temperature;
    int32_t passive;
    int32_t hot;
    int32_t critical;
} driver_thermal_zone_t;

typedef struct {
    bool (*start)(void);
    bool (*has_pending)(void);
    void (*run_pending)(void);
    void (*refresh)(void);
    uint32_t (*supply_count)(void);
    bool (*get_supply)(uint32_t index, driver_power_supply_t *out);
    uint32_t (*zone_count)(void);
    bool (*get_zone)(uint32_t index, driver_thermal_zone_t *out);
    bool (*get_lid)(bool *open);
    bool (*leave)(bool restart);
    bool (*device_memory)(const char *device_id, uint64_t *base, uint64_t *size);
    bool (*i2c_hid_device)(uint32_t index, driver_i2c_hid_t *out);
} driver_power_t;

typedef struct {
    bool (*start)(void);
    int32_t (*transmit)(uint8_t *buffer, uint32_t command_bytes, uint32_t capacity);
} driver_tpm_t;

typedef struct {
    uint64_t address;
    uint16_t requester;
    bool     write;
} driver_iommu_fault_t;

typedef struct {
    bool (*start)(void);
    bool (*enable)(void);
    bool (*allow)(uint64_t address, uint64_t bytes);
    void (*deny)(uint64_t address, uint64_t bytes);
    bool (*admit)(uint8_t bus, uint8_t device, uint8_t function);
    uint32_t (*take_faults)(driver_iommu_fault_t *faults, uint32_t capacity);
    const char *(*name)(void);
} driver_iommu_t;

#define DRIVER_BLOCK_FLAG_WRITABLE  (1u << 0)
#define DRIVER_BLOCK_FLAG_REMOVABLE (1u << 1)
#define DRIVER_BLOCK_FLAG_BOOT      (1u << 2)
#define DRIVER_BLOCK_IDENTITY_PCI_VALID (1u << 0)

typedef enum {
    DRIVER_BLOCK_TRANSPORT_UNKNOWN = 0,
    DRIVER_BLOCK_TRANSPORT_ATA,
    DRIVER_BLOCK_TRANSPORT_USB,
    DRIVER_BLOCK_TRANSPORT_AHCI,
    DRIVER_BLOCK_TRANSPORT_NVME,
    DRIVER_BLOCK_TRANSPORT_VIRTIO,
} driver_block_transport_t;

typedef struct {
    uint64_t block_count;
    uint32_t logical_block_size;
    uint32_t physical_block_size;
    uint32_t flags;
    driver_block_transport_t transport;
    uint32_t identity_flags;
    uint16_t pci_segment;
    uint8_t pci_bus;
    uint8_t pci_device;
    uint8_t pci_function;
    uint8_t reserved0;
    uint16_t controller_port;
    uint32_t namespace_id;
    char model[64];
    char serial[32];
} driver_block_info_t;

typedef struct {
    const char *name;
    uint32_t priority;
    bool (*init)(void);
    bool (*is_ready)(void);
    uint32_t (*get_device_count)(void);
    bool (*get_info)(uint32_t device_index, driver_block_info_t *out_info);
    bool (*read_blocks)(uint32_t device_index,
                        uint64_t lba,
                        void *buffer,
                        uint32_t block_count);
    bool (*write_blocks)(uint32_t device_index,
                         uint64_t lba,
                         const void *buffer,
                         uint32_t block_count);
    bool (*flush)(uint32_t device_index);

    driver_block_transport_t transport;
} driver_storage_t;

#define DRIVER_AUDIO_FORMAT_S16_LE 1u

typedef struct {
    uint32_t sample_rate;
    uint16_t channels;
    uint16_t format;
    uint32_t period_bytes;
    uint32_t period_count;
} driver_audio_info_t;

typedef struct {
    const char *name;
    uint32_t priority;
    bool (*init)(void);
    bool (*is_ready)(void);
    bool (*get_info)(driver_audio_info_t *out_info);
    bool (*open)(void);
    int64_t (*write)(const void *pcm, uint64_t bytes);
    bool (*drain)(uint32_t timeout_ms);
    void (*close)(void);

    uint64_t (*stream_write)(const void *pcm, uint64_t bytes);
    uint64_t (*stream_queued)(void);
    uint64_t (*stream_space)(void);
    bool (*stream_start)(void);
    void (*stream_stop)(void);
} driver_audio_t;

typedef struct {
    bool (*submit_interrupt_in_async)(uint8_t addr, uint8_t ep_num,
                                      uint16_t max_packet_size,
                                      void *dma_buf, uint64_t dma_phys,
                                      uint16_t length);
    int  (*check_interrupt_event)(uint8_t addr, uint8_t ep_num);
    bool (*submit_interrupt_in_sync)(uint8_t addr, uint8_t endpoint,
                                      uint16_t max_packet_size,
                                      void *data, uint16_t length);
    bool (*poll_hotplug)(void);
} driver_usb_t;

typedef struct {
    uint8_t  addr;
    uint8_t  interface;
    uint8_t  ep_in;
    uint8_t  ep_out;
    uint16_t ep_in_mps;
    uint16_t ep_out_mps;

    uint8_t  ep_in_data;
    uint16_t ep_in_data_mps;
    uint8_t  ep_out_data;
    uint16_t ep_out_data_mps;
    bool (*submit_bulk)(uint8_t addr, uint8_t endpoint, uint16_t max_packet_size,
                        uint8_t pid, void *data, uint32_t length);

    bool (*submit_bulk_timeout)(uint8_t addr, uint8_t endpoint,
                                uint16_t max_packet_size, uint8_t pid,
                                void *data, uint32_t length,
                                uint32_t timeout_ms);

    bool (*submit_interrupt_in_async)(uint8_t addr, uint8_t ep_num,
                                      uint16_t max_packet_size,
                                      void *dma_buf, uint64_t dma_phys,
                                      uint16_t length);
    int  (*check_interrupt_event)(uint8_t addr, uint8_t ep_num);
} usb_device_context_t;

typedef struct {
    void (*init)(uint32_t baud);
    void (*write_char)(char c);
    void (*write_string)(const char *str);
    int  (*read_char)(void);
    void (*write_uint32)(uint32_t val);
    void (*write_uint64)(uint64_t val);
    void (*write_dec16)(uint16_t val);
    uint32_t (*copy_log)(char *buffer, uint32_t buffer_size);
    void (*enable_file_logging)(const char *path);
} driver_serial_t;

typedef struct {
    driver_input_t   input;
    driver_storage_t storage;
    driver_usb_t     usb;
} usb_master_vtable_t;

typedef struct {
    void *addr;
    uint32_t size_bytes;
    uint32_t width;
    uint32_t height;
    uint32_t pixels_per_scan_line;
    uint32_t bytes_per_pixel;
} driver_boot_framebuffer_t;

#define DISPLAY_MAX_MONITORS 16u
#define DISPLAY_MAX_MONITOR_NAME 32u

#define DISPLAY_OUTPUT_UNKNOWN        0u
#define DISPLAY_OUTPUT_FRAMEBUFFER    1u
#define DISPLAY_OUTPUT_VIRTIO_SCANOUT 2u
#define DISPLAY_OUTPUT_HDMI           3u
#define DISPLAY_OUTPUT_DISPLAYPORT    4u
#define DISPLAY_OUTPUT_VGA            5u

#define DISPLAY_MONITOR_FLAG_CONNECTED      (1u << 0)
#define DISPLAY_MONITOR_FLAG_PRIMARY        (1u << 1)
#define DISPLAY_MONITOR_FLAG_MODESET        (1u << 2)
#define DISPLAY_MONITOR_FLAG_HOTPLUG        (1u << 3)
#define DISPLAY_MONITOR_FLAG_SYNTHETIC_MODE (1u << 4)

#define DISPLAY_MODE_FLAG_CURRENT   (1u << 0)
#define DISPLAY_MODE_FLAG_PREFERRED (1u << 1)
#define DISPLAY_MODE_FLAG_SYNTHETIC (1u << 2)

typedef struct __attribute__((packed)) {
    uint32_t generation;
    uint32_t monitor_count;
    uint32_t primary_monitor;
    uint32_t flags;
    int32_t  origin_x;
    int32_t  origin_y;
    uint32_t width;
    uint32_t height;
} display_topology_t;

typedef struct __attribute__((packed)) {
    uint32_t index;
    uint32_t id;
    uint32_t flags;
    uint32_t output_type;
    int32_t  x;
    int32_t  y;
    uint32_t width;
    uint32_t height;
    uint32_t physical_width_mm;
    uint32_t physical_height_mm;
    uint32_t refresh_millihz;
    uint32_t current_mode;
    uint32_t mode_count;
    uint32_t generation;
    char     name[DISPLAY_MAX_MONITOR_NAME];
    char     output_name[DISPLAY_MAX_MONITOR_NAME];
} display_monitor_info_t;

typedef struct __attribute__((packed)) {
    uint32_t monitor_index;
    uint32_t mode_index;
    uint32_t flags;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t bits_per_pixel;
    uint32_t refresh_millihz;
    char     name[DISPLAY_MAX_MONITOR_NAME];
} display_mode_info_t;

typedef struct __attribute__((packed)) {
    int32_t  x;
    int32_t  y;
    uint32_t w;
    uint32_t h;
} display_rect_t;

#define DRIVER_GPU_ENGINE_3D    0u
#define DRIVER_GPU_ENGINE_COPY  1u
#define DRIVER_GPU_ENGINE_COUNT 2u

typedef struct {
    uint64_t busy_ns[DRIVER_GPU_ENGINE_COUNT];
    uint64_t commands[DRIVER_GPU_ENGINE_COUNT];
    uint64_t command_bytes;
    uint64_t dedicated_memory_bytes;
} driver_gpu_stats_t;

#define DRIVER_GPU_RENDER_API_MAX 16u

typedef struct {
    char     api[DRIVER_GPU_RENDER_API_MAX];
    uint32_t capset_id;
    uint32_t capset_version;
} driver_gpu_render_info_t;

#define DRIVER_DRM_WOULD_BLOCK (-513)

typedef struct driver_drm_file driver_drm_file_t;

typedef struct {
    uint32_t target, format, bind, width, height, depth;
    uint32_t array_size, last_level, nr_samples, flags;
    uint32_t stride;
    uint32_t size;
} driver_drm_resource_desc_t;

typedef struct {
    uint32_t x, y, z, w, h, d;
} driver_drm_box_t;

typedef struct {

    uint64_t (*copy_from_user)(void *dst, const void *user_src, uint64_t len);
    uint64_t (*copy_to_user)(void *user_dst, const void *src, uint64_t len);

    int64_t (*copy_user_string)(char *dst, uint64_t cap, const char *user_src);
    void *(*malloc)(uint64_t size);
    void (*free)(void *ptr);

    bool (*context_exists)(driver_drm_file_t *file);
    int64_t (*context_init)(driver_drm_file_t *file, uint32_t capset_id,
                            const char *debug_name);
    int64_t (*context_ensure)(driver_drm_file_t *file);

    int64_t (*bo_create)(driver_drm_file_t *file,
                         const driver_drm_resource_desc_t *desc,
                         uint32_t *out_handle, uint32_t *out_resource,
                         uint32_t *out_size);
    int64_t (*bo_close)(driver_drm_file_t *file, uint32_t handle);
    int64_t (*bo_query)(driver_drm_file_t *file, uint32_t handle,
                        uint32_t *out_resource, uint64_t *out_size,
                        uint64_t *out_map_offset);

    int64_t (*bo_wait)(driver_drm_file_t *file, uint32_t handle, bool nowait);

    int64_t (*submit)(driver_drm_file_t *file, const void *commands,
                      uint32_t command_bytes, const uint32_t *handles,
                      uint32_t handle_count, uint64_t *out_fence);
    int64_t (*transfer)(driver_drm_file_t *file, uint32_t handle,
                        bool to_host, const driver_drm_box_t *box,
                        uint64_t offset, uint32_t level, uint32_t stride,
                        uint32_t layer_stride, uint64_t *out_fence);

    int32_t (*sync_file_create)(uint64_t fence);
    int64_t (*sync_file_fence)(int32_t fd, uint64_t *out_fence);
} driver_drm_services_t;

typedef struct {
    const char *name;
    bool (*probe)(void);
    bool (*init)(void);
    bool (*is_ready)(void);
    uint32_t (*width)(void);
    uint32_t (*height)(void);
    void (*draw_pixel)(uint32_t x, uint32_t y, uint32_t color);
    void (*fill_rect)(uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t color);
    void (*present)(void);
    void (*present_rects)(const display_rect_t *rects, uint32_t count);
    bool (*set_framebuffer)(const driver_boot_framebuffer_t *framebuffer);
    void *(*get_framebuffer)(void);
    uint32_t (*get_generation)(void);
    bool (*poll_config)(void);
    uint32_t (*get_monitor_count)(void);
    bool (*get_topology)(display_topology_t *out_topology);
    bool (*get_monitor_info)(uint32_t monitor_index,
                             display_monitor_info_t *out_info);
    bool (*get_mode_info)(uint32_t monitor_index,
                          uint32_t mode_index,
                          display_mode_info_t *out_info);
    bool (*set_mode)(uint32_t monitor_index, uint32_t mode_index);

    bool (*gpu_has_3d)(void);
    bool (*gpu_has_context_init)(void);
    uint32_t (*gpu_resource_id_alloc)(void);

    bool (*gpu_get_capset_info)(uint32_t index, uint32_t *out_id,
                                uint32_t *out_version, uint32_t *out_size);
    bool (*gpu_get_capset)(uint32_t capset_id, uint32_t version,
                           void *out_caps, uint32_t out_size);
    uint32_t (*gpu_context_create)(uint32_t context_init, const char *name);
    bool (*gpu_context_destroy)(uint32_t context_id);
    bool (*gpu_submit_3d)(uint32_t context_id, const void *commands,
                          uint32_t command_bytes);
    bool (*gpu_resource_create_3d)(uint32_t resource_id, uint32_t target,
                                   uint32_t format, uint32_t bind,
                                   uint32_t width, uint32_t height,
                                   uint32_t depth, uint32_t array_size,
                                   uint32_t last_level, uint32_t nr_samples,
                                   uint32_t flags);
    bool (*gpu_resource_attach_backing)(uint32_t resource_id,
                                        uint64_t physical_address,
                                        uint32_t bytes);
    bool (*gpu_resource_detach_backing)(uint32_t resource_id);
    bool (*gpu_resource_unref)(uint32_t resource_id);
    bool (*gpu_context_attach_resource)(uint32_t context_id,
                                        uint32_t resource_id);
    bool (*gpu_context_detach_resource)(uint32_t context_id,
                                        uint32_t resource_id);
    bool (*gpu_transfer_3d)(uint32_t context_id, uint32_t resource_id,
                            bool to_host, uint32_t x, uint32_t y, uint32_t z,
                            uint32_t width, uint32_t height, uint32_t depth,
                            uint64_t offset, uint32_t level,
                            uint32_t stride, uint32_t layer_stride);

    uint64_t (*gpu_submit_3d_async)(uint32_t context_id, const void *commands,
                                    uint32_t command_bytes);
    uint64_t (*gpu_transfer_3d_async)(uint32_t context_id,
                                      uint32_t resource_id, bool to_host,
                                      uint32_t x, uint32_t y, uint32_t z,
                                      uint32_t width, uint32_t height,
                                      uint32_t depth, uint64_t offset,
                                      uint32_t level, uint32_t stride,
                                      uint32_t layer_stride);
    uint64_t (*gpu_fence_completed)(void);

    void (*gpu_set_fence_callback)(void (*callback)(void));

    bool (*gpu_scanout_set)(uint32_t resource_id, uint32_t width,
                            uint32_t height);
    bool (*gpu_scanout_flush)(uint32_t resource_id, int32_t x, int32_t y,
                              uint32_t width, uint32_t height);

    bool (*gpu_get_stats)(driver_gpu_stats_t *out_stats);

    const char *gpu_drm_name;
    const char *gpu_drm_desc;
    bool (*gpu_get_pci_location)(uint8_t *out_bus, uint8_t *out_device,
                                 uint8_t *out_function);

    int64_t (*gpu_drm_ioctl)(const driver_drm_services_t *drm,
                             driver_drm_file_t *file, uint32_t nr,
                             uint32_t arg_size, void *user_arg);
    void (*gpu_drm_version)(int32_t *out_major, int32_t *out_minor,
                            int32_t *out_patchlevel);

    bool (*gpu_get_render_info)(driver_gpu_render_info_t *out_info);

    void (*blit)(uint32_t x, uint32_t y, uint32_t w, uint32_t h,
                 const uint32_t *pixels, uint32_t src_stride);

    bool (*set_power)(bool on);
} driver_display_t;

typedef struct {
    uint16_t year;
    uint8_t  month;
    uint8_t  day;
    uint8_t  hour;
    uint8_t  minute;
    uint8_t  second;
    uint8_t  reserved;
} driver_rtc_time_t;

typedef struct {
    const char *name;
    bool (*read_time)(driver_rtc_time_t *out_time);
} driver_rtc_t;

#define DRIVER_KBD_MOD_SHIFT (1u << 0)
#define DRIVER_KBD_MOD_CTRL  (1u << 1)
#define DRIVER_KBD_MOD_ALT   (1u << 2)
#define DRIVER_KBD_MOD_CAPS  (1u << 3)

typedef void (*driver_nic_rx_callback_t)(uint32_t card, const uint8_t *frame,
                                         uint16_t frame_len);

typedef enum {
    DRIVER_WIFI_SECURITY_UNKNOWN = 0,
    DRIVER_WIFI_SECURITY_OPEN,
    DRIVER_WIFI_SECURITY_WPA_PSK,
} driver_wifi_security_t;

#define DRIVER_WIFI_SSID_MAX 32u

#define DRIVER_WIFI_DETAIL_MAX 63u

typedef struct __attribute__((packed)) {
    char ssid[DRIVER_WIFI_SSID_MAX + 1u];
    uint8_t bssid[6];
    int8_t  rssi_dbm;
    uint32_t security;
} driver_wifi_scan_result_t;

typedef enum {
    DRIVER_WIFI_STATE_NO_ADAPTER = 0,
    DRIVER_WIFI_STATE_ADAPTER_ATTACHED,
    DRIVER_WIFI_STATE_FIRMWARE_LOADING,
    DRIVER_WIFI_STATE_FIRMWARE_FAILED,
    DRIVER_WIFI_STATE_READY,
    DRIVER_WIFI_STATE_SCANNING,
    DRIVER_WIFI_STATE_CONNECTING,
    DRIVER_WIFI_STATE_ASSOCIATED,
    DRIVER_WIFI_STATE_CONNECT_FAILED,
} driver_wifi_state_t;

typedef struct __attribute__((packed)) {
    uint32_t state;
    char ssid[DRIVER_WIFI_SSID_MAX + 1u];
    uint8_t mac[6];

    char detail[DRIVER_WIFI_DETAIL_MAX + 1u];
} driver_wifi_status_t;

typedef struct {
    bool (*init)(void);
    uint32_t (*card_count)(void);
    bool (*is_ready)(uint32_t card);
    uint16_t (*mtu)(uint32_t card);
    void (*get_mac)(uint32_t card, uint8_t mac_out[6]);
    bool (*send_frame)(uint32_t card, const uint8_t *frame, uint16_t frame_len);
    void (*poll)(void);
    void (*set_rx_callback)(driver_nic_rx_callback_t cb, uint32_t first_card);

    bool (*wifi_scan_start)(void);
    uint32_t (*wifi_get_scan_results)(driver_wifi_scan_result_t *out, uint32_t max_count);
    bool (*wifi_connect)(const char *ssid, const char *psk);
    void (*wifi_disconnect)(void);
    void (*wifi_get_status)(driver_wifi_status_t *out_status);
} driver_nic_t;

#define DRIVER_BUS_MATCH_VENDOR   (1u << 0)
#define DRIVER_BUS_MATCH_DEVICE   (1u << 1)
#define DRIVER_BUS_MATCH_CLASS    (1u << 2)
#define DRIVER_BUS_MATCH_SUBCLASS (1u << 3)
#define DRIVER_BUS_MATCH_PROTOCOL (1u << 4)

typedef struct {
    device_type_t bus_type;
    uint16_t vendor_id;
    uint16_t device_id;
    uint8_t  class_code;
    uint8_t  subclass;
    uint8_t  protocol;
    uint8_t  match_flags;
} driver_bus_match_t;

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t reserved;
    device_type_t kind;
    uint32_t load_priority;
    const char *deps[DRIVER_MAX_DEPS];
    const void *driver_api;
    void (*shutdown)(void);

    const driver_bus_match_t *bus_matches;
    uint32_t bus_match_count;
    bool (*probe)(const bus_device_t *dev);
    void (*remove)(const bus_device_t *dev);
} driver_module_descriptor_t;

typedef const driver_module_descriptor_t *(*driver_module_init_fn_t)(const driver_binary_t *api);
