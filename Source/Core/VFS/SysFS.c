#include "SysFS.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Core/Process/Cgroup.h"
#include "Core/VFS/BpfFS.h"
#include "DevFS.h"
#include "Core/VFS/SysMachine.h"
#include "SysBlock.h"
#include "SysPower.h"
#include "Drivers/Module/PCI.h"
#include "Kernel/BootInfo.h"
#include "Drivers/Module/DisplayManager.h"
#include "Drivers/Module/Display.h"

#define SYSFS_PATH_MAX 96u
#define SYSFS_TEXT_MAX 640u

typedef enum {
    SYSFS_EMPTY = 0,
    SYSFS_DIR,
    SYSFS_FILE,
    SYSFS_LINK,
} sysfs_kind_t;

typedef struct {
    sysfs_kind_t kind;
    char path[SYSFS_PATH_MAX];
    uint32_t length;
    char text[SYSFS_TEXT_MAX];
} sysfs_node_t;

#define SYSFS_NODE_MAX 96u
#define EFI_VARIABLE_SHOWN 0x06u
#define EFI_GLOBAL_VARIABLE "8be4df61-93ca-11d2-aa0d-00e098032b8c"
#define SYSFS_LIVE_MAX 1024u
#define CGROUP_DELEGATED_FILES \
    "cgroup.procs\ncgroup.threads\ncgroup.subtree_control\nmemory.oom.group\nmemory.reclaim\n"
static sysfs_node_t g_sysfs_nodes[SYSFS_NODE_MAX];
static uint32_t g_sysfs_count;

static sysfs_node_t *sysfs_find(const char *path)
{
    for (uint32_t i = 0; i < g_sysfs_count; ++i) {
        if (strcmp(g_sysfs_nodes[i].path, path) == 0) {
            return &g_sysfs_nodes[i];
        }
    }
    return NULL;
}

static sysfs_node_t *sysfs_add(sysfs_kind_t kind, const char *path,
                               const char *text)
{
    sysfs_node_t *node = sysfs_find(path);
    if (node != NULL) {
        return node;
    }
    if (g_sysfs_count >= SYSFS_NODE_MAX || strlen(path) >= SYSFS_PATH_MAX) {
        return NULL;
    }
    node = &g_sysfs_nodes[g_sysfs_count];
    memset(node, 0, sizeof(*node));
    ++g_sysfs_count;
    node->kind = kind;
    memcpy(node->path, path, strlen(path) + 1u);
    if (text != NULL) {
        node->length = (uint32_t)strlen(text);
        memcpy(node->text, text, node->length + 1u);
    }
    return node;
}

static void sysfs_add_dir(const char *path)
{
    (void)sysfs_add(SYSFS_DIR, path, NULL);
}

static void sysfs_add_file(const char *path, const char *text)
{
    (void)sysfs_add(SYSFS_FILE, path, text);
}

static void sysfs_add_bytes(const char *path, const void *bytes, uint32_t length)
{
    sysfs_node_t *node = sysfs_add(SYSFS_FILE, path, NULL);
    if (node != NULL && length < SYSFS_TEXT_MAX) {
        memcpy(node->text, bytes, length);
        node->length = length;
    }
}

static void sysfs_add_link(const char *path, const char *target)
{
    (void)sysfs_add(SYSFS_LINK, path, target);
}

static bool sysfs_norm(const char *path, char *buf, uint32_t cap)
{
    if (path == NULL || cap == 0u) {
        return false;
    }
    uint32_t len = (uint32_t)strlen(path);
    while (len > 1u && path[len - 1u] == '/') {
        --len;
    }
    if (len >= cap) {
        return false;
    }
    memcpy(buf, path, len);
    buf[len] = '\0';
    return true;
}

typedef struct {
    uint16_t vendor;
    uint16_t device;
    uint16_t subvendor;
    uint16_t subdevice;
    uint8_t revision;
    uint32_t domain;
    uint8_t bus;
    uint8_t dev;
    uint8_t func;
} sysfs_pci_t;

static void sysfs_slot_name(const sysfs_pci_t *pci, char *out, uint32_t cap)
{
    snprintf(out, cap, "%04x:%02x:%02x.%1x",
             (uint32_t)pci->domain, (uint32_t)pci->bus,
             (uint32_t)pci->dev, (uint32_t)pci->func);
}

static void sysfs_fill_pci(const pci_device_t *dev, sysfs_pci_t *out)
{
    memset(out, 0, sizeof(*out));
    out->domain = 0u;
    out->bus = dev->bus;
    out->dev = dev->device;
    out->func = dev->func;
    out->vendor = dev->vendor_id;
    out->device = dev->device_id;
    out->revision = dev->revision;

    uint32_t sub = pci_read_config(dev->bus, dev->device, dev->func, 0x2Cu);
    out->subvendor = (uint16_t)(sub & 0xFFFFu);
    out->subdevice = (uint16_t)((sub >> 16) & 0xFFFFu);
    if (out->subvendor == 0u || out->subvendor == 0xFFFFu) {
        out->subvendor = dev->vendor_id;
        out->subdevice = dev->device_id;
    }
}

static bool sysfs_locate_display_pci(sysfs_pci_t *out)
{
    uint32_t count = pci_get_device_count();
    for (uint32_t i = 0; i < count; ++i) {
        const pci_device_t *dev = pci_get_device(i);
        if (dev == NULL || dev->class_code != 0x03u) {
            continue;
        }
        sysfs_fill_pci(dev, out);
        return true;
    }
    return false;
}

static bool sysfs_locate_render_pci(const driver_display_t *gpu,
                                    sysfs_pci_t *out)
{
    uint8_t bus = 0u, device = 0u, function = 0u;
    if (gpu == NULL || gpu->gpu_get_pci_location == NULL ||
        !gpu->gpu_get_pci_location(&bus, &device, &function)) {
        return false;
    }
    uint32_t count = pci_get_device_count();
    for (uint32_t i = 0; i < count; ++i) {
        const pci_device_t *dev = pci_get_device(i);
        if (dev != NULL && dev->bus == bus && dev->device == device &&
            dev->func == function) {
            sysfs_fill_pci(dev, out);
            return true;
        }
    }
    return false;
}

static void sysfs_default_pci(sysfs_pci_t *out)
{
    memset(out, 0, sizeof(*out));

}

static void sysfs_publish_node(uint32_t major_num, uint32_t minor_num,
                               const char *devname, const sysfs_pci_t *pci,
                               const char *driver_name)
{
    char dir[SYSFS_PATH_MAX];
    char file[SYSFS_PATH_MAX];
    char text[SYSFS_TEXT_MAX];
    char slot[32];

    sysfs_slot_name(pci, slot, sizeof(slot));

    snprintf(dir, sizeof(dir), "/sys/dev/char/%u:%u",
             (uint32_t)major_num, (uint32_t)minor_num);
    sysfs_add_dir(dir);

    snprintf(text, sizeof(text),
             "MAJOR=%u\nMINOR=%u\nDEVNAME=%s\nDEVTYPE=drm\nPCI_SLOT_NAME=%s\nDRIVER=%s\n",
             (uint32_t)major_num, (uint32_t)minor_num, devname, slot, driver_name);
    snprintf(file, sizeof(file), "%s/uevent", dir);
    sysfs_add_file(file, text);

    snprintf(file, sizeof(file), "%s/device", dir);
    sysfs_add_dir(file);

    snprintf(text, sizeof(text),
             "MAJOR=%u\nMINOR=%u\nDEVNAME=%s\nDEVTYPE=drm\n"
             "PCI_SLOT_NAME=%s\nPCI_ID=%04X:%04X\nPCI_CLASS=038000\n"
             "PCI_SUBSYS_ID=%04X:%04X\nDRIVER=%s\n",
             (uint32_t)major_num, (uint32_t)minor_num, devname, slot,
             (uint32_t)pci->vendor, (uint32_t)pci->device,
             (uint32_t)pci->subvendor, (uint32_t)pci->subdevice,
             driver_name);
    snprintf(file, sizeof(file), "%s/device/uevent", dir);
    sysfs_add_file(file, text);

    snprintf(text, sizeof(text), "0x%04X\n", (uint32_t)pci->vendor);
    snprintf(file, sizeof(file), "%s/device/vendor", dir);
    sysfs_add_file(file, text);

    snprintf(text, sizeof(text), "0x%04X\n", (uint32_t)pci->device);
    snprintf(file, sizeof(file), "%s/device/device", dir);
    sysfs_add_file(file, text);

    snprintf(text, sizeof(text), "0x%04X\n", (uint32_t)pci->subvendor);
    snprintf(file, sizeof(file), "%s/device/subsystem_vendor", dir);
    sysfs_add_file(file, text);

    snprintf(text, sizeof(text), "0x%04X\n", (uint32_t)pci->subdevice);
    snprintf(file, sizeof(file), "%s/device/subsystem_device", dir);
    sysfs_add_file(file, text);

    snprintf(text, sizeof(text), "0x%02X\n", (uint32_t)pci->revision);
    snprintf(file, sizeof(file), "%s/device/revision", dir);
    sysfs_add_file(file, text);

    snprintf(file, sizeof(file), "%s/device/subsystem", dir);
    sysfs_add_link(file, "../../../../bus/pci");

    snprintf(file, sizeof(file), "%s/device/drm", dir);
    sysfs_add_dir(file);

    snprintf(file, sizeof(file), "%s/device/drm/card0", dir);
    sysfs_add_dir(file);

    snprintf(file, sizeof(file), "%s/device/drm/renderD128", dir);
    sysfs_add_dir(file);
}

static void sysfs_publish_input_event_node(uint32_t major_num, uint32_t minor_num,
                                           const char *devname)
{
    char dir[SYSFS_PATH_MAX];
    char file[SYSFS_PATH_MAX];
    char text[SYSFS_TEXT_MAX];

    snprintf(dir, sizeof(dir), "/sys/dev/char/%u:%u",
             (uint32_t)major_num, (uint32_t)minor_num);
    sysfs_add_dir(dir);

    snprintf(text, sizeof(text),
             "MAJOR=%u\nMINOR=%u\nDEVNAME=%s\nDEVTYPE=input\n",
             (uint32_t)major_num, (uint32_t)minor_num, devname);
    snprintf(file, sizeof(file), "%s/uevent", dir);
    sysfs_add_file(file, text);
}

static void sysfs_publish_firmware(void)
{
    extern const BOOT_INFO *kernel_get_boot_info(void);
    const BOOT_INFO *boot_info = kernel_get_boot_info();
    sysfs_add_dir("/sys/firmware");
    if (boot_info->Uefi != 0u) {
        const uint8_t secure[] = { EFI_VARIABLE_SHOWN, 0u, 0u, 0u, boot_info->SecureBoot };
        sysfs_add_dir("/sys/firmware/efi");
        sysfs_add_file("/sys/firmware/efi/fw_platform_size", "64\n");
        sysfs_add_dir("/sys/firmware/efi/efivars");
        sysfs_add_bytes("/sys/firmware/efi/efivars/SecureBoot-" EFI_GLOBAL_VARIABLE, secure,
                        (uint32_t)sizeof(secure));
    }
}

void sysfs_publish_tpm(void)
{
    sysfs_add_dir("/sys/class/tpm");
    sysfs_add_dir("/sys/class/tpm/tpm0");
    sysfs_add_file("/sys/class/tpm/tpm0/tpm_version_major", "2\n");
}

void sysfs_init(void)
{
    sysfs_add_dir("/sys");
    sysfs_add_dir("/sys/dev");
    sysfs_add_dir("/sys/dev/char");
    sysfs_add_dir("/sys/dev/block");
    sysfs_add_dir("/sys/block");
    sysfs_add_dir("/sys/class");
    sysfs_add_dir("/sys/bus");
    sysfs_add_dir("/sys/bus/pci");
    sysfs_add_dir("/sys/bus/event_source");
    sysfs_add_dir("/sys/bus/event_source/devices");
    sysfs_add_dir("/sys/bus/event_source/devices/software");
    sysfs_add_file("/sys/bus/event_source/devices/software/type", "1\n");
    sysfs_add_dir("/sys/fs");
    sysfs_publish_firmware();
    sysfs_add_dir("/sys/power");
    sysfs_add_dir("/sys/devices");
    sysfs_add_dir(SYS_MACHINE_ROOT);
    sysfs_add_dir(CGROUP_MOUNT);
    sysfs_add_dir(BPF_FS_MOUNT);
    sysfs_add_dir("/sys/kernel");
    sysfs_add_dir("/sys/kernel/cgroup");
    sysfs_add_file("/sys/kernel/cgroup/delegate", CGROUP_DELEGATED_FILES);
    sysfs_add_file("/sys/kernel/cgroup/features", "nsdelegate\npids_localevents\n");

    sysfs_publish_input_event_node(DEVFS_INPUT_MAJOR, DEVFS_INPUT_EVENT0_MINOR, "input/event0");
    sysfs_publish_input_event_node(DEVFS_INPUT_MAJOR, DEVFS_INPUT_EVENT1_MINOR, "input/event1");
}

void sysfs_publish_drm_nodes(void)
{
    sysfs_init();

    sysfs_pci_t display_pci;
    if (!sysfs_locate_display_pci(&display_pci)) {
        sysfs_default_pci(&display_pci);
    }

    const char *display_driver = display_manager_get_active_driver_name();
    if (display_driver == NULL) display_driver = "implus-display";

    sysfs_pci_t render_pci = display_pci;
    const char *render_driver = display_driver;
    (void)display_init_3d_backend();
    const driver_display_t *gpu = display_get_3d_driver();
    if (gpu != NULL && gpu->gpu_drm_name != NULL &&
        sysfs_locate_render_pci(gpu, &render_pci)) {
        render_driver = gpu->gpu_drm_name;
    }

    if (render_driver != display_driver) {
        display_pci = render_pci;
        display_driver = render_driver;
    }
    sysfs_publish_node(DEVFS_DRM_MAJOR, DEVFS_DRM_CARD_MINOR, "dri/card0",
                       &display_pci, display_driver);
    sysfs_publish_node(DEVFS_DRM_MAJOR, DEVFS_DRM_RENDER_MINOR,
                       "dri/renderD128", &render_pci, render_driver);
}

static bool sysfs_text_is_static(const char *text)
{
    return text >= (const char *)g_sysfs_nodes && text < (const char *)(g_sysfs_nodes + SYSFS_NODE_MAX);
}

static uint32_t sysfs_text_length(const char *text)
{
    if (!sysfs_text_is_static(text)) {
        return (uint32_t)strlen(text);
    }
    const size_t index = (size_t)(text - (const char *)g_sysfs_nodes) / sizeof(sysfs_node_t);
    return g_sysfs_nodes[index].length;
}

static bool is_live(const char *path)
{
    return sys_block_owns(path) || sys_power_owns(path) || sys_machine_owns(path);
}

static bool is_live_directory(const char *path)
{
    return sys_block_is_directory(path) || sys_power_is_directory(path) ||
           sys_machine_is_directory(path);
}

static bool live_text(const char *path, char *text, uint32_t cap)
{
    return sys_power_owns(path)     ? sys_power_text(path, text, cap)
           : sys_machine_owns(path) ? sys_machine_text(path, text, cap)
                                    : sys_block_text(path, text, cap);
}

static bool live_entry(const char *path, uint32_t index, vfs_dirent_t *out)
{
    return sys_power_owns(path)     ? sys_power_entry(path, index, out)
           : sys_machine_owns(path) ? sys_machine_entry(path, index, out)
                                    : sys_block_entry(path, index, out);
}

static bool sysfs_find_live_file(const char *path, vfs_file_t *out_file)
{
    char text[SYSFS_LIVE_MAX];
    if (!live_text(path, text, sizeof(text))) {
        return false;
    }
    const size_t length = strlen(text);
    char *kept = (char *)malloc(length + 1u);
    if (kept == NULL) {
        return false;
    }
    memcpy(kept, text, length + 1u);
    uint64_t id = 0xcbf29ce484222325ull;
    for (const char *p = path; *p != '\0'; ++p) {
        id = (id ^ (uint8_t)*p) * 0x100000001b3ull;
    }
    memset(out_file, 0, sizeof(*out_file));
    const uint64_t write_id = sys_power_write_id(path);
    out_file->internal_id = write_id != 0u ? write_id : id >> 1;
    out_file->size = length;
    out_file->driver_data = kept;
    return true;
}

static bool sysfs_vfs_find_file(const char *path, vfs_file_t *out_file)
{
    char norm[SYSFS_PATH_MAX];
    if (out_file == NULL || !sysfs_norm(path, norm, sizeof(norm))) {
        return false;
    }
    if (is_live(norm)) {
        return sysfs_find_live_file(norm, out_file);
    }
    sysfs_node_t *node = sysfs_find(norm);

    if (node == NULL || node->kind != SYSFS_FILE) {
        return false;
    }
    memset(out_file, 0, sizeof(*out_file));
    out_file->internal_id = (uint64_t)(node - g_sysfs_nodes) + 1u;
    out_file->size = node->length;
    out_file->driver_data = node->text;
    return true;
}

static bool sysfs_vfs_read_at(vfs_file_t *file, uint64_t offset,
                              uint8_t *buffer, uint32_t size)
{
    if (file == NULL || file->driver_data == NULL || buffer == NULL) {
        return false;
    }
    const char *text = (const char *)file->driver_data;
    const uint32_t total = sysfs_text_length(text);
    if (offset > total || size > total - offset) {
        return false;
    }
    memcpy(buffer, text + offset, size);
    return true;
}

static bool sysfs_vfs_read_file(vfs_file_t *file, uint8_t *buffer)
{
    return sysfs_vfs_read_at(file, 0u, buffer,
                             file != NULL ? (uint32_t)file->size : 0u);
}

static bool sysfs_vfs_write_file(vfs_file_t *file, const uint8_t *buffer)
{
    (void)file;
    (void)buffer;
    return false;
}

static bool sysfs_vfs_write_at(vfs_file_t *file, uint64_t offset,
                               const uint8_t *buffer, uint32_t size)
{
    (void)file;
    (void)offset;
    (void)buffer;
    (void)size;
    return false;
}

static bool sysfs_vfs_truncate(vfs_file_t *file, uint64_t new_size)
{
    return file != NULL && new_size == 0u;
}

static int64_t sysfs_vfs_dev_write(vfs_file_t *file, const uint8_t *buffer, uint64_t length,
                                   uint32_t nonblock)
{
    (void)nonblock;
    return sys_power_write(file->internal_id, buffer, length);
}

static int32_t sysfs_vfs_get_mode(const char *path, vfs_file_t *file)
{
    char norm[SYSFS_PATH_MAX];
    (void)file;
    if (path == NULL || !sysfs_norm(path, norm, sizeof(norm))) {
        return -1;
    }
    if (sys_power_write_id(norm) != 0u) {
        return 0644;
    }
    const sysfs_node_t *node = sysfs_find(norm);
    const bool directory = is_live_directory(norm) ||
                           (node != NULL && node->kind == SYSFS_DIR);
    return directory ? 0755 : 0444;
}

static uint64_t sysfs_vfs_get_file_size(vfs_file_t *file)
{
    if (file == NULL) {
        return 0u;
    }
    if (file->driver_data != NULL) {
        return sysfs_text_length((const char *)file->driver_data);
    }
    return file->size;
}

static bool sysfs_vfs_creat(const char *path)
{
    (void)path;
    return false;
}

static bool sysfs_vfs_mkdir(const char *path)
{
    (void)path;
    return false;
}

static bool sysfs_vfs_unlink(const char *path)
{
    (void)path;
    return false;
}

static bool sysfs_vfs_close_file(vfs_file_t *file)
{
    if (file != NULL && file->driver_data != NULL &&
        !sysfs_text_is_static((const char *)file->driver_data)) {
        free(file->driver_data);
        file->driver_data = NULL;
    }
    return true;
}

#define SYSFS_DIR_HANDLE_MAX 128u

typedef struct {
    uint8_t in_use;
    uint32_t dir_index;
    uint32_t cursor;
    char path[SYSFS_PATH_MAX];
} sysfs_dir_t;

static sysfs_dir_t g_sysfs_dirs[SYSFS_DIR_HANDLE_MAX];

static int32_t sysfs_vfs_opendir(const char *path)
{
    char norm[SYSFS_PATH_MAX];
    if (!sysfs_norm(path, norm, sizeof(norm))) {
        return -1;
    }
    const bool block = is_live(norm);
    sysfs_node_t *node = block ? NULL : sysfs_find(norm);
    if (block ? !is_live_directory(norm)
              : node == NULL || node->kind != SYSFS_DIR) {
        return -1;
    }
    uint32_t index = block ? 0u : (uint32_t)(node - g_sysfs_nodes);
    for (uint32_t i = 0; i < SYSFS_DIR_HANDLE_MAX; ++i) {
        if (!g_sysfs_dirs[i].in_use) {
            g_sysfs_dirs[i].in_use = 1u;
            g_sysfs_dirs[i].dir_index = index;
            g_sysfs_dirs[i].cursor = 0u;
            g_sysfs_dirs[i].path[0] = '\0';
            if (block) {
                strcpy(g_sysfs_dirs[i].path, norm);
            }
            return (int32_t)i;
        }
    }
    return -1;
}

static int32_t sysfs_vfs_readdir(int32_t handle, vfs_dirent_t *out_entry)
{
    if (handle < 0 || (uint32_t)handle >= SYSFS_DIR_HANDLE_MAX ||
        !g_sysfs_dirs[handle].in_use || out_entry == NULL) {
        return -1;
    }
    sysfs_dir_t *dir = &g_sysfs_dirs[handle];
    if (dir->path[0] != '\0') {
        const uint32_t at = dir->cursor++;
        return live_entry(dir->path, at, out_entry) ? 1 : 0;
    }
    const char *prefix = g_sysfs_nodes[dir->dir_index].path;
    uint32_t prefix_len = (uint32_t)strlen(prefix);

    while (dir->cursor < g_sysfs_count) {
        const sysfs_node_t *node = &g_sysfs_nodes[dir->cursor];
        ++dir->cursor;
        if (node->kind == SYSFS_EMPTY) {
            continue;
        }
        if (strncmp(node->path, prefix, prefix_len) != 0) {
            continue;
        }
        const char *rel = node->path + prefix_len;
        if (rel[0] != '/') {
            continue;
        }
        ++rel;
        if (strchr(rel, '/') != NULL) {
            continue;
        }
        strncpy(out_entry->name, rel, sizeof(out_entry->name) - 1u);
        out_entry->name[sizeof(out_entry->name) - 1u] = '\0';
        out_entry->size = (node->kind == SYSFS_FILE)
                              ? node->length
                              : 0u;
        out_entry->is_directory = (node->kind == SYSFS_DIR);
        return 1;
    }
    return 0;
}

static int32_t sysfs_vfs_closedir(int32_t handle)
{
    if (handle < 0 || (uint32_t)handle >= SYSFS_DIR_HANDLE_MAX ||
        !g_sysfs_dirs[handle].in_use) {
        return -1;
    }
    g_sysfs_dirs[handle].in_use = 0u;
    return 0;
}

static int32_t sysfs_vfs_readlink(const char *path, char *buf, uint32_t size)
{
    char norm[SYSFS_PATH_MAX];
    if (buf == NULL || size == 0u || !sysfs_norm(path, norm, sizeof(norm))) {
        return -1;
    }
    char moving[SYSFS_PATH_MAX];
    const char *target = NULL;
    if (sys_machine_owns(norm)) {
        target = sys_machine_link(norm, moving, sizeof(moving)) ? moving : NULL;
    } else if (sys_block_owns(norm)) {
        target = sys_block_link(norm, moving, sizeof(moving)) ? moving : NULL;
    } else {
        const sysfs_node_t *node = sysfs_find(norm);
        target = node != NULL && node->kind == SYSFS_LINK ? node->text : NULL;
    }
    if (target == NULL) {
        return -1;
    }
    uint32_t len = (uint32_t)strlen(target);
    if (len >= size) {
        len = size;
    }
    memcpy(buf, target, len);
    return (int32_t)len;
}

static void sysfs_vfs_list_root(void)
{
}

static void sysfs_vfs_set_case_sensitive(bool enabled)
{
    (void)enabled;
}

static bool sysfs_vfs_get_case_sensitive(void)
{
    return true;
}

static const vfs_driver_t g_sysfs_vfs_driver = {
    .fs_type = "sysfs",
    .media_kind = VFS_MEDIA_KIND_PSEUDO,
    .prefix = NULL,
    .find_file = sysfs_vfs_find_file,
    .read_file = sysfs_vfs_read_file,
    .write_file = sysfs_vfs_write_file,
    .read_at = sysfs_vfs_read_at,
    .write_at = sysfs_vfs_write_at,
    .truncate = sysfs_vfs_truncate,
    .get_file_size = sysfs_vfs_get_file_size,
    .creat = sysfs_vfs_creat,
    .mkdir = sysfs_vfs_mkdir,
    .opendir = sysfs_vfs_opendir,
    .readdir = sysfs_vfs_readdir,
    .closedir = sysfs_vfs_closedir,
    .close_file = sysfs_vfs_close_file,
    .unlink = sysfs_vfs_unlink,
    .list_root = sysfs_vfs_list_root,
    .set_case_sensitive = sysfs_vfs_set_case_sensitive,
    .get_case_sensitive = sysfs_vfs_get_case_sensitive,
    .readlink = sysfs_vfs_readlink,
    .dev_write = sysfs_vfs_dev_write,
    .get_mode = sysfs_vfs_get_mode,
};

const vfs_driver_t *sysfs_vfs_get_driver(void)
{
    return &g_sysfs_vfs_driver;
}
