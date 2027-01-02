#include "SystemRoot.h"

#include "Core/VFS/VFS.h"
#include "Debug/Panic/CrashLog.h"
#include "Debug/Serial/Serial.h"
#include "Drivers/Module/FS_VFS_Bridge.h"
#include "Platform/IO/IO.h"

#define KERNEL_LOG_PATH "/Kernel.log"
#define CRASH_LOG_PATH  "/Crash.log"

void system_root_open_logs(void)
{
    serial_enable_file_logging(KERNEL_LOG_PATH);
    crash_log_open(CRASH_LOG_PATH);
}

void system_root_close_logs(void)
{
    serial_close_file_logging();
    crash_log_close();
}

os_status_t system_root_move(uint32_t disk, uint64_t first_sector)
{
    const disk_root_t before = disk_get_root();
    system_root_close_logs();
    disk_set_root(&(disk_root_t){ .moved = true, .disk = disk, .first_sector = first_sector });
    const bool moved = fs_bridge_restart_root();
    if (moved) {
        vfs_forget_content();
        serial_write_string("[fs] the root moved to another volume\n");
    } else {
        disk_set_root(&before);
        (void)fs_bridge_restart_root();
    }
    system_root_open_logs();
    return moved ? OS_STATUS_OK : OS_STATUS_BUSY;
}
