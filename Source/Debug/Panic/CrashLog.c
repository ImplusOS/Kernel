#include "CrashLog.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "Core/Process/ProcessManager.h"
#include "Core/Timer/Timer.h"
#include "Core/VFS/VFS.h"
#include "Debug/Serial/Serial.h"
#include "MemoryManagement/KernelImage.h"
#include "SMP/SMP.h"

#define CRASH_LOG_BYTES (64u * 1024u)
#define CRASH_LOG_MARK  "ImplusOS crash report"
#define CRASH_PATH_MAX  64u

static vfs_file_t g_crash_file;
static bool g_crash_file_ready;
static char g_crash_text[CRASH_LOG_BYTES];

static bool crash_file_find(const char *path)
{
    memset(&g_crash_file, 0, sizeof(g_crash_file));
    return vfs_find_file(path, &g_crash_file);
}

static bool crash_file_holds_report(void)
{
    char mark[sizeof(CRASH_LOG_MARK) - 1u];
    return g_crash_file.size >= sizeof(mark) &&
           vfs_read_at(&g_crash_file, 0u, (uint8_t *)mark, sizeof(mark)) &&
           memcmp(mark, CRASH_LOG_MARK, sizeof(mark)) == 0;
}

static bool crash_file_reserve(const char *path)
{
    memset(g_crash_text, '\n', sizeof(g_crash_text));
    return vfs_creat(path) && crash_file_find(path) &&
           vfs_write_at(&g_crash_file, 0u, (const uint8_t *)g_crash_text,
                        sizeof(g_crash_text));
}

void crash_log_open(const char *path)
{
    char old_path[CRASH_PATH_MAX + 4u];
    if (path == NULL || strlen(path) >= CRASH_PATH_MAX) {
        return;
    }
    bool found = crash_file_find(path);
    if (found && crash_file_holds_report()) {
        vfs_release_lookup(&g_crash_file);
        (void)snprintf(old_path, sizeof(old_path), "%s.old", path);
        (void)vfs_rename(path, old_path);
        serial_write_string("[crash] the last run ended in a crash; report: ");
        serial_write_string(old_path);
        serial_write_string("\n");
        found = false;
    }
    if (found && g_crash_file.size != CRASH_LOG_BYTES) {
        vfs_release_lookup(&g_crash_file);
        found = false;
    }
    g_crash_file_ready = found || crash_file_reserve(path);
    if (!g_crash_file_ready) {
        serial_write_string("[crash] no room for a crash report\n");
    }
}

void crash_log_close(void)
{
    if (g_crash_file_ready) {
        g_crash_file_ready = false;
        vfs_release_lookup(&g_crash_file);
    }
}

void crash_log_save(const char *subject, const char *detail)
{
    if (!g_crash_file_ready) {
        return;
    }
    g_crash_file_ready = false;

    const char *program = process_get_current_name_str();
    int used = snprintf(g_crash_text, sizeof(g_crash_text),
                        CRASH_LOG_MARK "\nwhat: %s: %s\nup: %llu ms\ncpu: %u\n"
                        "program: %s (pid %d)\nkernel base: 0x%llx\n\n",
                        subject != NULL ? subject : "?", detail != NULL ? detail : "?",
                        (unsigned long long)(timer_monotonic_ns() / 1000000u),
                        smp_get_current_cpu_id(), program != NULL ? program : "-",
                        process_get_current_pid(),
                        (unsigned long long)kernel_image_virt_base());
    if (used < 0) {
        return;
    }
    uint32_t end = (uint32_t)used;
    end += serial_copy_log(g_crash_text + end, (uint32_t)sizeof(g_crash_text) - end);
    memset(g_crash_text + end, '\n', sizeof(g_crash_text) - end);

    const bool ok = vfs_write_at(&g_crash_file, 0u, (const uint8_t *)g_crash_text,
                                 sizeof(g_crash_text));
    vfs_sync();
    serial_write_string(ok ? "[crash] report saved\n" : "[crash] report not saved\n");
}
