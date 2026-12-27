#include "Compat/Linux/Linux_Fanotify.h"
#include "Compat/Linux/Linux_ProcessHandle.h"

#include <stddef.h>
#include <string.h>

#include "Compat/Linux/Linux_FdTable.h"
#include "Compat/Linux/Syscall_LinuxCompat.h"
#include "Core/Process/Capability.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Syscall/Syscall_File.h"
#include "Core/Usercopy/Usercopy.h"
#include "Core/VFS/Fanotify.h"
#include "Core/VFS/FsNotify.h"
#include "Core/VFS/MountTable.h"
#include "Core/VFS/VFS_Access.h"

#define ERROR_PERMISSION (-1)
#define ERROR_NOT_FOUND  (-2)
#define ERROR_BAD_FD     (-9)
#define ERROR_AGAIN      (-11)
#define ERROR_ACCESS     (-13)
#define ERROR_FAULT      (-14)
#define ERROR_EXISTS     (-17)
#define ERROR_NOT_FOLDER (-20)
#define ERROR_FOLDER     (-21)
#define ERROR_INVALID    (-22)
#define ERROR_NOT_FOLDER_EVENT ERROR_NOT_FOLDER

#define INIT_CLOEXEC         0x001u
#define INIT_NONBLOCK        0x002u
#define INIT_CONTENT         0x004u
#define INIT_BEFORE_CONTENT  0x008u
#define INIT_UNLIMITED_QUEUE 0x010u
#define INIT_UNLIMITED_MARKS 0x020u
#define INIT_CLASSES         (INIT_CONTENT | INIT_BEFORE_CONTENT)
#define INIT_REPORTS         0x3F80u
#define INIT_KNOWN           (0x3Fu | INIT_REPORTS)
#define INIT_ADMIN_ONLY      (INIT_CLASSES | INIT_UNLIMITED_QUEUE | INIT_UNLIMITED_MARKS | \
                              FANOTIFY_REPORT_THREAD | FANOTIFY_REPORT_OPEN_ERROR | \
                              FANOTIFY_REPORT_PROCESS)

#define MARK_ADD             0x001u
#define MARK_REMOVE          0x002u
#define MARK_DONT_FOLLOW     0x004u
#define MARK_ONLY_FOLDER     0x008u
#define MARK_MOUNT           0x010u
#define MARK_OLD_IGNORE      0x020u
#define MARK_SURVIVES        0x040u
#define MARK_FLUSH           0x080u
#define MARK_FILESYSTEM      0x100u
#define MARK_EVICTABLE       0x200u
#define MARK_IGNORE          0x400u
#define MARK_KNOWN           0x7FFu
#define MARK_COMMANDS        (MARK_ADD | MARK_REMOVE | MARK_FLUSH)
#define MARK_SCOPES          (MARK_MOUNT | MARK_FILESYSTEM)
#define MARK_IGNORES         (MARK_OLD_IGNORE | MARK_IGNORE)

#define OPEN_NONBLOCK        04000u
#define OPEN_CLOEXEC         02000000u
#define OPEN_ACCESS          3u
#define OPEN_EVENT_FLAGS     (OPEN_ACCESS | 02000u | OPEN_NONBLOCK | 04010000u | OPEN_CLOEXEC | \
                              0100000u | 01000000u)

#define EVENT_FLAGS          (FANOTIFY_EVENT_ON_CHILD | FANOTIFY_ON_DIRECTORY)
#define ENTRY_EVENTS         (FSNOTIFY_CREATE | FSNOTIFY_DELETE | FSNOTIFY_MOVED_FROM | \
                              FSNOTIFY_MOVED_TO | FANOTIFY_RENAME)
#define DESCRIPTOR_EVENTS    (FSNOTIFY_ACCESS | FSNOTIFY_MODIFY | FSNOTIFY_CLOSE_WRITE | \
                              FSNOTIFY_CLOSE_NOWRITE | FSNOTIFY_OPEN | FANOTIFY_OPEN_EXEC | \
                              FANOTIFY_PERMISSIONS)
#define ALL_EVENTS           (DESCRIPTOR_EVENTS | ENTRY_EVENTS | FSNOTIFY_ATTRIB | \
                              FSNOTIFY_DELETE_SELF | FSNOTIFY_MOVE_SELF)

#define RECORD_VERSION       3u
#define NAME_ROUND           3u
#define NO_DESCRIPTOR        (-1)
#define NO_PROCESS_DESCRIPTOR (-2)
#define ANSWER_ALLOW         1u
#define ANSWER_DENY          2u
#define EVENT_BYTES_MAX      1024u

typedef struct {
    uint32_t length;
    uint8_t  version;
    uint8_t  reserved;
    uint16_t header_length;
    uint64_t mask;
    int32_t  fd;
    int32_t  pid;
} event_header_t;

typedef struct {
    uint8_t  type;
    uint8_t  reserved;
    uint16_t length;
    uint32_t filesystem[2];
    uint32_t handle_bytes;
    int32_t  handle_type;
    uint8_t  handle[LINUX_HANDLE_BYTES];
} id_record_t;

typedef struct {
    uint8_t  type;
    uint8_t  reserved;
    uint16_t length;
    int32_t  fd;
} process_record_t;

typedef struct {
    int32_t  fd;
    uint32_t response;
} answer_t;

_Static_assert(sizeof(event_header_t) == FANOTIFY_EVENT_BYTES, "event header size");
_Static_assert(sizeof(id_record_t) == 28u, "id record size");

static bool is_administrator(void)
{
    return process_may_administer() && process_has_capability(CAPABILITY_SYS_ADMIN);
}

int64_t linux_fanotify_init(uint64_t flags, uint64_t event_flags)
{
    const uint32_t report = (uint32_t)flags & INIT_REPORTS;
    const uint32_t class = (uint32_t)flags & INIT_CLASSES;
    const bool ids = (report & FANOTIFY_REPORT_IDS) != 0u;
    const bool administrator = is_administrator();
    if (!administrator && ((flags & INIT_ADMIN_ONLY) != 0u || !ids)) {
        return ERROR_PERMISSION;
    }
    const bool name_alone = (report & FANOTIFY_REPORT_NAME) != 0u &&
                            (report & FANOTIFY_REPORT_FOLDER) == 0u;
    const bool target_alone = (report & FANOTIFY_REPORT_TARGET) != 0u &&
                              (report & (FANOTIFY_REPORT_NAME | FANOTIFY_REPORT_OBJECT)) !=
                                  (FANOTIFY_REPORT_NAME | FANOTIFY_REPORT_OBJECT);
    if ((flags & ~(uint64_t)INIT_KNOWN) != 0u || class == INIT_CLASSES ||
        (event_flags & ~(uint64_t)OPEN_EVENT_FLAGS) != 0u ||
        (event_flags & OPEN_ACCESS) == OPEN_ACCESS || (ids && class != 0u) || name_alone ||
        target_alone) {
        return ERROR_INVALID;
    }
    const fanotify_options_t options = {
        .report = report,
        .class = class == INIT_CONTENT          ? (uint32_t)FANOTIFY_CLASS_CONTENT
                 : class == INIT_BEFORE_CONTENT ? (uint32_t)FANOTIFY_CLASS_BEFORE_CONTENT
                                                : (uint32_t)FANOTIFY_CLASS_NOTIFY,
        .open_flags = (uint32_t)event_flags,
        .owner = process_access_uid(process_get_current_pid()),
        .privileged = administrator,
        .unlimited_queue = (flags & INIT_UNLIMITED_QUEUE) != 0u,
        .unlimited_marks = (flags & INIT_UNLIMITED_MARKS) != 0u,
    };
    return (int64_t)syscall_file_create_fanotify(
        &options, (flags & INIT_NONBLOCK) != 0u ? OPEN_NONBLOCK : 0u);
}

static bool is_one_bit(uint32_t value)
{
    return value != 0u && (value & (value - 1u)) == 0u;
}

static int64_t check_mark(const fanotify_options_t *group, uint32_t flags, uint32_t mask)
{
    const uint32_t scope = flags & MARK_SCOPES;
    const bool ids = (group->report & FANOTIFY_REPORT_IDS) != 0u;
    const uint32_t id_events = mask & ~(DESCRIPTOR_EVENTS | EVENT_FLAGS);
    if (scope != 0u && (!group->privileged || !is_administrator())) {
        return ERROR_PERMISSION;
    }
    if (((mask & FANOTIFY_PERMISSIONS) != 0u && group->class == FANOTIFY_CLASS_NOTIFY) ||
        ((flags & MARK_EVICTABLE) != 0u && scope != 0u) ||
        (id_events != 0u && (!ids || scope == MARK_MOUNT)) ||
        ((mask & FANOTIFY_RENAME) != 0u && (group->report & FANOTIFY_REPORT_NAME) == 0u)) {
        return ERROR_INVALID;
    }
    return 0;
}

static int64_t check_place(const linux_place_t *place, const fanotify_options_t *group,
                           uint32_t flags, uint32_t mask)
{
    const uint32_t scope = flags & MARK_SCOPES;
    if ((flags & MARK_ONLY_FOLDER) != 0u && !place->is_folder) {
        return ERROR_NOT_FOLDER;
    }
    if (!vfs_may(place->path, VFS_MAY_READ)) {
        return ERROR_ACCESS;
    }
    if (!place->is_folder && scope == 0u && (mask & (ENTRY_EVENTS | EVENT_FLAGS)) != 0u &&
        ((group->report & FANOTIFY_REPORT_TARGET) != 0u || (mask & FANOTIFY_RENAME) != 0u ||
         (flags & MARK_IGNORE) != 0u)) {
        return ERROR_NOT_FOLDER;
    }
    if ((flags & (MARK_IGNORE | MARK_SURVIVES | MARK_ADD)) == (MARK_IGNORE | MARK_ADD)) {
        return scope != 0u ? ERROR_INVALID : place->is_folder ? ERROR_FOLDER : 0;
    }
    return 0;
}

int64_t linux_fanotify_mark(int32_t fd, uint64_t flags64, uint64_t mask64, uint64_t dirfd,
                            uint64_t path_ptr)
{
    const uint32_t flags = (uint32_t)flags64;
    const uint32_t scope = flags & MARK_SCOPES;
    const uint32_t ignore = flags & MARK_IGNORES;
    uint32_t mask = (uint32_t)mask64;
    fanotify_options_t group;
    if ((mask64 >> 32u) != 0u || (flags & ~MARK_KNOWN) != 0u || scope == MARK_SCOPES ||
        ignore == MARK_IGNORES || !is_one_bit(flags & MARK_COMMANDS)) {
        return ERROR_INVALID;
    }
    const bool flush = (flags & MARK_FLUSH) != 0u;
    if (flush ? (flags & ~(MARK_SCOPES | MARK_FLUSH)) != 0u
              : mask == 0u || (mask & ~(ALL_EVENTS | EVENT_FLAGS)) != 0u) {
        return ERROR_INVALID;
    }
    if (ignore == MARK_OLD_IGNORE) {
        mask &= ~EVENT_FLAGS;
    }
    const int32_t instance = syscall_file_fanotify_instance(fd);
    if (instance < 0 || !fanotify_options(instance, &group)) {
        return ERROR_INVALID;
    }
    int64_t result = check_mark(&group, flags, flush ? 0u : mask);
    if (result < 0) {
        return result;
    }
    const fanotify_scope_t where = scope == MARK_MOUNT        ? FANOTIFY_SCOPE_MOUNT
                                   : scope == MARK_FILESYSTEM ? FANOTIFY_SCOPE_FILESYSTEM
                                                              : FANOTIFY_SCOPE_OBJECT;
    if (flush) {
        fanotify_flush(instance, where);
        return 0;
    }
    linux_place_t place;
    result = path_ptr != 0u ? linux_locate(dirfd, path_ptr, (flags & MARK_DONT_FOLLOW) == 0u, &place)
                            : linux_locate_descriptor((int32_t)dirfd, &place);
    if (result == 0) {
        result = check_place(&place, &group, flags, mask);
    }
    if (result < 0) {
        return result;
    }
    if (ignore == 0u && (flags & MARK_ADD) != 0u &&
        (group.report & FANOTIFY_REPORT_FOLDER) != 0u && place.is_folder) {
        mask |= FANOTIFY_EVENT_ON_CHILD;
    }
    if (!place.is_folder && where == FANOTIFY_SCOPE_OBJECT) {
        mask &= ~FANOTIFY_EVENT_ON_CHILD;
    }
    const fanotify_mark_t request = {
        .scope = where,
        .path = place.path,
        .mask = mask,
        .remove = (flags & MARK_REMOVE) != 0u,
        .ignore = ignore != 0u,
        .ignore_has_flags = ignore == MARK_IGNORE,
        .survives_change = (flags & MARK_SURVIVES) != 0u,
        .evictable = (flags & MARK_EVICTABLE) != 0u,
    };
    return (int64_t)fanotify_mark(instance, &request);
}

static uint32_t record_bytes(const fanotify_record_t *record)
{
    const uint32_t name = record->name != NULL ? (uint32_t)strlen(record->name) + 1u : 0u;
    return ((uint32_t)sizeof(id_record_t) + name + NAME_ROUND) & ~NAME_ROUND;
}

static uint32_t event_bytes(const fanotify_event_t *event)
{
    uint32_t bytes = FANOTIFY_EVENT_BYTES;
    for (uint32_t i = 0u; i < event->record_count; ++i) {
        bytes += record_bytes(&event->records[i]);
    }
    if (event->names_process) {
        bytes += (uint32_t)sizeof(process_record_t);
    }
    return bytes;
}

static int32_t open_for_listener(const fanotify_event_t *event, const fanotify_options_t *group)
{
    char path[FANOTIFY_PATH_MAX];
    if (event->path == NULL || event->seen_path == NULL ||
        strlen(event->seen_path) >= sizeof(path)) {
        return ERROR_NOT_FOUND;
    }
    memcpy(path, event->seen_path, strlen(event->seen_path) + 1u);
    mount_express(event->path, path, sizeof(path));
    const int32_t global =
        syscall_file_open_quietly(path, group->open_flags & ~(uint64_t)OPEN_CLOEXEC);
    if (global < 0) {
        return global;
    }
    const int32_t fd = lxfd_install(global, (group->open_flags & OPEN_CLOEXEC) != 0u, 0);
    if (fd < 0) {
        linux_close_number(global);
    }
    return fd;
}

static void close_for_listener(int32_t fd)
{
    int32_t global = -1;
    if (fd >= 0 && lxfd_remove(fd, &global) > 0) {
        linux_close_number(global);
    }
}

static uint32_t write_event(const fanotify_event_t *event, const fanotify_options_t *group,
                            int32_t fd, int32_t process, uint8_t out[EVENT_BYTES_MAX])
{
    const int32_t own = (group->report & FANOTIFY_REPORT_THREAD) != 0u
                            ? process_get_current_tid() : process_get_current_pid();
    const bool hidden = !group->privileged && event->reported_id != own;
    const int32_t seen = hidden ? 0 : process_pid_as_seen_by_current(event->reported_id);
    const event_header_t header = {
        .length = event_bytes(event),
        .version = RECORD_VERSION,
        .header_length = (uint16_t)sizeof(header),
        .mask = event->mask,
        .fd = fd,
        .pid = seen > 0 ? seen : 0,
    };
    memset(out, 0, header.length);
    memcpy(out, &header, sizeof(header));
    uint32_t at = (uint32_t)sizeof(header);
    for (uint32_t i = 0u; i < event->record_count; ++i) {
        const fanotify_record_t *from = &event->records[i];
        id_record_t record = {
            .type = (uint8_t)from->type,
            .length = (uint16_t)record_bytes(from),
            .filesystem = { event->device, 0u },
            .handle_bytes = LINUX_HANDLE_BYTES,
            .handle_type = LINUX_HANDLE_TYPE,
        };
        memcpy(record.handle, &from->handle, sizeof(record.handle));
        memcpy(out + at, &record, sizeof(record));
        if (from->name != NULL) {
            memcpy(out + at + sizeof(record), from->name, strlen(from->name));
        }
        at += record.length;
    }
    if (event->names_process) {
        const process_record_t record = {
            .type = FANOTIFY_RECORD_PROCESS,
            .length = (uint16_t)sizeof(record),
            .fd = process,
        };
        memcpy(out + at, &record, sizeof(record));
    }
    return header.length;
}

static int32_t open_process(const fanotify_event_t *event, const fanotify_options_t *group)
{
    if (event->process == PROCESS_HANDLE_NONE) {
        return NO_DESCRIPTOR;
    }
    process_handle_retain(event->process);
    const int64_t fd = linux_pidfd_give(event->process,
                                        (group->report & FANOTIFY_REPORT_THREAD) != 0u);
    return fd >= 0 ? (int32_t)fd : NO_PROCESS_DESCRIPTOR;
}

static int64_t give_event(int32_t instance, const fanotify_options_t *group,
                          fanotify_event_t *event, uint64_t buf)
{
    uint8_t out[EVENT_BYTES_MAX];
    const bool asks = (event->mask & FANOTIFY_PERMISSIONS) != 0u;
    const bool with_descriptor = (group->report & FANOTIFY_REPORT_IDS) == 0u &&
                                 event->mask != FANOTIFY_Q_OVERFLOW;
    int32_t fd = with_descriptor ? open_for_listener(event, group) : NO_DESCRIPTOR;
    int32_t process = NO_DESCRIPTOR;
    int64_t result = 0;
    if (with_descriptor && fd < 0 && (group->report & FANOTIFY_REPORT_OPEN_ERROR) == 0u) {
        result = fd == ERROR_NOT_FOUND ? 0 : fd;
    } else {
        process = open_process(event, group);
        const uint32_t bytes = write_event(event, group, fd, process, out);
        result = copy_to_user((void *)(uintptr_t)buf, out, bytes) != 0u ? ERROR_FAULT
                                                                        : (int64_t)bytes;
    }
    if (result <= 0) {
        close_for_listener(with_descriptor ? fd : NO_DESCRIPTOR);
        close_for_listener(process);
    }
    if (asks && result > 0) {
        fanotify_await_answer(instance, event, fd);
        return result;
    }
    if (asks) {
        fanotify_decide(event, false);
    }
    fanotify_drop(event);
    return result;
}

int64_t linux_fanotify_read(int32_t fd, uint64_t buf, uint64_t count)
{
    const int32_t instance = syscall_file_fanotify_instance(fd);
    fanotify_options_t group;
    if (instance < 0 || !fanotify_options(instance, &group)) {
        return ERROR_INVALID;
    }
    uint64_t total = 0u;
    for (;;) {
        bool too_small = false;
        fanotify_event_t *event = fanotify_take(instance, count - total, event_bytes, &too_small);
        if (event == NULL) {
            return total != 0u ? (int64_t)total : too_small ? ERROR_INVALID : ERROR_AGAIN;
        }
        const int64_t given = give_event(instance, &group, event, buf + total);
        if (given < 0) {
            return total != 0u ? (int64_t)total : given;
        }
        total += (uint64_t)given;
    }
}

int64_t linux_fanotify_write(int32_t fd, uint64_t buf, uint64_t count)
{
    const int32_t instance = syscall_file_fanotify_instance(fd);
    fanotify_options_t group;
    answer_t answer;
    if (instance < 0 || !fanotify_options(instance, &group) ||
        group.class == FANOTIFY_CLASS_NOTIFY || count < sizeof(answer)) {
        return ERROR_INVALID;
    }
    if (copy_from_user(&answer, (const void *)(uintptr_t)buf, sizeof(answer)) != 0u) {
        return ERROR_FAULT;
    }
    if (answer.fd < 0 || (answer.response != ANSWER_ALLOW && answer.response != ANSWER_DENY)) {
        return ERROR_INVALID;
    }
    const int32_t result = fanotify_answer(instance, answer.fd, answer.response == ANSWER_ALLOW);
    return result < 0 ? result : (int64_t)sizeof(answer);
}
