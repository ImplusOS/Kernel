#include "Compat/Linux/Linux_CoreDump.h"

#include "Compat/Linux/Linux_Registers.h"
#include "Core/Memory/FileMap.h"
#include "Core/Memory/Vma.h"
#include "Core/Process/ProcessMemory.h"
#include "Core/Process/ProcessTable.h"
#include "Core/VFS/MountTable.h"
#include "Core/VFS/VFS.h"
#include "MMU/Paging.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PARTIAL_DIRECTORY LINUX_CORE_DIRECTORY "/partial"
#define MEMORY_DIRECTORY  "/run/crash"
#define PATH_BYTES        160u
#define FILE_MODE         0600u
#define DIRECTORY_MODE    0755u
#define PRIVATE_MODE      0700u

#define BUFFER_BYTES   (64u * 1024u)
#define SEGMENTS_FIRST 256u
#define SEGMENTS_MAX   65000u

#define ELF_TYPE_CORE    4u
#define ELF_SEGMENT_LOAD 1u
#define ELF_SEGMENT_NOTE 4u
#define ELF_MAY_EXECUTE  1u
#define ELF_MAY_WRITE    2u
#define ELF_MAY_READ     4u
#if defined(__x86_64__)
#define ELF_MACHINE      62u
#else
#define ELF_MACHINE      183u
#endif

#define NOTE_PRPSINFO 3u
#define NOTE_AUXV     6u
#define NOTE_SIGINFO  0x53494749u
#define NOTE_ALIGN    4u
#define AUXV_BYTES    1024u
#define SIGINFO_BYTES 128u
#define NAME_BYTES    16u
#define COMMAND_BYTES 80u

typedef struct {
    uint8_t ident[16];
    uint16_t type;
    uint16_t machine;
    uint32_t version;
    uint64_t entry;
    uint64_t segments_at;
    uint64_t sections_at;
    uint32_t flags;
    uint16_t header_size;
    uint16_t segment_size;
    uint16_t segment_count;
    uint16_t section_size;
    uint16_t section_count;
    uint16_t names_index;
} elf_header_t;

typedef struct {
    uint32_t type;
    uint32_t flags;
    uint64_t offset;
    uint64_t address;
    uint64_t physical;
    uint64_t file_size;
    uint64_t memory_size;
    uint64_t align;
} elf_segment_t;

typedef struct {
    int32_t signum;
    int32_t code;
    int32_t error;
    int16_t current;
    int16_t padding;
    uint64_t pending;
    uint64_t held;
    int32_t pid;
    int32_t parent;
    int32_t group;
    int32_t session;
    uint64_t times[8];
    uint64_t registers[LINUX_GENERAL_WORDS];
    int32_t has_fp;
    int32_t padding_end;
} note_status_t;

typedef struct {
    char state;
    char letter;
    char zombie;
    char nice;
    uint32_t padding;
    uint64_t flags;
    uint32_t uid;
    uint32_t gid;
    int32_t pid;
    int32_t parent;
    int32_t group;
    int32_t session;
    char name[NAME_BYTES];
    char command[COMMAND_BYTES];
} note_process_t;

typedef struct {
    vfs_file_t file;
    int32_t pid;
    uint64_t space;
    uint64_t limit;
    uint64_t at;
    uint8_t *buffer;
    uint32_t used;
    bool failed;
    elf_segment_t *segments;
    uint32_t count;
    uint32_t capacity;
} core_t;

static void flush(core_t *core)
{
    if (core->used != 0u && !core->failed) {
        core->failed = core->at + core->used > core->limit ||
                       !vfs_write_at(&core->file, core->at, core->buffer, core->used);
        core->at += core->used;
    }
    core->used = 0u;
}

static uint64_t place(const core_t *core)
{
    return core->at + core->used;
}

static void put(core_t *core, const void *bytes, uint32_t size)
{
    const uint8_t *from = bytes;
    while (size != 0u && !core->failed) {
        uint32_t part = BUFFER_BYTES - core->used;
        part = part < size ? part : size;
        memcpy(core->buffer + core->used, from, part);
        core->used += part;
        from += part;
        size -= part;
        if (core->used == BUFFER_BYTES) {
            flush(core);
        }
    }
}

static void put_zeros(core_t *core, uint32_t size)
{
    static const uint8_t zeros[64];
    while (size != 0u && !core->failed) {
        const uint32_t part = size < sizeof(zeros) ? size : (uint32_t)sizeof(zeros);
        put(core, zeros, part);
        size -= part;
    }
}

static void align_to(core_t *core, uint32_t align)
{
    put_zeros(core, (uint32_t)((align - place(core) % align) % align));
}

static elf_segment_t *add_segment(core_t *core)
{
    if (core->count == core->capacity) {
        const uint32_t capacity = core->capacity * 2u;
        elf_segment_t *more = capacity <= 2u * SEGMENTS_MAX
                                  ? realloc(core->segments, capacity * sizeof(*more)) : NULL;
        if (more == NULL) {
            core->failed = true;
            return NULL;
        }
        core->segments = more;
        core->capacity = capacity;
    }
    elf_segment_t *segment = &core->segments[core->count++];
    memset(segment, 0, sizeof(*segment));
    core->failed = core->failed || core->count > SEGMENTS_MAX;
    return segment;
}

static uint32_t segment_flags(int32_t pid, uint64_t address)
{
    vma_t area;
    if (!vma_find(pid, address, &area)) {
        return ELF_MAY_READ | ELF_MAY_WRITE;
    }
    return ((area.flags & VMA_READ) != 0u ? ELF_MAY_READ : 0u) |
           ((area.flags & VMA_WRITE) != 0u ? ELF_MAY_WRITE : 0u) |
           ((area.flags & VMA_EXEC) != 0u ? ELF_MAY_EXECUTE : 0u);
}

static bool is_unchanged_file_page(uint64_t space, uint64_t address, const uint8_t *page)
{
    static const uint8_t magic[4] = { 0x7Fu, 'E', 'L', 'F' };
    const uint64_t frame = paging_virt_to_phys(space, address) & ~((uint64_t)PAGE_SIZE - 1u);
    return filemap_frame_is_cached(frame) && memcmp(page, magic, sizeof(magic)) != 0;
}

static void put_page(core_t *core, uint64_t address, const uint8_t *page)
{
    elf_segment_t *last = core->count != 0u ? &core->segments[core->count - 1u] : NULL;
    const uint32_t flags = segment_flags(core->pid, address);
    if (last == NULL || last->address + last->memory_size != address || last->flags != flags) {
        last = add_segment(core);
        if (last == NULL) {
            return;
        }
        last->type = ELF_SEGMENT_LOAD;
        last->flags = flags;
        last->offset = place(core);
        last->address = address;
        last->align = PAGE_SIZE;
    }
    put(core, page, PAGE_SIZE);
    last->file_size += PAGE_SIZE;
    last->memory_size += PAGE_SIZE;
}

static void put_memory(core_t *core, uint8_t *page)
{
    for (uint64_t va = USER_CODE_BASE; va < USER_MMAP_FIXED_LIMIT && !core->failed;) {
        if (paging_page_is_held(core->space, va) == 0) {
            va = paging_unmapped_span_end(core->space, va);
            continue;
        }
        if (process_memory_read_ended(core->pid, core->space, va, page, PAGE_SIZE) == PAGE_SIZE &&
            !is_unchanged_file_page(core->space, va, page)) {
            put_page(core, va, page);
        }
        va += PAGE_SIZE;
    }
}

static void put_note(core_t *core, const char *owner, uint32_t type, const void *bytes,
                     uint32_t size)
{
    const uint32_t head[3] = { (uint32_t)strlen(owner) + 1u, size, type };
    put(core, head, sizeof(head));
    put(core, owner, head[0]);
    align_to(core, NOTE_ALIGN);
    put(core, bytes, size);
    align_to(core, NOTE_ALIGN);
}

static void put_thread(core_t *core, process_t *thread, int32_t signum)
{
    const process_t *owner = process_table_at(core->pid);
    note_status_t status;
    uint8_t set[LINUX_REGISTER_BYTES];
    uint32_t size = 0;
    memset(&status, 0, sizeof(status));
    status.signum = signum;
    status.current = (int16_t)signum;
    status.pending = thread->pending_signals;
    status.held = thread->signal_mask;
    status.pid = process_table_pid_of(thread);
    status.parent = owner->parent_pid;
    status.group = owner->pgid;
    status.session = owner->sid;
    status.has_fp = 1;
    linux_registers_read(thread, status.registers);
    put_note(core, "CORE", NOTE_PRSTATUS, &status, sizeof(status));
    if (linux_register_set_read(thread, NOTE_PRFPREG, set, &size) == 0) {
        put_note(core, "CORE", NOTE_PRFPREG, set, size);
    }
    if (linux_register_set_read(thread, NOTE_ARM_TLS, set, &size) == 0) {
        put_note(core, "LINUX", NOTE_ARM_TLS, set, size);
    }
}

static void put_process(core_t *core, int32_t signum)
{
    const process_t *owner = process_table_at(core->pid);
    note_process_t about;
    memset(&about, 0, sizeof(about));
    about.letter = 'R';
    about.uid = owner->uid;
    about.gid = owner->gid;
    about.pid = core->pid;
    about.parent = owner->parent_pid;
    about.group = owner->pgid;
    about.session = owner->sid;
    strncpy(about.name, owner->name, sizeof(about.name) - 1u);
    const uint32_t length = process_copy_command_line_of(core->pid, about.command,
                                                         sizeof(about.command) - 1u);
    for (uint32_t i = 0; i + 1u < length; ++i) {
        about.command[i] = about.command[i] == '\0' ? ' ' : about.command[i];
    }
    put_note(core, "CORE", NOTE_PRPSINFO, &about, sizeof(about));

    uint8_t info[SIGINFO_BYTES] = { 0 };
    memcpy(info, &signum, sizeof(signum));
    memcpy(info + 8, &owner->core_info.code, sizeof(owner->core_info.code));
    memcpy(info + 16, &owner->core_info.pid, sizeof(owner->core_info.pid));
    memcpy(info + 20, &owner->core_info.uid, sizeof(owner->core_info.uid));
    put_note(core, "CORE", NOTE_SIGINFO, info, sizeof(info));

    uint8_t start_vector[AUXV_BYTES];
    if (owner->start_vector_size <= sizeof(start_vector) &&
        process_memory_read_ended(core->pid, core->space, owner->start_vector_at, start_vector,
                                  owner->start_vector_size) == owner->start_vector_size) {
        put_note(core, "CORE", NOTE_AUXV, start_vector, owner->start_vector_size);
    }
}

static void put_notes(core_t *core, int32_t faulting_tid, int32_t signum)
{
    elf_segment_t *segment = add_segment(core);
    if (segment == NULL) {
        return;
    }
    const uint32_t index = core->count - 1u;
    segment->type = ELF_SEGMENT_NOTE;
    segment->align = NOTE_ALIGN;
    segment->offset = place(core);
    put_thread(core, process_table_at(faulting_tid), signum);
    put_process(core, signum);
    for (int32_t i = 1; i < process_table_size(); ++i) {
        process_t *thread = process_table_at(i);
        if (thread != NULL && i != faulting_tid && thread->saved_rsp != 0u &&
            (i == core->pid || (thread->is_thread && thread->memory_owner_pid == core->pid))) {
            put_thread(core, thread, signum);
        }
    }
    core->segments[index].file_size = place(core) - core->segments[index].offset;
}

static void put_header(core_t *core)
{
    elf_header_t header;
    memset(&header, 0, sizeof(header));
    align_to(core, sizeof(uint64_t));
    header.segments_at = place(core);
    put(core, core->segments, core->count * (uint32_t)sizeof(*core->segments));
    flush(core);
    static const uint8_t ident[7] = { 0x7Fu, 'E', 'L', 'F', 2u, 1u, 1u };
    memcpy(header.ident, ident, sizeof(ident));
    header.type = ELF_TYPE_CORE;
    header.machine = ELF_MACHINE;
    header.version = 1u;
    header.header_size = sizeof(header);
    header.segment_size = sizeof(elf_segment_t);
    header.segment_count = (uint16_t)core->count;
    core->failed = core->failed ||
                   !vfs_write_at(&core->file, 0u, (const uint8_t *)&header, sizeof(header));
}

static bool write_core(core_t *core, int32_t faulting_tid, int32_t signum)
{
    uint8_t *page = malloc(PAGE_SIZE);
    core->buffer = malloc(BUFFER_BYTES);
    core->capacity = SEGMENTS_FIRST;
    core->segments = malloc(SEGMENTS_FIRST * sizeof(*core->segments));
    core->failed = page == NULL || core->buffer == NULL || core->segments == NULL;
    if (!core->failed) {
        put_zeros(core, PAGE_SIZE);
        put_notes(core, faulting_tid, signum);
        align_to(core, PAGE_SIZE);
        put_memory(core, page);
        put_header(core);
    }
    free(core->segments);
    free(core->buffer);
    free(page);
    return !core->failed;
}

static void plain_name(const char *name, char *out)
{
    uint32_t i = 0;
    for (; i + 1u < NAME_BYTES && name[i] != '\0'; ++i) {
        const char c = name[i];
        const bool plain = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                           (c >= 'a' && c <= 'z') || c == '-' || c == '_' || (c == '.' && i != 0u);
        out[i] = plain ? c : '_';
    }
    out[i] = '\0';
}

static bool make_directory(const char *path, uint32_t mode)
{
    (void)vfs_mkdir(path);
    return vfs_set_owner(path, NULL, 0u, 0u) && vfs_set_mode(path, mode);
}

void linux_core_init(void)
{
    static const mount_request_t in_memory = {
        .source = MEMORY_DIRECTORY,
        .target = LINUX_CORE_DIRECTORY,
        .type = "tmpfs",
        .device = "tmpfs",
    };
    if (!make_directory(LINUX_CORE_DIRECTORY, DIRECTORY_MODE) &&
        make_directory(MEMORY_DIRECTORY, DIRECTORY_MODE)) {
        (void)mount_add(&in_memory);
    }
    (void)make_directory(PARTIAL_DIRECTORY, PRIVATE_MODE);
}

bool linux_core_write(int32_t pid, int32_t faulting_tid, uint64_t size_limit)
{
    const process_t *owner = process_table_at(pid);
    char partial[PATH_BYTES];
    char path[PATH_BYTES];
    char name[NAME_BYTES];
    core_t core;
    memset(&core, 0, sizeof(core));
    core.pid = pid;
    core.space = owner->cr3;
    core.limit = size_limit;
    plain_name(owner->name, name);
    (void)snprintf(partial, sizeof(partial), PARTIAL_DIRECTORY "/%d", (int)pid);
    (void)snprintf(path, sizeof(path), LINUX_CORE_DIRECTORY "/core.%s.%d", name, (int)pid);
    (void)vfs_unlink(partial);
    if (vfs_creat_excl(partial, NULL, 0u) != 0 || !vfs_find_file(partial, &core.file)) {
        return false;
    }
    (void)vfs_set_file_mode(&core.file, FILE_MODE);
    const bool written = write_core(&core, faulting_tid, (int32_t)owner->exit_term_signal) &&
                         vfs_set_owner(NULL, &core.file, owner->uid, owner->gid);
    vfs_release_lookup(&core.file);
    if (!written || vfs_rename(partial, path) != 0) {
        (void)vfs_unlink(partial);
        return false;
    }
    return true;
}
