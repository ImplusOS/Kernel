#include "Core/VFS/Fanotify.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Process/ProcessHandle.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Syscall/Poll_Wait.h"
#include "Core/VFS/FileHandle.h"
#include "Core/VFS/FsNotify.h"
#include "Core/VFS/MountTable.h"
#include "Core/VFS/VFS.h"
#include "Kernel/Status.h"

#define GROUPS_MAX          256
#define GROUPS_PER_USER     128u
#define MARKS_PER_GROUP     65536u
#define EVENTS_QUEUED_MAX   16384u
#define MERGE_DEPTH         128u
#define ANSWER_SLICE_MS     1000u

#define EVENT_FLAGS     (FANOTIFY_EVENT_ON_CHILD | FANOTIFY_ON_DIRECTORY)
#define ENTRY_EVENTS    (FSNOTIFY_CREATE | FSNOTIFY_DELETE | FSNOTIFY_MOVED_FROM | \
                         FSNOTIFY_MOVED_TO | FANOTIFY_RENAME)
#define SELF_EVENTS     (FSNOTIFY_DELETE_SELF | FSNOTIFY_MOVE_SELF)
#define ID_ONLY_EVENTS  (ENTRY_EVENTS | SELF_EVENTS | FSNOTIFY_ATTRIB)

#define MATCHED_SELF       1u
#define MATCHED_PARENT     2u
#define MATCHED_NEW_FOLDER 4u
#define MATCHED_MOUNT      8u
#define MATCHED_FILESYSTEM 16u

enum { ANSWER_NONE, ANSWER_WAITING, ANSWER_ALLOWED, ANSWER_REFUSED };

typedef struct mark {
    struct mark *next;
    fanotify_scope_t scope;
    uint32_t key;
    uint32_t mask;
    uint32_t ignored;
    bool ignore_has_flags;
    bool survives_change;
    bool evictable;
    char *path;
} mark_t;

typedef struct {
    fanotify_options_t options;
    uint32_t references;
    mark_t *marks;
    uint32_t mark_count;
    fanotify_event_t *head;
    fanotify_event_t *tail;
    uint32_t queued;
    bool overflowed;
    fanotify_event_t *asked;
} group_t;

typedef struct {
    char path[FANOTIFY_PATH_MAX];
    char seen[FANOTIFY_PATH_MAX];
    size_t length;
    size_t folder_length;
    const char *name;
    uint32_t hash;
    uint32_t folder_hash;
} place_t;

typedef struct {
    uint32_t mask;
    bool is_dir;
    bool alone;
    uint32_t mount;
    uint32_t device;
    place_t *at;
    place_t *to;
    uint64_t folder;
    uint64_t new_folder;
    uint64_t object;
} happening_t;

static group_t *g_groups[GROUPS_MAX];
static uint32_t g_marks;
static uint32_t g_mount_marks;
static uint32_t g_asking_marks;
static uint32_t g_answered;
static poll_wait_chan_t g_answers;
static spinlock_t g_lock;

static uint64_t hold_lock(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    return flags;
}

static void free_lock(uint64_t flags)
{
    spinlock_unlock(&g_lock);
    irq_restore(flags);
}

static group_t *group_locked(int32_t instance)
{
    return instance >= 0 && instance < GROUPS_MAX ? g_groups[instance] : NULL;
}

static void find_folder(place_t *place)
{
    size_t slash = place->length;
    while (slash > 0u && place->path[slash - 1u] != '/') {
        --slash;
    }
    place->name = place->path + slash;
    place->folder_length = slash > 1u ? slash - 1u : slash;
    place->hash = file_handle_hash(place->path, place->length);
    place->folder_hash = file_handle_hash(place->path, place->folder_length);
}

static bool find_place(const char *path, place_t *place)
{
    char *const seen = place->seen;
    bool read_only = false;
    const size_t length = strlen(path);
    if (length == 0u || length >= sizeof(place->seen)) {
        return false;
    }
    memcpy(seen, path, length + 1u);
    vfs_canonicalize_path(seen);
    if (!mount_translate(seen, place->path, sizeof(place->path), &read_only)) {
        memcpy(place->path, seen, strlen(seen) + 1u);
    }
    vfs_canonicalize_path(place->path);
    place->length = strlen(place->path);
    find_folder(place);
    return true;
}

static void event_free(fanotify_event_t *event)
{
    for (uint32_t i = 0u; i < event->record_count; ++i) {
        free(event->records[i].name);
    }
    process_handle_release(event->process);
    free(event->path);
    free(event->seen_path);
    free(event);
}

void fanotify_drop(fanotify_event_t *event)
{
    if (__atomic_sub_fetch(&event->references, 1u, __ATOMIC_ACQ_REL) == 0u) {
        event_free(event);
    }
}

static void decide(fanotify_event_t *event, uint32_t answer)
{
    __atomic_store_n(&event->answer, answer, __ATOMIC_RELEASE);
    __atomic_store_n(&g_answered, 1u, __ATOMIC_RELEASE);
}

void fanotify_decide(fanotify_event_t *event, bool allowed)
{
    decide(event, allowed ? ANSWER_ALLOWED : ANSWER_REFUSED);
    fanotify_wake_askers();
}

void fanotify_wake_askers(void)
{
    if (__atomic_load_n(&g_answered, __ATOMIC_ACQUIRE) != 0u &&
        __atomic_exchange_n(&g_answered, 0u, __ATOMIC_ACQ_REL) != 0u) {
        poll_wait_notify_chan(&g_answers);
    }
}

static void enqueue(group_t *group, fanotify_event_t *event)
{
    event->next = NULL;
    event->previous = group->tail;
    *(group->tail != NULL ? &group->tail->next : &group->head) = event;
    group->tail = event;
    ++group->queued;
    fsnotify_wake_later();
}

static void dequeue(group_t *group, fanotify_event_t *event)
{
    *(event->previous != NULL ? &event->previous->next : &group->head) = event->next;
    *(event->next != NULL ? &event->next->previous : &group->tail) = event->previous;
    event->next = NULL;
    event->previous = NULL;
    --group->queued;
}

static char *copy_text(const char *text, size_t length)
{
    char *copy = (char *)malloc(length + 1u);
    if (copy != NULL) {
        memcpy(copy, text, length);
        copy[length] = '\0';
    }
    return copy;
}

static void add_record(fanotify_event_t *event, uint32_t type, uint64_t handle, const char *name)
{
    fanotify_record_t *record = &event->records[event->record_count++];
    record->type = type;
    record->handle = handle;
    record->name = name != NULL ? copy_text(name, strlen(name)) : NULL;
}

static uint64_t folder_of(const place_t *place)
{
    return file_handle_of(place->path, place->folder_length);
}

static uint64_t object_of(const happening_t *h)
{
    const place_t *place = h->to != NULL ? h->to : h->at;
    return file_handle_of(place->path, place->length);
}

static void describe(fanotify_event_t *event, const happening_t *h, uint32_t report,
                     uint32_t matched)
{
    const bool on_entry = (h->mask & ENTRY_EVENTS) != 0u;
    const bool named = (report & FANOTIFY_REPORT_NAME) != 0u;
    const bool with_object = on_entry ? (report & FANOTIFY_REPORT_TARGET) != 0u
                                      : (report & FANOTIFY_REPORT_OBJECT) != 0u && !h->is_dir;
    if ((report & FANOTIFY_REPORT_FOLDER) == 0u) {
        add_record(event, FANOTIFY_RECORD_OBJECT, on_entry ? folder_of(h->at) : object_of(h), NULL);
        return;
    }
    if ((h->mask & FANOTIFY_RENAME) != 0u) {
        if ((matched & (MATCHED_FILESYSTEM | MATCHED_SELF)) != 0u) {
            add_record(event, FANOTIFY_RECORD_OLD_NAME, folder_of(h->at), h->at->name);
        }
        if ((matched & (MATCHED_FILESYSTEM | MATCHED_NEW_FOLDER)) != 0u) {
            add_record(event, FANOTIFY_RECORD_NEW_NAME, folder_of(h->to), h->to->name);
        }
    } else if (!on_entry && h->is_dir) {
        add_record(event, named ? FANOTIFY_RECORD_FOLDER_NAME : FANOTIFY_RECORD_FOLDER,
                   object_of(h), named ? "." : NULL);
    } else if (!on_entry && h->alone) {
        add_record(event, FANOTIFY_RECORD_OBJECT, object_of(h), NULL);
        return;
    } else if (named) {
        add_record(event, FANOTIFY_RECORD_FOLDER_NAME, folder_of(h->at), h->at->name);
    } else {
        add_record(event, on_entry || with_object ? FANOTIFY_RECORD_FOLDER
                                                  : FANOTIFY_RECORD_OBJECT, folder_of(h->at), NULL);
    }
    if (with_object) {
        add_record(event, FANOTIFY_RECORD_OBJECT, object_of(h), NULL);
    }
}

static bool same_text(const char *a, const char *b)
{
    return a == b || (a != NULL && b != NULL && strcmp(a, b) == 0);
}

static bool merges(const fanotify_event_t *old, const fanotify_event_t *event)
{
    if (old->reported_id != event->reported_id || old->process != event->process ||
        old->device != event->device ||
        old->record_count != event->record_count ||
        ((old->mask | event->mask) & (FANOTIFY_PERMISSIONS | FANOTIFY_RENAME)) != 0u ||
        ((old->mask ^ event->mask) & FANOTIFY_ON_DIRECTORY) != 0u ||
        !same_text(old->path, event->path)) {
        return false;
    }
    for (uint32_t i = 0u; i < event->record_count; ++i) {
        if (old->records[i].type != event->records[i].type ||
            old->records[i].handle != event->records[i].handle ||
            !same_text(old->records[i].name, event->records[i].name)) {
            return false;
        }
    }
    return true;
}

static bool merge(const group_t *group, const fanotify_event_t *event)
{
    fanotify_event_t *old = group->tail;
    for (uint32_t i = 0u; i < MERGE_DEPTH && old != NULL; ++i, old = old->previous) {
        if (merges(old, event)) {
            old->mask |= event->mask;
            return true;
        }
    }
    return false;
}

static fanotify_event_t *event_new(uint32_t mask)
{
    fanotify_event_t *event = (fanotify_event_t *)malloc(sizeof(*event));
    if (event != NULL) {
        memset(event, 0, sizeof(*event));
        event->references = 1u;
        event->mask = mask;
        event->descriptor = -1;
    }
    return event;
}

static void report_overflow(group_t *group)
{
    fanotify_event_t *event = group->overflowed ? NULL : event_new(FANOTIFY_Q_OVERFLOW);
    if (event != NULL) {
        group->overflowed = true;
        event->names_process = (group->options.report & FANOTIFY_REPORT_PROCESS) != 0u;
        enqueue(group, event);
    }
}

static fanotify_event_t *queue_event(group_t *group, const happening_t *h, uint32_t mask,
                                     uint32_t matched)
{
    const bool asks = (mask & FANOTIFY_PERMISSIONS) != 0u;
    if (!asks && !group->options.unlimited_queue && group->queued >= EVENTS_QUEUED_MAX) {
        report_overflow(group);
        return NULL;
    }
    fanotify_event_t *event = event_new(mask);
    if (event == NULL) {
        return NULL;
    }
    event->pid = process_get_current_pid();
    event->reported_id = (group->options.report & FANOTIFY_REPORT_THREAD) != 0u
                             ? process_get_current_tid() : event->pid;
    event->names_process = (group->options.report & FANOTIFY_REPORT_PROCESS) != 0u;
    if (event->names_process) {
        event->process = process_handle_of_current(
            (group->options.report & FANOTIFY_REPORT_THREAD) != 0u);
    }
    event->device = h->device;
    if ((group->options.report & FANOTIFY_REPORT_IDS) != 0u) {
        describe(event, h, group->options.report, matched);
    } else {
        event->path = copy_text(h->at->path, h->at->length);
        event->seen_path = copy_text(h->at->seen, strlen(h->at->seen));
    }
    if (asks) {
        event->references = 2u;
        event->answer = ANSWER_WAITING;
    } else if (merge(group, event)) {
        event_free(event);
        return NULL;
    }
    enqueue(group, event);
    return event;
}

static bool marks_path(const mark_t *mark, uint32_t hash, const char *path, size_t length)
{
    return mark->key == hash && strncmp(mark->path, path, length) == 0 &&
           mark->path[length] == '\0';
}

static uint32_t role_of(const mark_t *mark, const happening_t *h)
{
    const bool on_entry = (h->mask & ENTRY_EVENTS) != 0u;
    const place_t *at = h->at;
    switch (mark->scope) {
        case FANOTIFY_SCOPE_FILESYSTEM:
            return mark->key == h->device ? MATCHED_FILESYSTEM : 0u;
        case FANOTIFY_SCOPE_MOUNT:
            return mark->key == h->mount && (h->mask & ID_ONLY_EVENTS) == 0u ? MATCHED_MOUNT : 0u;
        case FANOTIFY_SCOPE_OBJECT:
            break;
    }
    if (!on_entry && marks_path(mark, at->hash, at->path, at->length)) {
        return MATCHED_SELF;
    }
    if ((on_entry || !h->alone) &&
        marks_path(mark, at->folder_hash, at->path, at->folder_length)) {
        return on_entry ? MATCHED_SELF : MATCHED_PARENT;
    }
    if ((h->mask & FANOTIFY_RENAME) != 0u &&
        marks_path(mark, h->to->folder_hash, h->to->path, h->to->folder_length)) {
        return MATCHED_NEW_FOLDER;
    }
    return 0u;
}

static uint32_t applicable(uint32_t mask, uint32_t role, bool is_dir)
{
    const bool wrong_kind = is_dir && (mask & FANOTIFY_ON_DIRECTORY) == 0u;
    const bool wrong_place = role == MATCHED_PARENT && (mask & FANOTIFY_EVENT_ON_CHILD) == 0u;
    return wrong_kind || wrong_place ? 0u : mask;
}

static uint32_t wanted_by(group_t *group, const happening_t *h, uint32_t *matched_out)
{
    uint32_t wanted = 0u;
    uint32_t ignored = 0u;
    uint32_t matched = 0u;
    const bool same_folder = h->to != NULL && h->to->folder_length == h->at->folder_length &&
                             memcmp(h->to->path, h->at->path, h->at->folder_length) == 0;
    for (mark_t *mark = group->marks; mark != NULL; mark = mark->next) {
        uint32_t role = role_of(mark, h);
        if (role == 0u) {
            continue;
        }
        if ((h->mask & FSNOTIFY_MODIFY) != 0u && !mark->survives_change) {
            mark->ignored = 0u;
        }
        const uint32_t hidden = mark->ignore_has_flags || mark->ignored == 0u
            ? mark->ignored
            : mark->ignored | FANOTIFY_ON_DIRECTORY | (mark->mask & FANOTIFY_EVENT_ON_CHILD);
        ignored |= applicable(hidden, role, h->is_dir);
        const uint32_t seen = applicable(mark->mask, role, h->is_dir);
        wanted |= seen;
        if (role == MATCHED_SELF && same_folder) {
            role |= MATCHED_NEW_FOLDER;
        }
        matched |= seen != 0u ? role : 0u;
    }
    *matched_out = matched;
    return h->mask & wanted & ~ignored & ~EVENT_FLAGS;
}

static void happened(const happening_t *h)
{
    for (int32_t i = 0; i < GROUPS_MAX; ++i) {
        group_t *group = g_groups[i];
        if (group == NULL || group->marks == NULL) {
            continue;
        }
        const bool ids = (group->options.report & FANOTIFY_REPORT_IDS) != 0u;
        uint32_t matched = 0u;
        const uint32_t mask = wanted_by(group, h, &matched);
        if (mask != 0u && (ids || (h->mask & ID_ONLY_EVENTS) == 0u)) {
            (void)queue_event(group, h, mask | (ids && h->is_dir ? FANOTIFY_ON_DIRECTORY : 0u),
                              matched);
        }
    }
}

bool fanotify_active(void)
{
    return __atomic_load_n(&g_marks, __ATOMIC_ACQUIRE) != 0u;
}

static bool prepare(happening_t *h, place_t *place, const char *path, uint32_t mask, bool is_dir)
{
    if (!fanotify_active() || !find_place(path, place)) {
        return false;
    }
    memset(h, 0, sizeof(*h));
    h->mask = mask;
    h->is_dir = is_dir;
    h->alone = (mask & SELF_EVENTS) != 0u;
    h->at = place;
    h->device = vfs_device_of_source(place->path);
    h->mount = __atomic_load_n(&g_mount_marks, __ATOMIC_ACQUIRE) != 0u ? vfs_mount_id(path) : 0u;
    return true;
}

static void tell(const char *path, uint32_t mask, bool is_dir, bool alone)
{
    place_t place;
    happening_t h;
    if (prepare(&h, &place, path, mask, is_dir)) {
        h.alone |= alone;
        const uint64_t flags = hold_lock();
        happened(&h);
        free_lock(flags);
    }
}

void fanotify_event(const char *path, uint32_t mask, bool is_dir)
{
    tell(path, mask, is_dir, false);
}

void fanotify_event_on_self(const char *path, uint32_t mask, bool is_dir)
{
    tell(path, mask, is_dir, true);
}

static void mark_free(group_t *group, mark_t **link)
{
    mark_t *mark = *link;
    *link = mark->next;
    --group->mark_count;
    __atomic_sub_fetch(&g_marks, 1u, __ATOMIC_ACQ_REL);
    if (mark->scope == FANOTIFY_SCOPE_MOUNT) {
        __atomic_sub_fetch(&g_mount_marks, 1u, __ATOMIC_ACQ_REL);
    }
    if ((mark->mask & FANOTIFY_PERMISSIONS) != 0u) {
        __atomic_sub_fetch(&g_asking_marks, 1u, __ATOMIC_ACQ_REL);
    }
    free(mark->path);
    free(mark);
}

static bool is_within(const char *path, const char *folder, size_t length)
{
    return strncmp(path, folder, length) == 0 && (path[length] == '\0' || path[length] == '/');
}

static void forget_marks_on(const char *path, size_t length)
{
    for (int32_t i = 0; i < GROUPS_MAX; ++i) {
        for (mark_t **link = g_groups[i] != NULL ? &g_groups[i]->marks : NULL;
             link != NULL && *link != NULL;) {
            if ((*link)->path != NULL && is_within((*link)->path, path, length)) {
                mark_free(g_groups[i], link);
            } else {
                link = &(*link)->next;
            }
        }
    }
}

void fanotify_removed(const char *path, bool is_dir)
{
    place_t place;
    happening_t h;
    if (!find_place(path, &place)) {
        return;
    }
    if (!is_dir) {
        fanotify_event_on_self(path, FSNOTIFY_ATTRIB, false);
    }
    fanotify_event(path, FSNOTIFY_DELETE, is_dir);
    if (prepare(&h, &place, path, FSNOTIFY_DELETE_SELF, is_dir)) {
        const uint64_t flags = hold_lock();
        happened(&h);
        forget_marks_on(place.path, place.length);
        free_lock(flags);
    }
    file_handle_removed(place.path);
}

static void move_text(char **text, const char *from, const char *to)
{
    const size_t from_length = strlen(from);
    const size_t to_length = strlen(to);
    if (*text == NULL || !is_within(*text, from, from_length)) {
        return;
    }
    const size_t rest = strlen(*text + from_length);
    char *moved = (char *)malloc(to_length + rest + 1u);
    if (moved != NULL) {
        memcpy(moved, to, to_length);
        memcpy(moved + to_length, *text + from_length, rest + 1u);
        free(*text);
        *text = moved;
    }
}

static void follow_rename(const place_t *from, const place_t *to)
{
    for (int32_t i = 0; i < GROUPS_MAX; ++i) {
        group_t *group = g_groups[i];
        if (group == NULL) {
            continue;
        }
        for (mark_t *mark = group->marks; mark != NULL; mark = mark->next) {
            if (mark->path != NULL) {
                move_text(&mark->path, from->path, to->path);
                mark->key = file_handle_hash(mark->path, strlen(mark->path));
            }
        }
        for (fanotify_event_t *event = group->head; event != NULL; event = event->next) {
            move_text(&event->path, from->path, to->path);
            move_text(&event->seen_path, from->seen, to->seen);
        }
    }
}

void fanotify_renamed(const char *from, const char *to, bool is_dir, bool replaced)
{
    place_t old_place;
    place_t new_place;
    happening_t h;
    if (!find_place(from, &old_place) || !find_place(to, &new_place) ||
        strcmp(old_place.path, new_place.path) == 0) {
        return;
    }
    if (replaced) {
        fanotify_event_on_self(to, FSNOTIFY_DELETE_SELF, is_dir);
    }
    file_handle_renamed(old_place.path, new_place.path);
    if (!prepare(&h, &old_place, from, FANOTIFY_RENAME, is_dir)) {
        return;
    }
    h.to = &new_place;
    const uint64_t flags = hold_lock();
    forget_marks_on(new_place.path, new_place.length);
    follow_rename(&old_place, &new_place);
    happened(&h);
    h.mask = FSNOTIFY_MOVED_FROM;
    happened(&h);
    h.at = &new_place;
    h.device = vfs_device_of_source(new_place.path);
    h.mask = FSNOTIFY_MOVED_TO;
    happened(&h);
    h.mask = FSNOTIFY_MOVE_SELF;
    h.alone = true;
    happened(&h);
    free_lock(flags);
}

static bool wait_for_answer(int32_t instance, const group_t *group, fanotify_event_t *event)
{
    for (;;) {
        const uint64_t sequence = poll_wait_chan_seq(&g_answers);
        const uint32_t answer = __atomic_load_n(&event->answer, __ATOMIC_ACQUIRE);
        if (answer != ANSWER_WAITING) {
            return answer == ANSWER_ALLOWED;
        }
        if (process_fatal_signal_waits()) {
            break;
        }
        if (poll_wait_park_chan(&g_answers, sequence, ANSWER_SLICE_MS)) {
            (void)process_park_current();
        }
    }
    const uint64_t flags = hold_lock();
    fanotify_event_t *queued = group_locked(instance) == group ? group->head : NULL;
    while (queued != NULL && queued != event) {
        queued = queued->next;
    }
    if (queued != NULL) {
        dequeue(g_groups[instance], event);
        fanotify_drop(event);
    }
    free_lock(flags);
    return false;
}

bool fanotify_ask(const char *path, uint32_t question, bool is_dir)
{
    place_t place;
    happening_t h;
    if (__atomic_load_n(&g_asking_marks, __ATOMIC_ACQUIRE) == 0u ||
        process_get_current_tid() < 0 || !prepare(&h, &place, path, question, is_dir)) {
        return true;
    }
    for (uint32_t class = FANOTIFY_CLASS_BEFORE_CONTENT; class > FANOTIFY_CLASS_NOTIFY; --class) {
        for (int32_t i = 0; i < GROUPS_MAX; ++i) {
            uint32_t matched = 0u;
            fanotify_event_t *event = NULL;
            const uint64_t flags = hold_lock();
            group_t *const group = g_groups[i];
            if (group != NULL && group->options.class == class &&
                wanted_by(group, &h, &matched) != 0u) {
                event = queue_event(group, &h, question, matched);
            }
            free_lock(flags);
            if (event == NULL) {
                continue;
            }
            fsnotify_wake_readers();
            const bool allowed = wait_for_answer(i, group, event);
            fanotify_drop(event);
            if (!allowed) {
                return false;
            }
        }
    }
    return true;
}

static uint32_t groups_of(uint32_t owner)
{
    uint32_t count = 0u;
    for (int32_t i = 0; i < GROUPS_MAX; ++i) {
        count += g_groups[i] != NULL && g_groups[i]->options.owner == owner ? 1u : 0u;
    }
    return count;
}

int32_t fanotify_create(const fanotify_options_t *options)
{
    group_t *group = (group_t *)malloc(sizeof(*group));
    if (group == NULL) {
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }
    memset(group, 0, sizeof(*group));
    group->options = *options;
    group->references = 1u;
    int32_t instance = (int32_t)OS_STATUS_LIMIT_REACHED;
    const uint64_t flags = hold_lock();
    for (int32_t i = 0; i < GROUPS_MAX && groups_of(options->owner) < GROUPS_PER_USER; ++i) {
        if (g_groups[i] == NULL) {
            g_groups[i] = group;
            instance = i;
            break;
        }
    }
    free_lock(flags);
    if (instance < 0) {
        free(group);
    }
    return instance;
}

void fanotify_retain(int32_t instance)
{
    const uint64_t flags = hold_lock();
    group_t *group = group_locked(instance);
    if (group != NULL) {
        ++group->references;
    }
    free_lock(flags);
}

void fanotify_release(int32_t instance)
{
    const uint64_t flags = hold_lock();
    group_t *group = group_locked(instance);
    if (group == NULL || --group->references != 0u) {
        free_lock(flags);
        return;
    }
    g_groups[instance] = NULL;
    while (group->marks != NULL) {
        mark_free(group, &group->marks);
    }
    while (group->head != NULL) {
        fanotify_event_t *event = group->head;
        dequeue(group, event);
        event->next = group->asked;
        group->asked = event;
    }
    while (group->asked != NULL) {
        fanotify_event_t *event = group->asked;
        group->asked = event->next;
        if (event->answer == ANSWER_WAITING) {
            decide(event, ANSWER_ALLOWED);
        }
        fanotify_drop(event);
    }
    free_lock(flags);
    free(group);
}

bool fanotify_options(int32_t instance, fanotify_options_t *out)
{
    const uint64_t flags = hold_lock();
    const group_t *group = group_locked(instance);
    if (group != NULL) {
        *out = group->options;
    }
    free_lock(flags);
    return group != NULL;
}

static int32_t mark_change(group_t *group, mark_t **link, const fanotify_mark_t *request)
{
    mark_t *mark = *link;
    const uint32_t before = mark->mask;
    if (request->remove) {
        *(request->ignore ? &mark->ignored : &mark->mask) &= ~request->mask;
    } else if (request->ignore) {
        if (mark->ignore_has_flags && !request->ignore_has_flags) {
            return (int32_t)OS_STATUS_ALREADY_EXISTS;
        }
        mark->ignore_has_flags = request->ignore_has_flags;
        mark->survives_change |= request->survives_change;
        mark->ignored |= request->mask;
    } else {
        mark->mask |= request->mask;
    }
    const bool asked = (before & FANOTIFY_PERMISSIONS) != 0u;
    const bool asks = (mark->mask & FANOTIFY_PERMISSIONS) != 0u;
    if (asks && !asked) {
        __atomic_add_fetch(&g_asking_marks, 1u, __ATOMIC_ACQ_REL);
    } else if (asked && !asks) {
        __atomic_sub_fetch(&g_asking_marks, 1u, __ATOMIC_ACQ_REL);
    }
    if (request->remove && ((mark->mask | mark->ignored) & ~EVENT_FLAGS) == 0u) {
        mark_free(group, link);
    }
    return 0;
}

int32_t fanotify_mark(int32_t instance, const fanotify_mark_t *request)
{
    place_t place;
    if (!find_place(request->path, &place)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    const bool on_object = request->scope == FANOTIFY_SCOPE_OBJECT;
    const uint32_t key = on_object ? place.hash
                       : request->scope == FANOTIFY_SCOPE_MOUNT ? vfs_mount_id(request->path)
                                                                : vfs_device_of_source(place.path);
    mark_t *fresh = (mark_t *)malloc(sizeof(*fresh));
    char *path = on_object ? copy_text(place.path, place.length) : NULL;
    if (fresh == NULL || (on_object && path == NULL)) {
        free(fresh);
        free(path);
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }
    memset(fresh, 0, sizeof(*fresh));
    fresh->scope = request->scope;
    fresh->key = key;
    fresh->path = path;
    fresh->evictable = request->evictable;

    int32_t result = (int32_t)OS_STATUS_INVALID_ARG;
    const uint64_t flags = hold_lock();
    group_t *group = group_locked(instance);
    mark_t **link = group != NULL ? &group->marks : NULL;
    while (link != NULL && *link != NULL &&
           ((*link)->scope != request->scope || (*link)->key != key ||
            (on_object && strcmp((*link)->path, path) != 0))) {
        link = &(*link)->next;
    }
    if (link != NULL && *link != NULL) {
        const bool pinned = request->evictable && !(*link)->evictable && !request->remove;
        (*link)->evictable &= request->evictable || request->remove;
        result = pinned ? (int32_t)OS_STATUS_ALREADY_EXISTS : mark_change(group, link, request);
    } else if (link != NULL && request->remove) {
        result = (int32_t)OS_STATUS_NOT_FOUND;
    } else if (link != NULL && !group->options.unlimited_marks &&
               group->mark_count >= MARKS_PER_GROUP) {
        result = (int32_t)OS_STATUS_NO_SPACE;
    } else if (link != NULL) {
        *link = fresh;
        ++group->mark_count;
        __atomic_add_fetch(&g_marks, 1u, __ATOMIC_ACQ_REL);
        if (request->scope == FANOTIFY_SCOPE_MOUNT) {
            __atomic_add_fetch(&g_mount_marks, 1u, __ATOMIC_ACQ_REL);
        }
        fresh = NULL;
        path = NULL;
        result = mark_change(group, link, request);
    }
    free_lock(flags);
    free(fresh);
    free(path);
    return result;
}

void fanotify_flush(int32_t instance, fanotify_scope_t scope)
{
    const uint64_t flags = hold_lock();
    group_t *group = group_locked(instance);
    for (mark_t **link = group != NULL ? &group->marks : NULL; link != NULL && *link != NULL;) {
        if ((*link)->scope == scope) {
            mark_free(group, link);
        } else {
            link = &(*link)->next;
        }
    }
    free_lock(flags);
}

fanotify_event_t *fanotify_take(int32_t instance, uint64_t room, fanotify_measure_t measure,
                                bool *too_small)
{
    const uint64_t flags = hold_lock();
    group_t *group = group_locked(instance);
    fanotify_event_t *event = group != NULL ? group->head : NULL;
    *too_small = event != NULL && measure(event) > room;
    if (*too_small) {
        event = NULL;
    }
    if (event != NULL) {
        dequeue(group, event);
        if (event->mask == FANOTIFY_Q_OVERFLOW) {
            group->overflowed = false;
        }
    }
    free_lock(flags);
    return event;
}

void fanotify_await_answer(int32_t instance, fanotify_event_t *event, int32_t descriptor)
{
    const uint64_t flags = hold_lock();
    group_t *group = group_locked(instance);
    event->descriptor = descriptor;
    if (group != NULL) {
        event->next = group->asked;
        group->asked = event;
    }
    free_lock(flags);
    if (group == NULL) {
        fanotify_decide(event, true);
        fanotify_drop(event);
    }
}

int32_t fanotify_answer(int32_t instance, int32_t descriptor, bool allowed)
{
    const uint64_t flags = hold_lock();
    group_t *group = group_locked(instance);
    fanotify_event_t **link = group != NULL ? &group->asked : NULL;
    while (link != NULL && *link != NULL && (*link)->descriptor != descriptor) {
        link = &(*link)->next;
    }
    fanotify_event_t *event = link != NULL ? *link : NULL;
    if (event != NULL) {
        *link = event->next;
        event->next = NULL;
    }
    free_lock(flags);
    if (event == NULL) {
        return (int32_t)OS_STATUS_NOT_FOUND;
    }
    fanotify_decide(event, allowed);
    fanotify_drop(event);
    return 0;
}

uint32_t fanotify_pending_bytes(int32_t instance)
{
    const uint64_t flags = hold_lock();
    const group_t *group = group_locked(instance);
    const uint32_t bytes = group != NULL ? group->queued * FANOTIFY_EVENT_BYTES : 0u;
    free_lock(flags);
    return bytes;
}
