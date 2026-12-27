#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FANOTIFY_OPEN_EXEC            0x00001000u
#define FANOTIFY_Q_OVERFLOW           0x00004000u
#define FANOTIFY_OPEN_PERMISSION      0x00010000u
#define FANOTIFY_ACCESS_PERMISSION    0x00020000u
#define FANOTIFY_OPEN_EXEC_PERMISSION 0x00040000u
#define FANOTIFY_EVENT_ON_CHILD       0x08000000u
#define FANOTIFY_RENAME               0x10000000u
#define FANOTIFY_ON_DIRECTORY         0x40000000u
#define FANOTIFY_PERMISSIONS          (FANOTIFY_OPEN_PERMISSION | FANOTIFY_ACCESS_PERMISSION | \
                                       FANOTIFY_OPEN_EXEC_PERMISSION)

#define FANOTIFY_REPORT_THREAD        0x00000100u
#define FANOTIFY_REPORT_OBJECT        0x00000200u
#define FANOTIFY_REPORT_PROCESS       0x00000080u
#define FANOTIFY_REPORT_FOLDER        0x00000400u
#define FANOTIFY_REPORT_NAME          0x00000800u
#define FANOTIFY_REPORT_TARGET        0x00001000u
#define FANOTIFY_REPORT_OPEN_ERROR    0x00002000u
#define FANOTIFY_REPORT_IDS           (FANOTIFY_REPORT_OBJECT | FANOTIFY_REPORT_FOLDER)

#define FANOTIFY_RECORD_OBJECT        1u
#define FANOTIFY_RECORD_FOLDER_NAME   2u
#define FANOTIFY_RECORD_FOLDER        3u
#define FANOTIFY_RECORD_PROCESS       4u
#define FANOTIFY_RECORD_OLD_NAME      10u
#define FANOTIFY_RECORD_NEW_NAME      12u
#define FANOTIFY_RECORDS_MAX          3u

#define FANOTIFY_EVENT_BYTES          24u
#define FANOTIFY_PATH_MAX             256u

enum {
    FANOTIFY_CLASS_NOTIFY,
    FANOTIFY_CLASS_CONTENT,
    FANOTIFY_CLASS_BEFORE_CONTENT,
    FANOTIFY_CLASSES,
};

typedef enum {
    FANOTIFY_SCOPE_OBJECT,
    FANOTIFY_SCOPE_MOUNT,
    FANOTIFY_SCOPE_FILESYSTEM,
} fanotify_scope_t;

typedef struct {
    uint32_t report;
    uint32_t class;
    uint32_t open_flags;
    uint32_t owner;
    bool     privileged;
    bool     unlimited_queue;
    bool     unlimited_marks;
} fanotify_options_t;

typedef struct {
    fanotify_scope_t scope;
    const char *path;
    uint32_t mask;
    bool     remove;
    bool     ignore;
    bool     ignore_has_flags;
    bool     survives_change;
    bool     evictable;
} fanotify_mark_t;

typedef struct {
    uint32_t type;
    uint64_t handle;
    char    *name;
} fanotify_record_t;

typedef struct fanotify_event {
    struct fanotify_event *next;
    struct fanotify_event *previous;
    uint32_t references;
    uint32_t answer;
    uint32_t mask;
    int32_t  pid;
    int32_t  reported_id;
    int32_t  process;
    bool     names_process;
    int32_t  descriptor;
    uint32_t device;
    uint32_t record_count;
    fanotify_record_t records[FANOTIFY_RECORDS_MAX];
    char    *path;
    char    *seen_path;
} fanotify_event_t;

int32_t fanotify_create(const fanotify_options_t *options);
void    fanotify_retain(int32_t instance);
void    fanotify_release(int32_t instance);
bool    fanotify_options(int32_t instance, fanotify_options_t *out);

int32_t fanotify_mark(int32_t instance, const fanotify_mark_t *request);
void    fanotify_flush(int32_t instance, fanotify_scope_t scope);

bool fanotify_active(void);
void fanotify_event(const char *path, uint32_t mask, bool is_dir);
void fanotify_event_on_self(const char *path, uint32_t mask, bool is_dir);
void fanotify_removed(const char *path, bool is_dir);
void fanotify_renamed(const char *from, const char *to, bool is_dir, bool replaced);
bool fanotify_ask(const char *path, uint32_t question, bool is_dir);
void fanotify_wake_askers(void);

typedef uint32_t (*fanotify_measure_t)(const fanotify_event_t *event);
fanotify_event_t *fanotify_take(int32_t instance, uint64_t room, fanotify_measure_t measure,
                                bool *too_small);
void     fanotify_drop(fanotify_event_t *event);
void     fanotify_await_answer(int32_t instance, fanotify_event_t *event, int32_t descriptor);
void     fanotify_decide(fanotify_event_t *event, bool allowed);
int32_t  fanotify_answer(int32_t instance, int32_t descriptor, bool allowed);
uint32_t fanotify_pending_bytes(int32_t instance);
