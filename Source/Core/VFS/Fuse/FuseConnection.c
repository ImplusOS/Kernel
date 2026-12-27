#include "Core/VFS/Fuse/FuseConnection.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Process/ProcessManager.h"
#include "Core/Timer/Timer.h"

#define CONNECTIONS_MAX 32u
#define WAIT_SLICE_MS   1000u

#define ERROR_INTERRUPTED (-4)
#define ERROR_IO          (-5)
#define ERROR_AGAIN       (-11)
#define ERROR_NO_MEMORY   (-12)
#define ERROR_NO_DEVICE   (-19)
#define ERROR_INVALID     (-22)
#define ERROR_NO_REQUEST  (-2)
#define ERROR_UNCONNECTED (-107)
#define ERRNO_MAX         4095

typedef enum {
    REQUEST_QUEUED = 0,
    REQUEST_SENT,
    REQUEST_DONE,
} request_state_t;

struct fuse_request {
    fuse_request_t *next;
    uint64_t        unique;
    uint32_t        opcode;
    uint32_t        size;
    uint32_t        reply_cap;
    uint32_t        reply_size;
    uint32_t        state;
    int32_t         error;
    int32_t         waiter;
    uint8_t        *reply;
    uint8_t         message[];
};

static fuse_connection_t *g_connections[CONNECTIONS_MAX];
static spinlock_t         g_connections_lock;
static uint32_t           g_serial;

static uint64_t hold_lock(fuse_connection_t *c)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&c->lock);
    return flags;
}

static void free_lock(fuse_connection_t *c, uint64_t flags)
{
    spinlock_unlock(&c->lock);
    irq_restore(flags);
}

fuse_connection_t *fuse_connection_open(void)
{
    fuse_connection_t *c = (fuse_connection_t *)malloc(sizeof(*c));
    if (c == NULL) {
        return NULL;
    }
    memset(c, 0, sizeof(*c));
    c->references = 1u;
    c->connected = true;
    c->max_read = FUSE_DATA_MAX;
    c->max_write = FUSE_SMALL_WRITE;
    c->root.id = FUSE_ROOT_ID;
    c->root.references = 1u;
    bool placed = false;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_connections_lock);
    for (uint32_t i = 0u; i < CONNECTIONS_MAX && !placed; ++i) {
        if (g_connections[i] == NULL) {
            c->index = i;
            c->serial = ++g_serial;
            g_connections[i] = c;
            placed = true;
        }
    }
    spinlock_unlock(&g_connections_lock);
    irq_restore(flags);
    if (!placed) {
        free(c);
        return NULL;
    }
    return c;
}

fuse_connection_t *fuse_connection_at(uint32_t index)
{
    if (index >= CONNECTIONS_MAX) {
        return NULL;
    }
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_connections_lock);
    fuse_connection_t *c = g_connections[index];
    if (c != NULL) {
        ++c->references;
    }
    spinlock_unlock(&g_connections_lock);
    irq_restore(flags);
    return c;
}

void fuse_connection_hold(fuse_connection_t *c)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_connections_lock);
    ++c->references;
    spinlock_unlock(&g_connections_lock);
    irq_restore(flags);
}

static void request_free(fuse_request_t *request)
{
    free(request->reply);
    free(request);
}

static void requests_free(fuse_request_t *request)
{
    while (request != NULL) {
        fuse_request_t *next = request->next;
        request_free(request);
        request = next;
    }
}

void fuse_connection_drop(fuse_connection_t *c)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_connections_lock);
    const bool last = --c->references == 0u;
    if (last) {
        g_connections[c->index] = NULL;
    }
    spinlock_unlock(&g_connections_lock);
    irq_restore(flags);
    if (last) {
        requests_free(c->queue_head);
        requests_free(c->sent);
        fuse_nodes_free(c);
        free(c);
    }
}

static void wake_readers(fuse_connection_t *c)
{
    poll_wait_notify_chan(&c->readers);
    poll_wait_notify();
}

static void complete(fuse_request_t *request, int32_t error)
{
    request->error = error;
    const int32_t waiter = request->waiter;
    __atomic_store_n(&request->state, REQUEST_DONE, __ATOMIC_RELEASE);
    if (waiter >= 0) {
        (void)process_wake_pid(waiter);
    }
}

static void complete_all(fuse_request_t *request, int32_t error)
{
    for (; request != NULL; request = request->next) {
        if (request->state != REQUEST_DONE) {
            complete(request, error);
        }
    }
}

void fuse_connection_abort(fuse_connection_t *c)
{
    const uint64_t flags = hold_lock(c);
    c->connected = false;
    complete_all(c->queue_head, ERROR_UNCONNECTED);
    complete_all(c->sent, ERROR_UNCONNECTED);
    free_lock(c, flags);
    poll_wait_notify_chan(&c->starters);
    wake_readers(c);
}

static bool unlink_from(fuse_request_t **head, fuse_request_t **tail, fuse_request_t *request)
{
    fuse_request_t *before = NULL;
    for (fuse_request_t **at = head; *at != NULL; before = *at, at = &(*at)->next) {
        if (*at == request) {
            *at = request->next;
            if (tail != NULL && *tail == request) {
                *tail = before;
            }
            request->next = NULL;
            return true;
        }
    }
    return false;
}

static fuse_request_t *take_orphans_locked(fuse_connection_t *c)
{
    fuse_request_t *orphans = NULL;
    fuse_request_t **at = &c->sent;
    while (*at != NULL) {
        fuse_request_t *request = *at;
        if (request->state == REQUEST_DONE && request->waiter >= 0 &&
            !process_task_is_live(request->waiter)) {
            *at = request->next;
            request->next = orphans;
            orphans = request;
        } else {
            at = &request->next;
        }
    }
    return orphans;
}

static fuse_request_t *build(const fuse_call_t *call, bool wants_reply)
{
    uint32_t size = (uint32_t)sizeof(fuse_in_header_t);
    for (uint32_t i = 0u; i < 3u; ++i) {
        size += call->parts[i].size;
    }
    fuse_request_t *request = (fuse_request_t *)malloc(sizeof(*request) + size);
    if (request == NULL) {
        return NULL;
    }
    memset(request, 0, sizeof(*request));
    request->opcode = call->opcode;
    request->size = size;
    request->waiter = -1;
    if (wants_reply && call->reply_size != 0u) {
        request->reply = (uint8_t *)malloc(call->reply_size);
        request->reply_cap = call->reply_size;
        if (request->reply == NULL) {
            free(request);
            return NULL;
        }
    }
    const int32_t pid = process_get_current_pid();
    const fuse_in_header_t header = {
        .len = size, .opcode = call->opcode, .nodeid = call->node,
        .uid = process_access_uid(pid), .gid = process_access_gid(pid),
        .pid = pid > 0 ? (uint32_t)pid : 0u,
    };
    memcpy(request->message, &header, sizeof(header));
    uint32_t at = (uint32_t)sizeof(header);
    for (uint32_t i = 0u; i < 3u; ++i) {
        if (call->parts[i].size != 0u) {
            memcpy(request->message + at, call->parts[i].data, call->parts[i].size);
            at += call->parts[i].size;
        }
    }
    return request;
}

static bool enqueue(fuse_connection_t *c, fuse_request_t *request)
{
    const uint64_t flags = hold_lock(c);
    fuse_request_t *orphans = take_orphans_locked(c);
    const bool open = c->connected;
    if (open) {
        c->next_unique += 2u;
        request->unique = c->next_unique;
        memcpy(request->message + offsetof(fuse_in_header_t, unique), &request->unique,
               sizeof(request->unique));
        if (c->queue_tail != NULL) {
            c->queue_tail->next = request;
        } else {
            c->queue_head = request;
        }
        c->queue_tail = request;
    }
    free_lock(c, flags);
    requests_free(orphans);
    if (open) {
        wake_readers(c);
    }
    return open;
}

static bool wait_until_ready(fuse_connection_t *c)
{
    for (;;) {
        const uint64_t seq = poll_wait_chan_seq(&c->starters);
        if (!__atomic_load_n(&c->connected, __ATOMIC_ACQUIRE)) {
            return false;
        }
        if (__atomic_load_n(&c->ready, __ATOMIC_ACQUIRE)) {
            return true;
        }
        if (process_get_current_tid() < 0 || process_fatal_signal_waits()) {
            return false;
        }
        if (poll_wait_park_chan(&c->starters, seq, WAIT_SLICE_MS)) {
            (void)process_park_current();
        }
    }
}

static void abandon(fuse_connection_t *c, fuse_request_t *request)
{
    const uint64_t flags = hold_lock(c);
    bool ours = request->state == REQUEST_DONE;
    if (request->state == REQUEST_QUEUED) {
        ours = unlink_from(&c->queue_head, &c->queue_tail, request);
    } else if (ours) {
        (void)unlink_from(&c->queue_head, &c->queue_tail, request);
        (void)unlink_from(&c->sent, NULL, request);
    } else {
        request->waiter = -1;
    }
    free_lock(c, flags);
    if (ours) {
        request_free(request);
    }
}

int32_t fuse_call(fuse_connection_t *c, fuse_call_t *call)
{
    call->got = 0u;
    if (!wait_until_ready(c)) {
        return c->connected ? ERROR_INTERRUPTED : ERROR_UNCONNECTED;
    }
    fuse_request_t *request = build(call, true);
    if (request == NULL) {
        return ERROR_NO_MEMORY;
    }
    request->waiter = process_get_current_tid();
    if (!enqueue(c, request)) {
        request_free(request);
        return ERROR_UNCONNECTED;
    }
    while (__atomic_load_n(&request->state, __ATOMIC_ACQUIRE) != REQUEST_DONE) {
        if (process_fatal_signal_waits()) {
            abandon(c, request);
            return ERROR_INTERRUPTED;
        }
        if (process_sleep_current_ms(WAIT_SLICE_MS) != 0) {
            abandon(c, request);
            return ERROR_IO;
        }
        if (__atomic_load_n(&request->state, __ATOMIC_ACQUIRE) == REQUEST_DONE) {
            (void)process_wake_pid(request->waiter);
        }
        (void)process_park_current();
    }
    const int32_t error = request->error;
    if (error == 0) {
        call->got = request->reply_size;
        if (call->got != 0u) {
            memcpy(call->reply, request->reply, call->got);
        }
        if (call->got < call->reply_size) {
            memset((uint8_t *)call->reply + call->got, 0, call->reply_size - call->got);
        }
    }
    abandon(c, request);
    return error;
}

void fuse_post(fuse_connection_t *c, uint32_t opcode, uint64_t node, const void *data,
               uint32_t size)
{
    const fuse_call_t call = { .opcode = opcode, .node = node, .parts = { { data, size } } };
    fuse_request_t *request = build(&call, false);
    if (request != NULL && !enqueue(c, request)) {
        request_free(request);
    }
}

bool fuse_connection_start(fuse_connection_t *c)
{
    const fuse_init_in_t init = {
        .major = FUSE_MAJOR, .minor = FUSE_MINOR, .max_readahead = FUSE_DATA_MAX,
        .flags = FUSE_ASYNC_READ | FUSE_BIG_WRITES,
    };
    const uint64_t flags = hold_lock(c);
    const bool first = c->connected && !c->mounted;
    c->mounted = c->mounted || first;
    free_lock(c, flags);
    if (first) {
        fuse_post(c, FUSE_INIT, 0u, &init, sizeof(init));
    }
    return first;
}

bool fuse_has_request(const fuse_connection_t *c)
{
    return __atomic_load_n(&c->queue_head, __ATOMIC_ACQUIRE) != NULL ||
           !__atomic_load_n(&c->connected, __ATOMIC_ACQUIRE);
}

int64_t fuse_wait_request(fuse_connection_t *c)
{
    for (;;) {
        const uint64_t seq = poll_wait_chan_seq(&c->readers);
        if (fuse_has_request(c)) {
            return 0;
        }
        if ((process_get_current_pending_signals() & ~process_signal_get_mask()) != 0u) {
            return ERROR_INTERRUPTED;
        }
        if (poll_wait_park_chan(&c->readers, seq, WAIT_SLICE_MS)) {
            (void)process_park_current();
        }
    }
}

int64_t fuse_take_request(fuse_connection_t *c, uint8_t *buffer, uint64_t size)
{
    process_current_serves_files();
    for (;;) {
        const uint64_t flags = hold_lock(c);
        fuse_request_t *request = c->connected ? c->queue_head : NULL;
        const bool fits = request != NULL && request->size <= size;
        if (request != NULL) {
            (void)unlink_from(&c->queue_head, &c->queue_tail, request);
            request->state = REQUEST_SENT;
            if (request->opcode != FUSE_FORGET) {
                request->next = c->sent;
                c->sent = request;
            }
            if (fits) {
                memcpy(buffer, request->message, request->size);
            } else {
                complete(request, ERROR_IO);
            }
        }
        const int64_t rc = request != NULL ? (int64_t)request->size
                                           : c->connected ? ERROR_AGAIN : ERROR_NO_DEVICE;
        const bool finished = request != NULL && request->opcode == FUSE_FORGET;
        free_lock(c, flags);
        if (finished) {
            request_free(request);
        }
        if (request == NULL || fits) {
            return rc;
        }
    }
}

static void note_init(fuse_connection_t *c, const uint8_t *body, uint32_t size, int32_t error)
{
    fuse_init_out_t out;
    memset(&out, 0, sizeof(out));
    memcpy(&out, body, size < sizeof(out) ? size : sizeof(out));
    if (error != 0 || out.major != FUSE_MAJOR) {
        c->connected = false;
        return;
    }
    c->minor = out.minor < FUSE_MINOR ? out.minor : FUSE_MINOR;
    c->max_write = out.max_write < FUSE_SMALL_WRITE ? FUSE_SMALL_WRITE
                   : out.max_write < FUSE_DATA_MAX ? out.max_write : FUSE_DATA_MAX;
    __atomic_store_n(&c->ready, true, __ATOMIC_RELEASE);
}

static void take_notice(fuse_connection_t *c, int32_t code, const uint8_t *body, uint32_t size)
{
    uint64_t id = 0u;
    if (size < sizeof(id)) {
        return;
    }
    memcpy(&id, body, sizeof(id));
    uint32_t at = 0u;
    uint32_t length = 0u;
    if (code == FUSE_NOTIFY_ENTRY) {
        at = 16u;
    } else if (code == FUSE_NOTIFY_DELETE) {
        at = 24u;
    } else if (code != FUSE_NOTIFY_INODE) {
        return;
    }
    if (at != 0u) {
        if (size <= at) {
            return;
        }
        memcpy(&length, body + at - 8u, sizeof(length));
        length = length < size - at ? length : size - at;
    }
    fuse_nodes_expire(c, id, at != 0u ? (const char *)body + at : NULL, length);
}

int64_t fuse_give_reply(fuse_connection_t *c, const uint8_t *buffer, uint64_t size)
{
    fuse_out_header_t header;
    if (size < sizeof(header)) {
        return ERROR_INVALID;
    }
    memcpy(&header, buffer, sizeof(header));
    const uint8_t *body = buffer + sizeof(header);
    const uint32_t length = (uint32_t)(size - sizeof(header));
    if (header.len != size) {
        return ERROR_INVALID;
    }
    if (header.unique == 0u) {
        take_notice(c, header.error, body, length);
        return (int64_t)size;
    }
    if (header.error > 0 || header.error < -ERRNO_MAX) {
        return ERROR_INVALID;
    }
    const uint64_t flags = hold_lock(c);
    fuse_request_t *request = c->sent;
    while (request != NULL && (request->unique != header.unique ||
                               request->state != REQUEST_SENT)) {
        request = request->next;
    }
    const bool connected = c->connected;
    bool finished = false;
    bool started = false;
    if (request != NULL) {
        if (request->opcode == FUSE_INIT) {
            note_init(c, body, length, header.error);
            started = true;
        }
        if (header.error == 0 && request->reply != NULL) {
            request->reply_size = length < request->reply_cap ? length : request->reply_cap;
            memcpy(request->reply, body, request->reply_size);
        }
        finished = request->waiter < 0;
        if (finished) {
            (void)unlink_from(&c->sent, NULL, request);
        } else {
            complete(request, header.error);
        }
    }
    free_lock(c, flags);
    if (finished) {
        request_free(request);
    }
    if (started) {
        poll_wait_notify_chan(&c->starters);
    }
    return request != NULL ? (int64_t)size : connected ? ERROR_NO_REQUEST : ERROR_NO_DEVICE;
}
