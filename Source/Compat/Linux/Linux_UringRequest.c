#include "Compat/Linux/Linux_UringInternal.h"

#include <stdlib.h>
#include <string.h>

#include "Compat/Linux/Linux_FdTable.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Syscall/Syscall_Clock.h"
#include "Core/Timer/Timer.h"
#include "Core/Usercopy/Usercopy.h"

#define TIMEOUT_ABSOLUTE     0x01u
#define TIMEOUT_UPDATE       0x02u
#define TIMEOUT_BOOTTIME     0x04u
#define TIMEOUT_REALTIME     0x08u
#define TIMEOUT_ETIME_IS_OK  0x20u
#define TIMEOUT_START_KNOWN  (TIMEOUT_ABSOLUTE | TIMEOUT_BOOTTIME | TIMEOUT_REALTIME | \
                              TIMEOUT_ETIME_IS_OK)
#define NS_PER_SECOND 1000000000ull
#define FAR_FUTURE    (UINT64_MAX / 2u)

static bool has_flag(const uring_request_t *request, uint32_t flag)
{
    return (request->sqe.flags & flag) != 0u;
}

int32_t uring_read_deadline(uint64_t at, uint32_t flags, uint64_t *deadline)
{
    int64_t time[2];
    if (copy_from_user(time, (const void *)(uintptr_t)at, sizeof(time)) != 0u) {
        return URING_EFAULT;
    }
    if (time[0] < 0 || time[1] < 0 || time[1] >= (int64_t)NS_PER_SECOND) {
        return URING_EINVAL;
    }
    uint64_t span = FAR_FUTURE;
    if ((uint64_t)time[0] < FAR_FUTURE / NS_PER_SECOND) {
        span = (uint64_t)time[0] * NS_PER_SECOND + (uint64_t)time[1];
    }
    const uint64_t now = timer_monotonic_ns();
    if ((flags & TIMEOUT_ABSOLUTE) != 0u) {
        const uint64_t clock = (flags & TIMEOUT_REALTIME) != 0u ? (uint64_t)clock_realtime_ns()
                                                                : now;
        span = span > clock ? span - clock : 0u;
    }
    *deadline = now + (span < FAR_FUTURE - now ? span : FAR_FUTURE - now);
    return 0;
}

static int32_t check_timer(uring_request_t *request)
{
    const uring_sqe_t *sqe = &request->sqe;
    if (sqe->len != 1u || (sqe->op_flags & ~TIMEOUT_START_KNOWN) != 0u ||
        sqe->buffer != 0u || sqe->ioprio != 0u) {
        return URING_EINVAL;
    }
    return uring_read_deadline(sqe->addr, sqe->op_flags, &request->deadline);
}

static bool priority_is_valid(uint16_t priority)
{
    enum { CLASS_SHIFT = 13, CLASS_IDLE = 3 };
    const uint32_t class = (uint32_t)priority >> CLASS_SHIFT;
    return class != 0u ? class <= CLASS_IDLE : priority == 0u;
}

static bool moves_data(uint8_t opcode)
{
    return opcode == URING_OP_READ || opcode == URING_OP_WRITE || opcode == URING_OP_READV ||
           opcode == URING_OP_WRITEV || opcode == URING_OP_READ_FIXED ||
           opcode == URING_OP_WRITE_FIXED;
}

static bool works_when_polled(uint8_t opcode)
{
    return moves_data(opcode) || opcode == URING_OP_NOP || opcode == URING_OP_FILES_UPDATE ||
           opcode == URING_OP_PROVIDE_BUFFERS || opcode == URING_OP_REMOVE_BUFFERS ||
           opcode == URING_OP_MSG_RING;
}

static int32_t check_entry(const uring_t *ring, uring_request_t *request)
{
    const uring_sqe_t *sqe = &request->sqe;
    if (!uring_operation_known(sqe->opcode) || (sqe->flags & ~URING_SQE_KNOWN) != 0u ||
        sqe->personality != 0u ||
        (moves_data(sqe->opcode) && !priority_is_valid(sqe->ioprio)) ||
        ((ring->flags & URING_SETUP_IOPOLL) != 0u && !works_when_polled(sqe->opcode))) {
        return URING_EINVAL;
    }
    if (ring->restricted &&
        ((ring->allowed_operations & (1ull << sqe->opcode)) == 0u ||
         (sqe->flags & ring->required_flags) != ring->required_flags ||
         (sqe->flags & ~(ring->allowed_flags | ring->required_flags)) != 0u)) {
        return URING_EACCES;
    }
    const bool selects = sqe->opcode == URING_OP_READ || sqe->opcode == URING_OP_READV ||
                         sqe->opcode == URING_OP_RECV || sqe->opcode == URING_OP_RECVMSG;
    if ((sqe->flags & URING_SQE_BUFFER_SELECT) != 0u && !selects) {
        return URING_ENOTSUP;
    }
    if (sqe->opcode == URING_OP_TIMEOUT || sqe->opcode == URING_OP_LINK_TIMEOUT) {
        return check_timer(request);
    }
    return 0;
}

static uring_request_t *request_new(const uring_t *ring, const uring_sqe_t *sqe)
{
    uring_request_t *request = malloc(sizeof(*request));
    if (request == NULL) {
        return NULL;
    }
    memset(request, 0, sizeof(*request));
    request->sqe = *sqe;
    request->file = URING_NO_FILE;
    request->broken = check_entry(ring, request);
    return request;
}

static void request_free(uring_t *ring, uring_request_t *request)
{
    if (request->holds) {
        uring_release_file(ring, request->file);
    }
    uring_release_area(ring, request);
    free(request);
}

static void release_deferred_locked(uring_t *ring)
{
    while (ring->deferred.head != NULL &&
           (!has_flag(ring->deferred.head, URING_SQE_DRAIN) || ring->active == 0u)) {
        uring_request_t *request = ring->deferred.head;
        (void)uring_unlink(&ring->deferred, request);
        for (const uring_request_t *part = request; part != NULL; part = part->link) {
            ring->active += part->guard != NULL ? 2u : 1u;
        }
        uring_append(&ring->ready, request);
    }
}

static void finish_one(uring_t *ring, uring_request_t *request, int32_t result, uint32_t flags,
                       bool failed)
{
    if (!has_flag(request, URING_SQE_SKIP_SUCCESS) || failed) {
        (void)uring_post(ring, request->sqe.user_data, result, flags, true);
    }
    const bool timer = request->sqe.opcode == URING_OP_TIMEOUT ||
                       request->sqe.opcode == URING_OP_LINK_TIMEOUT;
    request_free(ring, request);
    const uint64_t irq = uring_enter_lock(ring);
    --ring->active;
    ring->completions += timer ? 0u : 1u;
    const bool counting = ring->counting != 0u;
    release_deferred_locked(ring);
    const bool freed_some = ring->ready.head != NULL;
    uring_leave_lock(ring, irq);
    if (counting || freed_some) {
        uring_kick(ring);
    }
}

static void cancel_one(uring_t *ring, uring_request_t *request, bool quiet)
{
    const int32_t result = request->broken != 0 ? request->broken : URING_ECANCELED;
    if (quiet) {
        request->sqe.flags |= URING_SQE_SKIP_SUCCESS;
    }
    finish_one(ring, request, result, 0u, !quiet);
}

static void cancel_chain(uring_t *ring, uring_request_t *request, bool quiet)
{
    while (request != NULL) {
        uring_request_t *const next = request->link;
        uring_request_t *const guard = request->guard;
        cancel_one(ring, request, quiet);
        if (guard != NULL) {
            cancel_one(ring, guard, quiet);
        }
        request = next;
    }
}

static void cancel_broken(uring_t *ring, uring_request_t *head)
{
    uring_request_t *const next = head->link;
    uring_request_t *const guard = head->guard;
    const bool quiet = has_flag(head, URING_SQE_SKIP_SUCCESS);
    cancel_one(ring, head, false);
    if (guard != NULL) {
        cancel_one(ring, guard, quiet);
    }
    cancel_chain(ring, next, quiet);
}

void uring_complete(uring_t *ring, uring_request_t *request, int32_t result, uint32_t flags)
{
    const bool failed = request->failed || uring_result_is_failure(request, result);
    uring_request_t *const next = request->link;
    const bool severs = failed && !has_flag(request, URING_SQE_HARDLINK);
    const uint64_t irq = uring_enter_lock(ring);
    uring_request_t *const guard = request->guard;
    if (guard != NULL && guard->armed) {
        (void)uring_unlink(&ring->timers, guard);
    }
    if (ring->running == request) {
        ring->running = NULL;
    }
    if (next != NULL && !severs) {
        uring_append(&ring->ready, next);
    }
    uring_leave_lock(ring, irq);
    const bool quiet = has_flag(request, URING_SQE_SKIP_SUCCESS);
    finish_one(ring, request, result, flags, failed);
    if (guard != NULL) {
        finish_one(ring, guard, URING_ECANCELED, 0u, false);
    }
    if (next != NULL && severs) {
        cancel_chain(ring, next, quiet);
    }
}

static void arm_guard(uring_t *ring, uring_request_t *request)
{
    uring_request_t *const guard = request->guard;
    if (guard == NULL || guard->armed) {
        return;
    }
    const uint64_t irq = uring_enter_lock(ring);
    guard->armed = true;
    guard->guards = request;
    uring_append(&ring->timers, guard);
    uring_leave_lock(ring, irq);
}

static bool park(uring_t *ring, uring_request_t *request, uring_list_t *list)
{
    const int32_t error = uring_stabilize(ring, request);
    if (error != 0 || !uring_worker_ready(ring)) {
        uring_complete(ring, request, error != 0 ? error : URING_EAGAIN, 0u);
        return false;
    }
    arm_guard(ring, request);
    const uint64_t irq = uring_enter_lock(ring);
    if (ring->running == request) {
        ring->running = NULL;
    }
    if (list == &ring->timers && request->counts) {
        request->base = ring->completions;
        ++ring->counting;
    }
    uring_append(list, request);
    uring_leave_lock(ring, irq);
    uring_kick(ring);
    return true;
}

static int32_t take_file(uring_t *ring, uring_request_t *request)
{
    if (request->file != URING_NO_FILE || !uring_operation_needs_file(request->sqe.opcode)) {
        return 0;
    }
    const int32_t number = uring_file_get(ring, &request->sqe, &request->holds);
    if (number < 0) {
        return number;
    }
    request->file = number;
    return 0;
}

bool uring_execute(uring_t *ring, uring_request_t *request)
{
    int32_t result = request->broken;
    if (result == 0 && request->cancelled) {
        result = URING_ECANCELED;
    }
    if (result == 0) {
        result = take_file(ring, request);
    }
    if (result != 0) {
        request->failed = true;
        uring_complete(ring, request, result, 0u);
        return true;
    }
    if (request->sqe.opcode == URING_OP_TIMEOUT) {
        request->counts = request->sqe.off != 0u;
        (void)park(ring, request, &ring->timers);
        return true;
    }
    request->cqe_flags = 0u;
    result = uring_issue(ring, request);
    if (result == URING_WAITS) {
        (void)park(ring, request, &ring->waiting);
        return false;
    }
    uring_complete(ring, request, result, request->cqe_flags);
    return true;
}

static bool run_one_ready(uring_t *ring)
{
    sleep_lock_take(&ring->serving);
    uring_request_t *request = uring_take(ring, &ring->ready);
    if (request != NULL && has_flag(request, URING_SQE_ASYNC) && request->broken == 0) {
        (void)park(ring, request, &ring->async);
    } else if (request != NULL) {
        (void)uring_execute(ring, request);
    }
    sleep_lock_drop(&ring->serving);
    return request != NULL;
}

void uring_run_ready(uring_t *ring)
{
    while (__atomic_load_n(&ring->ready.head, __ATOMIC_ACQUIRE) != NULL && run_one_ready(ring)) {
    }
}

static int32_t prepare_waiting(uring_t *ring, uring_request_t *head)
{
    int32_t error = 0;
    for (uring_request_t *part = head; part != NULL; part = part->link) {
        const int32_t rc = part->broken == 0 ? uring_stabilize(ring, part) : 0;
        if (rc != 0) {
            part->broken = rc;
            error = rc;
        }
    }
    return error;
}

static bool chain_is_broken(const uring_request_t *head)
{
    for (const uring_request_t *part = head; part != NULL; part = part->link) {
        if (part->broken != 0 || (part->guard != NULL && part->guard->broken != 0)) {
            return true;
        }
    }
    return false;
}

static void start_chain(uring_t *ring, uring_request_t *head)
{
    if (head->link != NULL || has_flag(head, URING_SQE_ASYNC | URING_SQE_DRAIN) ||
        ring->deferred.head != NULL) {
        (void)prepare_waiting(ring, head);
    }
    const bool broken = chain_is_broken(head);
    uint32_t parts = 0u;
    for (const uring_request_t *part = head; part != NULL; part = part->link) {
        parts += part->guard != NULL ? 2u : 1u;
    }
    const uint64_t irq = uring_enter_lock(ring);
    const bool waits = !broken && (ring->deferred.head != NULL ||
                                   (has_flag(head, URING_SQE_DRAIN) && ring->active != 0u));
    if (waits) {
        uring_append(&ring->deferred, head);
    } else {
        ring->active += parts;
        if (!broken) {
            uring_append(&ring->ready, head);
        }
    }
    uring_leave_lock(ring, irq);
    if (broken) {
        cancel_broken(ring, head);
    }
    uring_run_ready(ring);
}

typedef struct {
    uring_request_t *head;
    uring_request_t *tail;
} chain_t;

static bool chain_add(chain_t *chain, uring_request_t *request)
{
    const bool continues = has_flag(request, URING_SQE_CHAINS);
    if (request->sqe.opcode == URING_OP_LINK_TIMEOUT && request->broken == 0) {
        if (chain->tail != NULL && chain->tail->guard == NULL) {
            chain->tail->guard = request;
            return continues;
        }
        request->broken = URING_EINVAL;
    }
    if (chain->tail != NULL) {
        chain->tail->link = request;
    } else {
        chain->head = request;
    }
    chain->tail = request;
    return continues;
}

uint32_t uring_submit(uring_t *ring, uint32_t wanted, int32_t *error)
{
    chain_t chain = { NULL, NULL };
    uint32_t count = 0u;
    uring_sqe_t sqe;
    while (count < wanted && !ring->closing && uring_next_entry(ring, &sqe)) {
        uring_request_t *request = request_new(ring, &sqe);
        if (request == NULL) {
            *error = URING_EAGAIN;
            break;
        }
        ++count;
        const bool broken = request->broken != 0;
        if (chain.head == NULL && ring->drains_next) {
            request->sqe.flags |= URING_SQE_DRAIN;
            ring->drains_next = false;
        } else if (chain.head != NULL && has_flag(request, URING_SQE_DRAIN)) {
            chain.head->sqe.flags |= URING_SQE_DRAIN;
            ring->drains_next = true;
        }
        if (!chain_add(&chain, request)) {
            start_chain(ring, chain.head);
            chain = (chain_t){ NULL, NULL };
        }
        if (broken && (ring->flags & URING_SETUP_SUBMIT_ALL) == 0u) {
            break;
        }
    }
    if (chain.head != NULL) {
        start_chain(ring, chain.head);
    }
    return count;
}

static bool list_owns(uring_t *ring, uring_list_t *list, uring_request_t **request)
{
    *request = uring_take(ring, list);
    return *request != NULL;
}

void uring_discard_all(uring_t *ring)
{
    uring_list_t *const lists[] = { &ring->ready, &ring->async, &ring->waiting, &ring->deferred,
                                    &ring->timers };
    for (uint32_t i = 0; i < sizeof(lists) / sizeof(lists[0]); ++i) {
        uring_request_t *request;
        while (list_owns(ring, lists[i], &request)) {
            if (request->guards != NULL) {
                request->guards->guard = NULL;
            }
            while (request != NULL) {
                uring_request_t *const next = request->link;
                if (request->guard != NULL) {
                    const uint64_t irq = uring_enter_lock(ring);
                    (void)uring_unlink(&ring->timers, request->guard);
                    uring_leave_lock(ring, irq);
                    request_free(ring, request->guard);
                }
                request_free(ring, request);
                request = next;
            }
        }
    }
}

typedef struct {
    const uring_request_t *self;
    uint64_t user_data;
    int32_t file;
    uint32_t flags;
    int32_t opcode;
} wanted_t;

static bool is_wanted(const wanted_t *wanted, const uring_request_t *request)
{
    if (request == wanted->self || request->cancelled ||
        (wanted->opcode >= 0 && request->sqe.opcode != (uint8_t)wanted->opcode)) {
        return false;
    }
    if ((wanted->flags & URING_CANCEL_ANY) != 0u) {
        return true;
    }
    if ((wanted->flags & URING_CANCEL_FD) != 0u) {
        return request->file != URING_NO_FILE && request->file == wanted->file;
    }
    return request->sqe.user_data == wanted->user_data;
}

static uint32_t mark_list(uring_list_t *list, const wanted_t *wanted, bool all)
{
    uint32_t count = 0u;
    for (uring_request_t *entry = list->head; entry != NULL && (all || count == 0u);
         entry = entry->next) {
        if (is_wanted(wanted, entry)) {
            entry->cancelled = true;
            ++count;
        }
    }
    return count;
}

int32_t uring_cancel(uring_t *ring, const uring_request_t *self, uint64_t user_data, int32_t file,
                     uint32_t flags, int32_t opcode)
{
    const wanted_t wanted = { self, user_data, file, flags, opcode };
    const bool all = (flags & (URING_CANCEL_ALL | URING_CANCEL_ANY)) != 0u;
    uring_list_t *const lists[] = { &ring->waiting, &ring->async, &ring->timers };
    const uint64_t irq = uring_enter_lock(ring);
    uint32_t count = 0u;
    for (uint32_t i = 0; i < sizeof(lists) / sizeof(lists[0]) && (all || count == 0u); ++i) {
        count += mark_list(lists[i], &wanted, all);
    }
    const bool runs = ring->running != NULL && is_wanted(&wanted, ring->running);
    uring_leave_lock(ring, irq);
    if (count != 0u) {
        uring_kick(ring);
        return all ? (int32_t)count : 0;
    }
    return runs ? URING_EALREADY : all ? 0 : URING_ENOENT;
}

int32_t uring_timer_update(uring_t *ring, uint64_t user_data, uint64_t deadline, bool guard)
{
    const uint8_t opcode = guard ? URING_OP_LINK_TIMEOUT : URING_OP_TIMEOUT;
    const uint64_t irq = uring_enter_lock(ring);
    uring_request_t *entry = ring->timers.head;
    while (entry != NULL && (entry->sqe.opcode != opcode || entry->cancelled ||
                             entry->sqe.user_data != user_data)) {
        entry = entry->next;
    }
    if (entry != NULL) {
        entry->deadline = deadline;
    }
    uring_leave_lock(ring, irq);
    if (entry == NULL) {
        return URING_ENOENT;
    }
    uring_kick(ring);
    return 0;
}

int32_t uring_poll_update(uring_t *ring, const uring_sqe_t *sqe, uint32_t want)
{
    enum { UPDATE_EVENTS = 2, UPDATE_USER_DATA = 4 };
    const uint64_t irq = uring_enter_lock(ring);
    uring_request_t *entry = ring->waiting.head;
    while (entry != NULL && (entry->sqe.opcode != URING_OP_POLL_ADD || entry->cancelled ||
                             entry->sqe.user_data != sqe->addr)) {
        entry = entry->next;
    }
    if (entry != NULL) {
        if ((sqe->len & UPDATE_EVENTS) != 0u) {
            entry->want = want;
            entry->seen = 0u;
        }
        if ((sqe->len & UPDATE_USER_DATA) != 0u) {
            entry->sqe.user_data = sqe->off;
        }
    }
    uring_leave_lock(ring, irq);
    if (entry == NULL) {
        return URING_ENOENT;
    }
    uring_kick(ring);
    return 0;
}
