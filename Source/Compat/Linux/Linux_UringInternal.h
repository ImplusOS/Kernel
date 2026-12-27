#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Core/Sync/SleepLock.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Syscall/Poll_Wait.h"

#define URING_EPERM     (-1)
#define URING_ENOENT    (-2)
#define URING_EINTR     (-4)
#define URING_ENXIO     (-6)
#define URING_EBADF     (-9)
#define URING_EAGAIN    (-11)
#define URING_ENOMEM    (-12)
#define URING_EFAULT    (-14)
#define URING_EBUSY     (-16)
#define URING_EEXIST    (-17)
#define URING_EINVAL    (-22)
#define URING_ENFILE    (-23)
#define URING_EBADR     (-53)
#define URING_ETIME     (-62)
#define URING_EOVERFLOW (-75)
#define URING_EBADFD    (-77)
#define URING_ENOTSUP   (-95)
#define URING_ENOBUFS   (-105)
#define URING_EALREADY  (-114)
#define URING_EINPROGRESS (-115)
#define URING_ECANCELED (-125)
#define URING_EACCES    (-13)
#define URING_WAITS     (INT32_MIN + 1)

enum {
    URING_OP_NOP, URING_OP_READV, URING_OP_WRITEV, URING_OP_FSYNC, URING_OP_READ_FIXED,
    URING_OP_WRITE_FIXED, URING_OP_POLL_ADD, URING_OP_POLL_REMOVE, URING_OP_SYNC_FILE_RANGE,
    URING_OP_SENDMSG, URING_OP_RECVMSG, URING_OP_TIMEOUT, URING_OP_TIMEOUT_REMOVE,
    URING_OP_ACCEPT, URING_OP_ASYNC_CANCEL, URING_OP_LINK_TIMEOUT, URING_OP_CONNECT,
    URING_OP_FALLOCATE, URING_OP_OPENAT, URING_OP_CLOSE, URING_OP_FILES_UPDATE, URING_OP_STATX,
    URING_OP_READ, URING_OP_WRITE, URING_OP_FADVISE, URING_OP_MADVISE, URING_OP_SEND,
    URING_OP_RECV, URING_OP_OPENAT2, URING_OP_EPOLL_CTL, URING_OP_SPLICE,
    URING_OP_PROVIDE_BUFFERS, URING_OP_REMOVE_BUFFERS, URING_OP_TEE, URING_OP_SHUTDOWN,
    URING_OP_RENAMEAT, URING_OP_UNLINKAT, URING_OP_MKDIRAT, URING_OP_SYMLINKAT, URING_OP_LINKAT,
    URING_OP_MSG_RING, URING_OP_FSETXATTR, URING_OP_SETXATTR, URING_OP_FGETXATTR,
    URING_OP_GETXATTR, URING_OP_SOCKET, URING_OP_URING_CMD, URING_OP_SEND_ZC,
    URING_OP_SENDMSG_ZC, URING_OP_COUNT
};

#define URING_SQE_FIXED_FILE    0x01u
#define URING_SQE_DRAIN         0x02u
#define URING_SQE_LINK          0x04u
#define URING_SQE_HARDLINK      0x08u
#define URING_SQE_ASYNC         0x10u
#define URING_SQE_BUFFER_SELECT 0x20u
#define URING_SQE_SKIP_SUCCESS  0x40u
#define URING_SQE_KNOWN         0x7Fu
#define URING_SQE_CHAINS        (URING_SQE_LINK | URING_SQE_HARDLINK)

#define URING_SETUP_IOPOLL        (1u << 0)
#define URING_SETUP_SQPOLL        (1u << 1)
#define URING_SETUP_SQ_AFF        (1u << 2)
#define URING_SETUP_CQSIZE        (1u << 3)
#define URING_SETUP_CLAMP         (1u << 4)
#define URING_SETUP_ATTACH_WQ     (1u << 5)
#define URING_SETUP_R_DISABLED    (1u << 6)
#define URING_SETUP_SUBMIT_ALL    (1u << 7)
#define URING_SETUP_COOP_TASKRUN  (1u << 8)
#define URING_SETUP_TASKRUN_FLAG  (1u << 9)
#define URING_SETUP_SQE128        (1u << 10)
#define URING_SETUP_CQE32         (1u << 11)
#define URING_SETUP_SINGLE_ISSUER (1u << 12)
#define URING_SETUP_DEFER_TASKRUN (1u << 13)

#define URING_CQE_BUFFER       0x1u
#define URING_CQE_MORE         0x2u
#define URING_CQE_NOTIFICATION 0x8u
#define URING_CQE_BUFFER_SHIFT 16u

#define URING_CANCEL_ALL      0x1u
#define URING_CANCEL_FD       0x2u
#define URING_CANCEL_ANY      0x4u
#define URING_CANCEL_FD_FIXED 0x8u
#define URING_CANCEL_KNOWN    0xFu

#define URING_EVENT_IN  0x001u
#define URING_EVENT_OUT 0x004u
#define URING_EVENT_ERR 0x008u
#define URING_EVENT_HUP 0x010u

#define URING_INDEX_ALLOCATE 0xFFFFFFFFu
#define URING_NO_FILE        (-1)

typedef struct {
    uint8_t opcode;
    uint8_t flags;
    uint16_t ioprio;
    int32_t fd;
    uint64_t off;
    uint64_t addr;
    uint32_t len;
    uint32_t op_flags;
    uint64_t user_data;
    uint16_t buffer;
    uint16_t personality;
    uint32_t file_index;
    uint64_t addr3;
    uint64_t pad;
} uring_sqe_t;

_Static_assert(sizeof(uring_sqe_t) == 64u, "io_uring submission entry");

typedef struct {
    uint64_t user_data;
    int32_t result;
    uint32_t flags;
} uring_cqe_t;

_Static_assert(sizeof(uring_cqe_t) == 16u, "io_uring completion entry");

typedef struct {
    int32_t handle;
    uint32_t bytes;
    uint8_t **pages;
} uring_memory_t;

typedef struct uring_request {
    struct uring_request *next;
    struct uring_request *link;
    struct uring_request *guard;
    struct uring_request *guards;
    uring_sqe_t sqe;
    int32_t file;
    int32_t broken;
    uint32_t want;
    uint32_t seen;
    uint32_t seen_sequence;
    uint32_t base;
    uint32_t cqe_flags;
    bool counts;
    bool holds;
    bool failed;
    bool cancelled;
    bool started;
    bool stable;
    bool armed;
    uint64_t deadline;
    uint64_t done;
    uint64_t origin;
    uint64_t area;
    uint64_t area_bytes;
} uring_request_t;

typedef struct {
    uring_request_t *head;
    uring_request_t *tail;
} uring_list_t;

typedef struct uring_slice {
    struct uring_slice *next;
    uint64_t addr;
    uint32_t len;
    uint16_t id;
} uring_slice_t;

typedef struct uring_group {
    struct uring_group *next;
    uint16_t id;
    uint16_t head;
    uint16_t mask;
    uint64_t ring;
    uring_slice_t *slices;
} uring_group_t;

typedef struct {
    uint64_t addr;
    uint64_t len;
} uring_buffer_t;

typedef struct uring_overflow {
    struct uring_overflow *next;
    uring_cqe_t cqe;
} uring_overflow_t;

typedef struct uring {
    struct uring *next;
    spinlock_t lock;
    sleep_lock_t submitting;
    sleep_lock_t serving;
    uint32_t refs;
    uint32_t flags;
    int32_t owner;
    int32_t issuer;
    bool open;
    bool closing;
    bool abandoned;
    bool gone;
    bool disabled;
    bool watched;
    bool drains_next;

    uring_memory_t rings;
    uring_memory_t entries;
    uint32_t sq_entries;
    uint32_t cq_entries;
    uint32_t sq_array;
    uint32_t sq_head;
    uint32_t cq_tail;
    uring_overflow_t *overflow_head;
    uring_overflow_t *overflow_tail;
    poll_wait_chan_t waiters;

    int32_t worker;
    uint32_t kicks;
    uint32_t active;
    uint32_t completions;
    uint32_t counting;
    uring_request_t *running;
    uring_list_t ready;
    uring_list_t async;
    uring_list_t waiting;
    uring_list_t timers;
    uring_list_t deferred;

    int32_t *files;
    uint32_t file_count;
    uint32_t file_range_start;
    uint32_t file_range_count;
    uring_buffer_t *buffers;
    uint32_t buffer_count;
    uring_group_t *groups;
    int32_t eventfd;
    bool eventfd_async;
    bool restricted;
    uint64_t allowed_operations;
    uint64_t allowed_registers;
    uint32_t allowed_flags;
    uint32_t required_flags;

    uint64_t area;
    uint64_t area_used;
} uring_t;

uint64_t uring_enter_lock(uring_t *ring);
void uring_leave_lock(uring_t *ring, uint64_t flags);
uring_t *uring_find(int32_t number);
bool uring_is_ring(int32_t number);
void uring_drop(uring_t *ring);
bool uring_post(uring_t *ring, uint64_t user_data, int32_t result, uint32_t flags, bool overflow);
bool uring_worker_ready(uring_t *ring);
void uring_kick(uring_t *ring);
void uring_enable(uring_t *ring);
void uring_release_file(const uring_t *ring, int32_t number);
void uring_release_tables(uring_t *ring);

void uring_append(uring_list_t *list, uring_request_t *request);
uring_request_t *uring_take(uring_t *ring, uring_list_t *list);
bool uring_unlink(uring_list_t *list, uring_request_t *request);

bool uring_next_entry(uring_t *ring, uring_sqe_t *out);
uint32_t uring_submit(uring_t *ring, uint32_t wanted, int32_t *error);
void uring_run_ready(uring_t *ring);
bool uring_execute(uring_t *ring, uring_request_t *request);
void uring_complete(uring_t *ring, uring_request_t *request, int32_t result, uint32_t flags);
void uring_discard_all(uring_t *ring);
int32_t uring_cancel(uring_t *ring, const uring_request_t *self, uint64_t user_data, int32_t file,
                     uint32_t flags, int32_t opcode);

int32_t uring_read_deadline(uint64_t at, uint32_t flags, uint64_t *deadline);
int32_t uring_timer_update(uring_t *ring, uint64_t user_data, uint64_t deadline, bool guard);
int32_t uring_poll_update(uring_t *ring, const uring_sqe_t *sqe, uint32_t want);

int32_t uring_issue(uring_t *ring, uring_request_t *request);
bool uring_operation_known(uint8_t opcode);
bool uring_operation_needs_file(uint8_t opcode);
bool uring_result_is_failure(const uring_request_t *request, int32_t result);

int32_t uring_stabilize(uring_t *ring, uring_request_t *request);
void uring_release_area(uring_t *ring, uring_request_t *request);

int32_t uring_file_get(uring_t *ring, const uring_sqe_t *sqe, bool *holds);
int32_t uring_file_install(uring_t *ring, uint32_t index, int32_t number);
int32_t uring_file_remove(uring_t *ring, uint32_t index);
int64_t uring_files_update(uring_t *ring, uint64_t start, uint64_t user, uint64_t count,
                           bool allocate);
bool uring_buffer_covers(uring_t *ring, uint32_t index, uint64_t addr, uint64_t len);
bool uring_slice_pick(uring_t *ring, uint16_t group, uring_slice_t *out);
void uring_slice_return(uring_t *ring, uint16_t group, const uring_slice_t *slice);
int32_t uring_slices_provide(uring_t *ring, const uring_sqe_t *sqe);
int32_t uring_slices_remove(uring_t *ring, const uring_sqe_t *sqe);
