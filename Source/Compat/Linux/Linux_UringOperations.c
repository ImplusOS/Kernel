#include "Compat/Linux/Linux_UringInternal.h"

#include <string.h>

#include "Compat/Linux/Linux_FdTable.h"
#include "Compat/Linux/Linux_FrontEnd.h"
#include "Compat/Linux/Syscall_LinuxCompat.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Syscall/Syscall_Epoll.h"
#include "Core/Syscall/Syscall_File.h"
#include "Core/Syscall/Syscall_Socket.h"
#include "Core/Usercopy/Usercopy.h"
#include "IPC/UnixSocket.h"

#define RWF_HIPRI  0x1u
#define RWF_DSYNC  0x2u
#define RWF_SYNC   0x4u
#define RWF_NOWAIT 0x8u
#define RWF_KNOWN  (RWF_HIPRI | RWF_DSYNC | RWF_SYNC | RWF_NOWAIT)

#define MESSAGE_DONTWAIT 0x40u
#define MESSAGE_WAITALL  0x100u
#define MESSAGE_NOSIGNAL 0x4000u

#define SOCKET_POLL_FIRST 0x1u
#define SOCKET_MULTISHOT  0x2u
#define SOCKET_FIXED      0x4u
#define SOCKET_REPORTS    0x8u
#define REPORT_COPIED     INT32_MIN
#define ACCEPT_MULTISHOT  0x1u
#define MESSAGE_RING_QUIET 0x1u

#define POLL_MULTI       0x1u
#define POLL_UPDATE_MASK 0x6u
#define POLL_KNOWN_EVENTS 0x27FFu

#define TIMEOUT_UPDATE      0x02u
#define TIMEOUT_LINK_UPDATE 0x10u
#define TIMEOUT_CLOCKS      0x0Du

#define CURRENT_POSITION UINT64_MAX
#define MULTISHOT_TURN   32u
#define SEEK_FROM_HERE   1u

#define X64_MADVISE    28u
#define X64_FSETXATTR  190u
#define X64_FGETXATTR  193u
#define X64_GETXATTR   191u
#define OPEN_CLOEXEC   0x80000u
#define OPEN_HOW_BYTES 24u

#define IOVEC_BYTES     16u
#define IOVEC_MAX       1024u
#define MESSAGE_BYTES   56u
#define PATH_BYTES      256u
#define ADDRESS_BYTES   128u
#define CONTROL_BYTES   512u
#define EVENT_BYTES     16u
#define AREA_SLOTS      64u
#define AREA_SLOT_BYTES 1024u

typedef struct {
    uint64_t name;
    uint32_t name_bytes;
    uint32_t pad0;
    uint64_t vectors;
    uint64_t vector_count;
    uint64_t control;
    uint64_t control_bytes;
    uint32_t flags;
    uint32_t pad1;
} message_t;

_Static_assert(sizeof(message_t) == MESSAGE_BYTES, "struct msghdr");

typedef struct {
    uint64_t base;
    uint64_t length;
} vector_t;

typedef struct {
    uint32_t name_bytes;
    uint32_t control_bytes;
    uint32_t payload_bytes;
    uint32_t flags;
} message_out_t;

#define AT_SCRATCH_MESSAGE 64u
#define AT_SCRATCH_VECTOR  128u
#define SCRATCH_BYTES      144u
#define MESSAGE_PARTS_MAX  4096u
#define NOT_SEEKABLE       (-29)

static int32_t call(uint32_t how, uint64_t number, uint64_t a, uint64_t b, uint64_t c, uint64_t d,
                    uint64_t e, uint64_t f)
{
    const uint64_t args[6] = { a, b, c, d, e, f };
    const int64_t result = linux_direct_call(how, number, args);
    return result > INT32_MAX ? INT32_MAX : (int32_t)result;
}

static uint64_t file_of(const uring_request_t *request)
{
    return (uint64_t)(uint32_t)request->file;
}

static int32_t wait_for(uring_request_t *request, uint32_t events)
{
    request->want = events;
    return URING_WAITS;
}

bool uring_operation_known(uint8_t opcode)
{
    return opcode < URING_OP_COUNT && opcode != URING_OP_SPLICE && opcode != URING_OP_TEE &&
           opcode != URING_OP_URING_CMD;
}

bool uring_operation_needs_file(uint8_t opcode)
{
    switch (opcode) {
    case URING_OP_READV: case URING_OP_WRITEV: case URING_OP_FSYNC: case URING_OP_READ_FIXED:
    case URING_OP_WRITE_FIXED: case URING_OP_POLL_ADD: case URING_OP_SYNC_FILE_RANGE:
    case URING_OP_SENDMSG: case URING_OP_RECVMSG: case URING_OP_ACCEPT: case URING_OP_CONNECT:
    case URING_OP_FALLOCATE: case URING_OP_READ: case URING_OP_WRITE: case URING_OP_FADVISE:
    case URING_OP_SEND: case URING_OP_RECV: case URING_OP_SHUTDOWN: case URING_OP_MSG_RING:
    case URING_OP_FSETXATTR: case URING_OP_FGETXATTR: case URING_OP_SEND_ZC:
    case URING_OP_SENDMSG_ZC:
        return true;
    default:
        return false;
    }
}

static bool is_transfer(uint8_t opcode)
{
    return opcode == URING_OP_READ || opcode == URING_OP_WRITE || opcode == URING_OP_READ_FIXED ||
           opcode == URING_OP_WRITE_FIXED;
}

static bool is_message(uint8_t opcode)
{
    return opcode == URING_OP_SEND || opcode == URING_OP_RECV || opcode == URING_OP_SEND_ZC;
}

bool uring_result_is_failure(const uring_request_t *request, int32_t result)
{
    enum { ETIME_IS_OK = 0x20 };
    const uring_sqe_t *sqe = &request->sqe;
    if ((request->cqe_flags & URING_CQE_NOTIFICATION) != 0u) {
        return false;
    }
    if (sqe->opcode == URING_OP_TIMEOUT && result == URING_ETIME) {
        return (sqe->op_flags & ETIME_IS_OK) == 0u;
    }
    if (sqe->opcode == URING_OP_LINK_TIMEOUT) {
        return request->broken != 0;
    }
    if (result < 0) {
        return true;
    }
    if (is_transfer(sqe->opcode) && (sqe->flags & URING_SQE_BUFFER_SELECT) == 0u) {
        return (uint32_t)result != sqe->len;
    }
    return is_message(sqe->opcode) && (sqe->op_flags & MESSAGE_WAITALL) != 0u &&
           (uint32_t)result < sqe->len;
}

static uint64_t area_take(uring_t *ring, uint64_t bytes)
{
    if (bytes > AREA_SLOT_BYTES) {
        return (uint64_t)(uintptr_t)process_user_reserve(bytes);
    }
    if (ring->area == 0u) {
        const uint64_t area =
            (uint64_t)(uintptr_t)process_user_reserve((uint64_t)AREA_SLOTS * AREA_SLOT_BYTES);
        const uint64_t flags = uring_enter_lock(ring);
        const bool first = ring->area == 0u;
        if (first) {
            ring->area = area;
        }
        uring_leave_lock(ring, flags);
        if (!first && area != 0u) {
            (void)process_user_munmap((void *)(uintptr_t)area,
                                      (uint64_t)AREA_SLOTS * AREA_SLOT_BYTES);
        }
    }
    uint64_t taken = 0u;
    const uint64_t flags = uring_enter_lock(ring);
    if (ring->area != 0u && ring->area_used != UINT64_MAX) {
        const uint32_t slot = (uint32_t)__builtin_ctzll(~ring->area_used);
        ring->area_used |= 1ull << slot;
        taken = ring->area + (uint64_t)slot * AREA_SLOT_BYTES;
    }
    uring_leave_lock(ring, flags);
    return taken != 0u ? taken : (uint64_t)(uintptr_t)process_user_reserve(AREA_SLOT_BYTES + 1u);
}

void uring_release_area(uring_t *ring, uring_request_t *request)
{
    const uint64_t area = request->area;
    if (area == 0u || ring->gone) {
        return;
    }
    request->area = 0u;
    const uint64_t slots = (uint64_t)AREA_SLOTS * AREA_SLOT_BYTES;
    if (ring->area != 0u && area >= ring->area && area < ring->area + slots) {
        const uint64_t flags = uring_enter_lock(ring);
        ring->area_used &= ~(1ull << ((area - ring->area) / AREA_SLOT_BYTES));
        uring_leave_lock(ring, flags);
    } else if (process_task_is_live(ring->owner)) {
        (void)process_user_munmap((void *)(uintptr_t)area, request->area_bytes);
    }
}

typedef struct {
    uint64_t area;
    uint64_t used;
    uint64_t bytes;
    int32_t error;
} packer_t;

static uint64_t pack(packer_t *packer, uint64_t from, uint64_t bytes)
{
    if (from == 0u || bytes == 0u || packer->error != 0) {
        return from;
    }
    const uint64_t to = packer->area + packer->used;
    uint8_t piece[256];
    if (packer->used + bytes > packer->bytes) {
        packer->error = URING_EINVAL;
        return from;
    }
    for (uint64_t done = 0; done < bytes; done += sizeof(piece)) {
        const uint64_t part = bytes - done < sizeof(piece) ? bytes - done : sizeof(piece);
        if (copy_from_user(piece, (const void *)(uintptr_t)(from + done), part) != 0u ||
            copy_to_user((void *)(uintptr_t)(to + done), piece, part) != 0u) {
            packer->error = URING_EFAULT;
            return from;
        }
    }
    packer->used = (packer->used + bytes + 15u) & ~15ull;
    return to;
}

static uint64_t pack_path(packer_t *packer, uint64_t from)
{
    if (from == 0u || packer->error != 0) {
        return from;
    }
    uint64_t bytes = 0u;
    char letter = 'x';
    while (letter != '\0' && bytes < PATH_BYTES) {
        if (copy_from_user(&letter, (const void *)(uintptr_t)(from + bytes), 1u) != 0u) {
            packer->error = URING_EFAULT;
            return from;
        }
        ++bytes;
    }
    return letter != '\0' ? from : pack(packer, from, bytes);
}

static bool start_area(uring_t *ring, uring_request_t *request, packer_t *packer, uint64_t bytes)
{
    memset(packer, 0, sizeof(*packer));
    packer->area = area_take(ring, bytes);
    if (packer->area == 0u) {
        return false;
    }
    packer->bytes = bytes <= AREA_SLOT_BYTES ? AREA_SLOT_BYTES : bytes;
    request->area = packer->area;
    request->area_bytes = bytes <= AREA_SLOT_BYTES ? AREA_SLOT_BYTES + 1u : bytes;
    return true;
}

static int32_t stabilize_vectors(uring_t *ring, uring_request_t *request)
{
    packer_t packer;
    if (request->sqe.len == 0u) {
        return 0;
    }
    if (request->sqe.len > IOVEC_MAX) {
        return URING_EINVAL;
    }
    if (!start_area(ring, request, &packer, (uint64_t)request->sqe.len * IOVEC_BYTES)) {
        return URING_ENOMEM;
    }
    request->sqe.addr = pack(&packer, request->sqe.addr,
                             (uint64_t)request->sqe.len * IOVEC_BYTES);
    return packer.error;
}

static int32_t stabilize_message(uring_t *ring, uring_request_t *request, bool sending)
{
    message_t message;
    if (copy_from_user(&message, (const void *)(uintptr_t)request->sqe.addr,
                       sizeof(message)) != 0u) {
        return URING_EFAULT;
    }
    if (message.vector_count > IOVEC_MAX) {
        return URING_EINVAL;
    }
    const bool copies_name = sending && message.name_bytes <= ADDRESS_BYTES;
    const bool copies_control = sending && message.control_bytes <= CONTROL_BYTES;
    uint64_t bytes = sizeof(message) + 8u + message.vector_count * IOVEC_BYTES;
    bytes += copies_name ? ADDRESS_BYTES : 0u;
    bytes += copies_control ? CONTROL_BYTES : 0u;
    packer_t packer;
    if (!start_area(ring, request, &packer, bytes)) {
        return URING_ENOMEM;
    }
    const uint64_t header = packer.area;
    packer.used = sizeof(message) + 8u;
    message.vectors = pack(&packer, message.vectors, message.vector_count * IOVEC_BYTES);
    if (copies_name) {
        message.name = pack(&packer, message.name, message.name_bytes);
    }
    if (copies_control) {
        message.control = pack(&packer, message.control, message.control_bytes);
    }
    if (packer.error == 0 &&
        copy_to_user((void *)(uintptr_t)header, &message, sizeof(message)) != 0u) {
        packer.error = URING_EFAULT;
    }
    request->origin = request->sqe.addr;
    request->sqe.addr = header;
    return packer.error;
}

static bool takes_many_messages(const uring_request_t *request)
{
    return request->sqe.opcode == URING_OP_RECVMSG &&
           (request->sqe.ioprio & SOCKET_MULTISHOT) != 0u;
}

static int32_t stabilize_many(uring_t *ring, uring_request_t *request)
{
    packer_t packer;
    if (!start_area(ring, request, &packer, SCRATCH_BYTES)) {
        return URING_ENOMEM;
    }
    request->sqe.addr = pack(&packer, request->sqe.addr, sizeof(message_t));
    return packer.error;
}

static int32_t stabilize_paths(uring_t *ring, uring_request_t *request, bool second)
{
    packer_t packer;
    if (!start_area(ring, request, &packer, 2u * PATH_BYTES + OPEN_HOW_BYTES)) {
        return URING_ENOMEM;
    }
    request->sqe.addr = pack_path(&packer, request->sqe.addr);
    if (second) {
        request->sqe.off = pack_path(&packer, request->sqe.off);
    }
    if (request->sqe.opcode == URING_OP_OPENAT2 && request->sqe.len >= OPEN_HOW_BYTES) {
        request->sqe.off = pack(&packer, request->sqe.off, OPEN_HOW_BYTES);
    }
    return packer.error;
}

int32_t uring_stabilize(uring_t *ring, uring_request_t *request)
{
    uring_sqe_t *sqe = &request->sqe;
    if (request->stable) {
        return 0;
    }
    request->stable = true;
    packer_t packer;
    switch (sqe->opcode) {
    case URING_OP_READV: case URING_OP_WRITEV:
        return stabilize_vectors(ring, request);
    case URING_OP_SENDMSG: case URING_OP_SENDMSG_ZC:
        return stabilize_message(ring, request, true);
    case URING_OP_RECVMSG:
        return takes_many_messages(request) ? stabilize_many(ring, request)
                                            : stabilize_message(ring, request, false);
    case URING_OP_SEND: case URING_OP_SEND_ZC:
        if (sqe->off == 0u) {
            return 0;
        }
        if ((sqe->file_index & 0xFFFFu) > ADDRESS_BYTES ||
            !start_area(ring, request, &packer, ADDRESS_BYTES)) {
            return (sqe->file_index & 0xFFFFu) > ADDRESS_BYTES ? URING_EINVAL : URING_ENOMEM;
        }
        sqe->off = pack(&packer, sqe->off, sqe->file_index & 0xFFFFu);
        return packer.error;
    case URING_OP_OPENAT: case URING_OP_OPENAT2: case URING_OP_STATX: case URING_OP_UNLINKAT:
    case URING_OP_MKDIRAT:
        return stabilize_paths(ring, request, false);
    case URING_OP_RENAMEAT: case URING_OP_SYMLINKAT: case URING_OP_LINKAT:
        return stabilize_paths(ring, request, true);
    case URING_OP_CONNECT:
        if (sqe->off > ADDRESS_BYTES || !start_area(ring, request, &packer, ADDRESS_BYTES)) {
            return sqe->off > ADDRESS_BYTES ? URING_EINVAL : URING_ENOMEM;
        }
        sqe->addr = pack(&packer, sqe->addr, sqe->off);
        return packer.error;
    case URING_OP_EPOLL_CTL:
        if (!start_area(ring, request, &packer, EVENT_BYTES)) {
            return URING_ENOMEM;
        }
        sqe->addr = pack(&packer, sqe->addr, sizeof(epoll_event_t));
        return packer.error;
    default:
        return 0;
    }
}

static bool is_stream(const uring_request_t *request)
{
    enum { LEVEL_SOCKET = 1, OPTION_TYPE = 3, TYPE_STREAM = 1, TYPE_PACKET = 5 };
    int32_t type = 0;
    if (unix_socket_fd_in_range(request->file)) {
        unix_socket_state_t state;
        type = unix_socket_get_state(request->file, &state) == 0 ? state.type : 0;
    } else {
        uint32_t length = sizeof(type);
        (void)syscall_socket_getsockopt(request->file, LEVEL_SOCKET, OPTION_TYPE, &type, &length);
    }
    return type == TYPE_STREAM || type == TYPE_PACKET;
}

static bool wants_whole(const uring_request_t *request)
{
    return (request->sqe.op_flags & MESSAGE_WAITALL) != 0u && is_stream(request);
}

static bool has_position(const uring_request_t *request)
{
    return request->sqe.off != CURRENT_POSITION && !syscall_file_is_pipe(request->file) &&
           !syscall_file_is_pty(request->file) &&
           call(LINUX_DIRECT_FILES, X64_lseek, file_of(request), 0u, SEEK_FROM_HERE, 0u, 0u,
                0u) >= 0;
}

typedef struct {
    bool used;
    uring_slice_t slice;
    uint64_t addr;
    uint32_t len;
} target_t;

static int32_t choose_target(uring_t *ring, uring_request_t *request, uint32_t limit,
                             target_t *target)
{
    const uring_sqe_t *sqe = &request->sqe;
    target->used = (sqe->flags & URING_SQE_BUFFER_SELECT) != 0u;
    target->addr = sqe->addr;
    target->len = sqe->len;
    if (!target->used) {
        return 0;
    }
    if (!uring_slice_pick(ring, sqe->buffer, &target->slice)) {
        return URING_ENOBUFS;
    }
    target->addr = target->slice.addr;
    target->len = limit == 0u || limit > target->slice.len ? target->slice.len : limit;
    return 0;
}

static void settle_target(uring_t *ring, uring_request_t *request, const target_t *target,
                          int32_t result)
{
    if (!target->used) {
        return;
    }
    if (result > 0) {
        request->cqe_flags |= URING_CQE_BUFFER |
                              ((uint32_t)target->slice.id << URING_CQE_BUFFER_SHIFT);
    } else {
        uring_slice_return(ring, request->sqe.buffer, &target->slice);
    }
}

static int32_t transfer(uring_t *ring, uring_request_t *request, bool writing)
{
    const uring_sqe_t *sqe = &request->sqe;
    const uint32_t events = writing ? URING_EVENT_OUT : URING_EVENT_IN;
    if ((sqe->op_flags & ~RWF_KNOWN) != 0u) {
        return URING_ENOTSUP;
    }
    const bool fixed = sqe->opcode == URING_OP_READ_FIXED || sqe->opcode == URING_OP_WRITE_FIXED;
    if (fixed && !uring_buffer_covers(ring, sqe->buffer, sqe->addr, sqe->len)) {
        return URING_EFAULT;
    }
    if ((ring->flags & URING_SETUP_IOPOLL) != 0u) {
        return URING_ENOTSUP;
    }
    target_t target;
    int32_t result = choose_target(ring, request, sqe->len, &target);
    if (result != 0) {
        return result;
    }
    result = NOT_SEEKABLE;
    if (has_position(request)) {
        result = call(LINUX_DIRECT_FILES, writing ? X64_pwrite64 : X64_pread64, file_of(request),
                      target.addr, target.len, sqe->off, 0u, 0u);
    }
    if (result == NOT_SEEKABLE) {
        result = call(LINUX_DIRECT_FILES, writing ? X64_write : X64_read, file_of(request),
                      target.addr, target.len, 0u, 0u, 0u);
    }
    settle_target(ring, request, &target, result);
    if (result == URING_EAGAIN && (sqe->op_flags & RWF_NOWAIT) == 0u) {
        return wait_for(request, events);
    }
    return result;
}

static int32_t transfer_vectors(uring_t *ring, uring_request_t *request, bool writing)
{
    const uring_sqe_t *sqe = &request->sqe;
    if ((sqe->op_flags & ~RWF_KNOWN) != 0u) {
        return URING_ENOTSUP;
    }
    if ((sqe->flags & URING_SQE_BUFFER_SELECT) != 0u) {
        vector_t vector;
        if (sqe->len != 1u) {
            return URING_EINVAL;
        }
        if (copy_from_user(&vector, (const void *)(uintptr_t)sqe->addr, sizeof(vector)) != 0u) {
            return URING_EFAULT;
        }
        request->sqe.opcode = URING_OP_READ;
        request->sqe.addr = 0u;
        request->sqe.len = vector.length < UINT32_MAX ? (uint32_t)vector.length : UINT32_MAX;
        return transfer(ring, request, false);
    }
    if ((ring->flags & URING_SETUP_IOPOLL) != 0u) {
        return URING_ENOTSUP;
    }
    int32_t result = NOT_SEEKABLE;
    if (has_position(request)) {
        result = call(LINUX_DIRECT_FILES, writing ? X64_pwritev : X64_preadv, file_of(request),
                      sqe->addr, sqe->len, sqe->off, 0u, 0u);
    }
    if (result == NOT_SEEKABLE) {
        result = call(LINUX_DIRECT_FILES, writing ? X64_writev : X64_readv, file_of(request),
                      sqe->addr, sqe->len, 0u, 0u, 0u);
    }
    if (result == URING_EAGAIN && (sqe->op_flags & RWF_NOWAIT) == 0u) {
        return wait_for(request, writing ? URING_EVENT_OUT : URING_EVENT_IN);
    }
    return result;
}

static bool post_more(uring_t *ring, const uring_request_t *request, int32_t result)
{
    return uring_post(ring, request->sqe.user_data, result, request->cqe_flags | URING_CQE_MORE,
                      false);
}

static int32_t receive_once(uring_t *ring, uring_request_t *request)
{
    const uring_sqe_t *sqe = &request->sqe;
    const uint32_t flags = sqe->op_flags;
    target_t target;
    int32_t result = choose_target(ring, request, sqe->len, &target);
    if (result != 0) {
        return result;
    }
    const uint64_t done = target.used ? 0u : request->done;
    result = call(LINUX_DIRECT_FILES, X64_recvfrom, file_of(request), target.addr + done,
                  target.len - done, flags & ~MESSAGE_WAITALL, 0u, 0u);
    settle_target(ring, request, &target, result);
    if (result == URING_EAGAIN && (flags & MESSAGE_DONTWAIT) == 0u) {
        return wait_for(request, URING_EVENT_IN);
    }
    if (!target.used && result > 0 && wants_whole(request)) {
        request->done += (uint32_t)result;
        return request->done < sqe->len ? wait_for(request, URING_EVENT_IN)
                                        : (int32_t)request->done;
    }
    return result <= 0 && request->done != 0u ? (int32_t)request->done : result;
}

static int32_t receive(uring_t *ring, uring_request_t *request)
{
    const uring_sqe_t *sqe = &request->sqe;
    const bool many = (sqe->ioprio & SOCKET_MULTISHOT) != 0u;
    if ((sqe->ioprio & ~(SOCKET_POLL_FIRST | SOCKET_MULTISHOT)) != 0u ||
        (many && ((sqe->flags & URING_SQE_BUFFER_SELECT) == 0u ||
                  (sqe->op_flags & MESSAGE_WAITALL) != 0u || sqe->len != 0u))) {
        return URING_EINVAL;
    }
    for (uint32_t turn = 0;; ++turn) {
        request->cqe_flags = 0u;
        const int32_t result = receive_once(ring, request);
        if (!many || result <= 0 || !post_more(ring, request, result)) {
            return result;
        }
        if (turn >= MULTISHOT_TURN) {
            return wait_for(request, URING_EVENT_IN);
        }
    }
}

static int32_t zero_copy_result(uring_t *ring, uring_request_t *request, int32_t result)
{
    const uint8_t opcode = request->sqe.opcode;
    if (result < 0 || (opcode != URING_OP_SEND_ZC && opcode != URING_OP_SENDMSG_ZC)) {
        return result;
    }
    if (!uring_post(ring, request->sqe.user_data, result, URING_CQE_MORE, true)) {
        return result;
    }
    request->cqe_flags = URING_CQE_NOTIFICATION;
    request->sqe.flags &= (uint8_t)~URING_SQE_SKIP_SUCCESS;
    request->failed = uring_result_is_failure(request, result);
    request->sqe.op_flags = 0u;
    return (request->sqe.ioprio & SOCKET_REPORTS) != 0u ? REPORT_COPIED : 0;
}

static int32_t send(uring_t *ring, uring_request_t *request)
{
    const uring_sqe_t *sqe = &request->sqe;
    const uint32_t flags = sqe->op_flags;
    const bool fixed = (sqe->ioprio & SOCKET_FIXED) != 0u;
    if ((sqe->ioprio & ~(SOCKET_POLL_FIRST | SOCKET_FIXED | SOCKET_REPORTS)) != 0u ||
        ((sqe->ioprio & (SOCKET_FIXED | SOCKET_REPORTS)) != 0u &&
         sqe->opcode != URING_OP_SEND_ZC)) {
        return URING_EINVAL;
    }
    if (fixed && !uring_buffer_covers(ring, sqe->buffer, sqe->addr, sqe->len)) {
        return URING_EFAULT;
    }
    const uint64_t address = sqe->off;
    const uint64_t address_bytes = address != 0u ? sqe->file_index & 0xFFFFu : 0u;
    const int32_t result = call(LINUX_DIRECT_FILES, X64_sendto, file_of(request),
                                sqe->addr + request->done, sqe->len - request->done,
                                (flags & ~MESSAGE_WAITALL) | MESSAGE_NOSIGNAL, address,
                                address_bytes);
    if (result == URING_EAGAIN && (flags & MESSAGE_DONTWAIT) == 0u) {
        return wait_for(request, URING_EVENT_OUT);
    }
    if (result > 0 && wants_whole(request)) {
        request->done += (uint32_t)result;
        if (request->done < sqe->len) {
            return wait_for(request, URING_EVENT_OUT);
        }
    }
    const int32_t whole = request->done != 0u ? (int32_t)request->done : result;
    return zero_copy_result(ring, request, whole);
}

static int32_t advance_vectors(uring_request_t *request, uint32_t moved, bool *left)
{
    message_t message;
    if (copy_from_user(&message, (const void *)(uintptr_t)request->sqe.addr,
                       sizeof(message)) != 0u) {
        return URING_EFAULT;
    }
    *left = false;
    for (uint64_t i = 0; i < message.vector_count && i < IOVEC_MAX; ++i) {
        vector_t vector;
        void *const slot = (void *)(uintptr_t)(message.vectors + i * IOVEC_BYTES);
        if (copy_from_user(&vector, slot, sizeof(vector)) != 0u) {
            return URING_EFAULT;
        }
        const uint64_t part = vector.length < moved ? vector.length : moved;
        moved -= (uint32_t)part;
        vector.base += part;
        vector.length -= part;
        *left = *left || vector.length != 0u;
        if (part != 0u && copy_to_user(slot, &vector, sizeof(vector)) != 0u) {
            return URING_EFAULT;
        }
    }
    return 0;
}

static int32_t return_message(const uring_request_t *request)
{
    message_t mine;
    message_t *const theirs = (message_t *)(uintptr_t)request->origin;
    if (request->origin == 0u) {
        return 0;
    }
    if (copy_from_user(&mine, (const void *)(uintptr_t)request->sqe.addr, sizeof(mine)) != 0u ||
        copy_to_user(&theirs->name_bytes, &mine.name_bytes, sizeof(mine.name_bytes)) != 0u ||
        copy_to_user(&theirs->control_bytes, &mine.control_bytes,
                     sizeof(mine.control_bytes)) != 0u ||
        copy_to_user(&theirs->flags, &mine.flags, sizeof(mine.flags)) != 0u) {
        return URING_EFAULT;
    }
    return 0;
}

static int32_t select_message_buffer(uring_t *ring, uring_request_t *request, target_t *target)
{
    message_t message;
    vector_t vector;
    memset(target, 0, sizeof(*target));
    if ((request->sqe.flags & URING_SQE_BUFFER_SELECT) == 0u) {
        return 0;
    }
    int32_t error = uring_stabilize(ring, request);
    if (error != 0) {
        return error;
    }
    if (copy_from_user(&message, (const void *)(uintptr_t)request->sqe.addr,
                       sizeof(message)) != 0u || message.vector_count != 1u ||
        copy_from_user(&vector, (const void *)(uintptr_t)message.vectors, sizeof(vector)) != 0u) {
        return URING_EINVAL;
    }
    const uint32_t limit = vector.length < UINT32_MAX ? (uint32_t)vector.length : UINT32_MAX;
    error = choose_target(ring, request, limit, target);
    if (error != 0) {
        return error;
    }
    vector.base = target->addr;
    vector.length = target->len;
    return copy_to_user((void *)(uintptr_t)message.vectors, &vector, sizeof(vector)) == 0u
               ? 0 : URING_EFAULT;
}

static int32_t receive_into_buffer(uring_t *ring, uring_request_t *request, bool *last)
{
    message_t wanted;
    message_t mine;
    vector_t limit = { 0u, 0u };
    target_t target;
    *last = true;
    const uint64_t header = request->sqe.addr;
    if (copy_from_user(&wanted, (const void *)(uintptr_t)header, sizeof(wanted)) != 0u) {
        return URING_EFAULT;
    }
    if (wanted.name_bytes > MESSAGE_PARTS_MAX || wanted.control_bytes > MESSAGE_PARTS_MAX) {
        return URING_EOVERFLOW;
    }
    if (wanted.vector_count > 1u ||
        (wanted.vector_count == 1u &&
         copy_from_user(&limit, (const void *)(uintptr_t)wanted.vectors, sizeof(limit)) != 0u)) {
        return wanted.vector_count > 1u ? URING_EINVAL : URING_EFAULT;
    }
    int32_t result = choose_target(ring, request, limit.length < UINT32_MAX
                                                      ? (uint32_t)limit.length : UINT32_MAX,
                                   &target);
    if (result != 0) {
        return result;
    }
    const uint32_t control_bytes = (uint32_t)wanted.control_bytes;
    const uint32_t before = (uint32_t)sizeof(message_out_t) + wanted.name_bytes + control_bytes;
    if (target.len < before) {
        settle_target(ring, request, &target, 0);
        return URING_EFAULT;
    }
    const uint32_t room = target.len - before;
    const uint64_t name = target.addr + sizeof(message_out_t);
    const vector_t vector = { .base = target.addr + before, .length = room };
    mine = (message_t){
        .name = wanted.name_bytes != 0u ? name : 0u, .name_bytes = wanted.name_bytes,
        .vectors = header + AT_SCRATCH_VECTOR, .vector_count = 1u,
        .control = control_bytes != 0u ? name + wanted.name_bytes : 0u,
        .control_bytes = control_bytes,
    };
    void *const scratch = (void *)(uintptr_t)(header + AT_SCRATCH_MESSAGE);
    result = URING_EFAULT;
    if (copy_to_user(scratch, &mine, sizeof(mine)) == 0u &&
        copy_to_user((void *)(uintptr_t)mine.vectors, &vector, sizeof(vector)) == 0u) {
        result = call(LINUX_DIRECT_FILES, X64_recvmsg, file_of(request),
                      header + AT_SCRATCH_MESSAGE, request->sqe.op_flags, 0u, 0u, 0u);
    }
    if (result >= 0 && copy_from_user(&mine, scratch, sizeof(mine)) != 0u) {
        result = URING_EFAULT;
    }
    const message_out_t out = {
        .name_bytes = mine.name_bytes, .control_bytes = (uint32_t)mine.control_bytes,
        .payload_bytes = result > 0 ? (uint32_t)result : 0u, .flags = mine.flags,
    };
    if (result >= 0 && copy_to_user((void *)(uintptr_t)target.addr, &out, sizeof(out)) != 0u) {
        result = URING_EFAULT;
    }
    if (result < 0) {
        settle_target(ring, request, &target, result);
        return result == URING_EAGAIN ? wait_for(request, URING_EVENT_IN) : result;
    }
    *last = result == 0;
    const uint32_t moved = (uint32_t)result < room ? (uint32_t)result : room;
    settle_target(ring, request, &target, (int32_t)(before + moved));
    return (int32_t)(before + moved);
}

static int32_t receive_messages(uring_t *ring, uring_request_t *request)
{
    if ((request->sqe.flags & URING_SQE_BUFFER_SELECT) == 0u ||
        (request->sqe.op_flags & MESSAGE_WAITALL) != 0u) {
        return URING_EINVAL;
    }
    const int32_t error = uring_stabilize(ring, request);
    if (error != 0) {
        return error;
    }
    for (uint32_t turn = 0;; ++turn) {
        bool last;
        request->cqe_flags = 0u;
        const int32_t result = receive_into_buffer(ring, request, &last);
        if (last || !post_more(ring, request, result)) {
            return result;
        }
        if (turn >= MULTISHOT_TURN) {
            return wait_for(request, URING_EVENT_IN);
        }
    }
}

static int32_t message(uring_t *ring, uring_request_t *request, bool sending)
{
    if (!sending && takes_many_messages(request)) {
        return receive_messages(ring, request);
    }
    uring_sqe_t *sqe = &request->sqe;
    const uint32_t flags = sqe->op_flags;
    const uint32_t events = sending ? URING_EVENT_OUT : URING_EVENT_IN;
    if ((sqe->ioprio & ~SOCKET_POLL_FIRST) != 0u) {
        return URING_EINVAL;
    }
    const bool whole = wants_whole(request);
    if (whole) {
        const int32_t error = uring_stabilize(ring, request);
        if (error != 0) {
            return error;
        }
    }
    target_t target;
    int32_t result = select_message_buffer(ring, request, &target);
    if (result != 0) {
        return result;
    }
    result = call(LINUX_DIRECT_FILES, sending ? X64_sendmsg : X64_recvmsg, file_of(request),
                  sqe->addr, (flags & ~MESSAGE_WAITALL) | (sending ? MESSAGE_NOSIGNAL : 0u), 0u, 0u,
                  0u);
    settle_target(ring, request, &target, result);
    if (result == URING_EAGAIN && (flags & MESSAGE_DONTWAIT) == 0u) {
        return wait_for(request, events);
    }
    if (whole && !target.used && result > 0) {
        bool left = false;
        const int32_t error = advance_vectors(request, (uint32_t)result, &left);
        request->done += (uint32_t)result;
        if (error == 0 && left) {
            return wait_for(request, events);
        }
    }
    if (!sending && result >= 0 && return_message(request) != 0) {
        return URING_EFAULT;
    }
    return zero_copy_result(ring, request,
                            request->done != 0u ? (int32_t)request->done : result);
}

static int32_t place_file(uring_t *ring, const uring_request_t *request, int32_t number)
{
    if (number < 0 || request->sqe.file_index == 0u) {
        return number;
    }
    return uring_file_install(ring, request->sqe.file_index, number);
}

static uint32_t result_kind(const uring_request_t *request)
{
    return request->sqe.file_index != 0u ? LINUX_DIRECT_RESULT : 0u;
}

static int32_t accept_connections(uring_t *ring, uring_request_t *request)
{
    const uring_sqe_t *sqe = &request->sqe;
    const bool many = (sqe->ioprio & ACCEPT_MULTISHOT) != 0u;
    if ((sqe->ioprio & ~ACCEPT_MULTISHOT) != 0u || sqe->len != 0u ||
        (sqe->file_index != 0u && (sqe->op_flags & OPEN_CLOEXEC) != 0u) ||
        (many && sqe->file_index != 0u && sqe->file_index != URING_INDEX_ALLOCATE)) {
        return URING_EINVAL;
    }
    for (uint32_t turn = 0;; ++turn) {
        int32_t result = call(LINUX_DIRECT_FILES | result_kind(request), X64_accept4,
                              file_of(request), sqe->addr, sqe->off, sqe->op_flags, 0u, 0u);
        if (result == URING_EAGAIN) {
            return wait_for(request, URING_EVENT_IN);
        }
        result = place_file(ring, request, result);
        if (!many || result < 0 || !post_more(ring, request, result)) {
            return result;
        }
        if (turn >= MULTISHOT_TURN) {
            return wait_for(request, URING_EVENT_IN);
        }
    }
}

static int32_t connect_socket(uring_request_t *request)
{
    enum { IS_CONNECTED = -106 };
    const uring_sqe_t *sqe = &request->sqe;
    const int32_t result = call(LINUX_DIRECT_FILES, X64_connect, file_of(request), sqe->addr,
                                sqe->off, 0u, 0u, 0u);
    if (result == URING_EINPROGRESS || result == URING_EALREADY || result == URING_EAGAIN) {
        request->started = true;
        return wait_for(request, URING_EVENT_OUT);
    }
    return result == IS_CONNECTED && request->started ? 0 : result;
}

static int32_t open_file(uring_t *ring, const uring_request_t *request)
{
    const uring_sqe_t *sqe = &request->sqe;
    uint64_t how[3] = { sqe->op_flags, sqe->len, 0u };
    if (sqe->opcode == URING_OP_OPENAT2) {
        if (sqe->len < sizeof(how)) {
            return URING_EINVAL;
        }
        if (copy_from_user(how, (const void *)(uintptr_t)sqe->off, sizeof(how)) != 0u) {
            return URING_EFAULT;
        }
    }
    if (sqe->file_index != 0u && (how[0] & OPEN_CLOEXEC) != 0u) {
        return URING_EINVAL;
    }
    const int32_t number = call(result_kind(request), X64_openat, (uint64_t)(int64_t)sqe->fd,
                                sqe->addr, linux_open_flags_in(how[0]), how[1], 0u, 0u);
    return place_file(ring, request, number);
}

static int32_t close_file(uring_t *ring, const uring_request_t *request)
{
    const uring_sqe_t *sqe = &request->sqe;
    if (sqe->file_index != 0u) {
        return sqe->fd != 0 ? URING_EINVAL : uring_file_remove(ring, sqe->file_index - 1u);
    }
    const int32_t number = lxfd_get(sqe->fd);
    if (number < 0 || uring_is_ring(number)) {
        return URING_EBADF;
    }
    return call(0u, X64_close, (uint64_t)(uint32_t)sqe->fd, 0u, 0u, 0u, 0u, 0u);
}

static uint32_t poll_events(uint32_t events)
{
    enum { READ_NORMAL = 0x40, WRITE_NORMAL = 0x100 };
    uint32_t want = events & POLL_KNOWN_EVENTS;
    want |= (events & READ_NORMAL) != 0u ? URING_EVENT_IN : 0u;
    want |= (events & WRITE_NORMAL) != 0u ? URING_EVENT_OUT : 0u;
    return want;
}

static int32_t poll_file(uring_t *ring, uring_request_t *request)
{
    const uring_sqe_t *sqe = &request->sqe;
    if ((sqe->len & ~POLL_MULTI) != 0u || sqe->off != 0u || sqe->addr != 0u) {
        return URING_EINVAL;
    }
    if (!request->started) {
        request->want = poll_events(sqe->op_flags);
        request->started = true;
    }
    const uint32_t mask = request->want | URING_EVENT_ERR | URING_EVENT_HUP;
    const uint32_t sequence = syscall_fd_ready_seq(request->file);
    const uint32_t ready = syscall_poll_one_fd(request->file, mask) & mask;
    if ((sqe->len & POLL_MULTI) == 0u) {
        return ready != 0u ? (int32_t)ready : URING_WAITS;
    }
    const uint32_t fresh = sequence != request->seen_sequence ? ready : ready & ~request->seen;
    request->seen = ready;
    request->seen_sequence = sequence;
    const bool tells_itself = request->file == __atomic_load_n(&ring->eventfd, __ATOMIC_ACQUIRE);
    if (fresh != 0u && (tells_itself || !post_more(ring, request, (int32_t)ready))) {
        return (int32_t)ready;
    }
    return URING_WAITS;
}

static int32_t poll_remove(uring_t *ring, const uring_request_t *request)
{
    const uring_sqe_t *sqe = &request->sqe;
    if ((sqe->len & ~(POLL_UPDATE_MASK | POLL_MULTI)) != 0u) {
        return URING_EINVAL;
    }
    if ((sqe->len & POLL_UPDATE_MASK) != 0u) {
        return uring_poll_update(ring, sqe, poll_events(sqe->op_flags));
    }
    return uring_cancel(ring, request, sqe->addr, URING_NO_FILE, 0u, URING_OP_POLL_ADD);
}

static int32_t timeout_remove(uring_t *ring, const uring_request_t *request)
{
    const uring_sqe_t *sqe = &request->sqe;
    const uint32_t updates = TIMEOUT_UPDATE | TIMEOUT_LINK_UPDATE;
    if ((sqe->op_flags & ~(updates | TIMEOUT_CLOCKS)) != 0u || sqe->len != 0u) {
        return URING_EINVAL;
    }
    if ((sqe->op_flags & updates) == 0u) {
        return uring_cancel(ring, request, sqe->addr, URING_NO_FILE, 0u, URING_OP_TIMEOUT);
    }
    uint64_t deadline;
    const int32_t error = uring_read_deadline(sqe->off, sqe->op_flags & TIMEOUT_CLOCKS, &deadline);
    return error != 0 ? error
                      : uring_timer_update(ring, sqe->addr, deadline,
                                           (sqe->op_flags & TIMEOUT_LINK_UPDATE) != 0u);
}

static int32_t cancel_requests(uring_t *ring, const uring_request_t *request)
{
    const uring_sqe_t *sqe = &request->sqe;
    if ((sqe->op_flags & ~URING_CANCEL_KNOWN) != 0u || sqe->off != 0u || sqe->len != 0u) {
        return URING_EINVAL;
    }
    int32_t number = URING_NO_FILE;
    if ((sqe->op_flags & URING_CANCEL_FD) != 0u) {
        uring_sqe_t wanted = *sqe;
        bool holds = false;
        if ((sqe->op_flags & URING_CANCEL_FD_FIXED) != 0u) {
            wanted.flags |= URING_SQE_FIXED_FILE;
        }
        number = uring_file_get(ring, &wanted, &holds);
        if (number < 0) {
            return number;
        }
        if (holds) {
            uring_release_file(ring, number);
        }
    }
    return uring_cancel(ring, request, sqe->addr, number, sqe->op_flags, -1);
}

static int32_t pass_file(uring_t *ring, uring_t *target, const uring_sqe_t *sqe)
{
    const uring_sqe_t place = { .fd = (int32_t)sqe->addr3, .flags = URING_SQE_FIXED_FILE };
    if (sqe->len != 0u || target == ring || sqe->file_index == 0u) {
        return URING_EINVAL;
    }
    if (target->owner != ring->owner) {
        return URING_EPERM;
    }
    bool holds = false;
    const int32_t number = uring_file_get(ring, &place, &holds);
    if (number < 0) {
        return number;
    }
    const int32_t result = uring_file_install(target, sqe->file_index, number);
    if (holds) {
        uring_release_file(ring, number);
    }
    if (result < 0 || (sqe->op_flags & MESSAGE_RING_QUIET) != 0u) {
        return result;
    }
    return uring_post(target, sqe->off, result, 0u, true) ? result : URING_EOVERFLOW;
}

static int32_t message_ring(uring_t *ring, const uring_request_t *request)
{
    enum { SEND_DATA = 0, SEND_FILE = 1 };
    const uring_sqe_t *sqe = &request->sqe;
    const bool file = sqe->addr == SEND_FILE;
    if (sqe->addr > SEND_FILE || (sqe->op_flags & ~MESSAGE_RING_QUIET) != 0u ||
        (sqe->addr == SEND_DATA &&
         (sqe->op_flags != 0u || sqe->addr3 != 0u || sqe->file_index != 0u))) {
        return URING_EINVAL;
    }
    uring_t *target = uring_find(request->file);
    if (target == NULL) {
        return URING_EBADFD;
    }
    int32_t result = URING_EBADFD;
    if (!target->disabled && file) {
        result = pass_file(ring, target, sqe);
    } else if (!target->disabled) {
        result = uring_post(target, sqe->off, (int32_t)sqe->len, 0u, true) ? 0 : URING_EOVERFLOW;
    }
    uring_drop(target);
    return result;
}

static int32_t file_operation(const uring_request_t *request)
{
    const uring_sqe_t *sqe = &request->sqe;
    const uint64_t file = file_of(request);
    const uint64_t directory = (uint64_t)(int64_t)sqe->fd;
    const uint64_t other = (uint64_t)(int64_t)(int32_t)sqe->len;
    switch (sqe->opcode) {
    case URING_OP_FSYNC:
        return call(LINUX_DIRECT_FILES, (sqe->op_flags & 1u) != 0u ? X64_fdatasync : X64_fsync,
                    file, 0u, 0u, 0u, 0u, 0u);
    case URING_OP_SYNC_FILE_RANGE:
        return call(LINUX_DIRECT_FILES, X64_fdatasync, file, 0u, 0u, 0u, 0u, 0u);
    case URING_OP_FALLOCATE:
        return call(LINUX_DIRECT_FILES, X64_fallocate, file, sqe->len, sqe->off, sqe->addr, 0u, 0u);
    case URING_OP_FADVISE:
        return call(LINUX_DIRECT_FILES, X64_fadvise64, file, sqe->off, sqe->len, sqe->op_flags, 0u,
                    0u);
    case URING_OP_MADVISE:
        return call(0u, X64_MADVISE, sqe->addr, sqe->len, sqe->op_flags, 0u, 0u, 0u);
    case URING_OP_STATX:
        return call(0u, X64_statx, directory, sqe->addr, sqe->op_flags, sqe->len, sqe->off, 0u);
    case URING_OP_RENAMEAT:
        return call(0u, X64_renameat2, directory, sqe->addr, other, sqe->off, sqe->op_flags, 0u);
    case URING_OP_UNLINKAT:
        return call(0u, X64_unlinkat, directory, sqe->addr, sqe->op_flags, 0u, 0u, 0u);
    case URING_OP_MKDIRAT:
        return call(0u, X64_mkdirat, directory, sqe->addr, sqe->len, 0u, 0u, 0u);
    case URING_OP_SYMLINKAT:
        return call(0u, X64_symlinkat, sqe->addr, directory, sqe->off, 0u, 0u, 0u);
    case URING_OP_LINKAT:
        return call(0u, X64_linkat, directory, sqe->addr, other, sqe->off, sqe->op_flags, 0u);
    case URING_OP_SHUTDOWN:
        return call(LINUX_DIRECT_FILES, X64_shutdown, file, sqe->len, 0u, 0u, 0u, 0u);
    case URING_OP_EPOLL_CTL:
        return call(0u, X64_epoll_ctl, directory, sqe->len, sqe->off, sqe->addr, 0u, 0u);
    case URING_OP_FSETXATTR:
        return call(0u, X64_FSETXATTR, directory, sqe->addr, sqe->off, sqe->len, sqe->op_flags, 0u);
    case URING_OP_SETXATTR:
        return call(0u, X64_setxattr, sqe->addr3, sqe->addr, sqe->off, sqe->len, sqe->op_flags, 0u);
    case URING_OP_FGETXATTR:
        return call(0u, X64_FGETXATTR, directory, sqe->addr, sqe->off, sqe->len, 0u, 0u);
    case URING_OP_GETXATTR:
        return call(0u, X64_GETXATTR, sqe->addr3, sqe->addr, sqe->off, sqe->len, 0u, 0u);
    default:
        return URING_EINVAL;
    }
}

int32_t uring_issue(uring_t *ring, uring_request_t *request)
{
    const uring_sqe_t *sqe = &request->sqe;
    switch (sqe->opcode) {
    case URING_OP_NOP:
        return 0;
    case URING_OP_READ: case URING_OP_READ_FIXED:
        return transfer(ring, request, false);
    case URING_OP_WRITE: case URING_OP_WRITE_FIXED:
        return transfer(ring, request, true);
    case URING_OP_READV:
        return transfer_vectors(ring, request, false);
    case URING_OP_WRITEV:
        return transfer_vectors(ring, request, true);
    case URING_OP_RECV:
        return receive(ring, request);
    case URING_OP_SEND: case URING_OP_SEND_ZC:
        return send(ring, request);
    case URING_OP_SENDMSG: case URING_OP_SENDMSG_ZC:
        return message(ring, request, true);
    case URING_OP_RECVMSG:
        return message(ring, request, false);
    case URING_OP_POLL_ADD:
        return poll_file(ring, request);
    case URING_OP_POLL_REMOVE:
        return poll_remove(ring, request);
    case URING_OP_TIMEOUT_REMOVE:
        return timeout_remove(ring, request);
    case URING_OP_ASYNC_CANCEL:
        return cancel_requests(ring, request);
    case URING_OP_ACCEPT:
        return accept_connections(ring, request);
    case URING_OP_CONNECT:
        return connect_socket(request);
    case URING_OP_OPENAT: case URING_OP_OPENAT2:
        return open_file(ring, request);
    case URING_OP_CLOSE:
        return close_file(ring, request);
    case URING_OP_SOCKET:
        return place_file(ring, request,
                          call(result_kind(request), X64_socket, (uint64_t)(uint32_t)sqe->fd,
                               sqe->off, sqe->len, 0u, 0u, 0u));
    case URING_OP_FILES_UPDATE:
        return (int32_t)uring_files_update(ring, sqe->off, sqe->addr, sqe->len,
                                           (uint32_t)sqe->off == URING_INDEX_ALLOCATE);
    case URING_OP_PROVIDE_BUFFERS:
        return uring_slices_provide(ring, sqe);
    case URING_OP_REMOVE_BUFFERS:
        return uring_slices_remove(ring, sqe);
    case URING_OP_MSG_RING:
        return message_ring(ring, request);
    default:
        return file_operation(request);
    }
}
