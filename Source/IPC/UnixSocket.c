#include "UnixSocket.h"
#include "Core/sync/Spinlock.h"
#include "Core/process/ProcessManager.h"
#include "Core/memory/SharedMemory.h"
#include "Core/syscall/Syscall_File.h"
#include "Core/syscall/Syscall_Socket.h"
#include "Core/timer/Timer.h"
#include "Core/syscall/Poll_Wait.h"
#include "kernel/config.h"
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Descriptors in flight per endpoint. Mojo attaches several per message and
 * a burst of messages can be queued before the reader runs. */
#define UNIX_SOCK_FD_MAX 64
/* Message records per endpoint for the boundary-preserving types. */
#define UNIX_SOCK_MSG_MAX 128
/* How much of a caller's control buffer is looked at. A larger buffer is
 * not an error: Linux accepts any msg_controllen on recvmsg() and fills
 * only what it has, and a sendmsg() buffer is read up to its cmsgs' own
 * lengths. Firefox's fork server receives with a 32 KiB one (MiniTransceiver
 * passes kMaxDataSize where it means kMaxNumFds); refusing that dropped every
 * descriptor of the fork request and the server crashed on "File handle not
 * found in message!". 4 KiB holds far more descriptors than UNIX_SOCK_FD_MAX. */
#define UNIX_CMSG_MAX_BYTES 4096u
#define UNIX_IOV_MAX 16u
#define FILE_O_RDWR_FLAG 0x0002u
#define SCM_CREDENTIALS 2
/* struct cmsghdr is 16 bytes on x86-64 and cmsg data is 8-byte aligned. */
#define UNIX_CMSG_ALIGN(n) (((n) + 7u) & ~7u)

struct _kernel_cmsghdr {
    uint32_t cmsg_len;
    uint32_t __pad1;
    int32_t cmsg_level;
    int32_t cmsg_type;
};

/* How many descriptors each process holds on this endpoint.
 *
 * A single owner_pid was wrong the moment anything forked. On Linux a
 * socketpair half handed to a child survives the parent's close(), because
 * each process has its own descriptor table and the endpoint dies with the
 * last reference. Here there is one global table, so the parent's close()
 * destroyed the endpoint outright and the child was left holding a socket
 * whose peer had vanished -- which is how Crashpad's client got EPIPE from
 * the very first sendmsg() to the handler it had just spawned, and reported
 * "Check failed: client.StartHandler(...)".
 *
 * A count rather than a bit, because one process can hold the same endpoint
 * under two descriptor numbers: dup2() of a socket onto a low fd (see the
 * alias table below) is a second reference, and closing either one must
 * leave the other working. */

/* One descriptor in flight over SCM_RIGHTS.
 *   SHM  -- a memfd's shared-memory object; `h` is its handle and the queue
 *           holds one reference to it.
 *   UNIX -- another AF_UNIX endpoint; `h` is its slot, kept alive by that
 *           endpoint's `inflight` count.
 *   FILE -- an entry of the file table (file, pipe, memfd not yet backed by
 *           shared memory); `h` is its global number, already granted to the
 *           processes that can receive it.
 *   INET -- an AF_INET socket; `h` is its global number, kept alive by the
 *           socket's in-flight count (syscall_socket_pass_capture()). Wine
 *           depends on it: wineserver creates every Windows socket and hands
 *           the program its descriptor this way. */
enum { USOCK_PASS_SHM = 1, USOCK_PASS_UNIX = 2, USOCK_PASS_FILE = 3,
       USOCK_PASS_INET = 4 };
struct usock_passed {
    uint8_t kind;
    int32_t h;
    /* SHM: the sender's descriptor status flags. Access mode travels with
     * the descriptor on Linux, and Chromium checks it: a read-only region
     * that arrives O_RDWR fails PlatformSharedMemoryRegion::Take() (the
     * pseudonymization salt, first thing every child process maps). */
    uint32_t status_flags;
    /* SHM: the memfd's F_ADD_SEALS mask. On Linux seals belong to the inode
     * and so arrive with the descriptor; the receiver here gets a fresh memfd
     * object around the same shared memory, which has to be given them.
     * Firefox refuses to map a region whose memfd is not F_SEAL_SHRINK'd
     * ("Shared memory PlatformHandle is not safe to map") -- every content
     * process died on its first shared-memory handle without this. */
    uint32_t seals;
    /* Stream sockets: the byte position (unix_sock_t.in_pos at the time of
     * the send) the descriptor was sent with. See usock_dequeue(). */
    uint32_t at;
};

typedef struct {
    uint8_t used;
    uint8_t listening;
    uint8_t connected;
    /* O_NONBLOCK, as set by fcntl(F_SETFL) or SOCK_NONBLOCK. Default 0, i.e.
     * blocking -- the caller of a blocking recv() must be made to wait rather
     * than handed EAGAIN, which is not a value a blocking recv may return. */
    uint8_t nonblock;
    /* SO_PASSCRED: recvmsg() on this endpoint attaches an SCM_CREDENTIALS
     * control message naming who sent the bytes. Crashpad's client and
     * handler talk over a socketpair with this set on both ends and treat a
     * message that arrives without credentials as a protocol violation
     * ("missing credentials"), so it is not decoration. */
    uint8_t passcred;
    /* Who last put bytes or descriptors into this endpoint's queues, which is
     * what SCM_CREDENTIALS reports. A stream carries no message boundaries
     * here, so the credentials are the last sender's rather than each byte's
     * -- the senders on a socketpair do not change identity mid-connection. */
    int32_t last_sender_pid;
    /* The process that created the endpoint. Kept for tracing and for
     * SO_PEERCRED -- who may use and close it is `refs`. */
    int32_t owner_pid;
    uint8_t refs[OS_CONFIG_PROCESS_MAX_COUNT];
    /* This endpoint queued inside a message on another socket (SCM_RIGHTS)
     * and not yet received. Keeps it alive after the sender closes its own
     * descriptor, which Mojo does as soon as sendmsg() returns. */
    uint16_t inflight;
    /* SOCK_SEQPACKET / SOCK_DGRAM: each send is one message, each receive
     * returns at most one, and descriptors travel with the message they were
     * sent with. Chromium's zygote protocol is SOCK_SEQPACKET and parses one
     * request per read; a byte stream would hand it two glued together. */
    uint8_t seqpacket;
    /* usock_destroy() has started: its queues are drained and nothing may be
     * queued on it any more (a descriptor sent now would never be released). */
    uint8_t dying;
    /* An AF_NETLINK socket (unix_socket_create_netlink): a datagram endpoint
     * connected to itself. What is sent on it is a request for the kernel,
     * handed to g_netlink_handler, which queues the answer back on it. */
    uint8_t netlink;
    uint32_t nl_portid;
    uint32_t nl_groups;
    /* The accepted end of a connection nobody has accept()ed yet. connect()
     * makes it, as Linux does, and it waits here in the backlog of the
     * listener `listener_fd`, held by no process, until accept() hands it
     * out: the client's writes go into its own ring from the first byte.
     * These and the backlog fields change only under g_usock_table_lock. */
    uint8_t embryo;
    int32_t listener_fd;
    uint32_t backlog_seq;      /* arrival order among the listener's embryos */
    /* On a listener: how many embryos wait, and the next one's sequence. */
    uint32_t backlog_count, backlog_next;
    /* Created by a native program, which can only name the low range; so do
     * the endpoints accepted from it. */
    uint8_t low_only;
    /* The connected endpoint, by global number, or -1 once that endpoint is
     * gone. A connected socket with peer_fd -1 is a hung-up one: reads return
     * end-of-file, writes EPIPE, poll() reports POLLIN|POLLHUP. */
    int32_t peer_fd;
    char path[UNIX_SOCK_PATH_MAX];
    uint8_t *buf;          /* UNIX_SOCK_BUF_SIZE bytes, heap */
    uint32_t buf_head, buf_tail;
    struct { uint32_t len; uint16_t nfds; } msgs[UNIX_SOCK_MSG_MAX];
    uint32_t msg_head, msg_tail;
    /* Bumped every time something is appended to this endpoint's queues.
     *
     * epoll's edge-triggered mode needs to know that data *arrived*, and a
     * poller that only samples readiness cannot see that: once the fd is
     * readable it stays readable, so a second arrival looks identical to the
     * first and no new edge is ever reported. A reader that drains less than
     * the whole ring then waits forever on bytes the kernel is holding -- see
     * Syscall_Epoll.c's epoll_check_once() and TODO_Chromium_LinuxABI.md
     * section 10.-5. This counter is the arrival event epoll compares against.
     * On a listener, a connection is what arrives. */
    uint32_t rx_seq;
    /* Stream sockets: bytes ever queued into / taken out of this endpoint's
     * ring (mod 2^32), the coordinates usock_passed.at is given in. */
    uint32_t in_pos, out_pos;
    /* Pending SCM_RIGHTS transfers, oldest first. See usock_passed_t. */
    struct usock_passed fd_queue[UNIX_SOCK_FD_MAX];
    uint32_t fds_head, fds_tail;
    spinlock_t lock;
} unix_sock_t;

static unix_sock_t g_usocks[UNIX_SOCK_MAX];
static int g_usock_init_done = 0;
static int64_t (*g_netlink_handler)(int32_t fd, uint32_t portid,
                                    const uint8_t *data, uint64_t len);

/* Serialises giving out a free slot against taking one back, and every
 * change of who points at whom (peer_fd) that has to agree with that.
 *
 * A slot number is reused as soon as it is free, and the lowest free one is
 * always taken first, so an endpoint whose peer has just been destroyed is
 * very likely to find that peer's number handed to a brand-new socket a
 * moment later. Teardown therefore unhooks every endpoint that names the
 * dying one (peer_fd = -1) before the slot is released, and both happen under
 * this lock, which socket creation also takes. Taken with interrupts off and
 * never while holding it is another lock taken: per-endpoint locks may be
 * held around it, not inside it. */
static spinlock_t g_usock_table_lock;

static uint64_t usock_table_lock(void) {
    uint64_t flags = irq_save_disable();
    spinlock_lock(&g_usock_table_lock);
    return flags;
}

static void usock_table_unlock(uint64_t flags) {
    spinlock_unlock(&g_usock_table_lock);
    irq_restore(flags);
}

void unix_socket_init(void) {
    memset(g_usocks, 0, sizeof(g_usocks));
    for (int i = 0; i < UNIX_SOCK_MAX; i++) spinlock_init(&g_usocks[i].lock);
    g_usock_init_done = 1;
}

static void usock_owner_set(unix_sock_t *s, int32_t pid) {
    if (pid < 0 || pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) return;
    if (s->refs[pid] < 255u) s->refs[pid] = (uint8_t)(s->refs[pid] + 1u);
}

static void usock_owner_clear(unix_sock_t *s, int32_t pid) {
    if (pid < 0 || pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) return;
    if (s->refs[pid] > 0u) s->refs[pid] = (uint8_t)(s->refs[pid] - 1u);
}

static int usock_owner_test(const unix_sock_t *s, int32_t pid) {
    if (pid < 0 || pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) return 0;
    return s->refs[pid] != 0u;
}

/* Alive while any process holds it, a message on another socket carries it,
 * or it waits in a listener's backlog. */
static int usock_alive(const unix_sock_t *s) {
    if (s->inflight != 0u || s->embryo) return 1;
    for (uint32_t i = 0; i < OS_CONFIG_PROCESS_MAX_COUNT; ++i) {
        if (s->refs[i] != 0u) return 1;
    }
    return 0;
}

/* Slot <-> global number. Two ranges; see UnixSocket.h. */
static int32_t usock_slot_fd(int slot) {
    return slot < UNIX_SOCK_LOW_MAX
               ? UNIX_SOCK_FD_BASE + slot
               : UNIX_SOCK_HIGH_FD_BASE + (slot - UNIX_SOCK_LOW_MAX);
}

static int usock_fd_slot(int32_t fd) {
    if (fd >= UNIX_SOCK_FD_BASE && fd < UNIX_SOCK_FD_BASE + UNIX_SOCK_LOW_MAX) {
        return fd - UNIX_SOCK_FD_BASE;
    }
    if (fd >= UNIX_SOCK_HIGH_FD_BASE &&
        fd < UNIX_SOCK_HIGH_FD_BASE + (UNIX_SOCK_MAX - UNIX_SOCK_LOW_MAX)) {
        return UNIX_SOCK_LOW_MAX + (fd - UNIX_SOCK_HIGH_FD_BASE);
    }
    return -1;
}

static int32_t usock_fd_of(const unix_sock_t *s) {
    return usock_slot_fd((int)(s - g_usocks));
}

static unix_sock_t *usock_get(int32_t fd) {
    int idx = usock_fd_slot(fd);
    if (idx < 0) return NULL;
    return g_usocks[idx].used ? &g_usocks[idx] : NULL;
}

/* SCM_RIGHTS descriptor mapping for the calling process; see UnixSocket.h. */
static int32_t (*g_usock_resolve)(int32_t fd);
static int32_t (*g_usock_install)(int32_t global);

void unix_socket_set_fd_hooks(int32_t (*resolve)(int32_t fd),
                              int32_t (*install)(int32_t global)) {
    g_usock_resolve = resolve;
    g_usock_install = install;
}

static void usock_destroy(unix_sock_t *s);

/* Let go of one descriptor that will never be received. */
static void usock_release_passed(struct usock_passed p) {
    if (p.kind == USOCK_PASS_SHM) {
        if (p.h >= 0) (void)shared_memory_release(p.h);
    } else if (p.kind == USOCK_PASS_UNIX) {
        if (p.h >= 0 && p.h < UNIX_SOCK_MAX) {
            unix_sock_t *o = &g_usocks[p.h];
            int dead = 0;
            spinlock_lock(&o->lock);
            if (o->used && !o->dying && o->inflight > 0u) {
                --o->inflight;
                dead = !usock_alive(o);
            }
            spinlock_unlock(&o->lock);
            if (dead) usock_destroy(o);
        }
    } else if (p.kind == USOCK_PASS_INET) {
        syscall_socket_pass_release(p.h);
    } else if (p.kind == USOCK_PASS_FILE) {
        syscall_file_pass_drop(p.h);
    }
}

/* Tear the endpoint down for good: the last holder has let go. Descriptors
 * still queued on it are released outside its lock, since releasing one can
 * destroy another endpoint in turn. */
static void usock_destroy(unix_sock_t *s) {
    struct usock_passed pending[UNIX_SOCK_FD_MAX];
    uint32_t n = 0;
    const int32_t self = usock_fd_of(s);
    spinlock_lock(&s->lock);
    if (!s->used || s->dying) {
        spinlock_unlock(&s->lock);
        return;
    }
    s->dying = 1;
    while (s->fds_tail != s->fds_head && n < UNIX_SOCK_FD_MAX) {
        pending[n++] = s->fd_queue[s->fds_tail];
        s->fds_tail = (s->fds_tail + 1) % UNIX_SOCK_FD_MAX;
    }
    const int was_listening = s->listening;
    spinlock_unlock(&s->lock);

    /* Connections nobody accepted go with their listener; their clients see a
     * hangup. Once `listening` is off (under the table lock, where connect()
     * looks at it) no more can join. */
    while (was_listening) {
        unix_sock_t *waiting = NULL;
        uint64_t bflags = usock_table_lock();
        s->listening = 0;
        for (int i = 0; s->backlog_count != 0u && i < UNIX_SOCK_MAX; i++) {
            unix_sock_t *o = &g_usocks[i];
            if (o->used && o->embryo && o->listener_fd == self) {
                o->embryo = 0;
                o->listener_fd = -1;
                --s->backlog_count;
                waiting = o;
                break;
            }
        }
        usock_table_unlock(bflags);
        if (waiting == NULL) break;
        usock_destroy(waiting);
    }

    /* Hang up on everything connected to this endpoint before the number can
     * be given out again. Leaving their peer_fd pointing here was the leak
     * behind Chromium's "socketpair: Too many open files in system": the
     * number went to the next socket anyone created, the survivor saw a live
     * peer instead of a hangup, never got its EOF/POLLHUP and so never closed
     * its end (the browser's channel to an exited renderer, a renderer's to
     * a browser that had given up on it, Xorg's connection to a dead client),
     * and whatever it still wrote went into a stranger's queue. */
    uint64_t flags = usock_table_lock();
    for (int i = 0; i < UNIX_SOCK_MAX; i++) {
        unix_sock_t *o = &g_usocks[i];
        if (o != s && o->used && o->connected && o->peer_fd == self) {
            o->peer_fd = -1;
        }
    }
    s->connected = 0;
    s->listening = 0;
    s->peer_fd = -1;
    uint8_t *buf = s->buf;
    s->buf = NULL;
    s->used = 0;
    s->dying = 0;
    usock_table_unlock(flags);
    free(buf);
    for (uint32_t i = 0; i < n; ++i) {
        usock_release_passed(pending[i]);
    }
    /* The peer may be parked waiting for bytes that will now never come;
     * it has to wake up and see the hangup. */
    poll_wait_notify();
}

/* "Is anyone listening on `path`?" -- a read-only probe with no side effects
 * on either end, unlike connecting and hanging up, which the server sees as a
 * client that opened and vanished. */
int64_t unix_socket_path_listening(const char *path) {
    if (!g_usock_init_done) unix_socket_init();
    if (path == NULL) return 0;
    size_t clen = 0; while (path[clen]) clen++;
    for (int i = 0; i < UNIX_SOCK_MAX; i++) {
        if (!g_usocks[i].used || !g_usocks[i].listening) continue;
        size_t plen = 0; while (g_usocks[i].path[plen]) plen++;
        if (plen == clen && memcmp(g_usocks[i].path, path, plen) == 0) return 1;
    }
    return 0;
}

/* Bytes queued in a ring. */
static uint32_t usock_ring_used(const unix_sock_t *s) {
    return (s->buf_head + UNIX_SOCK_BUF_SIZE - s->buf_tail) % UNIX_SOCK_BUF_SIZE;
}

/* ---- Table-full report ----------------------------------------------------
 *
 * ENFILE from socket()/socketpair() is fatal to Chromium (Mojo CHECKs on it),
 * and by the time it happens the question is always the same: who is
 * holding 256 endpoints? One line per slot answers it -- the holders by pid,
 * name and state (a holder that is a zombie or an unused slot is a leak in
 * the kernel, a live one is a leak in the program), what the peer is, and
 * how much is queued. At most once every 10 s.
 */
extern void serial_write_string(const char *str);
static uint64_t g_usock_report_last_ns;
/* Most endpoints ever in use at once, reported each time it reaches a new
 * multiple of 32 -- a handful of lines per boot that show a slow leak long
 * before the table runs out. */
static uint32_t g_usock_high_water;

static const char *usock_state_tag(int32_t state) {
    switch (state) {
    case 0: return "unused";
    case 3: return "dead";
    case 5: return "zombie";
    case -1: return "bad";
    default: return "live";
    }
}

/* `rate_limited`: the table-full report, at most once every 10 s. The
 * nearly-full one happens once per boot anyway and must not use up the
 * full report's turn. */
static void usock_report_table(const char *why, int rate_limited) {
    const uint64_t now = timer_monotonic_ns();
    if (rate_limited) {
        const uint64_t last = __atomic_load_n(&g_usock_report_last_ns, __ATOMIC_RELAXED);
        if (last != 0u && now - last < 10000000000ull) return;
        __atomic_store_n(&g_usock_report_last_ns, now, __ATOMIC_RELAXED);
    }

    uint32_t used = 0, gone = 0, mismatched = 0, inflight_only = 0;
    for (int i = 0; i < UNIX_SOCK_MAX; i++) {
        const unix_sock_t *s = &g_usocks[i];
        if (!s->used) continue;
        ++used;
        if (s->connected) {
            const unix_sock_t *p = usock_get(s->peer_fd);
            if (!p) ++gone;
            else if (p->peer_fd != usock_slot_fd(i)) ++mismatched;
        }
        int held = s->embryo;
        for (uint32_t k = 0; k < OS_CONFIG_PROCESS_MAX_COUNT && !held; ++k) held = s->refs[k] != 0u;
        if (!held) ++inflight_only;
    }
    char line[256];
    (void)snprintf(line, sizeof(line),
                   "[usock] table %s at %llu ms: %u/%u endpoints used, %u peer gone, "
                   "%u peer cross-wired, %u held only in flight\n",
                   why, (unsigned long long)(now / 1000000ull), used, (unsigned)UNIX_SOCK_MAX,
                   gone, mismatched, inflight_only);
    serial_write_string(line);
    for (int i = 0; i < UNIX_SOCK_MAX; i++) {
        const unix_sock_t *s = &g_usocks[i];
        if (!s->used) continue;
        const unix_sock_t *p = s->connected ? usock_get(s->peer_fd) : NULL;
        char peer_tag = !s->connected ? '-' :
                        !p ? 'G' :
                        p->peer_fd != usock_slot_fd(i) ? 'X' : 'C';
        size_t n = (size_t)snprintf(line, sizeof(line),
                                    "[usock] #%d %c%c%c peer=%d own=%d infl=%u q=%u/%u hold=",
                                    i, s->listening ? 'L' : s->embryo ? 'B' : '.',
                                    s->seqpacket ? 'Q' : 'S',
                                    peer_tag,
                                    usock_fd_slot(s->peer_fd),
                                    s->owner_pid, (unsigned)s->inflight,
                                    (unsigned)usock_ring_used(s),
                                    (unsigned)((s->fds_head + UNIX_SOCK_FD_MAX - s->fds_tail) %
                                               UNIX_SOCK_FD_MAX));
        uint32_t shown = 0;
        for (uint32_t k = 0; k < OS_CONFIG_PROCESS_MAX_COUNT && n + 40u < sizeof(line); ++k) {
            if (s->refs[k] == 0u) continue;
            if (shown == 4u) {
                n += (size_t)snprintf(line + n, sizeof(line) - n, "+");
                break;
            }
            char name[20];
            int32_t st = process_debug_name_state_of((int32_t)k, name, sizeof(name));
            n += (size_t)snprintf(line + n, sizeof(line) - n, "%u:%s/%s%s",
                                  k, name, usock_state_tag(st), shown == 3u ? "" : ",");
            ++shown;
        }
        if (s->path[0] != '\0' && n + 8u < sizeof(line)) {
            n += (size_t)snprintf(line + n, sizeof(line) - n, " path=%s", s->path);
        }
        if (n > sizeof(line) - 2u) n = sizeof(line) - 2u;
        line[n++] = '\n';
        line[n] = '\0';
        serial_write_string(line);
    }
}

/* Take a free slot for a new endpoint and set it up, with `buf` as its ring
 * and no holder yet. Caller holds g_usock_table_lock: two CPUs creating
 * sockets at once must not both take the same free slot, and a slot must not
 * be taken while its teardown is unhooking the endpoints that pointed at it.
 *
 * `low_only`: for a native program, which can only use numbers below 1024, so
 * it gets the low range alone. Linux-ABI processes, which never see the
 * number, start in the high range and leave the low one to them. */
static unix_sock_t *usock_take_slot_locked(int32_t type, int low_only,
                                           uint8_t *buf) {
    const int candidates = low_only ? UNIX_SOCK_LOW_MAX : UNIX_SOCK_MAX;
    for (int n = 0; n < candidates; n++) {
        const int i = low_only ? n : (n + UNIX_SOCK_LOW_MAX) % UNIX_SOCK_MAX;
        unix_sock_t *s = &g_usocks[i];
        if (s->used) continue;
        memset(s, 0, sizeof(*s));
        spinlock_init(&s->lock);
        s->buf = buf;
        s->peer_fd = -1;
        s->listener_fd = -1;
        s->last_sender_pid = -1;
        s->low_only = low_only ? 1u : 0u;
        /* SOCK_DGRAM (2) and SOCK_SEQPACKET (5) keep message boundaries. */
        s->seqpacket = ((type & 0xF) == 2 || (type & 0xF) == 5) ? 1u : 0u;
        s->used = 1;
        return s;
    }
    return NULL;
}

/* After taking a slot, under the same lock: how many are in use now if that
 * is a new high worth a line in the log, else 0. */
static uint32_t usock_new_high_locked(void) {
    uint32_t in_use = 0;
    for (int k = 0; k < UNIX_SOCK_MAX; k++) in_use += g_usocks[k].used;
    if (in_use <= g_usock_high_water) return 0;
    g_usock_high_water = in_use;
    return (in_use % (UNIX_SOCK_MAX / 16u)) == 0u ? in_use : 0u;
}

static void usock_report_high(uint32_t in_use) {
    if (in_use == 0u) return;
    /* The whole table once, the first time it is 7/8 full: what is holding it
     * while there is still room to say so. */
    if (in_use == (UNIX_SOCK_MAX / 8u) * 7u) {
        usock_report_table("nearly full", 0);
        return;
    }
    char line[96];
    (void)snprintf(line, sizeof(line),
                   "[usock] %u/%u endpoints in use at %llu ms (new high)\n",
                   in_use, (unsigned)UNIX_SOCK_MAX,
                   (unsigned long long)(timer_monotonic_ns() / 1000000ull));
    serial_write_string(line);
}

int64_t unix_socket_create(int32_t type) {
    if (!g_usock_init_done) unix_socket_init();
    uint8_t *buf = (uint8_t *)malloc(UNIX_SOCK_BUF_SIZE);
    if (buf == NULL) return -12;
    const int low_only = !PROCESS_ABI_IS_LINUX(process_get_current_abi_mode());
    uint64_t flags = usock_table_lock();
    unix_sock_t *s = usock_take_slot_locked(type, low_only, buf);
    if (s == NULL) {
        usock_table_unlock(flags);
        free(buf);
        usock_report_table("full", 1);
        return -23; /* ENFILE: the system-wide table is full */
    }
    s->owner_pid = process_get_current_pid();
    usock_owner_set(s, s->owner_pid);
    const uint32_t high = usock_new_high_locked();
    usock_table_unlock(flags);
    usock_report_high(high);
    return usock_fd_of(s);
}

/* Ascending walk of a process's AF_UNIX endpoints, in the same "-1 to start,
 * -1 when done" form as syscall_file_next_open_fd(). AF_UNIX fds live in
 * its own numeric range, so /proc/<pid>/fd has to merge both tables to
 * produce the complete list a Linux program expects there. */
int32_t unix_socket_next_open_fd(int32_t pid, int32_t after) {
    if (!g_usock_init_done) unix_socket_init();
    /* Slots in order are numbers in ascending order (the low range lies
     * below the high one); find the first slot numbered above `after`. */
    int32_t start;
    if (after < UNIX_SOCK_FD_BASE) {
        start = 0;
    } else if (usock_fd_slot(after) >= 0) {
        start = usock_fd_slot(after) + 1;
    } else if (after < UNIX_SOCK_HIGH_FD_BASE) {
        start = UNIX_SOCK_LOW_MAX;
    } else {
        start = UNIX_SOCK_MAX;
    }
    for (int32_t i = start; i < UNIX_SOCK_MAX; i++) {
        if (g_usocks[i].used && usock_owner_test(&g_usocks[i], pid)) {
            return usock_slot_fd(i);
        }
    }
    return -1;
}

/* SO_PASSCRED. Set on both halves of a socketpair by anything that wants to
 * know who it is talking to; see the field comment. */
int unix_socket_set_passcred(int32_t fd, int on) {
    unix_sock_t *s = usock_get(fd);
    if (!s) return -1;
    s->passcred = on ? 1u : 0u;
    return 0;
}

/* SO_PEERCRED: the pid on the other end of a connected endpoint. Reporting a
 * real pid rather than 0 is what lets a caller identify the process it just
 * handed a socket to. */
int unix_socket_peer_pid(int32_t fd, int32_t *pid_out) {
    unix_sock_t *s = usock_get(fd);
    if (!s || !pid_out) return -1;
    unix_sock_t *peer = s->connected ? usock_get(s->peer_fd) : NULL;
    *pid_out = peer ? peer->owner_pid : 0;
    return 0;
}

int64_t unix_socket_bind(int32_t fd, const char *path) {
    unix_sock_t *s = usock_get(fd);
    if (!s || !path) return -14;
    size_t len = 0;
    while (path[len] && len < UNIX_SOCK_PATH_MAX - 1) len++;
    memcpy(s->path, path, len);
    s->path[len] = 0;
    return 0;
}

int unix_socket_path_bound(const char *path) {
    if (path == NULL || path[0] != '/') return 0;
    size_t clen = 0; while (path[clen]) clen++;
    for (int i = 0; i < UNIX_SOCK_MAX; i++) {
        if (!g_usocks[i].used) continue;
        size_t plen = 0; while (g_usocks[i].path[plen]) plen++;
        if (plen == clen && memcmp(g_usocks[i].path, path, plen) == 0) return 1;
    }
    return 0;
}

int64_t unix_socket_listen(int32_t fd, int32_t backlog) {
    (void)backlog;
    unix_sock_t *s = usock_get(fd);
    if (!s) return -9;
    s->listening = 1;
    return 0;
}

/* Hand out the connection that has waited longest. Both ends already exist
 * and are paired (unix_socket_connect()); all that changes is who holds this
 * one.
 *
 * The accepted end used to be made here, and until then the client's writes
 * went into the one ring of the listener, which the next accept() moved to
 * the connection it made. With two clients waiting at once the first accept
 * got the bytes of both: the second client waited for an answer to a setup
 * request the X server had taken for part of the first one's, and the first
 * lost the request that followed (Wine starts two explorer.exe side by side,
 * and about one prefix creation in fourteen hung there for good). */
int64_t unix_socket_accept(int32_t fd) {
    unix_sock_t *s = usock_get(fd);
    if (!s || !s->listening) return -22;
    const int32_t pid = process_get_current_pid();
    unix_sock_t *oldest = NULL;
    uint64_t flags = usock_table_lock();
    for (int i = 0; s->backlog_count != 0u && i < UNIX_SOCK_MAX; i++) {
        unix_sock_t *o = &g_usocks[i];
        if (!o->used || !o->embryo || o->listener_fd != fd) continue;
        if (oldest == NULL ||
            (int32_t)(o->backlog_seq - oldest->backlog_seq) < 0) {
            oldest = o;
        }
    }
    if (oldest != NULL) {
        /* Its client may have written and gone by now: then this end is hung
         * up behind the bytes it was sent, as on Linux. */
        usock_owner_set(oldest, pid);
        oldest->owner_pid = pid;
        oldest->embryo = 0;
        oldest->listener_fd = -1;
        --s->backlog_count;
    }
    usock_table_unlock(flags);
    return oldest != NULL ? usock_fd_of(oldest) : -11;
}

int64_t unix_socket_connect(int32_t fd, const char *path) {
    unix_sock_t *s = usock_get(fd);
    if (!s || !path) return -14;
    /* An empty name matches nothing. A socket that was listen()ed without a
     * successful bind() keeps path[0] == '\0', and letting "" compare equal
     * made every such socket a catch-all that swallowed unrelated connects. */
    if (path[0] == '\0') return -111;
    const size_t clen = strlen(path);
    uint8_t *buf = (uint8_t *)malloc(UNIX_SOCK_BUF_SIZE);
    if (buf == NULL) return -12;

    int64_t rc = -111; /* ECONNREFUSED: nobody listens there */
    uint32_t high = 0;
    uint64_t flags = usock_table_lock();
    if (!s->used || s->dying) {
        rc = -9; /* another thread closed it meanwhile */
    } else if (s->connected || s->listening) {
        rc = s->connected ? -106 /* EISCONN */ : -22;
    } else {
        for (int i = 0; i < UNIX_SOCK_MAX; i++) {
            unix_sock_t *l = &g_usocks[i];
            if (!l->used || l->dying || !l->listening ||
                strlen(l->path) != clen || memcmp(l->path, path, clen) != 0) {
                continue;
            }
            unix_sock_t *end = usock_take_slot_locked(l->seqpacket ? 5 : 1,
                                                      l->low_only, buf);
            if (end == NULL) {
                rc = -23; /* ENFILE */
                break;
            }
            buf = NULL;
            /* Until it is accepted the peer a client sees (SO_PEERCRED) is
             * whoever listens. */
            end->owner_pid = l->owner_pid;
            end->connected = 1;
            end->peer_fd = fd;
            end->listener_fd = usock_slot_fd(i);
            end->backlog_seq = l->backlog_next++;
            end->embryo = 1;
            ++l->backlog_count;
            /* Nothing else ever arrives on a listener, so its lock, which
             * must not be taken in here, guards no other writer of this. */
            (void)__atomic_add_fetch(&l->rx_seq, 1u, __ATOMIC_RELEASE);
            s->peer_fd = usock_fd_of(end);
            s->connected = 1;
            high = usock_new_high_locked();
            rc = 0;
            break;
        }
    }
    usock_table_unlock(flags);
    free(buf);
    if (rc == -23) usock_report_table("full", 1);
    if (rc != 0) return rc;
    usock_report_high(high);
    /* The listening socket is now readable: wake whoever is parked in
     * accept()'s poll. */
    poll_wait_notify();
    return 0;
}

/*
 * Append one send to the peer's queues: `len` bytes of `data` plus `nobjs`
 * descriptors. A boundary-preserving socket takes the whole message or
 * nothing; a stream takes what fits. Descriptors that cannot be queued are
 * released rather than leaked. Returns bytes accepted or a negative errno.
 */
static int64_t usock_enqueue(unix_sock_t *s, const uint8_t *data, uint64_t len,
                             struct usock_passed *objs, uint32_t nobjs) {
    /* Find the peer and lock it, then make sure it is still the peer: it may
     * have been torn down, and its number reused, between the look-up and the
     * lock. Bytes queued on the wrong endpoint would be read by a stranger. */
    const int32_t self = s ? usock_fd_of(s) : -1;
    if (s != NULL && s->netlink) {
        /* Every way of sending (write, send, sendto, sendmsg) ends here: a
         * request for the kernel, not bytes for a peer. Linux's netlink
         * takes no descriptors either. */
        for (uint32_t i = 0; i < nobjs; ++i) usock_release_passed(objs[i]);
        return g_netlink_handler != NULL
                   ? g_netlink_handler(self, s->nl_portid, data, len)
                   : -95; /* EOPNOTSUPP */
    }
    unix_sock_t *peer = NULL;
    if (s && s->connected) {
        const int32_t pfd = s->peer_fd;
        unix_sock_t *p = usock_get(pfd);
        if (p != NULL) {
            spinlock_lock(&p->lock);
            if (p->used && !p->dying && s->peer_fd == pfd &&
                p->peer_fd == self) {
                peer = p;
            } else {
                spinlock_unlock(&p->lock);
            }
        }
    }
    if (!peer) {
        for (uint32_t i = 0; i < nobjs; ++i) usock_release_passed(objs[i]);
        return -32; /* EPIPE */
    }
    uint32_t space = (UNIX_SOCK_BUF_SIZE - 1u) - usock_ring_used(peer);
    uint32_t fd_space = (UNIX_SOCK_FD_MAX - 1u) -
                        (peer->fds_head + UNIX_SOCK_FD_MAX - peer->fds_tail) %
                            UNIX_SOCK_FD_MAX;
    if (peer->seqpacket) {
        uint32_t next_msg = (peer->msg_head + 1u) % UNIX_SOCK_MSG_MAX;
        if (len > UNIX_SOCK_BUF_SIZE - 1u) {
            spinlock_unlock(&peer->lock);
            for (uint32_t i = 0; i < nobjs; ++i) usock_release_passed(objs[i]);
            return -90; /* EMSGSIZE */
        }
        if (len > space || nobjs > fd_space || next_msg == peer->msg_tail) {
            spinlock_unlock(&peer->lock);
            return -11; /* EAGAIN: caller keeps its descriptors and retries */
        }
    } else if ((len > 0u && space == 0u) ||
               (nobjs > fd_space && fd_space < UNIX_SOCK_FD_MAX - 1u)) {
        /* Stream with no room: take nothing -- neither bytes nor
         * descriptors -- exactly as Linux does for an EAGAIN. Queuing the
         * descriptors and then reporting EAGAIN made the sender (Mojo's
         * channel writer) retry the same sendmsg() with the same fds, so
         * every retry queued another copy. Each copy holds a reference the
         * receiver never closes: leaked AF_UNIX endpoints and shared-memory
         * regions until the table and RAM ran out and socketpair() failed
         * with ENOMEM. The caller releases what it captured. (An oversized
         * batch into an empty fd queue still goes through below, minus the
         * excess; waiting could never make room for it.) */
        spinlock_unlock(&peer->lock);
        return -11;
    }
    /* Descriptors that do not fit (a stream with a full fd queue) are let go
     * after the unlock: releasing one can destroy an endpoint, and that
     * endpoint can be this peer, whose lock is held here. */
    uint32_t queued_objs = nobjs < fd_space ? nobjs : fd_space;
    for (uint32_t i = 0; i < queued_objs; ++i) {
        objs[i].at = peer->in_pos;
        peer->fd_queue[peer->fds_head] = objs[i];
        peer->fds_head = (peer->fds_head + 1u) % UNIX_SOCK_FD_MAX;
    }
    uint64_t written = 0;
    while (written < len && written < space) {
        peer->buf[peer->buf_head] = data[written++];
        peer->buf_head = (peer->buf_head + 1u) % UNIX_SOCK_BUF_SIZE;
    }
    peer->in_pos += (uint32_t)written;
    if (peer->seqpacket) {
        peer->msgs[peer->msg_head].len = (uint32_t)len;
        peer->msgs[peer->msg_head].nfds = (uint16_t)nobjs;
        peer->msg_head = (peer->msg_head + 1u) % UNIX_SOCK_MSG_MAX;
    }
    if (written != 0u || nobjs != 0u || peer->seqpacket) {
        ++peer->rx_seq;
        peer->last_sender_pid = process_get_current_pid();
    }
    const int peer_seqpacket = peer->seqpacket;
    spinlock_unlock(&peer->lock);
    for (uint32_t i = queued_objs; i < nobjs; ++i) usock_release_passed(objs[i]);
    if (written == 0 && len > 0 && !peer_seqpacket) {
        return -11; /* EAGAIN: ring full */
    }
    /* The peer is now readable. Cut short any poll()/select()/epoll_wait()
     * that is parked waiting for exactly this -- an X11 round trip crosses
     * that wait twice, so leaving it to time out cost ~16 ms per request. */
    poll_wait_notify();
    return (int64_t)written;
}

int64_t unix_socket_send(int32_t fd, const void *buf, uint64_t len) {
    unix_sock_t *s = usock_get(fd);
    if (!s || !s->connected || !buf) {
        return -14;
    }
    int64_t rc = usock_enqueue(s, (const uint8_t *)buf, len, NULL, 0);
    return rc;
}

int64_t unix_socket_create_netlink(uint32_t portid,
                                   int64_t (*handler)(int32_t fd, uint32_t portid,
                                                      const uint8_t *data,
                                                      uint64_t len)) {
    int64_t fd = unix_socket_create(2 /* SOCK_DGRAM: one message per recv */);
    if (fd < 0) return fd;
    unix_sock_t *s = usock_get((int32_t)fd);
    if (!s) return -9;
    g_netlink_handler = handler;
    spinlock_lock(&s->lock);
    s->netlink = 1u;
    s->nl_portid = portid;
    /* Its own peer: a receive with nothing queued waits (EAGAIN) instead of
     * reading end-of-file, and poll() reports it writable. */
    s->connected = 1u;
    s->peer_fd = (int32_t)fd;
    spinlock_unlock(&s->lock);
    return fd;
}

int64_t unix_socket_netlink_deliver(int32_t fd, const void *data, uint64_t len) {
    unix_sock_t *s = usock_get(fd);
    if (!s || !s->netlink || (!data && len)) return -9;
    spinlock_lock(&s->lock);
    const uint32_t space = (UNIX_SOCK_BUF_SIZE - 1u) - usock_ring_used(s);
    const uint32_t next_msg = (s->msg_head + 1u) % UNIX_SOCK_MSG_MAX;
    if (s->dying || len > space || next_msg == s->msg_tail) {
        spinlock_unlock(&s->lock);
        return -105; /* ENOBUFS: how netlink reports a receive queue overrun */
    }
    const uint8_t *src = (const uint8_t *)data;
    for (uint64_t i = 0; i < len; ++i) {
        s->buf[s->buf_head] = src[i];
        s->buf_head = (s->buf_head + 1u) % UNIX_SOCK_BUF_SIZE;
    }
    s->in_pos += (uint32_t)len;
    s->msgs[s->msg_head].len = (uint32_t)len;
    s->msgs[s->msg_head].nfds = 0u;
    s->msg_head = next_msg;
    ++s->rx_seq;
    s->last_sender_pid = -1;
    spinlock_unlock(&s->lock);
    poll_wait_notify();
    return (int64_t)len;
}

int unix_socket_is_netlink(int32_t fd) {
    unix_sock_t *s = usock_get(fd);
    return s != NULL && s->netlink != 0u;
}

int unix_socket_netlink_get(int32_t fd, uint32_t *portid, uint32_t *groups) {
    unix_sock_t *s = usock_get(fd);
    if (!s || !s->netlink) return -1;
    if (portid) *portid = s->nl_portid;
    if (groups) *groups = s->nl_groups;
    return 0;
}

int unix_socket_netlink_bind(int32_t fd, uint32_t portid, uint32_t groups) {
    unix_sock_t *s = usock_get(fd);
    if (!s || !s->netlink) return -1;
    spinlock_lock(&s->lock);
    if (portid != 0u) s->nl_portid = portid;
    s->nl_groups = groups;
    spinlock_unlock(&s->lock);
    return 0;
}

static int usock_front_msg(const unix_sock_t *s, uint32_t *len, uint32_t *nfds);

/* Front message length of a boundary-preserving endpoint, 0 if none. */
static uint32_t usock_front_len(unix_sock_t *s) {
    uint32_t mlen = 0, mfds = 0;
    spinlock_lock(&s->lock);
    if (!usock_front_msg(s, &mlen, &mfds)) mlen = 0;
    spinlock_unlock(&s->lock);
    return mlen;
}

/* The next message's size and descriptor count, for a boundary-preserving
 * endpoint. Caller holds the lock. Returns 0 if there is none. */
static int usock_front_msg(const unix_sock_t *s, uint32_t *len, uint32_t *nfds) {
    if (s->msg_tail == s->msg_head) return 0;
    *len = s->msgs[s->msg_tail].len;
    *nfds = s->msgs[s->msg_tail].nfds;
    return 1;
}

/*
 * Take up to `len` bytes into `dst` and, into `objs`, the descriptors that
 * belong with them: for a stream everything queued, for a boundary-preserving
 * socket exactly the front message's (whose unread tail is discarded, as
 * Linux does). Returns bytes read, -11 when empty, 0 at end of stream.
 */
static int64_t usock_dequeue(unix_sock_t *s, uint8_t *dst, uint64_t len,
                             struct usock_passed *objs, uint32_t *nobjs,
                             uint32_t objs_cap) {
    *nobjs = 0;
    spinlock_lock(&s->lock);
    uint64_t rd = 0;
    uint32_t take_fds;
    int have = 0;
    if (s->seqpacket) {
        uint32_t mlen = 0, mfds = 0;
        have = usock_front_msg(s, &mlen, &mfds);
        if (have) {
            uint64_t want = mlen < len ? mlen : len;
            while (rd < want) {
                dst[rd++] = s->buf[s->buf_tail];
                s->buf_tail = (s->buf_tail + 1u) % UNIX_SOCK_BUF_SIZE;
            }
            for (uint32_t skip = (uint32_t)rd; skip < mlen; ++skip) {
                s->buf_tail = (s->buf_tail + 1u) % UNIX_SOCK_BUF_SIZE;
            }
            s->msg_tail = (s->msg_tail + 1u) % UNIX_SOCK_MSG_MAX;
        }
        take_fds = have ? mfds : 0u;
    } else {
        /* A stream still keeps descriptors with the bytes they were sent
         * with, as Linux does: a read takes the descriptors attached at or
         * before its starting position and stops short of the next send
         * that carried any. Handing every queued descriptor to the first
         * read broke wineserver, whose clients send two 8-byte messages
         * with one fd each back to back: the first recvmsg() took both fds
         * (receive_fd() keeps one), the second found none, and the server
         * dropped the client as a protocol violator. */
        take_fds = 0u;
        uint64_t limit = len;
        for (uint32_t q = s->fds_tail; q != s->fds_head;
             q = (q + 1u) % UNIX_SOCK_FD_MAX) {
            int32_t d = (int32_t)(s->fd_queue[q].at - s->out_pos);
            if (d <= 0) {
                ++take_fds;
                continue;
            }
            if ((uint64_t)d < limit) {
                limit = (uint64_t)d;
            }
            break;
        }
        while (rd < limit && s->buf_tail != s->buf_head) {
            dst[rd++] = s->buf[s->buf_tail];
            s->buf_tail = (s->buf_tail + 1u) % UNIX_SOCK_BUF_SIZE;
        }
        s->out_pos += (uint32_t)rd;
        have = (rd != 0u) || (take_fds != 0u);
    }
    struct usock_passed dropped[UNIX_SOCK_FD_MAX];
    uint32_t ndropped = 0;
    for (uint32_t i = 0; i < take_fds && s->fds_tail != s->fds_head; ++i) {
        struct usock_passed p = s->fd_queue[s->fds_tail];
        s->fds_tail = (s->fds_tail + 1u) % UNIX_SOCK_FD_MAX;
        if (*nobjs < objs_cap) {
            objs[(*nobjs)++] = p;
        } else {
            dropped[ndropped++] = p; /* no room in the caller's control buffer */
        }
    }
    spinlock_unlock(&s->lock);
    for (uint32_t i = 0; i < ndropped; ++i) usock_release_passed(dropped[i]);

    if (!have) {
        /* Distinguish "nothing yet" (EAGAIN) from "peer hung up" (EOF/0).
         * libwayland treats a 0-length recv as the compositor closing the
         * connection, so an empty-but-open socket must not return 0. */
        unix_sock_t *peer = (s->connected) ? usock_get(s->peer_fd) : NULL;
        int is_eof = (s->connected && !peer);
        return is_eof ? 0 : -11;
    }
    /* Draining the ring makes the peer writable again. */
    poll_wait_notify();
    return (int64_t)rd;
}

int64_t unix_socket_recv(int32_t fd, void *buf, uint64_t len) {
    unix_sock_t *s = usock_get(fd);
    if (!s || !buf) {
        return -14;
    }
    /* The destination is user memory written without going through
     * copy_to_user(), so any page still shared with a fork parent has to be
     * unshared first. */
    if (process_user_break_cow(buf, len) < 0) {
        return -14;
    }
    struct usock_passed objs[UNIX_SOCK_FD_MAX];
    uint32_t nobjs = 0;
    int64_t rc = usock_dequeue(s, (uint8_t *)buf, len, objs, &nobjs,
                               UNIX_SOCK_FD_MAX);
    for (uint32_t i = 0; i < nobjs; ++i) usock_release_passed(objs[i]);
    return rc;
}

/* msghdr layout matches glibc's struct msghdr on x86-64 (msg_iovlen /
 * msg_controllen are 8-byte). The top-level struct is dereferenced
 * directly (both callers guarantee it is mapped); msg_iov / msg_control
 * point at user memory and are bounds-limited before use. */
struct _kernel_msghdr {
    uint64_t name;
    uint32_t namelen;
    uint32_t __pad0;
    uint64_t iov;
    uint64_t iovlen;
    uint64_t control;
    uint64_t controllen;
    int32_t flags;
    int32_t __pad1;
};

/* The part of msg_control that is used: none when there is no room for a
 * single header, otherwise at most UNIX_CMSG_MAX_BYTES of it. */
static uint32_t usock_control_len(const struct _kernel_msghdr *msg) {
    if (!msg->control || msg->controllen < sizeof(struct _kernel_cmsghdr)) {
        return 0u;
    }
    return msg->controllen > UNIX_CMSG_MAX_BYTES ? UNIX_CMSG_MAX_BYTES
                                                 : (uint32_t)msg->controllen;
}

/* Every process currently holding `s`: the ones that may receive what is
 * queued on it. */
static void usock_grant_to_holders(unix_sock_t *s, int32_t file_fd, int32_t shm) {
    for (int32_t pid = 0; pid < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT; ++pid) {
        if (s->refs[pid] == 0u) continue;
        if (file_fd >= 0) (void)syscall_file_grant(file_fd, pid);
        if (shm >= 0) (void)shared_memory_grant(shm, pid);
    }
}

/* Turn one descriptor the sender named into something that can sit in a
 * queue. Returns 0 on success, -1 for a kind that cannot travel. */
static int usock_capture(int32_t global, unix_sock_t *peer,
                         struct usock_passed *out) {
    if (usock_fd_slot(global) >= 0) {
        unix_sock_t *o = usock_get(global);
        if (!o) return -1;
        spinlock_lock(&o->lock);
        ++o->inflight;
        spinlock_unlock(&o->lock);
        out->kind = USOCK_PASS_UNIX;
        out->h = usock_fd_slot(global);
        out->status_flags = 0;
        out->seals = 0;
        return 0;
    }
    if (syscall_socket_fd_in_range(global)) {
        if (syscall_socket_pass_capture(global) < 0) return -1;
        out->kind = USOCK_PASS_INET;
        out->h = global;
        out->status_flags = 0;
        out->seals = 0;
        return 0;
    }
    int32_t h = syscall_memfd_shm_handle(global);
    if (h >= 0) {
        usock_grant_to_holders(peer, -1, h);
        (void)shared_memory_addref(h);
        out->kind = USOCK_PASS_SHM;
        out->h = h;
        int32_t fl = syscall_file_get_status_flags(global);
        out->status_flags = (fl >= 0) ? (uint32_t)fl : FILE_O_RDWR_FLAG;
        int32_t seals = syscall_memfd_get_seals(global);
        out->seals = (seals > 0) ? (uint32_t)seals : 0u;
        return 0;
    }
    if (syscall_file_get_status_flags(global) >= 0 || syscall_file_is_dir(global)) {
        /* The message holds the slot itself until it is received or thrown
         * away (syscall_file_pass_hold()), and only the process that receives
         * it becomes an owner. It used to be granted to every holder of the
         * receiving endpoint at send time instead, which kept each region
         * Chromium passed alive in processes that never received it -- a
         * /dev/shm file stays allocated while anyone owns a descriptor. */
        if (syscall_file_pass_hold(global) < 0) return -1;
        out->kind = USOCK_PASS_FILE;
        out->h = global;
        out->status_flags = 0;
        out->seals = 0;
        return 0;
    }
    return -1;
}

int64_t unix_socket_sendmsg(int32_t fd, uint64_t msg_ptr) {
    struct _kernel_msghdr *msg = (void*)(uintptr_t)msg_ptr;
    if (!msg) return -14;
    unix_sock_t *s = usock_get(fd);
    if (!s || !s->connected) return -107; /* ENOTCONN */
    unix_sock_t *peer = usock_get(s->peer_fd);
    if (!peer) return -32;

    /* ---- SCM_RIGHTS: capture each named descriptor ---- */
    struct usock_passed objs[UNIX_SOCK_FD_MAX];
    uint32_t nobjs = 0;
    uint32_t send_ctl = usock_control_len(msg);
    if (send_ctl != 0u) {
        uint8_t *cdata = (uint8_t*)(uintptr_t)msg->control;
        uint32_t offset = 0;
        while (offset + sizeof(struct _kernel_cmsghdr) <= send_ctl) {
            struct _kernel_cmsghdr *cmsg = (struct _kernel_cmsghdr *)(cdata + offset);
            uint32_t clen = cmsg->cmsg_len;
            if (clen < sizeof(struct _kernel_cmsghdr) ||
                offset + clen > send_ctl) break;
            if (cmsg->cmsg_level == 1 && cmsg->cmsg_type == SCM_RIGHTS) {
                int32_t *fds = (int32_t *)(cdata + offset + sizeof(struct _kernel_cmsghdr));
                int num_fds = (int)((clen - sizeof(struct _kernel_cmsghdr)) / sizeof(int32_t));
                for (int i = 0; i < num_fds && nobjs < UNIX_SOCK_FD_MAX; i++) {
                    int32_t global = g_usock_resolve ? g_usock_resolve(fds[i]) : fds[i];
                    if (global < 0) {
                        for (uint32_t k = 0; k < nobjs; ++k) usock_release_passed(objs[k]);
                        return -9; /* EBADF, as Linux reports a bad fd here */
                    }
                    if (usock_capture(global, peer, &objs[nobjs]) == 0) {
                        ++nobjs;
                    }
                }
            }
            offset += (clen + 7u) & ~7u;
        }
    }

    /* ---- payload ---- */
    struct { uint64_t base; uint64_t len; } *iov = (void*)(uintptr_t)msg->iov;
    uint64_t iovn = (iov && msg->iovlen > 0) ?
                    (msg->iovlen > UNIX_IOV_MAX ? UNIX_IOV_MAX : msg->iovlen) : 0;

    if (peer->seqpacket) {
        /* One message: gather the iovecs first so it is queued whole. */
        uint64_t total = 0;
        for (uint32_t i = 0; i < iovn; i++) total += iov[i].len;
        if (total > UNIX_SOCK_BUF_SIZE) {
            for (uint32_t k = 0; k < nobjs; ++k) usock_release_passed(objs[k]);
            return -90;
        }
        uint8_t *gather = total ? (uint8_t *)malloc((size_t)total) : NULL;
        if (total && !gather) {
            for (uint32_t k = 0; k < nobjs; ++k) usock_release_passed(objs[k]);
            return -12;
        }
        uint64_t off = 0;
        for (uint32_t i = 0; i < iovn; i++) {
            if (iov[i].len == 0) continue;
            memcpy(gather + off, (const void *)(uintptr_t)iov[i].base, iov[i].len);
            off += iov[i].len;
        }
        int64_t rc = usock_enqueue(s, gather, total, objs, nobjs);
        free(gather);
        if (rc == -11) {
            /* Nothing was taken; the caller will retry with the same fds. */
            for (uint32_t k = 0; k < nobjs; ++k) usock_release_passed(objs[k]);
        }
        return rc;
    }

    /* Stream: descriptors ride with the first chunk. */
    int64_t total = 0;
    int first = 1;
    for (uint32_t i = 0; i < iovn; i++) {
        if (iov[i].len == 0) continue;
        int64_t r = usock_enqueue(s, (const uint8_t *)(uintptr_t)iov[i].base,
                                  iov[i].len, first ? objs : NULL,
                                  first ? nobjs : 0u);
        if (r < 0) {
            /* -11 took nothing, descriptors included; the other errors
             * released them inside usock_enqueue(). */
            if (first && r == -11) {
                for (uint32_t k = 0; k < nobjs; ++k) usock_release_passed(objs[k]);
            }
            return total > 0 ? total : r;
        }
        first = 0;
        total += r;
        if ((uint64_t)r < iov[i].len) break; /* ring full: partial */
    }
    if (first && nobjs != 0u) {
        /* Descriptors with no payload at all. */
        int64_t r = usock_enqueue(s, NULL, 0, objs, nobjs);
        if (r == -11) {
            for (uint32_t k = 0; k < nobjs; ++k) usock_release_passed(objs[k]);
        }
        if (r < 0) return r;
    }
    return total;
}

/* A received descriptor becomes an open descriptor of the receiver. Returns
 * the kernel-global number, or -1. */
static int32_t usock_adopt(struct usock_passed p) {
    int32_t self = process_get_current_pid();
    if (p.kind == USOCK_PASS_SHM) {
        int32_t g = syscall_memfd_install_shm(p.h, p.status_flags);
        if (g < 0) {
            (void)shared_memory_release(p.h);
        } else if (p.seals != 0u) {
            /* A new object has no seals yet, F_SEAL_SEAL included, so this
             * cannot be refused. */
            (void)syscall_memfd_add_seals(g, p.seals);
        }
        return g;
    }
    if (p.kind == USOCK_PASS_UNIX) {
        if (p.h < 0 || p.h >= UNIX_SOCK_MAX) return -1;
        unix_sock_t *o = &g_usocks[p.h];
        spinlock_lock(&o->lock);
        int ok = o->used;
        if (ok) {
            usock_owner_set(o, self);
            if (o->inflight > 0u) --o->inflight;
        }
        spinlock_unlock(&o->lock);
        return ok ? usock_slot_fd(p.h) : -1;
    }
    if (p.kind == USOCK_PASS_INET) {
        int32_t g = syscall_socket_pass_adopt(p.h);
        return g >= 0 ? g : -1;
    }
    /* FILE: the message's hold becomes the receiver's claim. */
    const int32_t g = syscall_file_pass_adopt(p.h, self);
    return g >= 0 ? g : -1;
}

int64_t unix_socket_recvmsg(int32_t fd, uint64_t msg_ptr) {
    struct _kernel_msghdr *msg = (void*)(uintptr_t)msg_ptr;
    if (!msg) return -14;
    unix_sock_t *s = usock_get(fd);
    if (!s) return -9;

    struct { uint64_t base; uint64_t len; } *iov = (void*)(uintptr_t)msg->iov;
    uint64_t iovn = (iov && msg->iovlen > 0) ?
                    (msg->iovlen > UNIX_IOV_MAX ? UNIX_IOV_MAX : msg->iovlen) : 0;
    uint64_t want = 0;
    for (uint32_t i = 0; i < iovn; i++) want += iov[i].len;

    /* Everything written below is user memory, some of it perhaps still
     * shared with a fork parent. Unshared before a message is taken: when
     * there is no memory for that, nothing has been lost yet. */
    uint32_t recv_ctl = usock_control_len(msg);
    uint64_t unshared = 0;
    int writable = process_user_break_cow(msg, sizeof(*msg)) == 0 &&
                   (msg->name == 0u ||
                    process_user_break_cow((void *)(uintptr_t)msg->name,
                                           msg->namelen < 128u ? msg->namelen : 128u) == 0) &&
                   (recv_ctl == 0u ||
                    process_user_break_cow((void *)(uintptr_t)msg->control,
                                           recv_ctl) == 0);
    for (uint32_t i = 0; writable && i < iovn && unshared < UNIX_SOCK_BUF_SIZE; i++) {
        uint64_t n = iov[i].len;
        if (n > UNIX_SOCK_BUF_SIZE - unshared) n = UNIX_SOCK_BUF_SIZE - unshared;
        writable = process_user_break_cow((void *)(uintptr_t)iov[i].base, n) == 0;
        unshared += n;
    }
    if (!writable) return -14;

    /* Read into a bounce buffer, then scatter: a message must be taken in one
     * dequeue so its boundary and its descriptors stay together. */
    uint64_t cap = want < UNIX_SOCK_BUF_SIZE ? want : UNIX_SOCK_BUF_SIZE;
    uint8_t *bounce = cap ? (uint8_t *)malloc((size_t)cap) : NULL;
    if (cap && !bounce) return -12;

    uint32_t ctl_room = 0;
    if (recv_ctl != 0u) {
        ctl_room = (recv_ctl - (uint32_t)sizeof(struct _kernel_cmsghdr)) /
                   (uint32_t)sizeof(int32_t);
    }
    struct usock_passed objs[UNIX_SOCK_FD_MAX];
    uint32_t nobjs = 0;
    const uint32_t front_len = s->netlink ? usock_front_len(s) : 0u;
    int64_t rc = usock_dequeue(s, bounce, cap, objs, &nobjs,
                               ctl_room < UNIX_SOCK_FD_MAX ? ctl_room : UNIX_SOCK_FD_MAX);
    if (rc < 0) {
        free(bounce);
        return rc;
    }
    if (s->netlink) {
        /* The sender is the kernel: sockaddr_nl { AF_NETLINK, 0, pid 0,
         * groups 0 }. glibc's netlink reader skips any reply whose nl_pid
         * is not 0 -- and reads it from msg_name whether written or not. */
        if (msg->name != 0u && msg->namelen >= 12u) {
            uint8_t nl[12] = { 16, 0 };
            memcpy((void *)(uintptr_t)msg->name, nl, sizeof(nl));
            msg->namelen = 12u;
        } else {
            msg->namelen = 0u;
        }
        msg->flags = (front_len > cap) ? 0x20 /* MSG_TRUNC */ : 0;
    }
    uint64_t off = 0;
    for (uint32_t i = 0; i < iovn && off < (uint64_t)rc; i++) {
        uint64_t n = iov[i].len;
        if (n > (uint64_t)rc - off) n = (uint64_t)rc - off;
        if (n == 0) continue;
        memcpy((void *)(uintptr_t)iov[i].base, bounce + off, n);
        off += n;
    }
    free(bounce);

    if (recv_ctl != 0u) {
        uint8_t *ctl = (uint8_t *)(uintptr_t)msg->control;
        uint32_t room = recv_ctl;
        uint32_t used = 0;

        /* SCM_CREDENTIALS first, when the receiver asked for it. Linux
         * synthesises this one itself rather than carrying it from the
         * sender's control buffer, and so do we: the identity reported is
         * whoever last wrote into this endpoint. */
        if (s->passcred) {
            uint32_t need = (uint32_t)sizeof(struct _kernel_cmsghdr) +
                            3u * (uint32_t)sizeof(uint32_t);
            if (room - used >= need) {
                struct _kernel_cmsghdr *cmsg =
                    (struct _kernel_cmsghdr *)(uintptr_t)(ctl + used);
                uint32_t *cred = (uint32_t *)(ctl + used +
                                              sizeof(struct _kernel_cmsghdr));
                int32_t sender = s->last_sender_pid;
                if (sender < 0) {
                    unix_sock_t *peer = s->connected ? usock_get(s->peer_fd) : NULL;
                    sender = peer ? peer->owner_pid : s->owner_pid;
                }
                cmsg->cmsg_len = need;
                cmsg->__pad1 = 0;
                cmsg->cmsg_level = 1; /* SOL_SOCKET */
                cmsg->cmsg_type = SCM_CREDENTIALS;
                uint32_t su = 0, sg = 0;
                (void)process_get_credentials(sender, &su, &sg);
                cred[0] = (uint32_t)process_pid_as_seen_by_current(sender);
                cred[1] = su;
                cred[2] = sg;
                used += UNIX_CMSG_ALIGN(need);
            }
        }

        uint32_t written = 0;
        if (nobjs != 0u && room > used + (uint32_t)sizeof(struct _kernel_cmsghdr)) {
            uint32_t max_fds = (room - used - (uint32_t)sizeof(struct _kernel_cmsghdr)) /
                               (uint32_t)sizeof(int32_t);
            int32_t *out = (int32_t *)(ctl + used + sizeof(struct _kernel_cmsghdr));
            for (uint32_t i = 0; i < nobjs; ++i) {
                if (written >= max_fds) {
                    usock_release_passed(objs[i]);
                    continue;
                }
                int32_t g = usock_adopt(objs[i]);
                if (g < 0) {
                    continue;
                }
                int32_t u = g_usock_install ? g_usock_install(g) : g;
                if (u < 0) {
                    /* No number for it in the receiver's table: give back
                     * the reference usock_adopt() just took, or the
                     * endpoint outlives every descriptor that names it. */
                    if (objs[i].kind == USOCK_PASS_UNIX) {
                        (void)unix_socket_close(g);
                    }
                    continue;
                }
                out[written++] = u;
            }
            if (written > 0) {
                struct _kernel_cmsghdr *cmsg =
                    (struct _kernel_cmsghdr *)(uintptr_t)(ctl + used);
                cmsg->cmsg_len = (uint32_t)sizeof(struct _kernel_cmsghdr) +
                                 written * (uint32_t)sizeof(int32_t);
                cmsg->__pad1 = 0;
                cmsg->cmsg_level = 1;
                cmsg->cmsg_type = SCM_RIGHTS;
                used += UNIX_CMSG_ALIGN(cmsg->cmsg_len);
            }
        } else {
            for (uint32_t i = 0; i < nobjs; ++i) usock_release_passed(objs[i]);
        }
        msg->controllen = used;
    } else {
        for (uint32_t i = 0; i < nobjs; ++i) usock_release_passed(objs[i]);
        if (msg->control) msg->controllen = 0;
    }
    return rc;
}

int64_t unix_socket_close(int32_t fd) {
    unix_sock_t *s = usock_get(fd);
    if (!s) return -9;
    /* Drop this process's reference; the endpoint only dies with the last
     * one. A caller that never held it closes nothing and is told so quietly
     * rather than with EBADF: glibc's closefrom() fallback walks every
     * descriptor number up to RLIMIT_NOFILE and closes it, and an error there
     * would be reported as a failure to spawn. */
    int32_t caller = process_get_current_pid();
    if (!usock_owner_test(s, caller)) {
        return 0;
    }
    usock_owner_clear(s, caller);
    if (!usock_alive(s)) {
        usock_destroy(s);
    }
    return 0;
}

/* POSIX: a forked child starts out holding every descriptor its parent held.
 * Called from process_fork() beside syscall_file_fork_inherit(). */
void unix_socket_fork_inherit(int32_t parent_pid, int32_t child_pid) {
    if (!g_usock_init_done) return;
    if (parent_pid < 0 || parent_pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT ||
        child_pid < 0 || child_pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        return;
    }
    for (int i = 0; i < UNIX_SOCK_MAX; i++) {
        if (g_usocks[i].used) {
            g_usocks[i].refs[child_pid] = g_usocks[i].refs[parent_pid];
        }
    }
}

/* Release every AF_UNIX socket held by an exiting process. Without this the
 * global table leaks a slot per socket per exited process -- which is
 * exactly what made a later Xorg's socket() fail ("Unable to open socket").
 * Called from process exit alongside syscall_socket_close_all_for_pid(). */
void unix_socket_close_all_for_pid(int32_t pid) {
    if (!g_usock_init_done) return;
    if (pid < 0 || pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) return;
    for (int i = 0; i < UNIX_SOCK_MAX; i++) {
        if (g_usocks[i].used && g_usocks[i].refs[pid] != 0u) {
            g_usocks[i].refs[pid] = 0u;
            if (!usock_alive(&g_usocks[i])) {
                usock_destroy(&g_usocks[i]);
            }
        }
    }
}

int64_t unix_socket_pair_typed(int32_t type, int32_t out_fds[2]) {
    if (!out_fds) return -14;
    int64_t fd1 = unix_socket_create(type);
    if (fd1 < 0) return fd1;
    int64_t fd2 = unix_socket_create(type);
    if (fd2 < 0) {
        (void)unix_socket_close((int32_t)fd1);
        return fd2;
    }
    unix_sock_t *s1 = usock_get((int32_t)fd1);
    unix_sock_t *s2 = usock_get((int32_t)fd2);
    if (!s1 || !s2) {
        (void)unix_socket_close((int32_t)fd1);
        (void)unix_socket_close((int32_t)fd2);
        return -22;
    }
    s1->connected = 1;
    s1->peer_fd = (int32_t)fd2;
    s2->connected = 1;
    s2->peer_fd = (int32_t)fd1;
    out_fds[0] = (int32_t)fd1;
    out_fds[1] = (int32_t)fd2;
    return 0;
}

int64_t unix_socket_pair(int32_t out_fds[2]) {
    return unix_socket_pair_typed(1, out_fds);
}

int unix_socket_fd_in_range(int32_t fd) {
    return usock_fd_slot(fd) >= 0;
}

int unix_socket_set_nonblock(int32_t fd, int on)
{
    unix_sock_t *s = usock_get(fd);
    if (!s) return -14;
    s->nonblock = on ? 1u : 0u;
    return 0;
}

int unix_socket_exists(int32_t fd)
{
    return usock_get(fd) != NULL;
}

int unix_socket_is_nonblock(int32_t fd)
{
    unix_sock_t *s = usock_get(fd);
    return (s && s->nonblock) ? 1 : 0;
}

uint32_t unix_socket_rx_seq(int32_t fd)
{
    unix_sock_t *s = usock_get(fd);
    if (!s) {
        return 0u;
    }
    spinlock_lock(&s->lock);
    uint32_t seq = s->rx_seq;
    spinlock_unlock(&s->lock);
    return seq;
}

int64_t unix_socket_available(int32_t fd) {
    unix_sock_t *s = usock_get(fd);
    if (!s) return -9; /* EBADF */
    spinlock_lock(&s->lock);
    int64_t n;
    if (s->seqpacket) {
        /* SIOCINQ on a message socket: the size of the next message. */
        uint32_t mlen = 0, mfds = 0;
        n = usock_front_msg(s, &mlen, &mfds) ? (int64_t)mlen : 0;
    } else {
        n = (int64_t)((s->buf_head + UNIX_SOCK_BUF_SIZE - s->buf_tail) %
                      UNIX_SOCK_BUF_SIZE);
    }
    spinlock_unlock(&s->lock);
    return n;
}

uint32_t unix_socket_poll(int32_t fd, uint32_t events) {
    unix_sock_t *s = usock_get(fd);
    if (!s) return 0x8u; /* EPOLLERR */
    uint32_t r = 0;
    if ((events & 0x1u) != 0u) {          /* POLLIN: bytes buffered, or a
                                           * pending SCM_RIGHTS transfer */
        spinlock_lock(&s->lock);
        int has = (s->buf_tail != s->buf_head) || (s->fds_tail != s->fds_head) ||
                  (s->seqpacket && s->msg_tail != s->msg_head);
        spinlock_unlock(&s->lock);
        /* A listening socket is readable while a connection is waiting to be
         * accept()ed, whether or not the client has written anything yet
         * (wineserver's clients wait for the server to speak first). */
        if (has || __atomic_load_n(&s->backlog_count, __ATOMIC_ACQUIRE) != 0u) {
            r |= 0x1u;
        }
    }
    if ((events & 0x4u) != 0u) {          /* POLLOUT: approximate as always
                                           * writable (ring is large) */
        unix_sock_t *peer = s->connected ? usock_get(s->peer_fd) : NULL;
        if (peer) r |= 0x4u;
        else if (!s->connected) r |= 0x4u; /* listening/unconnected: harmless */
    }
    if (s->connected) {
        unix_sock_t *peer = usock_get(s->peer_fd);
        if (!peer) {
            /* Peer gone: a read returns end-of-file at once, so the socket
             * is readable as well as hung up -- Linux's unix_poll() reports
             * EPOLLIN | EPOLLRDHUP | EPOLLHUP. HUP alone was invisible to a
             * reader that only acts on POLLIN: Chromium's zygote polls its
             * browser socket for POLLIN, never saw the EOF that tells it the
             * browser has gone, and spun on poll() at 100% CPU after every
             * Chromium window was closed. */
            r |= 0x10u;                               /* EPOLLHUP */
            if ((events & 0x1u) != 0u) r |= 0x1u;     /* EPOLLIN */
            if ((events & 0x2000u) != 0u) r |= 0x2000u; /* EPOLLRDHUP */
        }
    }
    return r;
}
