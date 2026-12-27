#include "UnixSocket.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Process/ProcessHandle.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Memory/SharedMemory.h"
#include "Core/Syscall/Syscall_File.h"
#include "Core/Syscall/Syscall_Socket.h"
#include "Core/Timer/Timer.h"
#include "Core/Syscall/Poll_Wait.h"
#include "Core/Usercopy/Usercopy.h"
#include "Kernel/Config.h"
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define UNIX_SOCK_FD_MAX 64

#define UNIX_SOCK_MSG_MAX 128

#define UNIX_CMSG_MAX_BYTES 4096u
#define UNIX_IOV_MAX 64u
#define FILE_O_RDWR_FLAG 0x0002u
#define SCM_CREDENTIALS 2

#define UNIX_CMSG_ALIGN(n) (((n) + 7u) & ~7u)

struct _kernel_cmsghdr {
    uint32_t cmsg_len;
    uint32_t __pad1;
    int32_t cmsg_level;
    int32_t cmsg_type;
};

enum { USOCK_PASS_SHM = 1, USOCK_PASS_UNIX = 2, USOCK_PASS_FILE = 3,
       USOCK_PASS_INET = 4 };
struct usock_passed {
    uint8_t kind;
    int32_t h;

    uint32_t status_flags;

    uint32_t seals;

    uint32_t at;
};

#define USOCK_DATAGRAMS 2
#define USOCK_STREAM_FREE_MIN  (UNIX_SOCK_BUF_SIZE / 4u)
#define USOCK_MESSAGE_FREE_MIN (UNIX_SOCK_BUF_SIZE / 2u)

struct usock_message {
    uint32_t len;
    uint16_t nfds;
    int32_t sender_pid;
    char *from;
};

typedef struct {
    uint8_t used;
    uint16_t slot;
    uint8_t listening;
    uint8_t connected;

    uint8_t nonblock;

    uint8_t passcred;
    uint8_t pass_process;

    int32_t last_sender_pid;

    int32_t owner_pid;
    uint32_t owner_uid;
    uint8_t refs[OS_CONFIG_PROCESS_MAX_COUNT];

    uint16_t inflight;

    uint8_t seqpacket;
    uint8_t type;
    uint8_t read_shut;
    uint8_t write_shut;
    uint32_t receive_timeout_ms;
    uint32_t send_timeout_ms;

    uint8_t dying;

    uint8_t netlink;
    uint32_t nl_portid;
    uint32_t nl_groups;

    uint8_t embryo;
    int32_t listener_fd;
    uint32_t backlog_seq;

    uint32_t backlog_count, backlog_next;

    uint8_t low_only;
    uint8_t accepted;
    uint8_t name_gone;

    int32_t peer_fd;
    char path[UNIX_SOCK_PATH_MAX];
    uint8_t *buf;
    uint32_t buf_head, buf_tail;
    struct usock_message msgs[UNIX_SOCK_MSG_MAX];
    uint32_t msg_head, msg_tail;

    uint32_t rx_seq;

    uint32_t in_pos, out_pos;

    struct usock_passed fd_queue[UNIX_SOCK_FD_MAX];
    uint32_t fds_head, fds_tail;
    spinlock_t lock;
} unix_sock_t;

#define USOCK_CHUNK 16
static unix_sock_t *g_usock_chunks[UNIX_SOCK_MAX / USOCK_CHUNK];
static unix_sock_t g_usock_absent;
_Static_assert(UNIX_SOCK_MAX % USOCK_CHUNK == 0, "whole chunks");

static inline unix_sock_t *usock_at(int slot)
{
    unix_sock_t *chunk = __atomic_load_n(&g_usock_chunks[slot / USOCK_CHUNK], __ATOMIC_ACQUIRE);
    return chunk != NULL ? &chunk[slot % USOCK_CHUNK] : &g_usock_absent;
}
static int g_usock_init_done = 0;
static int64_t (*g_netlink_handler)(int32_t fd, uint32_t portid,
                                    const uint8_t *data, uint64_t len);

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

static int usock_alive(const unix_sock_t *s) {
    if (s->inflight != 0u || s->embryo) return 1;
    for (uint32_t i = 0; i < OS_CONFIG_PROCESS_MAX_COUNT; ++i) {
        if (s->refs[i] != 0u) return 1;
    }
    return 0;
}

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
    return usock_slot_fd((int)s->slot);
}

static unix_sock_t *usock_get(int32_t fd) {
    int idx = usock_fd_slot(fd);
    if (idx < 0) return NULL;
    return usock_at(idx)->used ? usock_at(idx) : NULL;
}

static int32_t (*g_usock_resolve)(int32_t fd);
static int32_t (*g_usock_install)(int32_t global, bool cloexec);

void unix_socket_set_fd_hooks(int32_t (*resolve)(int32_t fd),
                              int32_t (*install)(int32_t global, bool cloexec)) {
    g_usock_resolve = resolve;
    g_usock_install = install;
}

static int64_t (*g_usock_give_process)(int32_t handle, bool thread);

void unix_socket_set_process_hook(int64_t (*give)(int32_t handle, bool thread)) {
    g_usock_give_process = give;
}

static void usock_destroy(unix_sock_t *s);

static void usock_release_passed(struct usock_passed p) {
    if (p.kind == USOCK_PASS_SHM) {
        if (p.h >= 0) (void)shared_memory_release(p.h);
    } else if (p.kind == USOCK_PASS_UNIX) {
        if (p.h >= 0 && p.h < UNIX_SOCK_MAX) {
            unix_sock_t *o = usock_at(p.h);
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
    for (; s->msg_tail != s->msg_head; s->msg_tail = (s->msg_tail + 1u) % UNIX_SOCK_MSG_MAX) {
        free(s->msgs[s->msg_tail].from);
        s->msgs[s->msg_tail].from = NULL;
    }

    while (was_listening) {
        unix_sock_t *waiting = NULL;
        uint64_t bflags = usock_table_lock();
        s->listening = 0;
        for (int i = 0; s->backlog_count != 0u && i < UNIX_SOCK_MAX; i++) {
            unix_sock_t *o = usock_at(i);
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

    uint64_t flags = usock_table_lock();
    for (int i = 0; i < UNIX_SOCK_MAX; i++) {
        unix_sock_t *o = usock_at(i);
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

    poll_wait_notify();
}

int64_t unix_socket_path_listening(const char *path) {
    if (!g_usock_init_done) unix_socket_init();
    if (path == NULL) return 0;
    size_t clen = 0; while (path[clen]) clen++;
    for (int i = 0; i < UNIX_SOCK_MAX; i++) {
        if (!usock_at(i)->used || !usock_at(i)->listening) continue;
        size_t plen = 0; while (usock_at(i)->path[plen]) plen++;
        if (plen == clen && memcmp(usock_at(i)->path, path, plen) == 0) return 1;
    }
    return 0;
}

static uint32_t usock_ring_used(const unix_sock_t *s) {
    return (s->buf_head + UNIX_SOCK_BUF_SIZE - s->buf_tail) % UNIX_SOCK_BUF_SIZE;
}

extern void serial_write_string(const char *str);
static uint64_t g_usock_report_last_ns;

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

static void usock_report_table(const char *why, int rate_limited) {
    const uint64_t now = timer_monotonic_ns();
    if (rate_limited) {
        const uint64_t last = __atomic_load_n(&g_usock_report_last_ns, __ATOMIC_RELAXED);
        if (last != 0u && now - last < 10000000000ull) return;
        __atomic_store_n(&g_usock_report_last_ns, now, __ATOMIC_RELAXED);
    }

    uint32_t used = 0, gone = 0, mismatched = 0, inflight_only = 0;
    for (int i = 0; i < UNIX_SOCK_MAX; i++) {
        const unix_sock_t *s = usock_at(i);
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
        const unix_sock_t *s = usock_at(i);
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

static unix_sock_t *usock_take_slot_locked(int32_t type, int low_only,
                                           uint8_t *buf) {
    const int candidates = low_only ? UNIX_SOCK_LOW_MAX : UNIX_SOCK_MAX;
    for (int n = 0; n < candidates; n++) {
        const int i = low_only ? n : (n + UNIX_SOCK_LOW_MAX) % UNIX_SOCK_MAX;
        unix_sock_t *s = usock_at(i);
        if (s->used) continue;
        if (s == &g_usock_absent) {
            unix_sock_t *chunk = (unix_sock_t *)calloc(USOCK_CHUNK, sizeof(*chunk));
            if (chunk == NULL) continue;
            __atomic_store_n(&g_usock_chunks[i / USOCK_CHUNK], chunk, __ATOMIC_RELEASE);
            s = &chunk[i % USOCK_CHUNK];
        }
        memset(s, 0, sizeof(*s));
        s->slot = (uint16_t)i;
        spinlock_init(&s->lock);
        s->buf = buf;
        s->peer_fd = -1;
        s->listener_fd = -1;
        s->last_sender_pid = -1;
        s->low_only = low_only ? 1u : 0u;

        s->seqpacket = ((type & 0xF) == 2 || (type & 0xF) == 5) ? 1u : 0u;
        s->type = (uint8_t)(type & 0xF);
        s->used = 1;
        return s;
    }
    return NULL;
}

static uint32_t usock_new_high_locked(void) {
    uint32_t in_use = 0;
    for (int k = 0; k < UNIX_SOCK_MAX; k++) in_use += usock_at(k)->used;
    if (in_use <= g_usock_high_water) return 0;
    g_usock_high_water = in_use;
    return (in_use % (UNIX_SOCK_MAX / 16u)) == 0u ? in_use : 0u;
}

static void usock_report_high(uint32_t in_use) {
    if (in_use == 0u) return;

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
        return -23;
    }
    s->owner_pid = process_get_current_pid();
    s->owner_uid = process_access_uid(s->owner_pid);
    usock_owner_set(s, s->owner_pid);
    const uint32_t high = usock_new_high_locked();
    usock_table_unlock(flags);
    usock_report_high(high);
    return usock_fd_of(s);
}

int32_t unix_socket_next_open_fd(int32_t pid, int32_t after) {
    if (!g_usock_init_done) unix_socket_init();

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
        if (usock_at(i)->used && usock_owner_test(usock_at(i), pid)) {
            return usock_slot_fd(i);
        }
    }
    return -1;
}

int unix_socket_set_passcred(int32_t fd, int on) {
    unix_sock_t *s = usock_get(fd);
    if (!s) return -1;
    s->passcred = on ? 1u : 0u;
    return 0;
}

int unix_socket_set_pass_process(int32_t fd, int on) {
    unix_sock_t *s = usock_get(fd);
    if (!s) return -1;
    s->pass_process = on ? 1u : 0u;
    return 0;
}

bool unix_socket_share(int32_t fd, int32_t from, int32_t to) {
    const uint64_t flags = usock_table_lock();
    unix_sock_t *s = usock_get(fd);
    const bool shared = s != NULL && usock_owner_test(s, from);
    if (shared) usock_owner_set(s, to);
    usock_table_unlock(flags);
    return shared;
}

int64_t unix_socket_peer_uid(int32_t fd)
{
    int64_t uid = -107;
    const uint64_t flags = usock_table_lock();
    const unix_sock_t *s = usock_get(fd);
    const unix_sock_t *peer = s != NULL && s->connected ? usock_get(s->peer_fd) : NULL;
    if (peer != NULL) uid = (int64_t)peer->owner_uid;
    usock_table_unlock(flags);
    return uid;
}

int unix_socket_is_mine(int32_t fd)
{
    const unix_sock_t *s = usock_get(fd);
    return s != NULL && usock_owner_test(s, process_get_current_pid());
}

int unix_socket_peer_pid(int32_t fd, int32_t *pid_out) {
    unix_sock_t *s = usock_get(fd);
    if (!s || !pid_out) return -1;
    unix_sock_t *peer = s->connected ? usock_get(s->peer_fd) : NULL;
    *pid_out = peer ? peer->owner_pid : 0;
    return 0;
}

static unix_sock_t *usock_find_bound(const char *path) {
    for (int i = 0; path[0] != '\0' && i < UNIX_SOCK_MAX; i++) {
        unix_sock_t *s = usock_at(i);
        if (s->used && !s->dying && !s->accepted && !s->name_gone && strcmp(s->path, path) == 0) {
            return s;
        }
    }
    return NULL;
}

int64_t unix_socket_bind(int32_t fd, const char *path, bool exclusive) {
    unix_sock_t *s = usock_get(fd);
    if (!s || !path) return -14;
    if (strlen(path) >= UNIX_SOCK_PATH_MAX) return -36;
    int64_t rc = 0;
    const uint64_t flags = usock_table_lock();
    if (exclusive && s->path[0] != '\0') {
        rc = -22;
    } else if (exclusive && usock_find_bound(path) != NULL) {
        rc = -98;
    } else {
        (void)strcpy(s->path, path);
        s->name_gone = 0;
    }
    usock_table_unlock(flags);
    return rc;
}

bool unix_socket_forget_path(const char *path) {
    const uint64_t flags = usock_table_lock();
    unix_sock_t *s = usock_find_bound(path);
    if (s != NULL) s->name_gone = 1;
    usock_table_unlock(flags);
    return s != NULL;
}

void unix_socket_rename_path(const char *from, const char *to) {
    if (strlen(to) >= UNIX_SOCK_PATH_MAX) return;
    const uint64_t flags = usock_table_lock();
    unix_sock_t *replaced = usock_find_bound(to);
    unix_sock_t *moved = usock_find_bound(from);
    if (replaced != NULL && replaced != moved) replaced->name_gone = 1;
    if (moved != NULL) (void)strcpy(moved->path, to);
    usock_table_unlock(flags);
}

bool unix_socket_name(int32_t fd, int peer, char *out, uint32_t capacity) {
    bool named = false;
    const uint64_t flags = usock_table_lock();
    const unix_sock_t *s = usock_get(fd);
    if (s != NULL && peer != 0) {
        s = s->connected ? usock_get(s->peer_fd) : NULL;
    }
    if (s != NULL && s->path[0] != '\0' && strlen(s->path) < capacity) {
        (void)strcpy(out, s->path);
        named = true;
    }
    usock_table_unlock(flags);
    return named;
}

int unix_socket_path_bound(const char *path) {
    if (path == NULL || path[0] != '/') return 0;
    const uint64_t flags = usock_table_lock();
    const int bound = usock_find_bound(path) != NULL;
    usock_table_unlock(flags);
    return bound;
}

int64_t unix_socket_listen(int32_t fd, int32_t backlog) {
    (void)backlog;
    unix_sock_t *s = usock_get(fd);
    if (!s) return -9;
    s->listening = 1;
    return 0;
}

int64_t unix_socket_accept(int32_t fd) {
    unix_sock_t *s = usock_get(fd);
    if (!s || !s->listening) return -22;
    const int32_t pid = process_get_current_pid();
    unix_sock_t *oldest = NULL;
    uint64_t flags = usock_table_lock();
    for (int i = 0; s->backlog_count != 0u && i < UNIX_SOCK_MAX; i++) {
        unix_sock_t *o = usock_at(i);
        if (!o->used || !o->embryo || o->listener_fd != fd) continue;
        if (oldest == NULL ||
            (int32_t)(o->backlog_seq - oldest->backlog_seq) < 0) {
            oldest = o;
        }
    }
    if (oldest != NULL) {

        usock_owner_set(oldest, pid);
        oldest->owner_pid = pid;
        oldest->owner_uid = process_access_uid(pid);
        oldest->embryo = 0;
        oldest->listener_fd = -1;
        --s->backlog_count;
    }
    usock_table_unlock(flags);
    return oldest != NULL ? usock_fd_of(oldest) : -11;
}

static int64_t usock_connect_datagrams(unix_sock_t *s, const char *path) {
    int64_t rc = 0;
    const uint64_t flags = usock_table_lock();
    const unix_sock_t *peer = path != NULL ? usock_find_bound(path) : NULL;
    if (path != NULL && peer == NULL) {
        rc = -111;
    } else if (peer != NULL && peer->type != USOCK_DATAGRAMS) {
        rc = -91;
    } else if (peer != NULL && peer->connected && peer->peer_fd >= 0 &&
               peer->peer_fd != usock_fd_of(s)) {
        rc = -1;
    } else {
        s->peer_fd = peer != NULL ? usock_fd_of(peer) : -1;
        s->connected = peer != NULL ? 1u : 0u;
    }
    usock_table_unlock(flags);
    if (rc == 0) poll_wait_notify();
    return rc;
}

int64_t unix_socket_connect(int32_t fd, const char *path) {
    unix_sock_t *s = usock_get(fd);
    if (s != NULL && s->type == USOCK_DATAGRAMS) return usock_connect_datagrams(s, path);
    if (!s || !path) return -14;

    if (path[0] == '\0') return -111;
    const size_t clen = strlen(path);
    uint8_t *buf = (uint8_t *)malloc(UNIX_SOCK_BUF_SIZE);
    if (buf == NULL) return -12;

    int64_t rc = -111;
    uint32_t high = 0;
    uint64_t flags = usock_table_lock();
    if (!s->used || s->dying) {
        rc = -9;
    } else if (s->connected || s->listening) {
        rc = s->connected ? -106   : -22;
    } else if (usock_find_bound(path) != NULL && usock_find_bound(path)->type != s->type) {
        rc = -91;
    } else {
        for (int i = 0; i < UNIX_SOCK_MAX; i++) {
            unix_sock_t *l = usock_at(i);
            if (!l->used || l->dying || !l->listening || l->name_gone ||
                strlen(l->path) != clen || memcmp(l->path, path, clen) != 0) {
                continue;
            }
            unix_sock_t *end = usock_take_slot_locked(l->seqpacket ? 5 : 1,
                                                      l->low_only, buf);
            if (end == NULL) {
                rc = -23;
                break;
            }
            buf = NULL;

            end->owner_pid = l->owner_pid;
            end->owner_uid = l->owner_uid;
            end->connected = 1;
            end->accepted = 1;
            memcpy(end->path, l->path, sizeof(end->path));
            end->peer_fd = fd;
            end->listener_fd = usock_slot_fd(i);
            end->backlog_seq = l->backlog_next++;
            end->embryo = 1;
            ++l->backlog_count;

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

    poll_wait_notify();
    return 0;
}

static int64_t usock_peer_for(unix_sock_t *s, const char *to, unix_sock_t **out) {
    int64_t rc = 0;
    *out = NULL;
    if (s->netlink) return 0;
    if (s->type != USOCK_DATAGRAMS && to != NULL && s->type == 1u) {
        return s->connected ? -106 : -95;
    }
    const uint64_t flags = usock_table_lock();
    if (s->type == USOCK_DATAGRAMS && to != NULL) {
        *out = usock_find_bound(to);
        rc = *out == NULL ? -111 : (*out)->type != USOCK_DATAGRAMS ? -91 : 0;
    } else if (!s->connected) {
        rc = -107;
    } else {
        *out = usock_get(s->peer_fd);
        if (*out == NULL && s->type == USOCK_DATAGRAMS) {
            s->connected = 0;
            rc = -111;
        } else if (*out == NULL) {
            rc = -32;
        }
    }
    usock_table_unlock(flags);
    return s->write_shut != 0u ? -32 : rc;
}

static int64_t usock_reaches_locked(const unix_sock_t *s, const unix_sock_t *p, const char *to) {
    const int32_t self = usock_fd_of(s);
    if (!p->used || p->dying) return s->type == USOCK_DATAGRAMS ? -111 : -32;
    if (p->read_shut != 0u) return -32;
    if (s->type != USOCK_DATAGRAMS) {
        return s->peer_fd == usock_fd_of(p) && p->peer_fd == self ? 0 : -32;
    }
    if (to != NULL ? strcmp(p->path, to) != 0 : s->peer_fd != usock_fd_of(p)) return -111;
    return p->connected && p->peer_fd >= 0 && p->peer_fd != self ? -1 : 0;
}

static int64_t usock_enqueue(unix_sock_t *s, const uint8_t *data, uint64_t len,
                             struct usock_passed *objs, uint32_t nobjs, const char *to) {

    const int32_t self = s ? usock_fd_of(s) : -1;
    if (s != NULL && s->netlink) {

        for (uint32_t i = 0; i < nobjs; ++i) usock_release_passed(objs[i]);
        return g_netlink_handler != NULL
                   ? g_netlink_handler(self, s->nl_portid, data, len)
                   : -95;
    }
    unix_sock_t *peer = NULL;
    int64_t refused = s != NULL ? usock_peer_for(s, to, &peer) : -32;
    char *from = NULL;
    if (refused == 0 && s->type == USOCK_DATAGRAMS && s->path[0] != '\0') {
        from = strdup(s->path);
        refused = from == NULL ? -12 : 0;
    }
    if (refused == 0) {
        spinlock_lock(&peer->lock);
        refused = usock_reaches_locked(s, peer, to);
        if (refused != 0) spinlock_unlock(&peer->lock);
    }
    if (refused != 0) {
        free(from);
        for (uint32_t i = 0; i < nobjs; ++i) usock_release_passed(objs[i]);
        return refused;
    }
    uint32_t space = (UNIX_SOCK_BUF_SIZE - 1u) - usock_ring_used(peer);
    uint32_t fd_space = (UNIX_SOCK_FD_MAX - 1u) -
                        (peer->fds_head + UNIX_SOCK_FD_MAX - peer->fds_tail) %
                            UNIX_SOCK_FD_MAX;
    if (peer->seqpacket) {
        uint32_t next_msg = (peer->msg_head + 1u) % UNIX_SOCK_MSG_MAX;
        if (len > UNIX_SOCK_BUF_SIZE - 1u) {
            spinlock_unlock(&peer->lock);
            free(from);
            for (uint32_t i = 0; i < nobjs; ++i) usock_release_passed(objs[i]);
            return -90;
        }
        if (len > space || nobjs > fd_space || next_msg == peer->msg_tail) {
            spinlock_unlock(&peer->lock);
            free(from);
            return -11;
        }
    } else if ((len > 0u && space == 0u) ||
               (nobjs > fd_space && fd_space < UNIX_SOCK_FD_MAX - 1u)) {

        spinlock_unlock(&peer->lock);
        return -11;
    }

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
        peer->msgs[peer->msg_head].nfds = (uint16_t)queued_objs;
        peer->msgs[peer->msg_head].sender_pid = process_get_current_pid();
        peer->msgs[peer->msg_head].from = from;
        peer->msg_head = (peer->msg_head + 1u) % UNIX_SOCK_MSG_MAX;
    }
    if (written != 0u || nobjs != 0u || peer->seqpacket) {
        ++peer->rx_seq;
        if (!peer->seqpacket) peer->last_sender_pid = process_get_current_pid();
    }
    const int peer_seqpacket = peer->seqpacket;
    spinlock_unlock(&peer->lock);
    for (uint32_t i = queued_objs; i < nobjs; ++i) usock_release_passed(objs[i]);
    if (written == 0 && len > 0 && !peer_seqpacket) {
        return -11;
    }

    poll_wait_notify();
    return (int64_t)written;
}

int64_t unix_socket_send(int32_t fd, const void *buf, uint64_t len) {
    unix_sock_t *s = usock_get(fd);
    if (!s || !buf) {
        return -14;
    }
    int64_t rc = usock_enqueue(s, (const uint8_t *)buf, len, NULL, 0, NULL);
    return rc;
}

int64_t unix_socket_create_netlink(uint32_t portid,
                                   int64_t (*handler)(int32_t fd, uint32_t portid,
                                                      const uint8_t *data,
                                                      uint64_t len)) {
    int64_t fd = unix_socket_create(2  );
    if (fd < 0) return fd;
    unix_sock_t *s = usock_get((int32_t)fd);
    if (!s) return -9;
    g_netlink_handler = handler;
    spinlock_lock(&s->lock);
    s->netlink = 1u;
    s->nl_portid = portid;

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
        return -105;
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

static bool usock_listens_to(const unix_sock_t *s, uint32_t group) {
    return s->used && !s->dying && s->netlink && (s->nl_groups & group) != 0u;
}

bool unix_socket_netlink_has_listener(uint32_t group) {
    for (int i = 0; i < UNIX_SOCK_MAX; i++) {
        if (usock_listens_to(usock_at(i), group)) return true;
    }
    return false;
}

void unix_socket_netlink_broadcast(uint32_t group, const void *data, uint64_t len) {
    for (int i = 0; i < UNIX_SOCK_MAX; i++) {
        if (usock_listens_to(usock_at(i), group)) {
            (void)unix_socket_netlink_deliver(usock_slot_fd(i), data, len);
        }
    }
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

static uint32_t usock_front_len(unix_sock_t *s) {
    uint32_t mlen = 0, mfds = 0;
    spinlock_lock(&s->lock);
    if (!usock_front_msg(s, &mlen, &mfds)) mlen = 0;
    spinlock_unlock(&s->lock);
    return mlen;
}

static int usock_front_msg(const unix_sock_t *s, uint32_t *len, uint32_t *nfds) {
    if (s->msg_tail == s->msg_head) return 0;
    *len = s->msgs[s->msg_tail].len;
    *nfds = s->msgs[s->msg_tail].nfds;
    return 1;
}

static bool usock_at_end(const unix_sock_t *s) {
    if (s->type == USOCK_DATAGRAMS) return s->read_shut != 0u;
    const unix_sock_t *peer = s->connected ? usock_get(s->peer_fd) : NULL;
    return s->read_shut != 0u || (s->connected && (!peer || peer->write_shut != 0u));
}

static int64_t usock_may_receive(const unix_sock_t *s) {
    if (s->connected || s->netlink || s->type == USOCK_DATAGRAMS) return 0;
    return s->seqpacket ? -107 : -22;
}

static void usock_name_sender_locked(const unix_sock_t *s, char *from) {
    if (from == NULL) return;
    const char *name = NULL;
    from[0] = '\0';
    if (s->seqpacket) {
        name = s->msg_tail != s->msg_head ? s->msgs[s->msg_tail].from : NULL;
    } else {
        const unix_sock_t *peer = s->connected ? usock_get(s->peer_fd) : NULL;
        name = peer != NULL ? peer->path : NULL;
    }
    if (name != NULL) (void)snprintf(from, UNIX_SOCK_PATH_MAX, "%s", name);
}

static int64_t usock_peek(unix_sock_t *s, uint8_t *dst, uint64_t len, char *from) {
    uint32_t message = 0;
    uint32_t files = 0;
    spinlock_lock(&s->lock);
    const int have = s->seqpacket ? usock_front_msg(s, &message, &files)
                                  : s->buf_tail != s->buf_head;
    const uint64_t held = s->seqpacket ? message : usock_ring_used(s);
    const uint64_t part = !have ? 0u : held < len ? held : len;
    usock_name_sender_locked(s, from);
    for (uint64_t i = 0; i < part; ++i) {
        dst[i] = s->buf[(s->buf_tail + i) % UNIX_SOCK_BUF_SIZE];
    }
    spinlock_unlock(&s->lock);
    return have ? (int64_t)part : -11;
}

static int64_t usock_dequeue(unix_sock_t *s, uint8_t *dst, uint64_t len,
                             struct usock_passed *objs, uint32_t *nobjs,
                             uint32_t objs_cap, char *from, uint32_t *lost) {
    char *spent = NULL;
    *nobjs = 0;
    spinlock_lock(&s->lock);
    usock_name_sender_locked(s, from);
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
            if (!s->netlink) s->last_sender_pid = s->msgs[s->msg_tail].sender_pid;
            spent = s->msgs[s->msg_tail].from;
            s->msgs[s->msg_tail].from = NULL;
            s->msg_tail = (s->msg_tail + 1u) % UNIX_SOCK_MSG_MAX;
        }
        take_fds = have ? mfds : 0u;
    } else {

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
            dropped[ndropped++] = p;
        }
    }
    spinlock_unlock(&s->lock);
    free(spent);
    for (uint32_t i = 0; i < ndropped; ++i) usock_release_passed(dropped[i]);
    if (lost != NULL) *lost = ndropped;

    if (!have) {

        return usock_at_end(s) ? 0 : -11;
    }

    poll_wait_notify();
    return (int64_t)rd;
}

int64_t unix_socket_recv(int32_t fd, void *buf, uint64_t len) {
    unix_sock_t *s = usock_get(fd);
    if (!s || !buf) {
        return -14;
    }

    struct usock_passed objs[UNIX_SOCK_FD_MAX];
    uint32_t nobjs = 0;
    int64_t rc = usock_dequeue(s, (uint8_t *)buf, len, objs, &nobjs,
                               UNIX_SOCK_FD_MAX, NULL, NULL);
    for (uint32_t i = 0; i < nobjs; ++i) usock_release_passed(objs[i]);
    return rc;
}

int64_t unix_socket_recv_user(int32_t fd, uint64_t buf, uint64_t len, uint64_t flags,
                              char *from) {
    uint8_t small[1024];
    unix_sock_t *s = usock_get(fd);
    if (from != NULL) from[0] = '\0';
    if (s == NULL) return -14;
    const int64_t refused = usock_may_receive(s);
    if (refused != 0) return refused;
    if (len > UNIX_SOCK_BUF_SIZE) len = UNIX_SOCK_BUF_SIZE;
    if (!process_user_buffer_is_writable((const void *)(uintptr_t)buf, len)) return -14;
    uint8_t *bounce = len > sizeof(small) ? (uint8_t *)malloc((size_t)len) : small;
    if (bounce == NULL) return -12;
    const uint32_t whole = s->seqpacket ? usock_front_len(s) : 0u;
    int64_t rc = (flags & UNIX_SOCKET_PEEK) != 0u ? usock_peek(s, bounce, len, from) : -11;
    if (rc == -11 && ((flags & UNIX_SOCKET_PEEK) == 0u || usock_at_end(s))) {
        struct usock_passed objs[UNIX_SOCK_FD_MAX];
        uint32_t nobjs = 0;
        rc = usock_dequeue(s, bounce, len, objs, &nobjs, 0u, from, NULL);
    }
    if (rc > 0 && copy_to_user((void *)(uintptr_t)buf, bounce, (uint64_t)rc) != 0u) rc = -14;
    if (rc >= 0 && (flags & UNIX_SOCKET_TRUNC) != 0u && whole > (uint64_t)rc) rc = whole;
    if (bounce != small) free(bounce);
    return rc;
}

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

static uint32_t usock_control_len(const struct _kernel_msghdr *msg) {
    if (!msg->control || msg->controllen < sizeof(struct _kernel_cmsghdr)) {
        return 0u;
    }
    return msg->controllen > UNIX_CMSG_MAX_BYTES ? UNIX_CMSG_MAX_BYTES
                                                 : (uint32_t)msg->controllen;
}

static void usock_grant_to_holders(unix_sock_t *s, int32_t file_fd, int32_t shm) {
    for (int32_t pid = 0; pid < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT; ++pid) {
        if (s->refs[pid] == 0u) continue;
        if (file_fd >= 0) (void)syscall_file_grant(file_fd, pid);
        if (shm >= 0) (void)shared_memory_grant(shm, pid);
    }
}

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

        if (syscall_file_pass_hold(global) < 0) return -1;
        out->kind = USOCK_PASS_FILE;
        out->h = global;
        out->status_flags = 0;
        out->seals = 0;
        return 0;
    }
    return -1;
}

typedef struct { uint64_t base; uint64_t len; } usock_iov_t;

static int usock_msg_load(uint64_t msg_ptr, struct _kernel_msghdr *msg,
                          usock_iov_t iov[UNIX_IOV_MAX], uint32_t *iovn,
                          uint64_t *total) {
    if (copy_from_user(msg, (const void *)(uintptr_t)msg_ptr, sizeof(*msg)) != 0u) return -14;
    *iovn = msg->iov == 0u ? 0u
          : msg->iovlen > UNIX_IOV_MAX ? UNIX_IOV_MAX : (uint32_t)msg->iovlen;
    *total = 0;
    if (copy_from_user(iov, (const void *)(uintptr_t)msg->iov,
                       *iovn * sizeof(iov[0])) != 0u) return -14;
    for (uint32_t i = 0; i < *iovn; i++) {
        if (__builtin_add_overflow(*total, iov[i].len, total)) return -22;
    }
    return 0;
}

static int64_t usock_send_gathered(unix_sock_t *s, const usock_iov_t *iov,
                                   uint32_t iovn, uint64_t total,
                                   struct usock_passed *objs, uint32_t nobjs, const char *to) {
    uint8_t small[1024];
    small[0] = 0u;
    int64_t rc = 0;
    uint8_t *gather = total > sizeof(small) ? (uint8_t *)malloc((size_t)total) : small;
    if (gather == NULL) rc = -12;
    uint64_t off = 0;
    for (uint32_t i = 0; rc == 0 && i < iovn && off < total; i++) {
        const uint64_t n = iov[i].len < total - off ? iov[i].len : total - off;
        if (copy_from_user(gather + off, (const void *)(uintptr_t)iov[i].base, n) != 0u) rc = -14;
        off += n;
    }
    if (rc != 0) {
        for (uint32_t k = 0; k < nobjs; ++k) usock_release_passed(objs[k]);
    } else {
        rc = usock_enqueue(s, gather, total, objs, nobjs, to);
        if (rc == -11) {
            for (uint32_t k = 0; k < nobjs; ++k) usock_release_passed(objs[k]);
        }
    }
    if (gather != small) free(gather);
    return rc;
}

int64_t unix_socket_sendmsg(int32_t fd, uint64_t msg_ptr, const char *to) {
    struct _kernel_msghdr msg;
    usock_iov_t iov[UNIX_IOV_MAX];
    uint32_t iovn = 0;
    uint64_t total = 0;
    const int bad = usock_msg_load(msg_ptr, &msg, iov, &iovn, &total);
    if (bad != 0) return bad;
    unix_sock_t *s = usock_get(fd);
    if (!s) return -9;
    unix_sock_t *peer = NULL;
    const int64_t refused = usock_peer_for(s, to, &peer);
    if (refused != 0) return refused;

    struct usock_passed objs[UNIX_SOCK_FD_MAX];
    uint32_t nobjs = 0;
    const uint32_t send_ctl = usock_control_len(&msg);
    if (send_ctl != 0u) {
        uint8_t *cdata = (uint8_t *)malloc(send_ctl);
        if (cdata == NULL) return -12;
        int64_t err = copy_from_user(cdata, (const void *)(uintptr_t)msg.control,
                                     send_ctl) != 0u ? -14 : 0;
        uint32_t offset = 0;
        while (err == 0 && offset + sizeof(struct _kernel_cmsghdr) <= send_ctl) {
            struct _kernel_cmsghdr cmsg;
            memcpy(&cmsg, cdata + offset, sizeof(cmsg));
            const uint32_t clen = cmsg.cmsg_len;
            if (clen < sizeof(cmsg) || clen > send_ctl - offset) break;
            if (cmsg.cmsg_level == 1 && cmsg.cmsg_type == SCM_RIGHTS) {
                const uint32_t num_fds = (clen - (uint32_t)sizeof(cmsg)) / (uint32_t)sizeof(int32_t);
                for (uint32_t i = 0; i < num_fds && nobjs < UNIX_SOCK_FD_MAX; i++) {
                    int32_t ufd;
                    memcpy(&ufd, cdata + offset + sizeof(cmsg) + i * sizeof(ufd), sizeof(ufd));
                    int32_t global = g_usock_resolve ? g_usock_resolve(ufd) : ufd;
                    if (global < 0) {
                        err = -9;
                        break;
                    }
                    if (peer != NULL && usock_capture(global, peer, &objs[nobjs]) == 0) {
                        ++nobjs;
                    }
                }
            }
            offset += (clen + 7u) & ~7u;
        }
        free(cdata);
        if (err != 0) {
            for (uint32_t k = 0; k < nobjs; ++k) usock_release_passed(objs[k]);
            return err;
        }
    }

    if (s->netlink || peer->seqpacket) {
        if (total > UNIX_SOCK_BUF_SIZE || msg.iovlen > UNIX_IOV_MAX) {
            for (uint32_t k = 0; k < nobjs; ++k) usock_release_passed(objs[k]);
            return -90;
        }
    } else if (total == 0u && nobjs == 0u) {
        return 0;
    } else if (total > UNIX_SOCK_BUF_SIZE) {
        total = UNIX_SOCK_BUF_SIZE;
    }
    return usock_send_gathered(s, iov, iovn, total, objs, nobjs, to);
}

int64_t unix_socket_send_user(int32_t fd, uint64_t buf, uint64_t len, const char *to) {
    unix_sock_t *s = usock_get(fd);
    if (!s || (buf == 0u && len != 0u)) return -14;
    if (len > UNIX_SOCK_BUF_SIZE) {
        if (s->netlink || s->seqpacket) return -90;
        len = UNIX_SOCK_BUF_SIZE;
    }
    const usock_iov_t iov = { buf, len };
    return usock_send_gathered(s, &iov, 1u, len, NULL, 0u, to);
}

static int32_t usock_adopt(struct usock_passed p) {
    int32_t self = process_get_current_pid();
    if (p.kind == USOCK_PASS_SHM) {
        int32_t g = syscall_memfd_install_shm(p.h, p.status_flags);
        if (g < 0) {
            (void)shared_memory_release(p.h);
        } else if (p.seals != 0u) {

            (void)syscall_memfd_add_seals(g, p.seals);
        }
        return g;
    }
    if (p.kind == USOCK_PASS_UNIX) {
        if (p.h < 0 || p.h >= UNIX_SOCK_MAX) return -1;
        unix_sock_t *o = usock_at(p.h);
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

    const int32_t g = syscall_file_pass_adopt(p.h, self);
    return g >= 0 ? g : -1;
}

static int32_t usock_sender_of(const unix_sock_t *s) {
    if (s->last_sender_pid >= 0) return s->last_sender_pid;
    const unix_sock_t *peer = s->connected ? usock_get(s->peer_fd) : NULL;
    return peer ? peer->owner_pid : s->owner_pid;
}

static uint32_t usock_describe_sender(const unix_sock_t *s, uint8_t *out, uint32_t room) {
    const uint32_t need = (uint32_t)(sizeof(struct _kernel_cmsghdr) + sizeof(int32_t));
    if (!s->pass_process || room < need || g_usock_give_process == NULL) return 0u;
    const int32_t handle = process_handle_open(usock_sender_of(s), false);
    const int32_t number = handle > PROCESS_HANDLE_NONE
                               ? (int32_t)g_usock_give_process(handle, false) : -3;
    const struct _kernel_cmsghdr header = {
        .cmsg_len = need, .cmsg_level = 1, .cmsg_type = SCM_PROCESS,
    };
    memcpy(out, &header, sizeof(header));
    memcpy(out + sizeof(header), &number, sizeof(number));
    return UNIX_CMSG_ALIGN(need);
}

int64_t unix_socket_recvmsg(int32_t fd, uint64_t msg_ptr, uint64_t flags, char *from) {
    struct _kernel_msghdr msg;
    usock_iov_t iov[UNIX_IOV_MAX];
    uint32_t iovn = 0;
    uint64_t want = 0;
    const int bad = usock_msg_load(msg_ptr, &msg, iov, &iovn, &want);
    if (bad != 0) return bad;
    unix_sock_t *s = usock_get(fd);
    if (from != NULL) from[0] = '\0';
    if (!s) return -9;
    const int64_t refused = usock_may_receive(s);
    if (refused != 0) return refused;

    const uint32_t recv_ctl = usock_control_len(&msg);
    uint64_t checked = 0;
    int writable =
        process_user_buffer_is_writable((const void *)(uintptr_t)msg_ptr, sizeof(msg)) &&
        process_user_buffer_is_writable((const void *)(uintptr_t)msg.control, recv_ctl);
    for (uint32_t i = 0; writable && i < iovn && checked < UNIX_SOCK_BUF_SIZE; i++) {
        uint64_t n = iov[i].len;
        if (n > UNIX_SOCK_BUF_SIZE - checked) n = UNIX_SOCK_BUF_SIZE - checked;
        writable = process_user_buffer_is_writable((const void *)(uintptr_t)iov[i].base, n);
        checked += n;
    }
    if (!writable) return -14;

    uint8_t small[1024];
    const uint64_t cap = want < UNIX_SOCK_BUF_SIZE ? want : UNIX_SOCK_BUF_SIZE;
    uint8_t *bounce = cap > sizeof(small) ? (uint8_t *)malloc((size_t)cap) : small;
    uint8_t *ctl = recv_ctl != 0u ? (uint8_t *)calloc(1u, UNIX_CMSG_ALIGN(recv_ctl)) : NULL;
    if (bounce == NULL || (recv_ctl != 0u && ctl == NULL)) {
        if (bounce != small) free(bounce);
        free(ctl);
        return -12;
    }

    uint32_t ctl_room = 0;
    if (recv_ctl != 0u) {
        ctl_room = (recv_ctl - (uint32_t)sizeof(struct _kernel_cmsghdr)) /
                   (uint32_t)sizeof(int32_t);
    }
    struct usock_passed objs[UNIX_SOCK_FD_MAX];
    uint32_t nobjs = 0;
    uint32_t lost = 0;
    const uint32_t front_len = s->seqpacket ? usock_front_len(s) : 0u;
    int64_t rc = (flags & UNIX_SOCKET_PEEK) != 0u ? usock_peek(s, bounce, cap, from) : -11;
    if (rc == -11 && ((flags & UNIX_SOCKET_PEEK) == 0u || usock_at_end(s))) {
        rc = usock_dequeue(s, bounce, cap, objs, &nobjs,
                           ctl_room < UNIX_SOCK_FD_MAX ? ctl_room : UNIX_SOCK_FD_MAX, from,
                           &lost);
    }
    if (rc < 0) {
        if (bounce != small) free(bounce);
        free(ctl);
        return rc;
    }
    if (s->netlink) {

        if (msg.name != 0u && msg.namelen >= 12u) {
            uint8_t nl[12] = { 16, 0 };
            (void)copy_to_user((void *)(uintptr_t)msg.name, nl, sizeof(nl));
            msg.namelen = 12u;
        } else {
            msg.namelen = 0u;
        }
    }
    msg.flags = front_len > cap ? (int32_t)UNIX_SOCKET_TRUNC : 0;
    int fault = 0;
    uint64_t off = 0;
    for (uint32_t i = 0; i < iovn && off < (uint64_t)rc; i++) {
        uint64_t n = iov[i].len;
        if (n > (uint64_t)rc - off) n = (uint64_t)rc - off;
        if (n == 0) continue;
        if (copy_to_user((void *)(uintptr_t)iov[i].base, bounce + off, n) != 0u) {
            fault = 1;
            break;
        }
        off += n;
    }
    if (bounce != small) free(bounce);

    if (recv_ctl != 0u) {
        uint32_t room = recv_ctl;
        uint32_t used = 0;

        if (s->passcred) {
            uint32_t need = (uint32_t)sizeof(struct _kernel_cmsghdr) +
                            3u * (uint32_t)sizeof(uint32_t);
            if (room - used >= need) {
                struct _kernel_cmsghdr *cmsg =
                    (struct _kernel_cmsghdr *)(uintptr_t)(ctl + used);
                uint32_t *cred = (uint32_t *)(ctl + used +
                                              sizeof(struct _kernel_cmsghdr));
                const int32_t sender = usock_sender_of(s);
                cmsg->cmsg_len = need;
                cmsg->__pad1 = 0;
                cmsg->cmsg_level = 1;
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
                    ++lost;
                    usock_release_passed(objs[i]);
                    continue;
                }
                int32_t g = usock_adopt(objs[i]);
                if (g < 0) {
                    continue;
                }
                int32_t u = g_usock_install
                                      ? g_usock_install(g, (flags & UNIX_SOCKET_CLOEXEC) != 0u) : g;
                if (u < 0) {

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
            lost += nobjs;
            for (uint32_t i = 0; i < nobjs; ++i) usock_release_passed(objs[i]);
        }
        if (used < room) used += usock_describe_sender(s, ctl + used, room - used);
        msg.controllen = used < recv_ctl ? used : recv_ctl;
    } else {
        lost += nobjs;
        for (uint32_t i = 0; i < nobjs; ++i) usock_release_passed(objs[i]);
        msg.controllen = 0;
    }
    if (lost != 0u) msg.flags |= (int32_t)UNIX_SOCKET_CTRUNC;
    if (ctl != NULL && msg.controllen != 0u &&
        copy_to_user((void *)(uintptr_t)msg.control, ctl, msg.controllen) != 0u) {
        fault = 1;
    }
    free(ctl);
    if (copy_to_user((void *)(uintptr_t)msg_ptr, &msg, sizeof(msg)) != 0u) fault = 1;
    if ((flags & UNIX_SOCKET_TRUNC) != 0u && front_len > cap) rc = front_len;
    return fault ? -14 : rc;
}

int64_t unix_socket_close(int32_t fd) {
    unix_sock_t *s = usock_get(fd);
    if (!s) return -9;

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

void unix_socket_fork_inherit(int32_t parent_pid, int32_t child_pid) {
    if (!g_usock_init_done) return;
    if (parent_pid < 0 || parent_pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT ||
        child_pid < 0 || child_pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
        return;
    }
    for (int i = 0; i < UNIX_SOCK_MAX; i++) {
        if (usock_at(i)->used) {
            usock_at(i)->refs[child_pid] = usock_at(i)->refs[parent_pid];
        }
    }
}

void unix_socket_close_all_for_pid(int32_t pid) {
    if (!g_usock_init_done) return;
    if (pid < 0 || pid >= (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) return;
    for (int i = 0; i < UNIX_SOCK_MAX; i++) {
        if (usock_at(i)->used && usock_at(i)->refs[pid] != 0u) {
            usock_at(i)->refs[pid] = 0u;
            if (!usock_alive(usock_at(i))) {
                usock_destroy(usock_at(i));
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
    return s != NULL && (s->nonblock != 0u || process_current_never_blocks()) ? 1 : 0;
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
    if (!s) return -9;
    spinlock_lock(&s->lock);
    int64_t n;
    if (s->seqpacket) {

        uint32_t mlen = 0, mfds = 0;
        n = usock_front_msg(s, &mlen, &mfds) ? (int64_t)mlen : 0;
    } else {
        n = (int64_t)((s->buf_head + UNIX_SOCK_BUF_SIZE - s->buf_tail) %
                      UNIX_SOCK_BUF_SIZE);
    }
    spinlock_unlock(&s->lock);
    return n;
}

static bool usock_has_room(const unix_sock_t *peer) {
    const uint32_t room = UNIX_SOCK_BUF_SIZE - 1u - usock_ring_used(peer);
    if (!peer->seqpacket) return room >= USOCK_STREAM_FREE_MIN;
    return room >= USOCK_MESSAGE_FREE_MIN &&
           (peer->msg_head + 1u) % UNIX_SOCK_MSG_MAX != peer->msg_tail;
}

uint32_t unix_socket_poll(int32_t fd, uint32_t events) {
    unix_sock_t *s = usock_get(fd);
    if (!s) return 0x8u;
    uint32_t r = 0;
    if ((events & 0x1u) != 0u) {

        spinlock_lock(&s->lock);
        int has = (s->buf_tail != s->buf_head) || (s->fds_tail != s->fds_head) ||
                  (s->seqpacket && s->msg_tail != s->msg_head);
        spinlock_unlock(&s->lock);

        if (has || __atomic_load_n(&s->backlog_count, __ATOMIC_ACQUIRE) != 0u) {
            r |= 0x1u;
        }
    }
    if ((events & 0x4u) != 0u) {

        const unix_sock_t *peer = s->connected ? usock_get(s->peer_fd) : NULL;
        if (peer == NULL || usock_has_room(peer)) {
            r |= 0x4u;
        }
    }
    if (s->type == USOCK_DATAGRAMS) {
        if (s->read_shut != 0u) r |= events & (0x1u | 0x2000u);
        if (s->read_shut != 0u && s->write_shut != 0u) r |= 0x10u;
    } else if (!s->connected && s->listening == 0u && s->netlink == 0u) {
        r |= 0x10u;
    } else if (s->connected) {
        unix_sock_t *peer = usock_get(s->peer_fd);
        if (peer != NULL) {
            const int input_done = s->read_shut != 0u || peer->write_shut != 0u;
            const int output_done = s->write_shut != 0u || peer->read_shut != 0u;
            if (input_done) r |= events & (0x1u | 0x2000u);
            if (output_done) r |= events & 0x4u;
            if (input_done && output_done) r |= 0x10u;
        }
        if (!peer) {

            r |= 0x10u;
            if ((events & 0x1u) != 0u) r |= 0x1u;
            if ((events & 0x2000u) != 0u) r |= 0x2000u;
        }
    }
    return r;
}

int32_t unix_socket_get_state(int32_t fd, unix_socket_state_t *out) {
    const unix_sock_t *s = usock_get(fd);
    if (s == NULL) return -1;
    out->type = s->type != 0u ? (int32_t)s->type : (s->seqpacket ? 5 : 1);
    out->listening = s->listening;
    out->connected = s->connected;
    out->passcred = s->passcred;
    out->pass_process = s->pass_process;
    out->netlink = s->netlink;
    return 0;
}

int64_t unix_socket_shutdown(int32_t fd, int32_t how) {
    unix_sock_t *s = usock_get(fd);
    if (s == NULL) return -9;
    if (how < 0 || how > 2) return -22;
    if (!s->connected) return -107;
    spinlock_lock(&s->lock);
    if (how != 1) s->read_shut = 1u;
    if (how != 0) s->write_shut = 1u;
    ++s->rx_seq;
    spinlock_unlock(&s->lock);
    unix_sock_t *peer = usock_get(s->peer_fd);
    if (peer != NULL && s->type != USOCK_DATAGRAMS) {
        spinlock_lock(&peer->lock);
        ++peer->rx_seq;
        spinlock_unlock(&peer->lock);
    }
    poll_wait_notify();
    return 0;
}

void unix_socket_set_timeout(int32_t fd, int sending, uint32_t ms) {
    unix_sock_t *s = usock_get(fd);
    if (s == NULL) return;
    if (sending) {
        s->send_timeout_ms = ms;
    } else {
        s->receive_timeout_ms = ms;
    }
}

uint32_t unix_socket_timeout_ms(int32_t fd, int sending) {
    const unix_sock_t *s = usock_get(fd);
    if (s == NULL) return 0u;
    return sending ? s->send_timeout_ms : s->receive_timeout_ms;
}
