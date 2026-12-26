#include "Compat/Linux/SysvShm.h"

#include <stdbool.h>
#include <string.h>

#include "Core/Memory/SharedMemory.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Usercopy/Usercopy.h"

#define SHM_EPERM    (-1)
#define SHM_EINVAL   (-22)
#define SHM_EACCES   (-13)
#define SHM_EEXIST   (-17)
#define SHM_ENOENT   (-2)
#define SHM_ENOMEM   (-12)
#define SHM_ENOSPC   (-28)
#define SHM_EIDRM    (-43)
#define SHM_EFAULT   (-14)

#define SHM_READ_ONLY   0x1000u
#define SHM_IPC_PRIVATE 0u
#define SHM_IPC_CREAT   0x200u
#define SHM_IPC_EXCL    0x400u
#define SHM_IPC_RMID    0u
#define SHM_IPC_SET     1u
#define SHM_IPC_STAT    2u
#define SHM_SHM_LOCK    11u
#define SHM_SHM_UNLOCK  12u

#define SYSV_SHM_MAX 64u
#define SYSV_SHM_ATTACH_MAX 256u

typedef struct {
    uint8_t used;
    uint32_t generation;
    int32_t key;
    uint32_t owner_namespace;
    int32_t handle;
    uint32_t size;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint32_t cuid;
    uint32_t cgid;
    int32_t cpid;
    int32_t lpid;
    uint32_t nattch;

    uint8_t rmid;
} sysv_shm_seg_t;

typedef struct {
    uint8_t used;
    int32_t pid;
    int32_t shmid;
    uint64_t address;
} sysv_shm_attach_t;

static sysv_shm_seg_t g_segs[SYSV_SHM_MAX];
static sysv_shm_attach_t g_atts[SYSV_SHM_ATTACH_MAX];
static spinlock_t g_shm_lock;
static int g_shm_initialized;

static void sysv_shm_init_once(void)
{
    if (g_shm_initialized) {
        return;
    }
    spinlock_init(&g_shm_lock);
    memset(g_segs, 0, sizeof(g_segs));
    memset(g_atts, 0, sizeof(g_atts));
    g_shm_initialized = 1;
}

static uint32_t current_namespace(void)
{
    const namespace_set_t *set = process_namespaces();
    return set != NULL ? set->ipc : 0u;
}

static sysv_shm_attach_t *find_attach_locked(int32_t pid, uint64_t address,
                                             uint32_t *index_out)
{
    for (uint32_t i = 0u; i < SYSV_SHM_ATTACH_MAX; ++i) {
        sysv_shm_attach_t *att = &g_atts[i];
        if (att->used && att->pid == pid && att->address == address) {
            if (index_out != NULL) {
                *index_out = i;
            }
            return att;
        }
    }
    return NULL;
}

static bool add_attach_locked(int32_t pid, int32_t shmid, uint64_t address)
{
    for (uint32_t i = 0u; i < SYSV_SHM_ATTACH_MAX; ++i) {
        sysv_shm_attach_t *att = &g_atts[i];
        if (!att->used) {
            att->used = 1u;
            att->pid = pid;
            att->shmid = shmid;
            att->address = address;
            return true;
        }
    }
    return false;
}

static void reap_segment_locked(sysv_shm_seg_t *seg)
{
    if (!seg->used || !seg->rmid || seg->nattch != 0u) {
        return;
    }
    seg->used = 0u;
    memset(seg, 0, sizeof(*seg));
}

static int32_t make_shmid(uint32_t index, uint32_t generation)
{
    return (int32_t)((generation << 8) | (index + 1u));
}

static sysv_shm_seg_t *find_shmid_locked(uint64_t shmid, uint32_t *index_out)
{
    uint32_t raw = (uint32_t)shmid;
    uint32_t encoded_index = raw & 0xffu;
    uint32_t generation = raw >> 8;
    if (encoded_index == 0u || generation == 0u) {
        return NULL;
    }
    uint32_t index = encoded_index - 1u;
    if (index >= SYSV_SHM_MAX) {
        return NULL;
    }
    sysv_shm_seg_t *seg = &g_segs[index];
    if (!seg->used || seg->generation != generation) {
        return NULL;
    }
    if (index_out != NULL) {
        *index_out = index;
    }
    return seg;
}

static sysv_shm_seg_t *find_own_shmid_locked(uint64_t shmid, uint32_t *index_out)
{
    sysv_shm_seg_t *seg = find_shmid_locked(shmid, index_out);
    return seg != NULL && seg->owner_namespace == current_namespace() ? seg : NULL;
}

static bool owns(const sysv_shm_seg_t *seg, uint32_t uid)
{
    return uid == 0u || uid == seg->uid || uid == seg->cuid;
}

static bool may_use(const sysv_shm_seg_t *seg, uint32_t uid, bool in_group, uint32_t want)
{
    const uint32_t shift = owns(seg, uid) ? 6u : in_group ? 3u : 0u;
    return uid == 0u || ((seg->mode >> shift) & want) == want;
}

int64_t linux_sysv_shmget(uint64_t key, uint64_t size, uint64_t shmflg)
{
    if (size == 0u || size > 0x7fffffffu) {
        return SHM_EINVAL;
    }

    sysv_shm_init_once();
    spinlock_lock(&g_shm_lock);

    if (key != SHM_IPC_PRIVATE) {
        for (uint32_t i = 0u; i < SYSV_SHM_MAX; ++i) {
            sysv_shm_seg_t *seg = &g_segs[i];
            if (!seg->used || (uint32_t)seg->key != (uint32_t)key ||
                seg->owner_namespace != current_namespace()) {
                continue;
            }
            if ((shmflg & SHM_IPC_CREAT) != 0u &&
                (shmflg & SHM_IPC_EXCL) != 0u) {
                spinlock_unlock(&g_shm_lock);
                return SHM_EEXIST;
            }
            if (size > (uint64_t)seg->size) {
                spinlock_unlock(&g_shm_lock);
                return SHM_EINVAL;
            }
            int32_t id = make_shmid(i, seg->generation);
            spinlock_unlock(&g_shm_lock);
            return id;
        }
        if ((shmflg & SHM_IPC_CREAT) == 0u) {
            spinlock_unlock(&g_shm_lock);
            return SHM_ENOENT;
        }
    }

    spinlock_unlock(&g_shm_lock);

    int32_t handle = shared_memory_create((uint32_t)size);
    if (handle <= 0) {
        return SHM_ENOMEM;
    }
    (void)shared_memory_set_public(handle);

    const int32_t self = process_get_current_pid();
    const uint32_t uid = process_access_uid(self);
    const uint32_t gid = process_access_gid(self);

    spinlock_lock(&g_shm_lock);
    for (uint32_t i = 0u; i < SYSV_SHM_MAX; ++i) {
        sysv_shm_seg_t *seg = &g_segs[i];
        if (seg->used) {
            continue;
        }
        uint32_t generation = seg->generation + 1u;
        if (generation == 0u || generation > 0x7fffffu) {
            generation = 1u;
        }
        memset(seg, 0, sizeof(*seg));
        seg->used = 1u;
        seg->generation = generation;
        seg->key = (int32_t)key;
        seg->owner_namespace = current_namespace();
        seg->handle = handle;
        seg->size = (uint32_t)size;
        seg->mode = (uint32_t)shmflg & 0777u;
        seg->uid = uid;
        seg->gid = gid;
        seg->cuid = uid;
        seg->cgid = gid;
        seg->cpid = self;
        int32_t id = make_shmid(i, generation);
        spinlock_unlock(&g_shm_lock);
        return id;
    }
    spinlock_unlock(&g_shm_lock);

    (void)shared_memory_release(handle);
    return SHM_ENOSPC;
}

int64_t linux_sysv_shmat(uint64_t shmid, uint64_t shmaddr, uint64_t shmflg)
{
    (void)shmaddr;

    sysv_shm_init_once();
    spinlock_lock(&g_shm_lock);
    sysv_shm_seg_t *seg = find_own_shmid_locked(shmid, NULL);
    if (seg == NULL) {
        spinlock_unlock(&g_shm_lock);
        return SHM_EIDRM;
    }
    const sysv_shm_seg_t copy = *seg;
    int32_t handle = seg->handle;
    int32_t self = process_get_current_pid();
    spinlock_unlock(&g_shm_lock);
    if (!may_use(&copy, process_access_uid(self), process_in_group(copy.gid),
                 (shmflg & SHM_READ_ONLY) != 0u ? 4u : 6u)) {
        return SHM_EACCES;
    }

    void *p = shared_memory_map_new(handle);
    if (p == NULL) {
        return SHM_ENOMEM;
    }

    spinlock_lock(&g_shm_lock);
    seg = find_shmid_locked(shmid, NULL);
    if (seg == NULL || !add_attach_locked(self, (int32_t)(uint32_t)shmid,
                                          (uint64_t)(uintptr_t)p)) {
        spinlock_unlock(&g_shm_lock);
        (void)shared_memory_unmap_any(p);
        return SHM_EIDRM;
    }
    seg->nattch++;
    seg->lpid = self;
    spinlock_unlock(&g_shm_lock);
    return (int64_t)(uintptr_t)p;
}

int64_t linux_sysv_shmdt(uint64_t shmaddr)
{
    if (shmaddr == 0u) {
        return SHM_EINVAL;
    }

    sysv_shm_init_once();
    int32_t self = process_get_current_pid();

    spinlock_lock(&g_shm_lock);
    uint32_t att_index = 0u;
    sysv_shm_attach_t *att =
        find_attach_locked(self, shmaddr, &att_index);
    if (att == NULL) {
        spinlock_unlock(&g_shm_lock);
        return SHM_EINVAL;
    }
    int32_t shmid = att->shmid;
    att->used = 0u;
    spinlock_unlock(&g_shm_lock);

    if (!shared_memory_unmap_any((void *)(uintptr_t)shmaddr)) {
        return SHM_EINVAL;
    }

    spinlock_lock(&g_shm_lock);
    sysv_shm_seg_t *seg = find_shmid_locked((uint64_t)(uint32_t)shmid, NULL);
    if (seg != NULL) {
        if (seg->nattch > 0u) {
            seg->nattch--;
        }
        reap_segment_locked(seg);
    }
    spinlock_unlock(&g_shm_lock);
    return 0;
}

#define SHM_DS_SIZE 112u

int64_t linux_sysv_shmctl(uint64_t shmid, uint64_t cmd, uint64_t buf)
{
    const uint32_t caller = process_access_uid(process_get_current_pid());
    sysv_shm_init_once();
    spinlock_lock(&g_shm_lock);
    uint32_t index = 0u;
    sysv_shm_seg_t *seg = find_own_shmid_locked(shmid, &index);
    if (seg == NULL) {
        spinlock_unlock(&g_shm_lock);
        return SHM_EIDRM;
    }

    if ((cmd == SHM_IPC_SET || cmd == SHM_IPC_RMID) && !owns(seg, caller)) {
        spinlock_unlock(&g_shm_lock);
        return SHM_EPERM;
    }

    switch (cmd) {
        case SHM_IPC_STAT: {
            uint8_t ds[SHM_DS_SIZE];
            memset(ds, 0, sizeof(ds));
            uint32_t key = (uint32_t)seg->key;
            uint32_t uid = seg->uid;
            uint32_t gid = seg->gid;
            uint32_t cuid = seg->cuid;
            uint32_t cgid = seg->cgid;
            uint16_t mode = (uint16_t)seg->mode;
            uint16_t seq = (uint16_t)(seg->generation & 0xffffu);
            uint64_t segsz = seg->size;
            int32_t cpid = seg->cpid;
            int32_t lpid = seg->lpid;
            uint64_t nattch = seg->nattch;
            memcpy(ds + 0, &key, 4);
            memcpy(ds + 4, &uid, 4);
            memcpy(ds + 8, &gid, 4);
            memcpy(ds + 12, &cuid, 4);
            memcpy(ds + 16, &cgid, 4);
            memcpy(ds + 20, &mode, 2);
            memcpy(ds + 24, &seq, 2);
            memcpy(ds + 48, &segsz, 8);
            memcpy(ds + 80, &cpid, 4);
            memcpy(ds + 84, &lpid, 4);
            memcpy(ds + 88, &nattch, 8);
            spinlock_unlock(&g_shm_lock);
            if (buf == 0u ||
                copy_to_user((void *)(uintptr_t)buf, ds, sizeof(ds)) != 0u) {
                return SHM_EFAULT;
            }
            return 0;
        }

        case SHM_IPC_SET: {
            uint8_t ds[SHM_DS_SIZE];
            spinlock_unlock(&g_shm_lock);
            if (buf == 0u ||
                copy_from_user(ds, (const void *)(uintptr_t)buf,
                               sizeof(ds)) != 0u) {
                return SHM_EFAULT;
            }
            uint16_t mode = 0u;
            uint32_t uid = 0u;
            uint32_t gid = 0u;
            memcpy(&mode, ds + 20, 2);
            memcpy(&uid, ds + 4, 4);
            memcpy(&gid, ds + 8, 4);
            spinlock_lock(&g_shm_lock);
            seg = find_shmid_locked(shmid, NULL);
            if (seg != NULL) {
                seg->mode = (uint32_t)mode & 0777u;
                seg->uid = uid;
                seg->gid = gid;
            }
            spinlock_unlock(&g_shm_lock);
            return seg != NULL ? 0 : SHM_EIDRM;
        }

        case SHM_IPC_RMID:

            if (!seg->rmid) {
                seg->rmid = 1u;
                (void)shared_memory_release(seg->handle);
            }
            reap_segment_locked(seg);
            spinlock_unlock(&g_shm_lock);
            return 0;

        case SHM_SHM_LOCK:
        case SHM_SHM_UNLOCK:
            spinlock_unlock(&g_shm_lock);
            return 0;

        default:
            spinlock_unlock(&g_shm_lock);
            return SHM_EINVAL;
    }
}

void linux_sysv_shm_cleanup_process(int32_t pid)
{
    if (pid < 0) {
        return;
    }
    sysv_shm_init_once();
    spinlock_lock(&g_shm_lock);

    for (uint32_t i = 0u; i < SYSV_SHM_ATTACH_MAX; ++i) {
        sysv_shm_attach_t *att = &g_atts[i];
        if (!att->used || att->pid != pid) {
            continue;
        }
        sysv_shm_seg_t *seg =
            find_shmid_locked((uint64_t)(uint32_t)att->shmid, NULL);
        if (seg != NULL && seg->nattch > 0u) {
            seg->nattch--;
        }
        att->used = 0u;
    }

    for (uint32_t i = 0u; i < SYSV_SHM_MAX; ++i) {
        sysv_shm_seg_t *seg = &g_segs[i];
        if (!seg->used) {
            continue;
        }

        if (seg->cpid == pid) {
            seg->cpid = -1;
        }
        if (seg->lpid == pid) {
            seg->lpid = -1;
        }
        if (seg->owner_namespace != 0u &&
            !process_ipc_namespace_is_used(seg->owner_namespace, pid)) {
            seg->rmid = 1u;
        }
        reap_segment_locked(seg);
    }
    spinlock_unlock(&g_shm_lock);
}
