#include "KVM_Client.h"
#include "virt/VMX.h"
#include "Core/process/ProcessManager.h"
#include "Core/sync/Spinlock.h"
#include "Core/usercopy/Usercopy.h"
#include "MemoryManagement/Memory_Main.h"
#include "mmu/Paging_Main.h"
#include <string.h>

#define KVM_MAX_VMS   4
#define KVM_MAX_VCPUS 4

typedef struct {
    uint8_t used;
    int32_t fd;
    int32_t owner_pid;
    vmx_vcpu_t vcpus[KVM_MAX_VCPUS];
} kvm_vm_t;

static kvm_vm_t g_vms[KVM_MAX_VMS];
static spinlock_t g_kvm_lock;
static int g_kvm_init_done = 0;
static int32_t g_next_fd = 0x7000;

void kvm_client_init(void) {
    spinlock_init(&g_kvm_lock);
    memset(g_vms, 0, sizeof(g_vms));
    g_kvm_init_done = 1;
}

int64_t kvm_client_open(void) {
    if (!g_kvm_init_done) kvm_client_init();

    spinlock_lock(&g_kvm_lock);
    for (int i = 0; i < KVM_MAX_VMS; i++) {
        if (!g_vms[i].used) {
            g_vms[i].used = 1;
            g_vms[i].fd = g_next_fd++;
            g_vms[i].owner_pid = process_get_current_pid();
            memset(g_vms[i].vcpus, 0, sizeof(g_vms[i].vcpus));
            spinlock_unlock(&g_kvm_lock);
            return g_vms[i].fd;
        }
    }
    spinlock_unlock(&g_kvm_lock);
    return -12;
}

static kvm_vm_t *get_vm_by_fd(int32_t fd) {
    for (int i = 0; i < KVM_MAX_VMS; i++) {
        if (g_vms[i].used && g_vms[i].fd == fd &&
            g_vms[i].owner_pid == process_get_current_pid()) {
            return &g_vms[i];
        }
    }
    return NULL;
}

typedef struct { uint32_t vcpu_id; vmx_regs_t regs; } kvm_regs_args_t;
typedef struct { uint32_t vcpu_id; vmx_sregs_t sregs; } kvm_sregs_args_t;

/* arg is a user pointer for these requests; everything else passes a number. */
static uint64_t kvm_ioctl_arg_size(uint64_t request) {
    switch (request) {
        case KVM_SET_USER_MEMORY_REGION: return sizeof(kvm_userspace_memory_region_t);
        case KVM_SET_REGS:
        case KVM_GET_REGS:               return sizeof(kvm_regs_args_t);
        case KVM_SET_SREGS:
        case KVM_GET_SREGS:              return sizeof(kvm_sregs_args_t);
        default:                         return 0;
    }
}

int64_t kvm_client_ioctl(int32_t fd, uint64_t request, uint64_t arg) {
    union {
        kvm_userspace_memory_region_t region;
        kvm_regs_args_t regs;
        kvm_sregs_args_t sregs;
    } args;
    memset(&args, 0, sizeof(args));
    const uint64_t arg_size = kvm_ioctl_arg_size(request);
    if (arg_size != 0 &&
        copy_from_user(&args, (const void *)(uintptr_t)arg, arg_size) != 0) {
        return -14;
    }

    spinlock_lock(&g_kvm_lock);
    kvm_vm_t *vm = get_vm_by_fd(fd);
    if (!vm) {
        spinlock_unlock(&g_kvm_lock);
        return -9;
    }

    int64_t ret = -22;
    int copy_back = 0;
    /* vcpu_id is the first member of both register argument structs. */
    const uint32_t vcpu_id = (request == KVM_CREATE_VCPU || request == KVM_RUN) ?
        (uint32_t)arg : args.regs.vcpu_id;
    vmx_vcpu_t *vcpu = vcpu_id < KVM_MAX_VCPUS ? &vm->vcpus[vcpu_id] : NULL;
    const int live = vcpu != NULL && vcpu->active;

    switch (request) {
        case KVM_CREATE_VM:
            ret = 0;
            break;
        case KVM_CREATE_VCPU:
            if (vcpu != NULL && !live && vmx_vcpu_create(vcpu) == 0) ret = 0;
            break;
        case KVM_SET_USER_MEMORY_REGION:
            if (vm->vcpus[0].active &&
                vmx_vcpu_add_mem_slot(&vm->vcpus[0], &args.region) == 0) ret = 0;
            break;
        case KVM_SET_REGS:
            if (live && vmx_vcpu_set_regs(vcpu, &args.regs.regs) == 0) ret = 0;
            break;
        case KVM_GET_REGS:
            if (live && vmx_vcpu_get_regs(vcpu, &args.regs.regs) == 0) ret = 0;
            copy_back = ret == 0;
            break;
        case KVM_SET_SREGS:
            if (live && vmx_vcpu_set_sregs(vcpu, &args.sregs.sregs) == 0) ret = 0;
            break;
        case KVM_GET_SREGS:
            if (live && vmx_vcpu_get_sregs(vcpu, &args.sregs.sregs) == 0) ret = 0;
            copy_back = ret == 0;
            break;
        case KVM_RUN:
            if (live) {
                spinlock_unlock(&g_kvm_lock);
                return vmx_vcpu_run(vcpu);
            }
            break;
        default:
            break;
    }

    spinlock_unlock(&g_kvm_lock);
    if (copy_back &&
        copy_to_user((void *)(uintptr_t)arg, &args, arg_size) != 0) {
        return -14;
    }
    return ret;
}

static void vm_destroy_locked(kvm_vm_t *vm) {
    for (int i = 0; i < KVM_MAX_VCPUS; i++) {
        if (vm->vcpus[i].active) {
            vmx_vcpu_destroy(&vm->vcpus[i]);
        }
    }
    vm->used = 0;
}

int64_t kvm_client_close(int32_t fd) {
    if (!g_kvm_init_done) return -9;
    spinlock_lock(&g_kvm_lock);
    kvm_vm_t *vm = get_vm_by_fd(fd);
    if (vm) {
        vm_destroy_locked(vm);
    }
    spinlock_unlock(&g_kvm_lock);
    return 0;
}

void kvm_client_notify_process_exit(int32_t pid) {
    if (!g_kvm_init_done) return;
    spinlock_lock(&g_kvm_lock);
    for (int i = 0; i < KVM_MAX_VMS; i++) {
        if (g_vms[i].used && g_vms[i].owner_pid == pid) {
            vm_destroy_locked(&g_vms[i]);
        }
    }
    spinlock_unlock(&g_kvm_lock);
}

/* Maps the vCPU's one-page run structure into the caller. The mapping holds a
   reference, so the page outlives a close of the VM. */
void *kvm_client_mmap(int32_t fd, uint64_t offset, uint64_t size) {
    if (size > PAGE_SIZE || offset >= KVM_MAX_VCPUS) {
        return NULL;
    }
    void *va = process_user_mmap(PAGE_SIZE, 0);
    if (va == NULL) {
        return NULL;
    }

    int ok = 0;
    spinlock_lock(&g_kvm_lock);
    kvm_vm_t *vm = get_vm_by_fd(fd);
    if (vm && vm->vcpus[offset].active && vm->vcpus[offset].run != NULL) {
        const uint64_t phys = (uint64_t)(uintptr_t)vm->vcpus[offset].run;
        pmm_page_ref_inc(phys);
        ok = paging_map_user_page(process_get_current_cr3(),
                                  (uint64_t)(uintptr_t)va, phys,
                                  PAGE_RW | PAGE_USER | PAGE_NX) == 0;
        if (!ok) {
            (void)pmm_page_ref_dec(phys);
        }
    }
    spinlock_unlock(&g_kvm_lock);

    if (!ok) {
        (void)process_user_munmap(va, PAGE_SIZE);
        return NULL;
    }
    return va;
}
