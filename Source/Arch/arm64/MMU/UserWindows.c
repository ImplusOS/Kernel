#include "MMU/UserWindows.h"

#include "MMU/Paging_Main.h"
#include "MemoryManagement/Memory_Main.h"
#include "Drivers/Module/PCI_Main.h"
#include "Debug/Serial/Serial.h"
#include "Kernel/config.h"

#include <stdio.h>

void arm64_user_windows_after_pci(void)
{
    enum { MAX_RANGES = 96 };
    uint64_t lo[MAX_RANGES], hi[MAX_RANGES];
    uint32_t n = 0;
    const uint32_t count = pci_get_device_count();
    if (count == 0u) {
        serial_write_string("[OS] [arm64] no PCI scan: no MMIO window\n");
        return;
    }
    for (uint32_t d = 0; d < count; ++d) {
        const pci_device_t *dev = pci_get_device(d);
        if (dev == NULL) continue;
        for (uint32_t i = 0; i < 6u; ++i) {
            const uint32_t raw = dev->bar[i];
            if ((raw & 1u) != 0u) continue;
            uint64_t addr = raw & ~0xFull;
            if (((raw >> 1) & 3u) == 2u && i + 1u < 6u) {
                addr |= (uint64_t)dev->bar[i + 1u] << 32;
                ++i;
            }
            if (addr == 0u || addr >= PAGING_UWIN_HOLE_LIMIT ||
                addr + 0x1000u <= PAGING_UWIN_HOLE_FIRST) {
                continue;
            }
            if (n == MAX_RANGES) {
                serial_write_string("[OS] [arm64] too many BARs: no MMIO window\n");
                return;
            }
            uint64_t end = addr + (addr & (0u - addr));

            uint32_t k = n++;
            while (k > 0u && lo[k - 1u] > addr) {
                lo[k] = lo[k - 1u];
                hi[k] = hi[k - 1u];
                --k;
            }
            lo[k] = addr;
            hi[k] = end;
        }
    }
    const uint64_t align = 0x1000000ull;
    uint64_t best_lo = 0, best_hi = 0, cur = PAGING_UWIN_HOLE_FIRST;
    for (uint32_t k = 0; k <= n; ++k) {
        const uint64_t next = k < n ? lo[k] : PAGING_UWIN_HOLE_LIMIT;
        const uint64_t a = (cur + align - 1u) & ~(align - 1u);
        const uint64_t b = next >= PAGING_UWIN_HOLE_LIMIT ? PAGING_UWIN_HOLE_LIMIT
                                                         : next & ~(align - 1u);
        if (b > a && b - a > best_hi - best_lo) {
            best_lo = a;
            best_hi = b;
        }
        if (k < n && hi[k] > cur) cur = hi[k];
    }
    if (best_hi - best_lo < 0x4000000ull) {
        serial_write_string("[OS] [arm64] PCIe aperture full: no MMIO window\n");
        return;
    }
    paging_uwin_hole_window_set(best_lo, best_hi);
    char line[96];
    snprintf(line, sizeof(line), "[OS] [arm64] MMIO window at 0x%llx..0x%llx\n",
             (unsigned long long)best_lo, (unsigned long long)best_hi);
    serial_write_string(line);
}

/* Fixed addresses below 4 GiB, and just above, that programs may map as they
   could on a system whose kernel lives elsewhere. Where RAM has the same
   physical addresses, it becomes the pool for user pages. */
void arm64_reserve_user_windows(void)
{
    /* As much of the end of the low 2 GiB as is free. */
    const uint64_t step = 0x10000ULL;
    uint64_t low = PAGING_UWIN_LOW_LIMIT;
    while (low > PAGING_UWIN_LOW_BASE && physical_memory_region_is_free(low - step, step)) {
        low -= step;
    }
    if (low < PAGING_UWIN_LOW_LIMIT) {
        physical_memory_add_user_pool(low, PAGING_UWIN_LOW_LIMIT - low);
        paging_uwin_low_window_set(low);
    }
    if (low != PAGING_UWIN_LOW_BASE) {
        serial_write_string("[OS] [arm64] low user window is partly taken by the firmware\n");
    }

#if OS_CONFIG_ARM64_USER_HIGH_WINDOW_MB != 0
    if (get_total_memory_pages() * PAGE_SIZE >=
        (uint64_t)OS_CONFIG_ARM64_USER_WINDOW_MIN_RAM_MB * 1024u * 1024u) {
        const uint64_t span = 16ULL * 1024u * 1024u;
        const uint64_t want = (uint64_t)OS_CONFIG_ARM64_USER_HIGH_WINDOW_MB * 1024u * 1024u;
        uint64_t best_lo = 0, best_len = 0, run_lo = PAGING_UWIN_HIGH_FIRST;
        for (uint64_t a = PAGING_UWIN_HIGH_FIRST; a <= PAGING_UWIN_HIGH_LIMIT; a += span) {
            const int ok = a < PAGING_UWIN_HIGH_LIMIT && physical_memory_region_is_free(a, span);
            if (!ok) {
                if (a - run_lo > best_len) {
                    best_lo = run_lo;
                    best_len = a - run_lo;
                }
                run_lo = a + span;
            }
        }
        if (best_len > want) {
            best_len = want;
        }
        if (best_len >= 256ULL * 1024u * 1024u) {
            physical_memory_add_user_pool(best_lo, best_len);
            paging_uwin_high_window_set(best_lo, best_lo + best_len);
            char line[128];
            snprintf(line, sizeof(line), "[OS] [arm64] high window at %#llx..%#llx\n",
                     (unsigned long long)best_lo, (unsigned long long)(best_lo + best_len));
            serial_write_string(line);
        } else {
            serial_write_string("[OS] [arm64] no high window (no free RAM run)\n");
        }
    }
#endif

#if OS_CONFIG_ARM64_USER_4G_WINDOW_MB != 0
    if (get_total_memory_pages() * PAGE_SIZE >=
        (uint64_t)OS_CONFIG_ARM64_USER_WINDOW_MIN_RAM_MB * 1024u * 1024u) {
        const uint64_t size = (uint64_t)OS_CONFIG_ARM64_USER_4G_WINDOW_MB * 1024u * 1024u;
        if (physical_memory_region_is_free(PAGING_UWIN_4G_BASE, size)) {
            physical_memory_add_user_pool(PAGING_UWIN_4G_BASE, size);
            paging_uwin_4g_window_set(PAGING_UWIN_4G_BASE + size);
            char line[96];
            snprintf(line, sizeof(line), "[OS] [arm64] 4 GiB window at 0x100000000..%#llx\n",
                     (unsigned long long)(PAGING_UWIN_4G_BASE + size));
            serial_write_string(line);
        } else {
            serial_write_string("[OS] [arm64] no 4 GiB window (RAM there in use)\n");
        }
    }
#endif

    paging_uwin_exe_window_set(1);
    serial_write_string("[OS] [arm64] executable window at 0x10000..0x8000000\n");
}
