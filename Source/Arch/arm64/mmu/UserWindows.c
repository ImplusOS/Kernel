 












#include "mmu/UserWindows.h"

#include "mmu/Paging_Main.h"
#include "MemoryManagement/Memory_Main.h"
#include "Drivers/Module/PCI_Main.h"
#include "Debug/serial/Serial.h"
#include "kernel/config.h"

#include <stdio.h>

 





void arm64_user_windows_after_pci(void)
{
    enum { MAX_RANGES = 96 };
    uint64_t lo[MAX_RANGES], hi[MAX_RANGES];
    uint32_t n = 0;
    const uint32_t count = pci_get_device_count();
    if (count == 0u) {
        serial_write_string("[OS] [arm64] no PCI scan: no MMIO window for Wine\n");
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
            if (addr == 0u || addr >= PAGING_WIN_HOLE_LIMIT ||
                addr + 0x1000u <= PAGING_WIN_HOLE_FIRST) {
                continue;
            }
            if (n == MAX_RANGES) {
                serial_write_string("[OS] [arm64] too many BARs: no MMIO window for Wine\n");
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
    uint64_t best_lo = 0, best_hi = 0, cur = PAGING_WIN_HOLE_FIRST;
    for (uint32_t k = 0; k <= n; ++k) {
        const uint64_t next = k < n ? lo[k] : PAGING_WIN_HOLE_LIMIT;
        const uint64_t a = (cur + align - 1u) & ~(align - 1u);
        const uint64_t b = next >= PAGING_WIN_HOLE_LIMIT ? PAGING_WIN_HOLE_LIMIT
                                                         : next & ~(align - 1u);
        if (b > a && b - a > best_hi - best_lo) {
            best_lo = a;
            best_hi = b;
        }
        if (k < n && hi[k] > cur) cur = hi[k];
    }
    if (best_hi - best_lo < 0x4000000ull) {  
        serial_write_string("[OS] [arm64] PCIe aperture full: no MMIO window for Wine\n");
        return;
    }
    paging_win_hole_window_set(best_lo, best_hi);
    char line[96];
    snprintf(line, sizeof(line), "[OS] [arm64] MMIO window for Wine at 0x%llx..0x%llx\n",
             (unsigned long long)best_lo, (unsigned long long)best_hi);
    serial_write_string(line);
}

void arm64_reserve_user_windows(void)
{
     




    if (physical_memory_region_is_free(PAGING_WIN_LOW_BASE,
                                       PAGING_WIN_LOW_LIMIT - PAGING_WIN_LOW_BASE)) {
        physical_memory_reserve_region(PAGING_WIN_LOW_BASE,
                                       PAGING_WIN_LOW_LIMIT - PAGING_WIN_LOW_BASE);
        paging_win_low_window_set(PAGING_WIN_LOW_BASE);
    } else if (physical_memory_region_is_free(PAGING_WIN_SHARED_DATA_BASE,
                                              PAGING_WIN_LOW_LIMIT - PAGING_WIN_SHARED_DATA_BASE)) {
        physical_memory_reserve_region(PAGING_WIN_SHARED_DATA_BASE,
                                       PAGING_WIN_LOW_LIMIT - PAGING_WIN_SHARED_DATA_BASE);
        paging_win_low_window_set(PAGING_WIN_SHARED_DATA_BASE);
        serial_write_string("[OS] [arm64] low window for Wine not free RAM; "
                            "only the user shared data page\n");
    } else {
        serial_write_string("[OS] [arm64] no low window for Wine\n");
    }
     



#if OS_CONFIG_ARM64_WOW64_HIGH_WINDOW_MB != 0
    if (get_total_memory_pages() * PAGE_SIZE >=
        (uint64_t)OS_CONFIG_ARM64_WOW64_HIGH_WINDOW_MIN_RAM_MB * 1024u * 1024u) {
        const uint64_t step = 16ULL * 1024u * 1024u;
        const uint64_t want = (uint64_t)OS_CONFIG_ARM64_WOW64_HIGH_WINDOW_MB * 1024u * 1024u;
        uint64_t best_lo = 0, best_len = 0, run_lo = PAGING_WIN_HIGH_FIRST;
        for (uint64_t a = PAGING_WIN_HIGH_FIRST; a <= PAGING_WIN_HIGH_LIMIT; a += step) {
            const int ok = a < PAGING_WIN_HIGH_LIMIT && physical_memory_region_is_free(a, step);
            if (!ok) {
                if (a - run_lo > best_len) {
                    best_lo = run_lo;
                    best_len = a - run_lo;
                }
                run_lo = a + step;
            }
        }
        if (best_len > want) {
            best_len = want;
        }
        if (best_len >= 256ULL * 1024u * 1024u) {
            physical_memory_reserve_region(best_lo, best_len);
            paging_win_high_window_set(best_lo, best_lo + best_len);
            char line[128];
            snprintf(line, sizeof(line), "[OS] [arm64] high window for Wine at %#llx..%#llx\n",
                     (unsigned long long)best_lo, (unsigned long long)(best_lo + best_len));
            serial_write_string(line);
        } else {
            serial_write_string("[OS] [arm64] no high window for Wine (no free RAM run)\n");
        }
    }
#endif
     


#if OS_CONFIG_ARM64_WIN64_4G_WINDOW_MB != 0
    if (get_total_memory_pages() * PAGE_SIZE >=
        (uint64_t)OS_CONFIG_ARM64_WOW64_HIGH_WINDOW_MIN_RAM_MB * 1024u * 1024u) {
        const uint64_t size = (uint64_t)OS_CONFIG_ARM64_WIN64_4G_WINDOW_MB * 1024u * 1024u;
        if (physical_memory_region_is_free(PAGING_WIN_4G_BASE, size)) {
            physical_memory_reserve_region(PAGING_WIN_4G_BASE, size);
            paging_win_4g_window_set(PAGING_WIN_4G_BASE + size);
            char line[96];
            snprintf(line, sizeof(line), "[OS] [arm64] 4 GiB window for Wine at 0x100000000..%#llx\n",
                     (unsigned long long)(PAGING_WIN_4G_BASE + size));
            serial_write_string(line);
        } else {
            serial_write_string("[OS] [arm64] no 4 GiB window for Wine (RAM there in use)\n");
        }
    }
#endif
     



    paging_win_exe_window_set(1);
    serial_write_string("[OS] [arm64] executable window for Wine at 0x10000..0x8000000\n");
}
