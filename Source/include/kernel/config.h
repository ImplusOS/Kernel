#pragma once

#ifndef GDT_KERNEL_CODE
#define GDT_KERNEL_CODE      0x08
#endif
#ifndef GDT_KERNEL_DATA
#define GDT_KERNEL_DATA      0x10
#endif
#ifndef GDT_USER_COMPAT_CODE
#define GDT_USER_COMPAT_CODE 0x18
#endif
#ifndef GDT_USER_DATA
#define GDT_USER_DATA        0x20
#endif
#ifndef GDT_USER_CODE
#define GDT_USER_CODE        0x28
#endif
#ifndef GDT_TSS
#define GDT_TSS              0x30
#endif

/* Copy-on-write fork (TODO_Chromium_LinuxABI.md bucket B, sections 11.3/12.3).
 *
 * process_fork() shares the parent's pages into the child read-only and
 * copies them lazily on the first write (paging_cow_clone_user_range /
 * paging_handle_cow_fault), backed by physical-page refcounts in
 * Memory_Main.c. The eager alternative duplicates the whole address space --
 * Chromium's is around 400 MB, a measured eager fork took ~5 s, and its
 * zygote forks once per renderer.
 *
 * What it took to make it correct:
 *   - clone both user ranges the eager path copies (the child used to get no
 *     stack and no mmap arena);
 *   - keep a page copy-on-write through a second fork, and keep "read-only"
 *     and "copy-on-write" distinct in mprotect();
 *   - unshare before any kernel write into user memory (CR0.WP is clear, so
 *     the kernel would otherwise write through into the shared frame);
 *   - stop the parent's other threads for the duration of the fork
 *     (process_fork_hold_acquire), since the clone rewrites the parent's page
 *     tables in place -- the equivalent of Linux holding mmap_lock.
 * -DKERNEL_COW_FORK=0 restores the eager copy. */
#ifndef KERNEL_COW_FORK
#define KERNEL_COW_FORK 1
#endif

/*
 * TLB shootdown is synchronous: smp_tlb_shootdown_cr3() does not return until
 * every CPU that could hold a stale translation has invalidated it. There is
 * no switch for it because there is no safe setting other than on -- a
 * fire-and-forget shootdown lets the sender free a page, narrow its protection
 * or hand its address range back to the allocator while another CPU is still
 * writing through the old translation, which is what made headless Chromium
 * die of memory corruption within a minute under `-smp >1` while surviving
 * indefinitely under `-smp 1`.
 *
 * What makes the wait affordable is that the request names an address space:
 * without PCID an x86 CR3 load flushes the whole TLB, so only the CPUs
 * currently running that CR3 have to answer. See
 * Arch/x86_64/smp/SMP_Main.c.
 */

#ifndef OS_CONFIG_PROCESS_MAX_COUNT
#ifdef PROCESS_MAX_COUNT_CONFIG
#define OS_CONFIG_PROCESS_MAX_COUNT PROCESS_MAX_COUNT_CONFIG
#else
/* Tasks, not processes: every thread takes a slot. 256 ran out while
 * browsing -- each Chromium renderer has ~25 threads, and a few tabs plus the
 * GPU/network/audio/storage processes crossed it; pthread_create() then
 * failed and the new process died on CHECK(io_thread_->StartWithOptions()).
 * 512 ran out with Firefox, Chromium and Wine open together: the two
 * browsers alone hold ~500 tasks (slots are handed out lowest-free, and pid
 * 506 was in use), and Wine's server and services crossed it -- Chromium's
 * pthread_create() got EAGAIN and Firefox died on a NULL write right after
 * failing to start a thread. 1024 is the supported ceiling
 * (OS_CONFIG_PROCESS_MAX_COUNT_MAX). */
#define OS_CONFIG_PROCESS_MAX_COUNT 1024
#endif
#endif

#ifndef OS_CONFIG_FILE_MAX_FD
#ifdef FILE_MAX_FD_CONFIG
#define OS_CONFIG_FILE_MAX_FD FILE_MAX_FD_CONFIG
#else
/* NOTE: this is a *global*, system-wide fd table (Syscall_File.c), shared
 * by every process, not a per-process limit. The socket ranges (inet
 * 512..767, AF_UNIX 768..1023) sit inside its numeric span and are skipped,
 * so files are 0..511 plus 1024..OS_CONFIG_FILE_MAX_FD-1. Linux-ABI processes,
 * which see per-process numbers, get the upper part; native programs, which
 * index 1024-entry tables by the raw number, get the lower one to themselves
 * (allocate_fd_locked(), Syscall_File.c).
 *
 * The AF_UNIX range used to live inside this table (192..255, under the X
 * server's 256-client limit), so the table skipped it. Linux programs now see
 * per-process descriptor numbers (Compat/Linux/Linux_FdTable.c) rather than
 * these global ones, and AF_UNIX moved to 768..1023 (UnixSocket.h); the whole
 * 0..511 range is files again. 192 slots were not enough for Chromium alone
 * -- ~130 open files plus ~40 shared-memory regions -- and once they ran out
 * it could not create the buffer for its next frame and terminated itself
 * ("Creating shared memory in /dev/shm/... failed: Too many open files").
 * 512 ran out the same way once Chromium was multi-process for real: a
 * YouTube tab plus the GPU, network and audio processes held ~490 -- every
 * child keeps its own descriptors for the resource packs and ICU data, on
 * top of its shared-memory regions -- and new renderers failed to start.
 * 2048 (1536 files) was then the next wall once a Linux process could raise
 * RLIMIT_NOFILE past 1024 (Compat/Linux/Linux_FdTable.c): a Chromium
 * network service reloading a page from cache holds ~1000 descriptors on
 * its own (a /dev/shm data pipe and a disk-cache file per response). Each
 * slot costs ~280 bytes of BSS across the file tables.
 *
 * 8192 for Wine: every Wine thread holds three pipe descriptors and
 * wineserver two more for it, and the Steam client with its Chromium web
 * helper runs several hundred threads across a dozen processes on top of
 * their files and shared-memory sections (PIPE_MAX_COUNT, Syscall_File.c). */
#define OS_CONFIG_FILE_MAX_FD 8192
#endif
#endif

#ifndef OS_CONFIG_FILE_MAX_DIR_HANDLE
#ifdef FILE_MAX_DIR_HANDLE_CONFIG
#define OS_CONFIG_FILE_MAX_DIR_HANDLE FILE_MAX_DIR_HANDLE_CONFIG
#else
/* Kept <= OS_CONFIG_FILE_MAX_FD. */
#define OS_CONFIG_FILE_MAX_DIR_HANDLE 192
#endif
#endif

#ifndef PROCESS_MAX_COUNT_CONFIG
#define PROCESS_MAX_COUNT_CONFIG OS_CONFIG_PROCESS_MAX_COUNT
#endif

#ifndef FILE_MAX_FD_CONFIG
#define FILE_MAX_FD_CONFIG OS_CONFIG_FILE_MAX_FD
#endif

#ifndef FILE_MAX_DIR_HANDLE_CONFIG
#define FILE_MAX_DIR_HANDLE_CONFIG OS_CONFIG_FILE_MAX_DIR_HANDLE
#endif

#define OS_CONFIG_PROCESS_MAX_COUNT_MIN   1
#define OS_CONFIG_PROCESS_MAX_COUNT_MAX   1024
#define OS_CONFIG_FILE_MAX_FD_MIN         4
/* Must stay below Syscall_Epoll.c's epoll numbering (0x4000). Numbers from
 * 1024 up are given to Linux-ABI processes only (see above), so the POSIX
 * layer's 1024-entry tables never see them. */
#define OS_CONFIG_FILE_MAX_FD_MAX         0x4000
#define OS_CONFIG_FILE_MAX_DIR_HANDLE_MIN 4
#define OS_CONFIG_FILE_MAX_DIR_HANDLE_MAX 256

#if (PROCESS_MAX_COUNT_CONFIG < OS_CONFIG_PROCESS_MAX_COUNT_MIN) || \
    (PROCESS_MAX_COUNT_CONFIG > OS_CONFIG_PROCESS_MAX_COUNT_MAX)
#error "PROCESS_MAX_COUNT_CONFIG is out of supported range"
#endif

#if (FILE_MAX_FD_CONFIG < OS_CONFIG_FILE_MAX_FD_MIN) || \
    (FILE_MAX_FD_CONFIG > OS_CONFIG_FILE_MAX_FD_MAX)
#error "FILE_MAX_FD_CONFIG is out of supported range"
#endif

#if (FILE_MAX_DIR_HANDLE_CONFIG < OS_CONFIG_FILE_MAX_DIR_HANDLE_MIN) || \
    (FILE_MAX_DIR_HANDLE_CONFIG > OS_CONFIG_FILE_MAX_DIR_HANDLE_MAX)
#error "FILE_MAX_DIR_HANDLE_CONFIG is out of supported range"
#endif

#if FILE_MAX_DIR_HANDLE_CONFIG > FILE_MAX_FD_CONFIG
#error "FILE_MAX_DIR_HANDLE_CONFIG must be <= FILE_MAX_FD_CONFIG"
#endif

#ifndef OS_CONFIG_SMP_MAX_CPUS
#define OS_CONFIG_SMP_MAX_CPUS 16
#endif

/* Kernel/Drivers/Module/DriverModule.c's g_modules[] table size. Decoupled
 * from BOOT_INFO's MAX_LOADED_FILES (kernel/boot_info.h, 32): that constant
 * bounds how many .ELF files the bootloader can preload before kernel_main
 * even runs, while this one also has to make room for driver modules
 * loaded post-boot (driver_module_manager_load_from_vfs()), so it must be
 * >= MAX_LOADED_FILES. */
#ifndef OS_CONFIG_DRIVER_MODULE_MAX_COUNT
#define OS_CONFIG_DRIVER_MODULE_MAX_COUNT 64
#endif

#ifndef OS_CONFIG_SMP_ENABLED
#define OS_CONFIG_SMP_ENABLED 1
#endif

#ifndef OS_CONFIG_LOG_FILE_MAX_BYTES
#define OS_CONFIG_LOG_FILE_MAX_BYTES (512 * 1024)
#endif

/* Boot hand-off animation. With this set, the last thing the kernel does to
 * the boot screen is freeze it, scale it to 150% and dissolve it to black on
 * an ease-in-out curve (Kernel/Source/Boot/BootAnim.c); the init process then
 * brings its own first screen back in from 50% (Userland/Source/Userland.c).
 * Set to 0 for a boot that hands over on the bare boot screen -- the two
 * halves are independent, so the kernel half can be dropped on its own.
 * Costs OS_CONFIG_BOOT_FADE_MS of wall time plus one full-screen snapshot on
 * the kernel heap, both released before userland starts. */
#ifndef OS_CONFIG_BOOT_FADE
#define OS_CONFIG_BOOT_FADE 1
#endif

/* Wall-clock length of the kernel half of that transition, in milliseconds.
 * The loop is time-driven, so this is what the animation actually takes: a
 * panel too large to blit at 60 Hz loses frames, not time. */
#ifndef OS_CONFIG_BOOT_FADE_MS
#define OS_CONFIG_BOOT_FADE_MS 420u
#endif

/* Always-on, one-line-per-event log of foreign (Linux-ABI) program launches:
 * exec, the interpreter that will run it, and the exit status -- a handful of
 * lines per program, cheap enough to leave on in a release boot, and enough
 * to see *that* an app started and how long it took. Read it
 * from inside the OS at /dev/kmsg (Core/vfs/DevFS.c). */
#ifndef OS_CONFIG_FOREIGN_LAUNCH_LOG
#define OS_CONFIG_FOREIGN_LAUNCH_LOG 1
#endif

/* Early wakeups for poll(2)/select(2)/epoll_wait(2) and the pipe/pty waits
 * (Core/syscall/Poll_Wait.c). With this off, those waits serve out their full
 * sleep slice exactly as they did before the mechanism existed -- slower to
 * react, but with no wakeup bookkeeping at all. It is a switch rather than a
 * constant because the bookkeeping is subtle (see
 * Docs/Others/TODO_Performance_LinuxApps.md section 9): getting it wrong
 * costs a CPU spin, and being able to rule it out in one build is worth more
 * than the latency it buys. */
#ifndef OS_CONFIG_POLL_WAIT_WAKEUPS
#define OS_CONFIG_POLL_WAIT_WAKEUPS 1
#endif

/* Read cache in front of the block layer (Platform/io/Block_Cache.c). Set to
 * 0 to send every disk_read() straight at the medium again, which is useful
 * for measuring what the cache is worth on a given machine and for ruling it
 * out when chasing a filesystem bug. */
#ifndef OS_CONFIG_BLOCK_CACHE
#define OS_CONFIG_BLOCK_CACHE 1
#endif

#ifndef OS_CONFIG_SIGNAL_HANDLER_MAX_PER_PROCESS
#define OS_CONFIG_SIGNAL_HANDLER_MAX_PER_PROCESS 32
#endif

#ifndef OS_CONFIG_PENDING_SIGNAL_MAX_PER_PROCESS
#define OS_CONFIG_PENDING_SIGNAL_MAX_PER_PROCESS 32
#endif

#ifndef OS_CONFIG_NET_IPV4_ADDR
#define OS_CONFIG_NET_IPV4_ADDR 0x0A00020FULL
#endif

#ifndef OS_CONFIG_NET_IPV4_MASK
#define OS_CONFIG_NET_IPV4_MASK 0xFFFFFF00ULL
#endif

#ifndef OS_CONFIG_NET_IPV4_GATEWAY
#define OS_CONFIG_NET_IPV4_GATEWAY 0x0A000202ULL
#endif

/* The same, for the other two Linux ABIs the kernel runs (see
 * Docs/Architecture/Compat_Layers.md): 32-bit x86 programs on the x86_64
 * kernel and AArch64 programs on the arm64 kernel. Debian/Ubuntu multiarch
 * directory names first, then the plain FHS ones a non-multiarch runtime
 * (Alpine, a hand-staged sysroot) uses. */
#ifndef OS_CONFIG_LINUX_RUNTIME_LIB_PATH_I386
#define OS_CONFIG_LINUX_RUNTIME_LIB_PATH_I386 \
    "/lib:/lib/i386-linux-gnu:/usr/lib/i386-linux-gnu:/usr/lib32:/usr/lib"
#endif
#ifndef OS_CONFIG_LINUX_RUNTIME_LIB_PATH_ARM64
#define OS_CONFIG_LINUX_RUNTIME_LIB_PATH_ARM64 \
    "/lib64:/lib/aarch64-linux-gnu:/usr/lib/aarch64-linux-gnu:/usr/lib"
#endif

/* Linux programs built for the other CPU: x86_64 programs on the arm64
 * kernel, AArch64 programs on the x86_64 kernel. exec() and spawn start the
 * translator for that CPU in their place -- <dir>/x86_64.ELF or
 * <dir>/aarch64.ELF, built from Userland/Application/Translator -- which
 * loads and interprets the program (see Docs/Architecture/Compat_Layers.md,
 * section 7). The same job binfmt_misc + qemu-user do on Linux. An empty
 * string turns it off; so does a missing translator file. */
#ifndef OS_CONFIG_TRANSLATOR_DIR
#define OS_CONFIG_TRANSLATOR_DIR "/Userland/Translator"
#endif

/* Linux i386 (32-bit x86) programs on the x86_64 kernel.
 *
 * A 32-bit program can only address the low 4 GiB, and on x86_64 every
 * address space carries the kernel's identity map of exactly that range
 * (Arch/x86_64/mmu/Paging_Main.c): a low virtual address is the kernel's
 * pointer to the same physical address. So a 32-bit process gets one window
 * of it, whose physical frames are withheld from the allocator at boot (as
 * for the BusyBox ET_EXEC window) and whose identity entries are removed from
 * that process's page tables -- everything the process maps, its image, ld.so,
 * brk, mmap and stack, lives inside it. The base covers the conventional
 * non-PIE i386 link address 0x08048000.
 *
 * The cost is OS_CONFIG_LINUX_I386_WINDOW_SIZE bytes of RAM whether or not a
 * 32-bit program ever runs; 0 disables i386 support (and the reservation).
 * Must be a multiple of 2 MiB and at least 64 MiB. The reservation is skipped,
 * and i386 programs refused, if any frame of the window is not free RAM when
 * the kernel boots. */
#ifndef OS_CONFIG_LINUX_I386_WINDOW_BASE
#define OS_CONFIG_LINUX_I386_WINDOW_BASE 0x08000000ULL
#endif
#ifndef OS_CONFIG_LINUX_I386_WINDOW_SIZE
#define OS_CONFIG_LINUX_I386_WINDOW_SIZE (256ULL * 1024ULL * 1024ULL)
#endif

/* 32-bit Windows programs (Wine WoW64) on the arm64 kernel: address space
 * above 2 GiB.
 *
 * A large-address-aware 32-bit Windows program may use all of the low 4 GiB,
 * but on arm64 every address space carries the kernel's identity map of it,
 * and RAM starts at 1 GiB. A process only gets the windows it may shadow
 * (Arch/arm64/mmu/Paging_Main.h): 128 MiB at the bottom, ~736 MiB in the
 * PCIe aperture and 256 MiB below 2 GiB -- about 1.1 GiB in three pieces,
 * where 64-bit Windows gives such a program 4 GiB. Steam's client update
 * asks for a single 331 MiB block on top of what it already holds, did not
 * get it, and died. This window is RAM in [2 GiB, 4 GiB) withheld from the
 * allocator at boot, as the 256 MiB below 2 GiB already is, so a process
 * may map private pages there.
 *
 * The cost is the window's size in RAM whether or not Wine ever runs, so it
 * is only taken on a machine with at least ..._MIN_RAM_MB of RAM, and only
 * where every frame is still free RAM at boot (in 16 MiB steps: the largest
 * free run up to the size). 0 disables it. Only 32-bit programs marked large
 * address aware can use it -- Wine keeps the others below 2 GiB. */
#ifndef OS_CONFIG_ARM64_WOW64_HIGH_WINDOW_MB
#define OS_CONFIG_ARM64_WOW64_HIGH_WINDOW_MB 1024u
#endif
#ifndef OS_CONFIG_ARM64_WOW64_HIGH_WINDOW_MIN_RAM_MB
#define OS_CONFIG_ARM64_WOW64_HIGH_WINDOW_MIN_RAM_MB 6144u
#endif

/* 64-bit Windows programs (Wine) on the arm64 kernel: address space at
 * 4 GiB.
 *
 * Wine looks for some of a 64-bit process's memory upward from 4 GiB (its
 * per-thread kernel stacks; a 64-bit image whose preferred base is taken).
 * On arm64 that is the kernel's identity map of RAM, so the search stopped at
 * once and Wine fell back on its one reserved area above 4 GiB, 32 MiB at
 * 128 TiB. That area is also where a program built for high-entropy ASLR
 * gets its ordinary heap and stacks first, above 8 TiB, which Windows never
 * does: the 64-bit Steam client packs pointers into 43 bits and crashed.
 * This window is RAM from exactly 4 GiB, withheld at boot like the others
 * (Arch/arm64/mmu/Paging_Main.h), so the search succeeds where it starts;
 * the translator then keeps the 128 TiB area from Wine (Userland/Application/
 * Translator/README.md). Taken only with at least ..._MIN_RAM_MB of RAM and
 * when every frame is free at boot; 0 disables it. */
#ifndef OS_CONFIG_ARM64_WIN64_4G_WINDOW_MB
#define OS_CONFIG_ARM64_WIN64_4G_WINDOW_MB 256u
#endif

/* Where the init process lives inside the image, as the kernel sees it in
 * the VFS. This is image layout rather than kernel behaviour, so it is named
 * once here instead of being spelled out at every place that needs it
 * (kernel_main's boot-process registration, and the /proc/<pid>/{cmdline,exe}
 * fallbacks in Core/vfs/ProcFS.c). */
#ifndef OS_CONFIG_USERLAND_INIT_PATH
#define OS_CONFIG_USERLAND_INIT_PATH "/Userland/Userland.ELF"
#endif

/* Display name of the same process (process_t.name). Kept separate from the
 * path above because it is a basename, not a path. */
#ifndef OS_CONFIG_USERLAND_INIT_NAME
#define OS_CONFIG_USERLAND_INIT_NAME "Userland.ELF"
#endif

/* Value of LD_LIBRARY_PATH the kernel gives a Linux-ABI process it starts
 * itself (Core/process/ProcessManager_Create.c). This is the staged Linux
 * runtime's library layout -- the moral equivalent of the rpath a distro's
 * ld.so is built with -- so it belongs to the platform, beside the
 * interpreter path the ELF loader found in PT_INTERP, and names no
 * application or service.
 *
 * Everything application- or service-specific (DISPLAY, DOOMWADDIR, GDK_*,
 * LD_PRELOAD, ...) lives in Userland instead: Userland/API/Source/LinuxEnv.c
 * hands it to the launcher, which passes it in with
 * SYSCALL_PROCESS_SPAWN_ELF_ENV. */
#ifndef OS_CONFIG_LINUX_RUNTIME_LIB_PATH
#define OS_CONFIG_LINUX_RUNTIME_LIB_PATH \
    "/lib64:/usr/lib/x86_64-linux-gnu:/usr/lib"
#endif
