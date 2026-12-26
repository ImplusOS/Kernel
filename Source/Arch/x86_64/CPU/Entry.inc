%define PERCPU_USER_RSP      0
%define PERCPU_KERNEL_RSP    8
%define PERCPU_FULL_RESTORE  16
%define PERCPU_FULL_RCX      24
%define PERCPU_FULL_R11      32
%define PERCPU_USER_CS       48
%define PERCPU_USER_SS       56
%define PERCPU_INT80         64
%define PERCPU_USER_FLUSH    72
%define PERCPU_ENTRY_RSP     80
%define PERCPU_SCRATCH       88

%define CR3_KERNEL_MASK      ~0x1FFF

extern g_kpti_user_bits
extern g_kpti_noflush
extern g_user_guard_on

%macro CLOSE_USER_ACCESS 0
    cmp byte [rel g_user_guard_on], 0
    je %%off
    clac
%%off:
%endmacro
