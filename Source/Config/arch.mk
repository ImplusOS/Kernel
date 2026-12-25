ARCH ?= x86_64

ifeq ($(ARCH),x86_64)
CC := x86_64-elf-gcc
LD := x86_64-elf-ld
OBJCOPY := x86_64-elf-objcopy
NASM := nasm
ARCH_DIR := Arch/x86_64

ARCH_CFLAGS := -mcmodel=small -mno-red-zone -mgeneral-regs-only -DPLATFORM_X86_64
ARCH_ASM_FORMAT := elf64
KERNEL_LDSCRIPT := Arch/x86_64/Linker/linker.ld
KERNEL_ENTRY := kernel_main
else ifeq ($(ARCH),arm64)
CC := aarch64-elf-gcc
LD := aarch64-elf-ld
OBJCOPY := aarch64-elf-objcopy
NASM := false
ARCH_DIR := Arch/arm64

ARCH_CFLAGS := -mstrict-align -mno-outline-atomics -mgeneral-regs-only -DPLATFORM_ARM64
KERNEL_LDSCRIPT := Arch/arm64/Linker/linker.ld
KERNEL_ENTRY := arm64_kernel_entry
else
$(error Unsupported ARCH: $(ARCH))
endif

KERNEL_CFLAGS := \
	-I$(KERNEL_ROOT) \
	-I$(KERNEL_ROOT)/Include \
	-I$(KERNEL_ROOT)/Arch/$(ARCH) \
	-I$(KERNEL_ROOT)/Core \
	-I$(KERNEL_ROOT)/Platform \
	-I$(ROOT_DIR)/Thirdparty \
	-I$(ROOT_DIR)/ThirdParty \
	-I$(ROOT_DIR)/libc/I_libc/Source/include \
	-I$(ROOT_DIR)/Library/Source \
	-ffreestanding -fstack-protector-strong -fPIE -fno-plt -fno-builtin \
	-nostdlib -nostartfiles -nodefaultlibs \
	-Wall -Wextra -Wtype-limits -Wconversion -Wsign-conversion -Wshadow \
	-Werror=trampolines \
	-MMD -MP -DKERNEL \
	-O2 -g0 -ffunction-sections -fdata-sections \
	$(ARCH_CFLAGS)

KERNEL_CFLAGS += $(EXTRA_KERNEL_CFLAGS)

KERNEL_LDFLAGS := -nostdlib --build-id=none -e $(KERNEL_ENTRY) -T $(KERNEL_LDSCRIPT) -pie --no-dynamic-linker -z max-page-size=0x1000 -z noexecstack --gc-sections

ifeq ($(CI),1)
KERNEL_CFLAGS += -Werror
endif
