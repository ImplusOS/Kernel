ROOT_DIR ?= $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../../..)

ARCH ?= x86_64

ifeq ($(ARCH),x86_64)
CC := x86_64-elf-gcc
LD := x86_64-elf-ld
OBJCOPY := x86_64-elf-objcopy
# -mgeneral-regs-only for the same reason as the kernel proper (see
# Kernel/Source/config/arch.mk): a driver module runs in kernel context on the
# interrupted thread's FPU/SSE registers, and nothing saves them on entry.
DRIVER_ARCH_CFLAGS := -mno-red-zone -mgeneral-regs-only -DPLATFORM_X86_64
endif

ifeq ($(ARCH),arm64)
CC := aarch64-elf-gcc
LD := aarch64-elf-ld
OBJCOPY := aarch64-elf-objcopy
# -mgeneral-regs-only: as on x86_64, and as for the arm64 kernel proper.
DRIVER_ARCH_CFLAGS := -mstrict-align -mno-outline-atomics -mgeneral-regs-only -DPLATFORM_ARM64
endif

DRIVER_BASE_CFLAGS := \
	-I$(ROOT_DIR)/Kernel/Source \
	-I$(ROOT_DIR)/Kernel/Source/include \
	-I$(ROOT_DIR)/Kernel/Source/Arch/$(ARCH) \
	-I$(ROOT_DIR)/Kernel/Source/Core \
	-I$(ROOT_DIR)/Kernel/Source/Platform \
	-I$(ROOT_DIR)/Kernel/Source/Drivers \
	-I$(ROOT_DIR)/Thirdparty -I$(ROOT_DIR)/ThirdParty -I$(ROOT_DIR)/libc/I_libc/Source/include \
	-ffreestanding -fno-stack-protector -fPIC -fno-builtin \
	$(DRIVER_ARCH_CFLAGS) -nostdlib -nostartfiles -nodefaultlibs \
	-Wall -Wextra -Wtype-limits -Wconversion -Wsign-conversion -Wshadow \
	-MMD -MP \
	-O2 -g0 -ffunction-sections -fdata-sections \
	-DIMPLUS_DRIVER_MODULE -DKERNEL

DRIVER_MODULE_CFLAGS += $(DRIVER_BASE_CFLAGS)

DRIVER_MODULE_LDFLAGS ?= -nostdlib -shared --build-id=none -Bsymbolic -e driver_module_init -z max-page-size=4096 --gc-sections

# Every C file of the driver's directory, except a Tests/ directory: those
# are host-compiled harnesses (FileSystem/FAT32/Tests/run.sh), not module code.
DRIVER_SRCS ?= $(sort $(shell find . -type d -name Tests -prune -o -type f -name '*.c' -print | sed 's|^\./||'))
DRIVER_BUILD_DIR ?= $(ROOT_DIR)/Build/Modules/$(ARCH)/$(DRIVER_NAME)
DRIVER_ELF ?= $(DRIVER_BUILD_DIR)/$(DRIVER_NAME).ELF
DRIVER_OBJS := $(patsubst %.c,$(DRIVER_BUILD_DIR)/%.o,$(DRIVER_SRCS))

.PHONY: all clean

all: $(DRIVER_ELF)

$(DRIVER_BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(DRIVER_MODULE_CFLAGS) -c $< -o $@

$(DRIVER_ELF): $(DRIVER_OBJS)
	@mkdir -p $(dir $@)
	$(LD) $(DRIVER_MODULE_LDFLAGS) $^ -o $@.tmp
	$(OBJCOPY) --strip-all -R .note -R .comment $@.tmp $@
	@rm -f $@.tmp

clean:
	rm -rf $(DRIVER_BUILD_DIR)

-include $(DRIVER_OBJS:.o=.d)
