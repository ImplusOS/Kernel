PLATFORM_SRCS := $(shell find Platform -type d -name Tests -prune -o -type f -name '*.c' -print | sort)
ifeq ($(ARCH),arm64)
PLATFORM_SRCS := $(filter-out \
	Platform/Interrupt/Interrupts.c \
	Platform/Interrupt/IOAPIC.c \
	Platform/Interrupt/LAPIC.c, \
	$(PLATFORM_SRCS))
endif
OBJS += $(patsubst %.c,$(KERNEL_BUILD)/%.o,$(PLATFORM_SRCS))
