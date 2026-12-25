











DRIVER_RESIDENT_DIRS := Drivers/Module
DRIVER_RESIDENT_SRCS := $(shell find $(DRIVER_RESIDENT_DIRS) -type f -name '*.c' -print 2>/dev/null | sort)
OBJS += $(patsubst %.c,$(KERNEL_BUILD)/%.o,$(DRIVER_RESIDENT_SRCS))
