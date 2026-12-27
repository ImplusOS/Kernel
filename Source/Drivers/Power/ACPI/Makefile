DRIVER_NAME := ACPI_Driver

ACPI_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
ROOT_DIR ?= $(abspath $(ACPI_DIR)/../../../../..)
UACPI_DIR := $(ROOT_DIR)/Vendor/Library/uacpi
UACPI_FLAGS := -I$(UACPI_DIR)/include -DUACPI_NATIVE_MMIO -DUACPI_DEFAULT_LOG_LEVEL=UACPI_LOG_WARN

DRIVER_SRCS := $(sort $(wildcard *.c))
DRIVER_MODULE_CFLAGS := $(UACPI_FLAGS)

include ../../Module.mk

UACPI_OBJS := $(patsubst $(UACPI_DIR)/source/%.c,$(DRIVER_BUILD_DIR)/uacpi/%.o,$(sort $(wildcard $(UACPI_DIR)/source/*.c)))

$(DRIVER_BUILD_DIR)/uacpi/%.o: $(UACPI_DIR)/source/%.c
	@mkdir -p $(dir $@)
	$(CC) $(filter-out -W%,$(DRIVER_MODULE_CFLAGS)) -c $< -o $@

$(DRIVER_ELF): $(UACPI_OBJS)

-include $(UACPI_OBJS:.o=.d)
