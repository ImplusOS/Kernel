DRIVER_NAME := AHCI_Driver

# AHCI_Protocol.c is the controller/port protocol itself; AHCI_Module.c
# compiles it in (#include) with the kernel services it names rebound to the
# driver API, so it is not a translation unit of its own.
DRIVER_SRCS := AHCI_Module.c

include ../../module.mk
