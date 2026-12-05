DRIVER_NAME := ATA_Driver

# ATA_Protocol.c is the task-file protocol itself; ATA_Module.c compiles it
# in (#include) after defining the port I/O it uses on top of the driver API,
# so it is not a translation unit of its own.
DRIVER_SRCS := ATA_Module.c

include ../../module.mk
