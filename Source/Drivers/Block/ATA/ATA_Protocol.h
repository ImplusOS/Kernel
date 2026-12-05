#pragma once
#include <stdbool.h>
#include <stdint.h>

bool ata_init(uint64_t partition_lba);
bool ata_read(uint64_t lba, uint8_t *buffer, uint32_t sectors);
bool ata_write(uint64_t lba, const uint8_t *buffer, uint32_t sectors);
bool ata_is_working(void);
uint32_t ata_get_device_count(void);
bool ata_select_device(uint32_t index);
uint64_t ata_get_total_bytes(void);

/* Supplied by the file that compiles this protocol in (ATA_Module.c): the
 * PCI function of the IDE controller (class 01h, subclass 01h) whose I/O
 * BARs replace the ISA compatibility ports, or false when there is none. */
bool ata_find_ide_controller(uint8_t *bus, uint8_t *dev, uint8_t *func);
