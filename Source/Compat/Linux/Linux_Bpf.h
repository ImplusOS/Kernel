#pragma once

#include <stdint.h>

#include "Core/Ebpf/EbpfProgram.h"

int64_t linux_bpf(uint64_t command, uint64_t attributes, uint64_t size);
ebpf_program_t *linux_bpf_program_of(int32_t fd);
