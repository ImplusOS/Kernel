#pragma once

#include <stdbool.h>
#include <stdint.h>

int64_t linux_ptrace(uint64_t request, uint64_t tid, uint64_t address, uint64_t data);
int64_t linux_process_vm(bool writes, uint64_t pid, uint64_t local, uint64_t local_count,
                         uint64_t remote, uint64_t remote_count, uint64_t flags);
void linux_trace_expect_child(uint64_t clone_flags);
bool linux_trace_begins(uint64_t saved_rsp, uint64_t number, const uint64_t arguments[6]);
uint64_t linux_trace_place(uint64_t saved_rsp);
void linux_trace_ended(uint64_t saved_rsp, uint64_t called_from);
