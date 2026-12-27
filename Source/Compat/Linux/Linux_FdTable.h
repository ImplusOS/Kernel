#pragma once

#include <stdbool.h>
#include <stdint.h>

#define LXFD_MAX 4096

void lxfd_fork(int32_t parent_pid, int32_t child_pid);

int32_t lxfd_give_stdio(int32_t child_pid, const int32_t stdio[3]);

void lxfd_release_process(int32_t pid, void (*on_ref)(int32_t global));

int32_t lxfd_get(int32_t ufd);

int32_t lxfd_install(int32_t global, int cloexec, int32_t min_ufd);

int32_t lxfd_count(int32_t global);

int32_t lxfd_hold(int32_t ufd);
bool lxfd_hold_number(int32_t global);
bool lxfd_release_held(int32_t global);

int32_t lxfd_set(int32_t ufd, int32_t global, int cloexec,
                 int32_t *replaced, int *replaced_last);

int lxfd_remove(int32_t ufd, int32_t *global_out);

int lxfd_get_cloexec(int32_t ufd);
int lxfd_set_cloexec(int32_t ufd, int on);

void lxfd_exec_close_cloexec(void (*closer)(int32_t global));

int lxfd_table_exists(int32_t owner_pid);

int32_t lxfd_next_open(int32_t pid, int32_t after);

int32_t lxfd_get_for(int32_t pid, int32_t ufd);

int lxfd_get_nofile(int32_t pid, uint32_t *cur_out, uint32_t *max_out);

int lxfd_set_nofile(uint32_t cur, uint32_t max);
