/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef STRATUM_V2_QUIET_THREAD_H
#define STRATUM_V2_QUIET_THREAD_H

#include <pthread.h>

/* pthread_create of a thread that takes none of the process's signals: they
 * stay with the threads that wait for them. Here and not at the caller:
 * <signal.h> has si_uid for a macro on Linux, and an inode a field of that
 * name. */
int stm_quiet_thread_create(pthread_t *tid, void *(*fn)(void *), void *arg);

#endif
