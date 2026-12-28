/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stratum/quiet_thread.h>

#include <signal.h>

int stm_quiet_thread_create(pthread_t *tid, void *(*fn)(void *), void *arg)
{
    sigset_t all, was;
    sigfillset(&all);
    int rc = pthread_sigmask(SIG_SETMASK, &all, &was);
    if (rc != 0) return rc;
    rc = pthread_create(tid, NULL, fn, arg);
    (void)pthread_sigmask(SIG_SETMASK, &was, NULL);
    return rc;
}
