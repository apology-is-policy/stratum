/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stratumd --device-fd: the device is the file its starter has open, and the name only
 * names it. A real daemon, for the descriptor has to come through an exec.
 */
#include "tharness.h"
#include "tsock.h"
#include "test_fs_common.h"

#include <stratum/block.h>
#include <stratum/fs.h>

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

enum { AT = 7 };              /* the number the device is handed over as */
static char g_socks[2][256], g_log[256];
static const char *g_sock = g_socks[0];   /* the daemon's that is started or asked */

typedef struct { char image[256], key[256]; } volume;

static volume make_volume(const char *tag)
{
    volume v;
    make_tmp(tag);
    snprintf(v.image, sizeof v.image, "%s", g_tmp_path);
    snprintf(v.key, sizeof v.key, "%s", g_key_path);
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(v.image, &fopts));
    for (int i = 0; i < 2; i++) {
        snprintf(g_socks[i], sizeof g_socks[i], "%s/stm_devfd_%d_%s.%d.sock", stm_test_dir(), (int)getpid(), tag, i);
        unlink(g_socks[i]);
    }
    snprintf(g_log, sizeof g_log, "%s/stm_devfd_%d_%s.log", stm_test_dir(), (int)getpid(), tag);
    return v;
}

static void drop_volume(const volume *v)
{
    unlink(v->image);
    unlink(v->key);
    for (int i = 0; i < 2; i++) unlink(g_socks[i]);
    unlink(g_log);
}

static uint64_t sum_of(const char *path)
{
    static uint64_t words[1u << 17];
    uint64_t h = 1469598103934665603ull;
    int fd = open(path, O_RDONLY);
    STM_ASSERT(fd >= 0);
    ssize_t n;
    while ((n = read(fd, words, sizeof words)) > 0) {
        STM_ASSERT_EQ(n % 8, (ssize_t)0);
        for (ssize_t i = 0; i < n / 8; i++) h = (h ^ words[i]) * 1099511628211ull;
    }
    STM_ASSERT_EQ(n, (ssize_t)0);
    close(fd);
    return h;
}

/* The daemon with `argv` behind its own name, `dev` open as `at` (nothing there for dev < 0) and its output in g_log. */
static pid_t start_as(int dev, int at, const char *const argv[])
{
    const char *bin = getenv("STM_STRATUMD_BIN");
    const char *all[16];
    size_t n = 1;
    STM_ASSERT(bin != NULL);
    all[0] = bin;
    while (argv[n - 1]) {
        STM_ASSERT(n < sizeof all / sizeof all[0] - 1);
        all[n] = argv[n - 1];
        n++;
    }
    all[n] = NULL;
    pid_t pid = fork();
    STM_ASSERT(pid >= 0);
    if (pid != 0) return pid;
    int out = open(g_log, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (out < 0 || dup2(out, 1) < 0 || dup2(out, 2) < 0) _exit(126);
    if (dev < 0) close(at);
    else if (dev != at && dup2(dev, at) < 0) _exit(126);
    execv(bin, (char *const *)(uintptr_t)all);
    _exit(127);
}

static pid_t start(int dev, int at, const char *key, const char *name, const char *n, bool ro)
{
    const char *const argv[] = { name, "--listen", g_sock, "--keyfile", key, "--device-fd", n,
                                 ro ? "--read-only" : NULL, NULL };
    return start_as(dev, at, argv);
}

/* Whether it answers a Tversion before it ends. */
static bool serves(pid_t pid)
{
    static const uint8_t ask[21] = { 21, 0, 0, 0, 100, 0xFF, 0xFF, 0, 0, 1, 0, 8, 0,
                                     '9', 'P', '2', '0', '0', '0', '.', 'L' };
    for (int i = 0; i < 1500; i++) {
        struct sockaddr_un addr;
        tsock_addr(&addr, g_sock);
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        STM_ASSERT(fd >= 0);
        if (connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0) {
            struct timeval tv = { .tv_sec = 20, .tv_usec = 0 };
            uint8_t got[64];
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            bool ok = write(fd, ask, sizeof ask) == (ssize_t)sizeof ask &&
                      read(fd, got, sizeof got) >= 5 && got[4] == 101;
            close(fd);
            return ok;
        }
        close(fd);
        siginfo_t gone = { 0 };
        if (waitid(P_PID, (id_t)pid, &gone, WEXITED | WNOHANG | WNOWAIT) == 0 && gone.si_pid == pid)
            return false;
        usleep(20 * 1000);
    }
    return false;
}

static int status_at_end(pid_t pid)
{
    int status = -1;
    for (int i = 0; i < 1500; i++) {
        if (waitpid(pid, &status, WNOHANG) == pid) return status;
        usleep(20 * 1000);
    }
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    return -1;
}

static void stop(pid_t pid)
{
    kill(pid, SIGTERM);
    STM_ASSERT_EQ(status_at_end(pid), 0);
    unlink(g_sock);
}

static bool said(const char *what)
{
    char text[4096];
    int fd = open(g_log, O_RDONLY);
    STM_ASSERT(fd >= 0);
    ssize_t n = read(fd, text, sizeof text - 1);
    close(fd);
    text[n < 0 ? 0 : n] = 0;
    if (strstr(text, what)) return true;
    fprintf(stderr, "wanted \"%s\", the daemon said: %s\n", what, text);
    return false;
}

static void ends_and_says(pid_t pid, const char *why)
{
    int status = status_at_end(pid);
    STM_ASSERT(WIFEXITED(status) && WEXITSTATUS(status) != 0 && WEXITSTATUS(status) < 126);
    STM_ASSERT(said(why));
}

/* It ends by itself, says why, and the volume is what it was. */
static void refused(const volume *v, int dev, int at, const char *n, bool ro, const char *why)
{
    uint64_t was = sum_of(v->image);
    ends_and_says(start(dev, at, v->key, "card/3", n, ro), why);
    STM_ASSERT_EQ(sum_of(v->image), was);
}

static int opened(const char *path, int flags)
{
    int fd = open(path, flags);
    STM_ASSERT(fd >= 0);
    return fd;
}

STM_TEST(device_fd_is_the_device_and_the_name_is_not_opened)
{
    /* The name leads to a volume too, whose key would not open the one that is served. */
    volume other = make_volume("devfd_other");
    volume v = make_volume("devfd_served");
    uint64_t was = sum_of(v.image), other_was = sum_of(other.image);
    int dev = opened(v.image, O_RDWR);
    pid_t pid = start(dev, AT, v.key, other.image, "7", false);
    STM_ASSERT(serves(pid));
    stop(pid);
    STM_ASSERT_NE(sum_of(v.image), was);
    STM_ASSERT_EQ(sum_of(other.image), other_was);

    /* And to nothing, which stays nothing. */
    pid = start(dev, AT, v.key, "card/3", "7", false);
    STM_ASSERT(serves(pid));
    stop(pid);
    STM_ASSERT(access("card/3", F_OK) != 0);
    close(dev);
    unlink(other.image);
    unlink(other.key);
    drop_volume(&v);
}

STM_TEST(device_fd_open_for_reading_alone_is_served_read_only)
{
    volume v = make_volume("devfd_ro");
    int dev = opened(v.image, O_RDONLY);
    refused(&v, dev, AT, "7", false, "open for reading alone, and --read-only is not given");
    uint64_t was = sum_of(v.image);
    pid_t pid = start(dev, AT, v.key, "card/2", "7", true);
    STM_ASSERT(serves(pid));
    stop(pid);
    STM_ASSERT_EQ(sum_of(v.image), was);
    close(dev);
    drop_volume(&v);
}

STM_TEST(device_fd_refuses_what_cannot_be_a_device)
{
    volume v = make_volume("devfd_no");
    char empty[300];
    snprintf(empty, sizeof empty, "%s.empty", v.image);
    int ends[2];
    STM_ASSERT_EQ(pipe(ends), 0);
    int append = opened(v.image, O_RDWR | O_APPEND), wronly = opened(v.image, O_WRONLY);
    int dir = opened(stm_test_dir(), O_RDONLY), rw = opened(v.image, O_RDWR);
    int none = open(empty, O_RDWR | O_CREAT | O_EXCL, 0600);
    STM_ASSERT(none >= 0);

    refused(&v, -1, AT, "7", false, "nothing is open there");
    refused(&v, append, AT, "7", false, "open for appending");
    refused(&v, append, AT, "7", true, "open for appending");
    refused(&v, wronly, AT, "7", false, "not open for reading");
    refused(&v, wronly, AT, "7", true, "not open for reading");
    refused(&v, ends[0], AT, "7", true, "no regular file");
    refused(&v, dir, AT, "7", true, "no regular file");
    refused(&v, none, AT, "7", false, "the file is empty");
    /* The volume itself, where the daemon's lines would be written into it. */
    refused(&v, rw, 0, "0", false, "the daemon's own input and output");
    refused(&v, rw, AT, "2", false, "the daemon's own input and output");
    static const char *const no_number[] = { "", "x", "7x", "-7", "+7", " 7", "4294967303", "99999999999999999999" };
    for (size_t i = 0; i < sizeof no_number / sizeof no_number[0]; i++)
        refused(&v, rw, AT, no_number[i], false, "invalid --device-fd");
    const char *const client[] = { "--role", "client", "--listen", g_sock, "--coordinator-socket", g_socks[1],
                                   "--datasets-allowed", "**", "--device-fd", "7", NULL };
    ends_and_says(start_as(rw, AT, client), "a client has no device");

    close(append);
    close(wronly);
    close(dir);
    close(rw);
    close(none);
    close(ends[0]);
    close(ends[1]);
    unlink(empty);
    drop_volume(&v);
}

/* One volume, two daemons: whichever way each has it. */
STM_TEST(device_fd_keeps_a_second_daemon_out)
{
    volume v = make_volume("devfd_two");
    int one = opened(v.image, O_RDWR), two = opened(v.image, O_RDWR);
    pid_t pid = start(one, AT, v.key, "card/3", "7", false);
    STM_ASSERT(serves(pid));
    g_sock = g_socks[1];
    ends_and_says(start(two, AT, v.key, "card/3", "7", false), "already open in another stratumd");
    int claim = -1, hold = -1;
    STM_ASSERT_ERR(stm_bdev_claim_image(v.image, false, &claim, &hold), STM_EBUSY);
    g_sock = g_socks[0];
    STM_ASSERT(serves(pid));
    stop(pid);
    close(one);
    close(two);
    drop_volume(&v);
}

/* Two may read it, and nobody writes to it while one does. */
STM_TEST(device_fd_for_reading_keeps_a_writer_out)
{
    volume v = make_volume("devfd_readers");
    uint64_t was = sum_of(v.image);
    int one = opened(v.image, O_RDONLY), two = opened(v.image, O_RDONLY), rw = opened(v.image, O_RDWR);
    pid_t first = start(one, AT, v.key, "card/2", "7", true);
    STM_ASSERT(serves(first));
    g_sock = g_socks[1];
    pid_t second = start(two, AT, v.key, "card/2", "7", true);
    STM_ASSERT(serves(second));
    stop(second);
    /* The lock is the open file's, and ours is open still: with the second one's gone, the first one's is left. */
    close(two);
    ends_and_says(start(rw, AT, v.key, "card/2", "7", false), "already open in another stratumd");
    ends_and_says(start(rw, AT, v.key, "card/2", "7", true), "already open in another stratumd");
    g_sock = g_socks[0];
    STM_ASSERT(serves(first));
    stop(first);
    STM_ASSERT_EQ(sum_of(v.image), was);
    /* The other way round. */
    close(one);
    pid_t writer = start(rw, AT, v.key, "card/2", "7", false);
    STM_ASSERT(serves(writer));
    g_sock = g_socks[1];
    one = opened(v.image, O_RDONLY);
    ends_and_says(start(one, AT, v.key, "card/2", "7", true), "already open in another stratumd");
    g_sock = g_socks[0];
    stop(writer);
    close(one);
    close(rw);
    drop_volume(&v);
}

STM_TEST_MAIN("device_fd")
