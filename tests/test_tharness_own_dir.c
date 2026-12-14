/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * A program that runs no test through the runner gets a directory of its
 * own process at its first stm_test_dir(): the directory outlives a child
 * the program forks and that exits, and goes when the program exits. Not
 * run through the runner, which would give it a test's directory instead.
 */
#include "tharness.h"

#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static bool exists(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0;
}

/* The program: names its directory on `fd`; 0 if a path asked for before
 * the directory is in it, and the directory is still there after a child
 * it forked has exited. */
static int program(int fd)
{
    const char *path = stm_test_path("first");
    const char *dir = stm_test_dir();
    size_t n = strlen(dir);
    if (!path || strncmp(path, dir, n) != 0 || path[n] != '/') return 6;
    /* Its holder (dir without "/w") is locked while the program runs. */
    if (n < 2 || strcmp(dir + n - 2, "/w") != 0) return 7;
    char top[256];
    snprintf(top, sizeof top, "%.*s", (int)(n - 2), dir);
    int hfd = open(top, O_RDONLY | O_DIRECTORY);
    if (hfd < 0) return 8;
    bool held = flock(hfd, LOCK_EX | LOCK_NB) != 0;
    close(hfd);
    if (!held) return 9;
    if (write(fd, dir, n) != (ssize_t)n) return 2;
    close(fd);
    fflush(NULL);
    pid_t c = fork();
    if (c < 0) return 3;
    /* exit, not _exit: the child runs the handlers it inherited. */
    if (c == 0) exit(0);
    int st = 0;
    if (waitpid(c, &st, 0) != c) return 4;
    return exists(dir) ? 0 : 5;
}

int main(void)
{
    int p[2];
    if (pipe(p) != 0) return 1;
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        close(p[0]);
        exit(program(p[1]));
    }
    close(p[1]);
    char dir[256] = {0};
    ssize_t got = read(p[0], dir, sizeof dir - 1);
    close(p[0]);
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st)) {
        fprintf(stderr, "FAIL  the program did not exit\n");
        return 1;
    }
    char want[64];
    snprintf(want, sizeof want, "/stm_t%ld/w", (long)pid);
    size_t dl = got > 0 ? (size_t)got : 0, wl = strlen(want);
    int fails = 0;
    if (dl <= wl || strcmp(dir + dl - wl, want) != 0) {
        fprintf(stderr, "FAIL  own_dir_is_named_for_the_program: \"%s\"\n", dir);
        fails++;
    } else {
        fprintf(stderr, "ok    own_dir_is_named_for_the_program (%s)\n", dir);
    }
    if (WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL  own_dir_outlives_a_childs_exit (status %d)\n",
                WEXITSTATUS(st));
        fails++;
    } else {
        fprintf(stderr, "ok    own_dir_outlives_a_childs_exit\n");
    }
    /* The holder goes, not just the directory in it. */
    if (dl > 2) dir[dl - 2] = '\0';
    if (dl == 0 || exists(dir)) {
        fprintf(stderr, "FAIL  own_dir_goes_at_exit\n");
        fails++;
    } else {
        fprintf(stderr, "ok    own_dir_goes_at_exit\n");
    }
    return fails ? 1 : 0;
}
