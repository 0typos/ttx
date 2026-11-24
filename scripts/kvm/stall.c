#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

// Delay one pipe archive write, synchronously in the daemon's drain thread.
ssize_t write(int fd, const void *buffer, size_t length) {
    int saved_errno = errno;
    if (fd > STDERR_FILENO && access("/run/ttx/stall-now", F_OK) == 0) {
        char link[64], path[512];
        snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
        ssize_t n = readlink(link, path, sizeof(path) - 1);
        if (n >= 4) {
            path[n] = '\0';
            if (strncmp(path, "/var/lib/ttx/runs/", 18) == 0 &&
                strcmp(path + n - 4, ".out") == 0 &&
                unlink("/run/ttx/stall-now") == 0) {
                const char message[] = "TTX-MIX-WRITER-STALL: delaying pipe archive write by 250ms\n";
                syscall(SYS_write, STDERR_FILENO, message, sizeof(message) - 1);
                struct timespec delay = { .tv_sec = 0, .tv_nsec = 250000000 };
                while (nanosleep(&delay, &delay) == -1 && errno == EINTR) {}
            }
        }
    }
    errno = saved_errno;
    return syscall(SYS_write, fd, buffer, length);
}

#include <poll.h>
#include <stdatomic.h>

int fixture_poll(struct pollfd *fds, nfds_t count, int timeout) __asm__("poll");

int fixture_poll(struct pollfd *fds, nfds_t count, int timeout) {
    static atomic_int interrupted;
    int saved_errno = errno;
    if (count == 1 && timeout == 0 && !atomic_load(&interrupted)) {
        char link[64], path[128];
        snprintf(link, sizeof(link), "/proc/self/fd/%d", fds[0].fd);
        ssize_t n = readlink(link, path, sizeof(path) - 1);
        if (n > 0) {
            path[n] = '\0';
            if (strstr(path, "bpf-map") && !atomic_exchange(&interrupted, 1)) {
                const char message[] = "TTX-GUEST-POLL-EINTR\n";
                syscall(SYS_write, STDERR_FILENO, message, sizeof(message) - 1);
                errno = EINTR;
                return -1;
            }
        }
    }
    errno = saved_errno;
    return syscall(SYS_poll, fds, count, timeout);
}
