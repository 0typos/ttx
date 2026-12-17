#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static void delay_ms(long ms) {
    struct timespec delay = { .tv_nsec = ms * 1000000 };
    while (nanosleep(&delay, &delay) == -1 && errno == EINTR) {}
}

// Delay pipe archive writes synchronously in the daemon's drain thread.
ssize_t write(int fd, const void *buffer, size_t length) {
    int saved_errno = errno;
    // bench-stop queues one-byte records. Stall once in the second and
    // third drain passes, even if one write contains several records.
    if (fd > STDERR_FILENO && length >= 25 && ((const unsigned char *)buffer)[20] == 0) {
        uint64_t offset;
        memcpy(&offset, (const char *)buffer + 8, sizeof(offset));
        if ((offset >= 85000 && offset < 100000 && unlink("/run/ttx/stall-second") == 0) ||
            (offset >= 150000 && offset < 165000 && unlink("/run/ttx/stall-third") == 0)) {
            const char message[] = "TTX-STOP-STALL\n";
            syscall(SYS_write, STDERR_FILENO, message, sizeof(message) - 1);
            delay_ms(90);
        }
    }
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
                delay_ms(250);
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
    static atomic_int ring_interrupted, wait_interrupted;
    int saved_errno = errno;
    int ring = count == 1 && timeout == 0;
    atomic_int *interrupted = ring ? &ring_interrupted : &wait_interrupted;
    if ((ring || count == 4) && !atomic_load(interrupted)) {
        char link[64], path[128];
        snprintf(link, sizeof(link), "/proc/self/fd/%d", fds[0].fd);
        ssize_t n = readlink(link, path, sizeof(path) - 1);
        if (n > 0) {
            path[n] = '\0';
            // Interrupt the main wait with a quiet bell. Reading it would overwrite errno.
            if (strstr(path, "bpf-map") &&
                (ring || syscall(SYS_poll, &fds[2], 1, 0) == 0) &&
                !atomic_exchange(interrupted, 1)) {
                const char *message = ring ? "TTX-GUEST-POLL-EINTR\n" : "TTX-GUEST-WAIT-EINTR\n";
                syscall(SYS_write, STDERR_FILENO, message, strlen(message));
                errno = EINTR;
                return -1;
            }
        }
    }
    errno = saved_errno;
    return syscall(SYS_poll, fds, count, timeout);
}
