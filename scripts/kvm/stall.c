#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <time.h>
#include <unistd.h>

static void delay_ms(long ms) {
    struct timespec delay = { .tv_nsec = ms * 1000000 };
    while (nanosleep(&delay, &delay) == -1 && errno == EINTR) {}
}

static atomic_int held_bell = -1;
static _Thread_local int control_bell = -1;

// Hold either the beginning or the middle of a capture pass. Only
// count RPC wakeups while the main thread cannot service its queues.
static void control_gate(const char *flag, const char *message) {
    if (control_bell < 0 || access(flag, F_OK) != 0) return;
    atomic_store(&held_bell, control_bell);
    syscall(SYS_write, STDERR_FILENO, message, strlen(message));
    for (int tick = 0; tick < 800 && access(flag, F_OK) == 0; ++tick)
        delay_ms(5);
    atomic_store(&held_bell, -1);
}

// The archive writer uses positioned writes. Older builds use write.
static void delay_archive(int fd, const void *buffer, size_t length) {
    if (fd <= STDERR_FILENO) return;
    int mix = access("/run/ttx/stall-now", F_OK) == 0;
    if (!mix && access("/run/ttx/stall-second", F_OK) != 0 &&
        access("/run/ttx/stall-third", F_OK) != 0) return;

    char link[64], path[512];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, sizeof(path) - 1);
    if (n < 4) return;
    path[n] = '\0';
    if (strncmp(path, "/var/lib/ttx/runs/", 18) || strcmp(path + n - 4, ".out")) return;
    if (mix && unlink("/run/ttx/stall-now") == 0) {
        const char message[] = "TTX-MIX-WRITER-STALL: delaying pipe archive write by 250ms\n";
        syscall(SYS_write, STDERR_FILENO, message, sizeof(message) - 1);
        delay_ms(250);
        return;
    }

    // bench-stop queues one-byte writes. The writer combines consecutive
    // payloads and can send many records in one pwrite. Pause at the byte
    // offsets in the second and third batches, whatever the framing.
    const unsigned char *record = buffer;
    while (length >= 24 && record[20] == 0) {
        uint64_t offset;
        uint32_t size;
        memcpy(&offset, record + 8, sizeof(offset));
        memcpy(&size, record + 16, sizeof(size));
        if (size > length - 24) break;
        static const uint64_t targets[] = {85000, 150000};
        static const char *const flags[] = {"/run/ttx/stall-second", "/run/ttx/stall-third"};
        for (int i = 0; i < 2; ++i) {
            if (offset <= targets[i] && targets[i] - offset < size && unlink(flags[i]) == 0) {
                const char message[] = "TTX-STOP-STALL\n";
                syscall(SYS_write, STDERR_FILENO, message, sizeof(message) - 1);
                delay_ms(90);
            }
        }
        length -= 24 + (size_t)size;
        record += 24 + (size_t)size;
    }
}

ssize_t pwrite64(int fd, const void *buffer, size_t length, off64_t offset) {
    int saved_errno = errno;
    delay_archive(fd, buffer, length);
    errno = saved_errno;
    return syscall(SYS_pwrite64, fd, buffer, length, offset);
}

ssize_t write(int fd, const void *buffer, size_t length) {
    int saved_errno = errno;

    // After attaching the replacement hooks and before reading their
    // task table, let the guest finish a held program on the new ring.
    if (fd > STDERR_FILENO && getenv("TTX_GATE_REPLACEMENT")) {
        char link[64], path[512];
        snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
        ssize_t n = readlink(link, path, sizeof(path) - 1);
        if (n > 0) {
            path[n] = '\0';
            if (strcmp(path, "/var/lib/ttx/pinned-object-id") == 0) {
                const char message[] = "TTX-GUEST-REPLACEMENT\n";
                syscall(SYS_write, STDERR_FILENO, message, sizeof(message) - 1);
                for (int tick = 0; tick < 1200 && access("/run/ttx/hold-replacement", F_OK) == 0; ++tick)
                    delay_ms(5);
            }
        }
    }

    // script releases the first scan only once its first PTY write
    // has reached the kernel, even on a slow guest.
    if (fd > STDERR_FILENO && length == 1 && *(const char *)buffer == '\n' &&
        access("/run/ttx/wait-for-writer", F_OK) == 0 && isatty(fd)) {
        errno = saved_errno;
        ssize_t written = syscall(SYS_write, fd, buffer, length);
        if (written == 1) {
            unlink("/run/ttx/wait-for-writer");
            errno = saved_errno;
        }
        return written;
    }
    if (length == sizeof(uint64_t) && fd == atomic_load(&held_bell)) {
        const char message[] = "TTX-GUEST-QUEUED\n";
        syscall(SYS_write, STDERR_FILENO, message, sizeof(message) - 1);
    }
    delay_archive(fd, buffer, length);
    errno = saved_errno;
    return syscall(SYS_write, fd, buffer, length);
}

#include <poll.h>
// A PAUSE on the main thread arms one failing ring sample. Observe
// the matching RESUME on that same thread before allowing a retry.
static _Thread_local int test_rollback;
ssize_t send(int fd, const void *buf, size_t len, int flags) {
    int saved = errno;
    int op = len == 5 ? ((const unsigned char *)buf)[0] : 0;
    if (op == 'p' && unlink("/run/ttx/fail-post-pause") == 0) {
        test_rollback = 1;
    } else if (op == 'r' && test_rollback == 2) {
        test_rollback = 0;
        const char text[] = "TTX-ROLLBACK-RESUME\n";
        syscall(SYS_write, STDERR_FILENO, text, sizeof(text) - 1);
    }
    errno = saved;
    return syscall(SYS_sendto, fd, buf, len, flags, NULL, 0);
}

int fixture_poll(struct pollfd *fds, nfds_t count, int timeout) __asm__("poll");

int fixture_poll(struct pollfd *fds, nfds_t count, int timeout) {
    static atomic_int ring_interrupted, wait_interrupted;
    int saved_errno = errno;
    // The capture thread's own wait is the one on this many.
    int main_wait = count >= 4;
    if (main_wait && getenv("TTX_GATE_CONTROL")) {
        if (control_bell < 0) {
            char link[64], path[128];
            snprintf(link, sizeof(link), "/proc/self/fd/%d", fds[0].fd);
            ssize_t n = readlink(link, path, sizeof(path) - 1);
            if (n > 0) {
                path[n] = '\0';
                if (strstr(path, "bpf-map")) control_bell = fds[2].fd;
            }
        }
        control_gate("/run/ttx/gate", "TTX-GUEST-HOLDING\n");
    }
    int ring = count == 1 && timeout == 0;
    if (ring) control_gate("/run/ttx/gate-drain", "TTX-GUEST-DRAINING\n");
    if (ring && test_rollback == 1) {
        const char text[] = "TTX-ROLLBACK-FAULT\n";
        syscall(SYS_write, STDERR_FILENO, text, sizeof(text) - 1);
        test_rollback = 2;
        errno = EIO;
        return -1;
    }
    atomic_int *interrupted = ring ? &ring_interrupted : &wait_interrupted;
    if ((ring || main_wait) && !atomic_load(interrupted)) {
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

// Simulate a failed kernel peer dump in the isolated privacy guest.
int socket(int domain, int type, int protocol) {
    int saved_errno = errno;
    if (domain == AF_NETLINK && protocol == NETLINK_SOCK_DIAG) {
        control_gate("/run/ttx/gate-scan", "TTX-GUEST-HOLDING\n");
        if (access("/run/ttx/fail-peer-dump", F_OK) == 0) {
            const char message[] = "TTX-GUEST-SOCK-DIAG-FAILED\n";
            syscall(SYS_write, STDERR_FILENO, message, sizeof(message) - 1);
            errno = EPERM;
            return -1;
        }
        if (access("/run/ttx/count-dumps", F_OK) == 0) {
            const char message[] = "TTX-GUEST-SOCK-SCAN\n";
            syscall(SYS_write, STDERR_FILENO, message, sizeof(message) - 1);
            for (int i = 0; i < 120 && access("/run/ttx/wait-for-writer", F_OK) == 0; i++) {
                delay_ms(1);
            }
        }
    }
    errno = saved_errno;
    return syscall(SYS_socket, domain, type, protocol);
}
