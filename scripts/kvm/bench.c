// Fixed loads for the bench scenario. Each prints one `wall_ns=<n> bytes=<n> calls=<n>` line.
//   bench lines BYTES LEN   lines of LEN bytes (newline included) to stdout, 64 KiB a write
//   bench blocks BYTES [SIZE]   newline-free writes to stdout, 64 KiB by default
//   bench devnull N         N one-byte writes to /dev/null: the cost every write(2) pays
//   bench vectors N TAG     N lines `TAG-0;` and on, a writev of two buffers each
//   bench spawn N PATH      N fork+exec+wait of PATH
//   bench winsize TTY ROWS COLS   set a terminal's window size, as an emulator's resize does
#include <fcntl.h>
#include <sys/ioctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static uint64_t ns(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000 + (uint64_t)now.tv_nsec;
}

static int stream(uint64_t bytes, const char *block, size_t size) {
    uint64_t done = 0, calls = 0, start = ns();
    while (done < bytes) {
        size_t n = bytes - done < size ? (size_t)(bytes - done) : size;
        ssize_t w = write(STDOUT_FILENO, block, n);
        if (w <= 0) return 2;
        done += (uint64_t)w;
        calls++;
    }
    fprintf(stderr, "wall_ns=%lu bytes=%lu calls=%lu\n", ns() - start, done, calls);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 4 && strcmp(argv[1], "lines") == 0) {
        static char block[65536];
        size_t len = strtoul(argv[3], 0, 10);
        if (len < 2) return 1;
        for (size_t i = 0; i < sizeof(block); i++)
            block[i] = (i + 1) % len == 0 ? '\n' : 'a' + i % 26;
        // Whole lines only, so every write starts at a line.
        return stream(strtoull(argv[2], 0, 10), block, sizeof(block) / len * len);
    }
    if ((argc == 3 || argc == 4) && strcmp(argv[1], "blocks") == 0) {
        static char block[524288];
        size_t size = argc == 4 ? strtoul(argv[3], 0, 10) : 65536;
        if (!size || size > sizeof(block)) return 1;
        for (size_t i = 0; i < size; i++) block[i] = 'a' + i % 26;
        return stream(strtoull(argv[2], 0, 10), block, size);
    }
    if (argc == 4 && strcmp(argv[1], "vectors") == 0) {
        char line[64];
        uint64_t n = strtoull(argv[2], 0, 10);
        for (uint64_t i = 0; i < n; i++) {
            int len = snprintf(line, sizeof(line), "%s-%lu;", argv[3], i);
            struct iovec parts[2] = {{line, (size_t)len}, {"\n", 1}};
            if (len >= (int)sizeof(line) || writev(STDOUT_FILENO, parts, 2) != len + 1) return 3;
        }
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "devnull") == 0) {
        uint64_t n = strtoull(argv[2], 0, 10), start;
        int fd = open("/dev/null", O_WRONLY);
        if (fd < 0) return 2;
        start = ns();
        for (uint64_t i = 0; i < n; i++)
            if (write(fd, "x", 1) != 1) return 3;
        fprintf(stderr, "wall_ns=%lu bytes=%lu calls=%lu\n", ns() - start, n, n);
        return 0;
    }
    if (argc == 4 && strcmp(argv[1], "spawn") == 0) {
        uint64_t n = strtoull(argv[2], 0, 10), start = ns();
        for (uint64_t i = 0; i < n; i++) {
            pid_t child = fork();
            if (child == 0) {
                execl(argv[3], argv[3], (char *)0);
                _exit(127);
            }
            int status;
            if (child < 0 || waitpid(child, &status, 0) != child) return 2;
        }
        fprintf(stderr, "wall_ns=%lu bytes=0 calls=%lu\n", ns() - start, n);
        return 0;
    }
    if (argc == 5 && strcmp(argv[1], "winsize") == 0) {
        int fd = open(argv[2], O_RDWR | O_NOCTTY);
        struct winsize ws = {.ws_row = atoi(argv[3]), .ws_col = atoi(argv[4])};
        return fd < 0 || ioctl(fd, TIOCSWINSZ, &ws) != 0 ? 2 : 0;
    }
    return 1;
}
