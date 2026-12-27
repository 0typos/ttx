// Fixed loads for the bench scenario. Each prints wall_ns, bytes and calls on one line.
// The lines and blocks loads also report the writer thread's CPU time in writer_cpu_ns.
//   bench lines BYTES LEN   lines of LEN bytes (newline included) to stdout, 64 KiB a write
//   bench blocks BYTES [SIZE]   newline-free writes to stdout, 64 KiB by default
//   bench devnull N         N one-byte writes to /dev/null: the cost every write(2) pays
//   bench vectors N TAG     N lines `TAG-0;` and on, a writev of two buffers each
//   bench numbered TAG BYTES SIZE BUFFERS   16-byte lines `TAG-00000000` and on to stdout, in
//                           writes of SIZE bytes, or writevs of BUFFERS buffers of SIZE each
//   bench pass FILE         FILE to stdout by sendfile
//   bench narrow TAG BYTES   the same lines by a 32-bit writev, whose first buffers are empty and
//                           lie where lines tagged `WRONG!` do
//   bench spawn N PATH      N fork+exec+wait of PATH
//   bench winsize TTY ROWS COLS   set a terminal's window size, as an emulator's resize does
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static uint64_t clock_ns(clockid_t clock) {
    struct timespec now;
    if (clock_gettime(clock, &now)) {
        perror("clock_gettime");
        exit(2);
    }
    return (uint64_t)now.tv_sec * 1000000000 + (uint64_t)now.tv_nsec;
}

static uint64_t ns(void) {
    return clock_ns(CLOCK_MONOTONIC);
}

static int stream(uint64_t bytes, const char *block, size_t size) {
    uint64_t cpu = clock_ns(CLOCK_THREAD_CPUTIME_ID);
    uint64_t done = 0, calls = 0, start = ns();
    while (done < bytes) {
        size_t n = bytes - done < size ? (size_t)(bytes - done) : size;
        ssize_t w = write(STDOUT_FILENO, block, n);
        if (w <= 0) return 2;
        done += (uint64_t)w;
        calls++;
    }
    uint64_t wall = ns() - start;
    cpu = clock_ns(CLOCK_THREAD_CPUTIME_ID) - cpu;
    fprintf(stderr, "wall_ns=%lu bytes=%lu calls=%lu writer_cpu_ns=%lu\n", wall, done, calls, cpu);
    return 0;
}

// Every byte of the stream is told from every other: what is kept can be checked, not only counted.
static int numbered(const char *tag, uint64_t bytes, size_t size, int buffers) {
    char *text = malloc(bytes + 1);
    struct iovec parts[1024];
    uint64_t done = 0, calls = 0;
    if (!text || strlen(tag) != 6 || bytes % 16 || !size || buffers > 1024) return 1;
    for (uint64_t at = 0; at < bytes; at += 16) sprintf(text + at, "%s-%08lu\n", tag, at / 16);
    uint64_t start = ns();
    while (done < bytes) {
        uint64_t left = bytes - done;
        ssize_t w;
        if (buffers) {
            int n = 0;
            for (; n < buffers && left; n++) {
                parts[n] = (struct iovec){text + bytes - left, left < size ? left : size};
                left -= parts[n].iov_len;
            }
            w = writev(STDOUT_FILENO, parts, n);
        } else {
            w = write(STDOUT_FILENO, text + done, left < size ? left : size);
        }
        if (w <= 0) return 2;
        done += (uint64_t)w;
        calls++;
    }
    fprintf(stderr, "wall_ns=%lu bytes=%lu calls=%lu\n", ns() - start, done, calls);
    return 0;
}

static int pass(const char *path) {
    int fd = open(path, O_RDONLY);
    struct stat info;
    if (fd < 0 || fstat(fd, &info)) return 2;
    fcntl(STDOUT_FILENO, F_SETPIPE_SZ, 1 << 20);  // more buffers at a time, if it is a pipe
    uint64_t done = 0, calls = 0, start = ns();
    while (done < (uint64_t)info.st_size) {
        ssize_t w = sendfile(STDOUT_FILENO, fd, NULL, info.st_size - done);
        if (w <= 0) return 2;
        done += (uint64_t)w;
        calls++;
    }
    fprintf(stderr, "wall_ns=%lu bytes=%lu calls=%lu\n", ns() - start, done, calls);
    return 0;
}

// Three buffers as a 32-bit program describes them. Read as a 64-bit one's, the first is as long as
// the second's address, and so holds the whole write.
static int narrow(const char *tag, size_t bytes) {
#ifdef __x86_64__
    char *text = mmap(NULL, 2 * bytes + 4096, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (text == MAP_FAILED || strlen(tag) != 6 || bytes % 16) return 1;
    uint32_t *parts = (uint32_t *)(text + 2 * bytes + 16);
    char *line = text;
    for (size_t i = 0; i < bytes / 8; i++, line += 16) {
        char one[17];
        size_t half = bytes / 16;
        snprintf(one, sizeof one, "%s-%08u\n", i < half ? "WRONG!" : tag, (unsigned)(i % half));
        memcpy(line, one, 16);
    }
    uint32_t wrong = (uint32_t)(uintptr_t)text;
    uint32_t vec[] = {wrong, 0, wrong, 0, wrong + (uint32_t)bytes, (uint32_t)bytes};
    memcpy(parts, vec, sizeof vec);
    int wrote;
    __asm__ volatile("int $0x80" : "=a"(wrote)
                     : "a"(146), "b"(STDOUT_FILENO), "c"(parts), "d"(3) : "memory", "cc");
    return wrote == (int)bytes ? 0 : 2;
#else
    (void)tag;
    (void)bytes;
    return 3;
#endif
}

int main(int argc, char **argv) {
    if (argc == 4 && strcmp(argv[1], "narrow") == 0) return narrow(argv[2], strtoul(argv[3], 0, 10));
    if (argc == 6 && strcmp(argv[1], "numbered") == 0)
        return numbered(argv[2], strtoull(argv[3], 0, 10), strtoul(argv[4], 0, 10), atoi(argv[5]));
    if (argc == 3 && strcmp(argv[1], "pass") == 0) return pass(argv[2]);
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
