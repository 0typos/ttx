// What a person at a terminal waits for, for the skips and bench-budget scenarios. Times are in microseconds.
//   budget echo TAG N GAP_US -- COMMAND...   type N lines into COMMAND on a new terminal, GAP_US
//                                            apart, and time each until its answer is back
//   budget peer TAG FILE                     the program that answers; times its own write(2)
//   budget burst BYTES EVERY_MS SECS         80-column lines at full speed, then a pause
//   budget pipe SECS                         8 KiB writes to stdout at full speed
//   budget each N GAP_US -- COMMAND...       run COMMAND N times and time each run
//   budget first NEEDLE -- COMMAND...        time until COMMAND on a new terminal shows NEEDLE
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

enum { WAIT_MS = 20000 };

static uint64_t ns(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000 + (uint64_t)now.tv_nsec;
}

static int compare(const void *left, const void *right) {
    uint64_t a = *(const uint64_t *)left, b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

static void report(FILE *out, const char *what, uint64_t *times, size_t n) {
    if (!n) {
        fprintf(out, "%s n=0\n", what);
        return;
    }
    qsort(times, n, sizeof(*times), compare);
    fprintf(out, "%s n=%zu p50=%.1f p95=%.1f p99=%.1f max=%.1f\n", what, n, times[n / 2] / 1e3,
            times[n * 95 / 100] / 1e3, times[n * 99 / 100] / 1e3, times[n - 1] / 1e3);
}

// COMMAND on a terminal of its own; the master end is non-blocking for reads through poll.
static pid_t on_terminal(int *master, char **command) {
    struct winsize size = {.ws_row = 24, .ws_col = 80};
    pid_t child = forkpty(master, NULL, NULL, &size);
    if (child == 0) {
        execvp(command[0], command);
        _exit(127);
    }
    return child;
}

// Read the terminal until NEEDLE has passed. The tail kept is longer than any needle used here.
static int until(int master, const char *needle) {
    static char seen[8192 + 256];
    static size_t held;
    uint64_t deadline = ns() + (uint64_t)WAIT_MS * 1000000;
    for (;;) {
        char *found = memmem(seen, held, needle, strlen(needle));
        if (found) {
            size_t past = (size_t)(found - seen) + strlen(needle);
            memmove(seen, seen + past, held - past);
            held -= past;
            return 0;
        }
        if (held > 256) {
            memmove(seen, seen + held - 256, 256);
            held = 256;
        }
        struct pollfd fd = {.fd = master, .events = POLLIN};
        int64_t left = ((int64_t)deadline - (int64_t)ns()) / 1000000;
        if (left <= 0) return -1;
        int ready = poll(&fd, 1, (int)left);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) return -1;
        ssize_t n = read(master, seen + held, sizeof(seen) - held);
        if (n <= 0) return -1;
        held += (size_t)n;
    }
}

static int echo(const char *tag, size_t samples, useconds_t gap, char **command) {
    uint64_t *times = calloc(samples, sizeof(*times));
    int master;
    pid_t child = on_terminal(&master, command);
    if (!times || child < 0 || until(master, "BUDGET-READY")) return 2;
    size_t done = 0;
    for (; done < samples; done++) {
        char line[32], answer[96];
        int length = snprintf(line, sizeof(line), "%06zu\n", done);
        snprintf(answer, sizeof(answer), "TTX-BUD-%s-%06zu;", tag, done);
        uint64_t start = ns();
        if (write(master, line, (size_t)length) != length || until(master, answer)) break;
        times[done] = ns() - start;
        usleep(gap);
    }
    if (write(master, "q\n", 2) != 2) return 3;
    // Keep reading: a terminal nobody reads can hold up the last of its output.
    until(master, "BUDGET-DONE");
    close(master);
    waitpid(child, NULL, 0);
    report(stdout, "echo", times, done);
    return done != samples;
}

static int peer(const char *tag, const char *path) {
    enum { MAX = 100000 };
    static uint64_t times[MAX];
    struct termios raw;
    if (tcgetattr(0, &raw)) return 2;
    cfmakeraw(&raw);
    if (tcsetattr(0, TCSANOW, &raw)) return 2;
    if (write(1, "BUDGET-READY\r\n", 14) != 14) return 3;
    FILE *in = fdopen(0, "r");
    char line[64];
    size_t n = 0;
    while (fgets(line, sizeof(line), in) && line[0] != 'q') {
        char answer[96];
        int length = snprintf(answer, sizeof(answer), "TTX-BUD-%s-%06d;\r\n", tag, atoi(line));
        uint64_t start = ns();
        if (write(1, answer, (size_t)length) != length) return 3;
        if (n < MAX) times[n++] = ns() - start;
    }
    FILE *out = fopen(path, "w");
    if (!out) return 4;
    report(out, "write", times, n);
    fclose(out);
    return write(1, "BUDGET-DONE\r\n", 13) != 13;
}

static int burst(uint64_t bytes, uint64_t every_ms, uint64_t secs) {
    static char block[80 * 800];
    uint64_t line = 0, end = ns() + secs * 1000000000, written = 0;
    while (ns() < end) {
        uint64_t next = ns() + every_ms * 1000000;
        for (uint64_t done = 0; done < bytes; done += sizeof(block)) {
            // Words that vary, so that the index has something to do.
            for (size_t at = 0; at < sizeof(block); at += 80) {
                char text[81];
                snprintf(text, sizeof(text), "%012lu building target w%05lu step w%04lu %31s\r\n", line,
                         line * 7919 % 50021, line * 104729 % 9973, "ok");
                memcpy(block + at, text, 80);
                line++;
            }
            if (write(1, block, sizeof(block)) <= 0) return 2;
            written += sizeof(block);
        }
        uint64_t now = ns();
        if (now < next) usleep((useconds_t)((next - now) / 1000));
    }
    fprintf(stderr, "bytes=%lu\n", written);
    return 0;
}

static int pipes(uint64_t secs) {
    char block[8192];
    memset(block, 'P', sizeof(block));
    uint64_t end = ns() + secs * 1000000000;
    while (ns() < end)
        if (write(1, block, sizeof(block)) != sizeof(block)) return 2;
    return 0;
}

static int each(size_t runs, useconds_t gap, char **command) {
    uint64_t *times = calloc(runs, sizeof(*times));
    if (!times) return 2;
    size_t failed = 0;
    for (size_t i = 0; i < runs; i++) {
        uint64_t start = ns();
        pid_t child = fork();
        if (child == 0) {
            int null = open("/dev/null", O_WRONLY);
            dup2(null, 1);
            execvp(command[0], command);
            _exit(127);
        }
        int status = 0;
        if (child < 0 || waitpid(child, &status, 0) != child) return 2;
        times[i] = ns() - start;
        failed += status != 0;
        usleep(gap);
    }
    report(stdout, "each", times, runs);
    if (failed) fprintf(stderr, "failed=%zu\n", failed);
    return failed != 0;
}

static int first(const char *needle, char **command) {
    int master;
    uint64_t start = ns();
    pid_t child = on_terminal(&master, command);
    if (child < 0 || until(master, needle)) return 2;
    printf("first us=%.1f\n", (ns() - start) / 1e3);
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    if (argc > 6 && !strcmp(mode, "echo"))
        return echo(argv[2], strtoul(argv[3], 0, 10), (useconds_t)atoi(argv[4]), argv + 6);
    if (argc == 4 && !strcmp(mode, "peer")) return peer(argv[2], argv[3]);
    if (argc == 5 && !strcmp(mode, "burst"))
        return burst(strtoull(argv[2], 0, 10), strtoull(argv[3], 0, 10), strtoull(argv[4], 0, 10));
    if (argc == 3 && !strcmp(mode, "pipe")) return pipes(strtoull(argv[2], 0, 10));
    if (argc > 5 && !strcmp(mode, "each"))
        return each(strtoul(argv[2], 0, 10), (useconds_t)atoi(argv[3]), argv + 5);
    if (argc > 4 && !strcmp(mode, "first")) return first(argv[2], argv + 4);
    return 1;
}
