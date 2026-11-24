#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static uint64_t ns(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000 + (uint64_t)now.tv_nsec;
}

static int compare(const void *left, const void *right) {
    uint64_t a = *(const uint64_t *)left, b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "pipe") == 0) {
        char block[8192];
        memset(block, 'P', sizeof(block));
        memcpy(block, "TTX-MIX-PIPE", sizeof("TTX-MIX-PIPE") - 1);
        uint64_t end = ns() + 2200000000;
        do {
            if (write(STDOUT_FILENO, block, sizeof(block)) != sizeof(block))
                return 2;
        } while (ns() < end);
        return 0;
    }
    if (argc != 3) return 1;
    enum { samples = 160 };
    uint64_t times[samples];
    for (int i = 0; i < samples; i++) {
        char line[160];
        int length = snprintf(line, sizeof(line), "TTX-MIX-%s-%04d\n", argv[1], i);
        uint64_t start = ns();
        if (write(STDOUT_FILENO, line, length) != length) return 3;
        times[i] = ns() - start;
        usleep(9000);
    }
    qsort(times, samples, sizeof(*times), compare);
    FILE *log = fopen(argv[2], "w");
    if (!log) return 4;
    fprintf(log, "TTX-MIX-LATENCY tier=%s p99_ns=%lu\n", argv[1], times[samples * 99 / 100]);
    return fclose(log) != 0;
}
