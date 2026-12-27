/* Writes lines that say when they were written, and reads back which of them were kept.
 *
 * stamp TAG SIZE INTERVAL_US [BURST]   lines of SIZE bytes, the first BURST bytes at once; with an
 *                                      interval of -1 nothing after those
 * stamp --one LINE                     one line, as given
 * stamp --read TAG CUT_MS FILE...      what is there of TAG's lines, against the time of the cut
 * stamp --quiet CUT_MS FILE...         commands of these outputs that ended, and
 *                                      whose empty stderr has no end
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define LINES (1u << 24)

static uint64_t now_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    return (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int put(const char *bytes, size_t len) {
    while (len) {
        ssize_t n = write(1, bytes, len);
        if (n <= 0) return 1;
        bytes += n;
        len -= n;
    }
    return 0;
}

static char *load(const char *path, size_t *len) {
    struct stat info;
    FILE *input = fopen(path, "rb");
    *len = 0;
    if (!input) return NULL;
    if (fstat(fileno(input), &info) || !S_ISREG(info.st_mode)) {
        fclose(input);
        return NULL;
    }
    char *bytes = malloc(info.st_size + 1);
    if (bytes) *len = fread(bytes, 1, info.st_size, input);
    fclose(input);
    return bytes;
}

/* "TAG 00000012 1766000000000": its number and its time. */
static int stamp_at(const char *at, const char *end, uint64_t *seq, uint64_t *ms) {
    if (end - at < 22) return 0;
    char text[23] = {0};
    memcpy(text, at, 22);
    for (int i = 0; i < 22; i++)
        if (i == 8 ? text[i] != ' ' : text[i] < '0' || text[i] > '9') return 0;
    *seq = strtoull(text, NULL, 10);
    *ms = strtoull(text + 9, NULL, 10);
    return *seq < LINES;
}

static int read_back(const char *tag, uint64_t cut, char **paths, int count) {
    unsigned char *seen = calloc(LINES, 1);
    char want[64];
    int tag_len = snprintf(want, sizeof(want), "%s ", tag);
    uint64_t kept = 0, first = LINES, last = 0, last_ms = 0, holes = 0;
    if (!seen) return 1;
    for (int i = 0; i < count; i++) {
        size_t len;
        char *bytes = load(paths[i], &len), *at = bytes, *end = bytes + len;
        while (bytes && (at = memmem(at, end - at, want, tag_len))) {
            uint64_t seq, ms;
            at += tag_len;
            if (!stamp_at(at, end, &seq, &ms)) continue;
            if (!seen[seq]) kept++;
            seen[seq] = 1;
            if (seq < first) first = seq;
            if (seq >= last) { last = seq; last_ms = ms; }
        }
        free(bytes);
    }
    for (uint64_t seq = first; seq < last; seq++) holes += !seen[seq];
    printf("kept=%lu first=%lu last=%lu holes=%lu lost_ms=%ld\n", kept, kept ? first : 0, last, holes,
           kept ? (long)(cut - last_ms) : -1);
    return 0;
}

static uint64_t word(const char *at) {
    uint64_t value;
    memcpy(&value, at, 8);
    return value;
}

/* Whether the last record of an output's file is an end: a header is its time, its offset, its
 * length and its kind. */
static int ended(const char *bytes, size_t len) {
    int kind = 0;
    uint32_t held;
    for (size_t at = 0; at + 24 <= len; at += 24 + held) {
        memcpy(&held, bytes + at + 16, 4);
        kind = bytes[at + 20];
    }
    return kind == 2;
}

/* The line of the run's ends that each command's empty standard error should have. */
static int quiet(uint64_t cut, char **paths, int count) {
    int missing = 0, looked = 0;
    long before = 0;
    for (int i = 0; i < count; i++) {
        size_t len, lines;
        char *slash = strrchr(paths[i], '/'), dir[4096], *bytes = load(paths[i], &len);
        uint64_t began = bytes && len >= 24 ? word(bytes) / 1000000 : 0;
        uint64_t cid = slash ? strtoull(slash + 1, NULL, 10) : 0;
        /* The first record's time, in nanoseconds. */
        if (!began || !slash || !strstr(slash, "-0.out") || began + 2000 > cut
            || !ended(bytes, len)) {
            free(bytes);
            continue;
        }
        free(bytes);
        snprintf(dir, sizeof(dir), "%.*s/ends", (int)(slash - paths[i]), paths[i]);
        char *ends = load(dir, &lines);
        int found = 0;
        for (size_t at = 0; ends && at + 32 <= lines; at += 32)
            found |= word(ends + at) == cid && ends[at + 25] == 1;
        free(ends);
        looked++;
        missing += !found;
        if (!found) before = cut - began;
    }
    printf("looked=%d before_ms=%ld missing=%d\n", looked, before, missing);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "--one")) {
        char line[4096];
        int n = snprintf(line, sizeof(line), "%s\n", argv[2]);
        return put(line, n);
    }
    if (argc > 3 && !strcmp(argv[1], "--read"))
        return read_back(argv[2], strtoull(argv[3], NULL, 10), argv + 4, argc - 4);
    if (argc > 2 && !strcmp(argv[1], "--quiet"))
        return quiet(strtoull(argv[2], NULL, 10), argv + 3, argc - 3);
    if (argc < 4) return 2;
    size_t size = strtoull(argv[2], NULL, 10);
    useconds_t interval = strtoull(argv[3], NULL, 10);
    uint64_t burst = argc > 4 ? strtoull(argv[4], NULL, 10) : 0, done = 0;
    /* As many lines in each write as make 64 KiB, where nothing is waited for. */
    size_t together = interval ? 1 : 65536 / size, wait_for = 65536 / size;
    char *lines = malloc(65536 + 64);
    if (!lines || size < 40 || size > 65536) return 2;
    for (uint64_t seq = 0;;) {
        size_t many = done < burst ? wait_for : together;
        memset(lines, '.', many * size);
        for (size_t i = 0; i < many; i++) {
            int n = sprintf(lines + i * size, "%s %08lu %013lu", argv[1], seq++ % LINES, now_ms());
            lines[i * size + n] = ' ';
            lines[(i + 1) * size - 1] = '\n';
        }
        if (put(lines, many * size)) return 0;
        done += many * size;
        if (done >= burst && interval == (useconds_t)-1) pause();
        if (done >= burst && interval) usleep(interval);
    }
}
