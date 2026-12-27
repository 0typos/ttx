#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

struct range { uint64_t start, end; };

static int compare(const void *left, const void *right) {
    uint64_t a = ((const struct range *)left)->start;
    uint64_t b = ((const struct range *)right)->start;
    return (a > b) - (a < b);
}

static uint64_t from_le(const unsigned char *bytes, size_t count) {
    uint64_t decoded = 0;
    while (count) decoded = (decoded << 8) | bytes[--count];
    return decoded;
}

/* The bytes of from..to that are in the first or the last `half` of the `seen`. */
static uint64_t promised(uint64_t from, uint64_t to, uint64_t half, uint64_t seen) {
    uint64_t first = half < seen ? half : seen;
    uint64_t last = seen - first > first ? seen - first : first;
    uint64_t bytes = 0;
    if (from < first) bytes += (to < first ? to : first) - from;
    if (to > last) bytes += to - (from > last ? from : last);
    return bytes;
}

static int copy_payload(FILE *input, uint64_t length) {
    unsigned char buf[8192];
    while (length) {
        size_t n = length < sizeof(buf) ? (size_t)length : sizeof(buf);
        if (fread(buf, 1, n, input) != n || fwrite(buf, 1, n, stdout) != n) return 0;
        length -= n;
    }
    return 1;
}

/* With --ends HALF, only what is missing of the first and the last HALF bytes of each.
   With --stream, emit one complete in-order stream for cmp and exit 0 on success. */
int main(int argc, char **argv) {
    uint64_t missing = 0, finished = 0, written = 0, records = 0, half = UINT64_MAX;
    int stream = argc == 3 && !strcmp(argv[1], "--stream");
    int paths = stream ? 2 : 1;
    if (argc > 2 && !strcmp(argv[1], "--ends")) {
        half = strtoull(argv[2], NULL, 10);
        paths = 3;
    }
    for (int i = paths; i < argc; i++) {
        FILE *input = fopen(argv[i], "rb");
        struct stat info;
        if (!input || fstat(fileno(input), &info) || !S_ISREG(info.st_mode)) {
            perror(argv[i]);
            return 1;
        }
        unsigned char header[24];
        uint64_t left = info.st_size;

        // Even the smallest record has a header. Reserve at most one range per header.
        struct range *ranges = stream ? NULL : calloc(left / sizeof(header), sizeof(*ranges));
        if (!stream && !ranges) {
            perror("allocating pipe ranges");
            return 1;
        }
        size_t count = 0;
        uint64_t seen = 0;
        for (;;) {
            if (left < sizeof(header) || fread(header, sizeof(header), 1, input) != 1)
                goto invalid;
            left -= sizeof(header);
            uint64_t offset = from_le(header + 8, 8);
            uint64_t length = from_le(header + 16, 4);
            if (header[20] >= 2) {
                if (header[20] > 3 || length || left) goto invalid;
                seen = offset;
                finished += header[20] == 2;
                break;
            }
            if (length > left || offset > UINT64_MAX - length) goto invalid;
            if (stream) {
                if (offset != written || !copy_payload(input, length)) goto invalid;
                written += length;
            } else {
                ranges[count++] = (struct range){offset,offset + length};
                if (fseek(input, (long)length, SEEK_CUR)) goto invalid;
            }
            left -= length;
        }
        fclose(input);
        if (stream) {
            if (!finished || seen != written || fflush(stdout)) goto invalid;
            return 0;
        }
        qsort(ranges, count, sizeof(*ranges), compare);
        uint64_t at = 0, gaps = 0;
        for (size_t r = 0; r < count; r++) {
            if (ranges[r].start > at) gaps += promised(at, ranges[r].start, half, seen);
            if (ranges[r].end > at) at = ranges[r].end;
        }
        if (seen < at) goto invalid;
        gaps += promised(at, seen, half, seen);
        written += seen;
        records += count;
        if (missing > UINT64_MAX - gaps) goto invalid;
        missing += gaps;
        free(ranges);
        continue;
invalid:
        fprintf(stderr, "TTX-CONTROL-FAIL: invalid or incomplete pipe recording: %s\n", argv[i]);
        return 2;
    }
    printf("TTX-MIX-PIPE-GAPS bytes=%lu destinations=%d clean_ends=%lu",
           (unsigned long)missing, argc - paths, (unsigned long)finished);
    if (paths == 3)
        printf(" written=%lu records=%lu", (unsigned long)written, (unsigned long)records);
    putchar('\n');
    return !missing;
}
