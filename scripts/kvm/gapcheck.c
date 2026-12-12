#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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

int main(int argc, char **argv) {
    uint64_t missing = 0, finished = 0;
    for (int i = 1; i < argc; i++) {
        FILE *input = fopen(argv[i], "rb");
        struct stat info;
        if (!input || fstat(fileno(input), &info) || !S_ISREG(info.st_mode)) {
            perror(argv[i]);
            return 1;
        }
        unsigned char header[24];
        uint64_t left = info.st_size;

        // Even the smallest record has a header. Reserve at most one range per header.
        struct range *ranges = calloc(left / sizeof(header), sizeof(*ranges));
        if (!ranges) {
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
            ranges[count++] = (struct range){offset,offset + length};
            if (fseek(input, (long)length, SEEK_CUR)) goto invalid;
            left -= length;
        }
        fclose(input);
        qsort(ranges, count, sizeof(*ranges), compare);
        uint64_t at = 0, gaps = 0;
        for (size_t r = 0; r < count; r++) {
            if (ranges[r].start > at) gaps += ranges[r].start - at;
            if (ranges[r].end > at) at = ranges[r].end;
        }
        if (seen < at) goto invalid;
        gaps += seen - at;
        if (missing > UINT64_MAX - gaps) goto invalid;
        missing += gaps;
        free(ranges);
        continue;
invalid:
        fprintf(stderr, "TTX-CONTROL-FAIL: invalid or incomplete pipe recording: %s\n", argv[i]);
        return 2;
    }
    printf("TTX-MIX-PIPE-GAPS bytes=%lu destinations=%d clean_ends=%lu\n",
           (unsigned long)missing, argc - 1, (unsigned long)finished);
    return !missing;
}
