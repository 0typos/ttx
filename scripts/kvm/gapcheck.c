#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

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
    static struct range ranges[32768];
    uint64_t missing = 0, finished = 0;
    for (int i = 1; i < argc; i++) {
        FILE *input = fopen(argv[i], "rb");
        if (!input) return 1;
        size_t count = 0;
        uint64_t seen = 0;
        unsigned char header[24];
        while (fread(header, sizeof(header), 1, input) == 1) {
            uint64_t offset = from_le(header + 8, 8);
            uint64_t length = from_le(header + 16, 4);
            if (header[20] >= 2) {
                seen = offset;
                finished += header[20] == 2;
                break;
            }
            if (count >= sizeof(ranges)/sizeof(*ranges)) return 2;
            ranges[count++] = (struct range){offset,offset + length};
            if (fseek(input, (long)length, SEEK_CUR)) return 3;
        }
        fclose(input);
        qsort(ranges, count, sizeof(*ranges), compare);
        uint64_t at = 0;
        for (size_t r = 0; r < count; r++) {
            if (ranges[r].start > at) missing += ranges[r].start - at;
            if (ranges[r].end > at) at = ranges[r].end;
        }
        if (seen > at) missing += seen - at;
    }
    printf("TTX-MIX-PIPE-GAPS bytes=%lu destinations=%d clean_ends=%lu\n",
           (unsigned long)missing, argc - 1, (unsigned long)finished);
    return !missing;
}
