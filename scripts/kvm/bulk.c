// Write path lines shaped like `find /` output (about 67 bytes, most of each
// line shared with the line before) to stdout until BYTES, then an end marker.
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: bulk BYTES\n");
        return 2;
    }
    long long want = atoll(argv[1]);
    long long wrote = 0;
    static char buf[1 << 16];
    setvbuf(stdout, buf, _IOFBF, sizeof buf);
    for (long long i = 0; wrote < want; i++) {
        int n = printf("/usr/lib/python3.14/site-packages/package%05lld/module%03lld/file%02lld.py\n",
                       i / 4096 % 100000, i / 32 % 128, i % 32);
        if (n < 0) {
            return 1;
        }
        wrote += n;
    }
    printf("TTXBULKEND %lld\n", wrote);
    return fflush(stdout) == 0 ? 0 : 1;
}
