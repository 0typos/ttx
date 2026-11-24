// Ask the terminal for its foreground group again and again: one process event each.
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    long n = argc > 1 ? atol(argv[1]) : 1;
    pid_t group = getpgrp();
    for (long i = 0; i < n; i++)
        if (tcsetpgrp(0, group) != 0) return 1;
    return 0;
}
