// A command whose output file cannot be opened at its end, for the slowfile scenario.
//   lease WORD SECS   write WORD and more, 512 KiB, to standard output in one write, of which the kernel
//                     sends the first part alone, then leave a child that holds a write lease on
//                     that file for SECS: who opens it waits for the child to give it up, or for
//                     the kernel to take it (fs.lease-break-time, 45 s); none for 0
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    static char bytes[512 << 10];
    memset(bytes, '.', sizeof bytes);
    memcpy(bytes, argv[1], strlen(argv[1]));
    signal(SIGIO, SIG_IGN);
    int null = open("/dev/null", O_RDWR);
    int again = open("/proc/self/fd/1", O_RDWR);
    // The daemon looks at what it writes to while it is new.
    sleep(1);
    if (write(1, bytes, sizeof bytes) != sizeof bytes || again < 0 || dup2(null, 1) < 0) {
        perror("lease: file");
        return 1;
    }
    if (atoi(argv[2]) == 0) return 0;
    if (fcntl(again, F_SETLEASE, F_WRLCK) < 0) {
        perror("lease: F_SETLEASE");
        return 1;
    }
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        dup2(null, 2);
        sleep(atoi(argv[2]));
    }
    return 0;
}
