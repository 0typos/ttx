// A command whose output file cannot be opened at its end, for the slowfile scenario.
//   lease WORD SECS   write WORD and more, 512 KiB, to standard output, the most of it by a 32-bit
//                     writev, whose bytes the kernel does not send, then leave a child that holds a
//                     write lease on that file for SECS: who opens it waits for the child to give
//                     it up, or for the kernel to take it (fs.lease-break-time, 45 s); none for 0
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

// Write what the kernel's program counts and does not send. Where there is no such write, nothing.
static int unsent(const char *bytes, size_t len) {
#ifdef __x86_64__
    char *low = mmap(NULL, len + 8, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (low == MAP_FAILED) return 0;
    memcpy(low + 8, bytes, len);
    uint32_t *part = (uint32_t *)low;
    part[0] = (uint32_t)(uintptr_t)(low + 8);
    part[1] = (uint32_t)len;
    int wrote;
    __asm__ volatile("int $0x80" : "=a"(wrote)
                     : "a"(146), "b"(STDOUT_FILENO), "c"(part), "d"(1) : "memory", "cc");
    return wrote == (int)len;
#else
    (void)bytes;
    (void)len;
    return 0;
#endif
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    static char bytes[512 << 10];
    const size_t sent = 64 << 10;
    memset(bytes, '.', sizeof bytes);
    memcpy(bytes, argv[1], strlen(argv[1]));
    signal(SIGIO, SIG_IGN);
    int null = open("/dev/null", O_RDWR);
    int again = open("/proc/self/fd/1", O_RDWR);
    // The daemon looks at what it writes to while it is new.
    sleep(1);
    if (write(1, bytes, sent) != (ssize_t)sent || !unsent(bytes + sent, sizeof bytes - sent) ||
        again < 0 || dup2(null, 1) < 0) {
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
