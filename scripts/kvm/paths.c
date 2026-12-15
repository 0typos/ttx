// Run inside the recorder's service sandbox. A working socket alone cannot
// establish that retention and the managed spool reader can resolve paths.
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

static int check(const char *path, unsigned long long resolve) {
    struct open_how how = {
        .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        .resolve = RESOLVE_NO_MAGICLINKS | resolve,
    };
    int fd = syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how));
    if (fd == -1) {
        perror("ttxd openat2");
        return 1;
    }
    close(fd);
    return 0;
}

int main(void) {
    return check("/var/lib/ttx", RESOLVE_NO_SYMLINKS) ||
           check(".", RESOLVE_IN_ROOT);
}
