// Run inside the recorder's service sandbox. A working socket alone cannot
// establish that retention and the managed spool reader can resolve paths. The unit holds
// CAP_SYSLOG for the kernel's addresses: the kernel log is to stay out of the unit's own view.
// Not tried, as it is open: /proc/kmsg through the root of a process outside the unit.
#include <fcntl.h>
#include <linux/openat2.h>
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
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

static int log_file_refused(const char *path) {
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) return 0;
    char text[4096];
    ssize_t got = read(fd, text, sizeof(text));
    close(fd);
    // systemd hides a file behind an empty one. The log itself has text or fails.
    if (got == 0) return 0;
    fprintf(stderr, "ttxd can read %s\n", path);
    return 1;
}

// The unit's filter kills whoever makes the call.
static int log_call_refused(void) {
    pid_t child = fork();
    if (child == 0) {
        char text[4096];
        // 3 is SYSLOG_ACTION_READ_ALL.
        _exit(syscall(SYS_syslog, 3, text, sizeof(text)) >= 0);
    }
    int status;
    if (child == -1 || waitpid(child, &status, 0) != child) {
        perror("ttxd syslog probe");
        return 1;
    }
    if (WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS) return 0;
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return 0;
    fprintf(stderr, "ttxd can read the kernel log with syslog(2)\n");
    return 1;
}

int main(void) {
    return log_file_refused("/proc/kmsg") || log_file_refused("/dev/kmsg") ||
           log_call_refused() ||
           check("/var/lib/ttx", RESOLVE_NO_SYMLINKS) ||
           check(".", RESOLVE_IN_ROOT);
}
