// Processes made as fast as they can be, for the kin and held scenarios, and splices for
// the spliced one.
//   kin load N SECS          N processes that each make children, which end at once
//   kin leave N TAG          leave the terminal, then start N commands that each lead a session:
//                            `wc -c TAG-000001`, as an agent starts what it runs, every second one
//                            by way of a process that runs no program of its own. At a real-time
//                            priority and at odd moments, to interrupt what makes the load
//   kin maps N SECS          N processes that each change a BPF map: the kernel runs no perf
//                            tracepoint program on a CPU where a map is being changed
//   kin start N PROGRAM TAG  start N commands `PROGRAM say TAG-000001`, as `leave` does, without
//                            leaving anything, once it has printed TAG and slept a second
//   kin say WORD             print WORD
//   kin splices N SECS       N processes that each splice from a file to standard output
//   kin pass FILE            splice FILE to standard output, as many bytes at a time as go
//   kin send N TAG           splice N lines TAG-000001 to standard output, one splice for each,
//                            at that priority and at such moments
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/bpf.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static pid_t made(void) {
    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        exit(1);
    }
    return child;
}

static void make(void) {
    pid_t child = made();
    if (!child) _exit(0);
    waitpid(child, NULL, 0);
}

static void change_map(void) {
    static int map = -1;
    unsigned key = 1;
    unsigned long value = 1;
    union bpf_attr attr;
    if (map < 0) {
        memset(&attr, 0, sizeof attr);
        attr.map_type = BPF_MAP_TYPE_HASH;
        attr.key_size = sizeof key;
        attr.value_size = sizeof value;
        attr.max_entries = 16;
        map = syscall(SYS_bpf, BPF_MAP_CREATE, &attr, sizeof attr);
        if (map < 0) {
            perror("bpf");
            _exit(1);
        }
    }
    memset(&attr, 0, sizeof attr);
    attr.map_fd = map;
    attr.key = (unsigned long)&key;
    attr.value = (unsigned long)&value;
    syscall(SYS_bpf, BPF_MAP_UPDATE_ELEM, &attr, sizeof attr);
}

static int source = -1;

// A file with one line in it.
static void hold(const char *line) {
    source = memfd_create("line", 0);
    if (source < 0 || write(source, line, strlen(line)) < 0) {
        perror("memfd");
        exit(1);
    }
}

static void splice_line(void) {
    off_t from = 0;
    if (sendfile(1, source, &from, 4096) <= 0) _exit(1);
}

static int pass(const char *path) {
    int from = open(path, O_RDONLY);
    ssize_t moved;
    while ((moved = sendfile(1, from, NULL, 1 << 20)) > 0) {}
    return moved != 0;
}

static int load(int workers, int seconds, void (*work)(void)) {
    time_t end = time(NULL) + seconds;
    for (int i = 0; i < workers; i++) {
        if (made()) continue;
        while (time(NULL) < end) work();
        _exit(0);
    }
    int status, failed = 0;
    while (wait(&status) > 0) failed |= status;
    return failed != 0;
}

// Before everything of a common priority, once the load is under way.
static void come_first(void) {
    struct sched_param first = {.sched_priority = 1};
    if (sched_setscheduler(0, SCHED_FIFO, &first)) {
        perror("sched_setscheduler");
        _exit(1);
    }
    sleep(1);
}

static void odd_moment(void) {
    struct timespec moment = {.tv_nsec = 20000 + rand() % 100000};
    nanosleep(&moment, NULL);
}

static int send_lines(int lines, const char *tag) {
    come_first();
    for (int i = 0; i < lines; i++) {
        char line[64];
        snprintf(line, sizeof line, "%s-%06d\n", tag, i);
        hold(line);
        odd_moment();
        splice_line();
        close(source);
    }
    return 0;
}

static int start(int commands, const char *program, const char *does, const char *tag, int lead) {
    come_first();
    for (int i = 0; i < commands; i++) {
        char word[64];
        odd_moment();
        snprintf(word, sizeof word, "%s-%06d", tag, i);
        pid_t child = made();
        if (!child) {
            if (lead && i % 2) {
                pid_t between = made();
                if (between) {
                    int status = 1;
                    waitpid(between, &status, 0);
                    _exit(WIFEXITED(status) ? WEXITSTATUS(status) : 1);
                }
            }
            if (lead) setsid();
            execl(program, program, does, word, NULL);
            _exit(127);
        }
        int status;
        waitpid(child, &status, 0);
        if (WIFEXITED(status) && WEXITSTATUS(status) == 127) return 127;
    }
    return 0;
}

static int leave(int commands, const char *tag) {
    pid_t agent = made();
    if (agent) {
        int status = 1;
        waitpid(agent, &status, 0);
        return status != 0;
    }
    setsid();
    _exit(start(commands, "/bin/wc", "-c", tag, 1));
}

int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "load")) return load(atoi(argv[2]), atoi(argv[3]), make);
    if (argc == 4 && !strcmp(argv[1], "maps")) return load(atoi(argv[2]), atoi(argv[3]), change_map);
    if (argc == 5 && !strcmp(argv[1], "start")) {
        if (puts(argv[4]) < 0 || fflush(stdout)) return 1;
        return start(atoi(argv[2]), argv[3], "say", argv[4], 0);
    }
    if (argc == 3 && !strcmp(argv[1], "say")) return puts(argv[2]) < 0;
    if (argc == 4 && !strcmp(argv[1], "splices")) {
        hold("LOAD\n");
        return load(atoi(argv[2]), atoi(argv[3]), splice_line);
    }
    if (argc == 3 && !strcmp(argv[1], "pass")) return pass(argv[2]);
    if (argc == 4 && !strcmp(argv[1], "send")) return send_lines(atoi(argv[2]), argv[3]);
    if (argc == 4 && !strcmp(argv[1], "leave")) return leave(atoi(argv[2]), argv[3]);
    fprintf(stderr, "usage: kin load|maps|splices N SECS | kin leave|send N TAG | kin start N PROGRAM TAG | kin say WORD | kin pass FILE\n");
    return 2;
}
