// Programs that make a look at them wait for ever, for the stuck scenario.
//   stuck locked WORD FILE   say WORD while this process's memory is locked, as reading its
//                            environment needs it, by a FILE that `stuck serve` serves
//   stuck serve DIR PROGRAM  mount a FUSE filesystem on DIR with PROGRAM in it as `program`, and
//                            a file `kept` that never says it has what was written; answer until
//                            SIGUSR1, and from then on no question about attributes
//   stuck load MODULE        load a kernel module
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fuse.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

static int failed(const char *what) {
    fprintf(stderr, "stuck: %s: %s\n", what, strerror(errno));
    return 1;
}

static void *map_again(void *file) {
    // Whole pages of the file that were written to go to the filesystem first, which does not say
    // that it has them; until it does, the memory of this process is locked.
    mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, *(int *)file, 0);
    return NULL;
}

static int locked(const char *word, const char *path) {
    int kept = open(path, O_RDWR), direct = open(path, O_RDWR);
    char *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, kept, 0);
    if (kept < 0 || direct < 0 || page == MAP_FAILED) return failed(path);
    page[0] = 1;
    pthread_t thread;
    if (pthread_create(&thread, NULL, map_again, &direct)) return failed("thread");
    // Nothing that this thread does from here on may need its memory changed.
    size_t len = strlen(word);
    write(1, word, 0);
    usleep(1);
    usleep(300000);
    write(1, word, len);
    usleep(600000000);
    return 0;
}

static volatile sig_atomic_t silent;
static void hush(int signal) { (void)signal; silent = 1; }

enum { DIR = 1, PROGRAM, KEPT };

static struct fuse_attr attributes(uint64_t node, uint64_t size) {
    if (node != PROGRAM) size = node == KEPT ? 4096 : 0;
    return (struct fuse_attr){
        .ino = node, .size = size, .blocks = size / 512, .nlink = 1,
        .mode = node == DIR ? S_IFDIR | 0755 : S_IFREG | 0755, .blksize = 4096,
    };
}

static int serve(const char *dir, const char *program) {
    int file = open(program, O_RDONLY), fd = open("/dev/fuse", O_RDWR);
    struct stat st;
    char options[128];
    if (file < 0 || fstat(file, &st)) return failed(program);
    snprintf(options, sizeof options, "fd=%d,rootmode=40000,user_id=0,group_id=0,allow_other", fd);
    if (fd < 0 || mount("stuck", dir, "fuse", 0, options)) return failed("mount");
    struct sigaction action = {.sa_handler = hush};
    sigaction(SIGUSR1, &action, NULL);
    static char in[1 << 20], data[1 << 20];
    int opens = 0;
    for (;;) {
        ssize_t got = read(fd, in, sizeof in);
        if (got < 0 && (errno == EINTR || errno == ENOENT)) continue;
        if (got < 0) return failed("read");
        struct fuse_in_header *ask = (void *)in;
        void *arg = in + sizeof *ask;
        struct fuse_out_header head = {.unique = ask->unique};
        // Attributes hold for no time: each full stat asks for them again.
        struct fuse_attr_out attr = {.attr = attributes(ask->nodeid, st.st_size)};
        struct fuse_entry_out entry = {.entry_valid = 600};
        struct fuse_open_out opened = {.open_flags = FOPEN_KEEP_CACHE};
        struct fuse_init_out init = {
            .major = FUSE_KERNEL_VERSION, .minor = FUSE_KERNEL_MINOR_VERSION,
            .max_readahead = 1 << 17, .max_write = 1 << 17,
        };
        void *answer = NULL;
        size_t len = 0;
        switch (ask->opcode) {
        case FUSE_INIT: answer = &init; len = sizeof init; break;
        case FUSE_GETATTR:
            if (silent) continue;
            answer = &attr; len = sizeof attr; break;
        case FUSE_LOOKUP:
            entry.nodeid = !strcmp(arg, "program") ? PROGRAM : !strcmp(arg, "kept") ? KEPT : 0;
            if (!entry.nodeid) { head.error = -ENOENT; break; }
            entry.attr = attributes(entry.nodeid, st.st_size);
            answer = &entry; len = sizeof entry; break;
        case FUSE_OPEN:
            // The second of them past the page cache, which is emptied for it.
            if (ask->nodeid == KEPT && opens++) opened.open_flags = FOPEN_DIRECT_IO;
            answer = &opened; len = sizeof opened; break;
        case FUSE_READ: {
            struct fuse_read_in *want = arg;
            ssize_t n = pread(file, data, want->size < sizeof data ? want->size : sizeof data, want->offset);
            if (n < 0) head.error = -EIO;
            else { answer = data; len = n; }
            break;
        }
        case FUSE_WRITE: continue;
        case FUSE_FORGET: case FUSE_BATCH_FORGET: case FUSE_INTERRUPT: continue;
        case FUSE_RELEASE: case FUSE_FLUSH: break;
        default: head.error = -ENOSYS;
        }
        head.len = sizeof head + len;
        struct iovec out[] = {{&head, sizeof head}, {answer, len}};
        if (writev(fd, out, len ? 2 : 1) < 0 && errno != ENOENT) return failed("answer");
    }
}

int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "locked")) return locked(argv[2], argv[3]);
    if (argc == 4 && !strcmp(argv[1], "serve")) return serve(argv[2], argv[3]);
    if (argc == 3 && !strcmp(argv[1], "load")) {
        int fd = open(argv[2], O_RDONLY | O_CLOEXEC);
        return fd < 0 || syscall(SYS_finit_module, fd, "", 0) ? failed(argv[2]) : 0;
    }
    return 2;
}
