// What the capture costs, between two moments: each loaded program's runs and time (needs
// kernel.bpf_stats_enabled=1), the STATS counters, IRQ-work interrupts (how a ring buffer
// wakes its reader), per-thread CPU time and context switches, and capture and storage writes.
//   bpfstat snap FILE PID                 save the counts now
//   bpfstat diff FILE PID LABEL BYTES     print what changed since, as TTX-BENCH lines
//   bpfstat diff-restart FILE PID LABEL BYTES   count a replacement daemon from its start
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

// crates/ttx-bpf-event/src/lib.rs STAT_* order.
static const char *stat_names[] = {
    "pty_calls", "byte_drop", "byte_read_err", "fd_hit", "fd_miss", "fd_insert_err",
    "meta_drop", "exec", "exit", "handoff", "release", "ctty", "untracked",
    "lost_output_bytes", "args_drop", "private_full", "out_drop", "out_lost_bytes",
    "out_unfollowed", "out_limit_bytes", "out_ceiling_bytes", "out_rate_bytes",
    "out_write_bytes", "out_contention_bytes",
};

struct entry { char key[80]; uint64_t a, b, c; };
static struct entry now[512];
static int count;

static void put(const char *key, uint64_t a, uint64_t b, uint64_t c) {
    if (count == 512) return;
    snprintf(now[count].key, sizeof now[count].key, "%s", key);
    now[count].a = a; now[count].b = b; now[count].c = c;
    count++;
}

static long bpf(int cmd, union bpf_attr *attr) {
    return syscall(SYS_bpf, cmd, attr, sizeof(*attr));
}

static int possible_cpus(void) {
    FILE *f = fopen("/sys/devices/system/cpu/possible", "r");
    char line[64] = "0";
    if (f) { if (!fgets(line, sizeof line, f)) line[0] = '0'; fclose(f); }
    char *dash = strrchr(line, '-');
    return atoi(dash ? dash + 1 : line) + 1;
}

static void programs(void) {
    union bpf_attr attr;
    uint32_t id = 0;
    for (;;) {
        memset(&attr, 0, sizeof attr);
        attr.start_id = id;
        if (bpf(BPF_PROG_GET_NEXT_ID, &attr)) break;
        id = attr.next_id;
        memset(&attr, 0, sizeof attr);
        attr.prog_id = id;
        int fd = bpf(BPF_PROG_GET_FD_BY_ID, &attr);
        if (fd < 0) continue;
        struct bpf_prog_info info;
        memset(&info, 0, sizeof info);
        memset(&attr, 0, sizeof attr);
        attr.info.bpf_fd = fd;
        attr.info.info_len = sizeof info;
        attr.info.info = (uint64_t)(uintptr_t)&info;
        if (!bpf(BPF_OBJ_GET_INFO_BY_FD, &attr) && strncmp(info.name, "on_", 3) == 0) {
            char key[80];
            snprintf(key, sizeof key, "prog:%s", info.name);
            put(key, info.run_cnt, info.run_time_ns, info.recursion_misses);
        }
        close(fd);
    }
}

static void stats(void) {
    union bpf_attr attr;
    uint32_t id = 0;
    int cpus = possible_cpus();
    uint64_t *values = calloc(cpus, 8);
    for (;;) {
        memset(&attr, 0, sizeof attr);
        attr.start_id = id;
        if (bpf(BPF_MAP_GET_NEXT_ID, &attr)) break;
        id = attr.next_id;
        memset(&attr, 0, sizeof attr);
        attr.map_id = id;
        int fd = bpf(BPF_MAP_GET_FD_BY_ID, &attr);
        if (fd < 0) continue;
        struct bpf_map_info info;
        memset(&info, 0, sizeof info);
        memset(&attr, 0, sizeof attr);
        attr.info.bpf_fd = fd;
        attr.info.info_len = sizeof info;
        attr.info.info = (uint64_t)(uintptr_t)&info;
        if (!bpf(BPF_OBJ_GET_INFO_BY_FD, &attr) && strcmp(info.name, "STATS") == 0
            && info.type == BPF_MAP_TYPE_PERCPU_ARRAY) {
            for (uint32_t key = 0; key < info.max_entries; key++) {
                memset(&attr, 0, sizeof attr);
                attr.map_fd = fd;
                attr.key = (uint64_t)(uintptr_t)&key;
                attr.value = (uint64_t)(uintptr_t)values;
                if (bpf(BPF_MAP_LOOKUP_ELEM, &attr)) continue;
                uint64_t sum = 0;
                for (int c = 0; c < cpus; c++) sum += values[c];
                char name[80];
                snprintf(name, sizeof name, "stat:%s",
                         key < sizeof stat_names / sizeof *stat_names ? stat_names[key] : "?");
                put(name, sum, 0, 0);
            }
        }
        // The live followed-output budgets: a level, printed as it stands, not as a change.
        if (strcmp(info.name, "OUT_LIVE") == 0 && info.type == BPF_MAP_TYPE_ARRAY) {
            uint32_t key = 0;
            uint64_t live = 0;
            memset(&attr, 0, sizeof attr);
            attr.map_fd = fd;
            attr.key = (uint64_t)(uintptr_t)&key;
            attr.value = (uint64_t)(uintptr_t)&live;
            if (!bpf(BPF_MAP_LOOKUP_ELEM, &attr)) put("live:out", live, 0, 0);
        }
        close(fd);
    }
    free(values);
}

static void irq_work(void) {
    FILE *f = fopen("/proc/interrupts", "r");
    char line[4096];
    while (f && fgets(line, sizeof line, f)) {
        char *p = line;
        while (*p == ' ') p++;
        if (strncmp(p, "IWI:", 4) != 0) continue;
        uint64_t sum = 0;
        for (p += 4; *p;) {
            char *end;
            unsigned long long v = strtoull(p, &end, 10);
            if (end == p) break;
            sum += v;
            p = end;
        }
        put("irq:IWI", sum, 0, 0);
    }
    if (f) fclose(f);
}

static void threads(int pid) {
    char path[128], comm[32], line[256];
    int leader = -1;
    snprintf(path, sizeof path, "/proc/%d/task", pid);
    DIR *d = opendir(path);
    struct dirent *e;
    while (d && (e = readdir(d))) {
        int tid = atoi(e->d_name);
        if (tid <= 0) continue;
        uint64_t cpu = 0, vol = 0, invol = 0;
        snprintf(path, sizeof path, "/proc/%d/task/%d/schedstat", pid, tid);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        int sampled = fscanf(f, "%lu", &cpu);
        fclose(f);
        if (sampled != 1) continue;
        snprintf(path, sizeof path, "/proc/%d/task/%d/comm", pid, tid);
        f = fopen(path, "r");
        comm[0] = 0;
        if (f) { if (fgets(comm, sizeof comm, f)) comm[strcspn(comm, "\n")] = 0; fclose(f); }
        if (!comm[0]) continue;
        snprintf(path, sizeof path, "/proc/%d/task/%d/status", pid, tid);
        f = fopen(path, "r");
        int switches = 0;
        while (f && fgets(line, sizeof line, f)) {
            if (sscanf(line, "voluntary_ctxt_switches: %lu", &vol) == 1) switches++;
            if (sscanf(line, "nonvoluntary_ctxt_switches: %lu", &invol) == 1) switches++;
        }
        if (f) fclose(f);
        if (switches != 2) continue;
        char key[80];
        snprintf(key, sizeof key, "thr:%d:%s", tid, comm);
        if (tid == pid) leader = count;
        put(key, cpu, vol, invol);

        // syscw belongs to this task only. Keep the tid in the key so a replacement
        // worker cannot inherit a previous one's baseline. Some kernels omit io.
        if (tid != pid && strcmp(comm, "ttxd-write")) continue;
        snprintf(path, sizeof path, "/proc/%d/task/%d/io", pid, tid);
        f = fopen(path, "r");
        if (!f) continue;
        uint64_t writes;
        while (fgets(line, sizeof line, f)) {
            if (sscanf(line, "syscw: %lu", &writes) == 1) {
                snprintf(key, sizeof key, "io:%d:%s", tid, tid == pid ? "main" : "storage");
                put(key, writes, 0, 0);
                break;
            }
        }
        fclose(f);
    }
    if (d) closedir(d);
    if (leader < 0 || leader >= count) {
        fprintf(stderr, "missing main thread sample for PID %d\n", pid);
        exit(2);
    }
}

static void collect(int pid) {
    count = 0;
    programs();
    stats();
    irq_work();
    if (pid > 0) threads(pid);
}

int main(int argc, char **argv) {
    if (argc != 4 && argc != 6) return 1;
    // PID 0 deliberately samples only kernel counters. A malformed PID
    // must never silently turn a daemon measurement into a zero.
    char *end;
    errno = 0;
    long value = strtol(argv[3], &end, 10);
    if (errno || argv[3][0] < '0' || argv[3][0] > '9' || *end || value > INT_MAX ||
        (value == 0 && strcmp(argv[1], "diff-restart") == 0)) {
        fprintf(stderr, "invalid PID: %s\n", argv[3]);
        return 2;
    }
    int pid = (int)value;
    if (argc == 4 && strcmp(argv[1], "snap") == 0) {
        collect(pid);
        FILE *f = fopen(argv[2], "w");
        if (!f) return 2;
        for (int i = 0; i < count; i++)
            fprintf(f, "%s %lu %lu %lu\n", now[i].key, now[i].a, now[i].b, now[i].c);
        return fclose(f) != 0;
    }
    if (argc != 6) return 1;
    int restart = strcmp(argv[1], "diff-restart") == 0;
    if (!restart && strcmp(argv[1], "diff") != 0) return 1;
    static struct entry before[512];
    int n = 0;
    FILE *f = fopen(argv[2], "r");
    if (!f) return 2;
    while (n < 512 && fscanf(f, "%79s %lu %lu %lu", before[n].key, &before[n].a, &before[n].b,
                             &before[n].c) == 4)
        n++;
    fclose(f);
    collect(pid);
    const char *label = argv[4];
    double mib = strtod(argv[5], 0) / (1 << 20);
    uint64_t daemon_cpu = 0, daemon_vol = 0;
    for (int i = 0; i < count; i++) {
        struct entry *was = 0;
        for (int j = 0; j < n; j++)
            if (strcmp(before[j].key, now[i].key) == 0) was = &before[j];
        const char *k = now[i].key;
        if (strncmp(k, "thr:", 4) == 0) {
            // Only a deliberate restart resets the main thread's baseline.
            // The pinned kernel counters still span the entire interval.
            if (restart) {
                was = NULL;
            } else if ((!was && atoi(k + 4) == pid) ||
                       (was && (now[i].a < was->a || now[i].b < was->b || now[i].c < was->c))) {
                fprintf(stderr, "missing or backward thread baseline for %s\n", k);
                return 2;
            }
        }
        uint64_t a = now[i].a - (was ? was->a : 0), b = now[i].b - (was ? was->b : 0),
                 c = now[i].c - (was ? was->c : 0);
        if (strncmp(k, "prog:", 5) == 0 && (a || c))
            printf("TTX-BENCH %s %s runs=%lu ns_per_run=%lu total_ms=%.1f misses=%lu\n", label,
                   k + 5, a, a ? b / a : 0, b / 1e6, c);
        else if (strncmp(k, "stat:", 5) == 0 && a)
            printf("TTX-BENCH %s %s +%lu\n", label, k, a);
        else if (strncmp(k, "live:", 5) == 0)
            printf("TTX-BENCH %s out_live %lu\n", label, now[i].a);
        else if (strncmp(k, "irq:", 4) == 0)
            printf("TTX-BENCH %s irq_work_interrupts +%lu\n", label, a);
        else if (!strncmp(k, "io:", 3) && (restart || (was && now[i].a >= was->a)))
            printf("TTX-BENCH %s %s writes=%lu\n", label,
                   strchr(k + 3, ':') + 1, restart ? now[i].a : a);
        else if (strncmp(k, "thr:", 4) == 0) {
            daemon_cpu += a;
            daemon_vol += b;
            // Keep both sides of the recording queue even for sub-ms bursts.
            const char *name = strchr(k + 4, ':') + 1;
            if (a > 1000000 || atoi(k + 4) == pid || !strcmp(name, "ttxd-write"))
                printf("TTX-BENCH %s thread %s cpu_ms=%.3f wakeups=%lu preempted=%lu\n", label,
                       name, a / 1e6, b, c);
        }
    }
    printf("TTX-BENCH %s daemon cpu_ms=%.1f wakeups=%lu", label, daemon_cpu / 1e6, daemon_vol);
    if (mib > 0) printf(" cpu_ms_per_MiB=%.2f", daemon_cpu / 1e6 / mib);
    printf("\n");
    return 0;
}
