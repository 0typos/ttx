// Synthetic observer. Count only the calling thread's getpid probes and
// emit a fixed test word. No arguments or process data are collected.
#include <linux/bpf.h>

#define SEC(name) __attribute__((used, section(name)))
struct map_def {
    __u32 type, key_size, value_size, max_entries, flags, id, pinning;
};

struct map_def SEC("maps") CALLS = { BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 1 };
struct map_def SEC("maps") PULSES = { BPF_MAP_TYPE_RINGBUF, 0, 0, 65536 };
struct map_def SEC("maps") TARGETS = { BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 2 };
struct map_def SEC("maps") ACTIVE = { BPF_MAP_TYPE_ARRAY, 4, 8, 5 };
// A userspace-only fixture. No probe has a reference to this map.
struct map_def SEC("maps") SCRATCH = { BPF_MAP_TYPE_ARRAY, 4, 4, 4, BPF_F_MMAPABLE };

const volatile __u32 OWNER = 0;
const volatile __u32 NUMBER = 0;
const volatile __u64 COOKIE = 0;

static __u64 (*const thread_id)(void) = (void *)BPF_FUNC_get_current_pid_tgid;
static __u64 *(*const lookup)(void *, const __u32 *) = (void *)BPF_FUNC_map_lookup_elem;
static long (*const emit)(void *, const void *, __u64, __u64) = (void *)BPF_FUNC_ringbuf_output;
static long (*const tail_call)(void *, void *, __u32) = (void *)BPF_FUNC_tail_call;

struct pulse_event { __u64 cookie; };

// Keep the event type in the compiled function signature for BTF readers.
static __attribute__((noinline)) void send_pulse(const struct pulse_event *event)
{
    emit(&PULSES, event, sizeof(*event), 0);
}

static __attribute__((always_inline)) int pulse_value(__u64 cookie)
{
    if ((__u32)thread_id() != OWNER)
        return 0;

    const __u32 key = 0;
    __u64 *value = lookup(&CALLS, &key);
    if (value)
        *value += 1;

    const struct pulse_event event = { .cookie = cookie };
    send_pulse(&event);
    return 0;
}

static __attribute__((always_inline)) int pulse(void) { return pulse_value(COOKIE); }

SEC("tracepoint/syscalls/sys_enter_getpid")
int at_trace(void *ctx) { return pulse(); }

SEC("tracepoint/syscalls/sys_enter_getpid")
int alternate(void *ctx) { return pulse_value(COOKIE + 1); }

SEC("tracepoint/syscalls/sys_enter_getpid")
int dispatch(void *ctx)
{
    if ((__u32)thread_id() == OWNER) {
        const __u32 zero = 0;
        const __u64 *slot = lookup(&ACTIVE, &zero);
        if (slot)
            tail_call(ctx, &TARGETS, *slot);
    }
    return 0;
}

SEC("raw_tracepoint/sys_enter")
int at_raw(struct bpf_raw_tracepoint_args *ctx)
{
    return ctx->args[1] == NUMBER ? pulse() : 0;
}

SEC("tp_btf/sys_enter")
int at_btf(struct bpf_raw_tracepoint_args *ctx)
{
    return ctx->args[1] == NUMBER ? pulse() : 0;
}

SEC("fentry")
int at_entry(void *ctx) { return pulse(); }

SEC("fexit")
int at_exit(void *ctx) { return pulse(); }

SEC("kprobe")
int at_probe(void *ctx) { return pulse(); }

SEC("kretprobe")
int at_return(void *ctx) { return pulse(); }

char LICENSE[] SEC("license") = "Dual MIT/GPL";
