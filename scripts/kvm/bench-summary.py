#!/usr/bin/env python3
"""Medians of a bench run's reps, one row a load: `bench-summary.py [BEFORE.txt] RUN.txt`.

Reads the TTX-BENCH lines scripts/kvm/run.sh prints for the bench scenario. Loss counters
also show totals across reps. With a second file, each value is shown as before -> after.
"""
import statistics
import sys
from collections import defaultdict

PROGS = ["on_ksys_write", "on_ksys_write_r", "on_pty_write", "on_pty_output", "on_pty_output_a", "on_exec", "on_exit"]
STATS = ["byte_drop", "lost_output_bytes", "meta_drop", "out_drop"]


# A missing optional measurement is not a zero. Older guests reported worker
# times only above 1 ms, which biases the median if some reps are absent.
OPTIONAL = {"capture_ms", "storage_ms", "capture_writes", "storage_writes", "writer_cpu_ms", "base_writer_cpu_ms"}


def medians(cols):
    loads = len(cols.get("wall_ms", ()))
    return {
        key: statistics.median(samples) if key not in OPTIONAL or len(samples) == loads else None
        for key, samples in cols.items()
    }


def load(path):
    reps = defaultdict(lambda: defaultdict(list))
    base = defaultdict(lambda: defaultdict(list))
    counters = defaultdict(lambda: defaultdict(dict))
    for line in open(path, errors="replace"):
        if not line.startswith("TTX-BENCH "):
            continue
        parts = line.split()
        label, what = parts[1], parts[2]
        if "." not in label:
            continue
        tag, name = label.split(".", 1)
        kv = dict(p.split("=", 1) for p in parts[3:] if "=" in p)
        row = {}
        if what == "load":
            row["wall_ms"] = int(kv["wall_ns"]) / 1e6
            row["calls"] = int(kv["calls"])
            if "writer_cpu_ns" in kv:
                row["writer_cpu_ms"] = int(kv["writer_cpu_ns"]) / 1e6
        elif what == "thread" and parts[3:4] == ["ttxd"]:
            row["capture_ms"] = float(kv["cpu_ms"])
        elif what == "thread" and parts[3:4] == ["ttxd-write"]:
            row["storage_ms"] = float(kv["cpu_ms"])
        elif what in {"main", "storage"} and "writes" in kv:
            row["capture_writes" if what == "main" else "storage_writes"] = int(kv["writes"])
        elif what in PROGS:
            row[what + "_ns"] = int(kv["ns_per_run"])
        elif what.startswith("stat:") and tag.startswith("r") and tag[1:].isdigit():
            counters[name][tag][what[5:]] = int(parts[3].lstrip("+"))
        elif what == "disk":
            row["disk_bytes"] = int(parts[3].lstrip("+"))
        elif what == "irq_work_interrupts":
            row["wakeups_kernel"] = int(parts[3].lstrip("+"))
        elif what == "daemon":
            row["daemon_ms"] = float(kv["cpu_ms"])
            row["daemon_wakeups"] = int(kv["wakeups"])
            if "cpu_ms_per_MiB" in kv:
                row["ms_per_MiB"] = float(kv["cpu_ms_per_MiB"])
        if tag[:1] in "br" and tag[1:].isdigit():
            for k, v in row.items():
                (base if tag[0] == "b" else reps)[name][k].append(v)
    out = {}
    for name, cols in reps.items():
        med = medians(cols)
        b = medians(base.get(name, {}))

        # bpfstat omits zero deltas. Include them only for runs that reported STATS.
        # A single bad run can disappear from the median, so keep the sum too.
        samples = counters[name].values()
        if samples:
            complete = len(samples) == len(cols["wall_ms"])
            for key in STATS:
                values = [sample.get(key, 0) for sample in samples]
                med[key] = statistics.median(values) if complete else None
                med[key + "_total"] = sum(values) if complete else None
        if "wall_ms" in b and "wall_ms" in med and med.get("calls"):
            med["added_ns_per_call"] = (med["wall_ms"] - b["wall_ms"]) * 1e6 / med["calls"]
            med["base_wall_ms"] = b["wall_ms"]
        if "writer_cpu_ms" in b:
            med["base_writer_cpu_ms"] = b["writer_cpu_ms"]
        out[name] = med
    return out


def fmt(row, key):
    # Zero counters can be absent. Older runs and kernels can lack the measurement entirely.
    if (key in OPTIONAL or key.removesuffix("_total") in STATS) and row.get(key) is None:
        return "n/a"
    v = row.get(key, 0)
    return f"{v:.0f}" if isinstance(v, float) and abs(v) >= 100 else (f"{v:.2f}" if isinstance(v, float) else str(v))


after = load(sys.argv[-1])
before = load(sys.argv[1]) if len(sys.argv) == 3 else None
for name in ["tty_lines", "tty_blocks", "devnull", "pipe", "spawn"]:
    if name not in after:
        continue
    keys = sorted(set(after[name]) | set(before.get(name, {}) if before else set()))
    cells = []
    for k in keys:
        if k == "calls":
            continue
        value = fmt(after[name], k)
        if before is not None:
            value = f"{fmt(before.get(name, {}), k)}->{value}"
        cells.append(f"{k}={value}")
    print(f"{name}: " + " ".join(cells))
