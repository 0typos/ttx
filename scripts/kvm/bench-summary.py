#!/usr/bin/env python3
"""Medians of a bench run's reps, one row a load: `bench-summary.py [BEFORE.txt] RUN.txt`.

Reads the TTX-BENCH lines scripts/kvm/run.sh prints for the bench scenario. With a second
file, each value is shown as before -> after.
"""
import statistics
import sys
from collections import defaultdict

PROGS = ["on_ksys_write", "on_ksys_write_r", "on_pty_write", "on_pty_output", "on_pty_output_a", "on_exec", "on_exit"]
STATS = ["byte_drop", "lost_output_bytes", "meta_drop", "out_drop"]


def load(path):
    reps = defaultdict(lambda: defaultdict(list))
    base = defaultdict(lambda: defaultdict(list))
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
        elif what in PROGS:
            row[what + "_ns"] = int(kv["ns_per_run"])
        elif what.startswith("stat:") and what[5:] in STATS:
            row[what[5:]] = int(parts[3].lstrip("+"))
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
        med = {k: statistics.median(v) for k, v in cols.items()}
        b = {k: statistics.median(v) for k, v in base.get(name, {}).items()}
        if "wall_ms" in b and "wall_ms" in med and med.get("calls"):
            med["added_ns_per_call"] = (med["wall_ms"] - b["wall_ms"]) * 1e6 / med["calls"]
            med["base_wall_ms"] = b["wall_ms"]
        out[name] = med
    return out


def fmt(v):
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
        a = after[name].get(k, 0)
        cells.append(f"{k}={fmt(before[name].get(k, 0))}->{fmt(a)}" if before else f"{k}={fmt(a)}")
    print(f"{name}: " + " ".join(cells))
