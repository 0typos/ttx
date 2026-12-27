#!/usr/bin/env python3
"""The table of a bench-budget run: `bench-budget-summary.py RUN.txt`.

Each value is the median of the reps, with the lowest and highest beside it.

`bench-budget-summary.py RUN.txt fast|slow` holds the run to the limits for that disk instead, and
exits 1 when one is broken. The limits are for 2 CPUs and 2048 MiB (docs/POSITIONS.md P122).
"""
import re
import statistics
import sys
from collections import defaultdict

LOADED = ("pipes", "burst", "find", "restart")
BUSY = ("burst", "find", "restart")

# What is held, in which loads, and the most its median may be on each disk.
LIMITS = [
    ("observed echo p99 us", ("quiet",), {"fast": 500, "slow": 500}),
    ("observed echo p99 us", LOADED, {"fast": 2000, "slow": 2000}),
    ("managed echo p99 us", ("quiet",), {"fast": 2000, "slow": 2000}),
    ("managed echo p99 us", LOADED, {"fast": 4000, "slow": 4000}),
    ("search p95 ms", ("find",), {"fast": 300, "slow": 500}),
    ("lag ms", ("quiet",), {"fast": 500, "slow": 500}),
    ("catchup ms", BUSY, {"fast": 30000, "slow": 30000}),
    ("takeover ms", ("restart",), {"fast": 1000, "slow": 2000}),
]

# Goals the recorder does not reach yet: said, and no failure.
NOT_MET = {("slow", "catchup ms")}


def broken_limits(rows, disk):
    """The lines to print for a run, and whether it fails."""
    lines, failed = [], False
    for what, loads, limits in LIMITS:
        for load in loads:
            seen, limit = rows[load, "on"].get(what), limits[disk]
            if not seen:
                lines.append(f"FAIL {load}: {what} was not measured")
                failed = True
            elif (value := statistics.median(seen)) > limit:
                known = (disk, what) in NOT_MET
                lines.append(f"{'NOT MET' if known else 'FAIL'} {load}: {what} {value:.1f}, limit {limit}")
                failed = failed or not known
    # A loss is no matter of medians: one answer in one rep is enough.
    for load in ("quiet", *LOADED):
        cell = rows[load, "on"]
        if not cell.get("managed answers lost"):
            lines.append(f"FAIL {load}: recorded answers were not measured")
            failed = True
            continue
        if lost := max(cell["managed answers lost"]):
            lines.append(f"FAIL {load}: {lost:.0f} answers of a ttx shell lost, limit 0")
            failed = True
        if silent := max(cell["observed answers lost uncounted"]):
            lines.append(f"FAIL {load}: {silent:.0f} observed answers lost with no loss counted, limit 0")
            failed = True
        # A slow disk may lose what an observed terminal shows beside a flood, and counts it.
        elif (disk == "fast" or load not in BUSY) and (lost := max(cell["observed answers lost"])):
            lines.append(f"FAIL {load}: {lost:.0f} observed answers lost, limit 0")
            failed = True
    return lines, failed


# Whether the rep under way counted a loss: its counters come before its `recorded` line.
counted = set()
rows = defaultdict(lambda: defaultdict(list))
for line in open(sys.argv[1], errors="replace"):
    if not line.startswith("TTX-BENCH budget rep="):
        continue
    where = dict(re.findall(r"(rep|load|capture|what)=(\S+)", line))
    cell = (where["load"], where["capture"])
    rest = line.split("what=" + where["what"], 1)[-1] if "what" in where else line
    values = {k: float(v) for k, v in re.findall(r"(\w+)=([\d.]+)", rest)}
    if m := re.search(r"what=(observed|managed|plain2) (echo|write) ", line):
        # Off, both terminals are plain ones: their samples are one pool.
        who = "plain" if where["capture"] == "off" else m[1]
        for q in ("p50", "p95", "p99", "max"):
            rows[cell][f"{who} {m[2]} {q} us"].append(values[q])
    elif where.get("what") == "query":
        rows[cell]["search p50 ms"].append(values["p50"] / 1e3)
        rows[cell]["search p95 ms"].append(values["p95"] / 1e3)
    elif where.get("what") in ("lag", "catchup", "takeover", "stop", "replay"):
        found = values.get("us", 120e6)
        rows[cell][where["what"] + " ms"].append(found / 1e3)
    elif where.get("what") == "recorded":
        for who in ("observed", "managed"):
            rows[cell][f"{who} answers lost"].append(values["of"] - values[who])
            if f"soon_{who}" in values:
                rows[cell][f"{who} answers late"].append(values[who] - values[f"soon_{who}"])
        silent = 0 if (where["rep"], cell) in counted else rows[cell]["observed answers lost"][-1]
        rows[cell]["observed answers lost uncounted"].append(silent)
    elif where.get("what") == "memory":
        for kind, kb in re.findall(r"Rss(\w+): (\d+)", line):
            rows[cell][f"memory {kind} MiB"].append(int(kb) / 1024)
    elif m := re.search(r" (on_pty_\w+) .*misses=(\d+)", line):
        rows[cell]["hook calls skipped, " + m[1]].append(int(m[2]))
    elif m := re.search(r"stat:(\w+) \+(\d+)", line):
        rows[cell]["counter " + m[1]].append(int(m[2]))
        if m[1] == "byte_drop" and int(m[2]):
            counted.add((where["rep"], cell))
    elif m := re.search(r"cpu_ms=([\d.]+)", line):
        rows[cell]["daemon CPU ms"].append(float(m[1]))

if len(sys.argv) > 2:
    lines, failed = broken_limits(rows, sys.argv[2])
    print("\n".join(lines or [f"every limit for a {sys.argv[2]} disk holds"]))
    sys.exit(failed)

for (load, capture), values in rows.items():
    print(f"\n{load}, capture {capture}")
    for name, seen in values.items():
        middle = statistics.median(seen)
        print(f"  {name:36} {middle:12.1f}   [{min(seen):.1f} .. {max(seen):.1f}] n={len(seen)}")
