#!/usr/bin/env python3
"""The table of a bench-budget run: `bench-budget-summary.py RUN.txt`.

Each value is the median of the reps, with the lowest and highest beside it.
"""
import re
import statistics
import sys
from collections import defaultdict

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
    elif where.get("what") in ("lag", "catchup", "takeover", "replay"):
        found = values.get("us", 120e6)
        rows[cell][where["what"] + " ms"].append(found / 1e3)
    elif where.get("what") == "recorded":
        for who in ("observed", "managed"):
            rows[cell][f"{who} answers lost"].append(values["of"] - values[who])
    elif where.get("what") == "memory":
        for kind, kb in re.findall(r"Rss(\w+): (\d+)", line):
            rows[cell][f"memory {kind} MiB"].append(int(kb) / 1024)
    elif m := re.search(r" (on_pty_\w+) .*misses=(\d+)", line):
        rows[cell]["hook calls skipped, " + m[1]].append(int(m[2]))
    elif m := re.search(r"stat:(\w+) \+(\d+)", line):
        rows[cell]["counter " + m[1]].append(int(m[2]))
    elif m := re.search(r"cpu_ms=([\d.]+)", line):
        rows[cell]["daemon CPU ms"].append(float(m[1]))

for (load, capture), values in rows.items():
    print(f"\n{load}, capture {capture}")
    for name, seen in values.items():
        middle = statistics.median(seen)
        print(f"  {name:36} {middle:12.1f}   [{min(seen):.1f} .. {max(seen):.1f}] n={len(seen)}")
