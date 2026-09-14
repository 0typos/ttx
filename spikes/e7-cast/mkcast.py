#!/usr/bin/env python3
"""Build an asciicast v2 file from an E2 capture: the per-event index gives
timestamps, the per-pty stream file gives the bytes in the same order.

usage: mkcast.py <events.tsv> <stream-file> <pts-index> <lifetime-tty-ptr-order 1|2> <cols> <rows> <out.cast>
"""
import json, sys

events, stream, pts, life, cols, rows, out = sys.argv[1:8]
pts = int(pts); life = int(life); cols = int(cols); rows = int(rows)
data = open(stream, 'rb').read()
lines = []
seen_ptrs = []
t0 = None
off = 0
with open(events) as f:
    next(f)
    for line in f:
        c = line.rstrip('\n').split('\t')
        if len(c) < 10 or int(c[5]) != pts or c[6] != 'slave':
            continue
        # lifetimes are numbered by first appearance of a new tty object;
        # the tsv has no tty_ptr column, so approximate: one lifetime only
        ts = int(c[0]); n = int(c[8])
        if t0 is None: t0 = ts
        chunk = data[off:off + n]; off += n
        if not chunk: break
        lines.append([(ts - t0) / 1e9, 'o', chunk.decode('utf-8', 'replace')])
with open(out, 'w') as w:
    w.write(json.dumps({"version": 2, "width": cols, "height": rows, "timestamp": 0, "env": {"TERM": "xterm-kitty"}}) + '\n')
    for e in lines:
        w.write(json.dumps(e, ensure_ascii=False) + '\n')
print(f"events {len(lines)} bytes {off} of {len(data)} duration {lines[-1][0]:.3f}s")
