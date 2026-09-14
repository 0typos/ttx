# E7: asciicast round trip from an observed capture

Question: do bytes and timestamps captured at the pty driver, exported as
asciicast v2, play in asciinema 2.4 and render with agg?

`mkcast.py` builds a v2 cast from an E2 capture: the per-event index gives
the kernel timestamp of every driver write, the per-pty stream file gives
the bytes in the same order.

```sh
python3 mkcast.py /tmp/e2d/events.tsv /tmp/e2d/pts12-1.slave 12 1 138 64 /tmp/e7-words.cast
asciinema cat /tmp/e7-words.cast > /tmp/e7-cat.bin && cmp /tmp/e7-cat.bin /tmp/e2d/pts12-1.slave
agg --fps-cap 10 /tmp/e7-words.cast /tmp/e7-words.gif
```

Result 2026-09-13: `asciinema cat` reproduced the 5,433,393-byte stream
exactly; agg 1.9.0 rendered the 0.8 s recording (8 frames at the cap) in
11 s, and the frames show the words scrolling as they did in kitty. The
cast is 28 MB for 5.4 MB of bytes because every driver write became one
JSON event (961,605 of them); the exporter should coalesce writes within a
frame interval (1 ms is invisible in playback) into one event.
