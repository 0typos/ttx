# E6: rendered-text extraction through libghostty-vt

Question: is the text a headless terminal emulator reconstructs from a
captured output stream trustworthy enough to search, for line-oriented
output, progress bars, and alternate-screen programs; and does Ghostty's
core expose what the daemon needs (scrollback, OSC 133 semantics) over a
stable C ABI from Rust?

Setup (outside this repo): a Ghostty checkout built for the library only.

```sh
git clone --depth 1 https://github.com/ghostty-org/ghostty ~/work/sandbox/ghostty
cd ~/work/sandbox/ghostty && zig build -Demit-lib-vt=true -Doptimize=ReleaseFast
```

Ghostty main (1.3.2-dev) requires zig 0.16.0; the library built in 38 s
here. `build.rs` binds `zig-out/include/ghostty/vt.h` with bindgen and links
`libghostty-vt.a` statically; set `GHOSTTY_OUT` to point elsewhere.

```sh
cargo build --release
target/release/e6-render <stream> [cols] [rows]            # print extracted text
target/release/e6-render <stream> [cols] [rows] <oracle>   # compare line by line
target/release/e6-render <stream> [cols] [rows] rows       # per-row OSC 133 semantics
```

Results 2026-09-13 (unprivileged, using the E2 captures in /tmp/e2d):

1. Line-oriented: the 5.4 MB `cat /usr/share/dict/words` capture, fed at
   138x64 with scrollback limits removed, extracted 479,824 lines identical
   to the dictionary. Feed rate 14.6 MB/s single-threaded; formatting 5 MB
   of text took 57 ms.
2. Progress bars (`\r` rewrites): only the final state survives in the
   text, as a human's screen would show. Intermediate states exist only in
   the byte stream, which the recording keeps.
3. Alternate screen: content shown inside `\e[?1049h` ... `\e[?1049l` is
   absent from the primary screen text. The daemon has to snapshot the
   alternate screen before the program leaves it (mode transitions are
   observable) and store that as its own text chunk, or accept that
   full-screen programs contribute no search text.
4. OSC 133: a fish session captured through `script` produced per-cell
   semantic content: prompt cells, typed-command cells, and output cells,
   plus a per-row prompt flag. Command text and output ranges fall out of
   the grid directly, no parsing of the escape stream needed.
