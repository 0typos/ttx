//! Recorded output made safe to write to a viewer's terminal. A recording holds the
//! queries its programs sent (device attributes, cursor position, mode and setting
//! reports, colour queries); written again, they make the viewer's terminal answer on its
//! input, where the answer reads as keys typed into the player or, after it, the shell.
//! Clipboard writes (OSC 52) would set the viewer's clipboard. The filter drops both,
//! keeps everything else byte for byte, and carries its state across writes, so a sequence
//! split between two events is judged whole. `ttx replay` uses it; `ttx attach` writes
//! recorded output to a terminal too and can.

const ENQ: u8 = 0x05;
const BEL: u8 = 0x07;
const CAN: u8 = 0x18;
const SUB: u8 = 0x1a;
const ESC: u8 = 0x1b;
/// Longer sequences are dropped rather than held: no answer-free sequence is this long.
const LONGEST: usize = 64 * 1024;

/// Where the parser is in an escape sequence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Ground,
    Escape,
    /// After an escape's intermediate bytes, such as `ESC (`.
    Intermediate,
    Csi,
    Osc,
    /// An ESC inside an OSC: the start of its terminator, or of what interrupts it.
    OscEscape,
    /// A DCS, APC, PM or SOS string, dropped whole.
    Discard,
    DiscardEscape,
}

/// A stateful filter over a terminal's output stream.
#[derive(Debug, Default)]
pub(crate) struct Filter {
    state: State,
    /// The escape sequence so far, written out only if it is kept.
    seq: Vec<u8>,
    /// The alternate-screen mode (47, 1047 or 1049) the output left the terminal in, if any.
    alternate: Option<u16>,
}

impl Filter {
    /// Append to `out` what of `input` may reach the viewer's terminal.
    pub(crate) fn push(&mut self, input: &[u8], out: &mut Vec<u8>) {
        out.reserve(input.len());
        let mut i = 0;
        while i < input.len() {
            match self.state {
                State::Ground => {
                    let rest = &input[i..];
                    let run = rest
                        .iter()
                        .position(|&b| b == ESC || b == ENQ)
                        .unwrap_or(rest.len());
                    if run > 0 {
                        out.extend_from_slice(&rest[..run]);
                        i += run;
                        if i == input.len() {
                            break;
                        }
                    }
                    let b = input[i];
                    i += 1;
                    if b == ESC {
                        self.start();
                    }
                }
                State::Discard => {
                    let rest = &input[i..];
                    let Some(rel) = rest.iter().position(|&b| matches!(b, ESC | CAN | SUB)) else {
                        break;
                    };
                    i += rel;
                    let b = input[i];
                    i += 1;
                    match b {
                        ESC => self.state = State::DiscardEscape,
                        CAN | SUB => self.reset(),
                        _ => {}
                    }
                }
                _ => {
                    self.byte(input[i], out);
                    i += 1;
                }
            }
        }
    }

    /// The sequence that leaves the alternate screen the output is on, so a viewer that
    /// stops early is not left there; empty when it is on the normal screen, as leaving it
    /// then restores a cursor never saved.
    pub(crate) fn leave_alternate(&self) -> String {
        self.alternate
            .map(|mode| format!("\x1b[?{mode}l"))
            .unwrap_or_default()
    }

    fn byte(&mut self, b: u8, out: &mut Vec<u8>) {
        // An ENQ asks for the answerback message, wherever it is.
        if b == ENQ {
            return;
        }
        match self.state {
            State::Ground if b == ESC => self.start(),
            State::Ground => out.push(b),
            State::Escape => match b {
                b'[' => self.then(State::Csi, b),
                b']' => self.then(State::Osc, b),
                // DCS (DECRQSS, XTGETTCAP), APC (kitty graphics queries), PM and SOS.
                b'P' | b'_' | b'^' | b'X' => self.state = State::Discard,
                // DECID answers as device attributes do.
                b'Z' => self.reset(),
                0x20..=0x2f => self.then(State::Intermediate, b),
                0x30..=0x7e => {
                    // RIS resets the terminal to its normal screen.
                    if b == b'c' {
                        self.alternate = None;
                    }
                    self.seq.push(b);
                    self.finish(true, out);
                }
                _ => self.interrupt(b, out),
            },
            State::Intermediate => match b {
                0x20..=0x2f => self.seq.push(b),
                0x30..=0x7e => {
                    self.seq.push(b);
                    self.finish(true, out);
                }
                _ => self.interrupt(b, out),
            },
            State::Csi => match b {
                0x20..=0x3f if self.seq.len() < LONGEST => self.seq.push(b),
                0x20..=0x3f => self.reset(),
                0x40..=0x7e => {
                    self.seq.push(b);
                    let keep = !csi_asks(&self.seq[2..]);
                    if keep {
                        self.track_alternate();
                    }
                    self.finish(keep, out);
                }
                _ => self.interrupt(b, out),
            },
            State::Osc => match b {
                BEL => {
                    let keep = !osc_asks(&self.seq[2..]);
                    self.seq.push(b);
                    self.finish(keep, out);
                }
                ESC => self.state = State::OscEscape,
                CAN | SUB => self.reset(),
                _ if self.seq.len() < LONGEST => self.seq.push(b),
                _ => {
                    self.seq.clear();
                    self.state = State::Discard;
                }
            },
            State::OscEscape if b == b'\\' => {
                let keep = !osc_asks(&self.seq[2..]);
                self.seq.extend([ESC, b]);
                self.finish(keep, out);
            }
            State::Discard => match b {
                ESC => self.state = State::DiscardEscape,
                CAN | SUB => self.reset(),
                _ => {}
            },
            State::DiscardEscape if b == b'\\' => self.reset(),
            // An ESC that is not a string's terminator abandons the string and starts anew.
            State::OscEscape | State::DiscardEscape => {
                self.start();
                self.byte(b, out);
            }
        }
    }

    fn start(&mut self) {
        self.seq.clear();
        self.seq.push(ESC);
        self.state = State::Escape;
    }

    fn then(&mut self, state: State, b: u8) {
        self.seq.push(b);
        self.state = state;
    }

    fn reset(&mut self) {
        self.seq.clear();
        self.state = State::Ground;
    }

    fn finish(&mut self, keep: bool, out: &mut Vec<u8>) {
        if keep {
            out.extend_from_slice(&self.seq);
        }
        self.reset();
    }

    /// A byte that cannot continue the sequence: controls act at once as a terminal acts on
    /// them, CAN and SUB cancel, an ESC starts again, and anything else ends the sequence.
    fn interrupt(&mut self, b: u8, out: &mut Vec<u8>) {
        match b {
            ESC => self.start(),
            CAN | SUB => self.reset(),
            0x00..=0x1f => out.push(b),
            0x7f => {}
            _ => {
                self.reset();
                out.push(b);
            }
        }
    }

    /// Follow `CSI ? Pm h` and `CSI ? Pm l` for the alternate-screen modes.
    fn track_alternate(&mut self) {
        let [b'?', params @ .., set @ (b'h' | b'l')] = &self.seq[2..] else {
            return;
        };
        for mode in params.split(|&b| b == b';') {
            let mode = match mode {
                b"47" => 47,
                b"1047" => 1047,
                b"1049" => 1049,
                _ => continue,
            };
            self.alternate = (*set == b'h').then_some(mode);
        }
    }
}

/// Whether a CSI (its bytes after `ESC [`) asks the terminal to answer, or to act on its
/// window: device attributes and status, XTVERSION, mode and setting requests, window
/// operations and reports, and kitty keyboard and modifier-key queries.
fn csi_asks(body: &[u8]) -> bool {
    let Some((&last, rest)) = body.split_last() else {
        return false;
    };
    let private = rest.first().copied().filter(|b| b"<=>?".contains(b));
    match last {
        b'c' | b'n' | b't' => true,
        b'q' => private == Some(b'>'),
        b'u' | b'S' | b'm' => private == Some(b'?'),
        b'p' | b'w' => rest.contains(&b'$'),
        b'y' => rest.contains(&b'*'),
        b'|' => rest.contains(&b'\''),
        b'x' => !rest.iter().any(|b| (0x20..=0x2f).contains(b)),
        _ => false,
    }
}

/// Whether an OSC (its payload between `ESC ]` and the terminator) writes the clipboard or
/// asks for a value: OSC 52 and kitty's 5522 always, and any query, a field that is `?`.
fn osc_asks(payload: &[u8]) -> bool {
    let number = payload.split(|&b| b == b';').next().unwrap_or_default();
    matches!(number, b"52" | b"5522")
        || payload
            .split(|&b| b == b';' || b == b':')
            .any(|field| field == b"?" || field.ends_with(b"=?"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        Filter::default().push(input, &mut out);
        out
    }

    /// Queries an output must never pass on, as they appear on the wire.
    const QUERIES: &[&[u8]] = &[
        b"\x05",
        b"\x1b[c",
        b"\x1b[0c",
        b"\x1b[>c",
        b"\x1b[=c",
        b"\x1b[5n",
        b"\x1b[6n",
        b"\x1b[?6n",
        b"\x1b[>q",
        b"\x1b[>0q",
        b"\x1b[14t",
        b"\x1b[18t",
        b"\x1b[?u",
        b"\x1b[?2004$p",
        b"\x1b[?4m",
        b"\x1bP$qm\x1b\\",
        b"\x1bP+q544e\x1b\\",
        b"\x1b_Gi=1,a=q\x1b\\",
        b"\x1bZ",
        b"\x1b]11;?\x07",
        b"\x1b]4;1;?\x1b\\",
        b"\x1b]52;c;aGVsbG8=\x07",
        b"\x1b]52;c;?\x07",
    ];

    #[test]
    fn queries_and_clipboard_writes_are_dropped() {
        for query in QUERIES {
            assert_eq!(filter(query), b"", "{:?}", String::from_utf8_lossy(query));
            let mut framed = b"a".to_vec();
            framed.extend_from_slice(query);
            framed.push(b'b');
            assert_eq!(filter(&framed), b"ab");
        }
    }

    #[test]
    fn ordinary_output_colours_and_cursor_moves_pass_unchanged() {
        let ordinary: &[u8] = "$ ls\r\n\x1b[1;31mred\x1b[0m café 🎉\x1b[10;5H\x1b[2J\x1b[K\
            \x1b[?25l\x1b[?2004h\x1b[ q\x1b[2 q\x1b(B\x1b7\x1b8\x1b[>4;2m\x1b[=1u\x1b[>1u\
            \x1b]0;title\x07\x1b]8;;https://x.test/?a=b\x1b\\link\x1b]8;;\x1b\\\
            \x1b]133;A\x07\x1b[!p\t\x08"
            .as_bytes();
        assert_eq!(filter(ordinary), ordinary);
    }

    #[test]
    fn a_sequence_split_across_writes_is_judged_whole() {
        let stream: &[u8] = b"x\x1b]52;c;aGk=\x07y\x1b[6nz\x1b[31mw\x1bP$qm\x1b\\v";
        for cut in 0..=stream.len() {
            let mut f = Filter::default();
            let mut out = Vec::new();
            f.push(&stream[..cut], &mut out);
            f.push(&stream[cut..], &mut out);
            assert_eq!(out, b"xyz\x1b[31mwv", "cut at {cut}");
        }
    }

    #[test]
    fn an_interrupted_string_drops_and_the_next_sequence_is_read() {
        assert_eq!(filter(b"\x1b]52;c;x\x1b[1mA"), b"\x1b[1mA");
        assert_eq!(filter(b"\x1bPq\x1b[6nB"), b"B");
        assert_eq!(filter(b"\x1b[1\x18C"), b"C");
        assert_eq!(filter(b"\x1b[1\r2m"), b"\r\x1b[12m");
    }

    #[test]
    fn the_alternate_screen_is_followed_across_writes_and_reset() {
        let mut f = Filter::default();
        let mut out = Vec::new();
        f.push(b"\x1b[?10", &mut out);
        f.push(b"49h vim", &mut out);
        assert_eq!(f.leave_alternate(), "\x1b[?1049l");
        f.push(b"\x1b[?1049l", &mut out);
        assert_eq!(f.leave_alternate(), "");
        f.push(b"\x1b[?1;47h", &mut out);
        assert_eq!(f.leave_alternate(), "\x1b[?47l");
        f.push(b"\x1bc", &mut out);
        assert_eq!(f.leave_alternate(), "");
        f.push(b"\x1b[?1047h", &mut out);
        assert_eq!(f.leave_alternate(), "\x1b[?1047l");
    }

    #[test]
    fn random_chunks_never_panic_split_alike_and_pass_no_query() {
        // Bytes that make up escape sequences, so random strings form many of them.
        const ALPHABET: &[u8] =
            b"\x1b\x1b\x1b[]P_\\\x07\x05\x18?;:>=$*'5269cnqtuSmpx1h l\r\xc3\xa9a";
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..2_000 {
            let len = (next() % 200) as usize;
            let input: Vec<u8> = (0..len)
                .map(|_| ALPHABET[(next() % ALPHABET.len() as u64) as usize])
                .collect();
            let whole = filter(&input);
            let mut f = Filter::default();
            let mut chunked = Vec::new();
            let mut rest = input.as_slice();
            while !rest.is_empty() {
                let cut = (next() as usize % rest.len()) + 1;
                f.push(&rest[..cut], &mut chunked);
                rest = &rest[cut..];
            }
            assert_eq!(chunked, whole, "{input:?}");
            // What passes is complete sequences the filter keeps: it passes them again.
            assert_eq!(filter(&whole), whole, "{input:?}");
            for query in QUERIES {
                assert!(
                    !whole.windows(query.len()).any(|w| w == *query),
                    "{query:?} passed from {input:?}"
                );
            }
        }
    }
}
