//! A streaming scanner for the shell markers in terminal output: OSC 133
//! (semantic prompt: A prompt, B input, C executed, D finished) and OSC 7
//! (working directory). State carries across feeds, so a marker split
//! between two driver writes is still seen; [`Scanner::reset`] after a gap.

use crate::Coord;

/// Longest OSC body kept; longer ones (an image, a clipboard paste) are
/// skipped whole.
const MAX_BODY: usize = 64 * 1024;

/// One shell marker, as the scanner found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mark {
    PromptStart,
    InputStart,
    /// The command line, when the shell sent it (fish: `cmdline_url=`).
    Executed {
        cmdline: Option<String>,
    },
    Finished {
        exit: Option<i32>,
    },
    Cwd(String),
}

/// Finds [`Mark`]s in a terminal's output, fed in order.
#[derive(Debug, Default)]
pub struct Scanner {
    state: State,
    body: Vec<u8>,
    overflow: bool,
    escape: Option<Coord>,
    opening: Option<Coord>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum State {
    #[default]
    Ground,
    Esc,
    Osc,
    OscEsc,
    /// DCS, SOS, PM, APC: payload skipped to the string terminator, so a
    /// marker wrapped in one (tmux passthrough) is not taken for real, as
    /// the emulator does not take it either.
    Str,
    StrEsc,
}

impl Scanner {
    /// Scan `data`; `found` gets each mark with the index of the byte that
    /// ended its sequence.
    pub fn feed(&mut self, data: &[u8], mut found: impl FnMut(usize, Mark)) {
        self.feed_inner(data, None, |end, _, mark| found(end, mark));
    }

    /// Report the opening escape coordinate even when the mark spans outputs.
    pub fn feed_at(
        &mut self,
        data: &[u8],
        start: Coord,
        found: impl FnMut(usize, Option<Coord>, Mark),
    ) {
        self.feed_inner(data, Some(start), found);
    }

    fn feed_inner(
        &mut self,
        data: &[u8],
        start: Option<Coord>,
        mut found: impl FnMut(usize, Option<Coord>, Mark),
    ) {
        for (i, &b) in data.iter().enumerate() {
            if b == 0x1b {
                self.escape = start.and_then(|at| {
                    let byte = at.byte.checked_add(u32::try_from(i).ok()?)?;
                    Some(Coord { byte, ..at })
                });
            }
            self.state = match (self.state, b) {
                (State::Ground, 0x1b) => State::Esc,
                (State::Ground, _) => State::Ground,
                (State::Esc | State::OscEsc, b']') => {
                    self.body.clear();
                    self.overflow = false;
                    self.opening = self.escape;
                    State::Osc
                }
                (State::Esc, b'P' | b'X' | b'^' | b'_') => State::Str,
                (State::Esc, 0x1b) => State::Esc,
                (State::Esc, _) => State::Ground,
                (State::Osc, 0x07) => {
                    self.dispatch(i, &mut found);
                    State::Ground
                }
                (State::Osc, 0x1b) => State::OscEsc,
                // CAN and SUB abort a sequence.
                (State::Osc, 0x18 | 0x1a) => State::Ground,
                // Other C0 controls inside an OSC are ignored, as the
                // emulator ignores them.
                (State::Osc, 0..=0x1f) => State::Osc,
                (State::Osc, _) => {
                    if self.body.len() < MAX_BODY {
                        self.body.push(b);
                    } else {
                        self.overflow = true;
                    }
                    State::Osc
                }
                (State::OscEsc, b'\\') => {
                    self.dispatch(i, &mut found);
                    State::Ground
                }
                // ESC then anything else ends the OSC unterminated and
                // starts a new escape.
                (State::OscEsc, 0x1b) => State::Esc,
                (State::OscEsc, _) => State::Ground,
                (State::Str, 0x1b) => State::StrEsc,
                (State::Str, 0x18 | 0x1a) => State::Ground,
                (State::Str, _) => State::Str,
                (State::StrEsc, b'\\') => State::Ground,
                (State::StrEsc, 0x1b) => State::StrEsc,
                (State::StrEsc, _) => State::Str,
            };
        }
    }

    pub fn reset(&mut self) {
        *self = Scanner::default();
    }

    fn dispatch(&mut self, at: usize, found: &mut impl FnMut(usize, Option<Coord>, Mark)) {
        if self.overflow {
            return;
        }
        if let Some(mark) = parse(&self.body) {
            found(at, self.opening, mark);
        }
    }
}

fn parse(body: &[u8]) -> Option<Mark> {
    let body = std::str::from_utf8(body).ok()?;
    if let Some(rest) = body.strip_prefix("133;") {
        let mut fields = rest.split(';');
        return match fields.next()? {
            "A" => Some(Mark::PromptStart),
            "B" => Some(Mark::InputStart),
            "C" => {
                let cmdline = fields.find_map(|f| {
                    f.strip_prefix("cmdline_url=")
                        .and_then(percent_decode)
                        .or_else(|| f.strip_prefix("cmdline=").map(str::to_owned))
                });
                Some(Mark::Executed { cmdline })
            }
            "D" => Some(Mark::Finished {
                exit: fields.next().and_then(|c| c.parse().ok()),
            }),
            _ => None,
        };
    }
    let (scheme, after) = body.strip_prefix("7;")?.split_once("://")?;
    let path = &after[after.find('/')?..];
    let cwd = match scheme {
        "file" => percent_decode(path)?,
        // Kitty's shell integration sends the path literally.
        "kitty-shell-cwd" => path.to_owned(),
        _ => return None,
    };
    Some(Mark::Cwd(cwd))
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(chunks: &[&[u8]]) -> Vec<(usize, usize, Mark)> {
        let mut s = Scanner::default();
        let mut out = Vec::new();
        for (n, c) in chunks.iter().enumerate() {
            s.feed(c, |i, m| out.push((n, i, m)));
        }
        out
    }

    #[test]
    fn fish_markers_with_the_command_line() {
        let got = scan(&[
            b"\x1b]133;A;click_events=1\x07$ \x1b]133;B\x07echo hi\r\n",
            b"\x1b]133;C;cmdline_url=echo%20hi\x07hi\r\n\x1b]133;D;0\x1b\\",
        ]);
        let marks: Vec<&Mark> = got.iter().map(|(_, _, m)| m).collect();
        assert_eq!(
            marks,
            vec![
                &Mark::PromptStart,
                &Mark::InputStart,
                &Mark::Executed {
                    cmdline: Some("echo hi".into())
                },
                &Mark::Finished { exit: Some(0) },
            ]
        );
        // The C sequence ends with its BEL, byte 29 of the second chunk.
        assert_eq!((got[2].0, got[2].1), (1, 29));
    }

    #[test]
    fn a_marker_split_across_writes_is_seen_once() {
        let whole = b"x\x1b]133;D;130\x07y";
        for cut in 0..whole.len() {
            let got = scan(&[&whole[..cut], &whole[cut..]]);
            assert_eq!(got.len(), 1, "cut at {cut}");
            assert_eq!(got[0].2, Mark::Finished { exit: Some(130) });
        }
    }

    #[test]
    fn osc_7_gives_the_decoded_directory_and_others_are_ignored() {
        let got = scan(&[b"\x1b]7;file://host/home/me/my%20dir\x07\x1b]0;title\x07\x1b[31m"]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].2, Mark::Cwd("/home/me/my dir".into()));
    }

    #[test]
    fn kitty_osc_7_preserves_the_literal_directory() {
        let seq = "\x1b]7;kitty-shell-cwd://host/home/me/my dir/café%20\x1b\\";
        let got = scan(&[seq.as_bytes()]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].2, Mark::Cwd("/home/me/my dir/café%20".into()));
    }

    #[test]
    fn an_aborted_or_oversized_sequence_yields_nothing() {
        assert!(scan(&[b"\x1b]133;A\x18\x07"]).is_empty());
        let mut big = b"\x1b]133;C;cmdline=".to_vec();
        big.extend(std::iter::repeat_n(b'x', MAX_BODY));
        big.push(0x07);
        assert!(scan(&[&big]).is_empty());
    }

    #[test]
    fn markers_inside_passthrough_strings_are_skipped_and_stray_c0_ignored() {
        assert!(scan(&[b"\x1bPtmux;\x1b\x1b]133;A\x07\x1b\\"]).is_empty());
        let got = scan(&[b"\x1b]133;\rA\x07"]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].2, Mark::PromptStart);
    }
}
