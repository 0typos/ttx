//! One command's input and output taken apart (P114): each input given to it while it ran,
//! where that input came from, and what was written from then until the next one. This is what
//! subdivides a relay (`ssh`, `kubectl exec`), whose far side is otherwise one stretch of
//! output, and any other program that reads its terminal.
//!
//! Read from the recording when asked for; nothing here is stored. Keyboard bytes are not in
//! a recording, so a typed line is the one the terminal showed. Sent bytes are, but the far
//! side may have asked for a password: they are given only where the terminal showed the same
//! text, and neither they nor their number otherwise. No I/O: frames in, a document out.

use std::collections::VecDeque;

use serde_json::{Value, json};
use ttx_frame::v1;
use ttx_render::{Ghostty, Render, Text};

/// The most inputs kept, the newest: a relay may be left open for weeks.
const KEPT: usize = 200;

/// The most of one input's output kept, its beginning.
const OUTPUT: usize = 16 << 10;

/// The most of one input's sent bytes, of its line and of its prompt kept.
const LINE: usize = 4 << 10;

/// The most scripts of one command given, the first: a loop can send one to each of many hosts.
const SCRIPTS: usize = 32;

/// Who gave an input: `keyboard`, `queue`, `api`, or `unknown` where the terminal was only
/// observed; and the sender's name.
#[derive(Clone, PartialEq, Eq)]
struct Writer {
    source: &'static str,
    principal: String,
}

/// Who gave an input, as the command it submits says it: `keyboard` where the terminal's own
/// proxy read it from one; the name of a sender; or `via` the program that wrote it to an
/// observed terminal (a terminal emulator, tmux, sshd), which cannot tell typed from sent.
/// None where the recording does not say. No sender's name begins like the other two: each
/// starts with a uid or `root pid`.
pub(crate) fn sent_by(input: &v1::Input) -> Option<String> {
    match v1::Source::try_from(input.source) {
        Ok(v1::Source::Keyboard) => Some("keyboard".into()),
        Ok(v1::Source::Queue | v1::Source::Api) => {
            (!input.principal.is_empty()).then(|| input.principal.clone())
        }
        _ => through(input).map(|program| format!("via {program}")),
    }
}

/// The program that wrote an input to an observed terminal.
fn through(input: &v1::Input) -> Option<&str> {
    let writer = input.writer.as_ref()?;
    (!writer.comm.is_empty()).then_some(&writer.comm)
}

/// Bytes given to the terminal, of which only sent ones are known.
#[derive(Default)]
struct Keys {
    len: u64,
    enters: u64,
    sent: Vec<u8>,
    writer: Option<Writer>,

    /// The program that wrote the last of them, where the terminal was only observed. No part
    /// of who the writer is: one program may write by threads of several names.
    through: Option<String>,

    /// More than one writer gave them.
    mixed: bool,
}

impl Keys {
    fn add(&mut self, writer: &Writer, input: &v1::Input) {
        self.len += u64::from(input.len);
        self.enters += u64::from(input.enters);
        let room = LINE - self.sent.len();
        let sent = &input.admitted[..input.admitted.len().min(room)];
        self.sent.extend_from_slice(sent);
        self.mixed |= self.writer.as_ref().is_some_and(|before| before != writer);
        self.writer = Some(writer.clone());
        self.through = through(input).map(str::to_owned);
    }

    /// The sent text, where every byte is known and of one line at most.
    fn text(&self) -> Option<&str> {
        let whole = !self.sent.is_empty() && self.sent.len() as u64 == self.len;
        std::str::from_utf8(&self.sent)
            .ok()
            .map(|text| text.trim_end_matches(['\r', '\n']))
            .filter(|text| whole && !text.contains(['\r', '\n']))
    }

    /// Whether `line`, what the terminal showed, is all there was to these keys.
    fn are(&self, line: &str) -> bool {
        if self.mixed {
            false
        } else if self.sent.is_empty() {
            self.enters == 1 && line.len() as u64 + 1 == self.len
        } else {
            self.text().is_some_and(|text| text.trim() == line)
        }
    }

    /// Whether `line` can be what the terminal made of these keys. Only the first line of a
    /// plain send is known beforehand: editing keys and completion change what is shown.
    fn may_be(&self, line: &str) -> bool {
        let sent = std::str::from_utf8(&self.sent).unwrap_or_default();
        let first = sent.split(['\r', '\n']).next().unwrap_or_default();
        let plain = !first.is_empty() && !first.contains(char::is_control);
        self.mixed || !plain || first.trim() == line
    }
}

/// One input and what followed it.
#[derive(Default)]
struct Exchange {
    /// When it was submitted, or for bytes without a return, sent. Zero for what the program
    /// wrote before any input.
    at: u64,

    /// Without a writer for what was written before any input.
    keys: Keys,

    /// A password was being read: neither the bytes nor their number were recorded.
    withheld: bool,

    /// The bytes are a key and not text (`^C`), or what the terminal showed: they are no
    /// secret.
    told: bool,

    /// It came before the terminal had answered the one before it, or the next came before it
    /// was answered itself, or none since then has been matched to its own line: whose line
    /// and output is whose cannot be told.
    overlap: bool,

    /// What stood on the line before the input, and the input as the terminal showed it.
    prompt: Option<String>,
    line: Option<String>,

    /// The cursor's line as it was submitted.
    before: Option<String>,

    output: Vec<u8>,
    output_len: u64,

    /// `output` and `output_len` as they were after the last line feed.
    whole: (usize, u64),

    /// Evidence was lost while this was the latest input.
    gap: bool,
}

impl Exchange {
    fn write(&mut self, data: &[u8]) {
        let room = OUTPUT - self.output.len();
        let lines = data.iter().rposition(|&b| b == b'\n').map(|i| i + 1);
        if let Some(end) = lines {
            self.whole = (
                self.output.len() + end.min(room),
                self.output_len + end as u64,
            );
        }
        self.output.extend_from_slice(&data[..data.len().min(room)]);
        self.output_len += data.len() as u64;
    }

    /// A line was given after this: the unfinished line at the end is that line's prompt
    /// and echo, not this one's output.
    fn before_line(&mut self) {
        self.output.truncate(self.whole.0);
        self.output_len = self.whole.1;
    }

    /// Reads the terminal's line as it is left. True if it was the input's, and so not output.
    fn echoed(&mut self, line: &str) -> bool {
        let line = line.trim_end();
        let prompt = self.prompt.as_deref().unwrap_or_default().trim_end();
        let typed = line.strip_prefix(prompt).map(str::trim_start);
        let before = self.before.as_deref().unwrap_or_default().trim_end();
        let own = typed.is_some_and(|typed| self.keys.are(typed));
        match typed {
            // Behind on its answers, the terminal may be showing another's line. A sent text
            // is its own proof; typed keys were at least on the line before their return.
            _ if self.overlap && !(own && (!self.keys.sent.is_empty() || line == before)) => false,
            // Other output can end its line first. Only a prompt before it, or the very text,
            // says that this line is the input's.
            Some(typed)
                if !typed.is_empty()
                    && (own || (!prompt.is_empty() && self.keys.may_be(typed))) =>
            {
                self.overlap = false;
                self.told = own;
                self.line = Some(short(typed));
                true
            }
            // Nothing was shown of it.
            _ if line == before => {
                self.prompt = self.before.take();
                true
            }
            _ => false,
        }
    }

    fn json(&self) -> Value {
        let keys = &self.keys;
        let writer = keys.writer.as_ref();
        let told = !self.withheld && (self.told || keys.len == keys.enters);
        let sent = String::from_utf8_lossy(&keys.sent);
        let some =
            |text: &Option<String>| text.as_deref().filter(|t| !t.trim().is_empty()).map(short);
        json!({
            "at_ms": (self.at != 0).then_some(self.at / 1_000_000),
            "source": writer.map(|w| w.source),
            "principal": writer.map(|w| &w.principal).filter(|p| !p.is_empty()),
            "through": writer.filter(|w| w.source == "unknown").and(keys.through.as_deref()),
            "mixed": keys.mixed, "withheld": self.withheld, "overlap": self.overlap,
            "bytes": told.then_some(keys.len), "returns": keys.enters,
            "sent": (told && !keys.sent.is_empty()).then_some(sent),
            "sent_shown": (!keys.sent.is_empty()).then_some(told),
            "prompt": some(&self.prompt).filter(|_| !self.overlap), "line": self.line,
            "output": String::from_utf8_lossy(&self.output),
            "output_bytes": self.output_len,
            "output_cut": self.output_len > self.output.len() as u64,
            "gap": self.gap,
        })
    }
}

/// The script files a command gave to `ssh` on standard input (P120), which no terminal carried:
/// what they brought is the command's output, and cannot be divided by their lines.
#[derive(Default)]
pub(crate) struct Scripts {
    kept: Vec<Value>,

    /// How many there were, those not given too.
    total: u64,
}

impl Scripts {
    pub(crate) fn add(&mut self, at: u64, script: v1::Script) {
        self.total += 1;
        if self.kept.len() < SCRIPTS {
            self.kept.push(json!({
                "at_ms": at / 1_000_000, "pid": script.pid, "name": script.name,
                "size": script.size, "offset": script.offset, "cut": script.cut,
                "text": script.text,
            }));
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// The document of a run's command, which had no terminal to be given other input at.
    pub(crate) fn alone(self, open: bool) -> Value {
        document(Vec::new(), (0, 0), false, false, open, self)
    }
}

/// The document of a command's inputs. `total` and `earlier` count them.
fn document(
    inputs: Vec<Value>,
    (total, earlier): (u64, u64),
    late: bool,
    unsubmitted: bool,
    open: bool,
    scripts: Scripts,
) -> Value {
    json!({
        "schema": "ttx.inputs/1", "inputs": inputs, "total": total, "earlier": earlier,
        "late": late, "unsubmitted": unsubmitted, "open": open,
        "scripts": scripts.kept, "scripts_total": scripts.total,
    })
}

/// The beginning of a line, which on a wide terminal can be as long as its whole screen.
fn short(text: &str) -> String {
    let mut end = text.len().min(LINE);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let cut = if end < text.len() { "…" } else { "" };
    format!("{}{cut}", &text[..end])
}

/// Takes a command's frames in order and gives its inputs with their outputs.
pub(crate) struct Inputs {
    screen: Ghostty,
    texts: Vec<Text>,
    kept: VecDeque<Exchange>,

    /// How many inputs there were, those let go of too.
    total: u64,

    /// Given since the last input, not yet submitted.
    keys: Keys,

    /// The cursor's line as it stood at the first key given on it.
    prompt: Option<String>,

    /// The next line feed ends the line of the latest input, or if that overlaps, perhaps
    /// another's.
    unanswered: bool,

    /// An input came before the last was answered, and none since has been matched to its line.
    behind: bool,

    /// The command's beginning was not among the frames.
    late: bool,
}

impl Inputs {
    pub(crate) fn new((cols, rows): (u16, u16), late: bool) -> anyhow::Result<Inputs> {
        let screen = match Ghostty::new(cols, rows) {
            Err(ttx_render::Error::GridLimit { .. }) => Ghostty::new(80, 24),
            made => made,
        };
        Ok(Inputs {
            screen: screen?,
            texts: Vec::new(),
            kept: VecDeque::from([Exchange::default()]),
            total: 0,
            keys: Keys::default(),
            prompt: None,
            unanswered: false,
            behind: false,
            late,
        })
    }

    pub(crate) fn resize(&mut self, cols: u16, rows: u16) -> anyhow::Result<()> {
        match self.screen.resize(cols, rows) {
            // The last workable grid still reads lines.
            Ok(()) | Err(ttx_render::Error::GridLimit { .. }) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Brings the screen to where the frames begin, such as onto the alternate one.
    pub(crate) fn restore(&mut self, modes: &[u8]) -> anyhow::Result<()> {
        self.feed(modes)
    }

    /// Evidence was lost here: no line is read across it.
    pub(crate) fn gap(&mut self) {
        self.latest().gap = true;
        self.unanswered = false;
        self.prompt = None;
        self.keys = Keys::default();
    }

    pub(crate) fn output(&mut self, data: &[u8]) -> anyhow::Result<()> {
        let feed = data.iter().position(|&b| b == b'\n');
        let mut rest = data;
        if self.unanswered
            && let Some(feed) = feed
        {
            let (first, after) = data.split_at(feed);
            self.feed(first)?;
            // The alternate screen has no line that was given.
            let line = self.screen.cursor_line()?;
            self.feed(&after[..1])?;
            let latest = self.latest();
            let echoed = line.is_some_and(|line| latest.echoed(&line));
            let settled = echoed && !latest.overlap;
            if echoed {
                // Echo that came in pieces was taken for output until the line ended.
                latest.output.clear();
                latest.output_len = 0;
            } else {
                latest.write(&data[..=feed]);
            }
            self.behind &= !settled;
            rest = &after[1..];
        }
        if feed.is_some() {
            self.unanswered = false;
            self.prompt = None;
        }
        self.feed(rest)?;
        self.latest().write(rest);
        Ok(())
    }

    pub(crate) fn input(&mut self, at: u64, input: v1::Input) -> anyhow::Result<()> {
        let source = match v1::Source::try_from(input.source) {
            Ok(v1::Source::Keyboard) => "keyboard",
            Ok(v1::Source::Queue) => "queue",
            Ok(v1::Source::Api) => "api",
            _ => "unknown",
        };
        let full_screen = self.screen.on_alternate()?;
        let submits = input.enters > 0 && !full_screen;
        // A key that acts by itself, where the bytes are known.
        let control = matches!(input.admitted[..], [3 | 4 | 26 | 28]);
        // Keys count towards the line they end up in. One alone starts nothing: terminals also
        // answer programs this way. A send is whole as it is.
        let key = !(submits || input.withheld || control || source == "queue");
        if full_screen {
            // Its keys are no part of a line given later.
            (self.keys, self.prompt) = (Keys::default(), None);
            if key {
                return Ok(());
            }
        }
        let before = if full_screen || (key && self.prompt.is_some()) {
            None
        } else {
            self.screen.line_before_cursor()?
        };
        let writer = Writer {
            source,
            principal: input.principal.clone(),
        };
        let latest = self.latest();
        let same = latest.keys.writer.as_ref() == Some(&writer);
        // A hidden password is recorded a read at a time: how many there were is not told.
        if input.withheld && latest.withheld && same && latest.whole.1 == 0 {
            return Ok(());
        }
        // A long send comes in several frames.
        let goes_on = source == "queue"
            && same
            && latest.keys.enters == 0
            && latest.output_len == 0
            && !(input.withheld || latest.withheld || latest.told || control);
        if goes_on {
            latest.keys.add(&writer, &input);
            if submits {
                latest.before = before;
                self.unanswered = true;
            }
            return Ok(());
        }
        if key {
            if self.prompt.is_none() {
                self.prompt = before;
            }
            self.keys.add(&writer, &input);
            return Ok(());
        }
        self.behind |= self.unanswered;
        let overlap = self.behind;
        let unanswered = self.unanswered;
        let latest = self.latest();
        latest.overlap |= unanswered;
        if !(full_screen || control || overlap) {
            latest.before_line();
        }
        // An interrupt gives up the line that it comes on, and a submission is typed on a clear
        // one: what came before it was the terminal answering a program.
        let mut keys = std::mem::take(&mut self.keys);
        if control || (source == "queue" && !input.raw) {
            keys = Keys::default();
        }
        // The line began at its first key, not where the last one left it.
        let began = self.prompt.take().filter(|_| keys.len > 0);
        keys.add(&writer, &input);
        let next = Exchange {
            at,
            keys,
            withheld: input.withheld,
            told: control,
            overlap,
            prompt: began.or_else(|| before.clone()),
            before,
            ..Exchange::default()
        };
        if self.kept.len() == KEPT {
            self.kept.pop_front();
        }
        self.kept.push_back(next);
        self.total += 1;
        self.unanswered |= submits;
        Ok(())
    }

    /// The document: what was written before any input first, if anything was, then the
    /// inputs, oldest first.
    pub(crate) fn finish(self, open: bool, scripts: Scripts) -> Value {
        let nothing = |e: &Exchange| e.keys.writer.is_none() && e.output.is_empty() && !e.gap;
        let inputs: Vec<Value> = self
            .kept
            .iter()
            .filter(|e| !nothing(e))
            .map(Exchange::json)
            .collect();
        let shown = self.kept.iter().filter(|e| e.keys.writer.is_some());
        let earlier = self.total - shown.count() as u64;
        let unsubmitted = open && self.keys.len > 0;
        document(
            inputs,
            (self.total, earlier),
            self.late,
            unsubmitted,
            open,
            scripts,
        )
    }

    fn latest(&mut self) -> &mut Exchange {
        self.kept
            .back_mut()
            .expect("invariant: starts with one, and one is added before one goes")
    }

    fn feed(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        self.screen.feed(bytes, &mut self.texts)?;
        self.texts.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(len: u32, enters: u32) -> v1::Input {
        v1::Input {
            len,
            enters,
            source: v1::Source::Keyboard.into(),
            ..v1::Input::default()
        }
    }

    fn sent(bytes: &[u8]) -> v1::Input {
        v1::Input {
            len: bytes.len() as u32,
            enters: bytes.iter().filter(|&&b| b == b'\r').count() as u32,
            source: v1::Source::Queue.into(),
            principal: "uid1000/bot".into(),
            admitted: bytes.to_vec(),
            raw: true,
            ..v1::Input::default()
        }
    }

    enum Step {
        In(v1::Input),
        Out(&'static str),
        Gap,
    }
    use Step::{Gap, In, Out};

    /// The steps a millisecond apart, the first at 1 ms.
    fn read(steps: Vec<Step>) -> Value {
        let mut inputs = Inputs::new((80, 24), false).unwrap();
        for (i, step) in steps.into_iter().enumerate() {
            match step {
                In(input) => inputs.input((i as u64 + 1) * 1_000_000, input).unwrap(),
                Out(text) => inputs.output(text.as_bytes()).unwrap(),
                Gap => inputs.gap(),
            }
        }
        inputs.finish(true, Scripts::default())
    }

    /// (source, line, output) of each.
    fn seen(document: &Value) -> Vec<(String, String, String)> {
        let text = |v: &Value| v.as_str().unwrap_or("-").to_owned();
        document["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (text(&e["source"]), text(&e["line"]), text(&e["output"])))
            .collect()
    }

    fn row(source: &str, line: &str, output: &str) -> (String, String, String) {
        (source.into(), line.into(), output.into())
    }

    #[test]
    fn a_relay_is_its_inputs_each_with_what_it_brought() {
        let document = read(vec![
            Out("Welcome\r\nfar$ "),
            In(keys(1, 0)),
            Out("l"),
            In(keys(1, 0)),
            Out("s"),
            In(keys(1, 1)),
            Out("\r\na  b\r\nfar$ "),
            In(sent(b"uptime\r")),
            Out("uptime\r\n up 3 days\r\nfar$ "),
        ]);
        assert_eq!(
            seen(&document),
            [
                row("-", "-", "Welcome\r\n"),
                row("keyboard", "ls", "a  b\r\n"),
                row("queue", "uptime", " up 3 days\r\nfar$ "),
            ]
        );
        let (typed, queued) = (&document["inputs"][1], &document["inputs"][2]);
        assert_eq!(typed["bytes"], 3, "the return and the keys before it");
        assert_eq!(
            typed["sent"],
            Value::Null,
            "keyboard bytes are not recorded"
        );
        assert_eq!(typed["output_bytes"], 6);
        assert_eq!(typed["at_ms"], 6, "dated by its return");
        assert_eq!(queued["principal"], "uid1000/bot");
        assert_eq!(queued["sent"], "uptime\r");
        assert_eq!(queued["sent_shown"], true);
        assert_eq!(document["total"], 2);
    }

    /// An emulator that writes by two threads is still one writer.
    #[test]
    fn an_observed_input_names_the_program_it_came_through() {
        let by = |program: &str, enters| v1::Input {
            source: v1::Source::Unknown.into(),
            writer: Some(v1::Writer {
                comm: program.into(),
                ..v1::Writer::default()
            }),
            ..keys(1, enters)
        };
        let document = read(vec![
            Out("far$ "),
            In(by("kitty", 0)),
            Out("w"),
            In(by("kitty:io", 1)),
            Out("\r\n1 user\r\nfar$ "),
        ]);
        let input = document["inputs"].as_array().unwrap().last().unwrap();
        assert_eq!(input["line"], "w");
        assert_eq!(input["source"], "unknown");
        assert_eq!(input["through"], "kitty:io");
        assert_eq!(input["mixed"], false);
    }

    /// Keys and their return can come before any echo, across a network most of all.
    #[test]
    fn a_line_is_read_where_the_terminal_leaves_it() {
        let document = read(vec![
            Out("far$ "),
            In(keys(3, 1)),
            Out("l"),
            Out("s\r"),
            Out("\nout\r\nfar$ "),
        ]);
        assert_eq!(seen(&document), [row("keyboard", "ls", "out\r\nfar$ ")]);
    }

    /// What a program writes while the next line is being typed is still the last one's.
    #[test]
    fn output_during_typing_is_not_lost() {
        let document = read(vec![
            Out("$ "),
            In(keys(5, 1)),
            Out("job &\r\n$ "),
            In(keys(1, 0)),
            Out("done\r\n$ "),
            In(keys(2, 1)),
            Out("ls\r\nx\r\n"),
        ]);
        assert_eq!(
            seen(&document),
            [
                row("keyboard", "job &", "$ done\r\n"),
                row("keyboard", "ls", "x\r\n"),
            ]
        );
    }

    /// A password asked for by the far side is not echoed, and the near line discipline does
    /// not know: what was sent is not given out.
    #[test]
    fn what_was_not_shown_back_is_not_given_out() {
        let document = read(vec![
            Out("Password: "),
            In(sent(b"hunter2\r")),
            Out("\r\nok\r\n"),
        ]);
        let input = &document["inputs"][0];
        assert_eq!(input["line"], Value::Null);
        assert_eq!(input["prompt"], "Password:");
        assert_eq!(input["sent_shown"], false);
        assert_eq!(input["sent"], Value::Null);
        assert_eq!(input["bytes"], Value::Null, "its length is not told either");
        assert_eq!(input["output"], "ok\r\n");

        let withheld = v1::Input {
            withheld: true,
            source: v1::Source::Keyboard.into(),
            ..v1::Input::default()
        };
        let document = read(vec![Out("Password: "), In(withheld), Out("\r\nok\r\n")]);
        let inputs = document["inputs"].as_array().unwrap();
        assert_eq!(inputs.last().unwrap()["withheld"], true);
    }

    #[test]
    fn a_long_send_is_one_input_and_a_key_sent_alone_is_another() {
        let document = read(vec![
            In(sent(b"echo a")),
            In(sent(b"b\r")),
            Out("echo ab\r\nab\r\n"),
            In(sent(b"\x03")),
            Out("^C\r\n"),
        ]);
        assert_eq!(document["total"], 2);
        assert_eq!(document["inputs"][0]["sent"], "echo ab\r");
        assert_eq!(document["inputs"][0]["output"], "ab\r\n");
        assert_eq!(document["inputs"][1]["sent"], "\u{3}");
        assert_eq!(document["inputs"][1]["output"], "^C\r\n");
    }

    /// Which line of a longer send was echoed and which was printed cannot be told, so only
    /// the first is read, as the terminal showed it.
    #[test]
    fn several_lines_sent_at_once_give_the_first_and_no_text() {
        let document = read(vec![
            Out("$ "),
            In(sent(b"su -c whoami\rroot\r")),
            Out("su -c whoami\r\nPassword: \r\nroot\r\n"),
        ]);
        let input = &document["inputs"][0];
        assert_eq!(input["line"], "su -c whoami");
        assert_eq!(input["returns"], 2);
        assert_eq!(
            (&input["sent"], &input["bytes"]),
            (&Value::Null, &Value::Null)
        );
        assert_eq!(input["sent_shown"], false);
        assert_eq!(input["output"], "Password: \r\nroot\r\n");
    }

    /// A key before the prompt came must not make the prompt part of what was given: this
    /// one has the password in it.
    #[test]
    fn a_prompt_that_came_after_a_key_is_not_the_line() {
        let document = read(vec![
            Out("connecting\r\n"),
            In(keys(3, 0)),
            Out("pi@raspberrypi's password: "),
            In(sent(b"raspberry\r")),
            Out("\r\nLinux pi\r\n"),
        ]);
        let input = &document["inputs"][1];
        assert_eq!(input["prompt"], "pi@raspberrypi's password:");
        assert_eq!(
            (&input["line"], &input["sent"]),
            (&Value::Null, &Value::Null)
        );
        assert_eq!(input["output"], "Linux pi\r\n");
        assert!(!document.to_string().contains("raspberry\\r"));
    }

    /// Two inputs before an answer: neither is given the other's line.
    #[test]
    fn an_input_ahead_of_the_answer_is_not_given_anothers_line() {
        let document = read(vec![
            Out("far$ "),
            In(keys(9, 1)),
            In(sent(b"uptime\r")),
            Out("rm -rf x\r\nfar$ uptime\r\n up 3 days\r\nfar$ "),
            In(keys(2, 0)),
            Out("ls"),
            In(keys(1, 1)),
            Out("\r\na\r\n"),
        ]);
        let inputs = document["inputs"].as_array().unwrap();
        for input in &inputs[..2] {
            assert_eq!(
                (&input["overlap"], &input["line"]),
                (&json!(true), &Value::Null)
            );
        }
        assert_eq!(
            inputs[1]["output"],
            "rm -rf x\r\nfar$ uptime\r\n up 3 days\r\nfar$ ls"
        );
        assert_eq!(
            (&inputs[2]["line"], &inputs[2]["overlap"]),
            (&json!("ls"), &json!(false))
        );
    }

    /// Still behind after the first answer, a third is not given the second's line either.
    #[test]
    fn an_input_is_not_given_anothers_line_until_one_is_matched() {
        let other = |bytes: &[u8]| {
            In(v1::Input {
                principal: "uid7/other".into(),
                ..sent(bytes)
            })
        };
        for third in [other(b"id\r"), In(keys(3, 1))] {
            let document = read(vec![
                Out("far$ "),
                In(keys(9, 1)),
                In(sent(b"uptime\r")),
                Out("rm -rf x\r\nfar$ "),
                third,
                Out("uptime\r\n up 3 days\r\nfar$ id\r\nuid=0\r\nfar$ "),
                other(b"pwd\r"),
                Out("pwd\r\n/\r\nfar$ "),
            ]);
            let inputs = document["inputs"].as_array().unwrap();
            for input in &inputs[..3] {
                assert_eq!(
                    (&input["overlap"], &input["line"], &input["bytes"]),
                    (&json!(true), &Value::Null, &Value::Null)
                );
            }
            assert_eq!(
                (&inputs[3]["overlap"], &inputs[3]["line"]),
                (&json!(false), &json!("pwd"))
            );
        }
    }

    /// The far side can answer on the line of its password prompt. What it says there is not
    /// the input, and how much was typed is not told.
    #[test]
    fn an_answer_on_the_prompts_line_tells_nothing_of_a_password() {
        let hidden = || vec![Out("Password: "), In(keys(7, 0)), In(keys(1, 1))];
        let answer = "checking...\r\nok\r\n";
        let mut steps = hidden();
        steps.push(Out(answer));
        let typed = &read(steps)["inputs"][0];
        assert_eq!(typed["bytes"], Value::Null);
        let document = read(vec![Out("Password: "), In(sent(b"hunter2\r")), Out(answer)]);
        let input = &document["inputs"][0];
        assert_eq!(
            (&input["line"], &input["bytes"], &input["sent"]),
            (&Value::Null, &Value::Null, &Value::Null)
        );
        assert!(input["output"].as_str().unwrap().contains("checking..."));
    }

    /// A line that running output ends is not what was typed meanwhile, and is not lost.
    #[test]
    fn running_output_is_not_taken_for_the_line() {
        let document = read(vec![
            Out("$ "),
            In(keys(5, 1)),
            Out("make\r\ncc a.c\r\n"),
            In(keys(3, 1)),
            Out("cc b.c\r\nls\r\n"),
        ]);
        assert_eq!(
            seen(&document),
            [
                row("keyboard", "make", "cc a.c\r\n"),
                row("keyboard", "-", "cc b.c\r\nls\r\n"),
            ]
        );
    }

    /// `ttx attach` records each key by itself.
    #[test]
    fn keys_from_a_client_end_up_in_their_line() {
        let key = |bytes: &[u8]| {
            In(v1::Input {
                source: v1::Source::Api.into(),
                principal: "uid0 by ttx attach".into(),
                ..sent(bytes)
            })
        };
        let document = read(vec![
            Out("far$ "),
            key(b"l"),
            Out("l"),
            key(b"s"),
            Out("s"),
            key(b"\r"),
            Out("\r\na\r\nfar$ "),
            key(b"r"),
            key(b"m"),
            key(b"\x03"),
            Out("rm^C\r\nfar$ "),
        ]);
        assert_eq!(document["total"], 2);
        let (line, interrupt) = (&document["inputs"][0], &document["inputs"][1]);
        assert_eq!(
            (&line["line"], &line["sent"]),
            (&json!("ls"), &json!("ls\r"))
        );
        assert_eq!(line["principal"], "uid0 by ttx attach");
        assert_eq!(
            (&interrupt["sent"], &interrupt["bytes"]),
            (&json!("\u{3}"), &json!(1))
        );
        assert_eq!(document["unsubmitted"], false);

        // A line two gave says so, and shows no bytes.
        let document = read(vec![
            Out("far$ "),
            In(keys(1, 0)),
            Out("l"),
            key(b"s"),
            Out("s"),
            key(b"\r"),
            Out("\r\n"),
        ]);
        let input = &document["inputs"][0];
        assert_eq!(
            (&input["mixed"], &input["line"]),
            (&json!(true), &json!("ls"))
        );
        assert_eq!(input["sent"], Value::Null);
    }

    /// One frame a key would tell how long a hidden password is.
    #[test]
    fn a_hidden_password_is_one_input() {
        let hidden = || {
            In(v1::Input {
                withheld: true,
                source: v1::Source::Api.into(),
                ..v1::Input::default()
            })
        };
        let document = read(vec![
            Out("Password: "),
            hidden(),
            hidden(),
            hidden(),
            Out("\r\nok\r\n"),
        ]);
        assert_eq!(document["total"], 1);
        assert_eq!(document["inputs"][0]["bytes"], Value::Null);
    }

    #[test]
    fn a_line_as_long_as_a_wide_screen_is_cut() {
        let long = "x".repeat(LINE + 10);
        let mut inputs = Inputs::new((200, 50), false).unwrap();
        inputs
            .input(1, sent(format!("{long}\r").as_bytes()))
            .unwrap();
        inputs.output(format!("{long}\r\n").as_bytes()).unwrap();
        let document = inputs.finish(false, Scripts::default());
        let input = &document["inputs"][0];
        assert!(
            input["line"]
                .as_str()
                .is_none_or(|line| line.len() < LINE + 4)
        );
        assert_eq!(input["sent"], Value::Null, "cut, so it cannot be compared");
    }

    /// Inside a full-screen program a return is a key.
    #[test]
    fn a_full_screen_program_is_one_output() {
        let document = read(vec![
            Out("$ "),
            In(keys(4, 1)),
            Out("vim\r\n\x1b[?1049h~\r\n"),
            In(keys(1, 1)),
            In(keys(1, 1)),
            Out("\x1b[?1049l$ "),
            In(keys(3, 0)),
        ]);
        assert_eq!(document["total"], 1);
        assert_eq!(document["unsubmitted"], true);
    }

    /// Nor are its keys, or a terminal's answers, part of the line given after them.
    #[test]
    fn keys_that_are_no_line_are_not_added_to_the_next() {
        let vim = || {
            vec![
                Out("$ "),
                In(keys(4, 1)),
                Out("vim\r\n\x1b[?1049h~"),
                In(keys(3, 0)),
                In(keys(4, 1)),
                Out("\x1b[?1049l\r\n$ "),
            ]
        };
        let mut steps = vim();
        steps.extend([In(keys(3, 1)), Out("ls\r\n")]);
        let input = &read(steps)["inputs"][1];
        assert_eq!(
            (&input["line"], &input["returns"], &input["bytes"]),
            (&json!("ls"), &json!(1), &json!(3))
        );
        let mut steps = vim();
        let submission = v1::Input {
            raw: false,
            ..sent(b"uptime\r")
        };
        steps.extend([In(keys(7, 0)), In(submission), Out("uptime\r\n")]);
        let input = &read(steps)["inputs"][1];
        assert_eq!(
            (&input["sent"], &input["mixed"]),
            (&json!("uptime\r"), &json!(false))
        );
    }

    #[test]
    fn a_gap_is_told_and_no_line_is_read_across_it() {
        let document = read(vec![Out("$ "), In(keys(3, 1)), Gap, Out("x\r\ny\r\n")]);
        let input = &document["inputs"][0];
        assert_eq!(
            (&input["gap"], &input["line"]),
            (&json!(true), &Value::Null)
        );
        assert_eq!(input["output"], "x\r\ny\r\n");
    }

    #[test]
    fn what_is_kept_is_bounded_and_the_rest_counted() {
        let mut inputs = Inputs::new((80, 24), false).unwrap();
        for _ in 0..KEPT + 5 {
            inputs.input(1_000_000, sent(b"x\r")).unwrap();
            inputs
                .output(&[b"x\r\n", vec![b'y'; OUTPUT].as_slice(), b"\r\n"].concat())
                .unwrap();
        }
        let document = inputs.finish(true, Scripts::default());
        assert_eq!(document["inputs"].as_array().unwrap().len(), KEPT);
        assert_eq!(document["earlier"], 5);
        let first = &document["inputs"][0];
        assert_eq!(first["output"].as_str().unwrap().len(), OUTPUT);
        assert_eq!(first["output_bytes"], OUTPUT as u64 + 2);
        assert_eq!(first["output_cut"], true);
    }
}
