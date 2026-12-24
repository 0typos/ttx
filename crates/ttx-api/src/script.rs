//! What is kept of a script file given to `ssh` on its standard input (POSITIONS P120).
//!
//! A script is longer than a command line and has lines, so its secrets are looked for by
//! line: [`arguments`](crate::arguments) hides one word, and a script says
//! `PASS="two words"`.

use crate::{hidden, random, secret_name, token};

/// What stands in for what is not kept.
const HIDDEN: &str = "(hidden)";

/// Words that say a secret is on the line before them (`echo … | chpasswd`) or after an option
/// that has no name (`sshpass -p …`): nothing of such a line is kept.
const WHOLE_LINE: [&str; 5] = ["chpasswd", "sshpass", "--stdin", "-stdin", "sudo -S"];

/// The script as it is kept, or `None` where it holds a private key.
///
/// - From the first `=` or `:` after a name that says secret, or from an option with such a
///   name, the rest of the line is `(hidden)`, and the lines its value goes on for.
/// - So is a whole line that hands a password to a program.
/// - Elsewhere, what stands before the `@` in a URL, a token by its issuer's prefix, and a long
///   random word.
///
/// Every line keeps its place. All of it is a guess: a secret under a plain name in plain words
/// is kept as written.
pub fn masked(text: &str) -> Option<String> {
    let key = ["PRIVATE KEY", "AGE-SECRET-KEY-", "PuTTY-User-Key-File"];
    if key.iter().any(|mark| text.contains(mark)) {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut open = Open::No;
    for line in text.split_inclusive('\n') {
        let end = if line.ends_with('\n') { "\n" } else { "" };
        let line = line.trim_end_matches(['\n', '\r']);
        let from = if open != Open::No || WHOLE_LINE.iter().any(|word| line.contains(word)) {
            Some(0)
        } else {
            secret_from(line)
        };
        let (shown, rest) = line.split_at(from.unwrap_or(line.len()));
        words(shown, &mut out);
        if from.is_some() {
            out.push_str(HIDDEN);
            open = open.after(rest);
        }
        out.push_str(end);
    }
    Some(out)
}

/// Whether a hidden value goes on past the end of its line.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Open {
    No,

    /// The line ended in a backslash.
    Continued,

    /// Within quotes of this kind.
    Quoted(char),
}

impl Open {
    /// What is open once `text`, all of it hidden, has been read.
    fn after(self, text: &str) -> Open {
        let mut quote = match self {
            Open::Quoted(quote) => Some(quote),
            Open::No | Open::Continued => None,
        };
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            match (c, quote) {
                ('\\', None | Some('"')) => {
                    if chars.next().is_none() && quote.is_none() {
                        return Open::Continued;
                    }
                }
                ('"' | '\'', None) => quote = Some(c),
                (c, Some(open)) if c == open => quote = None,
                _ => {}
            }
        }
        quote.map_or(Open::No, Open::Quoted)
    }
}

/// Whether `c` can be part of a variable's, an option's or a header's name.
fn in_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_-.".contains(c)
}

/// Where a line's first secret value starts, by the name before it.
fn secret_from(line: &str) -> Option<usize> {
    let mut start = None;
    for (at, c) in line.char_indices().chain([(line.len(), ' ')]) {
        if in_name(c) {
            start.get_or_insert(at);
            continue;
        }
        let Some(name) = start.take().map(|from| &line[from..at]) else {
            continue;
        };
        if !secret_name(name) {
            continue;
        }
        // `NAME=`, `NAME+=`, `NAME[0]=`, `"name": `, `'name' =>`.
        let rest = &line[at..];
        let sign = rest
            .find(|c: char| !"\\\"'+ []0123456789".contains(c))
            .filter(|&sign| rest[sign..].starts_with(['=', ':']));
        if let Some(sign) = sign {
            let value = at + sign + 1;
            if !line[value..].trim().is_empty() {
                return Some(value);
            }
        } else if name.starts_with('-') && !rest.trim().is_empty() {
            return Some(at + 1);
        }
    }
    None
}

/// Copy a line's words less the ones that read as a secret by themselves.
fn words(line: &str, out: &mut String) {
    let in_word = |c: char| in_name(c) || "+/=".contains(c);
    let mut rest = line;
    while let Some(first) = rest.chars().next() {
        if let Some(host) = rest.strip_prefix("://") {
            out.push_str("://");
            let end = host
                .find(|c: char| c == '/' || c.is_whitespace())
                .unwrap_or(host.len());
            rest = match host[..end].rfind('@') {
                Some(sign) => {
                    out.push_str(HIDDEN);
                    &host[sign..]
                }
                None => host,
            };
            continue;
        }
        if !in_word(first) {
            if first == '\t' || !hidden(first) {
                out.push(first);
            }
            rest = &rest[first.len_utf8()..];
            continue;
        }
        let end = rest.find(|c| !in_word(c)).unwrap_or(rest.len());
        let (word, after) = rest.split_at(end);
        let value = word.find('=').map_or(0, |sign| sign + 1);
        let (name, value) = word.split_at(value);
        let secret = token(value) || value.split(['/', '.']).any(random);
        out.push_str(name);
        out.push_str(if secret { HIDDEN } else { value });
        rest = after;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_hidden_to_the_end_of_its_value() {
        let cases = [
            ("PASS=\"two words\" ./run", "PASS=(hidden)"),
            ("export API_TOKEN=abc; date", "export API_TOKEN=(hidden)"),
            ("run --password 'two words' x", "run --password (hidden)"),
            ("run --password=x y", "run --password=(hidden)"),
            (
                "curl -H 'Authorization: Bearer x' u",
                "curl -H 'Authorization:(hidden)",
            ),
            ("{\"password\": \"a b\"}", "{\"password\":(hidden)"),
            ("PASSWORDS[0]=a", "PASSWORDS[0]=(hidden)"),
            ("SECRET+=a b", "SECRET+=(hidden)"),
            ("echo root:pw | chpasswd", "(hidden)"),
            ("echo pw | sudo -S id", "(hidden)"),
            (
                "git clone https://bob:pw@h/r",
                "git clone https://(hidden)@h/r",
            ),
            ("x=\"ghp_0123456789abcdef\" y", "x=\"(hidden)\" y"),
            (
                "aws Q7hd82KJdh3kq/Zk39dkQpLw81Hdk37Gha92kd s3",
                "aws (hidden) s3",
            ),
            // On past its line, in quotes or by a backslash, and no further.
            ("PASS='a\nb'\nls", "PASS=(hidden)\n(hidden)\nls"),
            ("PASS=a\\\nb\nls", "PASS=(hidden)\n(hidden)\nls"),
            ("PASS=\"a\\\"\nb\"\nls\n", "PASS=(hidden)\n(hidden)\nls\n"),
        ];
        for (script, kept) in cases {
            assert_eq!(masked(script).as_deref(), Some(kept), "{script:?}");
        }
    }

    #[test]
    fn an_ordinary_script_is_kept_as_written() {
        let script = "#!/bin/sh\nset -eu\n\n# pass the key on\nif [ -f /etc/authorized_keys ]; then\n\tcp a/b.tar.gz /srv/x86_64-unknown-linux-gnu/\nfi\nPASS=\nurl=https://example.org/a@b\necho \"ünï: $x\"";
        assert_eq!(masked(script).as_deref(), Some(script));
    }

    #[test]
    fn a_script_with_a_private_key_is_not_kept() {
        let script = "cat > k <<E\na PRIVATE KEY block\nabc\nE\n";
        assert_eq!(masked(script), None);
    }

    #[test]
    fn what_cannot_be_seen_is_dropped() {
        assert_eq!(
            masked("a\u{1b}[2J\u{202e}b\r\nc").as_deref(),
            Some("a[2Jb\nc")
        );
    }
}
