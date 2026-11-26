//! Capabilities (decisions 37 and 49): the words people read and type, and
//! the letters the wire and the stored grants and keys still carry. Both
//! sides convert here and nowhere else.

/// Each capability's letter and its word, in the order words are shown.
const CAPS: [(char, &str); 4] = [
    ('r', "read"),
    ('l', "read:live"),
    ('x', "run"),
    ('w', "input"),
];

/// What a token or key allows when it names nothing: history and run
/// (decision 49); live output and raw input are named deliberately.
pub const DEFAULT: &str = "rx";

/// The non-empty parts of [`DEFAULT`], widest first: what a narrowed token
/// that names nothing tries, since its client cannot read the parent's.
pub const DEFAULT_NARROWINGS: [&str; 3] = ["rx", "x", "r"];

/// What a key can give: history, live output and run, never input.
pub const KEY_ALLOWS: &str = "lrx";

/// What a key gives when it names nothing: history and run, as a token.
pub const KEY_DEFAULT: &str = "rx";

/// The start of the daemon's refusal of a narrowing beyond its parent, on
/// which a narrowing that names nothing tries the next part of the default.
pub const OUTSIDE_PARENT: &str = "only what the token allows";

/// The letters `--allow` (words, already parsed) or the legacy `--bits`
/// named, else `default`.
pub fn named(allow: Option<String>, bits: Option<String>, default: &str) -> String {
    allow.or(bits).unwrap_or_else(|| default.to_owned())
}

/// The word for a letter, if it is one.
pub fn word(letter: char) -> Option<&'static str> {
    CAPS.iter().find(|(l, _)| *l == letter).map(|(_, w)| *w)
}

/// Letters as words: `rx` is `read+run`; nothing is `none`, and a letter
/// that is not one is shown as itself.
pub fn words(bits: &str) -> String {
    if bits.is_empty() {
        return "none".into();
    }
    let known = CAPS
        .iter()
        .filter(|(l, _)| bits.contains(*l))
        .map(|(_, w)| *w);
    let other = bits
        .chars()
        .filter(|c| word(*c).is_none())
        .map(|c| c.to_string());
    known
        .map(str::to_owned)
        .chain(other)
        .collect::<Vec<_>>()
        .join("+")
}

/// Words separated by `sep` (`read,run` or `read+run`) as letters, each once.
pub fn parse(s: &str, sep: char) -> Result<String, String> {
    parse_in(s, sep, "rlxw", "")
}

/// [`parse`] for a key, which gives only [`KEY_ALLOWS`].
pub fn parse_key(s: &str, sep: char) -> Result<String, String> {
    parse_in(s, sep, KEY_ALLOWS, " a key gives")
}

/// Words separated by `sep` as letters, each once, refusing any word whose
/// letter is not in `allowed`; `here` names whose set that is in the error.
fn parse_in(s: &str, sep: char, allowed: &str, here: &str) -> Result<String, String> {
    let mut bits = String::new();
    for w in s.split(sep) {
        if w.starts_with("read:since") {
            return Err(format!(
                "{w}: reads from a time are not yet supported; `read` covers the whole history, \
                 `read:live` from now on"
            ));
        }
        let (letter, _) = CAPS
            .iter()
            .find(|(l, name)| *name == w && allowed.contains(*l))
            .ok_or_else(|| {
                let names = words(allowed).replace('+', ", ");
                format!("{w:?} is not a capability{here}: {names}, joined by {sep:?}")
            })?;
        if !bits.contains(*letter) {
            bits.push(*letter);
        }
    }
    Ok(bits)
}

/// A key's `--session S:CAPS` or `--group G:CAPS` suffix: words joined by
/// `+`, or the legacy letters (`rx`); empty is empty, the key's own.
pub fn parse_suffix(s: &str) -> Result<String, String> {
    if s.chars().all(|c| KEY_ALLOWS.contains(c)) {
        return Ok(s.to_owned());
    }
    parse_key(s, '+')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_read_as_words() {
        assert_eq!(words("rx"), "read+run");
        assert_eq!(words("xr"), "read+run");
        assert_eq!(words("lrwx"), "read+read:live+run+input");
        assert_eq!(words("l"), "read:live");
        assert_eq!(words("w"), "input");
        assert_eq!(words(""), "none");
        assert_eq!(words("xq"), "run+q");
    }

    #[test]
    fn words_parse_to_letters() {
        assert_eq!(parse("read,run", ','), Ok("rx".into()));
        assert_eq!(parse("run,read,run", ','), Ok("xr".into()));
        assert_eq!(parse("read:live", ','), Ok("l".into()));
        assert_eq!(parse("input+run", '+'), Ok("wx".into()));
        assert!(parse("", ',').is_err());
        assert!(parse("read,,run", ',').is_err());
        assert!(parse("x", ',').unwrap_err().contains("not a capability"));
        assert!(parse("read,write", ',').is_err());
        let since = parse("read:since=1h", ',').unwrap_err();
        assert!(since.contains("not yet supported"), "{since}");
    }

    #[test]
    fn nothing_named_is_the_default() {
        assert_eq!(named(None, None, DEFAULT), "rx");
        assert!(KEY_DEFAULT.chars().all(|c| KEY_ALLOWS.contains(c)));
        assert_eq!(named(Some("l".into()), None, DEFAULT), "l");
        assert_eq!(named(None, Some("w".into()), DEFAULT), "w");
    }

    #[test]
    fn a_suffix_takes_words_or_the_legacy_letters() {
        assert_eq!(parse_suffix(""), Ok(String::new()));
        assert_eq!(parse_suffix("rx"), Ok("rx".into()));
        assert_eq!(parse_suffix("lr"), Ok("lr".into()));
        assert_eq!(parse_suffix("read+run"), Ok("rx".into()));
        assert_eq!(parse_suffix("read"), Ok("r".into()));
        assert_eq!(parse_suffix("read:live"), Ok("l".into()));
        assert!(parse_suffix("read,run").is_err());
        assert!(parse_suffix("read:since-issue").is_err());
        let input = parse_suffix("input").unwrap_err();
        assert!(
            input.contains("a key gives: read, read:live, run"),
            "{input}"
        );
        assert!(parse_suffix("w").is_err());
    }

    #[test]
    fn a_key_gives_read_read_live_and_run_alone() {
        assert_eq!(parse_key("read,run", ','), Ok("rx".into()));
        assert_eq!(parse_key("read:live", ','), Ok("l".into()));
        assert!(parse_key("input", ',').unwrap_err().contains("a key gives"));
        assert!(parse("input", ',').is_ok());
    }

    #[test]
    fn the_narrowings_are_every_part_of_the_default_widest_first() {
        let parts = DEFAULT_NARROWINGS;
        assert_eq!(parts[0], DEFAULT);
        for (i, p) in parts.iter().enumerate() {
            assert!(!parts[..i].contains(p), "{p} is tried once");
        }
        assert!(parts.windows(2).all(|p| p[0].len() >= p[1].len()));
        let mut letters: Vec<char> = parts.iter().flat_map(|p| p.chars()).collect();
        letters.retain(|c| !DEFAULT.contains(*c));
        assert!(letters.is_empty(), "every part is within the default");
        // A set of n letters has 2^n - 1 non-empty parts.
        assert_eq!(parts.len(), (1 << DEFAULT.len()) - 1);
    }

    #[test]
    fn words_and_letters_round_trip() {
        for bits in ["r", "l", "x", "w", "rx", "rlxw"] {
            assert_eq!(parse(&words(bits), '+'), Ok(bits.into()));
        }
    }
}
