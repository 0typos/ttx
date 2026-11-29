//! Capabilities (decisions 37 and 49): the letters `lrwx` people type and
//! read, as the wire and the stored grants and keys carry them. The words
//! `read`, `read:live`, `run` and `input` still parse, as a hidden alias.
//! Both sides convert here and nowhere else.

/// Each letter in canonical order, what it means, and its word alias.
const CAPS: [(char, &str, &str); 4] = [
    ('l', "live observation", "read:live"),
    ('r', "read history", "read"),
    ('w', "write raw keystrokes", "input"),
    ('x', "execute mediated lines", "run"),
];

/// Every letter, in canonical order.
pub const ALL: &str = "lrwx";

/// What a token or key allows when it names nothing: history and execute
/// (decision 49); live output and raw keystrokes are named deliberately.
pub const DEFAULT: &str = "rx";

/// The non-empty parts of [`DEFAULT`], widest first: what a narrowed token
/// that names nothing tries, since its client cannot read the parent's.
pub const DEFAULT_NARROWINGS: [&str; 3] = ["rx", "x", "r"];

/// What a key can give: live output, history and execute, never `w`.
pub const KEY_ALLOWS: &str = "lrx";

/// What a key gives when it names nothing: history and execute, as a token.
pub const KEY_DEFAULT: &str = "rx";

/// The start of the daemon's refusal of a narrowing beyond its parent, on
/// which a narrowing that names nothing tries the next part of the default.
pub const OUTSIDE_PARENT: &str = "only bits the token holds";

/// The same refusal as a daemon built between the two spellings words it.
pub const OUTSIDE_PARENT_WORDS: &str = "only what the token allows";

/// The letters `--bits` (or its hidden alias `--allow`, already parsed)
/// named, else `default`.
pub fn named(bits: Option<String>, allow: Option<String>, default: &str) -> String {
    bits.or(allow).unwrap_or_else(|| default.to_owned())
}

/// Letters in canonical order (`xr` is `rx`); nothing is `none`, and a
/// letter that is not one is shown after them as itself.
pub fn show(bits: &str) -> String {
    if bits.is_empty() {
        return "none".into();
    }
    canonical(bits)
        .chars()
        .chain(bits.chars().filter(|c| !ALL.contains(*c)))
        .collect()
}

/// The known letters of `bits`, once each, in `lrwx` order.
fn canonical(bits: &str) -> String {
    CAPS.iter()
        .map(|c| c.0)
        .filter(|l| bits.contains(*l))
        .collect()
}

/// Each letter with its meaning, once: `l (live observation)`, for refusals.
pub fn explain(bits: &str) -> String {
    let known = CAPS.iter().filter(|c| bits.contains(c.0));
    known
        .map(|(l, meaning, _)| format!("{l} ({meaning})"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A `--bits` value: letters (`rx`), or the hidden word alias joined by `,`
/// or `+` (`read,run`); in canonical order, each once.
pub fn parse(s: &str) -> Result<String, String> {
    parse_in(s, ALL, "")
}

/// [`parse`] for a key, which gives only [`KEY_ALLOWS`].
pub fn parse_key(s: &str) -> Result<String, String> {
    parse_in(s, KEY_ALLOWS, " an issuer gives")
}

/// A key's `--session S:BITS` or `--group G:BITS` suffix: [`parse_key`],
/// where empty is empty, the key's own.
pub fn parse_suffix(s: &str) -> Result<String, String> {
    if s.is_empty() {
        return Ok(String::new());
    }
    parse_key(s)
}

/// Letters or words as letters, refusing any outside `allowed`; `here`
/// names whose set that is in the error.
fn parse_in(s: &str, allowed: &str, here: &str) -> Result<String, String> {
    let refuse = || {
        format!(
            "{s:?}: bits{here} are some of {allowed}: {}",
            explain(allowed)
        )
    };
    let word = |w: &str| {
        if w.starts_with("read:since") {
            return Err(format!(
                "{w}: reads from a time are not yet supported; r covers the whole history, \
                 l from now on"
            ));
        }
        CAPS.iter()
            .find(|c| c.2 == w)
            .map(|c| c.0)
            .ok_or_else(refuse)
    };
    let bits = if !s.is_empty() && s.chars().all(|c| ALL.contains(c)) {
        s.to_owned()
    } else {
        s.split([',', '+'])
            .map(word)
            .collect::<Result<String, _>>()?
    };
    if let Some(c) = bits.chars().find(|c| !allowed.contains(*c)) {
        return Err(format!(
            "{}: bits{here} are some of {allowed}: {}",
            explain(&c.to_string()),
            explain(allowed)
        ));
    }
    Ok(canonical(&bits))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_show_in_canonical_order() {
        assert_eq!(show("rx"), "rx");
        assert_eq!(show("xrl"), "lrx");
        assert_eq!(show("xwrl"), "lrwx");
        assert_eq!(show(""), "none");
        assert_eq!(show("xq"), "xq");
        assert_eq!(explain("l"), "l (live observation)");
        assert_eq!(
            explain("xw"),
            "w (write raw keystrokes), x (execute mediated lines)"
        );
    }

    #[test]
    fn letters_and_the_word_alias_parse_alike() {
        assert_eq!(parse("rx"), Ok("rx".into()));
        assert_eq!(parse("xrx"), Ok("rx".into()));
        assert_eq!(parse("read,run"), Ok("rx".into()));
        assert_eq!(parse("run+read+run"), Ok("rx".into()));
        assert_eq!(parse("read:live"), Ok("l".into()));
        assert_eq!(parse("input+run"), Ok("wx".into()));
        assert!(parse("").is_err());
        assert!(parse("read,,run").is_err());
        assert!(parse("rq").unwrap_err().contains("some of lrwx"));
        assert!(parse("read,write").is_err());
        let since = parse("read:since=1h").unwrap_err();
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
    fn a_suffix_takes_letters_or_words() {
        assert_eq!(parse_suffix(""), Ok(String::new()));
        assert_eq!(parse_suffix("rx"), Ok("rx".into()));
        assert_eq!(parse_suffix("rl"), Ok("lr".into()));
        assert_eq!(parse_suffix("read+run"), Ok("rx".into()));
        assert_eq!(parse_suffix("read:live"), Ok("l".into()));
        assert!(parse_suffix("read:since-issue").is_err());
        let w = parse_suffix("w").unwrap_err();
        assert!(
            w.starts_with("w (write raw keystrokes): bits an issuer gives are some of lrx"),
            "{w}"
        );
        assert!(parse_suffix("input").is_err());
    }

    #[test]
    fn a_key_gives_l_r_and_x_alone() {
        assert_eq!(parse_key("rx"), Ok("rx".into()));
        assert_eq!(parse_key("l"), Ok("l".into()));
        assert!(parse_key("rw").unwrap_err().contains("an issuer gives"));
        assert!(parse("w").is_ok());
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
    fn any_order_or_repeat_parses_to_the_canonical_letters() {
        for (given, want) in [("xr", "rx"), ("rxrx", "rx"), ("wxlr", "lrwx"), ("l", "l")] {
            assert_eq!(parse(given), Ok(want.into()), "{given}");
        }
    }
}
