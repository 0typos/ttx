//! How far back each kind of data reaches, against the age it is promised for (POSITIONS P144,
//! rule 6 of `docs/guide/guarantees.md`). A size cap is a safety limit: one that takes data
//! younger than its promise broke it, and is told of, while one that takes older data is not.
//!
//! Nothing here reads a clock or a file. [`crate::losses`] keeps it with what was lost.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::retention_policy::{Kind, Policy};

/// How long a promise that stays broken is not told of again.
const SAY_EVERY_MS: u64 = 86_400_000;

/// What a promise is made for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum What {
    /// The raw recordings of a kind.
    Raw(Kind),

    /// What commands without a terminal wrote.
    Output,

    /// Derived text.
    Text,

    /// The starts and ends of processes without a terminal.
    HostLog,
}

impl What {
    const ALL: [What; 6] = [
        What::Raw(Kind::Pipes),
        What::Raw(Kind::Ptys),
        What::Raw(Kind::Shells),
        What::Output,
        What::Text,
        What::HostLog,
    ];

    /// As the file and the API say it: never changed, only added to.
    fn name(self) -> &'static str {
        match self {
            What::Raw(kind) => kind.name(),
            What::Output => "output",
            What::Text => "text",
            What::HostLog => "host-log",
        }
    }

    /// As a notice says it.
    fn described(self) -> &'static str {
        match self {
            What::Raw(Kind::Pipes) => "the record of commands",
            What::Raw(Kind::Ptys) => "replay of observed terminals",
            What::Raw(Kind::Shells) => "replay of ttx shells",
            What::Output => "command output",
            What::Text => "searchable text",
            What::HostLog => "the log of processes without a terminal",
        }
    }
}

/// The ages promised: `retention.promised_age`, but no longer than each kind's own maximum age.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Promise {
    /// Seconds; zero promises nothing.
    pub(crate) age: u64,

    /// Seconds each kind is kept at most; zero is no limit.
    pub(crate) max_ages: [u64; 3],

    /// The same for kept output, beside the age of its kind.
    pub(crate) output_max_age: u64,
}

impl Promise {
    pub(crate) fn new(age: u64, policy: &Policy, output_max_age: u64) -> Promise {
        Promise {
            age,
            max_ages: policy.kind_max_ages,
            output_max_age,
        }
    }

    /// Seconds promised for `what`.
    fn of(&self, what: What) -> u64 {
        let pipes = self.max_ages[Kind::Pipes as usize];
        let limits = match what {
            What::Raw(kind) => [self.max_ages[kind as usize], 0],
            What::Output => [self.output_max_age, pipes],
            What::Text | What::HostLog => [0, 0],
        };
        limits
            .into_iter()
            .filter(|&limit| limit != 0)
            .fold(self.age, u64::min)
    }
}

/// The youngest of each kind that a limit on size took in one pass, and the limit.
#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct Capped(BTreeMap<&'static str, (SystemTime, &'static str)>);

impl Capped {
    /// `limit` took some of `what`, last written at `at`.
    pub(crate) fn took(&mut self, what: What, at: SystemTime, limit: &'static str) {
        let youngest = self.0.entry(what.name()).or_insert((at, limit));
        if at > youngest.0 {
            *youngest = (at, limit);
        }
    }

    /// Add what another part of the pass took.
    pub(crate) fn join(&mut self, other: Capped) {
        for (name, (at, limit)) in other.0 {
            let youngest = self.0.entry(name).or_insert((at, limit));
            *youngest = (*youngest).max((at, limit));
        }
    }
}

/// The youngest of a kind that a limit on size ever took: all that is younger is held.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Youngest {
    at_ms: u64,

    limit: String,

    /// When its promise was last said to be broken; zero is never.
    said_ms: u64,
}

/// A promise that does not hold now.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Broken {
    pub(crate) what: &'static str,

    /// All that was written since is held.
    pub(crate) since_ms: u64,

    pub(crate) promised_secs: u64,

    /// The setting whose limit took the rest, or what else did.
    pub(crate) limit: String,
}

/// How far back each kind reaches, over restarts.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Reaches {
    /// When this began: what limits took before is not known. Zero before the first pass.
    since_ms: u64,

    /// By [`What::name`].
    youngest: BTreeMap<String, Youngest>,
}

impl Reaches {
    /// Take in what one pass took. What to say of it: each promise it broke, at most once a day.
    pub(crate) fn pass(
        &mut self,
        capped: &Capped,
        promise: &Promise,
        now_ms: u64,
    ) -> Option<String> {
        self.settle(now_ms);
        let mut said = Vec::new();
        for what in What::ALL {
            let Some(&(at, limit)) = capped.0.get(what.name()) else {
                continue;
            };
            // A file from the future would break the promise until then.
            let at_ms = unix_ms(at).min(now_ms);
            let youngest = self
                .youngest
                .entry(what.name().to_owned())
                .or_insert(Youngest {
                    at_ms,
                    limit: limit.to_owned(),
                    said_ms: 0,
                });
            if at_ms > youngest.at_ms {
                youngest.at_ms = at_ms;
                limit.clone_into(&mut youngest.limit);
            }
            let promised = promise.of(what);
            let reach = now_ms.saturating_sub(youngest.at_ms) / 1000;
            if reach < promised && now_ms.saturating_sub(youngest.said_ms) >= SAY_EVERY_MS {
                youngest.said_ms = now_ms;
                said.push(format!(
                    "{} reaches back {} of the {} promised: {} took what is older",
                    what.described(),
                    days(reach),
                    days(promised),
                    youngest.limit
                ));
            }
        }
        (!said.is_empty()).then(|| said.join("; "))
    }

    /// Begin, or go on. Times that are still to come were set by a clock that ran ahead: kept,
    /// they would hide every limit that acts and every notice until then.
    fn settle(&mut self, now_ms: u64) {
        if self.since_ms == 0 || self.since_ms > now_ms {
            self.since_ms = now_ms;
        }
        for youngest in self.youngest.values_mut() {
            youngest.at_ms = youngest.at_ms.min(now_ms);
            if youngest.said_ms > now_ms {
                youngest.said_ms = 0;
            }
        }
    }

    /// When what limits took was first noted.
    pub(crate) fn since_ms(&self) -> u64 {
        self.since_ms
    }

    /// The promises that do not hold at `now_ms`.
    pub(crate) fn broken(&self, promise: &Promise, now_ms: u64) -> Vec<Broken> {
        What::ALL
            .into_iter()
            .filter_map(|what| {
                let youngest = self.youngest.get(what.name())?;
                let promised_secs = promise.of(what);
                let reach = now_ms.saturating_sub(youngest.at_ms) / 1000;
                (reach < promised_secs).then(|| Broken {
                    what: what.name(),
                    since_ms: youngest.at_ms,
                    promised_secs,
                    limit: youngest.limit.clone(),
                })
            })
            .collect()
    }
}

fn unix_ms(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since: Duration| since.as_millis() as u64)
}

/// `secs` as days to a tenth, or in hours or minutes where that says nothing.
fn days(secs: u64) -> String {
    let (unit, name) = match secs {
        0..3600 => (60, "minutes"),
        3600..86_400 => (3600, "hours"),
        _ => (86_400, "days"),
    };
    let tenths = secs * 10 / unit;
    match tenths % 10 {
        0 => format!("{} {name}", tenths / 10),
        tenth => format!("{}.{tenth} {name}", tenths / 10),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;
    const NOW: u64 = 1_000 * DAY * 1000;

    const MONTH: Promise = Promise {
        age: 30 * DAY,
        max_ages: [0; 3],
        output_max_age: 0,
    };

    fn aged(days: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_millis(NOW - days * DAY * 1000)
    }

    fn took(what: What, days: u64) -> Capped {
        let mut capped = Capped::default();
        capped.took(what, aged(days), "a cap");
        capped
    }

    #[test]
    fn a_cap_that_takes_what_is_older_than_the_promise_says_nothing() {
        let mut reaches = Reaches::default();
        let old = took(What::Output, 30);
        assert_eq!(reaches.pass(&old, &MONTH, NOW), None);
        assert!(reaches.broken(&MONTH, NOW).is_empty());
    }

    #[test]
    fn a_broken_promise_is_said_once_a_day_and_holds_again_once_the_store_is_as_old() {
        let hour = 3_600_000;
        let mut reaches = Reaches::default();
        let said = reaches.pass(&took(What::Output, 6), &MONTH, NOW).unwrap();
        assert_eq!(
            said,
            "command output reaches back 6 days of the 30 days promised: a cap took what is older"
        );
        // Older data taken later does not move it, and each pass does not say it again.
        let later = took(What::Output, 9);
        assert_eq!(reaches.pass(&later, &MONTH, NOW + hour), None);
        let broken = reaches.broken(&MONTH, NOW + hour);
        assert_eq!(broken.len(), 1);
        assert_eq!(broken[0].since_ms, NOW - 6 * DAY * 1000);

        let next_day = reaches.pass(&later, &MONTH, NOW + 24 * hour).unwrap();
        assert!(next_day.contains("7 days of the 30"), "{next_day}");

        // Nothing younger went: 24 days on, all of the last 30 is there.
        assert_eq!(reaches.broken(&MONTH, NOW + 23 * 24 * hour).len(), 1);
        assert!(reaches.broken(&MONTH, NOW + 24 * 24 * hour).is_empty());
    }

    #[test]
    fn a_kinds_own_age_is_all_that_is_promised_of_it() {
        let promise = Promise {
            max_ages: [3 * DAY, 0, 0],
            output_max_age: 5 * DAY,
            ..MONTH
        };
        let mut capped = Capped::default();
        for what in What::ALL {
            capped.took(what, aged(4), "a cap");
        }
        let mut reaches = Reaches::default();
        reaches.pass(&capped, &promise, NOW);
        let broken = reaches.broken(&promise, NOW);
        let names: Vec<_> = broken.iter().map(|b| b.what).collect();
        assert_eq!(names, ["ptys", "shells", "text", "host-log"]);

        let nothing = Promise { age: 0, ..promise };
        assert!(reaches.broken(&nothing, NOW).is_empty());
    }

    #[test]
    fn the_youngest_taken_names_its_limit_and_one_from_the_future_is_now() {
        let mut capped = took(What::Text, 9);
        capped.took(What::Text, aged(2), "the younger");
        capped.took(What::Text, aged(5), "a cap");
        let mut reaches = Reaches::default();
        reaches.pass(&capped, &MONTH, NOW);
        assert_eq!(reaches.broken(&MONTH, NOW)[0].limit, "the younger");

        let mut ahead = Capped::default();
        let tomorrow = aged(0) + Duration::from_secs(DAY);
        ahead.took(What::Text, tomorrow, "a cap");
        reaches.pass(&ahead, &MONTH, NOW);
        assert_eq!(reaches.broken(&MONTH, NOW)[0].since_ms, NOW);
    }

    #[test]
    fn a_clock_that_ran_ahead_and_was_set_right_hides_nothing_later() {
        let ahead = NOW + 400 * DAY * 1000;
        let mut reaches = Reaches::default();
        let mut then = Capped::default();
        then.took(
            What::Output,
            aged(0) + Duration::from_secs(400 * DAY),
            "a cap",
        );
        assert!(reaches.pass(&then, &MONTH, ahead).is_some());

        // Set right: the breach is as of now, and a limit that acts next is said and named.
        assert_eq!(reaches.pass(&Capped::default(), &MONTH, NOW), None);
        assert_eq!(reaches.since_ms(), NOW);
        let day = DAY * 1000;
        let mut next = Capped::default();
        next.took(What::Output, aged(0) + Duration::from_secs(DAY), "another");
        assert!(reaches.pass(&next, &MONTH, NOW + 2 * day).is_some());
        assert_eq!(reaches.broken(&MONTH, NOW + 2 * day)[0].limit, "another");
        assert!(reaches.broken(&MONTH, NOW + 31 * day).is_empty());
    }
}
