//! A look at something of a user's, taken on a thread of its own: it may take as long as that
//! user likes, and capture waits for it only so long.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// A thread that answers one question at a time.
pub(crate) struct Aside<Q, A> {
    to: SyncSender<(Q, SyncSender<A>)>,

    /// The look that was not waited for to its end.
    late: Option<Receiver<A>>,
}

impl<Q: Send + 'static, A: Send + 'static> Aside<Q, A> {
    /// Start the thread, which answers with `look`.
    pub(crate) fn start(
        name: &str,
        look: impl Fn(&Q) -> A + Send + 'static,
    ) -> io::Result<Aside<Q, A>> {
        let (to, asked) = sync_channel::<(Q, SyncSender<A>)>(1);
        std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                for (question, answer) in asked {
                    // Too late, where nobody waits for it any more.
                    let _ = answer.send(look(&question));
                }
            })?;
        Ok(Aside { to, late: None })
    }

    /// The answer, unless it takes longer than `wait`. Until such a look ends, no other is
    /// begun, and there is no answer to any.
    pub(crate) fn ask(&mut self, question: Q, wait: Duration) -> Option<A> {
        if let Some(late) = &self.late
            && matches!(late.try_recv(), Err(TryRecvError::Empty))
        {
            return None;
        }
        self.late = None;
        let (answer, found) = sync_channel(1);
        self.to.try_send((question, answer)).ok()?;
        let answered = found.recv_timeout(wait);
        if answered.is_err() {
            self.late = Some(found);
        }
        answered.ok()
    }
}

/// Looks that capture waits for no longer than its allowances, on a thread that starts with the
/// first of them.
pub(crate) struct Shortly<Q, A> {
    /// What is looked at, as the log says it, and what does it.
    what: &'static str,
    look: fn(&Q) -> A,
    aside: Option<Aside<Q, (A, Duration)>>,

    /// For the looks themselves, which a user can make slow.
    looks: Allowance,

    /// The thread was given a CPU for the look last asked for.
    begun: Arc<AtomicBool>,
    said: bool,
}

impl<Q: Send + 'static, A: Send + 'static> Shortly<Q, A> {
    /// Look with `look`, waited for no longer than `wait` at once and as much again in each
    /// second. Waits for a CPU go by [`TURN_WAIT`] instead.
    pub(crate) fn new(what: &'static str, look: fn(&Q) -> A, wait: Duration) -> Shortly<Q, A> {
        let now = Instant::now();
        Shortly {
            what,
            look,
            aside: None,
            looks: Allowance::new(wait, now),
            begun: Arc::default(),
            said: false,
        }
    }

    /// The answer, unless it takes too long, or those before it did.
    pub(crate) fn ask(&mut self, question: Q) -> Option<A> {
        if self.aside.is_none() {
            let look = self.look;
            let begun = Arc::clone(&self.begun);
            let timed = move |question: &Q| {
                begun.store(true, Ordering::Relaxed);
                let began = Instant::now();
                (look(question), began.elapsed())
            };
            match Aside::start("ttxd-look", timed) {
                Ok(aside) => self.aside = Some(aside),
                Err(e) => {
                    self.say(&format!("cannot be looked at: {e}"));
                    return None;
                }
            }
        }
        let answer = self.asked(question);
        if answer.is_none() {
            self.say("took too long to look at");
        }
        answer
    }

    fn asked(&mut self, question: Q) -> Option<A> {
        let began = Instant::now();
        let mut turns = TURNS.lock().unwrap_or_else(PoisonError::into_inner);
        let turns = turns.get_or_insert_with(|| Allowance::new(TURN_WAIT, began));
        let looks = self.looks.left(began);
        if looks.min(turns.left(began)) < LEAST {
            return None;
        }
        self.begun.store(false, Ordering::Relaxed);
        let answer = self.aside.as_mut()?.ask(question, looks);
        let now = Instant::now();
        let waited = now - began;

        // One that began and did not end is taken to be slow itself.
        let looked = match &answer {
            Some((_, took)) => waited.min(*took),
            None if self.begun.load(Ordering::Relaxed) => waited,
            None => Duration::ZERO,
        };
        self.looks.waited(now, looked);
        turns.waited(now, waited - looked);
        answer.map(|(answer, _)| answer)
    }

    /// Say it once.
    fn say(&mut self, why: &str) {
        if !std::mem::replace(&mut self.said, true) {
            let what = self.what;
            eprintln!("ttxd: {what} {why}, and is left out, as others may be from now on");
        }
    }
}

/// How long capture waits at once, and again in each second, for a CPU to be free for looks of
/// every kind: for the thread to begin, and for capture to go on after it.
const TURN_WAIT: Duration = Duration::from_millis(if cfg!(test) { 60_000 } else { 400 });

/// What is left of [`TURN_WAIT`].
static TURNS: Mutex<Option<Allowance>> = Mutex::new(None);

/// What takes no longer is not counted, or the many commands of a build would use up what is
/// there for the slow.
const ORDINARY: Duration = Duration::from_micros(100);

/// A look is not begun with less to wait for it.
const LEAST: Duration = Duration::from_millis(1);

/// How long capture may still wait: no more than `full` at once, and as much again in each
/// second.
struct Allowance {
    full: Duration,
    left: Duration,
    at: Instant,
}

impl Allowance {
    fn new(full: Duration, now: Instant) -> Allowance {
        Allowance {
            full,
            left: full,
            at: now,
        }
    }

    fn left(&self, now: Instant) -> Duration {
        let since = now.duration_since(self.at).min(Duration::from_secs(1));
        let earned = self.full.mul_f64(since.as_secs_f64());
        self.full.min(self.left + earned)
    }

    /// Capture waited for `wait`, until `now`.
    fn waited(&mut self, now: Instant, wait: Duration) {
        if wait > ORDINARY {
            self.left = self.left(now).saturating_sub(wait);
            self.at = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Says that it began, then waits for the other end to hang up.
    fn blocked((began, until): &(SyncSender<u8>, Receiver<()>)) {
        let _ = began.send(0);
        let _ = until.recv();
    }

    #[test]
    fn a_look_that_does_not_end_is_not_waited_for_and_no_other_is_begun() {
        let mut aside = Aside::start("test-aside", blocked).expect("thread");
        let long = Duration::from_secs(60);
        let (began, begun) = sync_channel(4);
        let (hold, until) = sync_channel::<()>(1);
        assert_eq!(aside.ask((began.clone(), until), Duration::ZERO), None);
        begun.recv_timeout(long).expect("the first begins");

        // The second is refused at once: its end of the channel is gone when `ask` returns.
        let (other, until) = sync_channel::<()>(1);
        assert_eq!(aside.ask((began.clone(), until), Duration::ZERO), None);
        assert!(other.send(()).is_err(), "kept to be looked at later");

        // Once the first has ended, late as it is, the next is answered.
        drop(hold);
        while aside
            .late
            .as_ref()
            .is_some_and(|late| late.try_recv() == Err(TryRecvError::Empty))
        {
            std::thread::yield_now();
        }
        let (_, until) = sync_channel::<()>(1);
        assert_eq!(aside.ask((began, until), long), Some(()));
        assert_eq!(begun.try_iter().count(), 1);
    }

    #[test]
    fn slow_looks_wait_twice_the_allowance_in_any_second_and_quick_ones_are_free() {
        let full = Duration::from_millis(50);
        let start = Instant::now();
        let mut allowance = Allowance::new(full, start);
        for _ in 0..100_000 {
            allowance.waited(start, ORDINARY);
        }
        assert_eq!(allowance.left(start), full);

        // Each as long as may be, for ten seconds.
        let mut now = start;
        let mut waits = Vec::new();
        while now < start + Duration::from_secs(10) {
            let wait = allowance.left(now);
            if wait < LEAST {
                now += Duration::from_micros(100);
                continue;
            }
            now += wait;
            allowance.waited(now, wait);
            waits.push((now, wait));
        }
        for (i, (from, _)) in waits.iter().enumerate() {
            let within = waits[i..]
                .iter()
                .take_while(|(at, _)| at.duration_since(*from) < Duration::from_secs(1));
            let sum: Duration = within.map(|(_, wait)| *wait).sum();
            assert!(sum <= 2 * full + LEAST, "{sum:?} in one second");
        }

        // Left alone, it is whole again, and no more than that.
        assert_eq!(allowance.left(now + Duration::from_secs(100)), full);
    }

    #[test]
    fn a_look_that_takes_too_long_is_left_out() {
        let mut looks = Shortly::new("a test", blocked, Duration::from_millis(5));
        let (began, begun) = sync_channel(4);
        let (hold, until) = sync_channel::<()>(1);
        assert_eq!(looks.ask((began, until)), None);
        begun
            .recv_timeout(Duration::from_secs(60))
            .expect("it was begun");
        drop(hold);
    }
}
