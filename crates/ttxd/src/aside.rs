//! A look at something of a user's, taken on a thread of its own: it may take as long as that
//! user likes, and capture waits for it only so long.

use std::io;
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel};
use std::time::Duration;

/// A thread that answers one question at a time.
pub(crate) struct Aside<Q, A> {
    to: SyncSender<(Q, SyncSender<A>)>,

    /// The look that was not waited for to its end.
    late: Option<Receiver<A>>,
}

impl<Q: Send + 'static, A: Send + 'static> Aside<Q, A> {
    /// Start the thread, which answers with `look`.
    pub(crate) fn start(name: &str, look: fn(&Q) -> A) -> io::Result<Aside<Q, A>> {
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
}
