//! Live output of the generation currently being recorded by the drain.

use tokio::sync::{broadcast, oneshot, watch};
use tonic::Status;
use ttx_api::v1::LiveOutput;
use ttx_id::Id;

type Chunk = (u64, std::sync::Arc<[u8]>);

pub const DRAIN_BUDGET: u32 = 128;

pub struct Request {
    pub id: Id,
    pub pid: u32,
    pub done: oneshot::Sender<Result<Subscription, Status>>,
}

pub struct Fanout {
    output: broadcast::Sender<Chunk>,
    stopped: watch::Sender<Option<Status>>,
    pending: Vec<Chunk>,
    released: bool,
}

pub struct Subscription {
    output: broadcast::Receiver<Chunk>,
    stopped: watch::Receiver<Option<Status>>,
    since: u64,
}

impl Default for Fanout {
    fn default() -> Self {
        Self {
            output: broadcast::channel(2 * DRAIN_BUDGET as usize).0,
            stopped: watch::channel(None).0,
            pending: Vec::new(),
            released: false,
        }
    }
}

impl Fanout {
    pub fn subscribe(&self, since: u64) -> Subscription {
        Subscription {
            output: self.output.subscribe(),
            stopped: self.stopped.subscribe(),
            since,
        }
    }

    pub fn has_viewers(&self) -> bool {
        self.output.receiver_count() != 0
    }

    pub fn stage(&mut self, ts_ns: u64, data: &[u8]) {
        if self.has_viewers() {
            self.pending.push((ts_ns, data.into()));
        }
    }

    pub fn release(&mut self) {
        self.released = true;
    }

    pub fn publish(&mut self) -> bool {
        for chunk in self.pending.drain(..) {
            let _ = self.output.send(chunk);
        }
        !self.released && self.has_viewers()
    }

    pub fn stop(self, reason: Status) {
        self.stopped.send_replace(Some(reason));
    }
}

impl Subscription {
    pub async fn next(&mut self) -> Result<Option<LiveOutput>, Status> {
        loop {
            let item = tokio::select! {
                biased;
                _ = self.stopped.changed() => {
                    if let Some(reason) = self.stopped.borrow().as_ref() {
                        return Err(reason.clone());
                    }
                    // A normal release closes the producer. Deliver its final bytes.
                    self.output.recv().await
                }
                item = self.output.recv() => item,
            };
            if let Some(reason) = self.stopped.borrow().as_ref() {
                return Err(reason.clone());
            }
            match item {
                Ok((ts_ns, data)) if ts_ns >= self.since => {
                    return Ok(Some(LiveOutput {
                        data: data.to_vec(),
                    }));
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Closed) => return Ok(None),
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    return Err(Status::data_loss("the live observer fell behind"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pausing_discards_queued_output() {
        let mut fanout = Fanout::default();
        let mut view = fanout.subscribe(10);
        fanout.stage(9, b"before attach");
        fanout.stage(10, b"live");
        assert!(fanout.publish());
        assert_eq!(view.next().await.unwrap().unwrap().data, b"live");
        fanout.stage(11, b"queued");
        assert!(fanout.publish());
        fanout.stage(12, b"unpublished");
        fanout.stop(Status::failed_precondition("paused"));
        assert_eq!(view.next().await.unwrap_err().message(), "paused");
    }

    #[tokio::test]
    async fn slow_viewer_does_not_hold_up_another_viewer() {
        let mut fanout = Fanout::default();
        let mut slow = fanout.subscribe(0);
        let mut fast = fanout.subscribe(0);
        for time in 0..u64::from(3 * DRAIN_BUDGET) {
            fanout.stage(time, b"live");
            assert!(fanout.publish());
            assert_eq!(fast.next().await.unwrap().unwrap().data, b"live");
        }
        assert_eq!(slow.next().await.unwrap_err().code(), tonic::Code::DataLoss);
        fanout.stage(400, b"final bytes");
        fanout.release();
        assert!(!fanout.publish());
        drop(fanout);
        assert_eq!(fast.next().await.unwrap().unwrap().data, b"final bytes");
        assert!(fast.next().await.unwrap().is_none());
    }
}
