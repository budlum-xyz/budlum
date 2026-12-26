//! The client on a device with threads: a phone, a desktop, a test. The
//! device answers one call at a time and the calls given together run on
//! their own threads.

use crate::host::{Call, Host, Progress, Registration};
use serde_json::Value;
use std::future::{ready, Future};
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

/// What a device with threads gives.
pub trait Device: Sync {
    /// Answer one call of the node's API.
    ///
    /// # Errors
    ///
    /// The node's refusal, or no answer.
    fn call(&self, method: &str, params: &Value) -> Result<Value, String>;

    /// Sign and send `registration`, and return once a block holds it.
    ///
    /// # Errors
    ///
    /// The wallet's or the chain's refusal.
    fn register(&self, registration: &Registration) -> Result<(), String>;

    /// Show how far the work is.
    fn progress(&self, progress: Progress) {
        let _ = progress;
    }

    /// Wait.
    fn wait(&self, time: Duration) {
        std::thread::sleep(time);
    }
}

/// A [`Device`] as the client's host.
pub struct Threads<'d, D: ?Sized>(pub &'d D);

impl<D: Device + ?Sized> Host for Threads<'_, D> {
    fn call_all(&self, calls: Vec<Call>) -> impl Future<Output = Vec<Result<Value, String>>> {
        let device = self.0;
        ready(std::thread::scope(|scope| {
            let running: Vec<_> = calls
                .iter()
                .map(|c| scope.spawn(move || device.call(c.method, &c.params)))
                .collect();
            running
                .into_iter()
                .map(|t| {
                    t.join()
                        .unwrap_or_else(|_| Err("the device's call panicked".to_owned()))
                })
                .collect()
        }))
    }

    fn register(&self, registration: Registration) -> impl Future<Output = Result<(), String>> {
        ready(self.0.register(&registration))
    }

    fn wait(&self, millis: u32) -> impl Future<Output = ()> {
        if millis > 0 {
            self.0.wait(Duration::from_millis(u64::from(millis)));
        }
        ready(())
    }

    fn progress(&self, progress: Progress) {
        self.0.progress(progress);
    }
}

/// Run a client step over a [`Threads`] host: its every wait is over when
/// it is polled, so the step ends in one poll.
///
/// # Errors
///
/// The step's, and [`crate::Error::Host`] for a host that is not blocking.
pub fn run<T>(step: impl Future<Output = Result<T, crate::Error>>) -> Result<T, crate::Error> {
    match pin!(step).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(done) => done,
        Poll::Pending => Err(crate::Error::Host(
            "the host answers later; await the step instead".to_owned(),
        )),
    }
}
