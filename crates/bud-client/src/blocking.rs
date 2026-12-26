//! The client on a device with threads: a phone, a desktop, a test. The
//! device answers one call at a time and the calls given together run on
//! their own threads.

use crate::host::{Call, Host, Progress, Registration, Traces};
use bud_core::stream::Reopen;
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

    /// As [`Host::film_limit`].
    fn film_limit(&self) -> u64 {
        0
    }

    /// As [`Host::write_film`]; `crate::machine::write` answers it.
    fn write_film(&self, content: &dyn Reopen, sources: &[Vec<u8>]) -> Option<Vec<u8>> {
        let _ = (content, sources);
        None
    }

    /// As [`Host::play_film`]; `crate::machine::play` answers it.
    ///
    /// # Errors
    ///
    /// The machine's refusal.
    fn play_film(&self, film: &[u8], sources: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        let _ = (film, sources);
        Err("this device plays no QR videos".to_owned())
    }

    /// As [`Host::traces`]; `crate::machine::traces` answers it.
    fn traces(&self, content: &dyn Reopen) -> Option<Traces> {
        let _ = content;
        None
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

    fn film_limit(&self) -> u64 {
        self.0.film_limit()
    }

    fn write_film(
        &self,
        content: &dyn Reopen,
        sources: Vec<Vec<u8>>,
    ) -> impl Future<Output = Option<Vec<u8>>> {
        ready(self.0.write_film(content, &sources))
    }

    fn play_film(
        &self,
        film: Vec<u8>,
        sources: Vec<Vec<u8>>,
    ) -> impl Future<Output = Result<Vec<u8>, String>> {
        ready(self.0.play_film(&film, &sources))
    }

    fn traces(&self, content: &dyn Reopen) -> impl Future<Output = Option<Traces>> {
        ready(self.0.traces(content))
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
