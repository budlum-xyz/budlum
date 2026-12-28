//! The node side of live streams: what this node hands out
//! ([`LiveHub`]), the answers to `/budlum/bud/live/1` and the streams it
//! takes from another node to hand out itself.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use libp2p::PeerId;
use tokio::sync::{mpsc, oneshot};

use crate::bud::live_broadcast::{
    LiveHub, LiveRefusal, LiveRequest, LiveResponse, Viewer, MAX_LIVE_STREAMS, STREAM_IDLE,
};
use crate::network::node::NodeCommand;

/// How often a stream taken from another node is asked for more.
const FOLLOW_EVERY: Duration = Duration::from_millis(500);

/// The live streams a node hands out and those it follows.
#[derive(Debug)]
pub struct LiveDesk {
    hub: LiveHub,
    net: mpsc::Sender<NodeCommand>,
    following: Mutex<BTreeSet<[u8; 32]>>,
}

impl LiveDesk {
    /// A desk that hands out nothing yet and asks other nodes over `net`.
    #[must_use]
    pub fn new(net: mpsc::Sender<NodeCommand>) -> Self {
        Self {
            hub: LiveHub::default(),
            net,
            following: Mutex::new(BTreeSet::new()),
        }
    }

    /// The streams this node hands out.
    #[must_use]
    pub const fn hub(&self) -> &LiveHub {
        &self.hub
    }

    fn following(&self) -> MutexGuard<'_, BTreeSet<[u8; 32]>> {
        self.following
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Answer a node.
    #[must_use]
    pub fn answer(&self, peer: &PeerId, request: &LiveRequest) -> LiveResponse {
        self.hub
            .next(
                &request.stream,
                Viewer::Peer(peer.to_bytes()),
                request.after,
                Instant::now(),
            )
            .into()
    }

    async fn ask(&self, peer_id: PeerId, request: LiveRequest) -> Result<LiveResponse, String> {
        let (response, rx) = oneshot::channel();
        self.net
            .send(NodeCommand::LiveRequest {
                peer_id,
                request,
                response,
            })
            .await
            .map_err(|_| String::from("the node is not running"))?;
        rx.await
            .map_err(|_| String::from("the node dropped the request"))?
    }

    /// Take `stream` from `peer` and hand it out here until it ends. Returns
    /// once its newest slice is here.
    ///
    /// # Errors
    ///
    /// The peer has no such stream or no place now, this node follows it or
    /// all the streams it takes already, and the hub's refusals.
    pub async fn follow(
        self: &Arc<Self>,
        stream: [u8; 32],
        peer: PeerId,
        height: u64,
    ) -> Result<(), String> {
        {
            let mut following = self.following();
            if following.len() >= MAX_LIVE_STREAMS {
                return Err("this node follows all the streams it takes".into());
            }
            if !following.insert(stream) {
                return Err("this node follows the stream already".into());
            }
        }
        let place = Following {
            desk: Arc::clone(self),
            stream,
        };
        let mut have = None;
        match self.step(stream, peer, &mut have, height).await? {
            Step::Moved => {}
            Step::Quiet => return Err("the node has no place now".into()),
            Step::Over if have.is_none() => {
                return Err("the node has no such stream".into());
            }
            Step::Over => return Ok(()),
        }
        tokio::spawn(async move {
            let mut moved = Instant::now();
            loop {
                tokio::time::sleep(FOLLOW_EVERY).await;
                match place.desk.step(stream, peer, &mut have, height).await {
                    Ok(Step::Moved) => moved = Instant::now(),
                    Ok(Step::Quiet) | Err(_) => {}
                    Ok(Step::Over) => break,
                }
                if moved.elapsed() >= STREAM_IDLE {
                    break;
                }
            }
        });
        Ok(())
    }

    /// Ask once for what follows `have` and take it in.
    async fn step(
        &self,
        stream: [u8; 32],
        peer: PeerId,
        have: &mut Option<u64>,
        height: u64,
    ) -> Result<Step, String> {
        let request = LiveRequest {
            stream,
            after: *have,
        };
        let batch = match self.ask(peer, request).await? {
            LiveResponse::Gone => return Ok(Step::Over),
            LiveResponse::Later => return Ok(Step::Quiet),
            LiveResponse::Batch(batch) => batch,
        };
        let moved = !batch.slices.is_empty();
        for (index, slice) in (batch.first..).zip(batch.slices) {
            self.hub
                .push(
                    stream,
                    index,
                    slice.to_vec(),
                    (height, true),
                    Instant::now(),
                )
                .map_err(|e: LiveRefusal| e.to_string())?;
            *have = Some(index);
        }
        if let Some(content) = batch.end {
            self.hub
                .end(&stream, content, Instant::now())
                .map_err(|e| e.to_string())?;
            return Ok(Step::Over);
        }
        Ok(if moved { Step::Moved } else { Step::Quiet })
    }
}

enum Step {
    Moved,
    Quiet,
    Over,
}

/// A followed stream's place, given back however the following ends.
struct Following {
    desk: Arc<LiveDesk>,
    stream: [u8; 32],
}

impl Drop for Following {
    fn drop(&mut self) {
        self.desk.following().remove(&self.stream);
    }
}
