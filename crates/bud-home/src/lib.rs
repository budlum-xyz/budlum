//! B.U.D. on a person's own machine.
//!
//! Everything a person's circles need stands here and nothing of it has an
//! account: volumes are recorded with blind tickets by owners of one use,
//! questions go sealed through a relay to a node that does not see who asks,
//! and every hour the device says one word over what left it. What needs a
//! signature (buying tickets, granting) is asked of the wallet, which runs
//! as another program (`bud`) and learns nothing of the files.
//!
//! * [`ways`]: how a question reaches a node.
//! * [`kept`]: what the device keeps, sealed under a key of its own.
//! * [`bench`]: the network as a circle sees it.
//! * [`clock`]: the hour, its word and the receipts.
//! * [`serve`]: the drive, the apps' spaces and files through the air.
//! * [`home`]: all of it together, and [`deeds`]: what a person asks of it.

pub mod bench;
pub mod clock;
pub mod coded;
pub mod deeds;
pub mod home;
pub mod kept;
pub mod machine;
pub mod serve;
pub mod ways;

/// Why a step was not made, in words for a person.
#[derive(Debug, thiserror::Error)]
pub enum HomeError {
    /// The network.
    #[error("{0}")]
    Net(String),
    /// The disk.
    #[error("{0}: {1}")]
    Disk(String, std::io::Error),
    /// What was asked cannot be done.
    #[error("{0}")]
    Asked(String),
    /// A circle.
    #[error(transparent)]
    Circle(#[from] bud_circle::CircleError),
}

impl From<bud_lane::net::NetError> for HomeError {
    fn from(e: bud_lane::net::NetError) -> Self {
        Self::Net(e.to_string())
    }
}

impl From<bud_circle::shelf::ShelfError> for HomeError {
    fn from(e: bud_circle::shelf::ShelfError) -> Self {
        Self::Net(e.0)
    }
}

/// What a command returns.
pub type Did<T> = Result<T, HomeError>;

/// A refusal in words.
pub(crate) fn no<T>(why: impl Into<String>) -> Did<T> {
    Err(HomeError::Asked(why.into()))
}

pub use home::Home;
