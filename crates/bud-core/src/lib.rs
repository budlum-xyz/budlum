//! What a reader, an uploader and a validator of B.U.D. compute alike: the
//! object format, segments and symbols, placement and fee formulas, sealing,
//! the views and the client's steps.
//!
//! Nothing here reads node state, opens a socket or starts a runtime, so the
//! crate builds for a browser and a phone. The node re-exports it under
//! `budlum_core::bud`.

/// Define an item that is private to its module in a production build and
/// public to tests.
macro_rules! test_visible {
    ($(#[$meta:meta])* $kw:ident $($rest:tt)*) => {
        $(#[$meta])*
        #[cfg(not(any(test, feature = "testing")))]
        $kw $($rest)*
        $(#[$meta])*
        #[cfg(any(test, feature = "testing"))]
        pub $kw $($rest)*
    };
}

pub mod armor;
pub mod board;
pub mod bof1;
pub mod call;
pub mod circle_book;
pub mod class_table;
pub mod client;
#[cfg(not(target_family = "wasm"))]
pub mod collection;
pub mod composite;
pub mod compression_context;
pub mod content_id;
pub mod content_ref;
mod cores;
pub mod custody;
pub mod embed;
pub mod fees;
pub mod film;
#[cfg(not(target_family = "wasm"))]
pub mod film_process;
pub mod fountain;
pub mod frame;
pub mod grants;
pub mod hash;
pub mod hpke;
pub mod ids;
pub mod keys;
pub mod lane;
pub mod limits;
#[cfg(feature = "link")]
pub mod link;
pub mod mailbox;
pub mod meter;
pub mod outer;
pub mod params;
pub mod party;
pub mod pipeline;
pub mod placement;
pub mod public_read;
pub mod qr;
pub mod reference;
pub mod relayed;
pub mod repair;
pub mod report;
pub mod roots;
pub mod seal;
pub mod sealed_volume;
pub mod segment;
pub mod shamir;
pub mod shown;
pub mod single_frame;
pub mod source_life;
pub mod stream;
pub mod symbol_items;
pub mod table;
pub mod text;
pub mod ticket;
pub mod two_path;
pub mod varint;
pub mod video;
pub mod volume;
pub mod wallet_data;
