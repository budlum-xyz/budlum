//! The device's side of the data line.
//!
//! Every byte a person sends leaves by [`line`]: it is sealed before it
//! comes here, it goes by the room, a direct link or a relay, and it is a
//! leaf of the hour ([`hours`]). At the end of the hour the device says one
//! word, over a relay's shared lane ([`shared`]) or its own ([`owners`]).
//! Tickets bought ahead ([`deck`]) open what costs something, and a relay is
//! paid by the keys of a meter ([`carry`]).
//!
//! The rules the network checks are `bud_core::lane` and `bud_core::ticket`;
//! nothing here can make it accept more.

pub mod carry;
pub mod deck;
pub mod hours;
pub mod line;
pub mod net;
pub mod owners;
pub mod shared;

pub use bud_core::lane::Hash;
