//! B.U.D. for programs that are not Budlum's.
//!
//! * [`space`]: `put`, `get`, `watch` and `stream` for an app that knows
//!   B.U.D. Each app has a circle of its own, so its keys open nothing of
//!   another's.
//! * [`drive`]: the files as a network drive every desktop opens by itself.
//!   A program that reads and writes files needs to know nothing.
//! * [`tunnel`]: a fixed inner address for every device of a circle and IP
//!   packets between them.
//! * [`http`]: the small server on this device both stand behind.

pub mod drive;
pub mod http;
pub mod space;
pub mod tunnel;
