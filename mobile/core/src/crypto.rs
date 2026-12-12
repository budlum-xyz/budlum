//! The node's post-quantum signature code, mounted by path (K-4).
//!
//! The mobile core mounts the node's shared cryptographic sources. `ctx`,
//! `scheme`, `pq` and `auth_policy` have no dependency on the rest of the
//! node, and `crates/wallet-core` mounts the same files, so a phone signs and
//! verifies account-policy signatures with the code a node runs. A copy
//! could drift from that code; one file cannot.

#[path = "../../../src/crypto/ctx.rs"]
pub mod ctx;

#[path = "../../../src/crypto/scheme.rs"]
pub mod scheme;

#[path = "../../../src/crypto/pq.rs"]
pub mod pq;

#[path = "../../../src/crypto/auth_policy.rs"]
pub mod auth_policy;
