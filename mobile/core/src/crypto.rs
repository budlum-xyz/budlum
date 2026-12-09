//! The node's post-quantum signature code, mounted by path (K-4).
//!
//! The mobile core mounts the node's shared cryptographic verification
//! sources. `ctx`, `scheme` and `pq` have no dependency on the rest of the
//! node, and `crates/wallet-core` mounts the same files, so the approved
//! account-policy path and its test vectors use the same verifier. A copy
//! could drift from the verifier a node runs; one file cannot.

#[path = "../../../src/crypto/ctx.rs"]
pub mod ctx;

#[path = "../../../src/crypto/scheme.rs"]
pub mod scheme;

#[path = "../../../src/crypto/pq.rs"]
pub mod pq;
