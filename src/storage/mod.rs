//! The data layer: the Broad Universal Database (B.U.D.).
//!
//! One system lives here. The earlier storage generations (manifests, deals,
//! Reed-Solomon shards, the recipe pipeline) were removed from the tree; the
//! only storage code is the B.U.D. module below.

pub mod bud3;
