//! The protocol version a node announces in its handshake.
//!
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

pub const PROTOCOL_VERSION_MAJOR: u32 = 1;

pub const PROTOCOL_VERSION_MINOR: u32 = 1;

#[allow(clippy::absurd_extreme_comparisons)]
#[must_use]
pub fn is_compatible_version(remote_major: u32, remote_minor: u32) -> bool {
    if remote_major != PROTOCOL_VERSION_MAJOR {
        return false;
    }

    remote_minor <= PROTOCOL_VERSION_MINOR
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_compatibility() {
        assert!(is_compatible_version(1, 0));
        assert!(is_compatible_version(1, 1));
        assert!(!is_compatible_version(1, 2));
        assert!(!is_compatible_version(2, 0));
        assert!(!is_compatible_version(0, 1));
    }
}
