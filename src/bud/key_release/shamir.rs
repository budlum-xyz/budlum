//! Shamir sharing of a 32-byte secret over GF(2^8), byte by byte.
//!
//! The field is GF(2^8) under the AES polynomial `x^8 + x^4 + x^3 + x + 1`
//! (`0x11b`). Multiplication runs a fixed eight rounds without tables or
//! branches on secret bytes. A share is `(x, y)` with `x` in `1..=255`; any
//! `threshold` shares rebuild the secret by Lagrange interpolation at zero,
//! and fewer say nothing about it.

use zeroize::{Zeroize, ZeroizeOnDrop};

/// The shared secret's length.
const SECRET_LEN: usize = 32;

/// One share. Zeroed on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Share {
    /// The evaluation point, never zero.
    pub x: u8,
    /// The polynomial's value at `x`, one byte per secret byte.
    pub y: [u8; SECRET_LEN],
}

impl core::fmt::Debug for Share {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Share {{ x: {}, .. }}", self.x)
    }
}

/// Why sharing or rebuilding failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ShamirError {
    /// The threshold is zero or above the share count.
    #[error("the threshold must be between 1 and the share count")]
    BadThreshold,
    /// An evaluation point is zero or repeated.
    #[error("evaluation points must be distinct and non-zero")]
    BadPoint,
    /// No shares were given.
    #[error("no shares")]
    NoShares,
}

/// `a * b` in GF(2^8) mod `0x11b`.
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        product ^= a & 0u8.wrapping_sub(b & 1);
        let carry = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1b & carry);
        b >>= 1;
    }
    product
}

/// `a^-1` in GF(2^8) as `a^254`; zero maps to zero.
fn inv(a: u8) -> u8 {
    let mut result = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if exp & 1 == 1 {
            result = mul(result, base);
        }
        base = mul(base, base);
        exp >>= 1;
    }
    result
}

fn distinct_nonzero(xs: impl Iterator<Item = u8>) -> bool {
    let mut seen = [false; 256];
    for x in xs {
        let Some(slot) = seen.get_mut(usize::from(x)) else {
            return false;
        };
        if x == 0 || *slot {
            return false;
        }
        *slot = true;
    }
    true
}

/// Split `secret` into one share per point of `xs`, any `threshold` of
/// which rebuild it. `fill` supplies the random coefficients: the OS
/// generator in production, a fixed stream in tests.
///
/// # Errors
///
/// [`ShamirError`] for a threshold outside `1..=xs.len()` or a zero or
/// repeated point.
pub fn split(
    secret: &[u8; SECRET_LEN],
    threshold: u8,
    xs: &[u8],
    fill: &mut dyn FnMut(&mut [u8]),
) -> Result<Vec<Share>, ShamirError> {
    if threshold == 0 || usize::from(threshold) > xs.len() {
        return Err(ShamirError::BadThreshold);
    }
    if !distinct_nonzero(xs.iter().copied()) {
        return Err(ShamirError::BadPoint);
    }
    // coefficients[0] is the secret; the rest are random.
    let mut coefficients = vec![[0u8; SECRET_LEN]; usize::from(threshold)];
    coefficients[0] = *secret;
    for c in coefficients.iter_mut().skip(1) {
        fill(c);
    }
    let shares = xs
        .iter()
        .map(|&x| {
            let mut y = [0u8; SECRET_LEN];
            // Horner, highest coefficient first.
            for c in coefficients.iter().rev() {
                for (yb, cb) in y.iter_mut().zip(c) {
                    *yb = mul(*yb, x) ^ cb;
                }
            }
            Share { x, y }
        })
        .collect();
    coefficients.zeroize();
    Ok(shares)
}

/// Rebuild the secret from `shares` by interpolation at zero. Given at
/// least the threshold, this is the secret; given fewer, it is a value
/// unrelated to it, and nothing tells the two apart.
///
/// # Errors
///
/// [`ShamirError`] for no shares or a zero or repeated point.
pub fn combine(shares: &[Share]) -> Result<[u8; SECRET_LEN], ShamirError> {
    if shares.is_empty() {
        return Err(ShamirError::NoShares);
    }
    if !distinct_nonzero(shares.iter().map(|s| s.x)) {
        return Err(ShamirError::BadPoint);
    }
    let mut secret = [0u8; SECRET_LEN];
    for (i, share) in shares.iter().enumerate() {
        // Lagrange basis at zero: prod x_j / (x_j - x_i), subtraction is xor.
        let mut basis = 1u8;
        for (j, other) in shares.iter().enumerate() {
            if i != j {
                basis = mul(basis, mul(other.x, inv(other.x ^ share.x)));
            }
        }
        for (sb, yb) in secret.iter_mut().zip(&share.y) {
            *sb ^= mul(*yb, basis);
        }
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counter() -> impl FnMut(&mut [u8]) {
        let mut n = 0u8;
        move |buf: &mut [u8]| {
            for b in buf {
                n = n.wrapping_mul(31).wrapping_add(7);
                *b = n;
            }
        }
    }

    #[test]
    fn the_field_inverts_every_nonzero_element() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "{a}");
        }
        assert_eq!(mul(0x57, 0x83), 0xc1, "the AES field's worked example");
    }

    #[test]
    fn any_threshold_shares_rebuild_the_secret_and_fewer_do_not() {
        let secret = [0xA5u8; SECRET_LEN];
        let shares = split(&secret, 5, &[1, 2, 3, 4, 5, 6, 7], &mut counter()).unwrap();
        assert_eq!(shares.len(), 7);
        assert_eq!(combine(&shares[..5]).unwrap(), secret);
        assert_eq!(combine(&shares[2..]).unwrap(), secret);
        assert_eq!(combine(&shares).unwrap(), secret);
        let picked = [
            shares[0].clone(),
            shares[2].clone(),
            shares[4].clone(),
            shares[5].clone(),
            shares[6].clone(),
        ];
        assert_eq!(combine(&picked).unwrap(), secret);
        assert_ne!(combine(&shares[..4]).unwrap(), secret);
    }

    #[test]
    fn bad_thresholds_and_points_are_refused() {
        let secret = [1u8; SECRET_LEN];
        assert_eq!(
            split(&secret, 0, &[1, 2], &mut counter()),
            Err(ShamirError::BadThreshold)
        );
        assert_eq!(
            split(&secret, 3, &[1, 2], &mut counter()),
            Err(ShamirError::BadThreshold)
        );
        assert_eq!(
            split(&secret, 2, &[1, 1], &mut counter()),
            Err(ShamirError::BadPoint)
        );
        assert_eq!(
            split(&secret, 2, &[0, 1], &mut counter()),
            Err(ShamirError::BadPoint)
        );
        assert_eq!(combine(&[]), Err(ShamirError::NoShares));
        let one = Share { x: 3, y: [0; 32] };
        assert_eq!(combine(&[one.clone(), one]), Err(ShamirError::BadPoint));
    }
}
