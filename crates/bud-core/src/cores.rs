//! Work laid out over the machine's cores. The result is that of a serial
//! pass; a page has one core for a module and does the serial pass.

/// The fewest pieces a core takes at once: less is not worth a hand-over.
#[cfg(not(target_family = "wasm"))]
const LEAST: usize = 16;

/// Both answers, worked out side by side.
pub fn both<A: Send, B: Send>(
    a: impl FnOnce() -> A + Send,
    b: impl FnOnce() -> B + Send,
) -> (A, B) {
    #[cfg(not(target_family = "wasm"))]
    return rayon::join(a, b);
    #[cfg(target_family = "wasm")]
    return (a(), b());
}

/// `work` of every item, in the items' order.
pub fn each<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync + Send) -> Vec<R> {
    #[cfg(not(target_family = "wasm"))]
    {
        use rayon::prelude::*;
        items.par_iter().with_min_len(LEAST).map(work).collect()
    }
    #[cfg(target_family = "wasm")]
    items.iter().map(work).collect()
}

/// `work` of every piece of `from`, `take` bytes long, with the piece of
/// `to`, `give` bytes long, that it fills. Whether every one said yes.
pub fn pieces(
    from: &[u8],
    take: usize,
    to: &mut [u8],
    give: usize,
    work: impl Fn(&[u8], &mut [u8]) -> bool + Sync + Send,
) -> bool {
    let (take, give) = (take.max(1), give.max(1));
    #[cfg(not(target_family = "wasm"))]
    {
        use rayon::prelude::*;
        from.par_chunks(take)
            .zip(to.par_chunks_mut(give))
            .with_min_len(LEAST)
            .all(|(a, b)| work(a, b))
    }
    #[cfg(target_family = "wasm")]
    from.chunks(take)
        .zip(to.chunks_mut(give))
        .all(|(a, b)| work(a, b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answers_stand_in_the_order_of_a_serial_pass() {
        let items: Vec<u32> = (0..1_000).collect();
        assert_eq!(
            each(&items, |i| i * 3),
            items.iter().map(|i| i * 3).collect::<Vec<_>>()
        );
        assert_eq!(both(|| 1, || "two"), (1, "two"));
        let from: Vec<u8> = (0..=255).cycle().take(1_001).collect();
        let mut to = vec![0; 2_002];
        let double = |a: &[u8], b: &mut [u8]| {
            for (x, y) in a.iter().zip(b.chunks_mut(2)) {
                y.fill(*x);
            }
            true
        };
        assert!(pieces(&from, 7, &mut to, 14, double));
        assert!(to.chunks(2).map(|c| c[0]).eq(from.iter().copied()));
        assert!(!pieces(&from, 7, &mut to, 14, |a, _| a.len() == 7 && a[0] != 77));
    }
}
