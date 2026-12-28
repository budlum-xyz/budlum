//! Where in the chain a block or a transaction stands, by its hash.
//!
//! Anybody can ask a node for a hash, over the network and over the RPC, and
//! a hash that is not there used to cost a walk over the whole chain: one
//! header request of a hundred bytes named 64 of them.

use crate::core::block::Block;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

type Hash = [u8; 32];

/// The blocks and transactions of a chain by hash. It follows the chain when
/// it is asked: what was added since is read once, and what a reorganisation
/// took away is taken back.
#[derive(Default)]
pub struct ByHash(Mutex<Seen>);

#[derive(Default)]
struct Seen {
    /// The hashes of the blocks read so far, by height.
    order: Vec<Hash>,
    blocks: HashMap<Hash, usize>,
    /// The height of each transaction. An entry of a block that left stays
    /// until another block carries the transaction, so a hit is checked.
    transactions: HashMap<Hash, usize>,
}

fn key(hash: &str) -> Option<Hash> {
    let mut out = [0; 32];
    hex::decode_to_slice(hash, &mut out).ok()?;
    Some(out)
}

impl ByHash {
    /// Caught up with `chain`.
    fn at(&self, chain: &[Block]) -> MutexGuard<'_, Seen> {
        let mut seen = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        while let Some(last) = seen.order.last().copied() {
            let here = chain.get(seen.order.len() - 1);
            if here.is_some_and(|b| key(&b.hash).unwrap_or_default() == last) {
                break;
            }
            seen.order.pop();
            seen.blocks.remove(&last);
        }
        let from = seen.order.len();
        for (height, block) in chain.iter().enumerate().skip(from) {
            let hash = key(&block.hash).unwrap_or_default();
            seen.order.push(hash);
            seen.blocks.insert(hash, height);
            for id in block.transactions.iter().filter_map(|tx| key(&tx.hash)) {
                seen.transactions.insert(id, height);
            }
        }
        seen
    }

    /// The height in `chain` of the block `hash`.
    pub fn block(&self, chain: &[Block], hash: &str) -> Option<usize> {
        let height = *self.at(chain).blocks.get(&key(hash)?)?;
        (chain.get(height)?.hash == hash).then_some(height)
    }

    /// The first of `hashes` that `chain` has.
    pub fn first_of(&self, chain: &[Block], hashes: &[String]) -> Option<usize> {
        hashes.iter().find_map(|hash| self.block(chain, hash))
    }

    /// The height of the block of `chain` that carries the transaction
    /// `hash`, and its place there.
    pub fn transaction(&self, chain: &[Block], hash: &str) -> Option<(usize, usize)> {
        let height = *self.at(chain).transactions.get(&key(hash)?)?;
        let mut there = chain.get(height)?.transactions.iter();
        Some((height, there.position(|tx| tx.hash == hash)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::address::Address;
    use crate::core::transaction::{Transaction, TransactionType};

    fn block(height: u64, parent: &str, note: u8) -> Block {
        let (from, to) = (Address::from([note; 32]), Address::from([9; 32]));
        let tx = Transaction::new_with_chain_id(
            from,
            to,
            1,
            1,
            height,
            vec![note],
            45262,
            TransactionType::Transfer,
        );
        Block::new(height, parent.to_owned(), vec![tx])
    }

    fn grow(chain: &mut Vec<Block>, blocks: usize, note: u8) {
        for _ in 0..blocks {
            let parent = chain.last().map_or("00".repeat(32), |b| b.hash.clone());
            chain.push(block(chain.len() as u64, &parent, note));
        }
    }

    #[test]
    fn a_hash_is_found_where_the_chain_has_it_now() {
        let index = ByHash::default();
        let mut chain = Vec::new();
        assert_eq!(index.block(&chain, &"ab".repeat(32)), None);
        grow(&mut chain, 5, 1);
        for (height, b) in chain.iter().enumerate() {
            assert_eq!(index.block(&chain, &b.hash), Some(height));
            let tx = &b.transactions[0].hash;
            assert_eq!(index.transaction(&chain, tx), Some((height, 0)));
        }
        // The chain goes on, and then two blocks give way to three others.
        grow(&mut chain, 1, 1);
        let gone: Vec<Block> = chain.drain(4..).collect();
        assert_eq!(index.block(&chain, &gone[0].hash), None);
        grow(&mut chain, 3, 2);
        for (height, b) in chain.iter().enumerate() {
            assert_eq!(index.block(&chain, &b.hash), Some(height));
        }
        for b in &gone {
            assert_eq!(index.block(&chain, &b.hash), None);
            assert_eq!(index.transaction(&chain, &b.transactions[0].hash), None);
        }
        // A transaction the reorganisation moved is found where it is.
        let moved = gone[0].transactions[0].clone();
        let parent = chain[6].hash.clone();
        chain.push(Block::new(7, parent, vec![moved.clone()]));
        assert_eq!(index.transaction(&chain, &moved.hash), Some((7, 0)));
        // A locator's first known hash counts; one that is no hash is unknown.
        let locator = [
            gone[1].hash.clone(),
            "tip".to_owned(),
            chain[3].hash.clone(),
            chain[1].hash.clone(),
        ];
        assert_eq!(index.first_of(&chain, &locator), Some(3));
        assert_eq!(index.first_of(&chain, &locator[..2]), None);
    }
}
