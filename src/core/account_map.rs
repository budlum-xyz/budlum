//! The account table of the state: a sorted map whose copies share what
//! neither of them wrote.
//!
//! Anybody opens an account for the price of a transfer, and a block is built
//! and checked on several copies of the state. The table is therefore cut into
//! chunks behind shared pointers: a copy of the map counts pointers, and a
//! write copies the one chunk its account is in. Order, contents and bytes are
//! those of a `BTreeMap`.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use rayon::iter::{IntoParallelRefIterator, ParallelIterator};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::core::account::Account;
use crate::core::address::Address;

/// The most accounts one chunk holds; a fuller one is cut in two halves.
/// Addresses are free to choose, so the cut follows the accounts there are and
/// not a prefix somebody could crowd.
const CHUNK: usize = 256;

type Chunk = BTreeMap<Address, Account>;

/// Accounts by address, in address order.
#[derive(Clone, Default)]
pub struct AccountMap {
    /// Chunks by a lower bound of their addresses. None is empty.
    chunks: BTreeMap<Address, Arc<Chunk>>,
    len: usize,
    /// What was written since [`Self::take_changes`].
    changes: Changes,
}

/// What a cached tree over the accounts has to catch up with. The map records
/// it itself, so no writer can forget to.
#[derive(Debug, Clone, Default)]
pub(crate) struct Changes {
    /// An account came or went: every later position moved.
    pub(crate) reshaped: bool,
    /// The accounts lent out to be written or replaced.
    pub(crate) written: HashSet<Address>,
}

impl AccountMap {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The changes since the last call.
    pub(crate) fn take_changes(&mut self) -> Changes {
        std::mem::take(&mut self.changes)
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn get(&self, address: &Address) -> Option<&Account> {
        let (_, chunk) = self.chunks.range(..=*address).next_back()?;
        chunk.get(address)
    }

    #[must_use]
    pub fn contains_key(&self, address: &Address) -> bool {
        self.get(address).is_some()
    }

    /// The account behind `address`, to write to. An absent one copies
    /// nothing.
    pub fn get_mut(&mut self, address: &Address) -> Option<&mut Account> {
        let (_, chunk) = self.chunks.range_mut(..=*address).next_back()?;
        if !chunk.contains_key(address) {
            return None;
        }
        self.changes.written.insert(*address);
        Arc::make_mut(chunk).get_mut(address)
    }

    /// The account behind `address`, opened empty if there is none.
    pub fn get_or_open(&mut self, address: &Address) -> &mut Account {
        let opened = !self.contains_key(address);
        self.changes.written.insert(*address);
        if opened {
            self.changes.reshaped = true;
            self.len += 1;
            self.make_room(address);
        }
        Arc::make_mut(self.chunk_for(address))
            .entry(*address)
            .or_insert_with(|| Account::new(*address))
    }

    pub fn insert(&mut self, address: Address, account: Account) -> Option<Account> {
        if !self.contains_key(&address) {
            self.make_room(&address);
        }
        let before = Arc::make_mut(self.chunk_for(&address)).insert(address, account);
        self.changes.written.insert(address);
        if before.is_none() {
            self.changes.reshaped = true;
            self.len += 1;
        }
        before
    }

    pub fn remove(&mut self, address: &Address) -> Option<Account> {
        let (start, chunk) = self.chunks.range_mut(..=*address).next_back()?;
        if !chunk.contains_key(address) {
            return None;
        }
        let start = *start;
        let removed = Arc::make_mut(chunk).remove(address);
        if chunk.is_empty() {
            self.chunks.remove(&start);
        }
        self.changes.reshaped = true;
        self.len -= 1;
        removed
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Address, &Account)> {
        self.chunks.values().flat_map(|chunk| chunk.iter())
    }

    pub fn keys(&self) -> impl Iterator<Item = &Address> {
        self.iter().map(|(address, _)| address)
    }

    pub fn values(&self) -> impl Iterator<Item = &Account> {
        self.iter().map(|(_, account)| account)
    }

    /// `of` over every account, in address order, on every core.
    pub(crate) fn par_map<R: Send>(&self, of: impl Fn(&Address, &Account) -> R + Sync) -> Vec<R> {
        // Miri does not follow the thread pool.
        if cfg!(miri) {
            return self.iter().map(|(k, v)| of(k, v)).collect();
        }
        let chunks: Vec<&Arc<Chunk>> = self.chunks.values().collect();
        chunks
            .par_iter()
            .flat_map_iter(|chunk| chunk.iter().map(|(address, account)| of(address, account)))
            .collect()
    }

    /// The chunk an account of this address belongs in. The one below the
    /// first lower bound is the first chunk's own: it is opened at zero.
    fn chunk_for(&mut self, address: &Address) -> &mut Arc<Chunk> {
        let start = self
            .chunks
            .range(..=*address)
            .next_back()
            .map_or_else(Address::zero, |(start, _)| *start);
        self.chunks.entry(start).or_default()
    }

    /// Cut the chunk a new account goes into when it is full.
    fn make_room(&mut self, address: &Address) {
        let chunk = self.chunk_for(address);
        if chunk.len() < CHUNK {
            return;
        }
        let Some(middle) = chunk.keys().nth(CHUNK / 2).copied() else {
            return;
        };
        let upper = Arc::make_mut(chunk).split_off(&middle);
        self.chunks.insert(middle, Arc::new(upper));
    }
}

impl FromIterator<(Address, Account)> for AccountMap {
    fn from_iter<I: IntoIterator<Item = (Address, Account)>>(accounts: I) -> Self {
        let mut map = Self::new();
        for (address, account) in accounts {
            map.insert(address, account);
        }
        map
    }
}

impl PartialEq for AccountMap {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.iter().eq(other.iter())
    }
}

impl Eq for AccountMap {}

impl std::fmt::Debug for AccountMap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl Serialize for AccountMap {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(Some(self.len))?;
        for (address, account) in self.iter() {
            map.serialize_entry(address, account)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for AccountMap {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        BTreeMap::<Address, Account>::deserialize(deserializer)
            .map(|accounts| accounts.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(n: u64) -> Address {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&n.to_be_bytes());
        Address::from(bytes)
    }

    /// Every write of a long, mixed run gives what a `BTreeMap` gives, with
    /// the same bytes, and no chunk outgrows its size.
    #[test]
    fn it_is_the_plain_map_in_chunks() {
        let mut map = AccountMap::new();
        let mut plain: BTreeMap<Address, Account> = BTreeMap::new();
        let mut n = 7u64;
        for step in 0..6_000u64 {
            n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let who = at((n >> 40) % 2_000);
            match step % 4 {
                0 => {
                    map.get_or_open(&who).balance += step;
                    plain
                        .entry(who)
                        .or_insert_with(|| Account::new(who))
                        .balance += step;
                }
                1 => {
                    let mut account = Account::new(who);
                    account.nonce = step;
                    assert_eq!(map.insert(who, account.clone()), plain.insert(who, account));
                }
                2 => {
                    let (a, b) = (map.get_mut(&who), plain.get_mut(&who));
                    assert_eq!(a, b);
                    if let (Some(a), Some(b)) = (a, b) {
                        a.balance = step;
                        b.balance = step;
                    }
                }
                _ => assert_eq!(map.remove(&who), plain.remove(&who)),
            }
            assert_eq!(map.len(), plain.len());
            assert_eq!(map.get(&who), plain.get(&who));
        }
        assert!(map.iter().eq(plain.iter()));
        assert!(map
            .chunks
            .values()
            .all(|chunk| !chunk.is_empty() && chunk.len() <= CHUNK));
        assert!(map.chunks.len() > 2);
        assert_eq!(
            map.par_map(|who, account| (*who, account.nonce)),
            plain.iter().map(|(k, v)| (*k, v.nonce)).collect::<Vec<_>>()
        );
        let bytes = bincode::serialize(&map).unwrap();
        assert_eq!(bytes, bincode::serialize(&plain).unwrap());
        assert_eq!(bincode::deserialize::<AccountMap>(&bytes).unwrap(), map);
    }

    #[test]
    fn a_write_copies_one_chunk_and_leaves_the_copy_alone() {
        let map: AccountMap = (0..5_000).map(|n| (at(n), Account::new(at(n)))).collect();
        let mut written = map.clone();
        written.get_or_open(&at(3)).balance = 9;
        let parted = map
            .chunks
            .iter()
            .filter(|(start, chunk)| !Arc::ptr_eq(chunk, &written.chunks[*start]))
            .count();
        assert_eq!(parted, 1);
        assert_eq!(map.get(&at(3)).unwrap().balance, 0);
        assert_eq!(written.get(&at(3)).unwrap().balance, 9);
    }

    #[test]
    fn a_look_changes_nothing_and_every_write_is_told() {
        let mut map = AccountMap::new();
        map.get_or_open(&at(1));
        let told = map.take_changes();
        assert!(told.reshaped && told.written.contains(&at(1)));
        assert!(map.get_mut(&at(2)).is_none() && map.remove(&at(2)).is_none());
        let told = map.take_changes();
        assert!(!told.reshaped && told.written.is_empty());
        map.get_mut(&at(1)).unwrap().balance = 1;
        let told = map.take_changes();
        assert!(!told.reshaped && told.written.contains(&at(1)));
        map.remove(&at(1));
        assert!(map.take_changes().reshaped);
    }
}
